package com.local.client;

import android.Manifest;
import android.content.ContentProviderOperation;
import android.content.ContentProviderResult;
import android.content.ContentResolver;
import android.content.ContentUris;
import android.content.ContentValues;
import android.content.Context;
import android.content.OperationApplicationException;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.provider.CalendarContract;
import android.provider.CalendarContract.Calendars;
import android.provider.CalendarContract.Events;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONObject;

/** Android CalendarContract adapter. The Rust turn owns the request and its completion. */
final class CalendarProvider {
    private static final String MATCH = Events.CALENDAR_ID+"=? AND "+Events.DTSTART+"=? AND "+
        Events.TITLE+"=? COLLATE NOCASE AND "+Events.DELETED+"=0";

    static boolean granted(Context c) {
        return c.checkSelfPermission(Manifest.permission.READ_CALENDAR)==PackageManager.PERMISSION_GRANTED &&
            c.checkSelfPermission(Manifest.permission.WRITE_CALENDAR)==PackageManager.PERMISSION_GRANTED;
    }

    private static long calendar(ContentResolver resolver) throws Exception {
        String[] columns={Calendars._ID,Calendars.IS_PRIMARY,Calendars.ACCOUNT_NAME};
        String filter=Calendars.ACCOUNT_TYPE+"=? AND "+Calendars.CALENDAR_ACCESS_LEVEL+">=? AND "+Calendars.VISIBLE+"=1";
        org.json.JSONArray rows=new org.json.JSONArray();
        try(Cursor cursor=resolver.query(Calendars.CONTENT_URI,columns,filter,
                new String[]{"com.google",String.valueOf(Calendars.CAL_ACCESS_CONTRIBUTOR)},null)) {
            while(cursor!=null && cursor.moveToNext()){
                rows.put(new JSONObject().put("id",cursor.getLong(0)).put("primary",cursor.getInt(1)==1)
                    .put("account",cursor.getString(2)));
            }
        }
        JSONObject query=new JSONObject().put("op","calendar_destination").put("calendars",rows).put("account_label","");
        Object selected=Core.call(query);
        if(selected==JSONObject.NULL && rows.length()>1){
            String label=OnDeviceControl.calendarAccountLabel();
            if(!label.isEmpty())selected=Core.call(query.put("account_label",label));
        }
        return selected instanceof Number?((Number)selected).longValue():-1;
    }

    private static Uri existing(ContentResolver resolver,String[] args) {
        try(Cursor c=resolver.query(Events.CONTENT_URI,new String[]{Events._ID},MATCH,args,null)){
            return c!=null && c.moveToFirst()?ContentUris.withAppendedId(Events.CONTENT_URI,c.getLong(0)):null;
        }
    }

    private static String editor(JSONObject args,String reason) throws Exception {
        JSONObject edit=new JSONObject(args.toString()).put("action","calendar_draft");
        return new JSONObject(OnDeviceControl.perform(edit)).put("reason",reason).toString();
    }

    static synchronized String save(Context c,JSONObject args) throws Exception {
        if(!"com.google.android.calendar".equals(args.getString("package")))return editor(args,"Select the destination calendar in its editor.");
        if(!granted(c))return editor(args,"Android Calendar access is off.");
        ContentResolver resolver=c.getContentResolver();
        long id=calendar(resolver);
        if(id<0)return editor(args,"Choose the destination calendar in the editor.");
        String title=args.getString("title"),local=args.getString("local_start");
        LocalDateTime start=LocalDateTime.parse(local);
        ZoneId zone=ZoneId.systemDefault();List<ZoneOffset> offsets=zone.getRules().getValidOffsets(start);
        if(offsets.size()!=1)return editor(args,"Choose the intended local time at the clock change.");
        long begin=start.toInstant(offsets.get(0)).toEpochMilli();
        String[] key={Long.toString(id),Long.toString(begin),title};
        Uri item=existing(resolver,key);
        boolean already=item!=null;
        if(item==null){
            ContentValues v=new ContentValues();
            v.put(Events.CALENDAR_ID,id);v.put(Events.TITLE,title);v.put(Events.DTSTART,begin);
            v.put(Events.DTEND,begin+3600000L);v.put(Events.EVENT_TIMEZONE,zone.getId());
            ArrayList<ContentProviderOperation> ops=new ArrayList<>();
            ops.add(ContentProviderOperation.newAssertQuery(Events.CONTENT_URI)
                .withSelection(MATCH,key).withExpectedCount(0).build());
            ops.add(ContentProviderOperation.newInsert(Events.CONTENT_URI).withValues(v).build());
            try{
                ContentProviderResult[] results=resolver.applyBatch(CalendarContract.AUTHORITY,ops);
                item=results[1].uri;
            }catch(OperationApplicationException changed){
                item=existing(resolver,key);
                if(item==null)throw changed;
                already=true;
            }
        }
        if(item==null)throw new IllegalStateException("Calendar returned no event identifier. Inspect the date before retrying.");
        try(Cursor check=resolver.query(item,new String[]{Events.TITLE,Events.DTSTART,Events.DTEND,Events.CALENDAR_ID,Events.DELETED},null,null,null)){
            if(check==null || !check.moveToFirst() || !title.equalsIgnoreCase(check.getString(0)) ||
                check.getLong(1)!=begin || check.getLong(3)!=id || check.getInt(4)!=0)
                throw new IllegalStateException("Calendar did not confirm the saved event at its returned identifier.");
            return new JSONObject().put("verified",true).put("existing",already).put("title",title)
                .put("local_start",local).put("time_zone",zone.getId()).put("begin_ms",begin).put("end_ms",check.getLong(2)).toString();
        }
    }
}
