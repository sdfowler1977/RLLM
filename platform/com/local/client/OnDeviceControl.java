package com.local.client;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.content.Intent;
import android.content.pm.ResolveInfo;
import android.graphics.Bitmap;
import android.graphics.Path;
import android.graphics.Rect;
import android.hardware.HardwareBuffer;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.view.Display;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.util.ArrayDeque;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Android's system-bound UI bridge. The Rust harness owns task routing and authorization. */
public final class OnDeviceControl extends AccessibilityService {
    private static volatile OnDeviceControl bound;
    private static final Object bindingChanged = new Object();
    private volatile String lastApp = "";
    private volatile String windowPackage = "";
    private volatile long windowTime;
    private final Handler main = new Handler(Looper.getMainLooper());

    @Override protected void onServiceConnected() {
        super.onServiceConnected();
        synchronized(bindingChanged){bound=this;bindingChanged.notifyAll();}
        binding(true);
    }
    @Override public boolean onUnbind(Intent intent) {
        if (bound == this) { bound = null; binding(false); }
        return super.onUnbind(intent);
    }
    @Override public void onDestroy() {
        if (bound == this) { bound = null; binding(false); }
        super.onDestroy();
    }
    private static void binding(boolean connected) {
        try { Core.call(new JSONObject().put("op","android_ui_binding").put("connected",connected)); }
        catch(Exception error) { android.util.Log.e("RLLM","Could not synchronize on-device control availability"); }
    }
    @Override public void onInterrupt() {}
    @Override public void onAccessibilityEvent(AccessibilityEvent e) {
        CharSequence pkg=e.getPackageName();
        if(pkg!=null && e.getEventType()==AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED){
            windowPackage=pkg.toString();windowTime=e.getEventTime();
        }
        if (pkg!=null && !pkg.equals(getPackageName()) && !pkg.equals("com.android.systemui")) lastApp=pkg.toString();
    }

    static String perform(JSONObject args) throws Exception {
        OnDeviceControl service;
        synchronized(bindingChanged) {
            long until=android.os.SystemClock.elapsedRealtime()+2000;
            while(bound==null) {
                long remaining=until-android.os.SystemClock.elapsedRealtime();
                if(remaining<=0)break;
                bindingChanged.wait(remaining);
            }
            service=bound;
        }
        if(service==null)throw new IllegalStateException("Android has not connected the on-device control service. Check its session status and the RLLM switch under Accessibility.");
        return service.action(args).toString();
    }
    /** Read only Calendar's own account selector when several provider accounts are writable. */
    static String calendarAccountLabel() throws InterruptedException {
        OnDeviceControl service=bound;
        if(service==null)return "";
        String pkg="com.google.android.calendar";
        Intent mainIntent=service.getPackageManager().getLaunchIntentForPackage(pkg);
        if(mainIntent==null)return "";
        service.startActivity(mainIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        long deadline=android.os.SystemClock.elapsedRealtime()+3000;
        do{
            AccessibilityNodeInfo root=service.foregroundRoot();
            if(root!=null && pkg.contentEquals(String.valueOf(root.getPackageName()))){
                for(AccessibilityNodeInfo item:root.findAccessibilityNodeInfosByViewId(pkg+":id/selected_account_disc")){
                    if(!item.isVisibleToUser())continue;
                    boolean accessible=true;
                    for(AccessibilityNodeInfo parent=item;parent!=null;parent=parent.getParent()){
                        if(secret(parent)){accessible=false;break;}
                    }
                    if(accessible && item.getContentDescription()!=null)return limited(item.getContentDescription());
                }
            }
            Thread.sleep(100);
        }while(android.os.SystemClock.elapsedRealtime()<deadline);
        return "";
    }
    private AccessibilityNodeInfo foregroundRoot() {
        AccessibilityNodeInfo root=getRootInActiveWindow();
        if(root!=null)return root;
        for(android.view.accessibility.AccessibilityWindowInfo window:getWindows()){
            if(window.isActive())return window.getRoot();
        }
        return null;
    }
    private AccessibilityNodeInfo root(String expected) {
        AccessibilityNodeInfo node=foregroundRoot();
        if(node==null)throw new IllegalStateException("Android has no accessible foreground window.");
        if(!expected.isEmpty() && !expected.contentEquals(String.valueOf(node.getPackageName())))
            throw new IllegalStateException("Foreground window changed. Check the foreground app again.");
        return node;
    }
    private AccessibilityNodeInfo awaitWindow(String expected) throws InterruptedException {
        long until=android.os.SystemClock.elapsedRealtime()+2000;
        while(true) {
            try{return root(expected);}catch(IllegalStateException transientWindow){
                if(android.os.SystemClock.elapsedRealtime()>=until)throw transientWindow;
                Thread.sleep(50);
            }
        }
    }
    private static boolean secret(AccessibilityNodeInfo n) {
        return n.isPassword() || (Build.VERSION.SDK_INT>=34 && n.isAccessibilityDataSensitive());
    }
    private static String limited(CharSequence text) {
        if(text==null)return "";
        return text.subSequence(0,Math.min(256,text.length())).toString();
    }
    private JSONArray nodes(AccessibilityNodeInfo root, boolean checkScreen) throws Exception {
        ArrayDeque<AccessibilityNodeInfo> pending=new ArrayDeque<>();
        pending.add(root);
        JSONArray list=new JSONArray();
        int count=0,length=0;
        while(!pending.isEmpty()) {
            AccessibilityNodeInfo node=pending.removeFirst();
            if(!node.isVisibleToUser())continue;
            if(++count>2500) {
                if(checkScreen)throw new IllegalStateException("Screen protection could not be checked across the full window.");
                break;
            }
            if(secret(node)) {
                if(checkScreen)throw new IllegalStateException("Android marks this window content as sensitive.");
                continue;
            }
            if(!checkScreen) {
                Rect bounds=new Rect();node.getBoundsInScreen(bounds);
                JSONObject row=new JSONObject().put("class",limited(node.getClassName())).put("text",limited(node.getText()))
                    .put("description",limited(node.getContentDescription())).put("bounds",bounds.toShortString());
                length+=row.toString().length();
                if(length>30000)break;
                list.put(row);
            }
            for(int i=0;i<node.getChildCount() && pending.size()<=2500;i++) {
                AccessibilityNodeInfo child=node.getChild(i);if(child!=null)pending.add(child);
            }
            if(checkScreen && pending.size()>2500)throw new IllegalStateException("Window is too large to verify for a screenshot.");
        }
        return list;
    }
    private JSONObject action(JSONObject a) throws Exception {
        String action=a.getString("action"),pkg=a.optString("package");
        JSONObject out=new JSONObject();String text="Completed";
        switch(action) {
            case "info": text=Build.MODEL+" Android "+Build.VERSION.RELEASE+" API "+Build.VERSION.SDK_INT;break;
            case "apps": {
                TreeSet<String> apps=new TreeSet<>();
                JSONObject labels=new JSONObject();
                for(ResolveInfo item:getPackageManager().queryIntentActivities(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),0)) {
                    apps.add(item.activityInfo.packageName);
                    labels.put(item.activityInfo.packageName,limited(item.loadLabel(getPackageManager())));
                }
                out.put("labels",labels);
                text=android.text.TextUtils.join("\n",apps);break;
            }
            case "foreground": text=String.valueOf(root("").getPackageName());break;
            case "recent_app": return out.put("package",lastApp.isEmpty()?JSONObject.NULL:lastApp);
            case "ui_tree": text=nodes(awaitWindow(pkg),false).toString();break;
            case "screen": {
                int delay=a.optInt("settle_ms");if(delay>0)Thread.sleep(delay);
                return screenshot(pkg);
            }
            case "open_app": {
                Intent app=getPackageManager().getLaunchIntentForPackage(pkg);
                if(app==null)throw new IllegalStateException("No launchable activity for "+pkg);
                startActivity(app.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                out.put("foreground",String.valueOf(awaitWindow(pkg).getPackageName()));break;
            }
            case "calendar_draft": {
                java.time.LocalDateTime start=java.time.LocalDateTime.parse(a.getString("local_start"));
                java.time.ZoneId zone=java.time.ZoneId.systemDefault();
                java.util.List<java.time.ZoneOffset> offsets=zone.getRules().getValidOffsets(start);
                if(offsets.size()!=1)throw new IllegalStateException("The requested local time is ambiguous or missing at the daylight-saving transition.");
                long millis=start.toInstant(offsets.get(0)).toEpochMilli();
                Intent edit=new Intent(Intent.ACTION_INSERT).setType("vnd.android.cursor.dir/event").setPackage(pkg)
                    .putExtra(android.provider.CalendarContract.Events.TITLE,a.getString("title"))
                    .putExtra(android.provider.CalendarContract.EXTRA_EVENT_BEGIN_TIME,millis);
                startActivity(edit.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                out.put("foreground",String.valueOf(awaitWindow(pkg).getPackageName()));
                return out.put("editor_opened",true).put("local_start",a.getString("local_start")).put("time_zone",zone.getId());
            }
            case "email_compose": {
                Intent mail=new Intent(Intent.ACTION_SENDTO,Uri.parse("mailto:")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                if(!pkg.isEmpty())mail.setPackage(pkg);
                android.content.ComponentName handler=mail.resolveActivity(getPackageManager());
                if(handler==null)throw new IllegalStateException("Android could not find an installed app for composing email.");
                String target=handler.getPackageName();
                long dispatched=android.os.SystemClock.uptimeMillis();
                startActivity(mail);
                boolean observed=false;
                long deadline=dispatched+4000;
                do{
                    AccessibilityNodeInfo active=foregroundRoot();
                    if((active!=null && target.contentEquals(String.valueOf(active.getPackageName()))) ||
                            (windowTime>=dispatched && target.equals(windowPackage))){
                        observed=true;break;
                    }
                    Thread.sleep(100);
                }while(android.os.SystemClock.uptimeMillis()<deadline);
                return out.put("foreground",observed?target:"").put("dispatched_to",target)
                    .put("choose_app","android".equals(target));
            }
            case "browser_search": {
                Uri uri=Uri.parse("https://www.google.com/search").buildUpon().appendQueryParameter("q",a.getString("query")).build();
                Intent search=new Intent(Intent.ACTION_VIEW,uri).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                search.setPackage(pkg.isEmpty()?"com.android.chrome":pkg);
                startActivity(search);break;
            }
            case "type_text": {
                AccessibilityNodeInfo field=root("").findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
                if(field==null || !field.isEditable() || secret(field))throw new IllegalStateException("Select a non-password editable field.");
                String value=field.getText()==null?"":field.getText().toString();
                int start=field.getTextSelectionStart(),end=field.getTextSelectionEnd();
                if(start<0 || end<0 || Math.max(start,end)>value.length()){start=value.length();end=start;}
                Bundle input=new Bundle();
                input.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                    value.substring(0,Math.min(start,end))+a.getString("text")+value.substring(Math.max(start,end)));
                if(!field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT,input))throw new IllegalStateException("App declined text input.");
                break;
            }
            case "press": key(a.getString("key"));break;
            case "tap": case "swipe": case "long_press": case "zoom": gesture(action,a);break;
            default: throw new IllegalArgumentException("Unsupported on-device UI action: "+action);
        }
        return out.put("output",text).put("partial",false);
    }
    private void key(String key) {
        boolean ok;
        if(key.equals("back") || key.equals("home"))ok=performGlobalAction(key.equals("back")?GLOBAL_ACTION_BACK:GLOBAL_ACTION_HOME);
        else {
            AccessibilityNodeInfo field=root("").findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if(field==null || secret(field))throw new IllegalStateException("No accessible focused control.");
            if(key.equals("enter")) {
                ok=Build.VERSION.SDK_INT>=30 && field.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.getId());
                if(!ok)ok=field.performAction(AccessibilityNodeInfo.ACTION_CLICK);
            } else {
                int dir=key.equals("up")?android.view.View.FOCUS_UP:key.equals("down")?android.view.View.FOCUS_DOWN:
                    key.equals("left")?android.view.View.FOCUS_LEFT:key.equals("right")?android.view.View.FOCUS_RIGHT:android.view.View.FOCUS_FORWARD;
                AccessibilityNodeInfo next=field.focusSearch(dir);ok=next!=null && next.performAction(AccessibilityNodeInfo.ACTION_FOCUS);
            }
        }
        if(!ok)throw new IllegalStateException("Android or the foreground app declined that key.");
    }
    private static GestureDescription.StrokeDescription stroke(float x,float y,float x2,float y2,long duration) {
        Path path=new Path();path.moveTo(x,y);if(x!=x2 || y!=y2)path.lineTo(x2,y2);
        return new GestureDescription.StrokeDescription(path,0,duration);
    }
    private void gesture(String action,JSONObject a) throws Exception {
        if(!a.optString("package").isEmpty())root(a.getString("package"));
        GestureDescription.Builder b=new GestureDescription.Builder();
        if(action.equals("zoom")) {
            Rect bounds=new Rect();root(a.getString("package")).getBoundsInScreen(bounds);
            float c=bounds.exactCenterX(),y=bounds.exactCenterY(),near=bounds.width()*.08f,far=bounds.width()*.30f;
            boolean pinch=a.getString("direction").equals("out");
            float s=pinch?far:near,e=pinch?near:far;
            b.addStroke(stroke(c-s,y,c-e,y,350)).addStroke(stroke(c+s,y,c+e,y,350));
        } else {
            int x=a.getInt("x"),y=a.getInt("y");
            b.addStroke(stroke(x,y,a.optInt("to_x",x),a.optInt("to_y",y),a.optInt("duration_ms",action.equals("long_press")?750:60)));
        }
        CompletableFuture<Boolean> done=new CompletableFuture<>();
        if(!dispatchGesture(b.build(),new GestureResultCallback(){
            @Override public void onCompleted(GestureDescription g){done.complete(true);}
            @Override public void onCancelled(GestureDescription g){done.complete(false);}
        },main) || !done.get(7,TimeUnit.SECONDS))throw new IllegalStateException("Android cancelled the gesture.");
    }
    private JSONObject screenshot(String expected)throws Exception {
        if(Build.VERSION.SDK_INT<30)throw new IllegalStateException("On-device screenshots require Android 11 or newer.");
        // Android 11-13 exposes only display capture. A package-scoped request
        // cannot include pixels from a neighbouring app or an overlay.
        if(Build.VERSION.SDK_INT<34 && !expected.isEmpty())
            throw new IllegalStateException("Android 14 is required for an app-window screenshot. Use ui_tree with the same package to inspect this app.");
        AccessibilityNodeInfo before=awaitWindow(expected);
        String pkg=String.valueOf(before.getPackageName());int window=before.getWindowId();
        nodes(before,true);
        CompletableFuture<Bitmap> frame=new CompletableFuture<>();
        TakeScreenshotCallback callback=new TakeScreenshotCallback(){
            @Override public void onSuccess(ScreenshotResult result) {
                try(HardwareBuffer buffer=result.getHardwareBuffer()){
                    Bitmap hw=Bitmap.wrapHardwareBuffer(buffer,result.getColorSpace());
                    if(hw==null)throw new IllegalStateException("Android could not map the screenshot.");
                    try{Bitmap copy=hw.copy(Bitmap.Config.ARGB_8888,false);if(!frame.complete(copy))copy.recycle();}finally{hw.recycle();}
                }catch(Exception error){frame.completeExceptionally(error);}
            }
            @Override public void onFailure(int code){frame.completeExceptionally(new IllegalStateException("Android declined the screenshot ("+code+")."));}
        };
        // Use the active application window when supported. Its pixel coordinates must
        // agree with screen coordinates before the harness can issue a gesture.
        Rect windowBounds=new Rect();
        if(Build.VERSION.SDK_INT>=34) {
            android.view.accessibility.AccessibilityWindowInfo target=before.getWindow();
            if(target!=null)target.getBoundsInScreen(windowBounds);
            else before.getBoundsInScreen(windowBounds);
            takeScreenshotOfWindow(window,getMainExecutor(),callback);
        } else {takeScreenshot(Display.DEFAULT_DISPLAY,getMainExecutor(),callback);}
        Bitmap bitmap;
        try{bitmap=frame.get(5,TimeUnit.SECONDS);}finally{frame.cancel(false);}
        try{
            AccessibilityNodeInfo after=root(pkg);
            if(after.getWindowId()!=window)throw new IllegalStateException("Window changed during capture.");
            nodes(after,true);
            if(Build.VERSION.SDK_INT>=34) {
                Rect display=getSystemService(android.view.WindowManager.class).getMaximumWindowMetrics().getBounds();
                if(bitmap.getWidth()!=display.width() || bitmap.getHeight()!=display.height()) {
                    if(bitmap.getWidth()!=windowBounds.width() || bitmap.getHeight()!=windowBounds.height())
                        throw new IllegalStateException("Display geometry changed while capturing this window.");
                    Bitmap positioned=Bitmap.createBitmap(display.width(),display.height(),Bitmap.Config.ARGB_8888);
                    new android.graphics.Canvas(positioned).drawBitmap(bitmap,windowBounds.left,windowBounds.top,null);
                    bitmap.recycle();bitmap=positioned;
                }
            }
            ByteArrayOutputStream bytes=new ByteArrayOutputStream();
            if(!bitmap.compress(Bitmap.CompressFormat.PNG,100,bytes))throw new IllegalStateException("Screen encoding failed.");
            return new JSONObject().put("screen_png",Base64.encodeToString(bytes.toByteArray(),Base64.NO_WRAP)).put("bytes",bytes.size());
        }finally{bitmap.recycle();}
    }
}
