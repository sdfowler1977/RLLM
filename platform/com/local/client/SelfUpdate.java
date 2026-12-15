package com.local.client;

import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;
import java.io.File;
import java.io.FileInputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONObject;

/** Android's installation, application lifecycle and user-confirmation boundary. */
final class SelfUpdate {
    private static final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Activity activity;
    private volatile boolean enabled;
    private boolean opened, waitingForSource;
    SelfUpdate(Activity activity){this.activity=activity;}

    private Object request(String action,String digest) throws Exception {
        PackageInfo own=activity.getPackageManager().getPackageInfo(activity.getPackageName(),0);
        long version=Build.VERSION.SDK_INT>=28?own.getLongVersionCode():own.versionCode;
        JSONObject update=new JSONObject().put("op","android_self_update")
            .put("directory",new File(activity.getNoBackupFilesDir(),"release-updates").getAbsolutePath())
            .put("action",action).put("digest",digest).put("version",version);
        if(DocumentAccess.directGranted(activity))
            update.put("downloads",android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS).getAbsolutePath());
        return Core.call(update);
    }
    String status(){return activity.getSharedPreferences("release-updates",0).getString("status","");}
    private void status(String value){activity.getSharedPreferences("release-updates",0).edit().putString("status",value).apply();}
    void update(boolean on, boolean opening){
        enabled=on;
        if(opening && opened)return;
        if(opening)opened=true;
        if(opening || on)worker.execute(()->check(opening));
    }
    private void check(boolean opening){
        try{
            if(opening) Log.i("RLLM","Update opening check enabled="+enabled);
            if(opening && new File(activity.getNoBackupFilesDir(),"release-updates").isDirectory())request("clean","");
            if(!enabled){
                if(opening) Log.i("RLLM","Update: automatic updates are off");
                return;
            }
            Object staged=opening?request("ready",""):null;
            if(staged instanceof String && enabled){
                File apk=new File((String)staged);
                PackageManager pm=activity.getPackageManager();
                PackageInfo archive=pm.getPackageArchiveInfo(apk.getAbsolutePath(),0);
                if(archive==null || !activity.getPackageName().equals(archive.packageName))
                    throw new IllegalStateException("Update has the wrong application ID");
                PackageInfo installed=pm.getPackageInfo(activity.getPackageName(),0);
                long current=Build.VERSION.SDK_INT>=28?installed.getLongVersionCode():installed.versionCode;
                long proposed=Build.VERSION.SDK_INT>=28?archive.getLongVersionCode():archive.versionCode;
                if(proposed<=current)throw new IllegalStateException("Update does not contain a newer version");
                if(!pm.canRequestPackageInstalls()){
                    status("Update ready. Android needs permission to install this app’s updates.");
                    activity.runOnUiThread(()->{
                        if(!enabled || activity.isFinishing() || activity.isDestroyed())return;
                        waitingForSource=true;
                        try{activity.startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.parse("package:"+activity.getPackageName())));}
                        catch(RuntimeException error){waitingForSource=false;status("Allow RLLM under Android Settings → Install unknown apps.");}
                    });
                    return;
                }
                if(!enabled || activity.isDestroyed() || activity.isFinishing())return;
                try(FileInputStream input=new FileInputStream(apk)){PackageInstall.selfUpdate(activity,input);}
                request("accepted",apk.getName().substring(0,64));
                status("Update submitted to Android.");return;
            }
            if(enabled){
                String value=String.valueOf(request(opening?"stage":"enable",""));
                Log.i("RLLM","Update status: "+value);
                status(value);
            }
        }catch(Exception error){
            Log.e("RLLM","Update: "+String.valueOf(error.getMessage()),error);
            status("Update: "+error.getMessage());
        }
    }
    void resumed(){
        if(waitingForSource){waitingForSource=false;if(enabled && activity.getPackageManager().canRequestPackageInstalls())worker.execute(()->check(true));}
    }
}
