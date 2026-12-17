package com.local.client;
import android.app.Application;
import java.io.File;

/** Binds the private REA directory before any activity, service, or core call. */
public final class App extends Application {
    @Override public void onCreate() {
        super.onCreate();
        File files = getFilesDir();
        if (files != null) Core.bindFiles(files);
    }
}
