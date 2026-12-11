package com.local.client;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.RemoteInput;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Toast;
import java.util.UUID;

/** Android direct reply keeps the Settings pairing sheet in the foreground. */
final class PairingReply {
    private static final String CHANNEL = "phone_pairing";
    private static final int NOTICE = 8;
    private static final String CODE = "pairing_code";
    private final Activity activity;
    private String request;
    private PendingIntent reply;
    private BroadcastReceiver receiver;

    PairingReply(Activity activity) { this.activity = activity; }

    void open(String id) {
        close();
        request = id;
        if (Build.VERSION.SDK_INT >= 33 && activity.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            activity.requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 57);
            return;
        }
        showSettings();
    }

    void permission(int[] grants) {
        if (request == null) return;
        if (grants.length > 0 && grants[0] == PackageManager.PERMISSION_GRANTED) showSettings();
        else message("Enable RLLM notifications for single-window pairing, or enter the code in RLLM.");
    }

    private void showSettings() {
        NotificationManager manager = activity.getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Phone pairing", NotificationManager.IMPORTANCE_HIGH));
        if (!manager.areNotificationsEnabled() || manager.getNotificationChannel(CHANNEL).getImportance() == NotificationManager.IMPORTANCE_NONE) {
            message("Turn on RLLM phone pairing notifications to reply from Settings.");
            return;
        }
        String action = activity.getPackageName() + ".PAIR." + UUID.randomUUID();
        String id = request;
        receiver = new BroadcastReceiver() {
            @Override public void onReceive(Context context, Intent intent) {
                if (!action.equals(intent.getAction()) || !id.equals(request)) return;
                Bundle data = RemoteInput.getResultsFromIntent(intent);
                CharSequence code = data == null ? null : data.getCharSequence(CODE);
                if (code != null) activity.submitPairingCode(id, code.toString());
            }
        };
        IntentFilter filter = new IntentFilter(action);
        if (Build.VERSION.SDK_INT >= 33) activity.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        else activity.registerReceiver(receiver, filter);
        Intent intent = new Intent(action).setPackage(activity.getPackageName());
        int flags = PendingIntent.FLAG_CANCEL_CURRENT;
        if (Build.VERSION.SDK_INT >= 31) flags |= PendingIntent.FLAG_MUTABLE;
        reply = PendingIntent.getBroadcast(activity, NOTICE, intent, flags);
        notify("Open Wireless debugging, then Pair device with pairing code.");
        activity.startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
    }

    private void notify(String instructions) {
        RemoteInput input = new RemoteInput.Builder(CODE).setLabel("Six-digit pairing code").build();
        Notification.Action.Builder action = new Notification.Action.Builder(null, "Enter code", reply)
                .addRemoteInput(input).setAllowGeneratedReplies(false);
        if (Build.VERSION.SDK_INT >= 31) action.setAuthenticationRequired(true);
        Notification notification = new Notification.Builder(activity, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_notify_sync).setContentTitle("Pair this phone with RLLM")
                .setContentText(instructions).setStyle(new Notification.BigTextStyle().bigText(instructions))
                .setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_SECRET)
                .addAction(action.build()).build();
        activity.getSystemService(NotificationManager.class).notify(NOTICE, notification);
    }

    void retry(String id, String reason) {
        if (id.equals(request) && reply != null) notify(reason == null || reason.isEmpty() ? "Pairing did not finish. Reply with the current code." : reason);
    }

    void close() {
        if (request == null) return;
        if (receiver != null) activity.unregisterReceiver(receiver);
        if (reply != null) reply.cancel();
        activity.getSystemService(NotificationManager.class).cancel(NOTICE);
        request = null;
        receiver = null;
        reply = null;
    }

    private void message(String text) { Toast.makeText(activity, text, Toast.LENGTH_LONG).show(); }
}
