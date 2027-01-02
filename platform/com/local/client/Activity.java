package com.local.client;

import android.app.AlertDialog;
import android.os.Bundle;
import android.os.Messenger;
import android.os.Message;
import android.os.Handler;
import android.os.Looper;
import android.os.IBinder;
import android.content.ServiceConnection;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.provider.DocumentsContract;
import android.database.Cursor;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.text.InputType;
import android.util.AtomicFile;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.graphics.Insets;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.*;
import org.json.*;

/** Android platform bindings. Product state, protocols and workspace operations reside in Rust. */
public final class Activity extends android.app.Activity {
    private static final int PICK_APK = 57;
    private static final int RC_UNLOCK = 60;
    private static final int RC_CAMERA_PERM = 61;
    private static final int RC_DICTATE = 62;
    private static final int RC_FILE_PICK = 63;
    private static final int RC_DOWNLOAD_SAVE = 64;
    private String apkPickerChat = "";
    private String pendingRcPickCmd = "", pendingRcPickKey = "";
    private String pendingRcDownloadName = "", pendingRcDownloadB64 = "";
    private String pendingCalendarEffect;
    private String documentTicket="";
    private int documentGeneration;
    private Uri pendingDeviceProviderDocument;
    private int pendingDeviceProviderFlags;
    private boolean pendingDeviceProviderGrant;
    private boolean pendingDeviceProviderPicker;
    private boolean pendingBrowserTreePicker;
    private final SelfUpdate selfUpdate=new SelfUpdate(this);
    private JSONObject state;
    private final Handler rateHandler=new Handler(Looper.getMainLooper());
    private boolean loopArmed;
    private final Runnable loopTick=new Runnable(){public void run(){try{if(!closed&&state!=null&&!state.optBoolean("busy"))dispatch("loop_due");}catch(Throwable ignored){}if(!closed)rateHandler.postDelayed(this,15000);}};
    private Runnable rateTick;
    private boolean ratePaused;
    private boolean uiStale;
    private long rateStarted;
    private String rateTicket="";
    private Button rateBadge;
    private TextView rateValue,rateCaption;
    private Diagram rateDiagram;
    // Background continuity: a model turn that has to survive the Activity losing focus.
    private volatile boolean turnActive;
    private boolean turnNotificationAsked;
    private boolean protectionNoted;
    // The request identity and the holder token of the turn this view runs.
    private String turnTicket="",turnHolder="";
    // The window the core decided for the running turn: the end-to-end bound of
    // the request it carries. The transport of that request and the promotion
    // that protects it end at the same instant.
    private volatile long turnWindow;
    // A conversation a published reply belongs to, waiting to be opened.
    private String requestedConversation="";
    // Set while an internal navigation must not raise a user-visible error.
    private boolean quiet;

    private final Map<String,View> fields=new LinkedHashMap<>();
    private final ExecutorService workers=Executors.newFixedThreadPool(Math.max(2,Math.min(4,Runtime.getRuntime().availableProcessors())));
    private final android.util.LruCache<String,android.graphics.Bitmap> deviceThumbnailCache=new android.util.LruCache<String,android.graphics.Bitmap>(4*1024*1024){
        @Override protected int sizeOf(String key,android.graphics.Bitmap value){return value.getByteCount();}
    };
    private final Set<String> deviceThumbnailPending=ConcurrentHashMap.newKeySet();
    private final Media media=new Media(this,workers,(action,input)->dispatch(action,input));
    private final Set<Socket> activeConnections=ConcurrentHashMap.newKeySet();
    private final Set<Socket> cleanupConnections=ConcurrentHashMap.newKeySet();
    private final ThreadPoolExecutor cleanupWorkers=new ThreadPoolExecutor(1,1,10,TimeUnit.SECONDS,new ArrayBlockingQueue<Runnable>(4));
    private final Set<android.os.CancellationSignal> documentSignals=ConcurrentHashMap.newKeySet();
    private final Set<android.os.ParcelFileDescriptor> documentFiles=ConcurrentHashMap.newKeySet();
    private final Set<android.os.CancellationSignal> exportSignals=ConcurrentHashMap.newKeySet();
    private final Set<android.os.ParcelFileDescriptor> exportFiles=ConcurrentHashMap.newKeySet();
    private final ScheduledExecutorService deadlines=Executors.newSingleThreadScheduledExecutor();
    private final Deadline pageDeadline=new Deadline();
    private final Resolution resolution=new Resolution();
    private volatile int generation=0;
    private volatile long activeAiCoreHandle;
    private boolean activeAiCorePhoneTask;
    private volatile String appOwner="";
    private AlertDialog dialog;
    private DeviceBrowser deviceBrowser;
    private JSONObject lastRenderedUi;
    private EditText draft;
    private boolean sendDispatchInFlight=false;
    private ScheduledFuture<?> sendWatchdog;
    private String sendWatchdogTicket="";
    private boolean rendering=false;
    private boolean canNavigateBack=false;
    private volatile boolean closed=false;
    private int ink=Color.rgb(24,39,55),surface=Color.rgb(244,247,249);
    private int accent=Color.rgb(0,105,110);
    private final android.graphics.Bitmap[] wallpaperCache=new android.graphics.Bitmap[2];
    private final Map<String,Integer> pageOffsets=new HashMap<>(),pageSizes=new HashMap<>();
    private LinearLayout currentRoot;
    private int viewportWidth,viewportHeight,insetLeft,insetTop,insetRight,insetBottom;
    /** Viewport and computed row layout of the tree on screen. Compared with layoutKey so a size change cannot reuse showPage or showRows. */
    private String builtLayoutKey="";
    private int builtViewportWidth;
    private Runnable viewportUpdate;
    private AtomicFile vault;
    private String pendingExportTicket;
    private ExportStore exportStore;
    private TransferStore transferStore;
    // One process-wide platform IO lane serializes export storage and destination writes across Activities.
    private static final ExecutorService documentJobs=Executors.newSingleThreadExecutor();
    private static final ExecutorService appJobs=new ThreadPoolExecutor(0,1,30,TimeUnit.SECONDS,new SynchronousQueue<Runnable>());
    private static final Set<String> cancelledExports=ConcurrentHashMap.newKeySet();
    private byte[] pendingImport;
    private ServiceConnection executionConnection;
    private Messenger executionMessenger;
    private float textScale=1f; private Typeface proseFont=Typeface.create("sans-serif",Typeface.NORMAL);
    private android.graphics.Bitmap customWallpaper; private String customWallpaperUri="";
    private int dp(int n){return (int)(getResources().getDisplayMetrics().density*n+.5f);}
    private String root(){String selected=state==null?"":state.optString("workspace_selected");if(!selected.isEmpty()&&!selected.matches("[0-9]{1,24}-[0-9]{1,2}"))throw new IllegalStateException("Invalid workspace selection");return new File(getFilesDir(),selected.isEmpty()?"workspace":"workspace-"+selected).getAbsolutePath();}
    private volatile boolean phoneStorageAccess=true,networkStorageAccess=true,cloudStorageAccess=true,mcpStorageAccess=true;
    private volatile boolean deviceRootEnabled;
    private String deviceRootStatus="unchecked";
    private String deviceRootDetail="";
    private int deviceRootRequest;
    private boolean pendingDeviceBrowse;
    private boolean skipNextDeviceRootResumeRefresh;
    private volatile String activeStorageProvider="";
    private String cloudTicket="";
    private volatile String cloudOwner="";
    private void storageAccess(){JSONObject owner=state==null?null:state.optJSONObject("cloud_expected");cloudOwner=owner==null?"":owner.optString("ticket");JSONObject access=state==null?null:state.optJSONObject("storage_access");phoneStorageAccess=access==null||access.optBoolean("phone",true);networkStorageAccess=access==null||access.optBoolean("network",true);cloudStorageAccess=access==null||access.optBoolean("cloud",true);mcpStorageAccess=access==null||access.optBoolean("mcp",true);if(!phoneStorageAccess&&(deviceRootEnabled||"granted".equals(deviceRootStatus)||"checking".equals(deviceRootStatus))){deviceRootEnabled=false;deviceRootStatus="disabled";}}
    private JSONObject cloudResponse(String ticket,JSONObject response)throws JSONException{return new JSONObject().put("ticket",ticket).put("cloud_response",response);}
    private void cloudSelection(int result,Intent data){
        String selectedTicket=cloudTicket;cloudTicket="";if(closed||state==null||selectedTicket.isEmpty()||!selectedTicket.equals(cloudOwner))return;final String ticket=selectedTicket;
        if(result!=RESULT_OK||data==null||data.getData()==null){try{dispatch("cloud_cancel",new JSONObject().put("ticket",ticket));}catch(JSONException ignored){}return;}
        final Uri uri=data.getData();final int flags=data.getFlags();
        workers.execute(()->{android.os.CancellationSignal signal=new android.os.CancellationSignal();documentSignals.add(signal);ScheduledFuture<?> deadline=deadlines.schedule(signal::cancel,120,TimeUnit.SECONDS);try{if(!ticket.equals(cloudOwner))return;selectedDocumentAccess(uri);if((flags&Intent.FLAG_GRANT_READ_URI_PERMISSION)==0)throw new IOException("The selected provider did not grant document read access");String name="Selected file",mime="application/octet-stream";try(android.database.Cursor cursor=getContentResolver().query(uri,new String[]{android.provider.OpenableColumns.DISPLAY_NAME,DocumentsContract.Document.COLUMN_MIME_TYPE},null,null,null,signal)){if(cursor!=null&&cursor.moveToFirst()){name=cursor.getString(0);mime=cursor.getString(1);}}if(name==null)name="Selected file";final JSONObject selected=cloudResponse(ticket,new JSONObject().put("uri",uri.toString()).put("name",appLabel(name)).put("mime",mime==null?"application/octet-stream":mime));signal.throwIfCanceled();selectedDocumentAccess(uri);runOnUiThread(()->completeCloudSelection(ticket,uri,flags,selected));}catch(Exception problem){runOnUiThread(()->{if(!closed)try{dispatch("cloud_failure",cloudResponse(ticket,new JSONObject().put("error",safe(problem))));}catch(JSONException ignored){}});}finally{deadline.cancel(false);documentSignals.remove(signal);}});
    }
    private void completeCloudSelection(String ticket,Uri uri,int flags,JSONObject selected){
        if(closed||!ticket.equals(cloudOwner))return;
        boolean already=false,acquired=false;
        try{selectedDocumentAccess(uri);for(android.content.UriPermission permission:getContentResolver().getPersistedUriPermissions())if(uri.equals(permission.getUri())&&permission.isReadPermission())already=true;
            if((flags&Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)!=0){getContentResolver().takePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION);acquired=!already;}
            dispatch("cloud_result",selected);JSONObject adopted=state==null?null:state.optJSONObject("cloud_document");if(acquired&&(adopted==null||!uri.toString().equals(adopted.optString("uri"))))getContentResolver().releasePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION);
        }catch(Exception problem){if(acquired)try{getContentResolver().releasePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(Exception ignored){}try{dispatch("cloud_failure",cloudResponse(ticket,new JSONObject().put("error",safe(problem))));}catch(JSONException ignored){}}
    }
    private boolean sourceAllowed(String source){return source.equals("phone")?phoneStorageAccess:source.equals("network")?networkStorageAccess:source.equals("cloud")?cloudStorageAccess:source.equals("mcp")?mcpStorageAccess:true;}
    private String storageProvider(JSONObject effect){String tool=effect.optString("tool"),kind=effect.optString("kind"),purpose=effect.optString("purpose");if(tool.startsWith("phone_")||kind.equals("phone_revision")||kind.equals("project_phone"))return "phone";if(purpose.startsWith("mcp_client_"))return "mcp";if(purpose.startsWith("project_transfer:")){JSONObject record=state.optJSONObject("project_transfer");return record!=null&&record.optBoolean("phone")?"phone":"network";}if(tool.startsWith("drive_")||purpose.startsWith("drive")||purpose.startsWith("remote_")||purpose.startsWith("storage_")||Arrays.asList("saved","saved_verify","saved_probe","project_saved","project_file","file","listing").contains(purpose))return "network";return "";}
    private boolean providerDocument(Uri uri){return DocumentAccess.provider(uri);}
    private boolean providerFolder(String value){
        if(value==null||value.isEmpty())return false;
        Uri uri=Uri.parse(value);
        return DocumentAccess.valid(uri)&&DocumentAccess.provider(uri)&&DocumentsContract.isTreeUri(uri);
    }
    boolean mediaCurrent(JSONObject e){return !closed&&state!=null&&e.optString("root_identity").equals(state.optString("approval_root_identity"))&&e.optString("chat").equals(state.optString("active"));}
    void mediaSourceAccess(Uri uri)throws IOException{documentSourceAccess(uri);}
    private void documentSourceAccess(Uri uri)throws IOException {DocumentAccess.check(uri,phoneStorageAccess,cloudStorageAccess,false);}
    private void selectedDocumentAccess(Uri uri)throws IOException {DocumentAccess.check(uri,phoneStorageAccess,cloudStorageAccess,true);}

    private void notePeerSyncFiles(){
        String dir=getFilesDir().getAbsolutePath();
        try{android.system.Os.setenv("RLLM_FILES_DIR",dir,true);}catch(Exception ignored){}
        try{android.system.Os.setenv("RLLM_APP_FILES",dir,true);}catch(Exception ignored){}
        try{Core.call(new JSONObject().put("op","peer_sync_files").put("files_dir",dir));}catch(Exception ignored){}
    }
    @Override public void onCreate(Bundle bundle){super.onCreate(bundle);
        notePeerSyncFiles();
        AiCore.attach(this);
        DocumentAccess.prepareHolding(this);
        prepareWindow();
        vault=new AtomicFile(new File(getFilesDir(),"state.dat"));
        exportStore=new ExportStore(getFilesDir());
        transferStore=new TransferStore(getFilesDir());
        pendingExportTicket=bundle==null?null:bundle.getString("export_ticket");
        pendingCalendarEffect=bundle==null?null:bundle.getString("calendar_effect");
        documentJobs.execute(()->{try{JSONObject loadedFromDisk=load();final JSONObject loaded=(stateRecovered&&loadedFromDisk==null)?new JSONObject():loadedFromDisk;if(stateRecovered){loaded.put("notice","Saved state could not be read and was kept as "+recoveredStateName+". A fresh saved state was started.").put("notice_error",true);}String selected=loaded==null?"":loaded.optString("workspace_selected");if(!selected.isEmpty()&&!selected.matches("[0-9]{1,24}-[0-9]{1,2}"))throw new IllegalStateException("Invalid workspace selection");File selectedWorkspace=new File(getFilesDir(),selected.isEmpty()?"workspace":"workspace-"+selected);if(!selectedWorkspace.isDirectory()&&!selectedWorkspace.mkdirs())throw new IOException("Workspace directory could not be opened");JSONObject recovered=new JSONObject();try{JSONObject record=exportStore.load(key());recovered.put("export_record",record==null?new JSONObject():ExportStore.metadata(record)).put("export_empty",record==null);}catch(Exception problem){try{recovered.put("export_error",safe(problem));}catch(JSONException ignored){}}try{transferRecovery(recovered);}catch(Exception problem){try{recovered.put("project_error",safe(problem));}catch(JSONException ignored){}}if(stateRecovered)recovered.put("state_recovered",recoveredStateName);runOnUiThread(()->{if(!closed){state=loaded;storageAccess();dispatch("resume",recovered);rebindTurn();deliverPendingAnnouncement();authorizationReturn(getIntent());pairLinkReturn(getIntent());requestConversation(getIntent());openRequestedConversation();}});}catch(Throwable e){runOnUiThread(()->{if(!closed)fatal("Saved state could not be opened. It has not been overwritten.\n"+safe(e));});}});
    }
    private void prepareWindow(){
        if(android.os.Build.VERSION.SDK_INT>=30){
            getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING);
            if(android.os.Build.VERSION.SDK_INT<35)fitDecorBeforeEdgeToEdge(getWindow());
        }else resizeSoftInputBeforeInsets(getWindow());
        paintSystemBars(surface);
        showSystemBarAppearance(false);
        armPlatformBack();
    }
    @SuppressWarnings("deprecation")
    private void fitDecorBeforeEdgeToEdge(android.view.Window window){window.setDecorFitsSystemWindows(false);}
    @SuppressWarnings("deprecation")
    private void resizeSoftInputBeforeInsets(android.view.Window window){window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);}
    private void paintSystemBars(int color){if(android.os.Build.VERSION.SDK_INT<35)paintSystemBarsBeforeContrast(color);}
    @SuppressWarnings("deprecation")
    private void paintSystemBarsBeforeContrast(int color){getWindow().setStatusBarColor(color);getWindow().setNavigationBarColor(color);}
    private void showSystemBarAppearance(boolean dark){
        if(android.os.Build.VERSION.SDK_INT>=30){
            android.view.Window window=getWindow();
            // PhoneWindow reads its decor directly, including before setContentView.
            window.getDecorView();
            WindowInsetsController controller=window.getInsetsController();
            if(controller!=null){int appearance=WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS|WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;controller.setSystemBarsAppearance(dark?0:appearance,appearance);}
        }else showSystemBarAppearanceBeforeController(dark);
    }
    @SuppressWarnings("deprecation")
    private void showSystemBarAppearanceBeforeController(boolean dark){
        getWindow().getDecorView().setSystemUiVisibility(dark?0:View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
    }
    private void readContentInsets(WindowInsets insets){
        if(android.os.Build.VERSION.SDK_INT>=30){Insets bars=insets.getInsets(WindowInsets.Type.systemBars()),ime=insets.getInsets(WindowInsets.Type.ime());insetLeft=bars.left;insetTop=bars.top;insetRight=bars.right;insetBottom=Math.max(bars.bottom,ime.bottom);}
        else readContentInsetsBeforeTypes(insets);
    }
    @SuppressWarnings("deprecation")
    private void readContentInsetsBeforeTypes(WindowInsets insets){insetLeft=insets.getSystemWindowInsetLeft();insetTop=insets.getSystemWindowInsetTop();insetRight=insets.getSystemWindowInsetRight();insetBottom=insets.getSystemWindowInsetBottom();}
    private void prepareDialogWindow(android.view.Window window){
        window.setBackgroundDrawable(panel(surface,20));
        if(android.os.Build.VERSION.SDK_INT>=30){
            window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING);
            if(android.os.Build.VERSION.SDK_INT<35)fitDecorBeforeEdgeToEdge(window);
            View decor=window.getDecorView();
            decor.setOnApplyWindowInsetsListener((view,insets)->{Insets ime=insets.getInsets(WindowInsets.Type.ime());view.setPadding(view.getPaddingLeft(),view.getPaddingTop(),view.getPaddingRight(),ime.bottom);return insets;});
            decor.requestApplyInsets();
        }else resizeSoftInputBeforeInsets(window);
    }
    private Object platformBackCallback;
    private boolean platformBackRegistered;
    private long backHandledAt;
    private boolean backHandling;
    private final ArrayList<AlertDialog> backLayers=new ArrayList<>();
    private final ArrayList<Runnable> backCloses=new ArrayList<>();
    private AlertDialog composerMenuDialog;
    private final Map<String,Integer> rowScroll=new HashMap<>();
    private boolean restoringRowScroll;
    private int historyScrollY;
    private boolean restoringHistoryScroll;
    private int monitorScrollY;
    private boolean restoringMonitorScroll;
    private ScrollView dialogScroll;
    private String dialogIdentity="";
    private int pendingDialogScroll=-1;
    private String heldFocusKey="";
    private int heldSelStart,heldSelEnd;
    private boolean heldIme;
    /** One plain callback for the activity lifetime. An OnBackAnimationCallback is skipped by WindowOnBackInvokedDispatcher when a back-button press has not started the predictive-back animator ("ProgressAnimator was not in progress, skip onBackInvoked"), so the first press does nothing and only the second press runs. A plain callback is invoked on that first press. Registering and clearing the callback on each page also eats the next press, so this stays registered until the activity is destroyed. */
    private void armPlatformBack(){
        if(android.os.Build.VERSION.SDK_INT<33||platformBackRegistered)return;
        platformBackCallback=(android.window.OnBackInvokedCallback)this::handleBack;
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT,(android.window.OnBackInvokedCallback)platformBackCallback);
        platformBackRegistered=true;
    }
    private void syncPlatformBack(){armPlatformBack();}
    private void releasePlatformBack(){
        if(android.os.Build.VERSION.SDK_INT<33||!platformBackRegistered||platformBackCallback==null)return;
        getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback((android.window.OnBackInvokedCallback)platformBackCallback);
        platformBackRegistered=false;
    }
    /** The focused dialog, menu or page closes once. A second delivery of the same press is ignored. */
    private void handleBack(){
        if(closed)return;
        Runnable layer=topBackLayer();
        if(layer!=null){acceptBack(layer);return;}
        if(deviceBrowser!=null){acceptBack(()->deviceBrowser.close());return;}
        if(canNavigateBack){acceptBack(()->dispatch("back"));return;}
        acceptBack(this::finish);
    }
    private Runnable topBackLayer(){
        for(int i=backLayers.size()-1;i>=0;i--){
            AlertDialog layer=backLayers.get(i);
            if(layer==null||!layer.isShowing()){backLayers.remove(i);backCloses.remove(i);continue;}
            return backCloses.get(i);
        }
        return null;
    }
    private int backDepth;
    private void acceptBack(Runnable close){
        long now=android.os.SystemClock.uptimeMillis();
        if(backDepth>0||now-backHandledAt<200)return;
        backHandledAt=now;backDepth++;backHandling=true;
        try{close.run();}finally{backDepth--;backHandling=false;backHandledAt=android.os.SystemClock.uptimeMillis();}
    }
    /** Dialog windows get the back press ahead of the activity, and they get it before they are shown. */
    private void ownDialogBack(AlertDialog popup,Runnable close){
        backLayers.add(popup);backCloses.add(close);
        popup.setOnKeyListener((d,keyCode,event)->{
            if(keyCode!=android.view.KeyEvent.KEYCODE_BACK)return false;
            if(event.getAction()==android.view.KeyEvent.ACTION_UP&&event.getRepeatCount()==0)acceptBack(close);
            return true;
        });
        if(android.os.Build.VERSION.SDK_INT>=33){
            android.window.OnBackInvokedDispatcher dispatcher=popup.getOnBackInvokedDispatcher();
            if(dispatcher!=null)dispatcher.registerOnBackInvokedCallback(android.window.OnBackInvokedDispatcher.PRIORITY_OVERLAY,()->acceptBack(close));
        }
    }
    /** A text field inside a back-owned dialog. Back closes that dialog before the IME sees the press, so one press closes a keyboard-held form instead of only dismissing the keyboard. */
    private final class DialogField extends EditText {
        DialogField(android.content.Context context){super(context);}
        @Override public boolean onKeyPreIme(int keyCode,android.view.KeyEvent event){
            if(keyCode!=android.view.KeyEvent.KEYCODE_BACK)return super.onKeyPreIme(keyCode,event);
            Runnable layer=topBackLayer();
            if(layer==null)return super.onKeyPreIme(keyCode,event);
            if(event.getAction()==android.view.KeyEvent.ACTION_UP&&event.getRepeatCount()==0)acceptBack(layer);
            return true;
        }
    }
    private void showNotice(AlertDialog.Builder builder){AlertDialog popup=builder.create();ownDialogBack(popup,()->popup.dismiss());popup.show();}
    @Override protected void onNewIntent(Intent intent){super.onNewIntent(intent);setIntent(intent);authorizationReturn(intent);pairLinkReturn(intent);requestConversation(intent);}
    private void pairLinkReturn(Intent intent){
        if(intent==null||state==null)return;
        Uri data=intent.getData();
        if(data==null||!"rllm".equals(data.getScheme())||!"pair".equals(data.getHost()))return;
        String link=data.toString();
        intent.setData(null);
        try{dispatch("rc_pair_link",new JSONObject().put("qr_text",link));}catch(Exception ignored){}
    }
    @Override protected void onPostResume(){
        super.onPostResume();
        PackageInstall.resume(this);
    }
    private void authorizationReturn(Intent intent){
        Uri uri=intent==null?null:intent.getData();if(uri==null)return;
        if(!(getPackageName()+".oauth").equals(uri.getScheme())||!"/callback".equals(uri.getPath())||uri.getAuthority()!=null||uri.getFragment()!=null||uri.toString().length()>16384)return;
        String returned=uri.toString();intent.setData(null);if(state!=null&&!closed)try{dispatch("oauth_return",new JSONObject().put("uri",returned));}catch(JSONException ignored){}
    }
    private String safe(Throwable e){return e.getMessage()==null?e.getClass().getSimpleName():e.getMessage();}
    /** A state field as text. An absent or null field reads as empty, never as the word "null". */
    private static String stateText(JSONObject object,String key){if(object==null)return "";Object value=object.opt(key);if(value==null||value==JSONObject.NULL)return "";return value.toString();}
    private void fatal(String text){TextView v=label(text,18);v.setPadding(dp(24),dp(40),dp(24),dp(24));setContentView(v);}
    private static final Object KEYSTORE_LOCK=new Object();
    private volatile boolean stateRecovered;
    private volatile String recoveredStateName="state.dat.corrupt";
    private SecretKey key() throws Exception {
        synchronized(KEYSTORE_LOCK){
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
        if(!store.containsAlias("client.state")){KeyGenerator gen=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");gen.init(new KeyGenParameterSpec.Builder("client.state",KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());gen.generateKey();}
        return (SecretKey)store.getKey("client.state",null);
        }
    }
    private JSONObject load() throws Exception {
        synchronized(stateFile){
            if(!vault.getBaseFile().exists()&&!new File(vault.getBaseFile()+".bak").exists())return null;
            byte[] bytes;try(InputStream in=vault.openRead()){bytes=read(in,8*1024*1024);}
            if(bytes.length<29){
                keepCorruptState();
                android.util.Log.e("RLLM","Saved state was incomplete ("+bytes.length+" bytes) and was kept as "+recoveredStateName+"; a fresh saved state was started");
                return null;
            }
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,Arrays.copyOfRange(bytes,0,12)));
            byte[] plain=cipher.doFinal(Arrays.copyOfRange(bytes,12,bytes.length));
            try{return new JSONObject(new String(plain,StandardCharsets.UTF_8));}
            catch(JSONException problem){
                keepCorruptState();
                android.util.Log.e("RLLM","Saved state decrypted but was not a valid state document and was kept as "+recoveredStateName+"; a fresh saved state was started",problem);
                return null;
            }
        }
    }
    private void keepCorruptState() throws IOException {
        File base=vault.getBaseFile();
        File kept=new File(base.getPath()+".corrupt");
        if(kept.exists())kept=new File(base.getPath()+".corrupt."+System.currentTimeMillis());
        File source=base.exists()?base:new File(base.getPath()+".bak");
        try(InputStream in=new FileInputStream(source);FileOutputStream out=new FileOutputStream(kept)){byte[] buffer=new byte[8192];int n;while((n=in.read(buffer))>0)out.write(buffer,0,n);out.getFD().sync();}
        catch(IOException problem){android.util.Log.e("RLLM","Unreadable saved state could not be backed up",problem);}
        if(!kept.exists())throw new IOException("Saved state is unreadable and could not be backed up");
        vault.delete();
        recoveredStateName=kept.getName();
        stateRecovered=true;
    }
    private final Object saveOrder=new Object();
    private final Object stateFile=new Object();
    private long saveSerial,saveCommitted;
    private byte[] pendingSnapshot;
    private long pendingSnapshotSerial;
    private boolean snapshotWriteScheduled,snapshotCommitActive;
    private void save(JSONObject next) throws Exception {
        byte[] plain=next.toString().getBytes(StandardCharsets.UTF_8);
        synchronized(saveOrder){
            long serial=++saveSerial;
            pendingSnapshot=plain;
            pendingSnapshotSerial=serial;
            if(snapshotWriteScheduled)return;
            snapshotWriteScheduled=true;
            try{documentJobs.execute(this::writePendingSnapshot);}
            catch(RuntimeException problem){snapshotWriteScheduled=false;pendingSnapshot=null;throw problem;}
        }
    }
    private void writePendingSnapshot(){
        while(true){
            byte[] plain;long serial;
            synchronized(saveOrder){
                plain=pendingSnapshot;serial=pendingSnapshotSerial;pendingSnapshot=null;
                if(plain==null){snapshotWriteScheduled=false;saveOrder.notifyAll();return;}
                snapshotCommitActive=true;
            }
            try{commitSnapshot(plain,serial);}
            finally{synchronized(saveOrder){snapshotCommitActive=false;saveOrder.notifyAll();}}
        }
    }
    private void commitSnapshot(byte[] plain,long serial){
        synchronized(stateFile){
            synchronized(saveOrder){if(serial<saveCommitted)return;}
            try{
                writeEncrypted(plain);
                synchronized(saveOrder){if(serial>saveCommitted)saveCommitted=serial;}
            }catch(Exception problem){runOnUiThread(()->{if(!closed)Toast.makeText(this,"Saved state could not be written. The previous saved state remains intact. "+safe(problem),Toast.LENGTH_LONG).show();});}
        }
    }
    private void flushPendingSave(){
        for(;;){
            byte[] plain;long serial;
            synchronized(saveOrder){
                while(snapshotCommitActive){
                    try{saveOrder.wait();}
                    catch(InterruptedException problem){Thread.currentThread().interrupt();return;}
                }
                if(pendingSnapshot==null)return;
                plain=pendingSnapshot;serial=pendingSnapshotSerial;pendingSnapshot=null;
            }
            commitSnapshot(plain,serial);
        }
    }
    private void writeEncrypted(byte[] plain) throws Exception {
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key());
        FileOutputStream out=null;try{out=vault.startWrite();out.write(cipher.getIV());out.write(cipher.doFinal(plain));vault.finishWrite(out);}catch(Exception e){if(out!=null)vault.failWrite(out);throw e;}
    }
    private boolean phoneAccessGranted(){
        return DocumentAccess.directGranted(this);
    }
    private void requestPhoneAccess(){
        if(android.os.Build.VERSION.SDK_INT>=30){
            Intent intent=new Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,Uri.fromParts("package",getPackageName(),null));
            try{startActivityForResult(intent,48);}
            catch(android.content.ActivityNotFoundException|SecurityException unavailable){
                try{startActivityForResult(new Intent(android.provider.Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION),48);}
                catch(android.content.ActivityNotFoundException|SecurityException problem){
                    deviceNotice("Device all-files Settings is unavailable");
                    finishPhoneAccessRequest();
                }
            }
        }else if(android.os.Build.VERSION.SDK_INT==29&&!android.os.Environment.isExternalStorageLegacy()){
            deviceNotice("Direct device paths are unavailable on this Android version. Selected-folder access remains available.");
            finishPhoneAccessRequest();
        }else requestPermissions(new String[]{android.Manifest.permission.READ_EXTERNAL_STORAGE,android.Manifest.permission.WRITE_EXTERNAL_STORAGE},48);
    }
    private void finishPhoneAccessRequest(){
        if(pendingDeviceBrowse){if(deviceRootEnabled)refreshDeviceRoot();dispatch("phone_access_status");openPendingDeviceBrowse();}
        else{refreshDeviceRoot();dispatch("phone_access_status");}
        if(ratePaused)skipNextDeviceRootResumeRefresh=true;
    }
    @Override public void onRequestPermissionsResult(int code,String[] permissions,int[] grants){super.onRequestPermissionsResult(code,permissions,grants);media.permission(code,grants);if(code==48)finishPhoneAccessRequest();if(code==56)deliverPendingAnnouncement();if(code==57)pairingReply.permission(grants);if(code==RC_CAMERA_PERM){if(grants!=null&&grants.length>0&&grants[0]==android.content.pm.PackageManager.PERMISSION_GRANTED)startRemoteQrCapture();else Toast.makeText(this,"Camera permission is needed to scan a pairing QR code",Toast.LENGTH_LONG).show();}
        if(code==58 && pendingCalendarEffect!=null){
            String pending=pendingCalendarEffect;pendingCalendarEffect=null;
            try{effect(new JSONObject(pending).put("calendar_permission_returned",true));}
            catch(Exception failure){android.util.Log.e("RLLM","Could not resume calendar operation",failure);}
        }
    }
    private Object phoneReadOrDocument(JSONObject command,int token)throws Exception {
        if(!phoneStorageAccess)throw new IOException("Device storage access is off in Setup");
        JSONObject requested=command.getJSONObject("args");
        String requestedTool=command.getString("tool");
        String requestedPath=requested.optString("path");
        if(requestedPath.startsWith("/")&&(requestedTool.equals("phone_create")||requestedTool.equals("phone_write")||requestedTool.equals("phone_update"))){
            if(!phoneAccessGranted())throw new IOException("Device all-files access is unavailable. A native absolute path is written only with all-files access.");
            DocumentAccess.boundPath(requestedPath);
            File absolute=DocumentAccess.sharedFile(this,requestedPath);
            DocumentAccess.Check absoluteCheck=()->deviceActive(token,null,true,false);
            absoluteCheck.run();
            return phoneDirect(requestedTool,requested,absolute,null,absoluteCheck);
        }
        boolean shared=command.optString("phone_scope").equals("shared");
        boolean providerTree=providerFolder(command.optString("tree"));
        File folder=providerTree?null:shared&&phoneAccessGranted()?DocumentAccess.primary():
            DocumentAccess.directTree(this,command.optString("tree"));
        if(folder==null){
            if(!providerTree&&shared&&!command.has("tree"))throw new IOException("Device all-files access is unavailable. Choose a permitted device folder.");
            return phoneTool(command,token);
        }
        JSONObject args=command.getJSONObject("args");
        String path=args.getString("path"),tool=command.getString("tool");
        DocumentAccess.boundPath(path);
        File file;
        if(shared&&path.startsWith("/"))file=DocumentAccess.sharedFile(this,path);
        else file=DocumentAccess.within(folder,path);
        DocumentAccess.Check check=()->deviceActive(token,null,true,false);
        check.run();
        File destination=null;
        if(tool.equals("phone_rename")||tool.equals("phone_move")||tool.equals("phone_copy")){
            String to=args.optString("destination");
            if(to.isEmpty())throw new IOException("Enter a destination path");
            DocumentAccess.boundPath(to);
            destination=shared&&to.startsWith("/")?DocumentAccess.sharedFile(this,to):DocumentAccess.within(folder,to);
        }
        return phoneDirect(tool,args,file,destination,check);
    }

    private String phoneDirect(String tool,JSONObject args,File file,File destination,DocumentAccess.Check check)throws Exception {
        if(tool.equals("phone_list"))return DocumentAccess.list(file,check).toString(2);
        if(tool.equals("phone_read")){
            byte[] bytes=deviceTextBytes(file,check);
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        }
        if(tool.equals("phone_stat"))return DocumentAccess.metadata(file).toString(2);
        if(tool.equals("phone_search"))return DocumentAccess.search(file,args.optString("query"),args.optString("mode"),check).toString(2);
        if(tool.equals("phone_create")||tool.equals("phone_create_file")){
            byte[] bytes=devicePayload(args);
            createDeviceText(file,bytes,check);
            return "Created and verified device file "+file.getName()+" ("+bytes.length+" bytes).";
        }
        if(tool.equals("phone_write")||tool.equals("phone_update")){
            byte[] bytes=devicePayload(args);
            if(DocumentAccess.exists(file))DocumentAccess.replace(file,new ByteArrayInputStream(bytes),check);
            else DocumentAccess.create(file,new ByteArrayInputStream(bytes),check);
            if(!Arrays.equals(bytes,deviceTextBytes(file,check)))throw new IOException("Device file readback differs from requested bytes");
            return "Wrote and verified device file "+file.getName()+" ("+bytes.length+" bytes).";
        }
        if(tool.equals("phone_mkdir")||tool.equals("phone_create_folder")){
            DocumentAccess.createDirectory(file);
            return "Created device folder "+file.getName()+".";
        }
        if(tool.equals("phone_copy")){
            DocumentAccess.copyTree(file,destination,check);
            return "Copied to "+destination;
        }
        if(tool.equals("phone_rename")||tool.equals("phone_move")){
            if(DocumentAccess.contains(file,destination))throw new IOException("Choose a destination outside the source");
            return describeRelocation("Moved to",DocumentAccess.moveExclusive(file,destination,check));
        }
        throw new IOException("Unsupported device file tool");
    }

    private byte[] devicePayload(JSONObject args)throws Exception {
        boolean content=args.has("content")&&!args.isNull("content");
        boolean data=args.has("data")&&!args.isNull("data");
        if(content==data)throw new IOException("Send exactly one of content or data");
        if(content){
            String text=args.getString("content");
            if(text.indexOf('\0')>=0)throw new IOException("Device text file must be UTF-8 without NUL bytes");
            byte[] bytes=text.getBytes(StandardCharsets.UTF_8);
            return bytes;
        }
        String encoded=args.getString("data");
        byte[] bytes;
        try{bytes=Base64.decode(encoded,Base64.DEFAULT);}
        catch(IllegalArgumentException problem){throw new IOException("Device data is not base64 text");}
        return bytes;
    }

    private void deviceActive(int token,android.os.CancellationSignal signal,boolean direct,boolean privileged)throws IOException{
        if(signal!=null)signal.throwIfCanceled();
        if(closed||token!=generation||Thread.currentThread().isInterrupted())throw new IOException("Device operation cancelled");
        if(!phoneStorageAccess)throw new IOException("Device storage access is off in Setup");
        if(direct&&!phoneAccessGranted())throw new IOException("Device all-files permission is unavailable");
        if(privileged&&!deviceRootEnabled)throw new IOException("Device root is disabled");
    }

    private byte[] deviceTextBytes(File file,DocumentAccess.Check check)throws IOException{
        check.run();
        try(InputStream input=DocumentAccess.regularInput(file)){
            byte[] bytes=read(input,Integer.MAX_VALUE);
            check.run();return bytes;
        }
    }

    private void createDeviceText(File file,byte[] bytes,DocumentAccess.Check check)throws IOException{
        DocumentAccess.create(file,new ByteArrayInputStream(bytes),check);
        if(!Arrays.equals(bytes,deviceTextBytes(file,check)))throw new IOException("Device file readback differs from requested bytes");
    }

    private void deviceNotice(String text){Toast.makeText(this,text,Toast.LENGTH_LONG).show();}

    private void rootAccess(boolean enable){
        int request=++deviceRootRequest;
        deviceRootEnabled=false;
        if(!enable){deviceRootStatus="disabled";deviceRootDetail="Disabled for this session.";dispatch("phone_access_status");deviceNotice(deviceRootLabel());return;}
        if(!phoneStorageAccess){deviceRootStatus="disabled";deviceRootDetail="Device storage access is off in Setup.";dispatch("phone_access_status");deviceNotice(deviceRootLabel());return;}
        deviceRootStatus="checking";
        deviceRootDetail="Checking PATH and known Android root locations; running su -c id.";
        dispatch("phone_access_status");
        deviceNotice("Checking Device root. Android may ask you to approve the root request.");
        scheduleRootVerification(request);
    }
    private void refreshDeviceRoot(){
        if(closed||!deviceRootEnabled)return;
        int request=++deviceRootRequest;
        deviceRootEnabled=false;
        deviceRootStatus="checking";
        scheduleRootVerification(request);
    }
    private void scheduleRootVerification(int request){
        DocumentAccess.prepareHolding(this);
        try{workers.execute(()->{
            String status,detail;
            android.os.CancellationSignal signal=new android.os.CancellationSignal();documentSignals.add(signal);
            try{
                File su=DocumentAccess.findSu();
                if(su==null){status="absent";detail="Checked PATH and the known Android root-manager locations.";}
                else{String identity=new DocumentAccess.Root(su,deadlines,signal).verify();status="granted";detail=su.getPath()+" returned "+identity.trim()+".";}
            }catch(Exception problem){status="denied_or_unavailable";detail=safe(problem);}
            finally{documentSignals.remove(signal);}
            String result=status,message=detail;
            runOnUiThread(()->{
                if(closed||request!=deviceRootRequest)return;
                boolean allowed=phoneStorageAccess;
                deviceRootStatus=allowed?result:"disabled";
                deviceRootDetail=allowed?message:"Device storage access was turned off during the root request.";
                deviceRootEnabled=result.equals("granted")&&allowed;
                dispatch("phone_access_status");
                deviceNotice(deviceRootLabel());
                openPendingDeviceBrowse();
            });
        });}catch(RejectedExecutionException problem){
            if(closed||request!=deviceRootRequest)return;
            deviceRootStatus="denied_or_unavailable";deviceRootDetail=safe(problem);deviceRootEnabled=false;
            dispatch("phone_access_status");deviceNotice(deviceRootLabel());
            openPendingDeviceBrowse();
        }
    }

    private String deviceRootLabel(){
        switch(deviceRootStatus){
            case "checking":return "Checking Device root; the system may ask for a grant.";
            case "absent":return "Device root executable not found. "+deviceRootDetail;
            case "denied_or_unavailable":return "Device root permission was denied or unavailable. "+deviceRootDetail;
            case "granted":return deviceRootEnabled?"Device root enabled for this session. "+deviceRootDetail:"Device root disabled. "+deviceRootDetail;
            default:return deviceRootDetail.isEmpty()?"Device root disabled":"Device root disabled. "+deviceRootDetail;
        }
    }

    private EditText deviceFileField(LinearLayout body,String hint,String value){
        EditText field=new DialogField(this);
        field.setHint(hint);field.setContentDescription(hint);field.setText(value);field.setTextColor(ink);
        body.addView(field,new LinearLayout.LayoutParams(-1,-2));return field;
    }

    private void deviceFiles(){
        if(!phoneStorageAccess||state.optString("phone_access_mode").equals("off")){
            deviceNotice("Device file tools are off in Setup");return;
        }
        boolean limited=state.optString("phone_access_mode").equals("limited");
        String selected=state.optString("phone_uri");
        LinearLayout body=column();body.setPadding(dp(16),dp(8),dp(16),dp(8));body.setBackgroundColor(surface);
        TextView access=label("Checking device storage…",12);access.setTextIsSelectable(true);body.addView(access);
        CheckBox rootMode=new CheckBox(this);rootMode.setText("Use Device root");
        if(deviceRootEnabled&&!limited)body.addView(rootMode);
        String[] labels={"List folder","Read binary and compute SHA-256","Create text file","Write text file","Rename","Copy file","Move to review"};
        TextView operationLabel=label("Operation",12);body.addView(operationLabel);
        ChoicePills operations=new ChoicePills(this);operations.room(choiceRoom());
        for(int i=0;i<labels.length;i++)operations.option(labels[i],Integer.toString(i));
        operations.select("0");body.addView(operations,new LinearLayout.LayoutParams(-1,-2));
        EditText source=deviceFileField(body,"Device path","");
        EditText destination=deviceFileField(body,"Destination path","");
        EditText content=deviceFileField(body,"Text to write","");
        TextView result=label("",14);result.setTextIsSelectable(true);body.addView(result);
        StableScroll scroll=scroller();scroll.addView(body);
        AlertDialog panel=new AlertDialog.Builder(this).setTitle("Device files").setView(scroll)
            .setPositiveButton("Run",null).setNegativeButton("Close",null).create();
        java.util.concurrent.atomic.AtomicReference<android.os.CancellationSignal> active=new java.util.concurrent.atomic.AtomicReference<>();
        panel.setOnDismissListener(d->{android.os.CancellationSignal signal=active.get();if(signal!=null)signal.cancel();});
        ownDialogBack(panel,()->panel.dismiss());
        panel.show();
        workers.execute(()->{
            String note;String prefill="";
            try{note=deviceAccessNote();if(phoneAccessGranted()&&!limited)prefill=DocumentAccess.primary().getPath();}
            catch(Exception problem){note=safe(problem);}
            String text=note,path=prefill;
            runOnUiThread(()->{if(closed||!panel.isShowing())return;access.setText(text);if(source.getText().length()==0)source.setText(path);});
        });
        Button run=panel.getButton(AlertDialog.BUTTON_POSITIVE);
        run.setOnClickListener(v->{
            int operation=operations.selectedIndex();
            CharSequence fromText=source.getText(),toText=destination.getText(),typed=content.getText();
            if(fromText.length()>DocumentAccess.MAX_PATH_CHARS||toText.length()>DocumentAccess.MAX_PATH_CHARS){result.setText("Device path exceeds 4096 characters");return;}
            if(DocumentAccess.pathParts(fromText)>DocumentAccess.MAX_PATH_PARTS||DocumentAccess.pathParts(toText)>DocumentAccess.MAX_PATH_PARTS){result.setText("Device path exceeds 256 components");return;}
            String from=fromText.toString(),to=toText.toString(),text=(operation==2||operation==3)?typed.toString():"";
            boolean privileged=rootMode.isChecked();
            Runnable start=()->{
                android.os.CancellationSignal signal=new android.os.CancellationSignal();
                if(!active.compareAndSet(null,signal))return;
                int token=generation;
                run.setEnabled(false);result.setText("Working…");documentSignals.add(signal);
                workers.execute(()->{
                    String message;
                    try{message=deviceFileOperation(operation,from,to,text,selected,limited,privileged,token,signal);}
                    catch(Exception problem){message=safe(problem);}
                    finally{documentSignals.remove(signal);active.compareAndSet(signal,null);}
                    String output=message;
                    runOnUiThread(()->{if(panel.isShowing()){result.setText(output);run.setEnabled(true);}});
                });
            };
            if(operation==3||operation==6)showNotice(new AlertDialog.Builder(this)
                .setTitle(labels[operation]).setMessage(from).setNegativeButton("Cancel",null)
                .setPositiveButton("Continue",(d,w)->start.run()));
            else start.run();
        });
    }

    private void browseDeviceFiles(){
        if(closed||state==null)return;
        if(!phoneStorageAccess||state.optString("phone_access_mode").equals("off")){
            deviceNotice("Device file tools are off in Setup");return;
        }
        if(!phoneAccessGranted()&&state.optString("phone_uri").isEmpty()){
            pendingDeviceBrowse=true;
            deviceNotice("Open Android all-files Settings and grant access to browse shared storage. The selected folder remains available if broad access is not granted.");
            requestPhoneAccess();return;
        }
        openDeviceBrowser();
    }

    private void openDeviceBrowser(){
        if(closed||state==null)return;
        if(!phoneStorageAccess||state.optString("phone_access_mode").equals("off")){deviceNotice("Device file tools are off in Setup");return;}
        if(deviceBrowser!=null)return;
        if(deviceRootStatus.equals("checking")){pendingDeviceBrowse=true;return;}
        try{DeviceBrowser browser=new DeviceBrowser();deviceBrowser=browser;browser.show(browser.initialPath);}
        catch(Exception problem){deviceBrowser=null;deviceNotice("Device files could not be opened: "+safe(problem));}
    }

    private void openDeviceBrowser(Uri tree,boolean releaseGrant){
        if(closed||state==null)return;
        if(deviceBrowser!=null)deviceBrowser.close();
        try{DeviceBrowser browser=new DeviceBrowser(tree,releaseGrant);deviceBrowser=browser;browser.show(browser.initialPath);}
        catch(Exception problem){if(releaseGrant&&tree!=null)try{getContentResolver().releasePersistableUriPermission(tree,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(Exception ignored){}deviceBrowser=null;deviceNotice("Selected folder could not be browsed: "+safe(problem));}
    }

    private void openPendingDeviceBrowse(){
        if(!pendingDeviceBrowse||deviceRootStatus.equals("checking"))return;
        pendingDeviceBrowse=false;openDeviceBrowser();
    }

    private final class DeviceBrowserItem {
        final String name,documentId,mime,key;
        final boolean directory;
        final long bytes,modified;
        final File file;
        DeviceBrowserItem(String name,boolean directory,long bytes,long modified,String mime,String documentId,File file,String key){
            this.name=name;this.directory=directory;this.bytes=bytes;this.modified=modified;this.mime=mime;
            this.documentId=documentId;this.file=file;this.key=key;
        }
    }

    private final class DeviceBrowser {
        private final int token=generation;
        private final String selected=state.optString("phone_uri");
        private final boolean limited=state.optString("phone_access_mode").equals("limited");
        private boolean rootMode,useTree,providerTree,temporaryTree,releaseTreeGrant;
        private Uri treeUri;
        private File base;
        private final String initialPath;
        private AlertDialog current;
        private TextView locationText,countText;
        private ListView listing;
        private BrowserRows rows;
        private Button attachButton,readButton,openButton;
        private final Set<android.os.CancellationSignal> listingSignals=ConcurrentHashMap.newKeySet();
        private DeviceBrowserItem selectedItem;
        private String currentPath;
        private int loadSerial;
        private boolean replacing;

        DeviceBrowser()throws IOException{this(null,false);}

        DeviceBrowser(Uri pickedTree,boolean releaseGrant)throws IOException{
            rootMode=pickedTree==null&&deviceRootEnabled;
            temporaryTree=pickedTree!=null;releaseTreeGrant=releaseGrant;
            if(pickedTree!=null){
                DocumentAccess.check(pickedTree,phoneStorageAccess,cloudStorageAccess,false);
                if(!android.provider.DocumentsContract.isTreeUri(pickedTree))throw new IOException("Choose a document-provider folder");
                useTree=true;treeUri=pickedTree;providerTree=DocumentAccess.provider(pickedTree);base=null;initialPath="";
            }else if(rootMode){base=null;initialPath="/";}
            else if(!selected.isEmpty()&&(limited||!phoneAccessGranted()||providerFolder(selected))){
                useTree=true;treeUri=Uri.parse(selected);providerTree=DocumentAccess.provider(treeUri);base=null;initialPath="";
            }else if(limited){throw new IOException("Choose a selected device folder before browsing in selected-folder scope");}
            else if(phoneAccessGranted()){base=DocumentAccess.primary();initialPath="";}
            else{throw new IOException("Broad access was not granted and no selected device folder is available");}
        }

        void show(String path){
            if(closed||token!=generation)return;
            currentPath=path;selectedItem=null;
            if(current==null||!current.isShowing())createDialog();
            locationText.setText(location(path));countText.setText("Loading complete folder listing…");
            Button up=current.getButton(AlertDialog.BUTTON_NEGATIVE);boolean canGoUp=parent(path)!=null;up.setEnabled(canGoUp);up.setAlpha(canGoUp?1f:.45f);
            rows.reset(true);listing.setOnItemClickListener((parent,view,position,id)->rowTapped(position));updateActions();
            load(path,++loadSerial,current,listing,rows);
        }

        private void createDialog(){
            LinearLayout body=column();body.setPadding(dp(14),dp(6),dp(14),dp(8));body.setBackgroundColor(surface);
            LinearLayout tools=new LinearLayout(Activity.this);tools.setOrientation(LinearLayout.HORIZONTAL);
            Button locations=browserButton("Locations",false);locations.setOnClickListener(v->showLocations());
            Button providers=browserButton("Browse providers",false);providers.setOnClickListener(v->startProviderPicker());
            tools.addView(locations,new LinearLayout.LayoutParams(0,-2,1));tools.addView(providers,new LinearLayout.LayoutParams(0,-2,1));body.addView(tools);
            locationText=label("",12);locationText.setTextColor(ink);locationText.setTextIsSelectable(true);locationText.setPadding(dp(4),dp(8),dp(4),dp(4));body.addView(locationText);
            countText=label("",12);countText.setTextColor(muted);countText.setPadding(dp(4),0,dp(4),dp(4));body.addView(countText);
            listing=new ListView(Activity.this);listing.setBackgroundColor(surface);listing.setCacheColorHint(surface);listing.setClipToPadding(false);listing.setPadding(0,dp(2),0,dp(2));
            rows=new BrowserRows();listing.setAdapter(rows);listing.setDivider(new android.graphics.drawable.ColorDrawable(border));listing.setDividerHeight(dp(1));
            body.addView(listing,new LinearLayout.LayoutParams(-1,dp(352)));
            LinearLayout actions=new LinearLayout(Activity.this);actions.setOrientation(LinearLayout.HORIZONTAL);actions.setPadding(0,dp(4),0,0);
            attachButton=browserButton("Attach selected",true);attachButton.setOnClickListener(v->attachSelected());
            readButton=browserButton("Read device text",true);readButton.setOnClickListener(v->readSelectedText());
            openButton=browserButton("Open",true);openButton.setOnClickListener(v->openSelected());
            actions.addView(attachButton,new LinearLayout.LayoutParams(0,-2,1));actions.addView(readButton,new LinearLayout.LayoutParams(0,-2,1));actions.addView(openButton,new LinearLayout.LayoutParams(0,-2,1));body.addView(actions);
            TextView title=label(rootMode?"Device files · system":"Device files",20);title.setTextColor(ink);title.setTypeface(proseFont,Typeface.BOLD);title.setBackgroundColor(surface);title.setPadding(dp(20),dp(14),dp(20),dp(12));
            AlertDialog popup=new AlertDialog.Builder(Activity.this).setCustomTitle(title)
                .setView(body).setNegativeButton("Up",null).setPositiveButton("Close",null).create();
            current=popup;
            popup.setOnDismissListener(d->{if(current==popup){current=null;if(!replacing){for(android.os.CancellationSignal signal:listingSignals)signal.cancel();finish();}}});
            ownDialogBack(popup,()->{if(deviceBrowser!=null)deviceBrowser.close();else popup.dismiss();});
            popup.show();
            styleBrowserPopup(popup);
            popup.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->{String up=parent(currentPath);if(up!=null)show(up);});
            popup.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->popup.dismiss());
        }

        private void styleBrowserPopup(AlertDialog popup){
            android.view.Window window=popup.getWindow();
            if(window!=null){
                android.graphics.drawable.GradientDrawable background=new android.graphics.drawable.GradientDrawable();
                background.setColor(surface);background.setCornerRadius(dp(18));background.setStroke(dp(1),border);
                window.setBackgroundDrawable(background);
            }
            int panelId=getResources().getIdentifier("buttonPanel","id","android");
            View buttonPanel=panelId==0?null:popup.findViewById(panelId);if(buttonPanel!=null)buttonPanel.setBackgroundColor(surface);
            for(int id:new int[]{AlertDialog.BUTTON_NEGATIVE,AlertDialog.BUTTON_POSITIVE}){
                Button button=popup.getButton(id);if(button!=null){button.setTextColor(accent);button.setAllCaps(false);button.setTypeface(proseFont,Typeface.BOLD);button.setMinHeight(dp(48));}
            }
        }

        private Button browserButton(String text,boolean action){
            Button button=new Button(Activity.this);button.setText(text);button.setAllCaps(false);button.setTextSize(12*textScale);button.setTypeface(proseFont,Typeface.BOLD);
            button.setTextColor(action?accent:ink);button.setMinHeight(dp(48));button.setPadding(dp(3),dp(4),dp(3),dp(4));
            button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(action?card:surface));return button;
        }

        private void finish(){
            if(deviceBrowser!=this)return;
            deviceBrowser=null;
            if(releaseTreeGrant&&treeUri!=null)try{getContentResolver().releasePersistableUriPermission(treeUri,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(Exception ignored){}
            if(!closed&&lastRenderedUi!=null)try{render(lastRenderedUi);}catch(Exception problem){deviceNotice("Storage menu could not be refreshed: "+safe(problem));}
        }

        void close(){if(current!=null)current.dismiss();else finish();}

        private String location(String path){
            if(rootMode)return path;
            if(useTree){String prefix=temporaryTree?(providerTree?"Provider · "+treeUri.getAuthority():"Android folder · "+treeUri.getAuthority()):"Selected device folder";return path.isEmpty()?prefix:prefix+" / "+path;}
            String root=base.getAbsolutePath();return path.isEmpty()?root:new File(base,path).getAbsolutePath();
        }

        private String parent(String path){
            if(rootMode){if(path.equals("/"))return null;int split=path.lastIndexOf('/');return split<=0?"/":path.substring(0,split);}
            if(path.isEmpty())return null;int split=path.lastIndexOf('/');return split<0?"":path.substring(0,split);
        }

        private String child(String path,String name){if(rootMode)return path.equals("/")?"/"+name:path+"/"+name;return path.isEmpty()?name:path+"/"+name;}

        private JSONArray list(String path,android.os.CancellationSignal signal)throws Exception{
            if(rootMode){
                deviceActive(token,signal,false,true);File su=DocumentAccess.findSu();
                if(su==null){deviceRootLost("absent");throw new IOException("Device root executable not found");}
                DocumentAccess.Root root=new DocumentAccess.Root(su,deadlines,signal);
                try{root.verify();JSONArray result=root.list(DocumentAccess.absolute(path),()->deviceActive(token,signal,false,true));deviceActive(token,signal,false,true);return result;}
                catch(Exception problem){if(!signal.isCanceled())deviceRootLost("denied_or_unavailable");throw problem;}
            }
            if(useTree){
                DocumentAccess.Check check=()->{deviceActive(token,signal,false,false);DocumentAccess.check(treeUri,phoneStorageAccess,cloudStorageAccess,false);};check.run();
                DocumentAccess.Tree tree=new DocumentAccess.Tree(getContentResolver(),treeUri,false,signal,check,providerTree);
                JSONArray result=tree.browserList(tree.browserResolve(path));check.run();return result;
            }
            DocumentAccess.Check check=()->deviceActive(token,signal,true,false);check.run();
            File folder=path.isEmpty()?base:DocumentAccess.within(base,path);
            JSONArray result=DocumentAccess.browserList(folder,check);check.run();return result;
        }

        private ArrayList<DeviceBrowserItem> parse(JSONArray source,String path){
            ArrayList<DeviceBrowserItem> entries=new ArrayList<>(source.length());
            for(int i=0;i<source.length();i++){
                JSONObject row=source.optJSONObject(i);if(row==null)continue;
                String name=row.optString("name");if(name.isEmpty()||name.equals(".")||name.equals(".."))continue;
                String documentId=row.optString("document_id");if(documentId.isEmpty())documentId=null;
                boolean directory=row.optBoolean("directory");File file=null;
                if(documentId==null){try{file=rootMode?DocumentAccess.absolute(child(path,name)):new File(base,child(path,name));}catch(Exception ignored){}}
                String mime=row.optString("mime","application/octet-stream");
                String key=documentId==null?(file==null?location(child(path,name)):file.getAbsolutePath()):treeUri.toString()+"/"+documentId;
                entries.add(new DeviceBrowserItem(name,directory,row.optLong("bytes",0),row.optLong("modified",0),mime,documentId,file,key));
            }
            Collections.sort(entries,(left,right)->{
                if(left.directory!=right.directory)return left.directory?-1:1;
                int byName=String.CASE_INSENSITIVE_ORDER.compare(left.name,right.name);
                return byName!=0?byName:left.name.compareTo(right.name);
            });
            return entries;
        }

        private void load(String path,int serial,AlertDialog popup,ListView target,BrowserRows adapter){
            android.os.CancellationSignal signal=new android.os.CancellationSignal();listingSignals.add(signal);documentSignals.add(signal);
            try{workers.execute(()->{
                ArrayList<DeviceBrowserItem> entries=null;String failure="";
                try{entries=parse(list(path,signal),path);}catch(Exception problem){failure=safe(problem);}
                finally{listingSignals.remove(signal);documentSignals.remove(signal);}
                final ArrayList<DeviceBrowserItem> result=entries;final String error=failure;
                runOnUiThread(()->{
                    if(closed||token!=generation||serial!=loadSerial||!popup.isShowing())return;
                    if(!error.isEmpty()){countText.setText("Folder could not be read");adapter.setMessage("Unable to browse this folder: "+error);return;}
                    countText.setText(result.size()+(result.size()==1?" item":" items"));
                    if(result.isEmpty()){adapter.setMessage("This folder is empty");return;}
                    adapter.reset(false);appendBatch(result,0,serial,popup,target,adapter);
                });
            });}catch(RejectedExecutionException problem){
                listingSignals.remove(signal);documentSignals.remove(signal);countText.setText("Folder could not be read");adapter.setMessage("Unable to browse this folder: "+safe(problem));
            }
        }

        private void appendBatch(ArrayList<DeviceBrowserItem> entries,int start,int serial,AlertDialog popup,ListView target,BrowserRows adapter){
            if(closed||token!=generation||serial!=loadSerial||!popup.isShowing())return;
            int end=Math.min(entries.size(),start+72);adapter.append(entries.subList(start,end));
            if(end<entries.size())target.postDelayed(()->appendBatch(entries,end,serial,popup,target,adapter),12);
        }

        private void rowTapped(int position){
            if(rows==null||position<0||position>=rows.entries.size())return;
            DeviceBrowserItem item=rows.entries.get(position);
            if(item.directory){show(child(currentPath,item.name));return;}
            selectedItem=item;rows.notifyDataSetChanged();updateActions();
        }

        private void updateActions(){
            boolean selected=selectedItem!=null&&!selectedItem.directory;
            if(attachButton!=null)attachButton.setEnabled(selected);
            if(readButton!=null)readButton.setEnabled(selected);
            if(openButton!=null)openButton.setEnabled(selected);
        }

        private void attachSelected(){if(selectedItem!=null)dispatch("phone_file");}

        private void readSelectedText(){
            if(selectedItem==null)return;
            if(providerTree){previewSelectedText(this,selectedItem);return;}
            String path=child(currentPath,selectedItem.name);
            boolean insidePhoneReaderScope=useTree||(!rootMode&&!temporaryTree&&base!=null&&base.equals(DocumentAccess.primary()));
            if(insidePhoneReaderScope){
                if(current!=null)current.dismiss();
                dispatch("phone_reader");
                View field=fields.get("path");if(field instanceof EditText)((EditText)field).setText(path);
                dispatch("manual_tool");return;
            }
            previewSelectedText(this,selectedItem);
        }

        private void openSelected(){if(selectedItem!=null)openBrowserItem(this,selectedItem);}

        private void showLocations(){
            final ArrayList<File> volumes=new ArrayList<>();final ArrayList<String> labels=new ArrayList<>();
            if(phoneAccessGranted())try{
                for(File volume:DocumentAccess.volumes(Activity.this)){
                    volumes.add(volume);labels.add(volume.equals(DocumentAccess.primary())?"Device storage · "+volume.getAbsolutePath():"External storage · "+volume.getAbsolutePath());
                }
            }catch(Exception problem){deviceNotice("Storage locations could not be listed: "+safe(problem));}
            String[] choices=labels.toArray(new String[0]);
            showNotice(new AlertDialog.Builder(Activity.this).setTitle("Storage locations")
                .setItems(choices,(dialog,which)->{if(which>=0&&which<volumes.size()){Uri priorTree=treeUri;boolean release=releaseTreeGrant;rootMode=false;useTree=false;temporaryTree=false;providerTree=false;releaseTreeGrant=false;treeUri=null;if(release&&priorTree!=null)try{getContentResolver().releasePersistableUriPermission(priorTree,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(Exception ignored){}base=volumes.get(which);show("");}})
                .setNeutralButton("Choose folder…",(dialog,which)->startFolderPicker())
                .setPositiveButton("Browse providers…",(dialog,which)->startProviderPicker())
                .setNegativeButton("Close",null));
        }

        private void startProviderPicker(){
            if(current!=null)current.dismiss();pendingDeviceProviderPicker=true;
            try{
                Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                startActivityForResult(intent,50);
            }catch(Exception problem){pendingDeviceProviderPicker=false;deviceNotice("Document providers could not be opened: "+safe(problem));}
        }

        private void startFolderPicker(){
            if(current!=null)current.dismiss();pendingBrowserTreePicker=true;
            try{
                Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                startActivityForResult(intent,51);
            }catch(Exception problem){pendingBrowserTreePicker=false;deviceNotice("Android file locations could not be opened: "+safe(problem));}
        }

        Uri entryUri(DeviceBrowserItem item)throws Exception{
            if(item.documentId!=null)return android.provider.DocumentsContract.buildDocumentUriUsingTree(treeUri,item.documentId);
            if(item.file==null)throw new IOException("The selected file path is unavailable");
            return externalStorageDocumentUri(item.file);
        }

        private final class BrowserRows extends BaseAdapter {
            final ArrayList<DeviceBrowserItem> entries=new ArrayList<>();
            boolean loading=true;String message="Loading folder contents…";
            void reset(boolean showLoading){entries.clear();loading=showLoading;message=showLoading?"Loading folder contents…":"";notifyDataSetChanged();}
            void setMessage(String value){entries.clear();loading=false;message=value;notifyDataSetChanged();}
            void append(List<DeviceBrowserItem> values){entries.addAll(values);notifyDataSetChanged();}
            @Override public int getCount(){return entries.isEmpty()?1:entries.size();}
            @Override public Object getItem(int position){return position>=0&&position<entries.size()?entries.get(position):message;}
            @Override public long getItemId(int position){return position;}
            @Override public View getView(int position,View convertView,android.view.ViewGroup parent){
                if(entries.isEmpty()){
                    TextView text=convertView instanceof TextView?(TextView)convertView:label("",14);
                    text.setText(message.isEmpty()?(loading?"Loading folder contents…":"This folder is empty"):message);text.setTextColor(ink);text.setTextSize(14*textScale);
                    text.setTypeface(proseFont);text.setGravity(Gravity.CENTER_VERTICAL);text.setPadding(dp(14),dp(8),dp(14),dp(8));text.setMinHeight(dp(64));text.setBackgroundColor(surface);return text;
                }
                DeviceBrowserItem item=entries.get(position);
                LinearLayout row=convertView instanceof LinearLayout?(LinearLayout)convertView:new LinearLayout(Activity.this);
                row.removeAllViews();row.setOrientation(LinearLayout.HORIZONTAL);row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(dp(10),dp(7),dp(10),dp(7));row.setMinimumHeight(dp(74));
                android.graphics.drawable.GradientDrawable background=new android.graphics.drawable.GradientDrawable();
                background.setCornerRadius(dp(10));background.setColor(selectedItem!=null&&selectedItem.key.equals(item.key)?blend(surface,accent,.18f):surface);row.setBackground(background);
                android.widget.ImageView icon=new android.widget.ImageView(Activity.this);icon.setScaleType(android.widget.ImageView.ScaleType.CENTER_CROP);icon.setContentDescription(item.directory?"Folder":"File");
                LinearLayout.LayoutParams iconParams=new LinearLayout.LayoutParams(dp(52),dp(52));iconParams.setMargins(0,0,dp(12),0);row.addView(icon,iconParams);setEntryIcon(icon,item);
                LinearLayout texts=new LinearLayout(Activity.this);texts.setOrientation(LinearLayout.VERTICAL);texts.setGravity(Gravity.CENTER_VERTICAL);
                row.addView(texts,new LinearLayout.LayoutParams(0,-2,1));
                TextView name=label(item.name,14);name.setTextColor(ink);name.setTypeface(proseFont,Typeface.BOLD);name.setSingleLine(true);name.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);texts.addView(name,new LinearLayout.LayoutParams(-1,-2));
                TextView details=label((item.directory?"Folder":formatSize(item.bytes))+" · "+formatModified(item.modified),11);details.setTextColor(muted);details.setSingleLine(true);details.setEllipsize(android.text.TextUtils.TruncateAt.END);texts.addView(details,new LinearLayout.LayoutParams(-1,-2));
                row.setContentDescription((item.directory?"Folder, ":"File, ")+item.name+", "+(selectedItem!=null&&selectedItem.key.equals(item.key)?"selected":"not selected"));row.setSelected(selectedItem!=null&&selectedItem.key.equals(item.key));return row;
            }

            private void setEntryIcon(android.widget.ImageView view,DeviceBrowserItem item){
                if(item.directory){view.setImageDrawable(new BrowserGlyph(0,accent));return;}
                String lower=item.name.toLowerCase(java.util.Locale.ROOT);
                boolean image=item.mime.startsWith("image/")||lower.endsWith(".jpg")||lower.endsWith(".jpeg")||lower.endsWith(".png")||lower.endsWith(".webp")||lower.endsWith(".heic")||lower.endsWith(".heif");
                view.setImageDrawable(new BrowserGlyph(image?2:1,muted));
                if(image)requestThumbnail(DeviceBrowser.this,item,view);
            }
        }
    }

    private final class BrowserGlyph extends android.graphics.drawable.Drawable {
        private final int kind,color;
        private final android.graphics.Paint paint=new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
        private final android.graphics.Path path=new android.graphics.Path();
        private int alpha=255;
        BrowserGlyph(int kind,int color){this.kind=kind;this.color=color;}
        @Override public void draw(android.graphics.Canvas canvas){
            android.graphics.Rect bounds=getBounds();if(bounds.width()<=0||bounds.height()<=0)return;
            int save=canvas.save();canvas.translate(bounds.left,bounds.top);canvas.scale(bounds.width()/64f,bounds.height()/64f);
            paint.setAlpha(alpha);paint.setStyle(android.graphics.Paint.Style.FILL);
            paint.setColor(blend(surface,color,.12f));canvas.drawRoundRect(4,4,60,60,13,13,paint);
            if(kind==0){
                paint.setColor(color);path.reset();path.moveTo(9,17);path.lineTo(26,17);path.lineTo(31,22);path.lineTo(55,22);path.quadTo(58,22,58,26);path.lineTo(58,49);path.quadTo(58,53,54,53);path.lineTo(10,53);path.quadTo(6,53,6,49);path.lineTo(6,21);path.quadTo(6,17,9,17);path.close();canvas.drawPath(path,paint);
                paint.setColor(blend(color,Color.WHITE,.17f));canvas.drawRoundRect(8,28,56,49,5,5,paint);
            }else if(kind==2){
                paint.setColor(blend(color,Color.WHITE,.68f));canvas.drawRoundRect(13,9,51,55,5,5,paint);
                paint.setColor(blend(color,Color.WHITE,.24f));path.reset();path.moveTo(38,9);path.lineTo(51,22);path.lineTo(38,22);path.close();canvas.drawPath(path,paint);
                paint.setColor(color);canvas.drawCircle(24,28,3,paint);path.reset();path.moveTo(16,47);path.lineTo(26,36);path.lineTo(32,42);path.lineTo(40,32);path.lineTo(49,43);path.lineTo(49,49);path.lineTo(16,49);path.close();canvas.drawPath(path,paint);
            }else{
                paint.setColor(blend(surface,color,.18f));path.reset();path.moveTo(17,8);path.lineTo(39,8);path.lineTo(50,19);path.lineTo(50,55);path.quadTo(50,57,47,57);path.lineTo(17,57);path.quadTo(14,57,14,54);path.lineTo(14,11);path.quadTo(14,8,17,8);path.close();canvas.drawPath(path,paint);
                paint.setColor(color);path.reset();path.moveTo(38,9);path.lineTo(50,21);path.lineTo(40,21);path.quadTo(38,21,38,19);path.close();canvas.drawPath(path,paint);
                paint.setStrokeWidth(2.4f);paint.setStrokeCap(android.graphics.Paint.Cap.ROUND);canvas.drawLine(22,31,42,31,paint);canvas.drawLine(22,39,42,39,paint);canvas.drawLine(22,47,37,47,paint);
            }
            canvas.restoreToCount(save);
        }
        @Override public void setAlpha(int value){alpha=Math.max(0,Math.min(255,value));invalidateSelf();}
        @Override public void setColorFilter(android.graphics.ColorFilter filter){paint.setColorFilter(filter);invalidateSelf();}
        @Override public int getOpacity(){return android.graphics.PixelFormat.TRANSLUCENT;}
    }

    private int blend(int base,int over,float amount){
        float inverse=1f-amount;
        return Color.rgb(Math.round(Color.red(base)*inverse+Color.red(over)*amount),
            Math.round(Color.green(base)*inverse+Color.green(over)*amount),
            Math.round(Color.blue(base)*inverse+Color.blue(over)*amount));
    }

    private String formatSize(long bytes){
        if(bytes<1024)return bytes+" B";
        if(bytes<1024*1024)return String.format(java.util.Locale.getDefault(),"%.0f KB",bytes/1024.0);
        if(bytes<1024L*1024L*1024L)return String.format(java.util.Locale.getDefault(),"%.1f MB",bytes/(1024.0*1024.0));
        return String.format(java.util.Locale.getDefault(),"%.1f GB",bytes/(1024.0*1024.0*1024.0));
    }

    private String formatModified(long seconds){
        if(seconds<=0)return "Date unavailable";
        return java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM,java.text.DateFormat.SHORT)
            .format(new Date(seconds>100000000000L?seconds:seconds*1000L));
    }

    private void requestThumbnail(DeviceBrowser browser,DeviceBrowserItem item,android.widget.ImageView target){
        String key=item.key;
        target.setTag(key);
        android.graphics.Bitmap cached=deviceThumbnailCache.get(key);
        if(cached!=null){target.setImageBitmap(cached);target.clearColorFilter();return;}
        if(!deviceThumbnailPending.add(key))return;
        try{workers.execute(()->{
            android.graphics.Bitmap bitmap=null;
            try{
                android.graphics.BitmapFactory.Options bounds=new android.graphics.BitmapFactory.Options();bounds.inJustDecodeBounds=true;
                try(InputStream input=thumbnailInput(browser,item)){android.graphics.BitmapFactory.decodeStream(input,null,bounds);}
                if(bounds.outWidth>0&&bounds.outHeight>0){
                    int sample=1;int side=Math.max(bounds.outWidth,bounds.outHeight);
                    while(side/sample>240)sample*=2;
                    android.graphics.BitmapFactory.Options options=new android.graphics.BitmapFactory.Options();options.inSampleSize=sample;options.inPreferredConfig=android.graphics.Bitmap.Config.RGB_565;
                    try(InputStream input=thumbnailInput(browser,item)){bitmap=android.graphics.BitmapFactory.decodeStream(input,null,options);}
                }
            }catch(Exception ignored){}finally{deviceThumbnailPending.remove(key);}
            if(bitmap!=null)deviceThumbnailCache.put(key,bitmap);
            final android.graphics.Bitmap result=bitmap;
            runOnUiThread(()->{if(!closed&&result!=null&&key.equals(target.getTag())){target.setImageBitmap(result);target.clearColorFilter();}});
        });}catch(RejectedExecutionException unavailable){deviceThumbnailPending.remove(key);}
    }

    private InputStream thumbnailInput(DeviceBrowser browser,DeviceBrowserItem item)throws Exception{
        if(item.documentId!=null){
            Uri uri=android.provider.DocumentsContract.buildDocumentUriUsingTree(browser.treeUri,item.documentId);
            selectedDocumentAccess(uri);
            android.os.ParcelFileDescriptor descriptor=getContentResolver().openFileDescriptor(uri,"r");
            if(descriptor==null)throw new IOException("Image thumbnail could not be opened");
            return new android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor);
        }
        if(item.file==null)throw new IOException("Image thumbnail path is unavailable");
        deviceActive(browser.token,null,true,false);
        return DocumentAccess.regularInput(item.file);
    }

    private void previewSelectedText(DeviceBrowser browser,DeviceBrowserItem item){
        TextView content=label("Loading text…",14);content.setTextColor(ink);content.setTextIsSelectable(true);content.setPadding(dp(16),dp(12),dp(16),dp(12));
        StableScroll scroll=scroller();scroll.setBackgroundColor(surface);scroll.addView(content,new ScrollView.LayoutParams(-1,-2));
        AlertDialog preview=new AlertDialog.Builder(this).setTitle(item.name).setView(scroll).setPositiveButton("Close",null).create();ownDialogBack(preview,()->preview.dismiss());preview.show();
        try{workers.execute(()->{
            String result;
            try{
                Uri uri=browser.entryUri(item);selectedDocumentAccess(uri);
                byte[] bytes;try(InputStream input=getContentResolver().openInputStream(uri)){if(input==null)throw new IOException("Selected text file could not be opened");bytes=read(input,Integer.MAX_VALUE);}
                result=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
                if(result.indexOf('\0')>=0)throw new IOException("Choose a UTF-8 text document without NUL bytes");
            }catch(Exception problem){result="Unable to read device text: "+safe(problem);}
            final String shown=result;runOnUiThread(()->{if(preview.isShowing())content.setText(shown);});
        });}catch(RejectedExecutionException unavailable){content.setText("Unable to read device text: "+safe(unavailable));}
    }

    private Uri externalStorageDocumentUri(File file)throws Exception{
        String path=file.getAbsolutePath();
        for(File volume:DocumentAccess.volumes(this)){
            String root=volume.getAbsolutePath();
            if(!DocumentAccess.contains(volume,file))continue;
            String relative=path.equals(root)?"":path.substring(root.length());
            while(relative.startsWith(File.separator))relative=relative.substring(1);
            String volumeId=volume.equals(DocumentAccess.primary())?"primary":volume.getName();
            String documentId=volumeId+":"+relative.replace(File.separatorChar,'/');
            return android.provider.DocumentsContract.buildDocumentUri("com.android.externalstorage.documents",documentId);
        }
        throw new IOException("The selected path is outside Android shared storage");
    }

    private void openBrowserItem(DeviceBrowser browser,DeviceBrowserItem item){
        try{
            Uri uri=browser.entryUri(item);selectedDocumentAccess(uri);
            String mime=item.mime;
            if(mime==null||mime.isEmpty()||mime.equals("application/octet-stream")){String actual=getContentResolver().getType(uri);if(actual!=null&&!actual.isEmpty())mime=actual;}
            if(mime==null||mime.isEmpty())mime="*/*";
            Intent view=new Intent(Intent.ACTION_VIEW).setDataAndType(uri,mime).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(view,"Open file"));
        }catch(Exception problem){deviceNotice("This file could not be opened: "+safe(problem));}
    }

    private static final class AttachmentImage {
        final byte[] bytes;final String mime;
        AttachmentImage(byte[] bytes,String mime){this.bytes=bytes;this.mime=mime;}
    }

    private byte[] imageBytesForAttachment(byte[] source,String mime)throws IOException{
        boolean png=source.length>=8&&source[0]==(byte)137&&source[1]==80&&source[2]==78&&source[3]==71;
        boolean jpeg=source.length>=2&&source[0]==(byte)255&&source[1]==(byte)216;
        boolean image=(mime!=null&&mime.startsWith("image/"))||png||jpeg;
        if(!image)return source;
        android.graphics.BitmapFactory.Options bounds=new android.graphics.BitmapFactory.Options();bounds.inJustDecodeBounds=true;
        android.graphics.BitmapFactory.decodeByteArray(source,0,source.length,bounds);
        long pixels=(long)bounds.outWidth*bounds.outHeight;
        if(bounds.outWidth<=0||bounds.outHeight<=0)throw new IOException("The selected image could not be decoded by Android");
        if(png||jpeg)return source;
        int sample=1;
        while(bounds.outWidth/sample>4096||bounds.outHeight/sample>4096||(long)(bounds.outWidth/sample)*(bounds.outHeight/sample)>12_000_000L)sample*=2;
        android.graphics.BitmapFactory.Options options=new android.graphics.BitmapFactory.Options();options.inSampleSize=sample;options.inPreferredConfig=android.graphics.Bitmap.Config.RGB_565;
        android.graphics.Bitmap bitmap=android.graphics.BitmapFactory.decodeByteArray(source,0,source.length,options);
        if(bitmap==null)throw new IOException("Android could not decode this image type");
        byte[] last=null;
        try{
            for(int scale=0;scale<5;scale++){
                for(int quality:new int[]{88,82,76,70,64}){
                    ByteArrayOutputStream output=new ByteArrayOutputStream();
                    if(!bitmap.compress(android.graphics.Bitmap.CompressFormat.JPEG,quality,output))throw new IOException("Selected image could not be encoded as JPEG");
                    last=output.toByteArray();
                    if(last.length<=2*1024*1024)return last;
                }
                int width=Math.max(1,(int)(bitmap.getWidth()*.78f)),height=Math.max(1,(int)(bitmap.getHeight()*.78f));
                android.graphics.Bitmap smaller=android.graphics.Bitmap.createScaledBitmap(bitmap,width,height,true);
                if(smaller!=bitmap)bitmap.recycle();bitmap=smaller;
            }
        }finally{bitmap.recycle();}
        if(last!=null)return last;
        throw new IOException("Selected image could not be encoded as JPEG");
    }

    private String attachmentContent(byte[] bytes,String name,String mime,String workspace) throws Exception {
        boolean pdf=bytes.length>=5 && bytes[0]=='%' && bytes[1]=='P' && bytes[2]=='D' && bytes[3]=='F' && bytes[4]=='-';
        boolean archive=bytes.length>=4 && bytes[0]=='P' && bytes[1]=='K' && (bytes[2]==3||bytes[2]==5);
        if(!pdf && !archive && bytes.length<=1024*1024){
            try{
                String text=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
                if(text.chars().noneMatch(c->Character.isISOControl(c)&&!Character.isWhitespace(c)))return text;
            }catch(CharacterCodingException binary){/* Preserve the original bytes below. */}
        }
        int dot=name.lastIndexOf('.');
        String suffix=dot>=0?name.substring(dot):".bin";
        if(!suffix.matches("\\.[A-Za-z0-9]{1,12}"))suffix=".bin";
        File file=File.createTempFile("rllm-attachment-",suffix,new File(workspace));
        try{
            try(FileOutputStream output=new FileOutputStream(file)){output.write(bytes);}
            String pageText="";
            if(pdf && android.os.Build.VERSION.SDK_INT>=35){
                try{pageText=pdfPageText(file);}catch(IOException|RuntimeException unsupported){/* The Rust preview also handles PDF streams. */}
            }
            return (String)Core.call(new JSONObject().put("op","attachment_preview").put("root",workspace)
                .put("stored",file.getName()).put("name",name).put("page_text",pageText));
        }catch(Exception failure){file.delete();throw failure;}
    }
    @android.annotation.TargetApi(35)
    private static String pdfPageText(File file) throws IOException {
        StringBuilder text=new StringBuilder();
        try(android.os.ParcelFileDescriptor fd=android.os.ParcelFileDescriptor.open(file,android.os.ParcelFileDescriptor.MODE_READ_ONLY);
                android.graphics.pdf.PdfRenderer reader=new android.graphics.pdf.PdfRenderer(fd)){
            for(int i=0;i<Math.min(reader.getPageCount(),64) && text.length()<16384;i++){
                try(android.graphics.pdf.PdfRenderer.Page page=reader.openPage(i)){
                    for(android.graphics.pdf.content.PdfPageTextContent item:page.getTextContents()){
                        String part=item.getText();
                        if(!part.isEmpty())text.append(part,0,Math.min(part.length(),16384-text.length())).append('\n');
                        if(text.length()>=16384)break;
                    }
                }
            }
        }
        return text.toString();
    }
    private void readPickedAttachment(Uri uri,String ticket,int token,int limit,boolean releaseGrant){
        final String workspace=root();
        try{workers.execute(()->{
            try{
                selectedDocumentAccess(uri);
                byte[] bytes=pickedDocumentBytes(uri,limit,token);
                String name="Selected file",mime=getContentResolver().getType(uri);
                try(android.database.Cursor cursor=getContentResolver().query(uri,new String[]{android.provider.OpenableColumns.DISPLAY_NAME},null,null,null)){
                    if(cursor!=null&&cursor.moveToFirst()){String value=cursor.getString(0);if(value!=null&&!value.isEmpty())name=value;}
                }
                if(name.length()>128)name=name.substring(0,128);
                String contentType=mime==null?"application/octet-stream":mime;
                AttachmentImage image=null;
                boolean png=bytes.length>=8&&bytes[0]==(byte)137&&bytes[1]==80&&bytes[2]==78&&bytes[3]==71;
                boolean jpeg=bytes.length>=2&&bytes[0]==(byte)255&&bytes[1]==(byte)216;
                if(png||jpeg||contentType.startsWith("image/")){
                    byte[] prepared=imageBytesForAttachment(bytes,contentType);
                    boolean preparedPng=prepared.length>=8&&prepared[0]==(byte)137&&prepared[1]==80&&prepared[2]==78&&prepared[3]==71;
                    image=new AttachmentImage(prepared,preparedPng?"image/png":"image/jpeg");
                }
                final String selectedName=name;
                final AttachmentImage selectedImage=image;
                if(selectedImage!=null){
                    JSONObject result=new JSONObject().put("document_ticket",ticket).put("name",selectedName).put("mime",selectedImage.mime)
                        .put("bytes",selectedImage.bytes.length).put("data",Base64.encodeToString(selectedImage.bytes,Base64.NO_WRAP));
                    deliverPickedDocument(token,()->{documentTicket="";dispatch("image_result",result);});
                }else{
                    String text=attachmentContent(bytes,selectedName,contentType,workspace);
                    JSONObject result=new JSONObject().put("document_ticket",ticket).put("content",text);
                    deliverPickedDocument(token,()->{documentTicket="";dispatch("document_result",result);});
                }
            }catch(Exception problem){failPickedAttachment(ticket,token,problem);}
            finally{if(releaseGrant)try{getContentResolver().releasePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(Exception ignored){}}
        });}catch(RejectedExecutionException unavailable){failPickedAttachment(ticket,token,unavailable);}
    }

    private void failPickedAttachment(String ticket,int token,Exception failure){
        deliverPickedDocument(token,()->{
            documentTicket="";
            try{dispatch("document_failure",new JSONObject().put("document_ticket",ticket).put("error",safe(failure)));}
            catch(Exception problem){Toast.makeText(this,safe(failure),Toast.LENGTH_LONG).show();}
        });
    }

    private static byte[] deviceWriteBytes(String content)throws IOException {
        if(content.indexOf('\0')>=0)throw new IOException("Device text file must be UTF-8 without NUL bytes");
        byte[] bytes=content.getBytes(StandardCharsets.UTF_8);
        return bytes;
    }

    private String deviceFileOperation(int operation,String from,String to,String content,String selected,
        boolean limited,boolean privileged,int token,android.os.CancellationSignal signal)throws Exception {
        DocumentAccess.prepareHolding(this);
        DocumentAccess.boundPath(from);
        if(!to.isEmpty())DocumentAccess.boundPath(to);
        deviceActive(token,signal,false,privileged);
        if(privileged){
            File su=DocumentAccess.findSu();
            if(su==null){deviceRootLost("absent");throw new IOException("Device root executable not found");}
            DocumentAccess.Root root=new DocumentAccess.Root(su,deadlines,signal);
            try{root.verify();}catch(Exception problem){if(!signal.isCanceled())deviceRootLost("denied_or_unavailable");throw problem;}
            return devicePathOperation(operation,from,to,content,null,root,()->deviceActive(token,signal,false,true));
        }
        if(phoneAccessGranted()){
            File folder=limited?DocumentAccess.directTree(this,selected):null;
            if(!limited||folder!=null)return devicePathOperation(operation,from,to,content,folder,null,
                ()->deviceActive(token,signal,true,false));
        }
        Uri uri=Uri.parse(selected);
        DocumentAccess.Check check=()->{deviceActive(token,signal,false,false);documentSourceAccess(uri);};
        check.run();
        return deviceTreeOperation(new DocumentAccess.Tree(getContentResolver(),uri,operation>=2,signal,check),
            operation,from,to,content,check);
    }

    private void deviceRootLost(String status){
        int request=deviceRootRequest;
        runOnUiThread(()->{
            if(closed||request!=deviceRootRequest||!deviceRootStatus.equals("granted"))return;
            deviceRootEnabled=false;deviceRootStatus=status;deviceRootDetail="The root grant was lost or the su request failed during this operation.";dispatch("phone_access_status");
        });
    }

    private String deviceAccessNote(){
        StringBuilder text=new StringBuilder();
        text.append(phoneAccessGranted()?"All-files access is granted.":"All-files access is not granted. Selected-folder access remains available.");
        text.append('\n').append(deviceRootLabel());
        try{
            text.append("\nShared storage:");
            for(File volume:DocumentAccess.volumes(this))text.append('\n').append(volume.getPath());
        }catch(IOException problem){text.append('\n').append(safe(problem));}
        return text.toString();
    }

    private File devicePath(String path,File folder,DocumentAccess.Root root)throws Exception {
        if(root!=null){
            File requested=DocumentAccess.absolute(path);
            if(DocumentAccess.sharedVolume(this,requested)!=null)throw new IOException("Choose shared device access for this path");
            File resolved=root.resolve(requested);
            if(DocumentAccess.sharedVolume(this,resolved)!=null)throw new IOException("Choose shared device access for this path");
            return resolved;
        }
        if(folder!=null)return DocumentAccess.within(folder,path);
        return DocumentAccess.sharedFile(this,path);
    }

    private JSONObject deviceFingerprint(File file,DocumentAccess.Root root,DocumentAccess.Check check)throws Exception {
        if(root!=null)return root.fingerprint(file,check);
        try(InputStream input=DocumentAccess.regularInput(file)){return DocumentAccess.fingerprint(input,check);}
    }

    private String devicePathOperation(int operation,String from,String to,String content,File folder,
        DocumentAccess.Root root,DocumentAccess.Check check)throws Exception {
        check.run();
        File file=devicePath(from,folder,root);
        if(operation==0)return (root==null?DocumentAccess.list(file,check,5000):root.list(file,check)).toString(2);
        if(operation==1)return deviceFingerprint(file,root,check).toString(2);
        File volume=root==null?DocumentAccess.sharedVolume(this,file):null;
        if(from.isEmpty()||file.getParentFile()==null||file.equals(volume)||file.equals(folder))
            throw new IOException("Choose a file or subfolder");
        if(operation==2||operation==3){
            byte[] bytes=deviceWriteBytes(content);
            InputStream input=new ByteArrayInputStream(bytes);
            if(root!=null)root.write(file,input,operation==2);
            else if(operation==2)DocumentAccess.create(file,input,check);
            else DocumentAccess.replace(file,input,check);
            JSONObject verified=deviceFingerprint(file,root,check);
            verifyFingerprint(DocumentAccess.fingerprint(new ByteArrayInputStream(bytes),check),verified);
            return verified.toString(2);
        }
        File destination;
        if(operation==6){
            File base=root!=null?file.getParentFile():folder==null?volume:folder;
            File review=new File(base,"review");
            if(DocumentAccess.contains(review,file))throw new IOException("Device path is already in review");
            if(root!=null)root.reviewFolder(review);
            else DocumentAccess.ensureReviewDirectory(review);
            check.run();
            return describeRelocation("Moved to review at",claimReview(review,file,root,check));
        }else{
            if(to.isEmpty())throw new IOException("Enter a destination path");
            destination=devicePath(to,folder,root);
        }
        check.run();
        if(operation==5){
            JSONObject original=deviceFingerprint(file,root,check);
            JSONObject verified;
            try{
                if(root!=null)root.copy(file,destination);
                else try(InputStream input=DocumentAccess.regularInput(file)){DocumentAccess.create(destination,input,check);}
                verified=deviceFingerprint(destination,root,check);
                verifyFingerprint(original,verified);
            }catch(Exception problem){throw retainedCopy(destination,problem);}
            return "Copied to "+destination+"\n"+verified.toString(2);
        }
        if(DocumentAccess.contains(file,destination))throw new IOException("Choose a destination outside the source");
        DocumentAccess.Relocation relocation=root!=null?root.move(file,destination):DocumentAccess.moveExclusive(file,destination,check);
        return describeRelocation("Moved to",relocation);
    }
    private DocumentAccess.Relocation claimReview(File review,File file,DocumentAccess.Root root,DocumentAccess.Check check)throws Exception {
        long stamp=System.currentTimeMillis();
        IOException collision=null;
        for(int counter=0;counter<1000;counter++){
            String leaf=DocumentAccess.reviewLeaf(file.getName(),stamp,counter);
            if(leaf.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>DocumentAccess.MAX_NAME_BYTES)
                throw new IOException("Device review name exceeds 255 bytes");
            File destination=new File(review,leaf);
            try{return root!=null?root.move(file,destination):DocumentAccess.moveExclusive(file,destination,check);}
            catch(IOException problem){
                String message=problem.getMessage();
                if(message==null||!message.startsWith("Device destination already exists"))throw problem;
                collision=problem;
            }
        }
        throw collision==null?new IOException("Device review destination already exists"):collision;
    }
    private String describeRelocation(String action,DocumentAccess.Relocation relocation){
        if("copied across volumes".equals(relocation.kind))
            return "Copied across volumes to "+relocation.placed+"; original kept at "+relocation.retained;
        if("moved by copy".equals(relocation.kind))
            return action+" "+relocation.placed+" by a verified copy because this volume does not support a single no-replace rename";
        if("moved by directory claim".equals(relocation.kind))
            return action+" "+relocation.placed+" by claiming the directory and moving each entry. This is not a single rename";
        if("moved by link".equals(relocation.kind))
            return action+" "+relocation.placed+" by a confirmed link because this volume does not support a single no-replace rename";
        if("moved by rename".equals(relocation.kind))
            return action+" "+relocation.placed+" by a single no-replace rename";
        return action+" "+relocation.placed;
    }

    private IOException retainedCopy(File destination,Exception problem){
        String message=problem.getMessage()==null?"Device copy could not finish":problem.getMessage();
        if(message.contains("may remain")||message.contains("no longer at")||message.contains("may be incomplete")
            ||message.startsWith("Device destination already exists")||message.startsWith("Device path is a symbolic link")
            ||message.startsWith("Device path is not a regular file")||message.startsWith("Device file exceeds")
            ||message.startsWith("Device root permission was denied"))
            return problem instanceof IOException?(IOException)problem:new IOException(message,problem);
        return new IOException(message+" An incomplete destination may remain at "+destination+".",problem);
    }

    private void verifyFingerprint(JSONObject expected,JSONObject actual)throws Exception {
        if(expected.getLong("bytes")!=actual.getLong("bytes")||!expected.getString("sha256").equals(actual.getString("sha256")))
            throw new IOException("Device file readback differs from the requested bytes");
    }

    private String deviceTreeOperation(DocumentAccess.Tree tree,int operation,String from,String to,String content,
        DocumentAccess.Check check)throws Exception {
        String name=new File(from).getName();
        int cut=from.lastIndexOf('/');
        String parentPath=cut<0?"":from.substring(0,cut);
        if(operation==0)return tree.list(tree.resolve(from)).toString(2);
        if(from.isEmpty()||from.startsWith("/")||from.endsWith("/"))throw new IOException("Enter a path inside the selected device folder");
        String parent=tree.resolve(parentPath);
        String id=operation==2?tree.create(parent,name,"text/plain"):tree.resolve(from);
        if(operation==1)try(InputStream input=tree.input(id)){return DocumentAccess.fingerprint(input,check).toString(2);}
        if(operation==2||operation==3){
            byte[] data=deviceWriteBytes(content);
            if(operation==2)tree.writeFresh(id,new ByteArrayInputStream(data));
            else tree.write(id,new ByteArrayInputStream(data));
            String placed=tree.resolve(from);
            try(InputStream input=tree.input(placed)){
                JSONObject actual=DocumentAccess.fingerprint(input,check);
                verifyFingerprint(DocumentAccess.fingerprint(new ByteArrayInputStream(data),check),actual);
                return actual.toString(2);
            }
        }
        if(operation==4){
            if(to.isEmpty()||to.startsWith("/")||to.endsWith("/"))throw new IOException("Enter a destination inside the selected device folder");
            int split=to.lastIndexOf('/');
            if(split<0){tree.rename(id,parent,to);return "Moved to "+to+" by copying into the selected folder and removing the original after verification";}
            return "Moved to "+to+" "+tree.move(id,parent,name,tree.resolve(to.substring(0,split)),to.substring(split+1));
        }
        if(operation==5){
            if(to.isEmpty()||to.startsWith("/")||to.endsWith("/"))throw new IOException("Enter a destination inside the selected device folder");
            int split=to.lastIndexOf('/');
            String targetFolder=tree.resolve(split<0?"":to.substring(0,split));
            JSONObject original;
            try(InputStream input=tree.input(id)){original=DocumentAccess.fingerprint(input,check);}
            String target=tree.create(targetFolder,to.substring(split+1),"application/octet-stream");
            try(InputStream input=tree.input(id)){tree.writeFresh(target,input);}
            try(InputStream input=tree.input(target)){
                JSONObject actual=DocumentAccess.fingerprint(input,check);
                verifyFingerprint(original,actual);
                return "Copied to "+to+"\n"+actual.toString(2);
            }
        }
        return "Moved to review/"+tree.review(id,parent,name);
    }
    private void appObservationActive(int token)throws IOException{if(token!=generation||closed)throw new IOException("App observation cancelled");}
    private String appOwnerFor(JSONObject current){
        if(current==null||!current.optBoolean("apps_enabled",true)||!current.optBoolean("busy"))return "";
        JSONObject expected=current.optJSONObject("apps_expected");if(expected==null)return "";
        String selected=expected.optString("package"),operation=expected.optString("operation");
        if(!selected.isEmpty()){
            if(!selected.equals(current.optString("apps_selected")))return "";
            JSONArray excluded=current.optJSONArray("apps_excluded");if(excluded!=null)for(int n=0;n<excluded.length();n++)if(selected.equals(excluded.optString(n)))return "";
        }
        if(operation.equals("usage")&&!current.optBoolean("apps_usage_enabled"))return "";
        return expected.optString("ticket");
    }
    private void appObservationOwner(JSONObject command,int token)throws IOException{
        appObservationActive(token);String ticket=command.optString("ticket");if(ticket.isEmpty()||!ticket.equals(appOwner))throw new IOException("App observation no longer selected");
    }
    private void usageAccess()throws IOException{
        if(android.os.Build.VERSION.SDK_INT<35)throw new IOException("Selected-app usage requires Android 15 or later; package metadata remains available");
        android.app.AppOpsManager ops=(android.app.AppOpsManager)getSystemService(APP_OPS_SERVICE);
        if(ops==null)throw new IOException("Android usage access status unavailable");
        int mode=ops.unsafeCheckOpNoThrow(android.app.AppOpsManager.OPSTR_GET_USAGE_STATS,android.os.Process.myUid(),getPackageName());
        if(mode!=android.app.AppOpsManager.MODE_ALLOWED&&(mode!=android.app.AppOpsManager.MODE_DEFAULT||checkSelfPermission("android.permission.PACKAGE_USAGE_STATS")!=android.content.pm.PackageManager.PERMISSION_GRANTED))throw new IOException("Android usage access is not granted; open Android usage settings");
        android.os.UserManager user=(android.os.UserManager)getSystemService(USER_SERVICE);
        if(user==null||!user.isUserUnlocked())throw new IOException("Usage history unavailable while Android user storage is locked");
    }
    private void usageActive(JSONObject command,int token)throws Exception{appObservationOwner(command,token);usageAccess();appObservationOwner(command,token);}
    private JSONObject appBinding(JSONObject command)throws JSONException{
        JSONObject result=new JSONObject().put("ticket",command.getString("ticket")).put("package",command.getString("package")).put("operation",command.getString("operation"));
        if(command.optString("operation").equals("usage"))result.put("begin_ms",command.getString("begin_ms")).put("end_ms",command.getString("end_ms"));return result;
    }
    private static String appLabel(String value){
        StringBuilder out=new StringBuilder();int bytes=0;for(int offset=0;offset<value.length();){int cp=value.codePointAt(offset);String piece=new String(Character.toChars(cp));int size=piece.getBytes(StandardCharsets.UTF_8).length;if(bytes+size>253){out.append("…");break;}out.append(piece);bytes+=size;offset+=Character.charCount(cp);}return out.toString();
    }
    private JSONObject appObservation(JSONObject command,int token)throws Exception{
        appObservationActive(token);String operation=command.getString("operation"),selected=command.getString("package");android.content.pm.PackageManager pm=getPackageManager();
        if(operation.equals("catalog")){
            if(!selected.isEmpty())throw new IOException("Unexpected catalog package");
            java.util.List<android.content.pm.ApplicationInfo> apps=pm.getInstalledApplications(0);if(apps.size()>1024)throw new IOException("App catalog exceeds1024 packages; no partial catalog accepted");JSONArray entries=new JSONArray();
            for(android.content.pm.ApplicationInfo app:apps){appObservationActive(token);entries.put(new JSONObject().put("package",app.packageName).put("label",appLabel(String.valueOf(pm.getApplicationLabel(app)))).put("system",(app.flags&android.content.pm.ApplicationInfo.FLAG_SYSTEM)!=0));}
            appObservationActive(token);return new JSONObject().put("entries",entries);
        }
        if(!operation.equals("details")||!selected.matches("[A-Za-z0-9_.]{1,255}"))throw new IOException("Invalid selected package");
        android.content.pm.PackageInfo info=pm.getPackageInfo(selected,android.content.pm.PackageManager.GET_PERMISSIONS);appObservationActive(token);
        if(!selected.equals(info.packageName)||info.applicationInfo==null)throw new IOException("Package identity unavailable");
        String[] names=info.requestedPermissions;int[] flags=info.requestedPermissionsFlags;if(names!=null&&names.length>512)throw new IOException("Package exceeds512 requested permissions; no partial observation accepted");
        JSONArray permissions=new JSONArray();if(names!=null)for(int index=0;index<names.length;index++){appObservationActive(token);Object granted=flags!=null&&flags.length==names.length?Boolean.valueOf((flags[index]&android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0):JSONObject.NULL;permissions.put(new JSONObject().put("name",names[index]).put("granted",granted));}
        long code=packageVersionCode(info);
        return new JSONObject().put("package",info.packageName).put("version",info.versionName==null?"":info.versionName).put("version_code",Long.toString(code)).put("uid",info.applicationInfo.uid).put("system",(info.applicationInfo.flags&android.content.pm.ApplicationInfo.FLAG_SYSTEM)!=0).put("observed_ms",Long.toString(System.currentTimeMillis())).put("permissions",permissions);
    }
    private static long packageVersionCode(android.content.pm.PackageInfo info){
        if(android.os.Build.VERSION.SDK_INT>=28)return info.getLongVersionCode();
        return packageVersionCodeBeforeLong(info);
    }
    @SuppressWarnings("deprecation")
    private static long packageVersionCodeBeforeLong(android.content.pm.PackageInfo info){return Integer.toUnsignedLong(info.versionCode);}
    private JSONObject inputs(){JSONObject out=new JSONObject();try{if(draft!=null)out.put("draft",draft.getText().toString());for(Map.Entry<String,View> e:fields.entrySet()){View v=e.getValue();if(v instanceof ChoicePills)out.put(e.getKey(),((ChoicePills)v).selected());else if(v instanceof android.widget.Spinner){Object item=((android.widget.Spinner)v).getSelectedItem();JSONArray choices=(JSONArray)v.getTag();int selected=((android.widget.Spinner)v).getSelectedItemPosition();if(selected>=0&&selected<choices.length())out.put(e.getKey(),choices.getJSONObject(selected).getString("value"));}else if(v instanceof CheckBox)out.put(e.getKey(),((CheckBox)v).isChecked());else if(v instanceof EditText)out.put(e.getKey(),((EditText)v).getText().toString());}}catch(JSONException ignored){throw new IllegalStateException(ignored);}return out;}
    private volatile String mcpPauseOwner="";
    private JSONObject eventInputs()throws Exception{return ratePaused||uiStale?new JSONObject():inputs();}
    private void dispatch(String action){dispatch(action,new JSONObject());}
    private void dispatch(String action,JSONObject extra){if(closed||(state==null&&!action.equals("resume")))return;if(action.equals("settings")||action.equals("config"))try{extra.put("release_update_status",selfUpdate.status());}catch(JSONException ignored){}boolean queueingSteer=action.equals("send")&&state!=null&&(state.optBoolean("busy")||!state.isNull("task_run"));if(action.equals("send")&&!queueingSteer){if(sendDispatchInFlight)return;sendDispatchInFlight=true;}JSONObject plannedEffect=null;boolean stateCommitted=false,effectStarted=false;
        try{JSONObject in=eventInputs();if(action.equals("send")||action.equals("retry")||action.equals("regenerate")||extra.optString("purpose").startsWith("service_request:"))in.put("offset_minutes",java.util.TimeZone.getDefault().getOffset(System.currentTimeMillis())/60000);if(action.equals("apps_usage_day")||action.equals("apps_usage_week"))in.put("usage_now_ms",Long.toString(System.currentTimeMillis()));android.app.ActivityManager.MemoryInfo memory=new android.app.ActivityManager.MemoryInfo();((android.app.ActivityManager)getSystemService(ACTIVITY_SERVICE)).getMemoryInfo(memory);in.put("device",new JSONObject().put("memory_bytes",memory.totalMem).put("heap_bytes",Runtime.getRuntime().maxMemory()).put("cores",Runtime.getRuntime().availableProcessors()).put("abi",android.os.Build.SUPPORTED_ABIS[0]).put("application_id",getPackageName()).put("microphone_granted",checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)==android.content.pm.PackageManager.PERMISSION_GRANTED).put("all_files_access",phoneAccessGranted()).put("device_root_status",deviceRootStatus).put("device_root_enabled",deviceRootEnabled));in.put("phone_access_granted",phoneAccessGranted());in.put("gateway_status",Gateway.status);if(action.equals("gateway_edit")){byte[] entropy=new byte[32];new java.security.SecureRandom().nextBytes(entropy);in.put("generated_token",Base64.encodeToString(entropy,Base64.NO_WRAP));}if(action.equals("cancel")&&!rateTicket.isEmpty()&&rateTicket.equals(state.optString("model_expected")))in.put("elapsed_ms",android.os.SystemClock.elapsedRealtime()-rateStarted);Iterator<String> keys=extra.keys();while(keys.hasNext()){String k=keys.next();in.put(k,extra.get(k));}
            JSONObject request=new JSONObject().put("op","event").put("defer_policy_commit",true).put("action",action).put("state",state==null?JSONObject.NULL:state).put("inputs",in).put("root",root());
            JSONObject result=(JSONObject)Core.call(request);JSONObject next=result.getJSONObject("state");plannedEffect=result.optJSONObject("effect");long plannedAt=android.os.SystemClock.elapsedRealtime();
            boolean progress=action.equals("model_progress")||action.equals("rate_tick")||action.equals("mcp_client_server_progress");if(!progress)save(next);state=next;if(!next.optString("dialog").equals("phone_pairing"))pairingReply.close();media.context(next.optString("approval_root_identity")+"/"+next.optString("active"));media.state(next);storageAccess();appOwner=appOwnerFor(next);stateCommitted=true;if(stateText(next,"model_expected").isEmpty())sendDispatchInFlight=false;
            if((action.equals("send")||action.equals("document_result")) && !ratePaused && !uiStale && draft!=null && in.has("draft")){
                String captured=in.optString("draft"),accepted=stateText(next,"draft");
                if(draft.getText().toString().equals(captured) && !accepted.equals(captured)){
                    android.view.inputmethod.BaseInputConnection.removeComposingSpans(draft.getText());
                    draft.setText(accepted);draft.setSelection(accepted.length());
                    if(action.equals("send") && draft.hasFocus())((android.view.inputmethod.InputMethodManager)getSystemService(INPUT_METHOD_SERVICE)).restartInput(draft);
                }
            }
            String activeModelTicket=stateText(next,"model_expected");if(!activeModelTicket.isEmpty()&&!activeModelTicket.equals(sendWatchdogTicket))armSendWatchdog(next);else if(activeModelTicket.isEmpty())cancelSendWatchdog();if(!progress)Core.call(new JSONObject().put("op","harness_policy_commit").put("state",next));if(plannedEffect!=null&&!plannedEffect.optString("web_session").isEmpty())plannedEffect.put("transport_deadline_ms",pageDeadline.begin(plannedEffect.getString("web_session"),plannedEffect.getString("web_ticket"),plannedEffect.optString("web_parent_ticket"),plannedAt));JSONObject voiceUi=result.getJSONObject("ui").optJSONObject("voice_status");VoiceSession.reconcile(this,next,voiceUi==null?"Voice conversation active":voiceUi.optString("label"));if(!ratePaused){if(uiStale){render(result.getJSONObject("ui"));uiStale=false;}else if(progress){if(action.equals("rate_tick"))renderRate(result.getJSONObject("ui"));else if(action.equals("mcp_client_server_progress"))renderMcpProgress(result.getJSONObject("ui"));else renderProgress(result.getJSONObject("ui"));}else if(!(ratePaused&&(action.startsWith("media_input_")||action.startsWith("voice_")||action.startsWith("oauth_")||in.optString("purpose").startsWith("oauth_token:"))))render(result.getJSONObject("ui"));}
            turnSettled(next,action,extra,plannedEffect);
            JSONObject effect=plannedEffect;if(effect!=null){effect(effect);effectStarted=true;}
            // A conversation asked for by a reply notification is opened as soon as the app
            // is idle, so a tap that arrived while a turn was still running is not lost.
            openRequestedConversation();
            if(action.equals("resume"))PackageInstall.deliver(this);
            if(action.equals("resume") || action.equals("toggle_auto_updates"))
                selfUpdate.update(state.optBoolean("auto_updates"),action.equals("resume"));
        }catch(Throwable e){if(!effectStarted&&plannedEffect!=null){if(plannedEffect.optString("kind").equals("tool")){
                try{Core.call(new JSONObject(plannedEffect.toString()).put("op","local_tool_cancel").put("root",root()));}catch(Exception ignored){}
                if(stateCommitted&&!closed)try{dispatch("failure",localResult(plannedEffect,new JSONObject()).put("error","Local operation could not finish starting: "+safe(e)));}catch(Exception ignored){}
            }if(!plannedEffect.optString("capture_token").isEmpty())try{Core.call(new JSONObject().put("op","capture_document_cancel").put("ticket",plannedEffect.getString("capture_token")));}catch(Exception ignored){}boolean opening=abortMcpOpening(plannedEffect,stateCommitted);if(opening&&stateCommitted&&!closed)try{dispatch("failure",new JSONObject().put("purpose",plannedEffect.optString("purpose")).put("error",safe(e)));}catch(Exception ignored){}if(!closed&&plannedEffect.optString("purpose").equals("web_tool")&&(stateCommitted||!plannedEffect.optString("web_parent_ticket").isEmpty()))try{dispatch("failure",new JSONObject().put("purpose","web_tool").put("web_ticket",stateCommitted?plannedEffect.optString("web_ticket"):plannedEffect.optString("web_parent_ticket")).put("error","Web operation could not finish starting: "+safe(e)).put("sent",true));}catch(Exception ignored){}}
            // A model turn that could not start, or whose own result the core refused, is over.
            // The process promotion is released here, or the app would keep reporting work
            // that no longer runs.
            boolean terminalModel=(action.equals("network_result")||action.equals("failure"))&&extra.optString("purpose").equals("model");String terminalTicket=extra.optString("model_ticket");if(terminalModel&&!terminalTicket.isEmpty()&&terminalTicket.equals(turnTicket)){sendDispatchInFlight=false;cancelSendWatchdog();}
            if(turnActive&&((!effectStarted&&plannedEffect!=null&&plannedEffect.optString("kind").equals("network")&&plannedEffect.optString("purpose").equals("model"))||(terminalModel&&terminalTicket.equals(turnTicket)))){turnActive=false;finishTurn();}
            if(action.equals("send")&&!queueingSteer&&!stateCommitted){sendDispatchInFlight=false;cancelSendWatchdog();}if(ratePaused){String voiceOwner=state==null?"":state.optString("voice_consent");media.pause();VoiceSession.release(this);if(!action.equals("voice_session_stop")&&!voiceOwner.isEmpty())voiceSessionStopped(voiceOwner);Toast.makeText(this,"Operation not completed: "+safe(e),Toast.LENGTH_LONG).show();}else if(!quiet)showNotice(new AlertDialog.Builder(this).setTitle("Operation not completed").setMessage(safe(e)).setPositiveButton("Close",null));}
    }
    private boolean abortMcpOpening(JSONObject effect,boolean committed){
        boolean mcpEffect=effect.optString("kind").equals("network")&&effect.optString("purpose").startsWith("mcp_client_");JSONArray aborted=effect.optJSONArray("mcp_abort_cleanup");effect.remove("mcp_abort_cleanup");if(!committed&&aborted!=null&&!closed)queueMcpCleanup(aborted,android.os.SystemClock.elapsedRealtime()+2000);
        JSONArray attached=effect.optJSONArray("mcp_cleanup");effect.remove("mcp_cleanup");if(attached!=null&&!closed)queueMcpCleanup(attached,android.os.SystemClock.elapsedRealtime()+2000);
        JSONObject context=effect.optJSONObject("mcp_control");if(context==null||(!context.has("admission_token")&&!context.has("resume_token")))return mcpEffect;
        try{JSONArray cleanup=(JSONArray)Core.call(new JSONObject().put("op","stream_open_cleanup").put("context",context));if(!closed)queueMcpCleanup(cleanup,android.os.SystemClock.elapsedRealtime()+2000);}catch(Exception ignored){}return true;
    }
    private TextView label(String text,int size){TextView v=new TextView(this);v.setText(text);v.setTextSize(size*textScale);v.setTypeface(proseFont);v.setTextColor(ink);v.setPadding(dp(8),dp(3),dp(8),dp(3));return v;}
    private LinearLayout column(){LinearLayout v=new LinearLayout(this);v.setOrientation(LinearLayout.VERTICAL);return v;}
    private StableScroll scroller(){return new StableScroll(this);}
    private LinearLayout row(){LinearLayout v=new LinearLayout(this);v.setOrientation(LinearLayout.HORIZONTAL);v.setGravity(Gravity.CENTER_VERTICAL);return v;}
    private Button button(String text,Runnable action){Button b=new Button(this);b.setFilterTouchesWhenObscured(true);b.setText(text);b.setTextSize(12*textScale);b.setTypeface(proseFont);b.setAllCaps(false);b.setTextColor(accent);b.setMinHeight(dp(48));b.setPadding(dp(8),0,dp(8),0);b.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf((accent&0x00ffffff)|0x33000000),framed(card,10),null));b.setOnClickListener(v->action.run());return b;}
    /** One pill face for every converted submenu. The corner radius is half the 48dp control. */
    private android.graphics.drawable.Drawable submenuPillFace(){return new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf((accent&0x00ffffff)|0x33000000),framed(card,24),null);}
    /** A selector pill. The chosen one is filled with the accent and carries the surface ink. */
    private android.graphics.drawable.Drawable choicePillFace(boolean selected){int ripple=((selected?surface:accent)&0x00ffffff)|0x33000000;return new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(ripple),framed(selected?accent:card,20),null);}
    /** Width of one line of text in the body face, used to size a pill to its label. */
    private float measureText(String text,int size){android.graphics.Paint paint=new android.graphics.Paint();paint.setTypeface(proseFont);paint.setTextSize(android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP,size*textScale,getResources().getDisplayMetrics()));return paint.measureText(text);}
    /** Room a selector has before its pills wrap to the next row. */
    private int choiceRoom(){int screen=getResources().getDisplayMetrics().widthPixels;return Math.max(dp(200),screen-dp(120));}
    /** A form selector drawn as pill buttons, one per option. The chosen option is the filled pill. */
    private final class ChoicePills extends LinearLayout {
        private final ArrayList<String> labels=new ArrayList<>(),values=new ArrayList<>();
        private final ArrayList<Button> pills=new ArrayList<>();
        private String value="";
        private int room;
        private ChoiceListener listener;
        ChoicePills(android.content.Context context){super(context);setOrientation(LinearLayout.VERTICAL);setBaselineAligned(false);}
        void on(ChoiceListener picked){listener=picked;}
        /** Sets the width the pills wrap to and lays them out again. */
        void room(int width){if(width<=0||width==room)return;room=width;wrap();}
        void option(String label,String option){labels.add(label);values.add(option);wrap();}
        void select(String chosen){value=chosen==null?"":chosen;apply();}
        String selected(){return value;}
        int selectedIndex(){for(int i=0;i<values.size();i++)if(values.get(i).equals(value))return i;return 0;}
        private void pick(String option){value=option;apply();if(listener!=null)listener.picked(option);}
        /** Lays the pills out in rows that fit the room. */
        private void wrap(){
            removeAllViews();pills.clear();
            LinearLayout line=null;int used=0;
            for(int i=0;i<values.size();i++){
                int wide=Math.min(room,Math.max(dp(56),(int)Math.ceil(measureText(labels.get(i),14)+dp(36))));
                if(line==null||used+wide>room){line=row();used=0;addView(line,new LinearLayout.LayoutParams(-1,-2));}
                Button pill=pill(labels.get(i),values.get(i));
                line.addView(pill,new LinearLayout.LayoutParams(wide,LinearLayout.LayoutParams.WRAP_CONTENT));
                used+=wide+dp(8);
            }
            apply();
        }
        /** Marks the chosen pill. A value that names no option falls back to the first one. */
        private void apply(){
            int chosen=-1;
            for(int i=0;i<values.size();i++)if(values.get(i).equals(value)){chosen=i;break;}
            if(chosen<0&&!values.isEmpty()){chosen=0;value=values.get(0);}
            for(int i=0;i<pills.size();i++){boolean on=i==chosen;Button pill=pills.get(i);pill.setBackground(choicePillFace(on));pill.setTextColor(on?surface:accent);pill.setSelected(on);}
        }
        private Button pill(String label,String option){
            Button pill=new Button(Activity.this);
            pill.setFilterTouchesWhenObscured(true);
            pill.setText(label);pill.setAllCaps(false);pill.setTypeface(proseFont);pill.setTextSize(14*textScale);
            pill.setGravity(Gravity.CENTER);pill.setSingleLine(false);pill.setMaxLines(3);pill.setEllipsize(null);pill.setStateListAnimator(null);
            pill.setMinWidth(0);pill.setMinimumWidth(0);pill.setMinHeight(dp(40));pill.setMinimumHeight(dp(40));
            pill.setPadding(dp(14),0,dp(14),0);
            pill.setContentDescription(label);pill.setTooltipText(label);
            pill.setOnClickListener(v->pick(option));
            pills.add(pill);
            return pill;
        }
    }
    /** A pill selector reports the option the user chose. */
    private interface ChoiceListener{void picked(String value);}
    private boolean submenuPills(JSONObject model){String presentation=model.optString("presentation");if(presentation.equals("pills"))return true;String title=model.optString("title");boolean mainDropdown=title.equals("Connection")||title.equals("Main agent");return presentation.equals("list")&&!mainDropdown;}
    private void stretch(LinearLayout parent,View child){parent.addView(child,new LinearLayout.LayoutParams(0,dp(48),1));}
    private void showPage(LinearLayout main,ArrayList<String> labels,ArrayList<String> events,String page,int offset,int pageSize,int lines,boolean busy){
        int last=labels.isEmpty()?0:((labels.size()-1)/pageSize)*pageSize;
        int start=Math.max(0,Math.min(last,(offset/pageSize)*pageSize));
        pageOffsets.put(page,start);
        main.removeAllViews();main.setBackgroundColor(surface);
        if(labels.isEmpty()){TextView empty=label(page.equals("chat")?"No messages yet":"No items on this page",14);empty.setGravity(Gravity.CENTER);main.addView(empty,new LinearLayout.LayoutParams(-1,0,1));}
        for(int i=start;i<Math.min(start+pageSize,labels.size());i++){
            final int index=i;String full=labels.get(i);
            TextView item=label(full,14);item.setMaxLines(lines);item.setEllipsize(android.text.TextUtils.TruncateAt.END);
            item.setGravity(Gravity.CENTER_VERTICAL);item.setPadding(dp(12),dp(4),dp(12),dp(4));
            item.setContentDescription(full);item.setClickable(true);item.setFocusable(true);
            item.setBackground(panel((i%2==0)?card:surface,12));
            item.setTooltipText(full);item.setEnabled(!busy||page.equals("chat")||Arrays.asList("configuration","configuration_export","export_review").contains(events.get(index)));item.setAlpha(item.isEnabled()?1f:.45f);
            item.setOnClickListener(v->{if(page.equals("chat"))dispatch("branch:"+index);else if(events.get(index).equals("conversation_export"))export();else dispatch(events.get(index));});
            if(page.equals("chat"))item.setOnLongClickListener(v->{((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(android.content.ClipData.newPlainText("Message",full));Toast.makeText(this,"Message copied",Toast.LENGTH_SHORT).show();return true;});
            main.addView(item,new LinearLayout.LayoutParams(-1,0,1));
        }
        LinearLayout pager=row();ImageButton previous=icon("arrow_left","Previous",()->showPage(main,labels,events,page,start-pageSize,pageSize,lines,busy));
        previous.setEnabled(start>0);pager.addView(previous,new LinearLayout.LayoutParams(dp(48),dp(48)));
        TextView counter=label(labels.isEmpty()?"0/0":((start/pageSize)+1)+"/"+((labels.size()+pageSize-1)/pageSize),10);
        counter.setContentDescription(labels.isEmpty()?"No pages":"Page "+((start/pageSize)+1)+" of "+((labels.size()+pageSize-1)/pageSize));counter.setPadding(0,0,0,0);counter.setSingleLine(true);counter.setEllipsize(android.text.TextUtils.TruncateAt.END);
        counter.setGravity(Gravity.CENTER);pager.addView(counter,new LinearLayout.LayoutParams(0,dp(48),1));
        ImageButton next=icon("arrow_right","Next",()->showPage(main,labels,events,page,start+pageSize,pageSize,lines,busy));
        next.setEnabled(start+pageSize<labels.size());pager.addView(next,new LinearLayout.LayoutParams(dp(48),dp(48)));main.addView(pager);
    }
    private void showRows(LinearLayout main,JSONArray entries,JSONObject policy,String page,boolean busy)throws JSONException {
        StableScroll scroll=scroller();scroll.setFillViewport(false);scroll.setClipToPadding(false);
        LinearLayout content=column();int horizontal=Math.max(0,Math.min(24,policy.optInt("horizontal_padding",12))),vertical=Math.max(0,Math.min(12,policy.optInt("vertical_padding",4))),gap=Math.max(0,Math.min(8,policy.optInt("gap",2))),minimum=Math.max(48,Math.min(96,policy.optInt("minimum_height",48)));
        content.setPadding(dp(4),dp(4),dp(4),dp(4));scroll.addView(content,new ScrollView.LayoutParams(-1,-2));
        if(entries!=null)for(int i=0;i<entries.length();i++){
            JSONObject entry=entries.getJSONObject(i);String event=entry.getString("event"),title=entry.getString("label");
            Button control=button(title,()->dispatch(event));control.setTextSize(14*textScale);control.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);control.setSingleLine(false);control.setEllipsize(null);control.setMinHeight(dp(minimum));control.setMinimumHeight(dp(minimum));control.setPadding(dp(horizontal),dp(vertical),dp(horizontal),dp(vertical));control.setContentDescription(title);control.setEnabled(!busy||Arrays.asList("configuration","configuration_export","export_review").contains(event));control.setAlpha(control.isEnabled()?1f:.45f);
            LinearLayout.LayoutParams bounds=new LinearLayout.LayoutParams(-1,-2);bounds.bottomMargin=dp(gap);content.addView(control,bounds);
        }
        main.addView(scroll,new LinearLayout.LayoutParams(-1,-1));scroll.setTag("row-scroll");int saved=rowScroll.containsKey(page)?rowScroll.get(page):0;
        if(saved>0)scroll.pin(saved);
        scroll.setOnScrollChangeListener((view,x,y,oldX,oldY)->{if(!scroll.pinning())rowScroll.put(page,y);});
    }
    private ImageButton icon(String resource,String description,Runnable action){
        ImageButton button=new ImageButton(this);button.setFilterTouchesWhenObscured(true);button.setContentDescription(description);button.setTooltipText(description);button.setImageResource(getResources().getIdentifier(resource,"drawable",getPackageName()));button.setImageTintList(android.content.res.ColorStateList.valueOf(accent));button.setBackground(panel(Color.TRANSPARENT,24));button.setScaleType(ImageView.ScaleType.CENTER_INSIDE);button.setPadding(dp(12),dp(12),dp(12),dp(12));button.setMinimumWidth(dp(48));button.setMinimumHeight(dp(48));button.setOnClickListener(v->action.run());return button;
    }
    private int lineHeight(int size){TextView probe=new TextView(this);probe.setText("Ag 中文 ا");probe.setTextSize(size*textScale);probe.setTypeface(proseFont);probe.measure(View.MeasureSpec.makeMeasureSpec(0,View.MeasureSpec.UNSPECIFIED),View.MeasureSpec.makeMeasureSpec(0,View.MeasureSpec.UNSPECIFIED));return (int)Math.ceil(probe.getMeasuredHeight()/getResources().getDisplayMetrics().density);}
    private JSONObject layout(JSONObject ui)throws Exception{
        android.content.res.Configuration configuration=getResources().getConfiguration();
        TextView probe=new TextView(this);probe.setTextSize(12);int tab=(int)Math.ceil(probe.getPaint().measureText("Workspace")/getResources().getDisplayMetrics().density)+16;
        return (JSONObject)Core.call(new JSONObject().put("op","layout").put("width",viewportWidth>0?viewportWidth:Math.max(160,configuration.screenWidthDp-16)).put("height",viewportHeight>0?viewportHeight:Math.max(160,configuration.screenHeightDp-80)).put("small_line",lineHeight(10)).put("body_line",lineHeight(14)).put("composer_line",lineHeight(16)).put("title_line",lineHeight(16)).put("tab_width",tab).put("chat",ui.optString("page").equals("chat")));
    }
    private void queueViewport(){
        if(currentRoot==null||closed)return;View decor=getWindow().getDecorView();if(viewportUpdate!=null)decor.removeCallbacks(viewportUpdate);
        viewportUpdate=()->{
            if(currentRoot==null||closed)return;
            float density=getResources().getDisplayMetrics().density;
            int width=Math.round((currentRoot.getWidth()-currentRoot.getPaddingLeft()-currentRoot.getPaddingRight())/density),height=Math.round((currentRoot.getHeight()-currentRoot.getPaddingTop()-currentRoot.getPaddingBottom())/density);
            if(width<=0||height<=0)return;
            // An open dialog keeps its scroll and focus. A one-pixel width flicker from the IME must not rebuild the form. A real rotation still rebuilds, and the new scroll view pins the offset.
            if(dialog!=null&&dialog.isShowing()){
                int previous=viewportWidth;
                boolean turn=previous>0&&Math.abs(width-previous)>dp(48);
                viewportWidth=width;viewportHeight=height;
                if(draft!=null)draft.setMaxLines(height<350?1:3);
                if(!turn&&lastRenderedUi!=null)rememberLayout(lastRenderedUi);
                if(turn)dispatch("viewport");
                return;
            }
            // A focused composer absorbs a height-only change without a new page. The layout key moves with that height so the next idle render does not throw the tree away.
            if(width==viewportWidth&&draft!=null&&draft.hasFocus()){
                viewportHeight=height;
                draft.setMaxLines(height<350?1:3);
                try{applyChatGeometry(layout(new JSONObject().put("page","chat")));}catch(Exception problem){dispatch("viewport");return;}
                if(lastRenderedUi!=null)rememberLayout(lastRenderedUi);
                return;
            }
            if(width!=viewportWidth||height!=viewportHeight){viewportWidth=width;viewportHeight=height;dispatch("viewport");}
        };decor.postDelayed(viewportUpdate,120);
    }
    private TextView summary(String text,int size,int lines,String description){TextView view=label(text,size);view.setPadding(dp(4),0,dp(4),0);view.setMaxLines(lines);view.setEllipsize(android.text.TextUtils.TruncateAt.END);view.setContentDescription(description);view.setTooltipText(description);return view;}
    private final Map<String,int[]> conversationScroll=new HashMap<>();
    private ListView conversationList;
    private Button latestReply;
    private boolean restoringConversation;
    private long conversationScrollRevision;
    private int conversationWidth,conversationHeight;
    private JSONArray displayedMessages;
    private TextView statusView;
    private View chatBanner;private TextView conversationHeading;private LinearLayout activeComposer,modelFooter;private ImageButton composerMenu;private JSONArray composerActions;private boolean composerBusy;
    private String displayedConversation="";
    private int card=0xFF142535,muted=0xFF9CB0BF,glass=0xC21B293A,border=0x809AB6BE;
    private android.graphics.drawable.GradientDrawable panel(int color,int radius){android.graphics.drawable.GradientDrawable d=new android.graphics.drawable.GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;}
    private android.graphics.drawable.GradientDrawable framed(int color,int radius){android.graphics.drawable.GradientDrawable d=panel(color,radius);d.setStroke(Math.max(1,dp(1)),border);return d;}
    private boolean conversationAtBottom(ListView list){
        if(list.getCount()==0)return true;
        if(list.getChildCount()==0)return false;
        View last=list.getChildAt(list.getChildCount()-1);
        return list.getLastVisiblePosition()==list.getCount()-1&&last.getBottom()<=list.getHeight()-list.getListPaddingBottom()+dp(24);
    }
    private void rememberScroll(){
        if(restoringConversation||conversationList==null||conversationList.getChildCount()==0)return;
        if(conversationWidth>0&&(conversationWidth!=conversationList.getWidth()||conversationHeight!=conversationList.getHeight()))return;
        View first=conversationList.getChildAt(0);
        conversationScroll.put(displayedConversation,new int[]{conversationList.getFirstVisiblePosition(),first.getTop(),conversationAtBottom(conversationList)?1:0,conversationList.getCount()});
    }
    private void updateLatestReply(){
        if(latestReply!=null&&conversationList!=null)latestReply.setVisibility(conversationAtBottom(conversationList)?View.GONE:View.VISIBLE);
    }
    private void afterConversationLayout(ListView list,Runnable action){
        list.getViewTreeObserver().addOnGlobalLayoutListener(new android.view.ViewTreeObserver.OnGlobalLayoutListener(){public void onGlobalLayout(){if(list.getViewTreeObserver().isAlive())list.getViewTreeObserver().removeOnGlobalLayoutListener(this);action.run();}});
        list.requestLayout();
    }
    private void restoreConversation(ListView list,int[] prior,boolean follow){
        final long revision=++conversationScrollRevision;
        final String conversation=displayedConversation;
        restoringConversation=true;
        conversationScroll.put(conversation,new int[]{prior==null?Math.max(0,list.getCount()-1):prior[0],prior==null?0:prior[1],follow?1:0,list.getCount()});
        afterConversationLayout(list,()->{
            if(closed||conversationList!=list||revision!=conversationScrollRevision||!conversation.equals(displayedConversation))return;
            int count=list.getCount();
            if(count>0){
                if(follow){
                    View last=list.getAdapter().getView(count-1,null,list);
                    int width=Math.max(1,list.getWidth()-list.getPaddingLeft()-list.getPaddingRight());
                    last.measure(View.MeasureSpec.makeMeasureSpec(width,View.MeasureSpec.EXACTLY),View.MeasureSpec.makeMeasureSpec(0,View.MeasureSpec.UNSPECIFIED));
                    int offset=list.getHeight()-list.getListPaddingTop()-list.getListPaddingBottom()-last.getMeasuredHeight();
                    list.setSelectionFromTop(count-1,offset);
                }else if(prior!=null){list.setSelectionFromTop(Math.min(prior[0],count-1),prior[1]-list.getListPaddingTop());}
            }
            afterConversationLayout(list,()->{
                if(closed||conversationList!=list||revision!=conversationScrollRevision||!conversation.equals(displayedConversation))return;
                boolean snapped=!follow&&prior!=null&&prior[0]>0&&list.getFirstVisiblePosition()==0&&list.getCount()>prior[0];
                if(snapped){
                    list.setSelectionFromTop(Math.min(prior[0],list.getCount()-1),prior[1]-list.getListPaddingTop());
                    afterConversationLayout(list,()->{if(!closed&&conversationList==list&&revision==conversationScrollRevision&&conversation.equals(displayedConversation)){conversationWidth=list.getWidth();conversationHeight=list.getHeight();restoringConversation=false;rememberScroll();updateLatestReply();}});
                    return;
                }
                conversationWidth=list.getWidth();conversationHeight=list.getHeight();restoringConversation=false;rememberScroll();updateLatestReply();
            });
        });
    }
    private void renderRate(JSONObject ui)throws Exception{
        JSONObject rate=ui.optJSONObject("local_rate");
        if(rateBadge!=null&&rate!=null){rateBadge.setText(rate.optString("label","— tok/s"));rateBadge.setContentDescription(rate.optString("description"));rateBadge.setTooltipText(rate.optString("description"));}
        JSONObject monitor=ui.optJSONObject("monitor"),live=monitor==null?null:monitor.optJSONObject("live");
        if(rateValue!=null&&live!=null){rateValue.setText(live.optString("value"));rateCaption.setText(live.optString("caption"));if(rateDiagram!=null)rateDiagram.update(live.getJSONObject("visual"));}
    }
    private void renderMcpProgress(JSONObject ui){
        if(statusView!=null){String value=ui.optString("visible_status");statusView.setText(value);statusView.setContentDescription(value);statusView.setVisibility(value.isEmpty()?View.GONE:View.VISIBLE);}
    }
    private void renderProgress(JSONObject ui)throws Exception{
        renderRate(ui);
        if(statusView!=null){statusView.setText(ui.optString("visible_status"));statusView.setContentDescription(ui.optString("visible_status"));statusView.setVisibility(ui.optString("visible_status").isEmpty()?View.GONE:View.VISIBLE);}
        if(conversationList==null||displayedMessages==null||!ui.optString("page").equals("chat"))return;
        rememberScroll();int[] prior=conversationScroll.get(displayedConversation);JSONArray next=ui.getJSONArray("messages");
        while(displayedMessages.length()>0)displayedMessages.remove(displayedMessages.length()-1);
        for(int i=0;i<next.length();i++)displayedMessages.put(next.get(i));
        ((BaseAdapter)conversationList.getAdapter()).notifyDataSetChanged();
        restoreConversation(conversationList,prior,prior==null||prior[2]==1);
    }
    private void appendKey(StringBuilder out,String value){out.append(value==null?"":value).append('\u001f');}
    private String modalIdentity(JSONObject modal){
        if(modal==null)return "";
        StringBuilder out=new StringBuilder();out.append(modal.optString("title")).append('\u001f');
        JSONArray definitions=modal.optJSONArray("fields");
        if(definitions!=null)for(int i=0;i<definitions.length();i++){JSONObject field=definitions.optJSONObject(i);if(field!=null)out.append(field.optString("key")).append('\u001f');}
        return out.toString();
    }
    private void appendModalKey(StringBuilder out,JSONObject modal){
        if(modal==null){appendKey(out,"");return;}
        appendKey(out,modal.optString("title"));appendKey(out,modal.optString("presentation"));appendKey(out,modal.optString("close_label"));
        JSONArray definitions=modal.optJSONArray("fields");
        if(definitions!=null)for(int i=0;i<definitions.length();i++){
            JSONObject field=definitions.optJSONObject(i);if(field==null)continue;
            String kind=field.optString("kind");appendKey(out,field.optString("key"));appendKey(out,kind);appendKey(out,field.optString("label"));
            if(kind.equals("readonly"))appendKey(out,field.optString("value"));
            if(kind.equals("choice")||kind.equals("editable_choice")){JSONArray options=field.optJSONArray("options");if(options!=null)for(int j=0;j<options.length();j++){JSONObject option=options.optJSONObject(j);if(option==null)continue;appendKey(out,option.optString("value"));appendKey(out,option.optString("label"));}}
        }
        JSONArray buttons=modal.optJSONArray("buttons");
        if(buttons!=null)for(int i=0;i<buttons.length();i++){JSONObject button=buttons.optJSONObject(i);if(button==null)continue;appendKey(out,button.optString("event"));appendKey(out,button.optString("label"));appendKey(out,button.optBoolean("enabled",true)?"1":"0");}
    }
    /** Structure that builds views. Typed text, caret, status and token rate stay out so an idle poll can keep the open field. */
    private String surfaceKey(JSONObject ui){
        StringBuilder out=new StringBuilder();
        appendKey(out,ui.optString("page"));appendKey(out,ui.optString("theme"));appendKey(out,ui.optString("title"));
        appendKey(out,ui.optBoolean("busy")?"1":"0");appendKey(out,ui.optBoolean("can_navigate_back")?"1":"0");
        appendKey(out,ui.optString("conversation_id"));appendKey(out,ui.optString("connection_label"));appendKey(out,ui.optString("agent_name"));
        appendKey(out,ui.optString("permission_label"));appendKey(out,ui.optString("server"));appendKey(out,ui.optBoolean("connected_profile")?"1":"0");
        appendKey(out,ui.optBoolean("capture_active")?"1":"0");appendKey(out,state==null?"":state.optString("dialog"));
        appendKey(out,deviceRootStatus);appendKey(out,deviceRootEnabled?"1":"0");appendKey(out,deviceRootDetail);
        appendKey(out,state!=null&&state.optBoolean("mcp_client_resumable")?"1":"0");appendKey(out,state==null?"":state.optString("mcp_client_expected"));
        JSONObject appearance=ui.optJSONObject("appearance");
        if(appearance!=null){appendKey(out,String.valueOf(appearance.optInt("scale",100)));appendKey(out,appearance.optString("font"));appendKey(out,appearance.optString("background"));appendKey(out,appearance.optString("wallpaper"));}
        JSONObject palette=ui.optJSONObject("palette");
        if(palette!=null){appendKey(out,palette.optString("ink"));appendKey(out,palette.optString("surface"));appendKey(out,palette.optString("card"));appendKey(out,palette.optString("muted"));appendKey(out,palette.optString("accent"));appendKey(out,palette.optString("glass"));appendKey(out,palette.optString("border"));appendKey(out,palette.optString("veil"));}
        JSONObject rowsLayout=ui.optJSONObject("rows_layout");
        if(rowsLayout!=null){appendKey(out,rowsLayout.optString("kind"));appendKey(out,String.valueOf(rowsLayout.optInt("minimum_height")));appendKey(out,String.valueOf(rowsLayout.optInt("horizontal_padding")));appendKey(out,String.valueOf(rowsLayout.optInt("vertical_padding")));appendKey(out,String.valueOf(rowsLayout.optInt("gap")));}
        JSONArray rows=ui.optJSONArray("rows");
        if(rows!=null)for(int i=0;i<rows.length();i++){JSONObject row=rows.optJSONObject(i);if(row==null)continue;appendKey(out,row.optString("event"));appendKey(out,row.optString("label"));appendKey(out,row.optString("kind"));appendKey(out,row.optString("title"));appendKey(out,row.optString("preview"));appendKey(out,row.optString("detail"));appendKey(out,row.optString("options_event"));appendKey(out,row.optString("delete_event"));}
        JSONArray messages=ui.optJSONArray("messages");int count=messages==null?0:messages.length();appendKey(out,String.valueOf(count));
        if(messages!=null)for(int i=0;i<messages.length();i++){JSONObject message=messages.optJSONObject(i);if(message==null)continue;appendKey(out,message.optString("role"));appendKey(out,message.optBoolean("streaming")?"1":"0");appendKey(out,message.optBoolean("error")?"1":"0");JSONArray images=message.optJSONArray("attachments");appendKey(out,String.valueOf(images==null?0:images.length()));}
        JSONArray menu=ui.optJSONArray("composer_menu");
        if(menu!=null)for(int i=0;i<menu.length();i++){JSONObject item=menu.optJSONObject(i);if(item==null)continue;appendKey(out,item.optString("event"));appendKey(out,item.optString("label"));appendKey(out,item.optString("icon"));}
        JSONObject voice=ui.optJSONObject("voice_status");
        if(voice!=null){appendKey(out,voice.optString("phase"));appendKey(out,voice.optString("label"));appendKey(out,voice.optBoolean("resume_available")?"1":"0");}
        JSONArray attached=ui.optJSONArray("draft_attachments");
        if(attached!=null)for(int i=0;i<attached.length();i++){JSONObject item=attached.optJSONObject(i);if(item==null)continue;appendKey(out,item.optString("name"));appendKey(out,String.valueOf(item.optInt("width")));appendKey(out,String.valueOf(item.optInt("height")));}
        JSONArray artifacts=ui.optJSONArray("service_artifacts");
        if(artifacts!=null)for(int i=0;i<artifacts.length();i++){JSONObject item=artifacts.optJSONObject(i);if(item==null)continue;appendKey(out,item.optString("name"));appendKey(out,item.optString("kind"));appendKey(out,String.valueOf(item.optLong("bytes")));}
        appendModalKey(out,ui.optJSONObject("modal"));
        return out.toString();
    }
    /** Viewport size and the layout inputs showPage uses. Snapshotted in builtLayoutKey when the tree is built, because both surface keys are computed against the live viewport. */
    private String layoutKey(JSONObject ui){
        StringBuilder out=new StringBuilder();
        appendKey(out,String.valueOf(viewportWidth));
        appendKey(out,String.valueOf(viewportHeight));
        appendKey(out,String.valueOf(lineHeight(10)));
        appendKey(out,String.valueOf(lineHeight(14)));
        appendKey(out,String.valueOf(lineHeight(16)));
        try{
            JSONObject geometry=layout(ui);
            appendKey(out,String.valueOf(geometry.optInt("rows")));
            appendKey(out,String.valueOf(geometry.optInt("preview_lines")));
            appendKey(out,String.valueOf(geometry.optInt("content_height")));
            appendKey(out,String.valueOf(geometry.optInt("header_height")));
            appendKey(out,String.valueOf(geometry.optInt("status_height")));
            appendKey(out,geometry.optBoolean("short_chat")?"1":"0");
            appendKey(out,String.valueOf(geometry.optInt("conversation_header_height")));
        }catch(Exception problem){appendKey(out,"layout-error");}
        return out.toString();
    }
    private void rememberLayout(JSONObject ui){
        builtLayoutKey=layoutKey(ui);
        builtViewportWidth=viewportWidth;
    }
    private int scrollOffset(View view){
        if(!(view instanceof ScrollView))return 0;
        int y=((ScrollView)view).getScrollY();
        if(view instanceof StableScroll)y=Math.max(y,((StableScroll)view).kept());
        return Math.max(0,y);
    }
    private boolean userTyping(){
        if(draft!=null&&draft.hasFocus())return true;
        if(dialog!=null&&dialog.isShowing()){View focused=dialog.getCurrentFocus();return focused instanceof EditText;}
        return false;
    }
    private boolean sameMessageText(JSONArray shown,JSONArray next){
        int left=shown==null?0:shown.length(),right=next==null?0:next.length();if(left!=right)return false;
        for(int i=0;i<left;i++){JSONObject a=shown.optJSONObject(i),b=next.optJSONObject(i);if(a==null||b==null)return false;if(!a.optString("content").equals(b.optString("content"))||!a.optString("speaker").equals(b.optString("speaker")))return false;}
        return true;
    }
    private void patchMessages(JSONObject ui)throws Exception{
        if(conversationList==null||displayedMessages==null||!ui.optString("page").equals("chat"))return;
        JSONArray next=ui.optJSONArray("messages");if(next==null)next=new JSONArray();
        if(sameMessageText(displayedMessages,next))return;
        rememberScroll();int[] prior=conversationScroll.get(displayedConversation);
        while(displayedMessages.length()>0)displayedMessages.remove(displayedMessages.length()-1);
        for(int i=0;i<next.length();i++)displayedMessages.put(next.get(i));
        if(conversationList.getAdapter() instanceof BaseAdapter)((BaseAdapter)conversationList.getAdapter()).notifyDataSetChanged();
        restoreConversation(conversationList,prior,prior==null||prior[2]==1);
    }
    private void patchFields(JSONObject modal)throws Exception{
        JSONArray definitions=modal==null?null:modal.optJSONArray("fields");if(definitions==null)return;
        for(int i=0;i<definitions.length();i++){
            JSONObject field=definitions.getJSONObject(i);String name=field.getString("key"),kind=field.optString("kind"),value=field.optString("value");
            View view=fields.get(name);if(view==null||view.hasFocus())continue;
            if(view instanceof EditText){EditText edit=(EditText)view;if(!edit.getText().toString().equals(value))edit.setText(value);}
            else if(view instanceof CheckBox){boolean checked=value.equals("true");if(((CheckBox)view).isChecked()!=checked)((CheckBox)view).setChecked(checked);}
            else if(view instanceof ChoicePills){ChoicePills choices=(ChoicePills)view;if(!choices.selected().equals(value))choices.select(value);}
            else if(view instanceof Spinner){JSONArray choices=(JSONArray)view.getTag();if(choices==null)continue;int selected=((Spinner)view).getSelectedItemPosition(),updated=selected;for(int j=0;j<choices.length();j++)if(choices.getJSONObject(j).getString("value").equals(value))updated=j;if(updated!=selected)((Spinner)view).setSelection(updated);}
        }
    }
    /** Keep the open tree when the page, dialog, rows, viewport and computed layout did not change. Focus, IME and scroll stay where the user left them. */
    private boolean patchSurface(JSONObject ui){
        try{
            if(currentRoot==null||lastRenderedUi==null||deviceBrowser!=null||ui.optString("page").equals("diagnostics"))return false;
            boolean showing=dialog!=null&&dialog.isShowing();JSONObject modal=ui.optJSONObject("modal");
            if(showing!=(modal!=null))return false;
            if(showing&&!modalIdentity(modal).equals(dialogIdentity))return false;
            if(!surfaceKey(lastRenderedUi).equals(surfaceKey(ui)))return false;
            // queueViewport dispatches viewport after a size change. The UI body can be unchanged while rows and previews still belong to the previous size.
            // A dialog that is still the same form absorbs a layout-key flicker so the scroll view is not rebuilt. A real rotation (width jump) still rebuilds.
            boolean layoutSame=layoutKey(ui).equals(builtLayoutKey);
            boolean wide=builtViewportWidth>0&&Math.abs(viewportWidth-builtViewportWidth)>dp(48);
            if(!layoutSame&&(!(showing&&modalIdentity(modal).equals(dialogIdentity))||wide))return false;
            JSONArray nextMessages=ui.optJSONArray("messages");int nextCount=nextMessages==null?0:nextMessages.length();
            if(ui.optString("page").equals("chat")&&nextCount>0&&conversationList==null)return false;
            if(statusView!=null){String value=ui.optString("visible_status");statusView.setText(value);statusView.setContentDescription(value);statusView.setVisibility(value.isEmpty()?View.GONE:View.VISIBLE);}
            renderRate(ui);patchMessages(ui);
            if(draft!=null&&!draft.hasFocus()){String model=ui.optString("draft");if(!draft.getText().toString().equals(model))draft.setText(model);}
            if(showing)patchFields(modal);
            if(ui.optString("page").equals("chat"))applyChatGeometry(layout(ui));
            setTitle("RLLM · "+ui.optString("title"));canNavigateBack=ui.optBoolean("can_navigate_back");lastRenderedUi=ui;rememberLayout(ui);
            return true;
        }catch(Exception problem){return false;}
    }
    /** While the user is typing, keep the open tree unless the page or the dialog itself changed. Scroll, focus and caret stay on the field they are editing. */
    private boolean keepWhileTyping(JSONObject ui){
        if(!userTyping()||currentRoot==null||lastRenderedUi==null||deviceBrowser!=null)return false;
        if(ui.optString("page").equals("diagnostics"))return false;
        if(builtViewportWidth>0&&Math.abs(viewportWidth-builtViewportWidth)>dp(48))return false;
        // The existing composer button captures its action when its view is built.
        if(ui.optBoolean("busy")!=lastRenderedUi.optBoolean("busy")
                ||ui.optBoolean("capture_active")!=lastRenderedUi.optBoolean("capture_active"))return false;
        boolean showing=dialog!=null&&dialog.isShowing();JSONObject modal=ui.optJSONObject("modal");
        if(showing!=(modal!=null))return false;
        if(!ui.optString("page").equals(lastRenderedUi.optString("page")))return false;
        if(showing&&!modalIdentity(modal).equals(dialogIdentity))return false;
        if(!showing&&!modalIdentity(lastRenderedUi.optJSONObject("modal")).isEmpty())return false;
        JSONArray nextMessages=ui.optJSONArray("messages");int nextCount=nextMessages==null?0:nextMessages.length();
        if(ui.optString("page").equals("chat")&&nextCount>0&&conversationList==null)return false;
        try{
            if(statusView!=null){String value=ui.optString("visible_status");statusView.setText(value);statusView.setContentDescription(value);statusView.setVisibility(value.isEmpty()?View.GONE:View.VISIBLE);}
            renderRate(ui);patchMessages(ui);
            if(draft!=null&&!draft.hasFocus()){String model=ui.optString("draft");if(!draft.getText().toString().equals(model))draft.setText(model);}
            if(showing)patchFields(modal);
            if(ui.optString("page").equals("chat"))applyChatGeometry(layout(ui));
            setTitle("RLLM · "+ui.optString("title"));canNavigateBack=ui.optBoolean("can_navigate_back");lastRenderedUi=ui;rememberLayout(ui);
            return true;
        }catch(Exception problem){return false;}
    }
    private boolean imeVisible(View view){
        if(view==null)return false;
        if(android.os.Build.VERSION.SDK_INT>=30){
            WindowInsets insets=view.getRootWindowInsets();
            return insets!=null&&insets.isVisible(WindowInsets.Type.ime());
        }
        return imeVisibleBeforeTypes(view);
    }
    /** API 26-29 has no WindowInsets.Type.ime. The window uses adjustResize, so the IME is the system inset beyond the stable bars, or the screen covered below the visible frame. */
    @SuppressWarnings("deprecation")
    private boolean imeVisibleBeforeTypes(View view){
        View root=view.getRootView();if(root==null)root=view;
        WindowInsets insets=root.getRootWindowInsets();
        if(insets==null)insets=view.getRootWindowInsets();
        if(insets!=null&&insets.getSystemWindowInsetBottom()>insets.getStableInsetBottom())return true;
        android.graphics.Rect visible=new android.graphics.Rect();
        root.getWindowVisibleDisplayFrame(visible);
        int screen=getResources().getDisplayMetrics().heightPixels;
        int covered=screen-visible.bottom;
        return covered>Math.max(dp(120),screen/6);
    }
    private void holdFocus(){
        heldFocusKey="";heldSelStart=0;heldSelEnd=0;heldIme=false;
        EditText edit=null;String key="";
        if(draft!=null&&draft.hasFocus()){edit=draft;key="draft";}
        else if(dialog!=null){View focused=dialog.getCurrentFocus();if(focused instanceof EditText){edit=(EditText)focused;for(Map.Entry<String,View> entry:fields.entrySet())if(entry.getValue()==focused){key=entry.getKey();break;}}}
        if(edit==null||key.isEmpty())return;
        heldFocusKey=key;heldSelStart=Math.max(0,edit.getSelectionStart());heldSelEnd=Math.max(heldSelStart,edit.getSelectionEnd());heldIme=imeVisible(edit);
    }
    private void restoreHeldFocus(){
        if(heldFocusKey.isEmpty())return;
        EditText edit=null;
        if(heldFocusKey.equals("draft"))edit=draft;
        else if(fields.get(heldFocusKey) instanceof EditText)edit=(EditText)fields.get(heldFocusKey);
        if(edit==null)return;
        edit.requestFocus();int length=edit.length();int start=Math.min(heldSelStart,length),end=Math.min(heldSelEnd,length);
        if(end>=start)edit.setSelection(start,end);
        EditText target=edit;int selStart=start,selEnd=end;boolean showIme=heldIme;
        target.post(()->{
            if(!target.isAttachedToWindow())return;
            if(!target.hasFocus())target.requestFocus();
            int n=target.length();int a=Math.min(selStart,n),b=Math.min(selEnd,n);
            if(b>=a)target.setSelection(a,b);
            if(!showIme)return;
            android.view.inputmethod.InputMethodManager imm=(android.view.inputmethod.InputMethodManager)getSystemService(INPUT_METHOD_SERVICE);
            if(imm!=null&&target.isFocused())imm.showSoftInput(target,android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT);
        });
    }
    private void snapshotPageScroll(){
        if(currentRoot==null)return;
        View history=currentRoot.findViewWithTag("history-scroll");
        if(history instanceof ScrollView)historyScrollY=scrollOffset(history);
        View rows=currentRoot.findViewWithTag("row-scroll");
        if(rows instanceof ScrollView&&lastRenderedUi!=null)rowScroll.put(lastRenderedUi.optString("page"),scrollOffset(rows));
        View monitor=currentRoot.findViewWithTag("monitor-scroll");
        if(monitor instanceof ScrollView)monitorScrollY=scrollOffset(monitor);
    }
    private void holdDialogScroll(JSONObject ui){
        pendingDialogScroll=-1;String next=modalIdentity(ui.optJSONObject("modal"));
        if(dialogScroll!=null&&!next.isEmpty()&&next.equals(dialogIdentity))pendingDialogScroll=scrollOffset(dialogScroll);
    }
    private static final class VerificationChoice {
        final String key; final boolean expanded;
        VerificationChoice(String key, boolean expanded) { this.key = key; this.expanded = expanded; }
    }
    private final Map<String, Map<Integer, VerificationChoice>> verificationChoices = new HashMap<>();
    private String verificationKey(JSONObject message) {
        if (message == null) return "";
        JSONObject section = message.optJSONObject("verification_section");
        if (section == null) return "";
        String body = section.optString("body");
        int take = Math.min(48, body.length());
        return message.optString("role") + "\u001f" + section.optString("title") + "\u001f" + body.length() + "\u001f" + body.substring(0, take);
    }
    private boolean verificationExpanded(String conversation, int index, JSONObject section) {
        Map<Integer, VerificationChoice> choices = verificationChoices.get(conversation == null ? "" : conversation);
        if (choices != null && displayedMessages != null) {
            VerificationChoice choice = choices.get(index);
            JSONObject message = displayedMessages.optJSONObject(index);
            if (choice != null && message != null && choice.key.equals(verificationKey(message))) return choice.expanded;
        }
        return section != null && section.optBoolean("expanded");
    }
    private void toggleVerification(int index) {
        if (displayedMessages == null || conversationList == null) return;
        JSONObject message = displayedMessages.optJSONObject(index);
        JSONObject section = message == null ? null : message.optJSONObject("verification_section");
        if (section == null) return;
        String conversation = displayedConversation == null ? "" : displayedConversation;
        boolean next = !verificationExpanded(conversation, index, section);
        verificationChoices.computeIfAbsent(conversation, key -> new HashMap<>()).put(index, new VerificationChoice(verificationKey(message), next));
        try { section.put("expanded", next); } catch (JSONException ignored) {}
        rememberScroll();
        int[] prior = conversationScroll.get(displayedConversation);
        if (conversationList.getAdapter() instanceof BaseAdapter) ((BaseAdapter) conversationList.getAdapter()).notifyDataSetChanged();
        restoreConversation(conversationList, prior, prior == null || prior[2] == 1);
    }
    private void render(JSONObject ui) throws Exception {
        holdFocus();
        if(keepWhileTyping(ui))return;
        if(patchSurface(ui))return;
        holdDialogScroll(ui);snapshotPageScroll();
        lastRenderedUi=ui;boolean browserOpen=deviceBrowser!=null;
        rememberScroll();conversationScrollRevision++;restoringConversation=false;conversationWidth=0;conversationHeight=0;conversationList=null;latestReply=null;displayedMessages=null;statusView=null;chatBanner=null;conversationHeading=null;activeComposer=null;modelFooter=null;composerMenu=null;rateBadge=null;rateValue=null;rateCaption=null;rateDiagram=null;
        rendering=true;if(composerMenuDialog!=null&&composerMenuDialog.isShowing())composerMenuDialog.dismiss();if(!browserOpen&&dialog!=null){dialog.dismiss();dialog=null;dialogScroll=null;}fields.clear();draft=null;composerActions=ui.optJSONArray("composer_menu");
        JSONObject appearance=ui.optJSONObject("appearance");if(appearance==null)appearance=new JSONObject();textScale=Math.max(1f,Math.min(2f,appearance.optInt("scale",100)/100f));proseFont=Typeface.create(appearance.optString("font","sans-serif"),Typeface.NORMAL);
        canNavigateBack=ui.optBoolean("can_navigate_back");JSONObject geometry=layout(ui);String page=ui.optString("page");boolean busy=ui.optBoolean("busy"),dark=ui.optString("theme").equals("dark");
        JSONObject palette=ui.getJSONObject("palette");ink=Color.parseColor(palette.getString("ink"));surface=Color.parseColor(palette.getString("surface"));card=Color.parseColor(palette.getString("card"));muted=Color.parseColor(palette.getString("muted"));accent=Color.parseColor(palette.getString("accent"));glass=Color.parseColor(palette.getString("glass"));border=Color.parseColor(palette.getString("border"));final int errorColor=Color.parseColor(palette.optString("error",dark?"#FB7185":"#B42340"));
        paintSystemBars(surface);
        LinearLayout outer=new LinearLayout(this){@Override protected void onSizeChanged(int w,int h,int oldw,int oldh){super.onSizeChanged(w,h,oldw,oldh);queueViewport();}};
        outer.setOrientation(LinearLayout.VERTICAL);outer.setBackgroundColor(Color.TRANSPARENT);outer.setPadding(dp(8)+insetLeft,insetTop,dp(8)+insetRight,dp(8)+insetBottom);currentRoot=outer;
        setTitle("RLLM · "+ui.optString("title"));
        FrameLayout scene=new FrameLayout(this);scene.setBackgroundColor(surface);ImageView wallpaper=new ImageView(this);int wi=dark?1:0;if(wallpaperCache[wi]==null){android.graphics.BitmapFactory.Options opts=new android.graphics.BitmapFactory.Options();int bundled=dark?R.drawable.wallpaper_dark:R.drawable.wallpaper_light;opts.inJustDecodeBounds=true;android.graphics.BitmapFactory.decodeResource(getResources(),bundled,opts);opts.inSampleSize=1;while(opts.outWidth>0&&Math.max(opts.outWidth,opts.outHeight)/opts.inSampleSize>2048)opts.inSampleSize*=2;opts.inJustDecodeBounds=false;wallpaperCache[wi]=android.graphics.BitmapFactory.decodeResource(getResources(),bundled,opts);}wallpaper.setImageBitmap(wallpaperCache[wi]);String background=appearance.optString("background","waves");if(background.equals("solid"))wallpaper.setVisibility(View.GONE);else if(background.equals("image")&&!appearance.optString("wallpaper").isEmpty()){String imageUri=appearance.optString("wallpaper");if(imageUri.equals(customWallpaperUri)&&customWallpaper!=null)wallpaper.setImageBitmap(customWallpaper);else loadWallpaper(imageUri,wallpaper);}wallpaper.setScaleType(ImageView.ScaleType.CENTER_CROP);wallpaper.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);scene.addView(wallpaper,new FrameLayout.LayoutParams(-1,-1));View veil=new View(this);veil.setBackgroundColor(Color.parseColor(palette.getString("veil")));scene.addView(veil,new FrameLayout.LayoutParams(-1,-1));scene.addView(outer,new FrameLayout.LayoutParams(-1,-1));
        FrameLayout banner=new FrameLayout(this);banner.setBackground(framed(glass,12));

        LinearLayout header=row();header.addView(icon("actions","Navigation",()->dispatch("navigation")),new LinearLayout.LayoutParams(dp(48),dp(48)));
        LinearLayout heading=column();heading.setGravity(Gravity.CENTER_VERTICAL);heading.setPadding(dp(4),0,dp(4),0);if(page.equals("chat")){heading.setContentDescription("Change chat model");heading.setClickable(true);heading.setFocusable(true);heading.setOnClickListener(v->dispatch("chat_models"));}TextView title=summary(page.equals("chat")?(ui.optString("connection_label").isEmpty()?"RLLM":ui.optString("connection_label")):page.substring(0,1).toUpperCase(Locale.ROOT)+page.substring(1),16,1,ui.optString("title"));title.setTypeface(proseFont,Typeface.BOLD);heading.addView(title);if(page.equals("chat")&&lineHeight(16)<32&&!ui.optString("server").isEmpty()){TextView server=summary(ui.optString("server"),10,1,ui.optString("server"));server.setTextColor(muted);heading.addView(server);}header.addView(heading,new LinearLayout.LayoutParams(0,-1,1));
        header.addView(icon("history","Chat history",()->dispatch("history")),new LinearLayout.LayoutParams(dp(48),dp(48)));
        ImageButton create=icon("message","Edit connection",()->dispatch("profile_edit"));create.setEnabled(!busy);header.addView(create,new LinearLayout.LayoutParams(dp(48),dp(48)));banner.addView(header,new FrameLayout.LayoutParams(-1,-1));LinearLayout.LayoutParams bannerBounds=new LinearLayout.LayoutParams(-1,dp(geometry.getInt("header_height")));bannerBounds.topMargin=dp(6);bannerBounds.bottomMargin=dp(8);outer.addView(banner,bannerBounds);
        if(page.equals("chat"))chatBanner=banner;
        LinearLayout contentSurface=outer;
        if(page.equals("chat")){contentSurface=column();contentSurface.setBackground(framed(glass,18));outer.addView(contentSurface,new LinearLayout.LayoutParams(-1,0,1));int headingHeight=geometry.optInt("conversation_header_height");if(headingHeight>0){TextView conversation=summary("CONVERSATION",12,1,"Conversation");conversationHeading=conversation;conversation.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));conversation.setLetterSpacing(.12f);conversation.setTextColor(ink);conversation.setGravity(Gravity.CENTER_VERTICAL);conversation.setPadding(dp(16),dp(4),dp(16),0);contentSurface.addView(conversation,new LinearLayout.LayoutParams(-1,dp(headingHeight)));}}
        LinearLayout main=column();main.setTag("workflow");contentSurface.addView(main,new LinearLayout.LayoutParams(-1,0,1));
        if(page.equals("chat")){
            JSONArray messages=ui.optJSONArray("messages");final JSONArray entries=messages==null?new JSONArray():messages;final JSONArray artifacts=ui.optJSONArray("service_artifacts")==null?new JSONArray():ui.optJSONArray("service_artifacts");displayedMessages=entries;displayedConversation=ui.optString("conversation_id");
            if(entries.length()==0){StableScroll welcome=scroller();welcome.setFillViewport(true);LinearLayout intro=column();intro.setGravity(Gravity.CENTER_VERTICAL);intro.setPadding(dp(16),dp(20),dp(16),dp(20));TextView brand=label("Start a conversation",22);brand.setGravity(Gravity.CENTER);brand.setTypeface(proseFont,Typeface.BOLD);intro.addView(brand);TextView help=label(ui.optBoolean("connected_profile")?ui.optString("connection_label"):"Connect any LLM with its URL, model name and optional API key. Your conversations and tools stay here.",15);help.setTextColor(muted);help.setGravity(Gravity.CENTER);intro.addView(help);if(!ui.optBoolean("connected_profile"))intro.addView(button("Connect to LLM",()->dispatch("profile_new")));if(!ui.optBoolean("connected_profile"))intro.addView(button("Workspace",()->dispatch("workspace")));welcome.addView(intro);main.addView(welcome,new LinearLayout.LayoutParams(-1,-1));}
            else{ListView list=new ListView(this);conversationList=list;list.setDivider(null);list.setClipToPadding(false);list.setPadding(0,dp(12),0,dp(12));list.setAdapter(new BaseAdapter(){public int getCount(){return entries.length()+artifacts.length();}public Object getItem(int position){return position<entries.length()?entries.optJSONObject(position):artifacts.optJSONObject(position-entries.length());}public long getItemId(int position){return position;}public View getView(int position,View recycled,android.view.ViewGroup parent){if(position>=entries.length()){final int index=position-entries.length();JSONObject artifact=artifacts.optJSONObject(index);Button file=button("File: "+artifact.optString("name")+" · "+artifact.optString("kind")+" · "+artifact.optLong("bytes")+" bytes",()->dispatch("media_artifact:"+index));file.setContentDescription("Open returned "+artifact.optString("kind")+" file: "+artifact.optString("name"));file.setEnabled(!busy);return file;}JSONObject message=entries.optJSONObject(position);LinearLayout box=column();box.setPadding(dp(12),dp(5),dp(12),dp(5));box.setMinimumHeight(dp(48));boolean user=message.optString("role").equals("user");boolean isError=message.optBoolean("error");box.setBackground((user||isError)?framed(card,12):panel(Color.TRANSPARENT,0));TextView role=label(message.optString("speaker",user?"You":isError?"Error":"Assistant"),12);role.setTextColor(user?muted:isError?errorColor:accent);role.setTypeface(proseFont,Typeface.BOLD);role.setPadding(dp(8),0,dp(8),0);box.addView(role);TextView body=label(message.optString("content"),16);body.setLineSpacing(dp(3),1f);body.setPadding(dp(8),dp(2),dp(8),dp(2));if(!message.optBoolean("streaming")&&!message.optBoolean("queued_steer")&&!isError)box.setOnClickListener(v->dispatch("branch:"+position));box.setOnLongClickListener(v->{((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(android.content.ClipData.newPlainText("Message",message.optString("content")));Toast.makeText(Activity.this,"Message copied",Toast.LENGTH_SHORT).show();return true;});box.addView(body);JSONObject section=message.optJSONObject("verification_section");if(section!=null){final int messageIndex=position;String title=section.optString("title");if(title.isEmpty())title="Verification";boolean open=verificationExpanded(displayedConversation,messageIndex,section);Button toggle=button((open?"- ":"+ ")+title,()->toggleVerification(messageIndex));toggle.setSingleLine(true);toggle.setGravity(Gravity.CENTER_VERTICAL|Gravity.START);toggle.setContentDescription(open?"Collapse "+title:"Expand "+title);toggle.setMinHeight(dp(48));toggle.setMinimumHeight(dp(48));LinearLayout.LayoutParams toggleBounds=new LinearLayout.LayoutParams(-1,dp(48));toggleBounds.topMargin=dp(4);box.addView(toggle,toggleBounds);if(open){TextView detail=label(section.optString("body"),16);detail.setLineSpacing(dp(3),1f);detail.setPadding(dp(8),dp(2),dp(8),dp(2));detail.setTextIsSelectable(true);box.addView(detail);}}JSONArray images=message.optJSONArray("attachments");if(images!=null)for(int imageIndex=0;imageIndex<images.length();imageIndex++){JSONObject item=images.optJSONObject(imageIndex);if(item!=null){TextView imageLabel=label("Image: "+item.optString("name")+" · "+item.optInt("width")+"×"+item.optInt("height"),13);imageLabel.setTextColor(muted);box.addView(imageLabel);}}return box;}});FrameLayout viewport=new FrameLayout(this);viewport.addView(list,new FrameLayout.LayoutParams(-1,-1));
                latestReply=button("Latest ↓",()->restoreConversation(list,null,true));latestReply.setContentDescription("Scroll to latest reply");latestReply.setBackground(framed(card,12));latestReply.setVisibility(View.GONE);
                FrameLayout.LayoutParams latestBounds=new FrameLayout.LayoutParams(-2,dp(48),Gravity.BOTTOM|Gravity.END);latestBounds.setMargins(dp(8),dp(8),dp(12),dp(8));viewport.addView(latestReply,latestBounds);main.addView(viewport,new LinearLayout.LayoutParams(-1,-1));
                list.setTranscriptMode(AbsListView.TRANSCRIPT_MODE_DISABLED);
                list.addOnLayoutChangeListener((view,left,top,right,bottom,oldLeft,oldTop,oldRight,oldBottom)->{if(conversationList==list&&!restoringConversation&&oldRight>oldLeft&&oldBottom>oldTop&&(right-left!=oldRight-oldLeft||bottom-top!=oldBottom-oldTop)){int[] saved=conversationScroll.get(displayedConversation);restoreConversation(list,saved,saved==null||saved[2]==1);}});
                list.setOnTouchListener((view,event)->{if(conversationList==list&&event.getActionMasked()==android.view.MotionEvent.ACTION_DOWN){conversationScrollRevision++;restoringConversation=false;conversationWidth=list.getWidth();conversationHeight=list.getHeight();rememberScroll();}return false;});
                list.setOnScrollListener(new AbsListView.OnScrollListener(){public void onScrollStateChanged(AbsListView view,int scrollState){if(conversationList!=list)return;if(scrollState==SCROLL_STATE_TOUCH_SCROLL){conversationScrollRevision++;restoringConversation=false;}rememberScroll();updateLatestReply();}public void onScroll(AbsListView view,int first,int visible,int total){if(conversationList==list&&!restoringConversation){rememberScroll();updateLatestReply();}}});
                int[] prior=conversationScroll.get(displayedConversation);JSONObject tail=entries.optJSONObject(entries.length()-1);restoreConversation(list,prior,prior==null||prior[2]==1||(entries.length()>prior[3]&&tail!=null&&(tail.optString("role").equals("user")||tail.optBoolean("error"))));}
        }else if(page.equals("history")){
            StableScroll scroll=scroller();scroll.setTag("history-scroll");LinearLayout rows=column();rows.setPadding(dp(6),dp(6),dp(6),dp(6));JSONArray entries=ui.optJSONArray("rows");
            if(entries!=null)for(int i=0;i<entries.length();i++){
                JSONObject entry=entries.getJSONObject(i);String event=entry.getString("event"),name=entry.getString("label");
                if(entry.optString("kind").equals("conversation")){
                    LinearLayout box=column();box.setPadding(dp(12),dp(10),dp(12),dp(8));box.setBackground(framed(card,12));
                    LinearLayout open=column();open.setMinimumHeight(dp(64));open.setClickable(true);open.setFocusable(true);open.setEnabled(!busy);open.setContentDescription("Open conversation: "+entry.optString("title"));open.setOnClickListener(v->dispatch(event));
                    TextView conversationTitle=summary(entry.optString("title"),16,2,entry.optString("title"));conversationTitle.setTypeface(proseFont,Typeface.BOLD);open.addView(conversationTitle);
                    TextView preview=summary(entry.optString("preview"),14,2,entry.optString("preview"));preview.setTextColor(muted);open.addView(preview);box.addView(open);
                    LinearLayout actions=row();TextView detail=summary(entry.optString("detail"),12,1,entry.optString("detail"));detail.setTextColor(muted);detail.setGravity(Gravity.CENTER_VERTICAL);actions.addView(detail,new LinearLayout.LayoutParams(0,dp(48),1));
                    String optionsEvent=entry.getString("options_event"),deleteEvent=entry.getString("delete_event");ImageButton options=icon("actions","Conversation options: "+entry.optString("title"),()->dispatch(optionsEvent));options.setEnabled(!busy);actions.addView(options,new LinearLayout.LayoutParams(dp(48),dp(48)));
                    Button delete=button("Delete",()->dispatch(deleteEvent));delete.setContentDescription("Delete conversation: "+entry.optString("title"));delete.setEnabled(!busy);actions.addView(delete,new LinearLayout.LayoutParams(-2,dp(48)));box.addView(actions);
                    LinearLayout.LayoutParams bounds=new LinearLayout.LayoutParams(-1,-2);bounds.bottomMargin=dp(8);rows.addView(box,bounds);
                }else{Button control=button(name,()->dispatch(event));control.setEnabled(!busy);rows.addView(control,new LinearLayout.LayoutParams(-1,-2));}
            }
            if(entries!=null&&entries.length()==3){TextView empty=label("No conversations. Start a new conversation or restore one from Trash.",15);empty.setTextColor(muted);empty.setPadding(dp(12),dp(12),dp(12),dp(12));rows.addView(empty,0);}
            scroll.addView(rows);main.addView(scroll,new LinearLayout.LayoutParams(-1,-1));
            if(historyScrollY>0)scroll.pin(historyScrollY);
            scroll.setOnScrollChangeListener((view,x,y,oldX,oldY)->{if(!scroll.pinning())historyScrollY=y;});
        }else if(page.equals("diagnostics")){
            monitor(main,ui.getJSONObject("monitor"),palette);
        }else if(ui.optJSONObject("rows_layout")!=null&&ui.getJSONObject("rows_layout").optString("kind").equals("list")){
            showRows(main,ui.optJSONArray("rows"),ui.getJSONObject("rows_layout"),page,busy);
        }else{
            ArrayList<String> labels=new ArrayList<>(),events=new ArrayList<>();JSONArray rows=ui.optJSONArray("rows");if(rows!=null)for(int i=0;i<rows.length();i++){JSONObject item=rows.getJSONObject(i);labels.add(item.getString("label"));events.add(item.getString("event"));}
            showPage(main,labels,events,page,pageOffsets.containsKey(page)?pageOffsets.get(page):0,geometry.getInt("rows"),Math.max(1,geometry.getInt("preview_lines")),busy);
        }
        String visibleStatus=ui.optString("visible_status");TextView status=summary(visibleStatus,11,2,visibleStatus);statusView=status;status.setTextColor(muted);status.setOnClickListener(v->dispatch("status"));status.setGravity(Gravity.CENTER_VERTICAL);status.setMinHeight(dp(48));status.setVisibility(visibleStatus.isEmpty()?View.GONE:View.VISIBLE);contentSurface.addView(status,new LinearLayout.LayoutParams(-1,-2));
        if(page.equals("chat")){
            modelFooter=row();modelFooter.setPadding(dp(12),0,dp(12),0);
            Button model=button(ui.optString("connection_label").isEmpty()?"Choose LLM ▾":ui.optString("connection_label")+" ▾",()->dispatch("chat_models"));
            Button agent=button(ui.optString("agent_name","General")+" ▾",()->dispatch("chat_agents"));
            Button permission=button(ui.optString("permission_label","Ask")+" ▾",()->dispatch("permission_modes"));
            rateBadge=button("— tok/s",()->dispatch("monitor:all"));
            for(Button control:new Button[]{model,agent,permission,rateBadge}){control.setMinWidth(0);control.setMinimumWidth(0);control.setPadding(dp(8),0,dp(8),0);control.setBackgroundColor(Color.TRANSPARENT);modelFooter.addView(control,new LinearLayout.LayoutParams(0,-1,1));}
            model.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);agent.setGravity(Gravity.CENTER);permission.setGravity(Gravity.CENTER);
            for(Button control:new Button[]{model,agent,permission}){control.setSingleLine(true);control.setEllipsize(android.text.TextUtils.TruncateAt.END);}
            rateBadge.setGravity(Gravity.END|Gravity.CENTER_VERTICAL);rateBadge.setMaxLines(2);rateBadge.setTextColor(muted);
            model.setContentDescription("Change connection: "+ui.optString("connection_label"));agent.setContentDescription("Change main agent: "+ui.optString("agent_name"));permission.setContentDescription("Permission mode "+ui.optString("permission_label","Ask")+": choose whether RLLM reviews each operation");model.setTooltipText(model.getContentDescription());agent.setTooltipText(agent.getContentDescription());permission.setTooltipText(permission.getContentDescription());agent.setEnabled(!busy);permission.setEnabled(!busy);
            renderRate(ui);contentSurface.addView(modelFooter,new LinearLayout.LayoutParams(-1,dp(Math.max(48,2*lineHeight(12)+12))));
        }
        if(page.equals("chat")){
            JSONObject voiceStatus=ui.optJSONObject("voice_status");if(voiceStatus!=null){LinearLayout voiceRow=row();TextView voiceLabel=label("Voice: "+voiceStatus.optString("label"),14);voiceRow.addView(voiceLabel,new LinearLayout.LayoutParams(0,dp(48),1));if(voiceStatus.optString("phase").equals("paused")){Button resumeVoice=button("Resume microphone",()->dispatch("voice_listen"));resumeVoice.setEnabled(voiceStatus.optBoolean("resume_available",false));voiceRow.addView(resumeVoice,new LinearLayout.LayoutParams(-2,dp(48)));}voiceRow.addView(button("Stop voice",()->dispatch("voice_stop")),new LinearLayout.LayoutParams(-2,dp(48)));contentSurface.addView(voiceRow,new LinearLayout.LayoutParams(-1,dp(48)));}
            JSONArray attached=ui.optJSONArray("draft_attachments");if(attached!=null)for(int i=0;i<attached.length();i++){final int index=i;JSONObject item=attached.getJSONObject(i);LinearLayout attachment=row();attachment.setPadding(dp(12),0,dp(8),0);String description=item.optString("name")+" · "+item.optInt("width")+"×"+item.optInt("height");TextView attachmentName=summary(description,13,2,description);attachmentName.setGravity(Gravity.CENTER_VERTICAL);attachment.addView(attachmentName,new LinearLayout.LayoutParams(0,dp(48),1));Button remove=button("Remove",()->{try{dispatch("attachment_remove",new JSONObject().put("index",index));}catch(JSONException ignored){}});remove.setEnabled(!busy);remove.setContentDescription("Remove attachment: "+item.optString("name"));attachment.addView(remove,new LinearLayout.LayoutParams(-2,dp(48)));contentSurface.addView(attachment);}
            LinearLayout composer=row();activeComposer=composer;composer.setGravity(Gravity.BOTTOM);composer.setPadding(dp(4),dp(4),dp(4),dp(4));composer.setBackground(framed(card,12));
            ImageButton menu=icon("addition","Conversation actions",()->{});composerMenu=menu;composerBusy=busy;menu.setEnabled(!busy);composer.addView(menu,new LinearLayout.LayoutParams(dp(48),dp(48)));
            draft=new EditText(this);draft.setTextColor(ink);draft.setHintTextColor(muted);draft.setTextSize(16*textScale);draft.setTypeface(proseFont);draft.setHint("Ask anything");draft.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE|InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);draft.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_FULLSCREEN);draft.setMinLines(1);draft.setMaxLines(viewportHeight>0&&viewportHeight<350?1:3);draft.setMinHeight(dp(48));draft.setBackgroundColor(Color.TRANSPARENT);draft.setPadding(dp(8),dp(10),dp(8),dp(10));draft.setText(ui.optString("draft"));composer.addView(draft,new LinearLayout.LayoutParams(0,-2,1));ImageButton submit=icon("arrow_up",busy?"Queue steer":"Send",()->dispatch("send"));submit.setEnabled(!ui.optBoolean("capture_active"));submit.setBackground(framed(accent,10));submit.setImageTintList(android.content.res.ColorStateList.valueOf(surface));composer.addView(submit,new LinearLayout.LayoutParams(dp(48),dp(48)));if(busy){ImageButton stop=icon("cancellation","Cancel",()->dispatch("cancel"));stop.setEnabled(!ui.optBoolean("capture_active"));stop.setBackground(framed(card,10));stop.setImageTintList(android.content.res.ColorStateList.valueOf(ink));LinearLayout.LayoutParams stopLp=new LinearLayout.LayoutParams(dp(48),dp(48));stopLp.leftMargin=dp(6);composer.addView(stop,stopLp);}LinearLayout.LayoutParams composerBounds=new LinearLayout.LayoutParams(-1,-2);composerBounds.setMargins(dp(8),0,dp(8),dp(8));contentSurface.addView(composer,composerBounds);
        }else if(busy)outer.addView(button("Cancel",()->dispatch("cancel")),new LinearLayout.LayoutParams(-1,dp(48)));
        if(busy&&state.optBoolean("mcp_client_resumable")&&state.optString("mcp_client_expected").startsWith("mcp_client_server:"))outer.addView(button("Pause server stream",()->dispatch("mcp_client_pause")),new LinearLayout.LayoutParams(-1,dp(48)));
        if(page.equals("chat"))applyChatGeometry(geometry);
        outer.setOnApplyWindowInsetsListener((view,insets)->{readContentInsets(insets);view.setPadding(dp(8)+insetLeft,insetTop,dp(8)+insetRight,dp(8)+insetBottom);queueViewport();return insets;});
        setContentView(scene);showSystemBarAppearance(dark);syncPlatformBack();outer.requestApplyInsets();JSONObject modal=ui.optJSONObject("modal");if(!browserOpen&&modal!=null)modal(modal);restoreHeldFocus();rememberLayout(ui);rendering=false;
    }
    private void composerChoices(View anchor){
        JSONArray actions=composerActions;if(actions==null||actions.length()==0)return;
        LinearLayout card=column();card.setPadding(dp(6),dp(6),dp(6),dp(6));
        AlertDialog menu=new AlertDialog.Builder(this).setView(card).create();
        try{for(int i=0;i<actions.length();i++){JSONObject action=actions.getJSONObject(i);String event=action.getString("event"),label=action.getString("label");LinearLayout row=row();row.setMinimumHeight(dp(48));row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(dp(12),0,dp(12),0);row.setBackground(submenuPillFace());ImageView glyph=new ImageView(this);glyph.setImageResource(getResources().getIdentifier(action.optString("icon"),"drawable",getPackageName()));glyph.setImageTintList(android.content.res.ColorStateList.valueOf(accent));row.addView(glyph,new LinearLayout.LayoutParams(dp(24),dp(24)));TextView name=label(label,16);name.setPadding(dp(12),0,0,0);row.addView(name,new LinearLayout.LayoutParams(0,-2,1));row.setOnClickListener(v->{menu.dismiss();dispatch(event);});LinearLayout.LayoutParams rowBounds=new LinearLayout.LayoutParams(dp(280),dp(48));rowBounds.bottomMargin=dp(6);card.addView(row,rowBounds);}}catch(JSONException problem){return;}
        composerMenuDialog=menu;ownDialogBack(menu,()->menu.dismiss());menu.setOnDismissListener(d->{if(composerMenuDialog==menu)composerMenuDialog=null;});menu.show();if(menu.getWindow()!=null){menu.getWindow().setBackgroundDrawable(panel(surface,12));}
    }
    private void applyChatGeometry(JSONObject geometry)throws Exception {
        if(chatBanner==null||activeComposer==null||draft==null)return;
        boolean compact=geometry.optBoolean("short_chat");int gap=geometry.getInt("chrome_gap"),height=geometry.getInt("header_height");
        LinearLayout.LayoutParams header=(LinearLayout.LayoutParams)chatBanner.getLayoutParams();header.height=dp(height);header.topMargin=compact?0:dp(6);header.bottomMargin=dp(gap);chatBanner.setLayoutParams(header);chatBanner.setVisibility(height==0?View.GONE:View.VISIBLE);
        if(conversationHeading!=null){int heading=geometry.getInt("conversation_header_height");conversationHeading.getLayoutParams().height=dp(heading);conversationHeading.setVisibility(heading==0?View.GONE:View.VISIBLE);}
        int status=geometry.getInt("chat_status_height");if(modelFooter!=null){modelFooter.getLayoutParams().height=dp(status==0?0:Math.max(status,2*lineHeight(12)+12));modelFooter.setVisibility(status==0?View.GONE:View.VISIBLE);}if(composerMenu!=null){composerMenu.setImageResource(R.drawable.addition);composerMenu.setContentDescription("Conversation actions");composerMenu.setTooltipText(composerMenu.getContentDescription());composerMenu.setEnabled(!composerBusy);composerMenu.setOnClickListener(v->composerChoices(v));}
        LinearLayout.LayoutParams bounds=(LinearLayout.LayoutParams)activeComposer.getLayoutParams();bounds.setMargins(dp(gap),0,dp(gap),dp(gap));activeComposer.setLayoutParams(bounds);
        draft.setPadding(dp(8),compact?0:dp(10),dp(8),compact?0:dp(10));draft.setMaxLines(compact?1:3);
    }
    private void monitor(LinearLayout parent,JSONObject model,JSONObject palette)throws Exception{
        StableScroll scroll=scroller();scroll.setFillViewport(true);scroll.setTag("monitor-scroll");
        LinearLayout body=column();body.setPadding(dp(2),dp(4),dp(2),dp(12));scroll.addView(body);parent.addView(scroll,new LinearLayout.LayoutParams(-1,-1));
        if(monitorScrollY>0)scroll.pin(monitorScrollY);
        scroll.setOnScrollChangeListener((view,x,y,oldX,oldY)->{if(!scroll.pinning())monitorScrollY=y;});
        TextView subtitle=label(model.optString("subtitle"),13);subtitle.setTextColor(muted);subtitle.setPadding(dp(8),dp(8),dp(8),dp(8));body.addView(subtitle);
        body.addView(button(model.optString("range_label","Average over…"),()->dispatch("monitor:range")));
        LinearLayout ranges=row();ranges.setBaselineAligned(false);int selected=model.optInt("window",10);
        for(int value:new int[]{5,10,25,50}){Button b=button(Integer.toString(value),()->dispatch("monitor:window:"+value));b.setContentDescription("Average over last "+value+" runs");b.setSelected(value==selected);b.setTextColor(value==selected?surface:ink);b.setBackground(framed(value==selected?accent:glass,8));LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);lp.setMargins(dp(2),dp(4),dp(2),dp(8));ranges.addView(b,lp);}body.addView(ranges,new LinearLayout.LayoutParams(-1,-2));
        JSONObject live=model.optJSONObject("live");if(live!=null)body.addView(monitorCard(live,palette),new LinearLayout.LayoutParams(-1,-2));
        JSONArray gauges=model.getJSONArray("gauges");
        boolean stack=getResources().getConfiguration().fontScale*textScale>1.3f||viewportWidth<600;
        for(int i=0;i<gauges.length();){
            LinearLayout pair=row();pair.setBaselineAligned(false);pair.setGravity(Gravity.TOP);
            int columns=stack?1:2;
            for(int c=0;c<columns&&i<gauges.length();c++,i++){LinearLayout panel=monitorCard(gauges.getJSONObject(i),palette);LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);lp.setMargins(dp(2),0,dp(2),dp(8));pair.addView(panel,lp);}
            body.addView(pair,new LinearLayout.LayoutParams(-1,-2));
        }
        JSONArray cards=model.getJSONArray("cards");
        for(int i=0;i<cards.length();i++){LinearLayout panel=monitorCard(cards.getJSONObject(i),palette);LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.setMargins(dp(2),0,dp(2),dp(8));body.addView(panel,lp);}
        JSONArray actions=model.getJSONArray("actions");for(int i=0;i<actions.length();i++){JSONObject a=actions.getJSONObject(i);body.addView(button(a.getString("label"),()->dispatch(a.optString("event"))));}
    }
    private LinearLayout monitorCard(JSONObject model,JSONObject palette)throws Exception{
        LinearLayout panel=column();panel.setBackground(framed(glass,12));panel.setPadding(dp(12),dp(12),dp(12),dp(12));
        TextView title=label(model.optString("title"),12);title.setTypeface(proseFont,Typeface.BOLD);title.setLetterSpacing(.06f);panel.addView(title);
        if(model.has("value")){TextView value=label(model.optString("value"),23);value.setTypeface(proseFont,Typeface.BOLD);value.setTextColor(accent);value.setPadding(0,dp(6),0,0);panel.addView(value);if(model.optString("id").equals("local_rate"))rateValue=value;}
        JSONObject drawing=model.optJSONObject("visual");
        if(model.optString("kind").equals("gauge")){
            LinearLayout detail=row();detail.setBaselineAligned(false);detail.setGravity(Gravity.TOP);
            TextView note=label(model.optString("caption"),12);note.setTextColor(muted);note.setPadding(0,dp(6),dp(8),0);detail.addView(note,new LinearLayout.LayoutParams(0,-2,1));
            if(drawing!=null){Diagram diagram=new Diagram(this,drawing,palette,event->dispatch(event));detail.addView(diagram,new LinearLayout.LayoutParams(dp(112),-2));if(model.optString("id").equals("local_rate"))rateDiagram=diagram;}
            panel.addView(detail,new LinearLayout.LayoutParams(-1,-2));if(model.optString("id").equals("local_rate"))rateCaption=note;
            return panel;
        }
        if(drawing!=null){Diagram diagram=new Diagram(this,drawing,palette,event->dispatch(event));panel.addView(diagram,new LinearLayout.LayoutParams(-1,-2));if(model.optString("id").equals("local_rate"))rateDiagram=diagram;}
        JSONArray legend=model.optJSONArray("legend");if(legend!=null)for(int i=0;i<legend.length();i++){JSONObject item=legend.getJSONObject(i);TextView text=label("● "+item.optString("label"),12);text.setTextColor(Color.parseColor(palette.optString(item.optString("color"),"#A2BCC5")));panel.addView(text);}
        TextView note=label(model.optString("caption"),12);note.setTextColor(muted);note.setPadding(0,dp(6),0,0);panel.addView(note);if(model.optString("id").equals("local_rate"))rateCaption=note;
        return panel;
    }
    /** The add and edit connection forms. Their actions are drawn by the page, so a platform fill sheet must not cover them. */
    private boolean connectionForm(){String screen=state==null?"":state.optString("dialog");return screen.equals("mcp_client_new")||screen.equals("mcp_client_settings");}
    /** Decline platform save and fill on one connection field. The token stays masked. */
    private void declineFill(EditText field){field.setSaveEnabled(false);if(android.os.Build.VERSION.SDK_INT>=26)field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);}
    /** End any fill session already open when the connection form appears. */
    private void dismissFillSession(){if(android.os.Build.VERSION.SDK_INT<26)return;android.view.autofill.AutofillManager manager=getSystemService(android.view.autofill.AutofillManager.class);if(manager!=null)manager.cancel();}
    private void modal(JSONObject model) throws Exception {
        LinearLayout content=column();content.setBackgroundColor(surface);content.setPadding(dp(16),dp(12),dp(16),dp(12));JSONArray definitions=model.optJSONArray("fields");
        if(definitions!=null){ArrayList<JSONObject> ordered=new ArrayList<>();for(int i=0;i<definitions.length();i++){JSONObject f=definitions.getJSONObject(i);if(f.optString("kind").equals("choice")||f.optString("kind").equals("editable_choice"))ordered.add(f);}for(int i=0;i<definitions.length();i++){JSONObject f=definitions.getJSONObject(i);if(!f.optString("kind").equals("choice")&&!f.optString("kind").equals("editable_choice"))ordered.add(f);}for(JSONObject f:ordered){String name=f.getString("key"),kind=f.optString("kind"),value=f.optString("value");
            if(kind.equals("choice")||kind.equals("editable_choice")){TextView fieldLabel=label(f.optString("label"),12);fieldLabel.setContentDescription(f.optString("label"));content.addView(fieldLabel);JSONArray choices=f.getJSONArray("options");ChoicePills select=new ChoicePills(this);select.room(choiceRoom());for(int j=0;j<choices.length();j++){JSONObject option=choices.getJSONObject(j);select.option(option.getString("label"),option.getString("value"));}select.select(value);LinearLayout.LayoutParams choiceBounds=new LinearLayout.LayoutParams(-1,-2);choiceBounds.setMargins(0,dp(4),0,dp(12));content.addView(select,choiceBounds);fields.put(name,select);if(kind.equals("editable_choice")){EditText entry=new DialogField(this);entry.setText(value);entry.setTextColor(ink);entry.setSingleLine(true);entry.setHint("Type a model ID");entry.setMinHeight(dp(48));content.addView(entry,new LinearLayout.LayoutParams(-1,-2));select.listener=chosen->entry.setText(chosen);fields.put(name,entry);}}
            else if(kind.equals("check")){CheckBox c=new CheckBox(this);c.setText(f.optString("label"));c.setTextColor(ink);c.setTypeface(proseFont);c.setTextSize(14*textScale);c.setChecked(value.equals("true"));c.setMinHeight(dp(48));c.setPadding(dp(8),dp(8),dp(8),dp(8));content.addView(c,new LinearLayout.LayoutParams(-1,-2));fields.put(name,c);}
            else{TextView fieldLabel=label(f.optString("label"),12);content.addView(fieldLabel);if(kind.equals("readonly")){TextView t=label(value,13);t.setTextIsSelectable(true);t.setTypeface(proseFont);content.addView(t);}
                else if(kind.equals("qr")){
                    final String[] qrRows=value.split("\n");
                    View qrView=new View(this){
                        final android.graphics.Paint p=new android.graphics.Paint();
                        @Override protected void onMeasure(int ws,int hs){int s=Math.min(View.MeasureSpec.getSize(ws),dp(220));setMeasuredDimension(s,s);}
                        @Override protected void onDraw(android.graphics.Canvas c){
                            p.setColor(Color.WHITE);c.drawRect(0,0,getWidth(),getHeight(),p);
                            int n=qrRows.length;if(n==0)return;
                            int total=n+4;float cell=(float)Math.min(getWidth(),getHeight())/total;
                            float ox=(getWidth()-cell*total)/2f,oy=(getHeight()-cell*total)/2f;
                            p.setColor(Color.BLACK);
                            for(int r=0;r<n;r++){String row=qrRows[r];for(int col=0;col<row.length();col++){if(row.charAt(col)=='1')c.drawRect(ox+(col+2)*cell,oy+(r+2)*cell,ox+(col+3)*cell,oy+(r+3)*cell,p);}}
                        }
                    };
                    LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(220),dp(220));lp.gravity=Gravity.CENTER_HORIZONTAL;lp.setMargins(0,dp(8),0,dp(12));content.addView(qrView,lp);
                }
                else{EditText e=new DialogField(this);e.setId(View.generateViewId());fieldLabel.setLabelFor(e.getId());e.setHint(f.optString("label"));e.setMinHeight(dp(48));e.setTextSize(15*textScale);e.setTypeface(proseFont);e.setTextColor(ink);e.setText(value);if(name.equals("endpoint"))e.setHint("Local IP → http://; explicit https:// is kept");e.setHintTextColor(muted);e.setBackgroundTintList(new android.content.res.ColorStateList(new int[][]{new int[]{android.R.attr.state_focused},new int[]{}},new int[]{accent,muted}));e.setSingleLine(!kind.equals("multiline"));if(kind.equals("secret")){e.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);}else if(kind.equals("uri"))e.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_URI);else if(kind.equals("number"))e.setInputType(InputType.TYPE_CLASS_NUMBER);else if(kind.equals("multiline")){e.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE);e.setMinLines(5);e.setGravity(Gravity.TOP);}if(connectionForm()&&(name.equals("name")||name.equals("endpoint")||name.equals("key")))declineFill(e);content.addView(e,new LinearLayout.LayoutParams(-1,-2));fields.put(name,e);}}
        }}
        String formScreen=state==null?"":state.optString("dialog");
        String saveEvent=formScreen.equals("profile")?"profile_save":formScreen.equals("agent_editor")?"agent_save":"";
        JSONArray actions=model.optJSONArray("buttons");if(actions!=null)for(int i=0;i<actions.length();i++){JSONObject b=actions.getJSONObject(i);String event=b.getString("event");if(event.equals(saveEvent))continue;Button control=button(b.getString("label"),()->{if(event.equals("conversation_export"))export();else if(event.equals("phone_files"))browseDeviceFiles();else dispatch(event);});control.setEnabled(b.optBoolean("enabled",true));control.setAlpha(control.isEnabled()?1f:.45f);if(submenuPills(model)){control.setBackground(submenuPillFace());control.setGravity(Gravity.CENTER);control.setTextColor(accent);control.setSingleLine(false);control.setPadding(dp(16),dp(8),dp(16),dp(8));control.setMinHeight(dp(48));control.setMinimumHeight(dp(48));LinearLayout.LayoutParams actionBounds=new LinearLayout.LayoutParams(-1,-2);actionBounds.setMargins(0,dp(4),0,dp(4));content.addView(control,actionBounds);}else if(model.optString("presentation").equals("list")){control.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);control.setTextColor(ink);control.setPadding(dp(12),dp(8),dp(12),dp(8));control.setMinHeight(dp(48));control.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf((accent&0x00ffffff)|0x33000000),new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT),null));content.addView(control,new LinearLayout.LayoutParams(-1,-2));View line=new View(this);line.setBackgroundColor(border);content.addView(line,new LinearLayout.LayoutParams(-1,dp(1)));}else{control.setPadding(dp(12),dp(8),dp(12),dp(8));LinearLayout.LayoutParams actionBounds=new LinearLayout.LayoutParams(-1,-2);actionBounds.setMargins(0,dp(4),0,dp(4));content.addView(control,actionBounds);}}
        String screen=state==null?"":state.optString("dialog");
        if(screen.equals("phone_access")||screen.equals("phone_locations")){
            content.addView(button("Device files",this::deviceFiles));
            content.addView(label(deviceRootLabel(),13));
            boolean pending=deviceRootStatus.equals("checking");
            Button rootControl=button(pending?"Checking Device root":deviceRootEnabled?"Disable Device root":"Enable Device root",
                ()->rootAccess(!deviceRootEnabled));rootControl.setEnabled(!pending);rootControl.setAlpha(pending?.55f:1f);content.addView(rootControl);
        }
        StableScroll scroll=scroller();scroll.setTag("dialog-scroll");scroll.addView(content);
        TextView title=label(model.optString("title"),20);title.setTypeface(proseFont,Typeface.BOLD);title.setBackgroundColor(surface);title.setPadding(dp(24),dp(20),dp(24),dp(12));
        AlertDialog.Builder builder=new AlertDialog.Builder(this).setCustomTitle(title).setView(scroll).setNegativeButton(model.optString("close_label","Close"),(d,w)->dispatch("close"));
        if(!saveEvent.isEmpty()){builder.setPositiveButton("Save",(d,w)->dispatch(saveEvent));}
        int saved=pendingDialogScroll;pendingDialogScroll=-1;if(saved>0)scroll.pin(saved);
        dialog=builder.create();dialogScroll=scroll;dialogIdentity=modalIdentity(model);dialog.setOnCancelListener(d->{if(!rendering&&!backHandling)dispatch("close");});ownDialogBack(dialog,()->{if(!rendering)dispatch("close");});dialog.show();if(screen.equals("mcp_client_new")||screen.equals("mcp_client_settings"))dismissFillSession();
        for(int id:new int[]{AlertDialog.BUTTON_NEGATIVE,AlertDialog.BUTTON_POSITIVE,AlertDialog.BUTTON_NEUTRAL}){Button control=dialog.getButton(id);if(control!=null){control.setTextColor(accent);control.setMinHeight(dp(48));if(control.getParent() instanceof View)((View)control.getParent()).setBackgroundColor(surface);}}
        if(dialog.getWindow()!=null)prepareDialogWindow(dialog.getWindow());

    }
    private static byte[] read(InputStream in,int max) throws IOException {ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buffer=new byte[8192];int n;while((n=in.read(buffer))!=-1){if(n<0||max<n||out.size()>max-n)throw new IOException("Input exceeds size limit");out.write(buffer,0,n);}return out.toByteArray();}
    private void loadWallpaper(String value,ImageView target){
        workers.execute(()->{try{Uri uri=Uri.parse(value);android.graphics.BitmapFactory.Options options=new android.graphics.BitmapFactory.Options();options.inJustDecodeBounds=true;try(InputStream input=getContentResolver().openInputStream(uri)){android.graphics.BitmapFactory.decodeStream(input,null,options);}if(options.outWidth<=0||options.outHeight<=0||options.outWidth>32768||options.outHeight>32768)throw new IOException("Unsupported background image");options.inSampleSize=1;while(Math.max(options.outWidth,options.outHeight)/options.inSampleSize>2048)options.inSampleSize*=2;options.inJustDecodeBounds=false;android.graphics.Bitmap bitmap;try(InputStream input=getContentResolver().openInputStream(uri)){bitmap=android.graphics.BitmapFactory.decodeStream(input,null,options);}if(bitmap==null)throw new IOException("Cannot read background image");runOnUiThread(()->{if(closed)return;customWallpaper=bitmap;customWallpaperUri=value;target.setImageBitmap(bitmap);});}catch(Exception problem){runOnUiThread(()->{if(!closed)Toast.makeText(this,"Background unavailable: "+safe(problem),Toast.LENGTH_LONG).show();});}});
    }
    private byte[] exchangeWire(JSONObject command) throws Exception {
        String host=command.getString("host");int port=command.getInt("port");Socket raw=new Socket();raw.connect(new InetSocketAddress(host,port),15000);raw.setSoTimeout(120000);Socket connection=raw;
        try{if(command.optBoolean("tls")){SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,command.optString("tls_host",host),port,true);SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");if(command.has("tls_host"))params.setServerNames(Collections.singletonList(new SNIHostName(command.getString("tls_host"))));tls.setSSLParameters(params);tls.startHandshake();connection=tls;}connection.getOutputStream().write(command.getString("wire").getBytes(StandardCharsets.ISO_8859_1));connection.getOutputStream().flush();ByteArrayOutputStream got=new ByteArrayOutputStream();byte[] buffer=new byte[8192];int n;while((n=connection.getInputStream().read(buffer))!=-1){if(got.size()+n>8*1024*1024)throw new IOException("Parallel reply exceeds 8 MiB");got.write(buffer,0,n);}return got.toByteArray();}finally{try{connection.close();}catch(IOException ignored){}}
    }
    private JSONObject exchangeWireResult(JSONObject command){
        Socket raw=null,connection=null;boolean sent=false;
        try{
            String host=command.getString("host");int port=command.getInt("port");raw=new Socket();raw.connect(new InetSocketAddress(host,port),15000);raw.setSoTimeout(120000);connection=raw;
            if(command.optBoolean("tls")){SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,command.optString("tls_host",host),port,true);SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");if(command.has("tls_host"))params.setServerNames(Collections.singletonList(new SNIHostName(command.getString("tls_host"))));tls.setSSLParameters(params);tls.startHandshake();connection=tls;}
            sent=true;connection.getOutputStream().write(command.getString("wire").getBytes(StandardCharsets.ISO_8859_1));connection.getOutputStream().flush();ByteArrayOutputStream got=new ByteArrayOutputStream();byte[] buffer=new byte[8192];int n;while((n=connection.getInputStream().read(buffer))!=-1){if(got.size()+n>8*1024*1024)throw new IOException("Parallel reply exceeds 8 MiB");got.write(buffer,0,n);}return new JSONObject().put("ok",true).put("sent",true).put("data",Base64.encodeToString(got.toByteArray(),Base64.NO_WRAP));
        }catch(Exception problem){try{return new JSONObject().put("ok",false).put("sent",sent).put("error",safe(problem));}catch(JSONException impossible){return new JSONObject();}}
        finally{if(connection!=null)try{connection.close();}catch(IOException ignored){}if(raw!=null&&raw!=connection)try{raw.close();}catch(IOException ignored){}}
    }
    private void installApk(String chat, Uri document, String workspace, String path){
        try{
            workers.execute(()->{
                boolean committed=false;
                try(InputStream input=document!=null?getContentResolver().openInputStream(document):workspaceApk(workspace,path)){
                    if(input==null)throw new IOException("Could not open the selected APK");
                    PackageInstall.install(this,input,null,chat);
                    committed=true;
                }catch(Exception failure){
                    if(!committed)runOnUiThread(()->apkInstallFailed(chat,failure));
                }
            });
        }catch(java.util.concurrent.RejectedExecutionException failure){apkInstallFailed(chat,failure);}
    }

    private InputStream workspaceApk(String workspace,String path)throws IOException{
        File directory=new File(workspace).getCanonicalFile();
        File file=new File(directory,path).getCanonicalFile();
        if(new File(path).isAbsolute()||!file.toPath().startsWith(directory.toPath())||file.equals(directory)){
            throw new IOException("Enter the APK path relative to the current workspace");
        }
        return new java.io.FileInputStream(file);
    }

    void apkInstallFailed(String chat,Exception failure){
        apkInstallResult(chat,"APK installation failed: "+safe(failure),true);
    }

    boolean apkResultsReady(){return state!=null&&!closed;}

    void apkInstallResult(String chat,String message,boolean failed){
        try{
            dispatch("apk_install_result",new JSONObject().put("apk_chat",chat).put("apk_message",message).put("apk_failed",failed));
        }catch(JSONException invalid){
            Toast.makeText(this,message,Toast.LENGTH_LONG).show();
        }
    }

    private final PairingReply pairingReply = new PairingReply(this);
    private String pairingJob;
    void submitPairingCode(String id,String code) {
        if(state==null || !state.optString("dialog").equals("phone_pairing"))return;
        JSONObject pairing=state.optJSONObject("phone_pairing");
        if(pairing==null || !id.equals(pairing.optString("id")))return;
        try{dispatch("phone_pairing_apply",new JSONObject().put("phone_pairing_code",code));}
        catch(JSONException error){throw new IllegalStateException(error);}
    }
    private void runPairing(JSONObject effect) throws Exception {
        String id=effect.getString("id");
        if(id.equals(pairingJob))return;
        JSONObject request=new JSONObject().put("op","check_phone_pairing").put("state",state)
            .put("id",id).put("phone_pairing_code",effect.getString("phone_pairing_code"));
        pairingJob=id;
        workers.execute(()->{
            JSONObject result=new JSONObject();
            try{
                result.put("id",id);
                result.put("answer",Core.call(request));
            }catch(Exception error){
                try{result.put("error",String.valueOf(error.getMessage()));}catch(JSONException ignored){}
            }
            runOnUiThread(()->{
                if(closed || !id.equals(pairingJob))return;
                pairingJob=null;
                dispatch("phone_pairing_result",result);
                if(result.has("error"))pairingReply.retry(id,result.optString("error"));else pairingReply.close();
            });
        });
    }

    private void effect(JSONObject e) throws Exception {
        if(media.handle(e))return;
        String kind=e.getString("kind");
        JSONObject calendarArgs=e.optJSONObject("args");
        if(kind.equals("tool") && e.optBoolean("android_ui") && "device_phone".equals(e.optString("tool")) &&
            calendarArgs!=null && "calendar_save".equals(calendarArgs.optString("action")) &&
            !CalendarProvider.granted(this) && !e.optBoolean("calendar_permission_returned")){
            pendingCalendarEffect=e.toString();
            requestPermissions(new String[]{android.Manifest.permission.READ_CALENDAR,android.Manifest.permission.WRITE_CALENDAR},58);
            return;
        }
        if(kind.equals("direct_ui_settings")){
            startActivity(new Intent(android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS));return;
        }
        // R1/R15 Android OS boundary: device credential gate (KeyguardManager),
        // Camera2 Y-plane frame grab (decoding runs in Rust core/qr.rs),
        // OS speech recognizer, SAF file picker/saver, and NotificationManager
        // channels have no NDK/Rust entry points. All protocol and state logic
        // stays in core/remote_controller.rs and core/qr.rs.
        if(kind.equals("remote_unlock")){
            android.app.KeyguardManager km=(android.app.KeyguardManager)getSystemService(KEYGUARD_SERVICE);
            Intent confirm=km==null?null:km.createConfirmDeviceCredentialIntent("Unlock RLLM Remote","Confirm your screen lock or biometrics to access linked hosts.");
            if(confirm==null)dispatch("rc_unlocked");
            else startActivityForResult(confirm,RC_UNLOCK);
            return;
        }
        if(kind.equals("remote_qr_scan")){
            if(checkSelfPermission(android.Manifest.permission.CAMERA)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
                requestPermissions(new String[]{android.Manifest.permission.CAMERA},RC_CAMERA_PERM);
            }else{
                startRemoteQrCapture();
            }
            return;
        }
        if(kind.equals("remote_dictate")){
            try{
                Intent intent=new Intent(android.speech.RecognizerIntent.ACTION_RECOGNIZE_SPEECH)
                    .putExtra(android.speech.RecognizerIntent.EXTRA_LANGUAGE_MODEL,android.speech.RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
                startActivityForResult(intent,RC_DICTATE);
            }catch(Exception unavailable){
                Toast.makeText(this,"Speech dictation is not available on this device",Toast.LENGTH_LONG).show();
            }
            return;
        }
        if(kind.equals("rc_file_pick")){
            pendingRcPickCmd=e.optString("cmd");
            pendingRcPickKey=e.optString("key");
            try{
                Intent picker=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*")
                    .addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivityForResult(picker,RC_FILE_PICK);
            }catch(RuntimeException failure){
                pendingRcPickCmd="";pendingRcPickKey="";
                Toast.makeText(this,"Could not open file picker: "+safe(failure),Toast.LENGTH_LONG).show();
            }
            return;
        }
        if(kind.equals("remote_download_ready")){
            pendingRcDownloadName=e.optString("name","download.bin");
            pendingRcDownloadB64=e.optString("data_base64");
            try{
                Intent save=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("*/*")
                    .addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,pendingRcDownloadName);
                startActivityForResult(save,RC_DOWNLOAD_SAVE);
            }catch(RuntimeException failure){
                pendingRcDownloadName="";pendingRcDownloadB64="";
                Toast.makeText(this,"Could not save file: "+safe(failure),Toast.LENGTH_LONG).show();
            }
            return;
        }
        if(kind.equals("remote_notify")){
            TurnService.postRemoteAlert(this,e.optString("channel"),e.optString("title"),e.optString("summary"));
            return;
        }
        if(kind.equals("phone_pairing_settings")){pairingReply.open(e.getString("id"));return;}
        if(kind.equals("phone_pairing_run")){runPairing(e);return;}
        if(kind.equals("aicore")){startAiCoreEffect(e);return;}
        if(kind.equals("apk_install")){
            String chat=e.getString("chat");
            if(e.has("path")){
                installApk(chat,null,root(),e.getString("path"));
            }else{
                apkPickerChat=chat;
                try{
                    Intent picker=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("application/vnd.android.package-archive")
                        .addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    startActivityForResult(picker,PICK_APK);
                }catch(RuntimeException failure){
                    apkPickerChat="";
                    apkInstallFailed(chat,failure);
                }
            }
            return;
        }
        if(kind.equals("parallel")){final JSONObject job=new JSONObject(e.toString());final int token=++generation;workers.execute(()->{
            ExecutorService lanes=null;
            try{
                JSONArray requests=job.getJSONArray("requests");if(requests.length()>8)throw new IOException("Too many parallel requests");
                JSONArray results=new JSONArray();for(int i=0;i<requests.length();i++)results.put(i,JSONObject.NULL);
                if(requests.length()>0){
                    lanes=Executors.newFixedThreadPool(Math.min(8,requests.length()));
                    ArrayList<Future<JSONObject>> pending=new ArrayList<>();
                    for(int i=0;i<requests.length();i++){final JSONObject request;try{request=requests.getJSONObject(i);}catch(Exception problem){pending.add(lanes.submit(()->new JSONObject().put("ok",false).put("sent",false).put("error",safe(problem))));continue;}pending.add(lanes.submit(()->{
                        if(!alive(token))return new JSONObject().put("ok",false).put("sent",false).put("error","Parallel request was interrupted");
                        return exchangeWireResult(request);
                    }));}
                    for(int i=0;i<pending.size();i++){
                        try{results.put(i,pending.get(i).get());}
                        catch(InterruptedException interrupted){Thread.currentThread().interrupt();results.put(i,new JSONObject().put("ok",false).put("sent",true).put("error","Parallel request was interrupted"));}
                        catch(ExecutionException problem){results.put(i,new JSONObject().put("ok",false).put("sent",true).put("error",safe(problem.getCause()==null?problem:problem.getCause())));}
                    }
                }
                if(alive(token)){JSONObject extra=new JSONObject().put("purpose","parallel").put("consult",job.optString("consult")).put("results",results);runOnUiThread(()->{if(!closed)dispatch("parallel_result",extra);});}
            }catch(Exception problem){runOnUiThread(()->{if(!closed)try{dispatch("failure",new JSONObject().put("purpose","parallel").put("error",safe(problem)));}catch(Exception ignored){}});}
            finally{if(lanes!=null)lanes.shutdownNow();}
        });return;}
        if(kind.equals("storage_policy")){if(!sourceAllowed(activeStorageProvider)){for(Socket socket:activeConnections)try{socket.close();}catch(IOException ignored){}for(android.os.CancellationSignal signal:documentSignals)signal.cancel();}return;}
        if(kind.equals("workspace_selected")){stopService(new Intent(this,Gateway.class));return;}
        if(kind.equals("microphone_permissions")){startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",getPackageName(),null)));return;}
        if(kind.equals("verification_browser")){
            try{startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(e.getString("url"))).addCategory(Intent.CATEGORY_BROWSABLE));}
            catch(Exception unavailable){dispatch("verification_unavailable");}
            return;
        }
        if(kind.equals("oauth_browser")){try{Intent intent=new Intent(Intent.ACTION_VIEW,Uri.parse(e.getString("url"))).addCategory(Intent.CATEGORY_BROWSABLE);startActivity(intent);}catch(Exception unavailable){dispatch("oauth_cancel");Toast.makeText(this,"Authorization browser could not open; existing credentials remain",Toast.LENGTH_LONG).show();}return;}
        if(kind.equals("cloud_account")){try{startActivity(new Intent(android.provider.Settings.ACTION_ADD_ACCOUNT));}catch(android.content.ActivityNotFoundException unavailable){Toast.makeText(this,"Open account setup in your document provider app",Toast.LENGTH_LONG).show();}return;}
        if(kind.equals("cloud_document")){String ticket=e.getString("ticket");if(!cloudTicket.isEmpty()){dispatch("cloud_failure",cloudResponse(ticket,new JSONObject().put("error","Close the existing document picker before opening another")));return;}cloudTicket=ticket;try{Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);JSONObject selected=state.optJSONObject("cloud_document");if(selected!=null&&!selected.optString("uri").isEmpty())intent.putExtra(DocumentsContract.EXTRA_INITIAL_URI,Uri.parse(selected.optString("uri")));startActivityForResult(intent,49);}catch(Exception problem){cloudTicket="";dispatch("cloud_failure",cloudResponse(ticket,new JSONObject().put("error",safe(problem))));}return;}
        if(kind.equals("cloud_release")){String ticket=e.getString("ticket");try{if(activeStorageProvider.equals("cloud"))for(android.os.CancellationSignal signal:documentSignals)signal.cancel();JSONArray released=DocumentAccess.release(getContentResolver(),e.optJSONArray("uris"),state.optString("phone_uri"));dispatch("cloud_release_result",cloudResponse(ticket,new JSONObject().put("released",released)));}catch(Exception problem){dispatch("cloud_failure",cloudResponse(ticket,new JSONObject().put("error",safe(problem))));}return;}
        if(kind.equals("cloud_open")){Uri uri=Uri.parse(e.getString("uri"));selectedDocumentAccess(uri);startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(uri,e.optString("mime","application/octet-stream")).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));return;}
        if(kind.equals("cloud_read")){final Uri uri=Uri.parse(e.getString("uri"));final String ticket=e.getString("ticket");final int token=generation;activeStorageProvider="cloud";workers.execute(()->{try{selectedDocumentAccess(uri);byte[] bytes=pickedDocumentBytes(uri,Integer.MAX_VALUE,token);selectedDocumentAccess(uri);String content=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();if(content.indexOf('\0')>=0)throw new IOException("Choose Read text for a UTF-8 document");runOnUiThread(()->{if(!closed)try{dispatch("cloud_text_result",cloudResponse(ticket,new JSONObject().put("content",content)));}catch(JSONException ignored){}});}catch(Exception problem){runOnUiThread(()->{if(!closed)try{dispatch("cloud_failure",cloudResponse(ticket,new JSONObject().put("error",safe(problem))));}catch(JSONException ignored){}});}});return;}
        activeStorageProvider=storageProvider(e);if(!sourceAllowed(activeStorageProvider))throw new IOException("Source access is off in Setup");if(e.optString("tree").startsWith("content://")){Uri tree=Uri.parse(e.optString("tree"));documentSourceAccess(tree);if(providerDocument(tree))activeStorageProvider="cloud";}

        JSONArray cleanup=e.optJSONArray("mcp_cleanup");e.remove("mcp_cleanup");e.remove("mcp_abort_cleanup");if(cleanup!=null)queueMcpCleanup(cleanup,android.os.SystemClock.elapsedRealtime()+2000);
        if(kind.equals("mcp_cleanup"))return;
        if(kind.equals("project_clear")){documentJobs.execute(()->{try{transferStore.clear(key(),e.getString("ticket"));runOnUiThread(()->{if(!closed)try{dispatch("project_cleared",new JSONObject().put("ticket",e.getString("ticket")).put("purpose",e.getString("purpose")));}catch(Exception problem){Toast.makeText(this,safe(problem),Toast.LENGTH_LONG).show();}});}catch(Exception problem){runOnUiThread(()->{if(!closed)try{dispatch("failure",new JSONObject().put("purpose",e.optString("purpose")).put("error",safe(problem)));}catch(Exception ignored){}});}});return;}
        if(kind.equals("document_export")){stageExport(e,e.getString("content").getBytes(StandardCharsets.UTF_8),null);return;}
        if(kind.equals("export_picker")){openSavedExport(e.getString("ticket"));return;}
        if(kind.equals("export_cancel")){cancelledExports.add(e.getString("ticket"));cancelExportDocuments();return;}
        if(kind.equals("export_discard")){String ticket=e.getString("ticket");documentJobs.execute(()->{try{exportStore.clear(key(),ticket);cancelledExports.remove(ticket);exportEvent("export_discarded",ticket,null);}catch(Exception problem){exportEvent("export_failed",ticket,safe(problem));}});return;}
        if(kind.equals("gateway_start")){if(android.os.Build.VERSION.SDK_INT>=33&&checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=android.content.pm.PackageManager.PERMISSION_GRANTED)requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},45);startForegroundService(new Intent(this,Gateway.class).putExtra("config",e.getJSONObject("config").toString()));return;}
        if(kind.equals("gateway_stop")){stopService(new Intent(this,Gateway.class));return;}
        if(kind.equals("mcp_pause")){mcpPauseOwner=e.getString("owner");for(Socket socket:activeConnections)try{socket.close();}catch(IOException ignored){}return;}
        if(kind.equals("cancel")){cancelAiCore();if(e.optBoolean("voice_only"))media.stopVoice();else media.cancel();pageDeadline.clear();mcpPauseOwner="";JSONObject pending=state.optJSONObject("export_pending");if(pending!=null)cancelledExports.add(pending.optString("ticket"));stopExecution();generation++;TurnService.abort();cancelDocuments();for(Socket socket:activeConnections)try{socket.close();}catch(IOException ignored){}Core.call(new JSONObject().put("op","cancel_tool"));return;}
        if(kind.equals("wallpaper_picker")){Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("image/*").addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);startActivityForResult(intent,47);return;}
        if(kind.equals("app_usage_settings")){
            try{startActivity(new Intent(android.provider.Settings.ACTION_USAGE_ACCESS_SETTINGS));}
            catch(android.content.ActivityNotFoundException|SecurityException unavailable){showNotice(new AlertDialog.Builder(this).setTitle("Usage settings unavailable").setMessage("This Android device has no handler for Usage access settings. Open system Settings manually; no usage observation was started.").setPositiveButton("Close",null));}return;
        }
        if(kind.equals("app_observation")){
            final int token=generation;final JSONObject command=new JSONObject(e.toString());
            final JSONObject result=appBinding(command);final boolean usage=command.optString("operation").equals("usage");
            try{appJobs.execute(()->{
                try{appObservationOwner(command,token);if(usage){usageActive(command,token);result.put("data",Usage.read(this,command,()->appObservationOwner(command,token),()->usageActive(command,token)));}else result.put("data",appObservation(command,token));}
                catch(Exception problem){try{result.remove("data");result.put("error",safe(problem));}catch(JSONException ignored){}}
                runOnUiThread(()->{
                    try{appObservationOwner(command,token);}catch(IOException stale){return;}
                    if(usage)try{usageActive(command,token);}catch(Exception unavailable){try{result.remove("data");result.put("error",safe(unavailable)).put("grant_error",true);}catch(JSONException ignored){}}
                    dispatch("apps_result",result);
                });
            });}catch(java.util.concurrent.RejectedExecutionException unavailable){dispatch("apps_result",result.put("error","App observation worker is unavailable"));}return;
        }
        if(kind.equals("phone_access_request")){requestPhoneAccess();return;}
        if(kind.equals("document_tree")){Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);startActivityForResult(intent,43);return;}
        if(kind.equals("document_zip")){pendingImport=null;Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("application/zip").addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(intent,45);return;}
        if(kind.equals("conversation_document")){Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("application/json").addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(intent,46);return;}
        if(kind.equals("archive_clear")){pendingImport=null;return;}
        if(kind.equals("document")){
            documentTicket=e.getString("document_ticket");documentGeneration=generation;
            if(pendingDeviceProviderDocument!=null){
                Uri uri=pendingDeviceProviderDocument;int flags=pendingDeviceProviderFlags;boolean acquired=pendingDeviceProviderGrant;
                pendingDeviceProviderDocument=null;pendingDeviceProviderFlags=0;pendingDeviceProviderGrant=false;
                readPickedAttachment(uri,documentTicket,documentGeneration,Integer.MAX_VALUE,acquired);return;
            }
            DeviceBrowser browser=deviceBrowser;
            if(browser!=null&&browser.selectedItem!=null){
                try{readPickedAttachment(browser.entryUri(browser.selectedItem),documentTicket,documentGeneration,Integer.MAX_VALUE,false);}
                catch(Exception problem){failPickedAttachment(documentTicket,documentGeneration,problem);}
                return;
            }
            try{Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(intent,41);}
            catch(android.content.ActivityNotFoundException|SecurityException problem){String failedTicket=documentTicket;documentTicket="";dispatch("document_failure",new JSONObject().put("document_ticket",failedTicket).put("error",safe(problem)));}
            return;
        }
        if(kind.equals("network")&&e.optString("purpose").equals("project_file"))pendingImport=null;
        final boolean model=kind.equals("network")&&e.optString("purpose").equals("model");
        final int token=model?TurnService.nextToken():++generation;
        final long started=android.os.SystemClock.elapsedRealtime();
        if(model){turnActive=true;turnTicket=e.optString("model_ticket");startRateClock(token,turnTicket,started);protectionNoted=false;try{startModelTurn(e,token,started);}catch(Exception unavailable){turnProtectionLost("");}askReplyNotifications();}
        final java.util.concurrent.ExecutorService lane=model?TurnService.workers():workers;
        final java.util.concurrent.ScheduledExecutorService laneDeadlines=model?TurnService.deadlines():deadlines;
        try{lane.execute(()->{final boolean[] sending={false};final boolean[] streaming={false};final long[] metrics={0,-1,-1,-1};long snapshotHandle=0;boolean chunkedSnapshot=false;try{JSONObject work=e;String operation=kind;
            if(kind.equals("project_payload")){JSONObject stored=documentJobs.submit(()->transferStore.load(key())).get();if(stored==null||stored.has("cleared_ticket"))throw new IOException("Pending snapshot is missing or cleared");
                chunkedSnapshot=stored.optInt("version")==2;
                if(chunkedSnapshot)work=(JSONObject)Core.call(new JSONObject().put("op","project_chunks").put("action","open").put("record",e.getJSONObject("record")).put("stored",stored.getJSONObject("record")));
                else work=(JSONObject)Core.call(new JSONObject().put("op","project_payload").put("record",e.getJSONObject("record")).put("stored",stored.getJSONObject("record")).put("archive",stored.getString("payload")));
                snapshotHandle=work.getLong("snapshot_handle");operation=work.getString("kind");}
            if(!alive(token))throw new IOException("Cancelled before transfer");final JSONObject command=work;activeStorageProvider=storageProvider(command);if(!sourceAllowed(activeStorageProvider))throw new IOException("Source access is off in Setup");JSONObject result=new JSONObject();String callback;
            if(operation.equals("network")&&chunkedSnapshot){result=transferNetwork(command,token);snapshotHandle=0;callback="network_result";
            }else if(operation.equals("network")){String host=command.getString("host");int port=command.getInt("port");long transportDeadline=transportDeadline(command,started,model);networkActive(token,transportDeadline);
                long searchDelay=command.optLong("search_delay_ms",0);
                if(searchDelay>0){Thread.sleep(Math.min(4000,searchDelay));networkActive(token,transportDeadline);}
                Socket raw=new Socket();if(model)TurnService.track(token,raw);else activeConnections.add(raw);ScheduledFuture<?> timeout=null;
                try{timeout=laneDeadlines.schedule(()->{try{raw.close();}catch(IOException ignored){}},networkActive(token,transportDeadline),TimeUnit.MILLISECONDS);InetSocketAddress address=(model?TurnService.resolver():resolution).address(host,port,()->networkActive(token,transportDeadline));
                    if(command.optBoolean("public_web_only")){
                        Core.call(new JSONObject().put("op","public_web_address").put("address",Base64.encodeToString(address.getAddress().getAddress(),Base64.NO_WRAP)));
                    }
                    raw.connect(address,Math.min(15000,networkActive(token,transportDeadline)));raw.setSoTimeout(networkActive(token,transportDeadline));Socket connection=raw;
                    if(command.optBoolean("tls")){SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,command.optString("tls_host",host),port,true);SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");if(command.has("tls_host"))params.setServerNames(Collections.singletonList(new SNIHostName(command.getString("tls_host"))));tls.setSSLParameters(params);tls.setSoTimeout(networkActive(token,transportDeadline));tls.startHandshake();networkActive(token,transportDeadline);connection=tls;}
                    try(Socket managed=connection){networkActive(token,transportDeadline);sending[0]=true;byte[] requestBytes=command.has("wire_base64")?Base64.decode(command.getString("wire_base64"),Base64.NO_WRAP):command.getString("wire").getBytes(StandardCharsets.UTF_8);managed.getOutputStream().write(requestBytes);metrics[3]=requestBytes.length;if(!command.optString("media_upload").isEmpty())metrics[3]+=Wire.upload(managed.getOutputStream(),command,()->networkActive(token,transportDeadline));managed.getOutputStream().flush();InputStream measured=measuredInput(managed.getInputStream(),started,metrics);streaming[0]=command.optBoolean("stream");if(!command.optString("media_download").isEmpty()){result.put("media_receipt",Wire.download(measured,command.getString("purpose"),command.getString("media_download"),()->networkActive(token,transportDeadline)));}else{byte[] bytes=command.optBoolean("stream")?readStream(measured,token,command.optInt("limit",1024*1024),command.optString("stream_protocol","local"),started,transportDeadline,metrics,command.optString("model_ticket"),command.optJSONObject("mcp_control"),result):Wire.read(measured,storageResponse(command)?Integer.MAX_VALUE:Math.min(6*1024*1024,command.optInt("limit",1024*1024)),"activity:"+token,command.optString("wire").startsWith("HEAD "),()->networkActive(token,transportDeadline));if(command.optString("purpose").equals("project_file")){JSONObject extracted=(JSONObject)Core.call(new JSONObject().put("op","network_binary").put("data",Base64.encodeToString(bytes,Base64.NO_WRAP)));byte[] archive=Base64.decode(extracted.getString("archive"),Base64.NO_WRAP);JSONObject preview=(JSONObject)Core.call(new JSONObject().put("op","archive_preview").put("archive",extracted.getString("archive")));runOnUiThread(()->{if(token!=generation||closed)return;pendingImport=archive;try{dispatch("archive_review",new JSONObject().put("names",preview.getJSONArray("names")).put("bytes",preview.getInt("bytes")));}catch(JSONException error){pendingImport=null;fatal(safe(error));}});return;}networkActive(token,transportDeadline);result.put("data",Base64.encodeToString(bytes,Base64.NO_WRAP));}for(String probeKey:new String[]{"connection_index","model_list_default"})if(command.has(probeKey))result.put(probeKey,command.get(probeKey));result.put("purpose",command.getString("purpose"));result.put("model_ticket",command.optString("model_ticket"));result.put("web_ticket",command.optString("web_ticket"));result.put("child_ticket",command.optString("child_ticket"));result.put("drive_ticket",command.optString("drive_ticket"));addMeasurements(result,started,metrics);}
                }finally{if(timeout!=null)timeout.cancel(false);try{raw.close();}catch(IOException ignored){}if(model)TurnService.untrack(token,raw);else activeConnections.remove(raw);if(!streaming[0]&&command.optJSONObject("mcp_control")!=null&&(token!=generation||command.getJSONObject("mcp_control").optBoolean("resumable")))try{JSONObject context=command.getJSONObject("mcp_control");JSONArray openingCleanup=(JSONArray)Core.call(new JSONObject().put("op",context.has("resume_token")||context.has("admission_token")?"stream_open_cleanup":"mcp_cleanup_plan").put("context",context));if(!closed)queueMcpCleanup(openingCleanup,Math.min(started+120000,android.os.SystemClock.elapsedRealtime()+2000));}catch(Exception ignored){}}callback="network_result";
            }else if(operation.equals("archive")){JSONObject request=new JSONObject().put("op","project_archive").put("root",root());JSONObject packageData=(JSONObject)Core.call(request);byte[] archive=Base64.decode(packageData.getString("archive"),Base64.NO_WRAP);
                if(token!=generation||closed)return;stageExport(command,archive,packageData);return;
            }else if(operation.equals("artifact_file")){stageArtifact(command,token);return;
            }else if(operation.equals("archive_drive")){JSONObject packageData=(JSONObject)Core.call(new JSONObject().put("op","project_archive").put("root",root()));stageTransfer(command,packageData.getString("archive"),false,token);return;
            }else if(operation.equals("archive_import")){if(token!=generation)return;byte[] bytes=pendingImport;if(bytes==null)throw new IOException("Selected project archive is no longer available; select it again");JSONObject report=(JSONObject)Core.call(new JSONObject().put("op","archive_import").put("root",root()).put("archive",Base64.encodeToString(bytes,Base64.NO_WRAP)));pendingImport=null;result.put("files",report.getInt("files")).put("directories",report.optInt("directories"));callback="archive_done";
            }else if(operation.equals("project_phone")){result=projectPhone(command,token);if(chunkedSnapshot)snapshotHandle=0;result.put("purpose",command.getString("purpose"));callback="project_phone_result";
            }else if(operation.equals("phone_revision")){result=phoneRevision(command,token);result.put("phase",command.getString("phase")).put("ticket",command.getString("ticket"));callback="phone_revision_result";
            }else if(operation.equals("capture_document")){long until=command.getLong("transport_deadline_ms");JSONObject request=new JSONObject().put("op","capture_document").put("root",root()).put("ticket",command.getString("capture_token")).put("remaining_ms",networkActive(token,until));Object output=Core.call(request);networkActive(token,until);result.put("output",output.toString()).put("purpose","web_tool").put("web_ticket",command.getString("web_ticket"));callback="tool_result";
            }else if(operation.equals("tool")){JSONObject request=new JSONObject(command.toString()).put("op","tool").put("root",root());Object output;if(command.optBoolean("android_ui") && command.optString("tool").equals("device_phone")){
                Core.call(new JSONObject(request.toString()).put("op","local_tool_start"));
                JSONObject phoneArgs=command.getJSONObject("args");
                output="calendar_save".equals(phoneArgs.optString("action")) ? CalendarProvider.save(this,phoneArgs) : OnDeviceControl.perform(phoneArgs);
            }else if(command.optString("tool").startsWith("phone_")){Core.call(new JSONObject(request.toString()).put("op","local_tool_start"));output=phoneReadOrDocument(command,token);}else output=Core.call(request);if(output instanceof JSONObject && ((JSONObject)output).has("source")){JSONObject program=localResult(command,(JSONObject)output);runOnUiThread(()->{if(token==generation&&!closed)startExecution(program,token);});return;}localResult(command,result).put("output",output.toString());result.put("editor",command.optBoolean("editor"));result.put("editor_dialog",command.optString("editor_dialog"));callback="tool_result";}
            else throw new IOException("Unknown platform operation");
            if(snapshotHandle!=0){JSONObject checked=new JSONObject().put("op","project_readback").put("handle",snapshotHandle);if(result.has("found"))checked.put("found",result.get("found"));if(result.has("data"))checked.put("data",result.get("data"));result=(JSONObject)Core.call(checked);snapshotHandle=0;}
            final JSONObject delivered=result;runOnUiThread(()->{if(model){TurnService.deliver(token,callback,delivered);return;}if(token==generation&&!closed){if(command.has("transport_deadline_ms"))try{networkActive(token,command.getLong("transport_deadline_ms"));}catch(Exception expired){try{dispatch("failure",new JSONObject().put("purpose",command.optString("purpose")).put("web_ticket",command.optString("web_ticket")).put("child_ticket",command.optString("child_ticket")).put("drive_ticket",command.optString("drive_ticket")).put("error",safe(expired)).put("sent",sending[0]));}catch(JSONException ignored){}return;}dispatch(callback,delivered);}else if(callback.equals("network_result"))mcpDiscardedSuccess(command,token);});
        }catch(Throwable error){runOnUiThread(()->{if(model){try{JSONObject failed=addMeasurements(new JSONObject(),started,metrics).put("error",safe(error)).put("purpose",e.optString("purpose")).put("connection_index",e.opt("connection_index")).put("model_list_default",e.opt("model_list_default")).put("model_ticket",e.optString("model_ticket")).put("web_ticket",e.optString("web_ticket")).put("child_ticket",e.optString("child_ticket")).put("drive_ticket",e.optString("drive_ticket")).put("tool_ticket",e.optString("tool_ticket")).put("ticket",e.optString("ticket")).put("phase",e.optString("phase")).put("sent",sending[0]);TurnService.deliver(token,"failure",failed);}catch(JSONException ignored){}return;}if(token==generation&&!closed){if(kind.equals("archive_import"))pendingImport=null;if(kind.equals("archive")){exportEvent("export_stage_failed",e.optString("ticket"),safe(error));return;}if(kind.equals("artifact_file")||kind.equals("archive_drive")){exportEvent("artifact_failed",e.optString("ticket"),safe(error));return;}try{dispatch("failure",addMeasurements(new JSONObject(),started,metrics).put("error",safe(error)).put("purpose",e.optString("purpose")).put("connection_index",e.opt("connection_index")).put("model_list_default",e.opt("model_list_default")).put("model_ticket",e.optString("model_ticket")).put("web_ticket",e.optString("web_ticket")).put("child_ticket",e.optString("child_ticket")).put("drive_ticket",e.optString("drive_ticket")).put("tool_ticket",e.optString("tool_ticket")).put("ticket",e.optString("ticket")).put("phase",e.optString("phase")).put("sent",sending[0]));}catch(JSONException ex){fatal(safe(ex));}}});}finally{if(snapshotHandle!=0)try{Core.call(new JSONObject().put("op",chunkedSnapshot?"project_chunks":"project_close").put("action","close").put("handle",snapshotHandle));}catch(Exception ignored){}}});}catch(java.util.concurrent.RejectedExecutionException unavailable){
            if(!kind.equals("tool"))throw unavailable;
            if(token==generation&&!closed)dispatch("failure",localResult(e,new JSONObject()).put("error","Local operation worker is unavailable; no operation was started"));
        }
    }
    private void startAiCoreEffect(JSONObject effect)throws Exception {
        final long handle=effect.getLong("handle");
        final int token=++generation;
        final long started=android.os.SystemClock.elapsedRealtime();
        final long deadline=started+120000;
        final boolean model="model".equals(effect.optString("purpose"));
        activeAiCoreHandle=handle;
        activeAiCorePhoneTask=model&&effect.optBoolean("phone_app_task");
        if(model)startRateClock(token,effect.optString("model_ticket"),started);
        workers.execute(()->{
            boolean complete=false;
            try{
                if(model){
                    long[] metrics={0,-1,-1,-1};JSONObject result=new JSONObject();
                    AiCoreInputStream source=new AiCoreInputStream(handle,token,deadline);
                    byte[] response=readStream(source,token,2*1024*1024,"aicore",started,deadline,metrics,effect.optString("model_ticket"),null,result);
                    result.put("purpose","model").put("model_ticket",effect.optString("model_ticket")).put("handle",handle)
                            .put("status",200).put("sent",true).put("received_bytes",response.length)
                            .put("data",Base64.encodeToString(response,Base64.NO_WRAP));
                    if(source.inputTokens()>0)result.put("aicore_input_tokens",source.inputTokens());
                    if(source.elapsedMs()>0)result.put("aicore_elapsed_ms",source.elapsedMs());
                    addMeasurements(result,started,metrics);complete=true;
                    if(token==generation&&!closed)runOnUiThread(()->{if(!closed&&token==generation){activeAiCoreHandle=0;try{dispatch("network_result",result);}catch(Exception problem){fatal(safe(problem));}}});
                }else{
                    while(true){
                        networkActive(token,deadline);
                        JSONObject polled=(JSONObject)Core.call(new JSONObject().put("op","aicore_poll").put("handle",handle));
                        String event=polled.optString("event","pending");
                        if("pending".equals(event)){Thread.sleep(50);continue;}
                        JSONObject delivered=new JSONObject().put("purpose",effect.optString("purpose"))
                                .put("operation",effect.optString("operation")).put("handle",handle)
                                .put("event",event).put("text",polled.optString("text"));
                        if(token==generation&&!closed)runOnUiThread(()->{if(!closed&&token==generation)try{dispatch("aicore_result",delivered);}catch(Exception problem){fatal(safe(problem));}});
                        if("status".equals(event)||"error".equals(event)||"download_done".equals(event)||"warmup_done".equals(event)){complete=true;break;}
                    }
                }
            }catch(Throwable problem){
                if(token==generation&&!closed){
                    String callback=model?"failure":"aicore_result";
                    try{
                        JSONObject failed=new JSONObject().put("purpose",model?"model":effect.optString("purpose"))
                                .put("operation",effect.optString("operation")).put("handle",handle)
                                .put("event","error").put("error",safe(problem)).put("sent",true)
                                .put("model_ticket",effect.optString("model_ticket"));
                        runOnUiThread(()->{if(!closed&&token==generation){activeAiCoreHandle=0;try{dispatch(callback,failed);}catch(Exception ignored){}}});
                    }catch(JSONException ignored){}
                }
            }finally{
                if(activeAiCoreHandle==handle)activeAiCoreHandle=0;
                try{Core.call(new JSONObject().put("op",complete?"aicore_close":"aicore_cancel").put("handle",handle));}catch(Exception ignored){}
            }
        });
    }

    private void cancelAiCore(){long handle=activeAiCoreHandle;activeAiCoreHandle=0;if(handle!=0)try{Core.call(new JSONObject().put("op","aicore_cancel").put("handle",handle));}catch(Exception ignored){}}

    private final class AiCoreInputStream extends InputStream {
        private final long handle;
        private final int token;
        private final long deadline;
        private byte[] current;
        private int offset;
        private boolean opened;
        private boolean finished;
        private int inputTokens;
        private long elapsedMs;
        int inputTokens(){return inputTokens;}
        long elapsedMs(){return elapsedMs;}
        AiCoreInputStream(long handle,int token,long deadline){this.handle=handle;this.token=token;this.deadline=deadline;}
        @Override public int read()throws IOException {byte[] one=new byte[1];int count=read(one,0,1);return count<0?-1:one[0]&255;}
        @Override public int read(byte[] output,int start,int length)throws IOException {
            if(output==null)throw new NullPointerException("output");
            if(start<0||length<0||length>output.length-start)throw new IndexOutOfBoundsException();
            if(length==0)return 0;
            while(current==null||offset>=current.length){
                if(finished)return -1;
                if(!opened){current="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n\r\n".getBytes(StandardCharsets.US_ASCII);opened=true;offset=0;break;}
                current=nextFrame();offset=0;
            }
            int count=Math.min(length,current.length-offset);System.arraycopy(current,offset,output,start,count);offset+=count;return count;
        }
        private byte[] nextFrame()throws IOException {
            while(true){
                try{
                    networkActive(token,deadline);
                    JSONObject polled=(JSONObject)Core.call(new JSONObject().put("op","aicore_poll").put("handle",handle));
                    String event=polled.optString("event","pending");
                    if("pending".equals(event)){Thread.sleep(40);continue;}
                    if("chunk".equals(event))return frame(sse(chunk(new JSONObject().put("content",polled.optString("text")))));
                    if("thought".equals(event))return frame(sse(chatDelta(new JSONObject().put("reasoning_content",polled.optString("text")),null)));
                    if("function".equals(event)){
                        JSONObject call=new JSONObject(polled.optString("text"));
                        JSONObject tool=new JSONObject().put("index",call.optInt("index",0)).put("id",call.optString("id"))
                                .put("type","function").put("function",call.getJSONObject("function"));
                        JSONObject delta=new JSONObject().put("tool_calls",new JSONArray().put(tool));
                        return frame(sse(chatDelta(delta,null)));
                    }
                    if("complete".equals(event)){
                        JSONObject metadata=new JSONObject(polled.optString("text"));String reason=metadata.optString("finish_reason","stop");
                        inputTokens=metadata.optInt("input_tokens",0);elapsedMs=metadata.optLong("elapsed_ms",0);
                        String ending=sse(chatDelta(new JSONObject(),reason))+"data: [DONE]\n\n";
                        byte[] chunk=frame(ending);byte[] tail="0\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
                        ByteArrayOutputStream all=new ByteArrayOutputStream(chunk.length+tail.length);all.write(chunk);all.write(tail);finished=true;return all.toByteArray();
                    }
                    if("error".equals(event))throw new IOException(polled.optString("text","AICore generation failed"));
                    throw new IOException("Unexpected AICore generation event: "+event);
                }catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new IOException("AICore generation was interrupted",interrupted);}
                catch(JSONException invalid){throw new IOException("AICore returned an invalid streaming event",invalid);}
                catch(Exception problem){if(problem instanceof IOException)throw(IOException)problem;throw new IOException(safe(problem),problem);}
            }
        }
        private JSONObject chunk(JSONObject delta)throws JSONException{return chatDelta(delta,null);}
        private JSONObject chatDelta(JSONObject delta,String finish)throws JSONException {
            JSONObject choice=new JSONObject().put("index",0).put("delta",delta);
            if(finish!=null)choice.put("finish_reason",finish);
            return new JSONObject().put("choices",new JSONArray().put(choice));
        }
        private String sse(JSONObject data){return "data: "+data.toString()+"\n\n";}
        private byte[] frame(String payload)throws IOException {
            byte[] body=payload.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream framed=new ByteArrayOutputStream(body.length+32);
            framed.write((Integer.toHexString(body.length)+"\r\n").getBytes(StandardCharsets.US_ASCII));
            framed.write(body);framed.write("\r\n".getBytes(StandardCharsets.US_ASCII));return framed.toByteArray();
        }
    }

    private int networkActive(int token,long until)throws IOException {if(!alive(token))throw new IOException("Cancelled");return Deadline.remaining(until,android.os.SystemClock.elapsedRealtime());}
    /**
     * The end-to-end bound of one transport. A model turn is bound by the window
     * its own core decided, so the request and the promotion that protects it
     * end at the same instant, and the stream of that request cannot outlive it
     * either. Every other transport keeps the bound its command states.
     */
    private long transportDeadline(JSONObject command,long started,boolean model){
        if(model&&turnWindow>0){
            long bound=started+turnWindow;
            if(command.has("transport_deadline_ms")){long stated=command.optLong("transport_deadline_ms",0L);if(stated>0&&stated<bound)bound=stated;}
            return bound;
        }
        return command.optLong("transport_deadline_ms",started+Math.max(5000,Math.min(600000,command.optLong("timeout_ms",120000))));
    }
    private void mcpDiscardedSuccess(JSONObject command,int token){
        if(closed||token==generation||!command.optBoolean("stream")||!command.optString("stream_protocol").equals("mcp"))return;
        JSONObject context=command.optJSONObject("mcp_control");if(context==null)return;
        String request=context.optString("request");if(!request.equals("tools/list")&&!request.equals("tools/call"))return;
        // readStream already consumed its finished handle. The discarded success owns
        // only this old pinned session cleanup, never another result or original call.
        try{queueMcpCleanup((JSONArray)Core.call(new JSONObject().put("op","mcp_cleanup_plan").put("context",context)),android.os.SystemClock.elapsedRealtime()+2000);}catch(Exception ignored){}
    }
    private void transferRecovery(JSONObject recovered)throws Exception {
        JSONObject stored=transferStore.load(key());if(stored==null)return;
        if(stored.has("cleared_ticket"))recovered.put("project_cleared_ticket",stored.getString("cleared_ticket"));else recovered.put("project_record",stored.getJSONObject("record"));
    }
    private void stageTransfer(JSONObject e,String encoded,boolean artifact,int token)throws Exception {
        byte[] bytes=Base64.decode(encoded,Base64.NO_WRAP);JSONObject metadata=(JSONObject)Core.call(new JSONObject().put("op","project_record").put("prepare",e.getJSONObject("prepare")).put("bytes",Integer.toString(bytes.length)));
        try{JSONObject committed=documentJobs.submit(()->{if(token!=generation||closed)throw new IOException("Snapshot preparation cancelled");return transferStore.stage(key(),metadata,bytes);}).get();
            runOnUiThread(()->{if(closed)return;try{if(token==generation)dispatch(artifact?"artifact_built":"archive_built",new JSONObject().put("ticket",e.getString("ticket")).put("external",true).put("record",committed));dispatch("project_recovered",new JSONObject().put("project_record",committed));}catch(Exception problem){Toast.makeText(this,safe(problem),Toast.LENGTH_LONG).show();}});
        }catch(Exception error){JSONObject recovered=documentJobs.submit(()->{JSONObject value=new JSONObject();try{transferRecovery(value);}catch(Exception problem){value.put("project_error",safe(problem));}return value;}).get();runOnUiThread(()->{if(!closed){try{dispatch("artifact_failed",new JSONObject().put("ticket",e.optString("ticket")));dispatch("project_recovered",recovered);}catch(JSONException ignored){}}});throw error;}
    }
    private static JSONObject chunkInput(String action,long handle)throws JSONException{return new JSONObject().put("op","project_chunks").put("action",action).put("handle",handle);}
    private static byte[] chunkExpected(InputStream in,int length)throws IOException {
        byte[] bytes=new byte[length];int total=0;while(total<length){int n=in.read(bytes,total,length-total);if(n<0)break;total+=n;}return total==length?bytes:Arrays.copyOf(bytes,total);
    }
    private final class SourceInput extends InputStream {
        final long handle;final int token;byte[] data=new byte[0];int offset;boolean ended;
        SourceInput(long handle,int token){this.handle=handle;this.token=token;}
        private void active()throws IOException{if(token!=generation||closed)throw new IOException("Snapshot preparation cancelled");}
        public int read(byte[] into,int start,int count)throws IOException{
            if(count==0)return 0;active();try{if(offset==data.length){if(ended)return -1;JSONObject part=(JSONObject)Core.call(chunkInput("source_next",handle));data=Base64.decode(part.getString("data"),Base64.NO_WRAP);offset=0;ended=part.getBoolean("done");if(data.length==0)return -1;}int n=Math.min(count,data.length-offset);System.arraycopy(data,offset,into,start,n);offset+=n;return n;}catch(Exception error){throw new IOException("Source snapshot failed",error);}
        }
        public int read()throws IOException{byte[] b=new byte[1];return read(b,0,1)<0?-1:b[0]&255;}
        void rewind(){try{active();Core.call(chunkInput("source_rewind",handle));data=new byte[0];offset=0;ended=false;}catch(Exception error){throw new IllegalStateException(error);}}
    }
    private void stageArtifact(JSONObject e,int token)throws Exception{
        JSONObject opened=(JSONObject)Core.call(new JSONObject().put("op","project_chunks").put("action","source_open").put("root",root()).put("path",e.getString("path")));long handle=opened.getLong("handle");
        try{JSONObject metadata=(JSONObject)Core.call(new JSONObject().put("op","project_chunks").put("action","record").put("prepare",e.getJSONObject("prepare")).put("bytes",Long.toString(opened.getLong("bytes"))));SourceInput input=new SourceInput(handle,token);
            JSONObject committed=documentJobs.submit(()->{if(token!=generation||closed)throw new IOException("Snapshot preparation cancelled");return transferStore.stageChunks(key(),metadata,input,()->input.rewind());}).get();
            runOnUiThread(()->{if(closed)return;try{if(token==generation)dispatch("artifact_built",new JSONObject().put("ticket",e.getString("ticket")).put("external",true).put("record",committed));dispatch("project_recovered",new JSONObject().put("project_record",committed));}catch(Exception problem){Toast.makeText(this,safe(problem),Toast.LENGTH_LONG).show();}});
        }catch(Exception error){JSONObject recovered=documentJobs.submit(()->{JSONObject value=new JSONObject();try{transferRecovery(value);}catch(Exception problem){value.put("project_error",safe(problem));}return value;}).get();runOnUiThread(()->{if(!closed)try{dispatch("artifact_failed",new JSONObject().put("ticket",e.optString("ticket")));dispatch("project_recovered",recovered);}catch(Exception ignored){}});throw error;
        }finally{Core.call(chunkInput("source_close",handle));}
    }
    private TransferStore.ChunkReader openTransfer(JSONObject e)throws Exception{
        TransferStore.ChunkReader stream=transferStore.openChunks(key());try{Core.call(new JSONObject().put("op","project_chunks").put("action","binding").put("record",e.getJSONObject("record")).put("stored",stream.header.getJSONObject("record")));return stream;}catch(Exception error){stream.close();throw error;}
    }
    private JSONObject transferNetwork(JSONObject e,int token)throws Exception{
        String host=e.getString("host");int port=e.getInt("port");long handle=e.getLong("snapshot_handle");Socket raw=new Socket();activeConnections.add(raw);ScheduledFuture<?> timeout=deadlines.schedule(()->{try{raw.close();}catch(IOException ignored){}},e.getInt("deadline_seconds"),TimeUnit.SECONDS);final long resolveUntil=android.os.SystemClock.elapsedRealtime()+Math.min(120,e.getInt("deadline_seconds"))*1000L;
        try(TransferStore.ChunkReader expected=documentJobs.submit(()->openTransfer(e)).get()){
            InetSocketAddress address=resolution.address(host,port,()->networkActive(token,resolveUntil));raw.connect(address,Math.min(15000,networkActive(token,resolveUntil)));raw.setSoTimeout(120000);Socket connection=raw;
            if(e.optBoolean("tls")){SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,e.optString("tls_host",host),port,true);SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");if(e.has("tls_host"))params.setServerNames(Collections.singletonList(new SNIHostName(e.getString("tls_host"))));tls.setSSLParameters(params);tls.setSoTimeout(120000);tls.startHandshake();connection=tls;}
            try(Socket managed=connection){if(token!=generation||closed)throw new IOException("Cancelled");OutputStream output=managed.getOutputStream();output.write(e.getString("wire").getBytes(StandardCharsets.UTF_8));
                if(e.getString("phase").equals("write")){try(TransferStore.ChunkReader payload=documentJobs.submit(()->openTransfer(e)).get()){byte[] b=new byte[65536];int n;while((n=payload.read(b))!=-1){if(token!=generation||closed)throw new IOException("Cancelled");output.write(b,0,n);}}}output.flush();
                InputStream in=managed.getInputStream();byte[] buffer=new byte[65536];int n,status=0;
                while((n=in.read(buffer))!=-1){if(token!=generation||closed)throw new IOException("Cancelled");JSONObject part=(JSONObject)Core.call(chunkInput("feed",handle).put("data",Base64.encodeToString(Arrays.copyOf(buffer,n),Base64.NO_WRAP)));status=part.getInt("status");byte[] body=Base64.decode(part.getString("data"),Base64.NO_WRAP);byte[] original=status==200?chunkExpected(expected,body.length):new byte[0];Core.call(chunkInput("compare",handle).put("data","").put("expected",Base64.encodeToString(original,Base64.NO_WRAP)));if(part.optBoolean("done"))break;}
                if(status==200&&expected.read()!=-1)throw new IOException("Destination readback ended early");if(token!=generation||closed)throw new IOException("Cancelled");return (JSONObject)Core.call(chunkInput("finish",handle));
            }
        }finally{timeout.cancel(false);try{raw.close();}catch(IOException ignored){}activeConnections.remove(raw);}
    }
    private static JSONObject addMeasurements(JSONObject result,long started,long[] metrics)throws JSONException{
        result.put("elapsed_ms",android.os.SystemClock.elapsedRealtime()-started).put("received_bytes",metrics[0]);if(metrics[3]>=0)result.put("sent_bytes",metrics[3]);
        if(metrics[1]>=0)result.put("first_byte_ms",metrics[1]);if(metrics[2]>=0)result.put("first_text_ms",metrics[2]);return result;
    }
    private static InputStream measuredInput(InputStream input,long started,long[] metrics){return new java.io.FilterInputStream(input){
        private void observed(int count){if(count>0){metrics[0]+=count;if(metrics[1]<0)metrics[1]=android.os.SystemClock.elapsedRealtime()-started;}}
        public int read()throws IOException{int value=in.read();if(value>=0)observed(1);return value;}
        public int read(byte[] b,int offset,int length)throws IOException{int count=in.read(b,offset,length);observed(count);return count;}
    };}
    private void startRateClock(int token,String ticket,long started){
        if(rateTick!=null)rateHandler.removeCallbacks(rateTick);rateTicket=ticket;rateStarted=started;
        rateTick=new Runnable(){public void run(){
            if(closed||state==null||!alive(token)||!ticket.equals(stateText(state,"model_expected"))){rateTick=null;return;}
            // The clock keeps running while the app is backgrounded. Only the core update is
            // skipped there: the elapsed time is measured from the turn's own start instant
            // either way, so the first tick after a resume reports the true elapsed time and
            // the progress never reads as frozen or restarted.
            if(!ratePaused&&(state.optString("page").equals("chat")||state.optString("page").equals("diagnostics")))try{dispatch("rate_tick",new JSONObject().put("model_ticket",ticket).put("elapsed_ms",android.os.SystemClock.elapsedRealtime()-started));}catch(JSONException e){fatal(safe(e));}
            rateHandler.postDelayed(this,ratePaused?1000:500);
        }};rateHandler.postDelayed(rateTick,500);
    }
    /**
     * Re-read the turn's true elapsed time so the first frame after a resume reports the
     * real elapsed time instead of the snapshot taken before the app went to the background.
     */
    private void refreshRateClock(){
        if(rateTick==null||rateTicket.isEmpty()||state==null)return;
        if(!rateTicket.equals(stateText(state,"model_expected")))return;
        String page=stateText(state,"page");
        if(!(page.equals("chat")||page.equals("diagnostics")))return;
        try{dispatch("rate_tick",new JSONObject().put("model_ticket",rateTicket).put("elapsed_ms",android.os.SystemClock.elapsedRealtime()-rateStarted));}catch(JSONException e){fatal(safe(e));}
    }
    /** Whether a transport token still belongs to a turn that runs. */
    private boolean alive(int token){return (!closed&&token==generation)||TurnService.alive(token);}
    /** The result of a turn, handed over by the owner that carried it. */
    void turnResult(String callback,JSONObject payload){if(closed||state==null)return;try{dispatch(callback,payload);}catch(Throwable ignored){}}
    /** Whether this view is gone. */
    boolean isClosed(){return closed;}
    /**
     * The promotion was refused, or the lease ran out. The turn keeps running,
     * and the notice is the one the core owns for both paths.
     */
    void turnProtectionLost(){turnProtectionLost("");}
    void turnProtectionLost(String notice){if(closed||protectionNoted)return;protectionNoted=true;rateHandler.post(()->{if(closed||state==null)return;try{dispatch("turn_protection");}catch(Throwable ignored){if(notice!=null&&!notice.isEmpty())Toast.makeText(this,notice,Toast.LENGTH_LONG).show();}});}
    /**
     * A protection loss that happened while no view was there to hear it is held
     * in the process scope, so the user learns about it when the view returns
     * instead of the loss passing in silence.
     */
    private void announcePendingProtectionLoss(){
        if(closed)return;
        String notice=TurnService.takePendingLoss();
        if(notice!=null)turnProtectionLost(notice);
    }
    /** Ask once for the notification permission that carries a reply to a backgrounded app. */
    private void askReplyNotifications(){
        if(turnNotificationAsked)return;
        if(android.os.Build.VERSION.SDK_INT<33)return;
        if(checkSelfPermission("android.permission.POST_NOTIFICATIONS")==android.content.pm.PackageManager.PERMISSION_GRANTED)return;
        // The one-time flag is set only after the request was really made, so a refused
        // request can be tried again instead of burning the only chance to ask.
        try{requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},56);turnNotificationAsked=true;}catch(RuntimeException unavailable){}
    }
    /**
     * A model turn reached its end. Its result is committed in the encrypted history, so the
     * reply is available whether or not the Activity is on screen. A backgrounded app also
     * publishes the reply as a notification, because the Activity's own rendering stays
     * suspended until the user comes back.
     */
    private void turnSettled(JSONObject next,String action,JSONObject extra,JSONObject planned){
        try{
            boolean terminalModel=(action.equals("network_result")||action.equals("failure"))&&extra.optString("purpose").equals("model");String terminalTicket=extra.optString("model_ticket");if(terminalModel&&next!=null&&stateText(next,"model_expected").isEmpty()){sendDispatchInFlight=false;cancelSendWatchdog();}
            if(action.equals("cancel")&&turnActive){sendDispatchInFlight=false;cancelSendWatchdog();}
            if(!turnActive||next==null)return;
            // A resume re-binds to the live turn; it does not settle it.
            if(action.equals("resume"))return;
            boolean stopped=action.equals("cancel");
            if(!stopped){
                if(!stateText(next,"model_expected").isEmpty())return;
                if(planned!=null)return;
                if(next.optJSONObject("pending")!=null)return;
                JSONArray stack=next.optJSONArray("delegation_stack");if(stack!=null&&stack.length()>0)return;
            }
            turnActive=false;sendDispatchInFlight=false;cancelSendWatchdog();
            if(stopped){finishTurn();return;}
            boolean failed=action.equals("failure");
            String chat=stateText(next,"request_chat");if(chat.isEmpty())chat=stateText(next,"active");
            publishReply(failed,failed?stateText(extra,"error"):replyText(next,chat),chat);
        }catch(Throwable ignored){/* The committed reply never depends on this publication step. */}
    }
    private void armSendWatchdog(JSONObject current){
        cancelSendWatchdog();
        final String ticket=stateText(current,"model_expected");
        if(ticket.isEmpty())return;
        sendWatchdogTicket=ticket;
        sendWatchdog=deadlines.schedule(()->runOnUiThread(()->{
            if(closed||!sendDispatchInFlight||state==null||!ticket.equals(state.optString("model_expected")))return;
            try{dispatch("failure",new JSONObject().put("purpose","model").put("model_ticket",ticket).put("error","The model turn did not finish within 180 seconds. The send control has been released; retry when ready."));}catch(Exception problem){
                sendDispatchInFlight=false;turnActive=false;finishTurn();
                if(!closed)Toast.makeText(this,"The model turn timed out and the send control was released.",Toast.LENGTH_LONG).show();
            }
        }),180,TimeUnit.SECONDS);
    }
    private void cancelSendWatchdog(){if(sendWatchdog!=null){sendWatchdog.cancel(false);sendWatchdog=null;}sendWatchdogTicket="";}
    /**
     * Release the process promotion and publish a committed reply to a user who is not
     * looking at the app. The reply is held until the platform allows notifications, so a
     * reply that lands while the permission prompt is still open is not silently lost.
     */
    private void publishReply(boolean failed,String body,String conversation){
        String value=turnTicket;
        finishTurn();
        if(body==null||body.trim().isEmpty())return;
        try{
            JSONObject result=TurnService.publish(state,body,conversation,value,failed,ratePaused,TurnService.notificationsAllowed(this));
            turnState(result);
            if(result.optString("decision").equals("publish"))postReply(result);
        }catch(Throwable ignored){}
    }
    /** Show a committed reply. The core composed its text, its title and its channel. */
    private void postReply(JSONObject result){
        String chat=result.optString("chat");
        TurnService.post(this,result.optString("channel"),result.optString("channel_name"),result.optString("title"),result.optString("text"),chat);
        if(!chat.isEmpty()){requestedConversation=chat;openRequestedConversation();}
    }
    /**
     * Deliver the announcement that is held for a later grant, or leave it held.
     * The held reply lives in the persisted state, so it survives a recreation,
     * a process kill and a grant that arrives later.
     */
    private void deliverPendingAnnouncement(){
        if(closed||state==null)return;
        try{
            JSONObject result=TurnService.drain(state,TurnService.notificationsAllowed(this));
            turnState(result);
            if(result.optString("decision").equals("publish"))postReply(result);
        }catch(Throwable ignored){}
    }
    /** The state the core returned with a turn decision. It is committed like any other state. */
    private void turnState(JSONObject result){
        if(result==null)return;
        JSONObject next=result.optJSONObject("state");
        if(next==null)return;
        try{save(next);state=next;TurnService.remember(next);}catch(Throwable problem){android.util.Log.e("RLLM","Turn state could not be saved",problem);Toast.makeText(this,"Saved state could not be written. "+safe(problem),Toast.LENGTH_LONG).show();}
    }
    /** The turn ended. The durable identity is retired only for the holder that owns it. */
    private void finishTurn(){
        String value=turnTicket,holderToken=turnHolder;
        try{turnState(TurnService.finish(state,value,holderToken));}catch(Throwable ignored){}
        finally{TurnService.release(value,holderToken);turnTicket="";turnHolder="";}
    }
    /**
     * Admit the model turn. The core owns the admission decision, the durable
     * identity, the window, the lease and the label; the owner only realizes
     * the decision. The window the core answers with is the end-to-end bound of
     * the request, so the transport of that request and the promotion that
     * protects it end at the same instant.
     */
    private void startModelTurn(JSONObject effect,int token,long started)throws Exception{
        String value=effect.optString("model_ticket");
        long requested=effect.optLong("timeout_ms",120000L);
        long elapsed=android.os.SystemClock.elapsedRealtime()-started;
        JSONObject admitted=TurnService.begin(state,value,requested,started,elapsed);
        turnState(admitted);
        turnWindow=admitted.optLong("window_ms",requested);
        if(admitted.optString("decision").equals("refused")){turnProtectionLost("");return;}
        turnHolder=admitted.optString("holder");
        JSONObject renewed=TurnService.renew(state,turnTicket,turnHolder,turnWindow,elapsed);
        turnState(renewed);
        if(!renewed.optBoolean("extended")){turnProtectionLost("");return;}
        boolean promoted=TurnService.promote(this,turnTicket,turnHolder,token,started,turnWindow,renewed.optLong("lease_ms"),renewed.optLong("cadence_ms"),renewed.optString("label"));
        if(!promoted)turnProtectionLost("");
    }
    /**
     * A view that returns re-binds to the live turn by its durable identity
     * instead of starting a second turn. Nothing is replayed: the result that
     * is already in flight is adopted, and an uncertain turn says so. The core
     * decides what a returning view finds, so a turn this process no longer
     * owns is reported as uncertain instead of passing unnoticed.
     */
    private void rebindTurn(){
        try{
            JSONObject result=TurnService.rebind(state);
            turnState(result);
            String decision=result.optString("decision");
            if(decision.equals("rebound")){
                turnActive=true;sendDispatchInFlight=true;turnTicket=result.optString("ticket");turnHolder=result.optString("holder");protectionNoted=false;
                startRateClock(TurnService.liveToken(),turnTicket,TurnService.liveStarted());
                JSONObject buffered=TurnService.take(turnTicket);
                if(buffered!=null)dispatch(buffered.optString("callback","network_result"),buffered.getJSONObject("payload"));
            }else if(decision.equals("uncertain")){
                JSONObject next=result.optJSONObject("state");
                String notice=next==null?"":next.optString("notice");
                if(!notice.isEmpty())Toast.makeText(this,notice,Toast.LENGTH_LONG).show();
            }
        }catch(Throwable ignored){}
    }
    /** The last assistant answer in the given conversation, exactly as it was committed. */
    private String replyText(JSONObject next,String conversation){
        if(conversation==null||conversation.isEmpty())return "";
        JSONArray chats=next.optJSONArray("chats");if(chats==null)return "";
        for(int index=0;index<chats.length();index++){
            JSONObject chat=chats.optJSONObject(index);if(chat==null||!stateText(chat,"id").equals(conversation))continue;
            JSONArray messages=chat.optJSONArray("messages");if(messages==null)return "";
            for(int at=messages.length()-1;at>=0;at--){
                JSONObject message=messages.optJSONObject(at);if(message==null||!stateText(message,"role").equals("assistant"))continue;
                String content=stateText(message,"content");if(!content.trim().isEmpty())return content.trim();
            }
        }
        return "";
    }
    /** Remember the conversation a published reply belongs to, so a tap can open it. */
    private void requestConversation(Intent intent){
        if(intent==null)return;
        String id=intent.getStringExtra(TurnService.EXTRA_CHAT);
        if(id==null||id.isEmpty())return;
        intent.removeExtra(TurnService.EXTRA_CHAT);
        requestedConversation=id;
        openRequestedConversation();
    }
    /**
     * Open the conversation a published reply belongs to. The core refuses navigation while
     * it is working, so the request waits instead of surfacing an error to the user.
     */
    private void openRequestedConversation(){
        if(requestedConversation.isEmpty()||closed||state==null||ratePaused)return;
        // A turn that is still running owns the conversation it was started in: opening
        // another one now would file its reply in the wrong conversation.
        if(turnActive)return;
        if(state.optBoolean("busy"))return;
        Object task=state.opt("task_run");if(task!=null&&task!=JSONObject.NULL)return;
        if(state.optJSONObject("pending")!=null)return;
        String id=requestedConversation;JSONArray chats=state.optJSONArray("chats");
        boolean found=false;if(chats!=null)for(int index=0;index<chats.length();index++){JSONObject chat=chats.optJSONObject(index);if(chat!=null&&id.equals(stateText(chat,"id")))found=true;}
        if(!found){requestedConversation="";return;}
        requestedConversation="";
        quiet=true;try{dispatch("history:"+id);}finally{quiet=false;}
    }
    private void streamProgress(int token,String text,String ticket,long started){
        if(ticket.isEmpty())return;
        long elapsed=android.os.SystemClock.elapsedRealtime()-started;
        runOnUiThread(()->{if(!closed&&alive(token))try{dispatch("model_progress",new JSONObject().put("stream_text",text).put("elapsed_ms",elapsed).put("model_ticket",ticket));}catch(JSONException error){fatal(safe(error));}});
    }
    private byte[] readStream(InputStream input,int token,int limit,String protocol,long started,long deadline,long[] metrics,String ticket,JSONObject control,JSONObject result)throws Exception{
        JSONObject opening=new JSONObject().put("op","stream_open").put("protocol",protocol);if(control!=null)opening.put("mcp_control",control);
        long id;try{id=((Number)Core.call(opening)).longValue();}catch(Exception problem){
            if(control!=null)try{JSONArray cleanup=(JSONArray)Core.call(new JSONObject().put("op",control.has("resume_token")||control.has("admission_token")?"stream_open_cleanup":"mcp_cleanup_plan").put("context",control));if(!closed)queueMcpCleanup(cleanup,Math.min(started+120000,android.os.SystemClock.elapsedRealtime()+2000));}catch(Exception ignored){}
            throw problem;
        }
        StringBuilder text=new StringBuilder();StringBuilder thoughtProcess=new StringBuilder();int published=0,total=0;long previous=0,serverPublished=0;JSONObject serverObservation=null;boolean serverDirty=false,finished=false,cleanupHandled=false,originalRead=false;
        try{
            byte[] buffer=new byte[8192];int count=-2;
            while(true){
                originalRead=true;count=input.read(buffer);originalRead=false;if(count==-1)break;
                networkActive(token,deadline);
                total+=count;if(total>Math.min(2*1024*1024,limit))throw new IOException("Stream exceeds the current response memory budget");
                JSONObject part=(JSONObject)Core.call(new JSONObject().put("op","stream_feed").put("id",id).put("data",Base64.encodeToString(Arrays.copyOf(buffer,count),Base64.NO_WRAP)));
                text.append(part.optString("delta"));long now=android.os.SystemClock.elapsedRealtime();if(metrics[2]<0&&text.length()>0)metrics[2]=now-started;
                thoughtProcess.append(part.optString("thought_delta"));
                if(protocol.equals("mcp_server")&&part.optJSONObject("observation")!=null){serverObservation=part.getJSONObject("observation");serverDirty=true;if(now-serverPublished>=250){mcpServerProgress(token,serverObservation,control.getString("owner"));serverPublished=now;serverDirty=false;}}
                if(part.has("error")){JSONArray cleanup=part.optJSONArray("cleanup");if(cleanup!=null&&!closed){queueMcpCleanup(cleanup,Math.min(started+120000,android.os.SystemClock.elapsedRealtime()+2000));cleanupHandled=true;}throw new IOException(part.getString("error"));}
                boolean complete=part.optBoolean("complete");JSONArray controls=part.optJSONArray("controls");
                if(controls!=null)for(int i=0;i<controls.length();i++){
                    JSONObject response=controls.getJSONObject(i);JSONObject accepted=mcpControl(response,id,token,started,deadline);
                    if(!alive(token))throw new IOException("Cancelled during MCP control response");
                    JSONObject ack=(JSONObject)Core.call(new JSONObject().put("op","stream_control_ack").put("id",id).put("ticket",response.get("ticket")).put("owner",response.getString("owner")).put("data",accepted.getString("data")).put("eof",accepted.getBoolean("eof")));
                    complete=ack.optBoolean("complete");
                }
                if(text.length()!=published&&now-previous>=250){streamProgress(token,text.toString(),ticket,started);published=text.length();previous=now;}
                if(complete)break;
            }
            if(count==-1&&control!=null&&control.optBoolean("resumable")&&mcpPauseOwner.equals(control.optString("owner"))&&alive(token)){
                try{JSONObject paused=(JSONObject)Core.call(new JSONObject().put("op","stream_suspend").put("id",id).put("owner",control.getString("owner")));finished=true;return Base64.decode(paused.getString("data"),Base64.NO_WRAP);}finally{mcpPauseOwner="";}
            }
            JSONObject complete=(JSONObject)Core.call(new JSONObject().put("op","stream_finish").put("id",id).put("eof",count==-1));finished=true;
            result.put("thought_process",complete.optString("thought_process",thoughtProcess.toString()));
            byte[] response=Base64.decode(complete.getString("data"),Base64.NO_WRAP);
            if(complete.optBoolean("mcp_catalog_changed"))result.put("mcp_catalog_changed",true);
            return response;
        }catch(Exception problem){
            if(originalRead&&control!=null&&control.optBoolean("resumable")&&mcpPauseOwner.equals(control.optString("owner"))&&alive(token)){
                try{JSONObject paused=(JSONObject)Core.call(new JSONObject().put("op","stream_suspend").put("id",id).put("owner",control.getString("owner")));finished=true;return Base64.decode(paused.getString("data"),Base64.NO_WRAP);}catch(Exception unavailable){throw new IOException("Stream could not retain a resume cursor: "+safe(unavailable),problem);}finally{mcpPauseOwner="";}
            }
            throw problem;
        }finally{
            if(serverDirty&&serverObservation!=null&&control!=null)mcpServerProgress(token,serverObservation,control.getString("owner"));
            if(text.length()!=published)streamProgress(token,text.toString(),ticket,started);
            if(control!=null&&!closed&&!finished&&!cleanupHandled){long ending=Math.min(started+120000,android.os.SystemClock.elapsedRealtime()+2000);try{queueMcpCleanup((JSONArray)Core.call(new JSONObject().put("op","stream_abandon").put("id",id).put("owner",control.getString("owner")).put("cancel",token!=generation)),ending);}catch(Exception ignored){try{queueMcpCleanup((JSONArray)Core.call(new JSONObject().put("op","mcp_cleanup_plan").put("context",control)),ending);}catch(Exception ignoredAgain){}}}
            try{Core.call(new JSONObject().put("op","stream_close").put("id",id));}catch(Exception ignored){}
            if(control!=null&&mcpPauseOwner.equals(control.optString("owner")))mcpPauseOwner="";
        }
    }
    private void mcpServerProgress(int token,JSONObject counts,String owner){
        runOnUiThread(()->{if(token==generation&&!closed)try{dispatch("mcp_client_server_progress",new JSONObject().put("purpose",owner).put("counts",counts));}catch(JSONException error){fatal(safe(error));}});
    }
    // Platform transport only: Rust owns the destination, message and one-use acknowledgment.
    // The nested control request is part of the same request, so it is bound by
    // the same deadline the stream is bound by: the one window the core decided.
    private JSONObject mcpControl(JSONObject command,long stream,int token,long started,long deadline)throws Exception{
        long remaining=deadline-(android.os.SystemClock.elapsedRealtime()-started);
        if(!alive(token)||remaining<=0)throw new IOException("MCP request cancelled or timed out");
        String host=command.getString("host");int port=command.getInt("port");Socket raw=new Socket();activeConnections.add(raw);
        ScheduledFuture<?> timeout=deadlines.schedule(()->{try{raw.close();}catch(IOException ignored){}},remaining,TimeUnit.MILLISECONDS);
        try{
            if(!alive(token))throw new IOException("Cancelled before MCP control connection");
            InetSocketAddress address=resolution.address(host,port,()->networkActive(token,deadline));raw.connect(address,Math.min(15000,networkActive(token,deadline)));raw.setSoTimeout(networkActive(token,deadline));Socket connection=raw;
            if(command.optBoolean("tls")){SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,host,port,true);SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(params);tls.setSoTimeout((int)remaining);tls.startHandshake();connection=tls;}
            try(Socket managed=connection){
                if(!alive(token)||android.os.SystemClock.elapsedRealtime()>=deadline)throw new IOException("Cancelled before MCP control write");
                managed.getOutputStream().write(command.getString("wire").getBytes(StandardCharsets.UTF_8));managed.getOutputStream().flush();
                ByteArrayOutputStream accepted=new ByteArrayOutputStream();byte[] buffer=new byte[1024];int count;InputStream input=managed.getInputStream();
                while((count=input.read(buffer))!=-1){
                    if(!alive(token)||android.os.SystemClock.elapsedRealtime()>=deadline)throw new IOException("MCP control response cancelled or timed out");
                    if(accepted.size()+count>16384)throw new IOException("MCP control acknowledgment exceeds 16 KiB");accepted.write(buffer,0,count);
                    JSONObject framing=(JSONObject)Core.call(new JSONObject().put("op","stream_control_probe").put("id",stream).put("ticket",command.get("ticket")).put("owner",command.getString("owner")).put("data",Base64.encodeToString(accepted.toByteArray(),Base64.NO_WRAP)));
                    if(framing.optBoolean("ready"))break;
                }
                byte[] result=accepted.toByteArray();
                if(!alive(token)||android.os.SystemClock.elapsedRealtime()>=deadline)throw new IOException("Cancelled during MCP control response");return new JSONObject().put("data",Base64.encodeToString(result,Base64.NO_WRAP)).put("eof",count==-1);
            }
        }finally{timeout.cancel(false);try{raw.close();}catch(IOException ignored){}activeConnections.remove(raw);}
    }
    // Best-effort teardown has no callback and cannot complete or fail a newer operation.
    // The one worker, four queued plans, two requests/plan and original-or-2s deadline
    // bound detached work. Destruction refuses queued jobs and closes every cleanup socket.
    private void queueMcpCleanup(JSONArray plan,long ending){
        if(closed||plan.length()==0||plan.length()>2)return;
        try{cleanupWorkers.allowCoreThreadTimeOut(true);cleanupWorkers.execute(()->{
            for(int i=0;i<plan.length();i++){
                if(closed||Thread.currentThread().isInterrupted()||android.os.SystemClock.elapsedRealtime()>=ending)return;
                try{mcpCleanup(plan.getJSONObject(i),ending);}catch(Exception ignored){}
            }
        });}catch(RejectedExecutionException ignored){}
    }
    private void mcpCleanup(JSONObject command,long ending)throws Exception{
        long remaining=ending-android.os.SystemClock.elapsedRealtime();if(closed||remaining<=0)return;
        byte[] wire=command.getString("wire").getBytes(StandardCharsets.UTF_8);if(wire.length>24576)throw new IOException("MCP cleanup request exceeds bound");
        String host=command.getString("host");int port=command.getInt("port");Socket raw=new Socket();cleanupConnections.add(raw);
        ScheduledFuture<?> timeout=null;
        try{
            timeout=deadlines.schedule(()->{try{raw.close();}catch(IOException ignored){}},remaining,TimeUnit.MILLISECONDS);
            if(closed)throw new IOException("Activity closed before MCP cleanup");
            Resolution.Budget budget=()->{if(closed)throw new IOException("Activity closed during MCP cleanup");return Deadline.remaining(ending,android.os.SystemClock.elapsedRealtime());};InetSocketAddress address=resolution.address(host,port,budget);raw.connect(address,budget.remaining());raw.setSoTimeout(budget.remaining());Socket connection=raw;
            if(command.optBoolean("tls")){SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,host,port,true);SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(params);tls.setSoTimeout((int)remaining);tls.startHandshake();connection=tls;}
            try(Socket managed=connection){
                if(closed||android.os.SystemClock.elapsedRealtime()>=ending)throw new IOException("MCP cleanup expired before write");
                managed.getOutputStream().write(wire);managed.getOutputStream().flush();
                ByteArrayOutputStream response=new ByteArrayOutputStream();InputStream input=managed.getInputStream();byte[] buffer=new byte[1024];int count;
                while((count=input.read(buffer))!=-1){
                    if(closed||android.os.SystemClock.elapsedRealtime()>=ending)throw new IOException("MCP cleanup expired");
                    if(response.size()+count>16384)throw new IOException("MCP cleanup acknowledgment exceeds bound");response.write(buffer,0,count);
                    JSONObject framed=(JSONObject)Core.call(new JSONObject().put("op","mcp_cleanup_response").put("cleanup",command.getString("cleanup")).put("data",Base64.encodeToString(response.toByteArray(),Base64.NO_WRAP)).put("eof",false));
                    if(framed.optBoolean("ready"))return;
                }
                Core.call(new JSONObject().put("op","mcp_cleanup_response").put("cleanup",command.getString("cleanup")).put("data",Base64.encodeToString(response.toByteArray(),Base64.NO_WRAP)).put("eof",true));
            }
        }finally{if(timeout!=null)timeout.cancel(false);try{raw.close();}catch(IOException ignored){}cleanupConnections.remove(raw);}
    }
    private void export(){dispatch("conversation_export");}
    private void exportEvent(String action,String ticket,String error){runOnUiThread(()->{if(closed)return;try{JSONObject in=new JSONObject().put("ticket",ticket);if(error!=null)in.put("error",error);dispatch(action,in);}catch(Exception problem){Toast.makeText(this,safe(problem),Toast.LENGTH_LONG).show();}});}
    private void stageExport(JSONObject metadata,byte[] bytes,JSONObject archiveInfo){
        documentJobs.execute(()->{String ticket=metadata.optString("ticket");try{
            exportStore.stage(key(),metadata,bytes);
            runOnUiThread(()->{if(closed)return;try{
                if(archiveInfo!=null)dispatch("archive_ready",new JSONObject().put("ticket",ticket).put("files",archiveInfo.getInt("files")).put("directories",archiveInfo.optInt("directories")).put("bytes",bytes.length));
                dispatch("export_staged",new JSONObject().put("ticket",ticket).put("bytes",bytes.length));
            }catch(Exception problem){exportEvent("export_failed",ticket,safe(problem));}});
        }catch(Exception problem){exportEvent("export_stage_failed",ticket,safe(problem));}});
    }
    private void openSavedExport(String ticket){documentJobs.execute(()->{try{
        JSONObject record=exportStore.load(key());if(record==null||!ticket.equals(record.getString("ticket")))throw new IOException("Saved snapshot is unavailable or changed");
        runOnUiThread(()->{if(closed)return;try{
            JSONObject current=state.optJSONObject("export_pending");if(current==null||!ticket.equals(current.optString("ticket"))||!(current.optString("phase").equals("ready")||current.optString("phase").equals("selecting")))return;
            cancelledExports.remove(ticket);pendingExportTicket=ticket;
            Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType(record.getString("mime")).addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION).putExtra(Intent.EXTRA_TITLE,record.getString("name"));
            startActivityForResult(intent,42);
        }catch(Exception problem){pendingExportTicket=null;exportEvent("export_failed",ticket,safe(problem));}});
    }catch(Exception problem){exportEvent("export_failed",ticket,safe(problem));}});}
    private void finishSavedExport(int result,Intent data){
        final String ticket=pendingExportTicket;pendingExportTicket=null;
        if(ticket==null){Toast.makeText(this,"Export result has no saved ticket. Use Review saved export to choose a destination again.",Toast.LENGTH_LONG).show();return;}
        if(result!=RESULT_OK||data==null||data.getData()==null){exportEvent("export_failed",ticket,"Destination selection cancelled");return;}
        final Uri uri=data.getData();if(!"content".equals(uri.getScheme())||uri.getAuthority()==null){exportEvent("export_failed",ticket,"Unsupported destination URI");return;}
        try{dispatch("export_started",new JSONObject().put("ticket",ticket));JSONObject current=state.optJSONObject("export_pending");if(current==null||!ticket.equals(current.optString("ticket"))||!current.optString("phase").equals("writing"))return;}catch(Exception problem){exportEvent("export_failed",ticket,safe(problem));return;}
        documentJobs.execute(()->{try{
            exportActive(ticket,null);
            JSONObject record=exportStore.load(key());if(record==null||!ticket.equals(record.getString("ticket")))throw new IOException("Saved snapshot changed; no bytes were written");
            writeDocument(uri,ExportStore.payload(record),ticket);
            exportActive(ticket,null);
            exportStore.clear(key(),ticket);exportEvent("export_done",ticket,null);
        }catch(Exception problem){exportEvent("export_failed",ticket,safe(problem));}finally{cancelledExports.remove(ticket);}});
    }
    private void deliverPickedDocument(int token,Runnable result){runOnUiThread(()->{if(token!=generation||closed)return;result.run();});}
    private byte[] pickedDocumentBytes(Uri uri,int limit,int token)throws Exception {
        documentSourceAccess(uri);
        android.os.CancellationSignal signal=new android.os.CancellationSignal();documentSignals.add(signal);
        java.util.concurrent.atomic.AtomicReference<android.os.ParcelFileDescriptor> opened=new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicBoolean expired=new java.util.concurrent.atomic.AtomicBoolean();ScheduledFuture<?> timeout=null;
        try{
            documentActive(token,signal);
            timeout=deadlines.schedule(()->{expired.set(true);signal.cancel();android.os.ParcelFileDescriptor file=opened.get();if(file!=null)try{file.close();}catch(IOException ignored){}},120,TimeUnit.SECONDS);
            try(android.content.res.AssetFileDescriptor asset=getContentResolver().openAssetFileDescriptor(uri,"r",signal)){
                if(asset==null)throw new IOException("Selected document is unavailable");android.os.ParcelFileDescriptor file=asset.getParcelFileDescriptor();opened.set(file);documentFiles.add(file);documentActive(token,signal);
                try(InputStream input=asset.createInputStream()){byte[] bytes=read(input,limit);documentActive(token,signal);documentSourceAccess(uri);return bytes;}
            }
        }catch(Exception problem){if(expired.get())throw new IOException("Selected document read timed out",problem);throw problem;}
        finally{if(timeout!=null)timeout.cancel(false);documentSignals.remove(signal);android.os.ParcelFileDescriptor file=opened.get();if(file!=null)documentFiles.remove(file);}
    }

    private boolean persistedReadGrant(Uri uri){
        for(android.content.UriPermission permission:getContentResolver().getPersistedUriPermissions())
            if(uri.equals(permission.getUri())&&permission.isReadPermission())return true;
        return false;
    }

    private void finishBrowserProviderPick(int result,Intent data){
        boolean launched=pendingDeviceProviderPicker;pendingDeviceProviderPicker=false;
        if(!launched||result!=RESULT_OK||data==null||data.getData()==null)return;
        Uri uri=data.getData();int flags=data.getFlags();
        if((flags&Intent.FLAG_GRANT_READ_URI_PERMISSION)==0){deviceNotice("The provider did not grant read access to the selected file");return;}
        boolean acquired=false;
        try{
            selectedDocumentAccess(uri);
            if((flags&Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)!=0&&!persistedReadGrant(uri)){
                try{getContentResolver().takePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION);acquired=true;}catch(SecurityException ignored){}
            }
            pendingDeviceProviderDocument=uri;pendingDeviceProviderFlags=flags;pendingDeviceProviderGrant=acquired;
            dispatch("phone_file");
        }catch(Exception problem){
            if(acquired)try{getContentResolver().releasePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(Exception ignored){}
            pendingDeviceProviderDocument=null;pendingDeviceProviderFlags=0;pendingDeviceProviderGrant=false;deviceNotice("The selected provider file could not be opened: "+safe(problem));
        }
    }

    private void finishBrowserTreePick(int result,Intent data){
        boolean launched=pendingBrowserTreePicker;pendingBrowserTreePicker=false;
        if(!launched||result!=RESULT_OK||data==null||data.getData()==null)return;
        Uri tree=data.getData();int flags=data.getFlags();
        if((flags&Intent.FLAG_GRANT_READ_URI_PERMISSION)==0){deviceNotice("Android Files did not grant read access to that folder");return;}
        boolean already=persistedReadGrant(tree),acquired=false;
        try{
            if(!android.provider.DocumentsContract.isTreeUri(tree))throw new IOException("Choose a folder from Android Files");
            DocumentAccess.check(tree,phoneStorageAccess,cloudStorageAccess,false);
            if(!already&&(flags&Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)!=0){
                getContentResolver().takePersistableUriPermission(tree,Intent.FLAG_GRANT_READ_URI_PERMISSION);acquired=true;
            }
            openDeviceBrowser(tree,acquired);
        }catch(Exception problem){
            if(acquired)try{getContentResolver().releasePersistableUriPermission(tree,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(Exception ignored){}
            deviceNotice("That folder could not be browsed: "+safe(problem));
        }
    }

    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request==RC_UNLOCK){
            if(result==RESULT_OK)dispatch("rc_unlocked");
            else dispatch("rc_exit");
            return;
        }
        if(request==RC_DICTATE){
            if(result==RESULT_OK&&data!=null){
                ArrayList<String> heard=data.getStringArrayListExtra(android.speech.RecognizerIntent.EXTRA_RESULTS);
                if(heard!=null&&!heard.isEmpty()){
                    try{dispatch("rc_dictate_result",new JSONObject().put("transcript",heard.get(0)));}catch(Exception ignored){}
                }
            }
            return;
        }
        if(request==RC_FILE_PICK){
            String cmd=pendingRcPickCmd,key=pendingRcPickKey;
            pendingRcPickCmd="";pendingRcPickKey="";
            Uri doc=data==null?null:data.getData();
            if(result==RESULT_OK&&doc!=null){
                workers.execute(()->{
                    try(InputStream in=getContentResolver().openInputStream(doc)){
                        if(in==null)throw new IOException("Could not open selected file");
                        String name=doc.getLastPathSegment();if(name==null||name.isEmpty())name="upload.bin";
                        if(name.contains("/"))name=name.substring(name.lastIndexOf('/')+1);
                        File staged=File.createTempFile("rllm-rc-", ".bin", getCacheDir());
                        try(FileOutputStream out=new FileOutputStream(staged)){
                            byte[] buf=new byte[16384];int n;
                            while((n=in.read(buf))>0){out.write(buf,0,n);}
                        }
                        JSONObject payload=new JSONObject().put("cmd",cmd).put("key",key).put("name",name).put("path",staged.getAbsolutePath());
                        runOnUiThread(()->{if(!closed)dispatch("rc_pick_result",payload);});
                    }catch(Exception ex){
                        runOnUiThread(()->{if(!closed)Toast.makeText(Activity.this,"Upload failed: "+safe(ex),Toast.LENGTH_LONG).show();});
                    }
                });
            }
            return;
        }
        if(request==RC_DOWNLOAD_SAVE){
            String b64=pendingRcDownloadB64;
            pendingRcDownloadName="";pendingRcDownloadB64="";
            Uri dest=data==null?null:data.getData();
            if(result==RESULT_OK&&dest!=null&&b64!=null&&!b64.isEmpty()){
                workers.execute(()->{
                    try(OutputStream out=getContentResolver().openOutputStream(dest)){
                        if(out==null)throw new IOException("Could not write file");
                        out.write(android.util.Base64.decode(b64,android.util.Base64.DEFAULT));
                        runOnUiThread(()->Toast.makeText(Activity.this,"Saved file from host",Toast.LENGTH_SHORT).show());
                    }catch(Exception ex){
                        runOnUiThread(()->Toast.makeText(Activity.this,"Save failed: "+safe(ex),Toast.LENGTH_LONG).show());
                    }
                });
            }
            return;
        }
        if(request==PICK_APK){
            String chat=apkPickerChat;
            apkPickerChat="";
            if(!chat.isEmpty()){
                Uri document=data==null?null:data.getData();
                if(result==RESULT_OK&&document!=null)installApk(chat,document,null,null);
                else apkInstallResult(chat,"APK selection canceled",false);
            }
            return;
        }
        if(media.result(request,result,data))return;
        if(request==48){finishPhoneAccessRequest();return;}
        if(request==49){cloudSelection(result,data);return;}
        if(request==50){finishBrowserProviderPick(result,data);return;}
        if(request==51){finishBrowserTreePick(result,data);return;}

        if(request==42||request==44){finishSavedExport(result,data);return;}
        if(result!=RESULT_OK||data==null||data.getData()==null){if(request==41){try{dispatch("document_cancel",new JSONObject().put("document_ticket",documentTicket));}catch(JSONException ignored){}documentTicket="";}if(request==45){pendingImport=null;dispatch("archive_reject");}return;}
        Uri uri=data.getData();
        if(!"content".equals(uri.getScheme())||uri.getAuthority()==null){if(request==41){String failedTicket=documentTicket;documentTicket="";try{dispatch("document_failure",new JSONObject().put("document_ticket",failedTicket).put("error","Choose a document on the device storage; this URI is unsupported"));}catch(JSONException ignored){}}else Toast.makeText(this,"Choose a document on the device storage; this URI is unsupported",Toast.LENGTH_LONG).show();return;}
        if(request==47){try{getContentResolver().takePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION);dispatch("wallpaper_result",new JSONObject().put("uri",uri.toString()));}catch(Exception e){Toast.makeText(this,safe(e),Toast.LENGTH_LONG).show();}return;}
        if(request==43){try{if(DocumentAccess.provider(uri)&&DocumentsContract.isTreeUri(uri)){DocumentAccess.ProviderShare.acceptProviderTree(getContentResolver(),uri,data.getFlags());}else{DocumentAccess.requireLocalTree(uri);getContentResolver().takePersistableUriPermission(uri,data.getFlags()&(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION));}dispatch("folder_result",new JSONObject().put("uri",uri.toString()));}catch(Exception e){Toast.makeText(this,safe(e),Toast.LENGTH_LONG).show();}return;}
        if(request==41){readPickedAttachment(uri,documentTicket,documentGeneration,Integer.MAX_VALUE,false);return;}
        if(request!=45&&request!=46)return;
        final int token=generation;
        workers.execute(()->{try{
            byte[] bytes=pickedDocumentBytes(uri,Integer.MAX_VALUE,token);
            if(request==46){
                String content=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
                deliverPickedDocument(token,()->{try{dispatch("conversation_review",new JSONObject().put("content",content));}catch(JSONException e){fatal(safe(e));}});
            }else if(request==45){
                JSONObject preview=(JSONObject)Core.call(new JSONObject().put("op","archive_preview").put("archive",Base64.encodeToString(bytes,Base64.NO_WRAP)));
                deliverPickedDocument(token,()->{pendingImport=bytes;try{dispatch("archive_review",new JSONObject().put("names",preview.getJSONArray("names")).put("bytes",preview.getInt("bytes")));}catch(JSONException e){pendingImport=null;fatal(safe(e));}});
            }
        }catch(Exception e){deliverPickedDocument(token,()->{if(request==45)pendingImport=null;try{dispatch("failure",new JSONObject().put("error",safe(e)));}catch(JSONException ignored){Toast.makeText(this,safe(e),Toast.LENGTH_LONG).show();}});}});
    }
    private void exportActive(String ticket,android.os.CancellationSignal signal)throws IOException{if(closed||cancelledExports.contains(ticket))throw new IOException("Export cancelled or interrupted; inspect destination before retrying");if(signal!=null)signal.throwIfCanceled();}
    private void writeDocument(Uri uri,byte[] bytes,String ticket)throws IOException{
        android.os.CancellationSignal signal=new android.os.CancellationSignal();exportSignals.add(signal);
        try{
            exportActive(ticket,signal);
            android.os.ParcelFileDescriptor file=getContentResolver().openFileDescriptor(uri,"wt",signal);if(file==null)throw new IOException("Unable to open selected document");exportFiles.add(file);
            try(OutputStream out=new android.os.ParcelFileDescriptor.AutoCloseOutputStream(file)){exportActive(ticket,signal);out.write(bytes);out.flush();}finally{exportFiles.remove(file);}
            exportActive(ticket,signal);file=getContentResolver().openFileDescriptor(uri,"r",signal);if(file==null)throw new IOException("Unable to read back selected document");exportFiles.add(file);
            try(InputStream in=new android.os.ParcelFileDescriptor.AutoCloseInputStream(file)){if(!Arrays.equals(bytes,read(in,bytes.length)))throw new IOException("Document readback differs from requested bytes");}finally{exportFiles.remove(file);}
            exportActive(ticket,signal);
        }catch(Exception error){throw new IOException("Selected document may remain incomplete or unverified. "+safe(error),error);}finally{exportSignals.remove(signal);}
    }
    @Override protected void onSaveInstanceState(Bundle bundle){super.onSaveInstanceState(bundle);if(pendingExportTicket!=null)bundle.putString("export_ticket",pendingExportTicket);if(!apkPickerChat.isEmpty())bundle.putString("apk_picker_chat",apkPickerChat);if(pendingCalendarEffect!=null)bundle.putString("calendar_effect",pendingCalendarEffect);}
    @Override protected void onRestoreInstanceState(Bundle bundle){
        super.onRestoreInstanceState(bundle);
        apkPickerChat=bundle.getString("apk_picker_chat","");
    }
    private void stopExecution(){if(executionMessenger!=null){try{executionMessenger.send(Message.obtain(null,2));}catch(Exception ignored){}executionMessenger=null;}if(executionConnection!=null){try{unbindService(executionConnection);}catch(Exception ignored){}executionConnection=null;}}
    // Platform callbacks echo Rust's captured owner; they never create authority.
    private JSONObject localResult(JSONObject command,JSONObject result)throws JSONException{
        return result.put("purpose","local_tool").put("tool_ticket",command.getString("tool_ticket"));
    }
    private void startExecution(JSONObject program,int token){
        final Messenger callback=new Messenger(new Handler(Looper.getMainLooper()){@Override public void handleMessage(Message msg){if(token!=generation||closed)return;stopExecution();try{Bundle b=msg.getData();if(b.containsKey("error"))dispatch("failure",localResult(program,new JSONObject()).put("error",b.getString("error")));else dispatch("tool_result",localResult(program,new JSONObject()).put("output",b.getString("output")));}catch(Exception e){fatal(safe(e));}}});
        executionConnection=new ServiceConnection(){@Override public void onServiceConnected(ComponentName name,IBinder service){if(token!=generation||closed){try{unbindService(this);}catch(Exception ignored){}return;}executionMessenger=new Messenger(service);try{Message msg=Message.obtain(null,1);Bundle data=new Bundle();data.putString("source",program.getString("source"));data.putBoolean("check",program.getBoolean("check"));msg.setData(data);msg.replyTo=callback;executionMessenger.send(msg);}catch(Exception e){stopExecution();try{dispatch("failure",localResult(program,new JSONObject()).put("error",safe(e)));}catch(Exception failure){fatal(safe(failure));}}}
            @Override public void onServiceDisconnected(ComponentName name){if(token!=generation||closed)return;stopExecution();try{dispatch("failure",localResult(program,new JSONObject()).put("error","Isolated execution process disconnected"));}catch(Exception e){fatal(safe(e));}}};
        if(!bindService(new Intent(this,Execution.class),executionConnection,BIND_AUTO_CREATE)){stopExecution();try{dispatch("failure",localResult(program,new JSONObject()).put("error","Could not start isolated execution"));}catch(Exception e){fatal(safe(e));}}
    }
    private void cancelExportDocuments(){for(android.os.CancellationSignal signal:exportSignals)signal.cancel();for(android.os.ParcelFileDescriptor file:exportFiles)try{file.close();}catch(IOException ignored){}}
    private void cancelDocuments(){cancelExportDocuments();for(android.os.CancellationSignal signal:documentSignals)signal.cancel();for(android.os.ParcelFileDescriptor file:documentFiles)try{file.close();}catch(IOException ignored){}}
    private void documentActive(int token,android.os.CancellationSignal signal)throws IOException{signal.throwIfCanceled();if(!sourceAllowed(activeStorageProvider))throw new IOException("Source access is off in Setup");if(closed||token!=generation||Thread.currentThread().isInterrupted())throw new IOException("Device operation cancelled");}
    private byte[] phoneBytes(Uri file,int token,android.os.CancellationSignal signal)throws Exception {
        documentActive(token,signal);android.os.ParcelFileDescriptor descriptor=getContentResolver().openFileDescriptor(file,"r",signal);
        if(descriptor==null)throw new IOException("Device document unavailable");documentFiles.add(descriptor);
        try(InputStream input=new android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor)){byte[] bytes=read(input,Integer.MAX_VALUE);documentActive(token,signal);return bytes;}finally{documentFiles.remove(descriptor);}
    }
    private String[] phoneIdentity(Uri tree,String path,int token,android.os.CancellationSignal signal)throws Exception {
        DocumentAccess.boundPath(path);
        String id=DocumentsContract.getTreeDocumentId(tree),parent=id;
        for(String segment:path.split("/",-1)){
            documentActive(token,signal);String next=null;parent=id;
            try(Cursor cursor=getContentResolver().query(DocumentsContract.buildChildDocumentsUriUsingTree(tree,parent),new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null,signal)){
                if(cursor==null)throw new IOException("Device folder unavailable");int count=0;
                while(cursor.moveToNext()){if(++count>5000)throw new IOException("Device folder lookup limit exceeded");if(segment.equals(cursor.getString(1))){if(next!=null)throw new IOException("Ambiguous device filename");next=cursor.getString(0);}}
            }
            if(next==null)throw new IOException("Device document not found: "+segment);id=next;
        }
        Uri file=DocumentsContract.buildDocumentUriUsingTree(tree,id);
        try(Cursor cursor=getContentResolver().query(file,new String[]{DocumentsContract.Document.COLUMN_MIME_TYPE,DocumentsContract.Document.COLUMN_FLAGS},null,null,null,signal)){
            if(cursor==null||!cursor.moveToFirst())throw new IOException("Device document metadata unavailable");
            if(DocumentsContract.Document.MIME_TYPE_DIR.equals(cursor.getString(0))||(cursor.getInt(1)&DocumentsContract.Document.FLAG_SUPPORTS_WRITE)==0)throw new IOException("Device provider does not permit updating this file");
        }
        return new String[]{id,parent};
    }
    private JSONObject phoneRevision(JSONObject e,int token)throws Exception {
        android.os.CancellationSignal signal=new android.os.CancellationSignal();documentSignals.add(signal);
        try{
            documentActive(token,signal);
            File folder=DocumentAccess.directTree(this,e.getString("tree"));
            if(folder!=null)return directDeviceRevision(e,folder,()->deviceActive(token,signal,true,false));
            Uri tree=Uri.parse(e.getString("tree"));if(!(DocumentAccess.provider(tree)&&DocumentsContract.isTreeUri(tree)))DocumentAccess.requireLocalTree(tree);boolean granted=false;
            for(android.content.UriPermission grant:getContentResolver().getPersistedUriPermissions())if(grant.getUri().equals(tree)&&grant.isReadPermission()&&grant.isWritePermission())granted=true;
            if(!granted)throw new IOException("Grant read and write permission to this device folder");
            String phase=e.getString("phase");JSONObject result=new JSONObject();
            if(phase.equals("read")){
                String[] identity=phoneIdentity(tree,e.getString("path"),token,signal);
                result.put("document_id",identity[0]).put("parent_id",identity[1]);
                result.put("data",Base64.encodeToString(phoneBytes(DocumentsContract.buildDocumentUriUsingTree(tree,identity[0]),token,signal),Base64.NO_WRAP));
            }else if(phase.equals("backup")){
                String parent=e.getString("parent_id"),name=e.getString("revision_name");Set<String> ids=new HashSet<>();
                try(Cursor cursor=getContentResolver().query(DocumentsContract.buildChildDocumentsUriUsingTree(tree,parent),new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null,signal)){
                    if(cursor==null)throw new IOException("Device folder unavailable");int count=0;
                    while(cursor.moveToNext()){if(++count>5000)throw new IOException("Device folder lookup limit exceeded");ids.add(cursor.getString(0));if(name.equals(cursor.getString(1)))throw new IOException("Revision name already exists; no existing document was replaced");}
                }
                documentActive(token,signal);Uri created=DocumentsContract.createDocument(getContentResolver(),DocumentsContract.buildDocumentUriUsingTree(tree,parent),"text/plain",name);
                if(created==null||!tree.getAuthority().equals(created.getAuthority())||ids.contains(DocumentsContract.getDocumentId(created))||e.getString("document_id").equals(DocumentsContract.getDocumentId(created)))throw new IOException("Provider did not create a separate revision; no bytes were written");
                try(Cursor cursor=getContentResolver().query(created,new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null,signal)){if(cursor==null||!cursor.moveToFirst())throw new IOException("Revision metadata unavailable");name=cursor.getString(0);}
                documentActive(token,signal);android.os.ParcelFileDescriptor descriptor=getContentResolver().openFileDescriptor(created,"rw",signal);
                if(descriptor==null)throw new IOException("Could not open the new device revision");documentFiles.add(descriptor);
                try(OutputStream out=new android.os.ParcelFileDescriptor.AutoCloseOutputStream(descriptor)){documentActive(token,signal);if(android.system.Os.fstat(descriptor.getFileDescriptor()).st_size!=0)throw new IOException("Revision name already exists; no existing document was replaced");out.write(e.getString("previous").getBytes(StandardCharsets.UTF_8));out.flush();descriptor.getFileDescriptor().sync();}finally{documentFiles.remove(descriptor);}
                result.put("document_id",DocumentsContract.getDocumentId(created)).put("name",name).put("data",Base64.encodeToString(phoneBytes(created,token,signal),Base64.NO_WRAP));
            }else if(phase.equals("write")){
                String[] identity=phoneIdentity(tree,e.getString("path"),token,signal);Uri target=DocumentsContract.buildDocumentUriUsingTree(tree,identity[0]);
                documentActive(token,signal);android.os.ParcelFileDescriptor descriptor=getContentResolver().openFileDescriptor(target,"rw",signal);
                if(descriptor==null)throw new IOException("Provider cannot open this device file for a checked update");documentFiles.add(descriptor);
                try{
                    // A duplicated descriptor gives the lock its own close ownership. The
                    // same original descriptor is read, checked, truncated and written.
                    try(android.os.ParcelFileDescriptor lockDescriptor=android.os.ParcelFileDescriptor.dup(descriptor.getFileDescriptor());FileOutputStream lockStream=new android.os.ParcelFileDescriptor.AutoCloseOutputStream(lockDescriptor);java.nio.channels.FileLock lock=lockStream.getChannel().tryLock()){
                        if(lock==null)throw new IOException("Device file is locked by another writer; target unchanged");
                        FileDescriptor fd=descriptor.getFileDescriptor();android.system.Os.lseek(fd,0,android.system.OsConstants.SEEK_SET);
                        ByteArrayOutputStream before=new ByteArrayOutputStream();byte[] buffer=new byte[8192];int count;
                        while((count=android.system.Os.read(fd,buffer,0,buffer.length))>0){documentActive(token,signal);before.write(buffer,0,count);}
                        Core.call(new JSONObject().put("op","phone_revision_check").put("record",e).put("document_id",identity[0]).put("data",Base64.encodeToString(before.toByteArray(),Base64.NO_WRAP)));
                        documentActive(token,signal);android.system.Os.lseek(fd,0,android.system.OsConstants.SEEK_SET);android.system.Os.ftruncate(fd,0);
                        byte[] replacement=e.getString("content").getBytes(StandardCharsets.UTF_8);int offset=0;
                        while(offset<replacement.length){documentActive(token,signal);count=android.system.Os.write(fd,replacement,offset,replacement.length-offset);if(count<=0)throw new IOException("Device update stopped before all bytes were written");offset+=count;}
                        android.system.Os.fsync(fd);documentActive(token,signal);
                    }
                }catch(Exception error){try{descriptor.closeWithError(safe(error));}catch(IOException ignored){}throw error;}finally{documentFiles.remove(descriptor);descriptor.close();}
                result.put("data",Base64.encodeToString(phoneBytes(target,token,signal),Base64.NO_WRAP));
            }else throw new IOException("Unexpected device revision phase");
            documentActive(token,signal);return result;
        }finally{documentSignals.remove(signal);}
    }
    private JSONObject directDeviceRevision(JSONObject e,File folder,DocumentAccess.Check check)throws Exception {
        check.run();
        File file=DocumentAccess.within(folder,e.getString("path")),parent=file.getParentFile();
        String phase=e.getString("phase");
        if(phase.equals("read"))return new JSONObject().put("document_id",file.getPath())
            .put("parent_id",parent.getPath()).put("data",Base64.encodeToString(deviceTextBytes(file,check),Base64.NO_WRAP));
        if(phase.equals("backup")){
            if(!parent.getPath().equals(e.getString("parent_id"))||!file.getPath().equals(e.getString("document_id")))
                throw new IOException("Device revision path changed; reopen the revision");
            File backup=DocumentAccess.within(parent,e.getString("revision_name"));
            byte[] previous=e.getString("previous").getBytes(StandardCharsets.UTF_8);
            createDeviceText(backup,previous,check);
            return new JSONObject().put("document_id",backup.getPath()).put("name",backup.getName())
                .put("data",Base64.encodeToString(previous,Base64.NO_WRAP));
        }
        if(!phase.equals("write"))throw new IOException("Unexpected device revision phase");
        byte[] replacement=e.getString("content").getBytes(StandardCharsets.UTF_8);
        FileDescriptor fd=DocumentAccess.openReadWrite(file);
        try{
            try(android.os.ParcelFileDescriptor lockDescriptor=android.os.ParcelFileDescriptor.dup(fd);
                FileOutputStream lockStream=new android.os.ParcelFileDescriptor.AutoCloseOutputStream(lockDescriptor);
                java.nio.channels.FileLock lock=lockStream.getChannel().tryLock()){
                if(lock==null)throw new IOException("Device file is locked by another writer");
                android.system.Os.lseek(fd,0,android.system.OsConstants.SEEK_SET);
                long size=android.system.Os.fstat(fd).st_size;
                byte[] before=new byte[(int)size];
                int filled=0;
                while(filled<before.length){
                    int count=android.system.Os.read(fd,before,filled,before.length-filled);
                    if(count<=0)throw new IOException("Device original ended before its size");
                    filled+=count;
                }
                Core.call(new JSONObject().put("op","phone_revision_check").put("record",e)
                    .put("document_id",file.getPath()).put("data",Base64.encodeToString(before,Base64.NO_WRAP)));
                check.run();
                android.system.Os.lseek(fd,0,android.system.OsConstants.SEEK_SET);
                android.system.Os.ftruncate(fd,0);
                int offset=0;
                while(offset<replacement.length){
                    check.run();
                    int count=android.system.Os.write(fd,replacement,offset,replacement.length-offset);
                    if(count<=0)throw new IOException("Device update stopped before all bytes were written");
                    offset+=count;
                }
                android.system.Os.fsync(fd);
            }
        }catch(android.system.ErrnoException problem){
            throw new IOException("Device revision target is unavailable: "+file+". "+problem.getMessage(),problem);
        }finally{
            try{android.system.Os.close(fd);}catch(android.system.ErrnoException ignored){}
        }
        return new JSONObject().put("data",Base64.encodeToString(deviceTextBytes(file,check),Base64.NO_WRAP));
    }
    // Platform document-provider binding. Rust owns destination/bytes/retry policy.
    private JSONObject projectPhone(JSONObject e,int token)throws Exception {
        android.os.CancellationSignal signal=new android.os.CancellationSignal();documentSignals.add(signal);
        java.util.concurrent.atomic.AtomicReference<android.os.ParcelFileDescriptor> opened=new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicBoolean expired=new java.util.concurrent.atomic.AtomicBoolean();
        ScheduledFuture<?> timeout=deadlines.schedule(()->{expired.set(true);signal.cancel();android.os.ParcelFileDescriptor file=opened.get();if(file!=null)try{file.close();}catch(IOException ignored){}},e.optBoolean("chunked")?e.getInt("deadline_seconds"):120,TimeUnit.SECONDS);
        String createdName=null;TransferStore.ChunkReader stream=null;final boolean chunked=e.optBoolean("chunked");
        try{
            if(chunked)stream=documentJobs.submit(()->openTransfer(e)).get();
            documentActive(token,signal);String name=e.getString("name"),phase=e.getString("phase");
            if(name.isEmpty()||name.equals(".")||name.equals("..")||name.contains("/")||name.contains("\\")||name.indexOf('%')>=0||name.indexOf(':')>=0||name.indexOf('\0')>=0||name.getBytes(StandardCharsets.UTF_8).length>255)throw new IOException("Invalid project filename");
            String mime=e.optString("mime","application/zip");if(!mime.equals("application/zip")&&!mime.equals("application/octet-stream"))throw new IOException("Unsupported snapshot content type");
            boolean write=phase.equals("write");if(!write&&!phase.equals("probe")&&!phase.equals("verify"))throw new IOException("Invalid device transfer phase");
            File folder=DocumentAccess.directTree(this,e.getString("tree"));
            if(folder!=null)return directDeviceProject(e,folder,name,write,stream,()->deviceActive(token,signal,true,false));
            Uri tree=Uri.parse(e.getString("tree"));
            if(!(DocumentAccess.provider(tree)&&DocumentsContract.isTreeUri(tree)))DocumentAccess.requireLocalTree(tree);
            boolean granted=false;for(android.content.UriPermission grant:getContentResolver().getPersistedUriPermissions())if(grant.getUri().equals(tree)&&grant.isReadPermission()&&(!write||grant.isWritePermission()))granted=true;
            if(!granted)throw new IOException("The original device folder grant is unavailable; pending snapshot retained");
            String rootId=DocumentsContract.getTreeDocumentId(tree),match=null;Set<String> ids=new HashSet<>();
            try(Cursor c=getContentResolver().query(DocumentsContract.buildChildDocumentsUriUsingTree(tree,rootId),new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null,signal)){
                if(c==null)throw new IOException("Device folder unavailable");int count=0;
                while(c.moveToNext()){documentActive(token,signal);if(++count>5000)throw new IOException("Device folder exceeds lookup bound");String id=c.getString(0);if(id==null||!ids.add(id))throw new IOException("Ambiguous device document identity");if(name.equals(c.getString(1))){if(match!=null)throw new IOException("Ambiguous project filename");match=id;}}
            }
            documentActive(token,signal);Uri file;
            if(write){
                if(match!=null)throw new IOException("Project document already exists; it was not replaced. Retry will verify existing bytes");
                byte[] bytes=chunked?null:Base64.decode(e.getString("archive"),Base64.NO_WRAP);
                file=DocumentsContract.createDocument(getContentResolver(),DocumentsContract.buildDocumentUriUsingTree(tree,rootId),mime,name);
                if(file==null||!tree.getAuthority().equals(file.getAuthority())||ids.contains(DocumentsContract.getDocumentId(file)))throw new IOException("Provider did not return a new document; no bytes were written");
                createdName=name;
                try(Cursor c=getContentResolver().query(file,new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null,signal)){if(c==null||!c.moveToFirst()||!name.equals(c.getString(0)))throw new IOException("Provider changed project filename; no bytes were written");}
                documentActive(token,signal);android.os.ParcelFileDescriptor descriptor=getContentResolver().openFileDescriptor(file,"rw",signal);if(descriptor==null)throw new IOException("New project document unavailable");documentFiles.add(descriptor);opened.set(descriptor);documentActive(token,signal);
                try(OutputStream out=new android.os.ParcelFileDescriptor.AutoCloseOutputStream(descriptor)){documentActive(token,signal);if(android.system.Os.fstat(descriptor.getFileDescriptor()).st_size!=0)throw new IOException("Project document already exists; it was not replaced. Retry will verify existing bytes");if(chunked){byte[] buffer=new byte[65536];int n;while((n=stream.read(buffer))!=-1){documentActive(token,signal);out.write(buffer,0,n);}}else out.write(bytes);out.flush();}finally{opened.compareAndSet(descriptor,null);documentFiles.remove(descriptor);}
            }else{
                if(match==null)return chunked?(JSONObject)Core.call(chunkInput("finish",e.getLong("snapshot_handle")).put("found",false)):new JSONObject().put("found",false);
                file=DocumentsContract.buildDocumentUriUsingTree(tree,match);
            }
            documentActive(token,signal);android.os.ParcelFileDescriptor descriptor=getContentResolver().openFileDescriptor(file,"r",signal);if(descriptor==null)throw new IOException("Project readback unavailable");documentFiles.add(descriptor);opened.set(descriptor);documentActive(token,signal);byte[] actual;
            try(InputStream in=new android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor)){
                if(chunked){if(stream!=null)stream.close();stream=documentJobs.submit(()->openTransfer(e)).get();byte[] buffer=new byte[65536];int n;while((n=in.read(buffer))!=-1){documentActive(token,signal);byte[] expected=chunkExpected(stream,n);Core.call(chunkInput("compare",e.getLong("snapshot_handle")).put("data",Base64.encodeToString(Arrays.copyOf(buffer,n),Base64.NO_WRAP)).put("expected",Base64.encodeToString(expected,Base64.NO_WRAP)));}if(stream.read()!=-1)throw new IOException("Destination readback ended early");documentActive(token,signal);return (JSONObject)Core.call(chunkInput("finish",e.getLong("snapshot_handle")).put("found",true));}
                actual=read(in,Integer.MAX_VALUE);documentActive(token,signal);
            }finally{opened.compareAndSet(descriptor,null);documentFiles.remove(descriptor);}
            return new JSONObject().put("found",true).put("data",Base64.encodeToString(actual,Base64.NO_WRAP));
        }catch(Exception error){if(expired.get())error=new IOException("Device project transfer timed out; pending snapshot retained",error);if(createdName!=null)throw new IOException("New project document "+createdName+" may remain incomplete or unverified; existing files were not replaced. "+safe(error),error);throw error;}
        finally{if(stream!=null)try{stream.close();}catch(IOException ignored){}timeout.cancel(false);documentSignals.remove(signal);android.os.ParcelFileDescriptor file=opened.getAndSet(null);if(file!=null){documentFiles.remove(file);try{file.close();}catch(IOException ignored){}}}
    }
    private JSONObject directDeviceProject(JSONObject e,File folder,String name,boolean write,InputStream stream,
        DocumentAccess.Check check)throws Exception {
        check.run();
        File file=DocumentAccess.within(folder,name);
        boolean chunked=e.optBoolean("chunked");
        if(write){
            if(chunked)DocumentAccess.create(file,stream,check);
            else{
                byte[] bytes=Base64.decode(e.getString("archive"),Base64.NO_WRAP);
                
                DocumentAccess.create(file,new ByteArrayInputStream(bytes),check);
            }
        }else if(!DocumentAccess.exists(file)){
            if(chunked)return (JSONObject)Core.call(chunkInput("finish",e.getLong("snapshot_handle")).put("found",false));
            return new JSONObject().put("found",false);
        }
        try(InputStream in=DocumentAccess.regularInput(file)){
            if(!chunked){
                byte[] actual=read(in,Integer.MAX_VALUE);check.run();
                return new JSONObject().put("found",true).put("data",Base64.encodeToString(actual,Base64.NO_WRAP));
            }
            try(InputStream expected=documentJobs.submit(()->openTransfer(e)).get()){
                long handle=e.getLong("snapshot_handle");
                byte[] buffer=new byte[65536];
                int n;
                while((n=in.read(buffer))!=-1){
                    check.run();
                    Core.call(chunkInput("compare",handle).put("data",Base64.encodeToString(Arrays.copyOf(buffer,n),Base64.NO_WRAP))
                        .put("expected",Base64.encodeToString(chunkExpected(expected,n),Base64.NO_WRAP)));
                }
                if(expected.read()!=-1)throw new IOException("Destination readback ended early");
                check.run();
                return (JSONObject)Core.call(chunkInput("finish",handle).put("found",true));
            }
        }
    }
    private String phoneTool(JSONObject e,int token) throws Exception {
        if(!phoneStorageAccess)throw new IOException("Device storage access is off in Setup");
        android.os.CancellationSignal signal=new android.os.CancellationSignal();documentSignals.add(signal);String createdName=null;
        try{
            documentActive(token,signal);
            String tool=e.getString("tool");
            JSONObject args=e.getJSONObject("args");
            String path=args.optString("path");
            if(path.startsWith("/")||path.contains("\\")||path.indexOf('\0')>=0)throw new IOException("Invalid device path");
            DocumentAccess.boundPath(path);
            boolean mutating=tool.equals("phone_create")||tool.equals("phone_create_file")||tool.equals("phone_write")||tool.equals("phone_update")
                ||tool.equals("phone_mkdir")||tool.equals("phone_create_folder")||tool.equals("phone_rename")||tool.equals("phone_move")||tool.equals("phone_copy");
            boolean reading=tool.equals("phone_list")||tool.equals("phone_read")||tool.equals("phone_stat")||tool.equals("phone_search");
            if(!mutating&&!reading)throw new IOException("Unsupported device file tool");
            DocumentAccess.Check check=()->documentActive(token,signal);
            Uri treeUri=Uri.parse(e.getString("tree"));
            boolean providerTree=providerFolder(e.optString("tree"));
            if(providerTree){
                ContentResolver resolver=getContentResolver();
                if(tool.equals("phone_list"))return DocumentAccess.ProviderShare.list(resolver,treeUri,path,signal,check).toString(2);
                if(tool.equals("phone_read")){
                    byte[] bytes=DocumentAccess.ProviderShare.read(resolver,treeUri,path,signal,check);
                    return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
                }
                if(tool.equals("phone_create")||tool.equals("phone_create_file")||tool.equals("phone_write")||tool.equals("phone_update")||tool.equals("phone_mkdir")||tool.equals("phone_create_folder")){
                    if(path.isEmpty()||path.endsWith("/"))throw new IOException("Enter a path inside the selected device folder");
                    int cut=path.lastIndexOf('/');
                    String name=cut<0?path:path.substring(cut+1);
                    if(tool.equals("phone_mkdir")||tool.equals("phone_create_folder")){
                        DocumentAccess.ProviderShare.mkdir(resolver,treeUri,path,signal,check);
                        return "Created device folder "+name+".";
                    }
                    if(tool.equals("phone_create")||tool.equals("phone_create_file")){
                        if(name.isEmpty()||name.equals(".")||name.equals("..")||name.getBytes(StandardCharsets.UTF_8).length>255||name.indexOf('%')>=0||name.indexOf(':')>=0)
                            throw new IOException("Choose a plain new filename of at most 255 UTF-8 bytes");
                        byte[] bytes=devicePayload(args);
                        DocumentAccess.ProviderShare.writeNew(resolver,treeUri,path,bytes,signal,check);
                        createdName=name;
                        byte[] actual=DocumentAccess.ProviderShare.read(resolver,treeUri,path,signal,check);
                        if(!Arrays.equals(bytes,actual))throw new IOException("Device file readback differs from the requested contents");
                        return "Created and verified device file "+name+" ("+bytes.length+" bytes).";
                    }
                    byte[] bytes=devicePayload(args);
                    String made=DocumentAccess.ProviderShare.write(resolver,treeUri,path,bytes,signal,check);
                    if(made!=null)createdName=made;
                    byte[] actual=DocumentAccess.ProviderShare.read(resolver,treeUri,path,signal,check);
                    if(!Arrays.equals(bytes,actual))throw new IOException("Device file readback differs from the requested contents");
                    return "Wrote and verified device file "+name+" ("+bytes.length+" bytes).";
                }
            }
            DocumentAccess.Tree documents=new DocumentAccess.Tree(getContentResolver(),treeUri,mutating,signal,check,providerTree);
            if(tool.equals("phone_list"))return documents.list(documents.resolve(path)).toString(2);
            if(tool.equals("phone_stat"))return documents.describe(documents.resolve(path)).toString(2);
            if(tool.equals("phone_search"))return documents.search(documents.resolve(path),path,args.optString("query"),args.optString("mode")).toString(2);
            if(tool.equals("phone_read")){
                try(InputStream in=documents.input(documents.resolve(path))){
                    byte[] bytes=read(in,Integer.MAX_VALUE);
                    return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
                }
            }
            if(path.isEmpty()||path.endsWith("/"))throw new IOException("Enter a path inside the selected device folder");
            int cut=path.lastIndexOf('/');
            String parentPath=cut<0?"":path.substring(0,cut);
            String name=cut<0?path:path.substring(cut+1);
            if(tool.equals("phone_create")||tool.equals("phone_create_file")){
                if(name.isEmpty()||name.equals(".")||name.equals("..")||name.getBytes(StandardCharsets.UTF_8).length>255||name.indexOf('%')>=0||name.indexOf(':')>=0)
                    throw new IOException("Choose a plain new filename of at most 255 UTF-8 bytes");
                byte[] bytes=devicePayload(args);
                String id=documents.create(documents.resolve(parentPath),name,"text/plain");
                createdName=name;
                documents.writeFresh(id,new ByteArrayInputStream(bytes));
                try(InputStream in=documents.input(id)){
                    byte[] actual=read(in,Integer.MAX_VALUE);
                    if(!Arrays.equals(bytes,actual))throw new IOException("Device file readback differs from the requested contents");
                }
                return "Created and verified device file "+name+" ("+bytes.length+" bytes).";
            }
            if(tool.equals("phone_write")||tool.equals("phone_update")){
                byte[] bytes=devicePayload(args);
                String parent=documents.resolve(parentPath);
                String existing=documents.child(parent,name);
                String id=existing;
                if(existing==null){
                    id=documents.create(parent,name,"application/octet-stream");
                    createdName=name;
                    documents.writeFresh(id,new ByteArrayInputStream(bytes));
                }else documents.write(id,new ByteArrayInputStream(bytes));
                String placed=documents.child(parent,name);
                if(placed!=null)id=placed;
                try(InputStream in=documents.input(id)){
                    byte[] actual=read(in,Integer.MAX_VALUE);
                    if(!Arrays.equals(bytes,actual))throw new IOException("Device file readback differs from the requested contents");
                }
                return "Wrote and verified device file "+name+" ("+bytes.length+" bytes).";
            }
            if(tool.equals("phone_mkdir")||tool.equals("phone_create_folder")){
                documents.create(documents.resolve(parentPath),name,DocumentsContract.Document.MIME_TYPE_DIR);
                return "Created device folder "+name+".";
            }
            String destination=args.optString("destination");
            if(destination.isEmpty()||destination.startsWith("/")||destination.contains("\\")||destination.indexOf('\0')>=0||destination.endsWith("/"))
                throw new IOException("Enter a destination inside the selected device folder");
            DocumentAccess.boundPath(destination);
            int split=destination.lastIndexOf('/');
            String targetParent=documents.resolve(split<0?"":destination.substring(0,split));
            String targetName=split<0?destination:destination.substring(split+1);
            String sourceParent=documents.resolve(parentPath);
            String sourceId=documents.resolve(path);
            if(tool.equals("phone_copy")){
                documents.copy(sourceId,sourceParent,name,targetParent,targetName);
                return "Copied to "+destination;
            }
            if(targetParent.equals(sourceParent)){
                documents.rename(sourceId,sourceParent,targetName);
                return "Moved to "+destination+" by copying into the selected folder and removing the original after verification";
            }
            return "Moved to "+destination+" "+documents.move(sourceId,sourceParent,name,targetParent,targetName);
        }catch(Exception error){if(createdName!=null)throw new IOException("New device document "+createdName+" may remain incomplete or unverified. Existing documents were not replaced. "+safe(error),error);throw error;}finally{documentSignals.remove(signal);}
    }
    private void preserveInputs(){if(closed||state==null)return;try{JSONObject result=(JSONObject)Core.call(new JSONObject().put("op","event").put("action","capture").put("state",state).put("inputs",inputs()).put("root",root()));JSONObject next=result.getJSONObject("state");save(next);state=next;media.state(next);JSONObject status=result.getJSONObject("ui").optJSONObject("voice_status");VoiceSession.reconcile(this,next,status==null?"Voice conversation active":status.optString("label"));}catch(Throwable problem){Toast.makeText(this,"Input could not be saved: "+safe(problem),Toast.LENGTH_LONG).show();}}
    boolean voiceForeground(){return !closed&&!ratePaused;}
    void voiceSessionReady(String session){if(!closed)media.backgroundReady(session);}
    void voiceSessionStopped(String session){if(closed||state==null||!state.optString("voice_consent").equals(session))return;media.stopVoice();try{dispatch("voice_session_stop",new JSONObject().put("voice_session",session));}catch(Exception failure){Toast.makeText(this,"Voice stopped",Toast.LENGTH_LONG).show();}}
    @Override public boolean onKeyDown(int keyCode,android.view.KeyEvent event){if(keyCode==android.view.KeyEvent.KEYCODE_BACK&&event.getRepeatCount()==0){handleBack();return true;}return super.onKeyDown(keyCode,event);}
    @SuppressWarnings("deprecation")
    @Override public void onBackPressed(){handleBack();}
    /**
     * R1/R15 Android OS boundary: Camera2 is required to obtain raw grayscale camera
     * frames on Android. All QR detection, alignment, Reed-Solomon decoding, and
     * URI parsing execute in pure Rust (`core/qr.rs`, `core/remote_controller.rs`).
     */
    private volatile Runnable activeQrCloser;
    private void stopRemoteQrCapture(){
        Runnable c=activeQrCloser;
        activeQrCloser=null;
        if(c!=null)try{c.run();}catch(Throwable ignored){}
    }
    private void startRemoteQrCapture(){
        stopRemoteQrCapture();
        try{
            final android.hardware.camera2.CameraManager mgr=(android.hardware.camera2.CameraManager)getSystemService(CAMERA_SERVICE);
            if(mgr==null){Toast.makeText(this,"No camera service available",Toast.LENGTH_LONG).show();return;}
            String chosen=null;
            for(String id:mgr.getCameraIdList()){
                Integer facing=mgr.getCameraCharacteristics(id).get(android.hardware.camera2.CameraCharacteristics.LENS_FACING);
                if(facing!=null&&facing==android.hardware.camera2.CameraCharacteristics.LENS_FACING_BACK){chosen=id;break;}
                if(chosen==null)chosen=id;
            }
            if(chosen==null){Toast.makeText(this,"No camera found",Toast.LENGTH_LONG).show();return;}
            Toast.makeText(this,"Point camera at the host QR code…",Toast.LENGTH_SHORT).show();
            final android.os.HandlerThread thread=new android.os.HandlerThread("rllm-qr-cam");
            thread.start();
            final Handler camHandler=new Handler(thread.getLooper());
            final android.media.ImageReader reader=android.media.ImageReader.newInstance(640,480,android.graphics.ImageFormat.YUV_420_888,2);
            final java.util.concurrent.atomic.AtomicBoolean done=new java.util.concurrent.atomic.AtomicBoolean(false);
            final android.hardware.camera2.CameraDevice[] opened=new android.hardware.camera2.CameraDevice[1];
            final Runnable closeAll=()->{
                if(done.compareAndSet(false,true)){
                    activeQrCloser=null;
                    try{if(opened[0]!=null)opened[0].close();}catch(Throwable ignored){}
                    try{reader.close();}catch(Throwable ignored){}
                    try{thread.quitSafely();}catch(Throwable ignored){}
                }
            };
            activeQrCloser=closeAll;
            camHandler.postDelayed(()->{
                if(!done.get()){
                    closeAll.run();
                    runOnUiThread(()->Toast.makeText(Activity.this,"No QR code detected. Try again or paste the rllm://pair link.",Toast.LENGTH_LONG).show());
                }
            },15000);
            reader.setOnImageAvailableListener(r->{
                android.media.Image img=null;
                try{
                    img=r.acquireLatestImage();
                    if(img==null||done.get())return;
                    int w=img.getWidth(),h=img.getHeight();
                    android.media.Image.Plane yPlane=img.getPlanes()[0];
                    java.nio.ByteBuffer buf=yPlane.getBuffer();
                    int rowStride=yPlane.getRowStride();
                    byte[] luma=new byte[w*h];
                    byte[] row=new byte[rowStride];
                    for(int y=0;y<h;y++){
                        buf.position(y*rowStride);
                        buf.get(row,0,Math.min(rowStride,buf.remaining()));
                        System.arraycopy(row,0,luma,y*w,w);
                    }
                    String b64=android.util.Base64.encodeToString(luma,android.util.Base64.NO_WRAP);
                    JSONObject decoded=(JSONObject)Core.call(new JSONObject().put("op","qr_decode").put("width",w).put("height",h).put("luma_base64",b64));
                    String qrText=decoded.optString("text","");
                    if(!qrText.isEmpty()){
                        closeAll.run();
                        runOnUiThread(()->{
                            if(!closed){
                                try{dispatch("rc_qr_result",new JSONObject().put("qr_text",qrText));}catch(Exception ignored){}
                            }
                        });
                    }
                }catch(Throwable ignored){
                }finally{
                    if(img!=null)try{img.close();}catch(Throwable ignored){}
                }
            },camHandler);
            mgr.openCamera(chosen,new android.hardware.camera2.CameraDevice.StateCallback(){
                @Override public void onOpened(android.hardware.camera2.CameraDevice camera){
                    if(done.get()){try{camera.close();}catch(Throwable ignored){}return;}
                    opened[0]=camera;
                    try{
                        final android.hardware.camera2.CaptureRequest.Builder req=camera.createCaptureRequest(android.hardware.camera2.CameraDevice.TEMPLATE_PREVIEW);
                        req.addTarget(reader.getSurface());
                        camera.createCaptureSession(java.util.Collections.singletonList(reader.getSurface()),new android.hardware.camera2.CameraCaptureSession.StateCallback(){
                            @Override public void onConfigured(android.hardware.camera2.CameraCaptureSession session){
                                try{session.setRepeatingRequest(req.build(),null,camHandler);}catch(Throwable ignored){closeAll.run();}
                            }
                            @Override public void onConfigureFailed(android.hardware.camera2.CameraCaptureSession session){closeAll.run();}
                        },camHandler);
                    }catch(Throwable ignored){closeAll.run();}
                }
                @Override public void onDisconnected(android.hardware.camera2.CameraDevice camera){closeAll.run();}
                @Override public void onError(android.hardware.camera2.CameraDevice camera,int err){closeAll.run();}
            },camHandler);
        }catch(SecurityException denied){
            Toast.makeText(this,"Camera permission denied",Toast.LENGTH_LONG).show();
        }catch(Throwable problem){
            Toast.makeText(this,"Camera unavailable: "+safe(problem),Toast.LENGTH_LONG).show();
        }
    }

    @Override protected void onPause(){stopRemoteQrCapture();PackageInstall.pause(this);ratePaused=true;if(activeAiCoreHandle!=0&&!activeAiCorePhoneTask)try{dispatch("cancel");}catch(Throwable ignored){cancelAiCore();}boolean background=state!=null&&VoiceSession.owns(this,state.optString("voice_consent"));if(state!=null&&state.optBoolean("voice_open")&&!background&&!media.permissionPending())dispatch("voice_suspend");media.pause(background);JSONObject rcObj=state==null?null:state.optJSONObject("rc");if(rcObj!=null&&rcObj.optBoolean("active")){TurnService.startRemoteWatch(()->runOnUiThread(()->{if(!closed)try{dispatch("rc_refresh");}catch(Throwable ignored){}}));}preserveInputs();flushPendingSave();uiStale=true;super.onPause();}
    @Override protected void onStop(){flushPendingSave();super.onStop();}
    @Override protected void onResume(){TurnService.stopRemoteWatch();boolean skipRootRefresh=skipNextDeviceRootResumeRefresh;skipNextDeviceRootResumeRefresh=false;ratePaused=false;media.resume();super.onResume();selfUpdate.resumed();if(state!=null&&!closed&&state.optBoolean("verification_launched"))dispatch("verification_return");if(!loopArmed){loopArmed=true;rateHandler.postDelayed(loopTick,15000);}if(state!=null&&!closed){if(state.optString("model_expected").isEmpty()){sendDispatchInFlight=false;turnActive=false;cancelSendWatchdog();}if(!skipRootRefresh)refreshDeviceRoot();deliverPendingAnnouncement();announcePendingProtectionLoss();dispatch("phone_access_status");refreshRateClock();openRequestedConversation();}}
    @Override public void onConfigurationChanged(android.content.res.Configuration configuration){super.onConfigurationChanged(configuration);viewportWidth=0;viewportHeight=0;queueViewport();}
    @Override protected void onDestroy(){stopRemoteQrCapture();TurnService.stopRemoteWatch();flushPendingSave();pairingReply.close();cancelSendWatchdog();releasePlatformBack();VoiceSession.release(this);TurnService.detach(this);media.close();cancelAiCore();closed=true;pageDeadline.clear();resolution.close();try{JSONObject expected=state==null?null:state.optJSONObject("web_expected");if(expected!=null&&!expected.optString("capture_token").isEmpty())Core.call(new JSONObject().put("op","capture_document_cancel").put("ticket",expected.getString("capture_token")));}catch(Exception ignored){}try{if(state!=null){Core.call(new JSONObject().put("op","stream_owner_cancel").put("owner",state.optString("mcp_client_expected")));}}catch(Exception ignored){}try{if(state!=null&&state.has("mcp_client_resume_token")&&!state.isNull("mcp_client_resume_token"))Core.call(new JSONObject().put("op","stream_resume_close").put("token",state.get("mcp_client_resume_token")));}catch(Exception ignored){}cleanupWorkers.shutdownNow();for(Socket socket:cleanupConnections)try{socket.close();}catch(IOException ignored){}rateHandler.removeCallbacksAndMessages(null);stopExecution();generation++;cancelDocuments();for(Socket socket:activeConnections)try{socket.close();}catch(IOException ignored){}try{Core.call(new JSONObject().put("op","cancel_tool"));}catch(Throwable ignored){}deadlines.shutdownNow();workers.shutdownNow();super.onDestroy();}

    /** Scroll view that restores a saved offset after layout and does not jump to the first field while that restore is in progress. */
    private final class StableScroll extends ScrollView {
        private int kept;
        private boolean pinning;
        private boolean holdFocus;
        private boolean correcting;
        private int pinTries;
        StableScroll(android.content.Context context){super(context);}
        boolean pinning(){return pinning;}
        int kept(){return kept;}
        void pin(int y){
            if(y<=0)return;
            kept=y;pinning=true;holdFocus=true;pinTries=0;
            setFocusable(true);setFocusableInTouchMode(true);
            setDescendantFocusability(android.view.ViewGroup.FOCUS_BEFORE_DESCENDANTS);
            scrollTo(0,y);
        }
        private int pinTarget(){
            View child=getChildCount()>0?getChildAt(0):null;
            if(child==null||child.getHeight()<=0||getHeight()<=0)return -1;
            int max=Math.max(0,child.getHeight()-(getHeight()-getPaddingTop()-getPaddingBottom()));
            if(max==0&&kept>0)return -1;
            return Math.min(kept,max);
        }
        private void applyPin(){
            if(!pinning||correcting)return;
            int target=pinTarget();
            if(target<0){
                if(pinTries++<12)post(this::applyPin);
                else {pinning=false;kept=Math.max(0,getScrollY());}
                return;
            }
            if(getScrollY()!=target){
                correcting=true;scrollTo(0,target);correcting=false;
            }
            if(getScrollY()==target){pinning=false;kept=getScrollY();}
            else if(pinTries++<12)post(this::applyPin);
            else {pinning=false;kept=Math.max(0,getScrollY());}
        }
        @Override protected void onLayout(boolean changed,int l,int t,int r,int b){
            super.onLayout(changed,l,t,r,b);
            if(pinning)applyPin();
        }
        @Override protected boolean onRequestFocusInDescendants(int direction,android.graphics.Rect previouslyFocusedRect){
            if(holdFocus)return false;
            return super.onRequestFocusInDescendants(direction,previouslyFocusedRect);
        }
        @Override public boolean requestChildRectangleOnScreen(View child,android.graphics.Rect rectangle,boolean immediate){
            if(pinning)return false;
            return super.requestChildRectangleOnScreen(child,rectangle,immediate);
        }
        @Override protected void onScrollChanged(int x,int y,int oldX,int oldY){
            super.onScrollChanged(x,y,oldX,oldY);
            if(pinning&&!correcting){
                int target=pinTarget();
                if(target>=0&&y!=target){correcting=true;scrollTo(0,target);correcting=false;return;}
            }
            if(!pinning)kept=y;
        }
    }

    private static boolean storageResponse(JSONObject command) {
        String purpose = command.optString("purpose");
        return purpose.startsWith("drive_") || purpose.equals("listing") || purpose.equals("file") || purpose.equals("saved") || purpose.equals("saved_probe") || purpose.equals("saved_verify");
    }
}
