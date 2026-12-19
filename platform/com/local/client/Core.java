package com.local.client;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
final class Core {
    static { System.loadLibrary("client"); }
    private static native byte[] process(byte[] input);
    private static native String onDeviceCapability();
    private static native void setReaDataDir(String path);
    /**
     * Points REA at the app-private files directory before any core call.
     * The saved offload file is getFilesDir()/rea/mcp-offload.json.
     */
    static void bindFiles(java.io.File files) {
        if (files == null) return;
        java.io.File dir = new java.io.File(files, "rea");
        if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) {
            android.util.Log.e("RLLM", "REA data directory could not be created: " + dir.getAbsolutePath());
            return;
        }
        dir.setReadable(true, true);
        dir.setWritable(true, true);
        dir.setExecutable(true, true);
        setReaDataDir(dir.getAbsolutePath());
    }
    static Object call(JSONObject input) throws Exception {
        byte[] bytes=process(input.toString().getBytes(StandardCharsets.UTF_8));
        if(bytes==null) throw new Exception("Unable to allocate core response");
        JSONObject result=new JSONObject(new String(bytes,StandardCharsets.UTF_8));
        if(result.has("error")) throw new Exception(result.getString("error"));
        return result.get("value");
    }
    /**
     * The measured capability record the core publishes for every on-device
     * provider. The shared limits live in that record, so this layer reads them
     * instead of repeating them.
     */
    static JSONObject onDeviceCapabilityRecord() throws Exception {
        String raw=onDeviceCapability();
        if(raw==null||raw.isEmpty()) throw new Exception("The on-device capability record is unavailable");
        return new JSONObject(raw);
    }
}
