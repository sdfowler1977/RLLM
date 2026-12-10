package com.local.client;

import android.content.Context;
import com.google.mlkit.common.MlKit;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.util.Base64;
import android.util.Log;
import com.google.common.util.concurrent.FutureCallback;
import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.MoreExecutors;
import com.google.mlkit.genai.common.DownloadCallback;
import com.google.mlkit.genai.common.FeatureStatus;
import com.google.mlkit.genai.common.FunctionArgValue;
import com.google.mlkit.genai.common.FunctionCall;
import com.google.mlkit.genai.common.GenAiException;
import com.google.mlkit.genai.common.StreamingCallback;
import com.google.mlkit.genai.prompt.Candidate;
import com.google.mlkit.genai.prompt.Content;
import com.google.mlkit.genai.prompt.Feature;
import com.google.mlkit.genai.prompt.FunctionCallPart;
import com.google.mlkit.genai.prompt.FunctionResponsePart;
import com.google.mlkit.genai.prompt.GenerateContentRequest;
import com.google.mlkit.genai.prompt.GenerateContentResponse;
import com.google.mlkit.genai.prompt.Generation;
import com.google.mlkit.genai.prompt.SystemInstruction;
import com.google.mlkit.genai.prompt.java.GenerativeModelFutures;
import com.google.mlkit.genai.schema.tools.FunctionDeclaration;
import com.google.mlkit.genai.schema.tools.FunctionSchema;
import com.google.mlkit.genai.schema.tools.FunctionType;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The Android bridge for a single, fully replayed Rust-owned conversation. */
final class AiCore {
    private static final int CHUNK = 0;
    private static final int COMPLETE = 1;
    private static final int ERROR = 2;
    private static final int STATUS = 3;
    private static final int PROGRESS = 4;
    private static final int FUNCTION = 5;
    private static final int DOWNLOAD_DONE = 6;
    private static final int WARMUP_DONE = 7;
    private static final int THOUGHT = 8;
    // Google documents Prompt API input as under 4,000 tokens. Rust uses a
    // conservative first projection; this SDK count enforces the exact boundary.
    private static final int MAX_INPUT_TOKENS = 3999;
    private static final int FALLBACK_OUTPUT_TOKENS = 256;
    /**
     * The shared limits live in the core's measured capability record. This
     * layer reads that record instead of repeating them.
     */
    private static JSONObject limits() throws IOException {
        JSONObject record;
        try { record = Core.onDeviceCapabilityRecord(); }
        catch (Exception problem) { record = new JSONObject(); }
        JSONObject provider = record.optJSONObject("aicore");
        JSONObject values = provider == null ? null : provider.optJSONObject("limits");
        // The core also publishes the bare limits of a provider under its name.
        if (values == null && provider != null && provider.has("max_output_tokens")) values = provider;
        // A record that carries no limits never blocks the chat: the documented product bounds apply.
        if (values == null) values = documentedLimits();
        return values;
    }

    /** Product-wide documented bounds, the same constants the core starts every on-device provider from. */
    private static JSONObject documentedLimits() {
        JSONObject values = new JSONObject();
        try {
            values.put("context_budget_tokens", 2400);
            values.put("max_output_tokens", 4096);
            values.put("max_images", 10);
            values.put("max_image_bytes", 128 * 1024);
            values.put("max_function_declarations", 16);
            values.put("max_schema_properties", 64);
            values.put("max_request_bytes", 256 * 1024);
        } catch (org.json.JSONException ignored) { }
        return values;
    }
    /** The model identity comes from the same measured record. */
    private static String providerModel() {
        try {
            JSONObject provider = Core.onDeviceCapabilityRecord().optJSONObject("aicore");
            return provider == null ? "" : provider.optString("model", "");
        } catch (Exception problem) { return ""; }
    }
    private static final ExecutorService WORK = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "rllm-aicore");
        thread.setDaemon(true);
        return thread;
    });
    private static final Map<Long, AtomicBoolean> ACTIVE = new ConcurrentHashMap<>();
    private static final Map<Long, ListenableFuture<?>> REQUESTS = new ConcurrentHashMap<>();
    private static volatile GenerativeModelFutures cachedClient;
    private static volatile Context appContext;
    private static volatile boolean mlkitReady;
    static void attach(Context context) {
        if (context != null && appContext == null) appContext = context.getApplicationContext();
    }
    private static void ensureMlKit() {
        if (mlkitReady) return;
        synchronized (AiCore.class) {
            if (mlkitReady) return;
            Context context = appContext;
            if (context == null) throw new IllegalStateException("AICore is not ready: the app context was not attached before use.");
            MlKit.initialize(context);
            mlkitReady = true;
        }
    }
    private static native void onToken(long handle, String text, int eventKind);

    private AiCore() {}

    static void start(long handle, byte[] request) {
        AtomicBoolean active = register(handle);
        FutureTask<Void> task = new FutureTask<>(() -> {
            generate(handle, active, request);
            return null;
        });
        WORK.execute(task);
    }

    static void checkStatus(long handle) {
        AtomicBoolean active = register(handle);
        WORK.execute(() -> {
            try {
                GenerativeModelFutures client = client();
                int status = Futures.getUnchecked(client.checkStatus());
                JSONObject result = new JSONObject().put("availability", statusName(status));
                result.put("model", providerModel());
                result.put("modalities", new JSONArray().put("text").put("image"));
                result.put("accelerator", "unknown");
                result.put("device", android.os.Build.MANUFACTURER + " " + android.os.Build.MODEL);
                if (status == FeatureStatus.AVAILABLE) {
                    List<Integer> features = Futures.getUnchecked(client.getAvailableFeatures());
                    result.put("system_prompt", features.contains(Feature.SYSTEM_PROMPT));
                    result.put("function_calling", features.contains(Feature.FUNCTION_CALLING));
                    result.put("token_limit", Futures.getUnchecked(client.getTokenLimit()));
                }
                if (status != FeatureStatus.AVAILABLE) clearClient();
                terminal(handle, active, result.toString(), STATUS);
            } catch (Throwable problem) {
                terminalError(handle, active, problem);
            }
        });
    }

    static void download(long handle) {
        AtomicBoolean active = register(handle);
        WORK.execute(() -> {
            try {
                GenerativeModelFutures client = client();
                int status = Futures.getUnchecked(client.checkStatus());
                if (status != FeatureStatus.DOWNLOADABLE && status != FeatureStatus.DOWNLOADING) {
                    throw new IOException("The AICore model is not available to download. Enable Developer mode and AICore in Android settings first.");
                }
                AtomicBoolean ended = new AtomicBoolean(false);
                onToken(handle, new JSONObject().put("phase", "download").put("started", true).toString(), PROGRESS);
                ListenableFuture<Void> future = client.download(new DownloadCallback() {
                    @Override public void onDownloadStarted(long bytesToDownload) {
                        if (isActive(handle, active)) emit(handle, active, progress(bytesToDownload, -1), PROGRESS);
                    }
                    @Override public void onDownloadProgress(long bytesDownloaded) {
                        if (isActive(handle, active)) emit(handle, active, progress(bytesDownloaded, -1), PROGRESS);
                    }
                    @Override public void onDownloadCompleted() {
                        if (ended.compareAndSet(false, true)) terminal(handle, active, "{\"downloaded\":true}", DOWNLOAD_DONE);
                    }
                    @Override public void onDownloadFailed(GenAiException failure) {
                        if (ended.compareAndSet(false, true)) terminalError(handle, active, failure);
                    }
                });
                REQUESTS.put(handle, future);
                Futures.addCallback(future, new FutureCallback<Void>() {
                    @Override public void onSuccess(Void ignored) {
                        if (ended.compareAndSet(false, true)) terminal(handle, active, "{\"downloaded\":true}", DOWNLOAD_DONE);
                    }
                    @Override public void onFailure(Throwable problem) {
                        if (ended.compareAndSet(false, true)) terminalError(handle, active, problem);
                    }
                }, MoreExecutors.directExecutor());
            } catch (Throwable problem) {
                terminalError(handle, active, problem);
            }
        });
    }

    static void warmup(long handle) {
        AtomicBoolean active = register(handle);
        WORK.execute(() -> {
            try {
                GenerativeModelFutures client = client();
                requireAvailable(client);
                ListenableFuture<Void> future = client.warmup();
                REQUESTS.put(handle, future);
                Futures.addCallback(future, new FutureCallback<Void>() {
                    @Override public void onSuccess(Void ignored) {
                        terminal(handle, active, "{\"warmed\":true}", WARMUP_DONE);
                    }
                    @Override public void onFailure(Throwable problem) { terminalError(handle, active, problem); }
                }, MoreExecutors.directExecutor());
            } catch (Throwable problem) {
                terminalError(handle, active, problem);
            }
        });
    }

    static void cancel(long handle) {
        AtomicBoolean active = ACTIVE.remove(handle);
        if (active != null) active.set(false);
        ListenableFuture<?> future = REQUESTS.remove(handle);
        if (future != null) future.cancel(true);
    }

    private static AtomicBoolean register(long handle) {
        AtomicBoolean active = new AtomicBoolean(true);
        AtomicBoolean prior = ACTIVE.putIfAbsent(handle, active);
        if (prior != null) throw new IllegalStateException("AICore handle is already active");
        return active;
    }

    private static GenerativeModelFutures client() {
        GenerativeModelFutures client = cachedClient;
        if (client != null) return client;
        synchronized (AiCore.class) {
            client = cachedClient;
            if (client == null) {
                ensureMlKit();
                client = GenerativeModelFutures.from(Generation.INSTANCE.getClient());
                cachedClient = client;
            }
        }
        return client;
    }

    private static void clearClient() {
        synchronized (AiCore.class) { cachedClient = null; }
    }

    private static int requireAvailable(GenerativeModelFutures client) {
        int status = Futures.getUnchecked(client.checkStatus());
        if (status != FeatureStatus.AVAILABLE) {
            clearClient();
            throw new IllegalStateException("AICore is not ready on this device (" + statusName(status) + "). Enable Developer mode, enable AICore, and download the AICore model before using this provider.");
        }
        return status;
    }

    private static void generate(long handle, AtomicBoolean active, byte[] bytes) {
        List<Bitmap> bitmaps = new ArrayList<>();
        try {
            if (!isActive(handle, active)) return;
            JSONObject capability = limits();
            int maxOutputTokens = capability.getInt("max_output_tokens");
            int maxImages = capability.getInt("max_images");
            int maxImageBytes = capability.getInt("max_image_bytes");
            JSONObject input = decode(bytes, capability.getInt("max_request_bytes"));
            JSONArray roles = input.getJSONArray("roles");
            JSONArray texts = input.getJSONArray("texts");
            JSONArray imageTurns = input.optJSONArray("images");
            JSONArray callTurns = input.optJSONArray("calls");
            JSONObject generation = input.optJSONObject("generation");
            boolean enableThinking = generation != null && generation.optBoolean("enable_thinking", false);
            if (roles.length() == 0 || roles.length() != texts.length() || roles.length() > 2000) {
                throw new IOException("AICore requires the complete ordered conversation; no turns were removed.");
            }
            if (enableThinking && roles.length() > 1) {
                throw new IOException("AICore thinking mode supports single-turn requests only; this request contains multiple turns. No conversation turns were removed.");
            }
            if (imageTurns != null && imageTurns.length() != roles.length()) {
                throw new IOException("AICore image rows must align with every conversation turn.");
            }
            if (callTurns != null && callTurns.length() != roles.length()) {
                throw new IOException("AICore function rows must align with every conversation turn.");
            }

            GenerativeModelFutures client = client();
            requireAvailable(client);
            List<Integer> features = Futures.getUnchecked(client.getAvailableFeatures());
            boolean systemFeature = features.contains(Feature.SYSTEM_PROMPT);
            String system = input.optString("system_instruction", "");
            // Older AICore builds may reject function-call or function-response
            // parts; one downgrade to the truthful prose replay keeps those
            // devices working without losing a single conversation turn.
            boolean structured = callTurns != null;
            while (true) {
            try {
            List<Content> contents = new ArrayList<>();
            int imageBytes = 0;
            int imageCount = 0;
            int firstUser = -1;
            for (int i = 0; i < roles.length(); i++) {
                String role = roles.getString(i);
                String text = texts.getString(i);
                int sdkRole;
                if ("user".equals(role)) {
                    sdkRole = Content.Role.USER;
                } else if ("assistant".equals(role)) {
                    sdkRole = Content.Role.MODEL;
                } else {
                    throw new IOException("AICore conversation roles must be user or assistant.");
                }
                Content.Builder content = new Content.Builder().role(sdkRole);
                JSONArray turnImages = imageTurns == null ? null : imageTurns.getJSONArray(i);
                if (turnImages != null && turnImages.length() > 0 && sdkRole != Content.Role.USER) {
                    throw new IOException("AICore images may only be attached to user turns.");
                }
                if (turnImages != null) for (int j = 0; j < turnImages.length(); j++) {
                    JSONObject image = turnImages.getJSONObject(j);
                    String mime = image.getString("mime");
                    if (!"image/png".equals(mime) && !"image/jpeg".equals(mime)) {
                        throw new IOException("AICore images must use image/png or image/jpeg.");
                    }
                    byte[] raw = Base64.decode(image.getString("data"), Base64.NO_WRAP);
                    int declaredBytes = image.getInt("bytes");
                    if (raw.length == 0 || raw.length != declaredBytes) {
                        throw new IOException("AICore image byte count does not match its data.");
                    }
                    imageBytes += raw.length;
                    imageCount++;
                    if (imageCount > maxImages || imageBytes > maxImageBytes) {
                        throw new IOException("AICore images exceed " + maxImages + " images or the " + (maxImageBytes / 1024) + " KiB raw image budget.");
                    }
                    Bitmap bitmap = BitmapFactory.decodeByteArray(raw, 0, raw.length);
                    if (bitmap == null) throw new IOException("AICore could not decode an input image.");
                    bitmaps.add(bitmap);
                    content.image(bitmap);
                }
                JSONObject row = structured ? callTurns.optJSONObject(i) : null;
                if (row != null) {
                    // A structured turn rides on the wire as a typed part;
                    // its prose content stays the truthful text replay.
                    String kind = row.getString("kind");
                    String expected;
                    if ("call".equals(kind)) expected = "assistant";
                    else if ("result".equals(kind)) expected = "user";
                    else throw new IOException("AICore function rows must declare the kind call or result.");
                    if (!expected.equals(role)) throw new IOException("AICore function " + kind + " rows ride on " + expected + " turns.");
                    String id = row.getString("id");
                    String name = row.getString("name");
                    if (id.isEmpty() || name.isEmpty()) throw new IOException("AICore function rows require a provider call identity and a function name.");
                    if ("call".equals(kind)) {
                        content.addPart(new FunctionCallPart(new FunctionCall(name, argumentValues(row.getJSONObject("arguments")), id)));
                    } else {
                        content.addPart(new FunctionResponsePart(id, name, responseMap(row.getJSONObject("response"))));
                    }
                    contents.add(content.build());
                    continue;
                }
                if (firstUser < 0 && sdkRole == Content.Role.USER) firstUser = i;
                if (!systemFeature && !system.isEmpty() && i == firstUser) {
                    text = system + "\n\n--- Conversation ---\n" + text;
                }
                content.text(text);
                contents.add(content.build());
            }
            if (!systemFeature && !system.isEmpty() && firstUser < 0) {
                throw new IOException("This device lacks separate system-instruction support and the replayed conversation has no user turn to carry the instruction.");
            }
            GenerateContentRequest.Builder builder = new GenerateContentRequest.Builder(contents);
            if (systemFeature && !system.isEmpty()) builder.setSystemInstruction(new SystemInstruction(system));

            builder.setEnableThinking(enableThinking);
            int outputTokens = generation == null ? maxOutputTokens : generation.optInt("max_output_tokens", maxOutputTokens);
            if (outputTokens < 1 || outputTokens > maxOutputTokens) throw new IOException("AICore output-token limit must be 1–" + maxOutputTokens + ".");
            builder.setMaxOutputTokens(outputTokens);
            if (generation != null && generation.has("temperature")) {
                double temperature = generation.getDouble("temperature");
                if (!Double.isFinite(temperature) || temperature < 0.0 || temperature > 1.0) throw new IOException("AICore temperature must be between 0 and 1.");
                builder.setTemperature((float) temperature);
            }
            if (generation != null && generation.has("top_k")) {
                int topK = generation.getInt("top_k");
                if (topK < 1 || topK > 64) throw new IOException("AICore top K must be between 1 and 64.");
                builder.setTopK(topK);
            }

            List<FunctionDeclaration> declarations = declarations(input.optJSONArray("tools"), capability.getInt("max_function_declarations"), capability.getInt("max_schema_properties"));
            if (!declarations.isEmpty()) {
                if (!features.contains(Feature.FUNCTION_CALLING)) {
                    // A scoped refusal for this request. The device cannot carry
                    // native function declarations, so the verdict names the
                    // requested tools and the caller negotiates the wire this
                    // device supports. No other request or connection changes.
                    recycleBitmaps(bitmaps);
                    terminal(handle, active, capabilityVerdict(input.optJSONArray("tools")), ERROR);
                    return;
                }
                builder.setTools(declarations);
            }

            GenerateContentRequest request = builder.build();
            int inputTokens = -1;
            int runtimeLimit = -1;
            boolean tokenAccountingAvailable = false;
            try {
                inputTokens = Futures.getUnchecked(client.countTokens(request)).getTotalTokens();
                runtimeLimit = Futures.getUnchecked(client.getTokenLimit());
                tokenAccountingAvailable = true;
            } catch (Throwable budgetFailure) {
                Log.w("RLLM-AICore", "Prompt token budget APIs unavailable; using fixed output cap", budgetFailure);
            }
            if (inputTokens > MAX_INPUT_TOKENS) throw new IOException("AICORE_EXACT_COUNT:" + inputTokens);
            // AICore defines getTokenLimit as the combined input/output window.
            // Reuse Rust's exact-count compaction path if an available window
            // leaves no token for output; never submit an over-limit request.
            if (tokenAccountingAvailable && runtimeLimit <= inputTokens) {
                throw new IOException("AICORE_EXACT_COUNT:" + inputTokens);
            }
            if (tokenAccountingAvailable) {
                outputTokens = Math.max(1, Math.min(outputTokens, runtimeLimit - inputTokens));
            } else {
                outputTokens = Math.min(outputTokens, FALLBACK_OUTPUT_TOKENS);
            }
            builder.setMaxOutputTokens(outputTokens);
            request = builder.build();
            if (!isActive(handle, active)) return;
            // The SDK count is fixed once the request is built; -1 (accounting unavailable) is reported as not measured.
            final int measuredInputTokens = Math.max(0, inputTokens);

            StringBuilder streamed = new StringBuilder();
            StringBuilder streamedThoughts = new StringBuilder();
            Set<String> emittedCalls = Collections.synchronizedSet(new HashSet<>());
            AtomicInteger callIndex = new AtomicInteger();
            StreamingCallback stream = new StreamingCallback() {
                @Override public void onNewText(String value) {
                    if (!isActive(handle, active) || value == null || value.isEmpty()) return;
                    synchronized (streamed) { streamed.append(value); }
                    emit(handle, active, value, CHUNK);
                }
                @Override public void onNewThought(String value) {
                    if (!isActive(handle, active) || value == null || value.isEmpty()) return;
                    synchronized (streamedThoughts) { streamedThoughts.append(value); }
                    emit(handle, active, value, THOUGHT);
                }
                @Override public void onNewFunctionCall(FunctionCall call) {
                    if (!isActive(handle, active) || call == null) return;
                    try {
                        JSONObject encoded = functionCall(call);
                        String key = callKey(call, encoded);
                        if (emittedCalls.add(key)) {
                            encoded.put("index", callIndex.getAndIncrement());
                            emit(handle, active, encoded.toString(), FUNCTION);
                        }
                    } catch (Exception problem) {
                        terminalError(handle, active, problem);
                    }
                }
            };
            final long generationStarted = System.nanoTime();
            // Tool requests use the SDK's completed candidate. Some AICore versions
            // stream raw call control markers before returning a typed FunctionCall.
            ListenableFuture<GenerateContentResponse> future = declarations.isEmpty()
                    ? client.generateContent(request, stream)
                    : client.generateContent(request);
            REQUESTS.put(handle, future);
            Futures.addCallback(future, new FutureCallback<GenerateContentResponse>() {
                @Override public void onSuccess(GenerateContentResponse response) {
                    try {
                        if (!isActive(handle, active)) return;
                        List<Candidate> candidates = response.getCandidates();
                        if (candidates == null || candidates.isEmpty()) throw new IOException("AICore returned no candidate.");
                        Candidate candidate = candidates.get(0);
                        StringBuilder finalThoughts = new StringBuilder();
                        List<Candidate> thoughtProcess = response.getThoughtProcess();
                        if (thoughtProcess != null) for (Candidate thought : thoughtProcess) {
                            if (thought != null && thought.getText() != null) finalThoughts.append(thought.getText());
                        }
                        String seenThoughts;
                        synchronized (streamedThoughts) { seenThoughts = streamedThoughts.toString(); }
                        String fullThoughts = finalThoughts.toString();
                        if (fullThoughts.startsWith(seenThoughts)) {
                            String suffix = fullThoughts.substring(seenThoughts.length());
                            if (!suffix.isEmpty()) emit(handle, active, suffix, THOUGHT);
                        } else if (seenThoughts.isEmpty() && !fullThoughts.isEmpty()) {
                            emit(handle, active, fullThoughts, THOUGHT);
                        }
                        String finalText = candidate.getText() == null ? "" : candidate.getText();
                        String seen;
                        synchronized (streamed) { seen = streamed.toString(); }
                        if (finalText.startsWith(seen)) {
                            String suffix = finalText.substring(seen.length());
                            if (!suffix.isEmpty()) emit(handle, active, suffix, CHUNK);
                        } else if (seen.isEmpty() && !finalText.isEmpty()) {
                            emit(handle, active, finalText, CHUNK);
                        } else if (!finalText.equals(seen)) {
                            throw new IOException("AICore streamed text did not match its completed candidate; the reply was not accepted.");
                        }
                        List<FunctionCall> calls = candidate.getFunctionCalls();
                        if ((calls == null || calls.isEmpty()) && finalText.trim().isEmpty()) {
                            throw new IOException("AICore returned an empty response.");
                        }
                        if (calls != null) for (FunctionCall call : calls) {
                            JSONObject encoded = functionCall(call);
                            String key = callKey(call, encoded);
                            if (emittedCalls.add(key)) {
                                encoded.put("index", callIndex.getAndIncrement());
                                emit(handle, active, encoded.toString(), FUNCTION);
                            }
                        }
                        String finish = finishReason(candidate.getFinishReason(), calls != null && !calls.isEmpty());
                        long elapsedMs = (System.nanoTime() - generationStarted) / 1000000L;
                        terminal(handle, active, new JSONObject().put("finish_reason", finish)
                                .put("input_tokens", measuredInputTokens).put("elapsed_ms", elapsedMs).toString(), COMPLETE);
                    } catch (Throwable problem) {
                        terminalError(handle, active, problem);
                    } finally {
                        recycleBitmaps(bitmaps);
                    }
                }
                @Override public void onFailure(Throwable problem) { recycleBitmaps(bitmaps); terminalError(handle, active, problem); }
            }, MoreExecutors.directExecutor());
            return;
            } catch (Throwable problem) {
                if (!structured) throw problem;
                String retryMessage = message(problem);
                if (retryMessage != null && retryMessage.startsWith("AICORE_EXACT_COUNT:")) throw problem;
                // The typed parts failed at build, token-count or dispatch
                // time; retry exactly once as the plain-text replay.
                structured = false;
                recycleBitmaps(bitmaps);
                bitmaps.clear();
            }
            }
        } catch (Throwable problem) {
            recycleBitmaps(bitmaps);
            terminalError(handle, active, problem);
        }
    }

    private static void recycleBitmaps(List<Bitmap> bitmaps) {
        for (Bitmap bitmap : bitmaps) if (bitmap != null && !bitmap.isRecycled()) bitmap.recycle();
    }

    /**
     * The capability verdict for a device that cannot carry the request's
     * function declarations. It names the requested tools so the caller can
     * choose the wire this device supports.
     */
    private static String capabilityVerdict(JSONArray tools) {
        JSONArray names = new JSONArray();
        if (tools != null) for (int i = 0; i < tools.length(); i++) {
            JSONObject wrapper = tools.optJSONObject(i);
            JSONObject function = wrapper == null ? null : wrapper.optJSONObject("function");
            String name = function == null ? "" : function.optString("name", "");
            if (!name.isEmpty()) names.put(name);
        }
        try {
            return new JSONObject()
                    .put("capability", "function_calling")
                    .put("supported", false)
                    .put("tools", names)
                    .put("fallback", "text_envelope")
                    .put("reason", "This AICore model does not support function calling.")
                    .toString();
        } catch (JSONException impossible) {
            return "{\"capability\":\"function_calling\",\"supported\":false}";
        }
    }

    private static List<FunctionDeclaration> declarations(JSONArray tools, int maxDeclarations, int maxSchemaProperties) throws Exception {
        if (tools == null || tools.length() == 0) return Collections.emptyList();
        if (tools.length() > maxDeclarations) throw new IOException("AICore accepts at most " + maxDeclarations + " structured function declarations.");
        List<FunctionDeclaration> result = new ArrayList<>();
        for (int i = 0; i < tools.length(); i++) {
            JSONObject wrapper = tools.getJSONObject(i);
            JSONObject function = wrapper.optJSONObject("function");
            if (function == null) throw new IOException("AICore structured tools require the chat function declaration shape.");
            String name = function.getString("name");
            String description = function.optString("description", "");
            JSONObject parameters = function.optJSONObject("parameters");
            if (parameters == null || !"object".equals(parameters.optString("type"))) throw new IOException("AICore function parameters must use an object schema.");
            result.add(new FunctionDeclaration(name, description, schema(parameters, maxSchemaProperties)));
        }
        return result;
    }

    private static FunctionSchema schema(JSONObject source, int maxProperties) throws Exception {
        String typeName = source.optString("type", "object");
        int type;
        if ("object".equals(typeName)) type = FunctionType.OBJECT;
        else if ("string".equals(typeName)) type = FunctionType.STRING;
        else if ("number".equals(typeName)) type = FunctionType.NUMBER;
        else if ("integer".equals(typeName)) type = FunctionType.INTEGER;
        else if ("boolean".equals(typeName)) type = FunctionType.BOOLEAN;
        else if ("array".equals(typeName)) type = FunctionType.ARRAY;
        else throw new IOException("Unsupported AICore function schema type: " + typeName);
        Map<String, FunctionSchema> properties = new HashMap<>();
        JSONObject propertyJson = source.optJSONObject("properties");
        if (propertyJson != null) {
            if (propertyJson.length() > maxProperties) throw new IOException("AICore function schema has more than " + maxProperties + " properties.");
            java.util.Iterator<String> names = propertyJson.keys();
            while (names.hasNext()) {
                String key = names.next();
                properties.put(key, schema(propertyJson.getJSONObject(key), maxProperties));
            }
        }
        List<String> required = new ArrayList<>();
        JSONArray requiredJson = source.optJSONArray("required");
        if (requiredJson != null) for (int i = 0; i < requiredJson.length(); i++) required.add(requiredJson.getString(i));
        List<String> enumValues = new ArrayList<>();
        JSONArray enumJson = source.optJSONArray("enum");
        if (enumJson != null) for (int i = 0; i < enumJson.length(); i++) enumValues.add(enumJson.getString(i));
        FunctionSchema items = source.has("items") ? schema(source.getJSONObject("items"), maxProperties) : null;
        return new FunctionSchema(type, source.optString("description", ""), properties, required, enumValues,
                source.optString("format", null), null, items);
    }

    private static JSONObject functionCall(FunctionCall call) throws JSONException {
        JSONObject arguments = new JSONObject();
        for (Map.Entry<String, FunctionArgValue> entry : call.getArguments().entrySet()) {
            arguments.put(entry.getKey(), argumentValue(entry.getValue()));
        }
        String id = call.getId();
        if (id == null || id.isEmpty()) id = "aicore-call-" + Integer.toHexString(call.hashCode());
        return new JSONObject().put("id", id).put("type", "function")
                .put("function", new JSONObject().put("name", call.getName()).put("arguments", arguments.toString()));
    }

    private static Object argumentValue(FunctionArgValue value) throws JSONException {
        if (value instanceof FunctionArgValue.StringValue) return ((FunctionArgValue.StringValue) value).getValue();
        if (value instanceof FunctionArgValue.IntValue) return ((FunctionArgValue.IntValue) value).getValue();
        if (value instanceof FunctionArgValue.LongValue) return ((FunctionArgValue.LongValue) value).getValue();
        if (value instanceof FunctionArgValue.DoubleValue) return ((FunctionArgValue.DoubleValue) value).getValue();
        if (value instanceof FunctionArgValue.BoolValue) return ((FunctionArgValue.BoolValue) value).getValue();
        if (value instanceof FunctionArgValue.MapValue) {
            JSONObject result = new JSONObject();
            for (Map.Entry<String, FunctionArgValue> entry : ((FunctionArgValue.MapValue) value).getMap().entrySet()) {
                result.put(entry.getKey(), argumentValue(entry.getValue()));
            }
            return result;
        }
        if (value instanceof FunctionArgValue.ListValue) {
            JSONArray result = new JSONArray();
            for (FunctionArgValue item : ((FunctionArgValue.ListValue) value).getValues()) result.put(argumentValue(item));
            return result;
        }
        throw new JSONException("Unsupported AICore function argument value");
    }

    private static Map<String, FunctionArgValue> argumentValues(JSONObject arguments) throws JSONException {
        Map<String, FunctionArgValue> result = new HashMap<>();
        java.util.Iterator<String> keys = arguments.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            result.put(key, jsonToArgValue(arguments.get(key)));
        }
        return result;
    }

    private static FunctionArgValue jsonToArgValue(Object value) throws JSONException {
        if (value instanceof String) return new FunctionArgValue.StringValue((String) value);
        if (value instanceof Boolean) return new FunctionArgValue.BoolValue((Boolean) value);
        if (value instanceof Integer) return new FunctionArgValue.IntValue((Integer) value);
        if (value instanceof Long) return new FunctionArgValue.LongValue((Long) value);
        if (value instanceof Double) return new FunctionArgValue.DoubleValue((Double) value);
        if (value instanceof java.math.BigDecimal) return new FunctionArgValue.DoubleValue(((java.math.BigDecimal) value).doubleValue());
        if (value instanceof JSONObject) {
            JSONObject source = (JSONObject) value;
            Map<String, FunctionArgValue> map = new HashMap<>();
            java.util.Iterator<String> keys = source.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                map.put(key, jsonToArgValue(source.get(key)));
            }
            return new FunctionArgValue.MapValue(map);
        }
        if (value instanceof JSONArray) {
            JSONArray source = (JSONArray) value;
            List<FunctionArgValue> items = new ArrayList<>();
            for (int index = 0; index < source.length(); index++) items.add(jsonToArgValue(source.get(index)));
            return new FunctionArgValue.ListValue(items);
        }
        // FunctionArgValue has no null representation; a JSON null in the
        // arguments throws so the caller can downgrade to the text replay.
        throw new JSONException("Unsupported AICore function argument value");
    }

    private static Map<String, Object> responseMap(JSONObject response) throws JSONException {
        Map<String, Object> result = new HashMap<>();
        java.util.Iterator<String> keys = response.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            result.put(key, jsonToResponseValue(response.get(key)));
        }
        return result;
    }

    private static Object jsonToResponseValue(Object value) throws JSONException {
        if (value == JSONObject.NULL) return null;
        if (value instanceof JSONObject) {
            JSONObject source = (JSONObject) value;
            Map<String, Object> map = new HashMap<>();
            java.util.Iterator<String> keys = source.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                map.put(key, jsonToResponseValue(source.get(key)));
            }
            return map;
        }
        if (value instanceof JSONArray) {
            JSONArray source = (JSONArray) value;
            List<Object> items = new ArrayList<>();
            for (int index = 0; index < source.length(); index++) items.add(jsonToResponseValue(source.get(index)));
            return items;
        }
        return value;
    }
    private static String callKey(FunctionCall call, JSONObject encoded) {
        return (call.getId() == null ? "" : call.getId()) + "\n" + encoded.toString();
    }

    private static JSONObject decode(byte[] bytes, int maxRequestBytes) throws Exception {
        if (bytes == null || bytes.length == 0 || bytes.length > maxRequestBytes) throw new IOException("AICore replay request is empty or exceeds " + (maxRequestBytes / 1024) + " KiB.");
        String json = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        return new JSONObject(json);
    }

    private static String finishReason(Integer reason, boolean hasCalls) {
        if (hasCalls) return "tool_calls";
        if (reason == null) return "stop";
        if (reason == Candidate.FinishReason.MAX_TOKENS) return "length";
        return "stop";
    }

    private static String statusName(int status) {
        if (status == FeatureStatus.AVAILABLE) return "AVAILABLE";
        if (status == FeatureStatus.DOWNLOADABLE) return "DOWNLOADABLE";
        if (status == FeatureStatus.DOWNLOADING) return "DOWNLOADING";
        return "UNAVAILABLE";
    }

    private static String progress(long completed, long total) {
        try { return new JSONObject().put("phase", "download").put("completed_bytes", completed).put("total_bytes", total).toString(); }
        catch (JSONException impossible) { return "{\"phase\":\"download\"}"; }
    }

    private static boolean isActive(long handle, AtomicBoolean active) {
        return active.get() && ACTIVE.get(handle) == active;
    }

    private static void emit(long handle, AtomicBoolean active, String text, int kind) {
        if (isActive(handle, active)) onToken(handle, text == null ? "" : text, kind);
    }

    private static void terminal(long handle, AtomicBoolean active, String text, int kind) {
        if (!isActive(handle, active)) return;
        onToken(handle, text == null ? "" : text, kind);
        active.set(false);
        ACTIVE.remove(handle, active);
        REQUESTS.remove(handle);
    }

    private static void terminalError(long handle, AtomicBoolean active, Throwable problem) {
        terminal(handle, active, message(problem), ERROR);
    }

    private static String message(Throwable problem) {
        Throwable current = problem;
        while (current.getCause() != null && current.getCause() != current) current = current.getCause();
        String result = current.getMessage();
        if (result == null || result.trim().isEmpty()) result = current.getClass().getSimpleName();
        result = result.replace('\n', ' ').replace('\r', ' ').trim();
        return result.length() > 1000 ? result.substring(0, 1000) : result;
    }
}
