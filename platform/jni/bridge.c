#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__ANDROID__) && defined(__ANDROID_API__) && __ANDROID_API__ < 28
/* bionic only exports getentropy() from API 28, but this library is linked for
   API 26 so the app keeps running on Android 8.0 and 8.1. REA asks libc for
   entropy through getentropy(); supply the same contract here on top of the
   getrandom() system call, which every Android kernel RLLM supports has. */
#include <errno.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>
int getentropy(void *buffer, size_t length) {
    if (length > 256) { errno = EIO; return -1; }
    unsigned char *out = (unsigned char *)buffer;
    size_t filled = 0;
    while (filled < length) {
        long got = syscall(__NR_getrandom, out + filled, length - filled, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        filled += (size_t)got;
    }
    return 0;
}
#endif

extern char *client_process(const unsigned char *, size_t);
extern void client_free(char *);
extern char *client_ondevice_capability(void);
extern int client_set_rea_data_dir(const unsigned char *, size_t);
#ifdef __ANDROID__
extern void client_aicore_on_token(int64_t, const uint16_t *, size_t, int32_t);
static JavaVM *client_vm;
static jclass aicore_class;
static jmethodID aicore_start_method;
static jmethodID aicore_check_method;
static jmethodID aicore_download_method;
static jmethodID aicore_warmup_method;
static jmethodID aicore_cancel_method;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || !env) return JNI_ERR;
    jclass local = (*env)->FindClass(env, "com/local/client/AiCore");
    if (!local || (*env)->ExceptionCheck(env)) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return JNI_ERR;
    }
    aicore_class = (jclass)(*env)->NewGlobalRef(env, local);
    (*env)->DeleteLocalRef(env, local);
    if (!aicore_class) return JNI_ERR;
    aicore_start_method = (*env)->GetStaticMethodID(env, aicore_class, "start", "(J[B)V");
    aicore_check_method = (*env)->GetStaticMethodID(env, aicore_class, "checkStatus", "(J)V");
    aicore_download_method = (*env)->GetStaticMethodID(env, aicore_class, "download", "(J)V");
    aicore_warmup_method = (*env)->GetStaticMethodID(env, aicore_class, "warmup", "(J)V");
    aicore_cancel_method = (*env)->GetStaticMethodID(env, aicore_class, "cancel", "(J)V");
    if ((*env)->ExceptionCheck(env) || !aicore_start_method || !aicore_check_method ||
        !aicore_download_method || !aicore_warmup_method || !aicore_cancel_method) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        (*env)->DeleteGlobalRef(env, aicore_class);
        aicore_class = NULL;
        return JNI_ERR;
    }
    client_vm = vm;
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) == JNI_OK && env && aicore_class) {
        (*env)->DeleteGlobalRef(env, aicore_class);
    }
    aicore_class = NULL;
    client_vm = NULL;
}

static JNIEnv *aicore_env(int *attached) {
    *attached = 0;
    if (!client_vm) return NULL;
    JNIEnv *env = NULL;
    jint status = (*client_vm)->GetEnv(client_vm, (void **)&env, JNI_VERSION_1_6);
    if (status == JNI_OK) return env;
    if (status != JNI_EDETACHED) return NULL;
    if ((*client_vm)->AttachCurrentThread(client_vm, &env, NULL) != JNI_OK) return NULL;
    *attached = 1;
    return env;
}

static void aicore_detach(int attached) {
    if (attached && client_vm) (*client_vm)->DetachCurrentThread(client_vm);
}

static int aicore_schedule(jlong handle, jmethodID method, const unsigned char *bytes, size_t length) {
    int attached = 0;
    JNIEnv *env = aicore_env(&attached);
    if (!env || !aicore_class || !method) { aicore_detach(attached); return -1; }
    jbyteArray request = NULL;
    if (bytes) {
        if (length > 256 * 1024 || length > (size_t)0x7fffffff) { aicore_detach(attached); return -1; }
        request = (*env)->NewByteArray(env, (jsize)length);
        if (request && length) (*env)->SetByteArrayRegion(env, request, 0, (jsize)length, (const jbyte *)bytes);
    }
    if ((bytes && !request) || (*env)->ExceptionCheck(env)) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        if (request) (*env)->DeleteLocalRef(env, request);
        aicore_detach(attached);
        return -1;
    }
    if (bytes) (*env)->CallStaticVoidMethod(env, aicore_class, method, handle, request);
    else (*env)->CallStaticVoidMethod(env, aicore_class, method, handle);
    int failed = (*env)->ExceptionCheck(env);
    if (failed) (*env)->ExceptionClear(env);
    if (request) (*env)->DeleteLocalRef(env, request);
    aicore_detach(attached);
    return failed ? -1 : 0;
}

int bridge_aicore_start(int64_t handle, const unsigned char *request, size_t length) {
    if (!request || length == 0) return -1;
    return aicore_schedule((jlong)handle, aicore_start_method, request, length);
}
int bridge_aicore_check_status(int64_t handle) {
    return aicore_schedule((jlong)handle, aicore_check_method, NULL, 0);
}
int bridge_aicore_download(int64_t handle) {
    return aicore_schedule((jlong)handle, aicore_download_method, NULL, 0);
}
int bridge_aicore_warmup(int64_t handle) {
    return aicore_schedule((jlong)handle, aicore_warmup_method, NULL, 0);
}
void bridge_aicore_cancel(int64_t handle) {
    (void)aicore_schedule((jlong)handle, aicore_cancel_method, NULL, 0);
}

int bridge_litert_start(int64_t handle, const unsigned char *request, size_t length) {
    (void)handle; (void)request; (void)length;
    return -1;
}
int bridge_litert_check_status(int64_t handle) {
    (void)handle;
    return -1;
}
void bridge_litert_cancel(int64_t handle) {
    (void)handle;
}

JNIEXPORT void JNICALL Java_com_local_client_AiCore_onToken(JNIEnv *env, jclass clazz,
        jlong handle, jstring text, jint event_kind) {
    (void)clazz;
    if (!text) {
        client_aicore_on_token((int64_t)handle, NULL, 1, (int32_t)event_kind);
        return;
    }
    jsize units = (*env)->GetStringLength(env, text);
    const jchar *chars = (*env)->GetStringChars(env, text, NULL);
    if (!chars) return;
    client_aicore_on_token((int64_t)handle, (const uint16_t *)chars, (size_t)units, (int32_t)event_kind);
    (*env)->ReleaseStringChars(env, text, chars);
}
#endif

JNIEXPORT void JNICALL Java_com_local_client_Core_setReaDataDir(JNIEnv *env, jclass clazz, jstring path) {
    (void)clazz;
    if (!path) return;
    const char *chars = (*env)->GetStringUTFChars(env, path, NULL);
    if (!chars) return;
    client_set_rea_data_dir((const unsigned char *)chars, strlen(chars));
    (*env)->ReleaseStringUTFChars(env, path, chars);
}

JNIEXPORT jbyteArray JNICALL Java_com_local_client_Core_process(JNIEnv *env, jclass clazz, jbyteArray input) {
    (void)clazz;
    if (!input) return NULL;
    jsize n=(*env)->GetArrayLength(env,input);
    if (n>8*1024*1024) return NULL;
    unsigned char *bytes=malloc(n ? (size_t)n : 1);
    if (!bytes) return NULL;
    (*env)->GetByteArrayRegion(env,input,0,n,(jbyte*)bytes);
    if ((*env)->ExceptionCheck(env)) {free(bytes);return NULL;}
    char *result=client_process(bytes,(size_t)n);
    free(bytes);
    if (!result) return NULL;
    size_t size=strlen(result);
    jbyteArray output=(*env)->NewByteArray(env,(jsize)size);
    if(output) (*env)->SetByteArrayRegion(env,output,0,(jsize)size,(jbyte*)result);
    client_free(result);
    return output;
}

/* The measured on-device capability record. The Java layer reads the shared
   limits from it instead of repeating them. */
JNIEXPORT jstring JNICALL Java_com_local_client_Core_onDeviceCapability(JNIEnv *env, jclass clazz) {
    (void)clazz;
    char *raw=client_ondevice_capability();
    if (!raw) return NULL;
    jstring result=(*env)->NewStringUTF(env,raw);
    client_free(raw);
    return result;
}
