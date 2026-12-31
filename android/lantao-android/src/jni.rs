//! JNI 1.6 bindings for `io.lantao.android.LantaoProxy` and `VpnService.protect(fd)`.

use crate::jni_sys::{
    self, jint, jlong, jmethodID, jobject, jstring, jvalue, JNIEnv, JavaVM, JNI_EDETACHED,
    JNI_FALSE, JNI_OK, JNI_VERSION_1_6,
};
use crate::runtime::{self, ProtectorAttachment, StartError};
use lantao_proxy::transport::SocketProtector;
use std::cell::RefCell;
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::warn;

const EXC_ILLEGAL_ARGUMENT: &[u8] = b"java/lang/IllegalArgumentException\0";
const EXC_ILLEGAL_STATE: &[u8] = b"java/lang/IllegalStateException\0";
const PROTECT_METHOD_NAME: &[u8] = b"protect\0";
const PROTECT_METHOD_SIG: &[u8] = b"(I)Z\0";

struct JniThreadDetachGuard {
    vm: *mut JavaVM,
}

impl Drop for JniThreadDetachGuard {
    fn drop(&mut self) {
        if !self.vm.is_null() {
            unsafe {
                let _ = jni_sys::detach_current_thread(self.vm);
            }
        }
    }
}

thread_local! {
    /// Detaches Tokio worker threads from the JVM/ART automatically when the thread exits.
    static JNI_THREAD_ATTACHMENT: RefCell<Option<JniThreadDetachGuard>> = const { RefCell::new(None) };
}

/// Deterministically detaches the current thread from the JVM if it was attached by
/// `JniProtector::protect`. Invoked from Tokio's `on_thread_stop` hook before OS
/// pthread TLS destructors run (avoiding Bionic/ART destructor ordering races).
pub(crate) fn detach_current_thread_if_attached() {
    let _ = JNI_THREAD_ATTACHMENT.try_with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            drop(guard.take());
        }
    });
}

struct ImmediateDetachGuard {
    vm: *mut JavaVM,
}

impl Drop for ImmediateDetachGuard {
    fn drop(&mut self) {
        if !self.vm.is_null() {
            unsafe {
                let _ = jni_sys::detach_current_thread(self.vm);
            }
        }
    }
}

struct JniProtector {
    vm: *mut JavaVM,
    callback_global_ref: jobject,
    protect_method: jmethodID,
    stopped: Arc<AtomicBool>,
}

// SAFETY:
// - `JavaVM*` is process-global and thread-safe per the JNI spec.
// - `callback_global_ref` is a JNI GlobalRef valid across all attached threads until
//   `DeleteGlobalRef` runs in `Drop` (which only executes once every `Arc<JniProtector>`
//   clone has been released after runtime shutdown).
// - `jmethodID` remains valid while the global ref pins an instance of its declaring class.
unsafe impl Send for JniProtector {}
unsafe impl Sync for JniProtector {}

impl JniProtector {
    unsafe fn from_callback(
        env: *mut JNIEnv,
        callback: jobject,
    ) -> Result<(Arc<Self>, Arc<AtomicBool>), StartError> {
        let vt = jni_sys::env_vtable(env)
            .ok_or_else(|| StartError::Runtime("null JNIEnv pointer".to_owned()))?;

        let mut vm: *mut JavaVM = ptr::null_mut();
        if (vt.GetJavaVM)(env, &mut vm) != JNI_OK || vm.is_null() {
            clear_pending_exception(env);
            return Err(StartError::Runtime("JNI GetJavaVM failed".to_owned()));
        }

        let cls = (vt.GetObjectClass)(env, callback);
        if cls.is_null() || check_and_clear_exception(env) {
            if !cls.is_null() {
                (vt.DeleteLocalRef)(env, cls);
            }
            return Err(StartError::InvalidConfig(
                "failed to inspect protectCallback class".to_owned(),
            ));
        }

        let method = (vt.GetMethodID)(
            env,
            cls,
            PROTECT_METHOD_NAME.as_ptr() as *const c_char,
            PROTECT_METHOD_SIG.as_ptr() as *const c_char,
        );
        let had_exc = check_and_clear_exception(env);
        (vt.DeleteLocalRef)(env, cls);

        if method.is_null() || had_exc {
            return Err(StartError::InvalidConfig(
                "protectCallback must implement boolean protect(int)".to_owned(),
            ));
        }

        let global_ref = (vt.NewGlobalRef)(env, callback);
        if global_ref.is_null() || check_and_clear_exception(env) {
            return Err(StartError::Runtime(
                "JNI NewGlobalRef failed for protectCallback".to_owned(),
            ));
        }

        let stopped = Arc::new(AtomicBool::new(false));
        let protector = Arc::new(Self {
            vm,
            callback_global_ref: global_ref,
            protect_method: method,
            stopped: Arc::clone(&stopped),
        });
        Ok((protector, stopped))
    }

    fn protect(&self, fd: i32) -> bool {
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        unsafe {
            let Some(vm_vt) = jni_sys::vm_vtable(self.vm) else {
                return false;
            };

            let mut env_void: *mut c_void = ptr::null_mut();
            let mut immediate_detach: Option<ImmediateDetachGuard> = None;

            let get_status = (vm_vt.GetEnv)(self.vm, &mut env_void, JNI_VERSION_1_6);
            if get_status == JNI_EDETACHED {
                let attach_status =
                    (vm_vt.AttachCurrentThread)(self.vm, &mut env_void, ptr::null_mut());
                if attach_status != JNI_OK || env_void.is_null() {
                    warn!(
                        fd,
                        attach_status, "JNI AttachCurrentThread failed in protect()"
                    );
                    return false;
                }
                let registered = JNI_THREAD_ATTACHMENT
                    .try_with(|slot| {
                        let mut cell = slot.borrow_mut();
                        if cell.is_none() {
                            *cell = Some(JniThreadDetachGuard { vm: self.vm });
                        }
                    })
                    .is_ok();
                if !registered {
                    // Thread-local storage is already tearing down; detach immediately on return.
                    immediate_detach = Some(ImmediateDetachGuard { vm: self.vm });
                }
            } else if get_status != JNI_OK || env_void.is_null() {
                warn!(fd, get_status, "JNI GetEnv failed in protect()");
                return false;
            }

            // Re-check stopped flag right before invoking Java callback.
            if self.stopped.load(Ordering::Acquire) {
                drop(immediate_detach);
                return false;
            }

            let env = env_void as *mut JNIEnv;
            let Some(env_vt) = jni_sys::env_vtable(env) else {
                drop(immediate_detach);
                return false;
            };

            let arg = jvalue { i: fd as jint };
            let result = (env_vt.CallBooleanMethodA)(
                env,
                self.callback_global_ref,
                self.protect_method,
                &arg,
            );

            if (env_vt.ExceptionCheck)(env) != JNI_FALSE {
                (env_vt.ExceptionClear)(env);
                warn!(
                    fd,
                    "Java exception thrown inside protect(fd); rejecting socket"
                );
                drop(immediate_detach);
                return false;
            }

            drop(immediate_detach);
            result != JNI_FALSE
        }
    }
}

impl Drop for JniProtector {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if self.vm.is_null() || self.callback_global_ref.is_null() {
            return;
        }
        unsafe {
            let Some(vm_vt) = jni_sys::vm_vtable(self.vm) else {
                return;
            };

            let mut env_void: *mut c_void = ptr::null_mut();
            let status = (vm_vt.GetEnv)(self.vm, &mut env_void, JNI_VERSION_1_6);
            let mut attached_for_drop = false;

            if status == JNI_EDETACHED {
                if (vm_vt.AttachCurrentThread)(self.vm, &mut env_void, ptr::null_mut()) == JNI_OK
                    && !env_void.is_null()
                {
                    attached_for_drop = true;
                } else {
                    return;
                }
            } else if status != JNI_OK || env_void.is_null() {
                return;
            }

            let env = env_void as *mut JNIEnv;
            if let Some(env_vt) = jni_sys::env_vtable(env) {
                (env_vt.DeleteGlobalRef)(env, self.callback_global_ref);
            }
            if attached_for_drop {
                let _ = (vm_vt.DetachCurrentThread)(self.vm);
            }
        }
    }
}

fn to_cstring_lossy(text: &str) -> CString {
    if let Ok(cstr) = CString::new(text) {
        return cstr;
    }
    let sanitized: Vec<u8> = text
        .as_bytes()
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect();
    // SAFETY: All interior NUL bytes have been replaced above.
    CString::new(sanitized).unwrap_or_else(|_| CString::default())
}

unsafe fn check_and_clear_exception(env: *mut JNIEnv) -> bool {
    let Some(vt) = jni_sys::env_vtable(env) else {
        return false;
    };
    if (vt.ExceptionCheck)(env) != JNI_FALSE {
        (vt.ExceptionClear)(env);
        true
    } else {
        false
    }
}

unsafe fn clear_pending_exception(env: *mut JNIEnv) {
    let _ = check_and_clear_exception(env);
}

unsafe fn throw_java_exception(env: *mut JNIEnv, class_name_nul: &[u8], message: &str) {
    let Some(vt) = jni_sys::env_vtable(env) else {
        return;
    };
    if (vt.ExceptionCheck)(env) != JNI_FALSE {
        (vt.ExceptionClear)(env);
    }
    let cls = (vt.FindClass)(env, class_name_nul.as_ptr() as *const c_char);
    if cls.is_null() {
        return;
    }
    let msg_c = to_cstring_lossy(message);
    let _ = (vt.ThrowNew)(env, cls, msg_c.as_ptr());
    // DeleteLocalRef is explicitly permitted with a pending JNI exception.
    (vt.DeleteLocalRef)(env, cls);
}

unsafe fn jstring_to_rust(env: *mut JNIEnv, value: jstring) -> Result<String, StartError> {
    if value.is_null() {
        return Err(StartError::InvalidConfig(
            "configJson must not be null".to_owned(),
        ));
    }
    let vt = jni_sys::env_vtable(env)
        .ok_or_else(|| StartError::Runtime("null JNIEnv pointer".to_owned()))?;
    let chars = (vt.GetStringUTFChars)(env, value, ptr::null_mut());
    if chars.is_null() {
        clear_pending_exception(env);
        return Err(StartError::Runtime(
            "JNI GetStringUTFChars returned null".to_owned(),
        ));
    }
    let rust_str = CStr::from_ptr(chars).to_string_lossy().into_owned();
    (vt.ReleaseStringUTFChars)(env, value, chars);
    Ok(rust_str)
}

unsafe fn rust_to_jstring(env: *mut JNIEnv, text: &str) -> jstring {
    let Some(vt) = jni_sys::env_vtable(env) else {
        return ptr::null_mut();
    };
    let cstr = to_cstring_lossy(text);
    (vt.NewStringUTF)(env, cstr.as_ptr())
}

#[no_mangle]
pub extern "system" fn JNI_OnLoad(_vm: *mut JavaVM, _reserved: *mut c_void) -> jint {
    JNI_VERSION_1_6
}

/// Starts a client through the Java native-method entry point.
///
/// # Safety
///
/// `env` must be a valid JNI environment for the calling thread. Non-null object
/// arguments must be live references from the same VM, and `config_json` must
/// refer to a Java String. The VM must remain alive until the instance is stopped.
/// A supplied callback must support concurrent `protect(int)` calls from worker
/// threads, return promptly, and not synchronously stop its own instance.
#[no_mangle]
pub unsafe extern "system" fn Java_io_lantao_android_LantaoProxy_start(
    env: *mut JNIEnv,
    _class_or_obj: jobject,
    config_json: jstring,
    protect_callback: jobject,
) -> jlong {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let json = jstring_to_rust(env, config_json)?;

        let attachment = if protect_callback.is_null() {
            None
        } else {
            let (jni_protector, stopped) = JniProtector::from_callback(env, protect_callback)?;
            let cb_protector = Arc::clone(&jni_protector);
            let socket_protector: SocketProtector =
                Arc::new(move |fd: i32| cb_protector.protect(fd));
            Some(ProtectorAttachment {
                protector: socket_protector,
                stopped,
                guard: Box::new(jni_protector),
            })
        };

        runtime::start_instance(&json, attachment)
    }));

    match outcome {
        Ok(Ok(handle)) => handle as jlong,
        Ok(Err(StartError::InvalidConfig(msg))) => {
            throw_java_exception(env, EXC_ILLEGAL_ARGUMENT, &msg);
            0
        }
        Ok(Err(StartError::Runtime(msg))) => {
            throw_java_exception(env, EXC_ILLEGAL_STATE, &msg);
            0
        }
        Err(_) => {
            throw_java_exception(
                env,
                EXC_ILLEGAL_STATE,
                "unexpected internal panic in start()",
            );
            0
        }
    }
}

/// Stops an instance through the Java native-method entry point.
///
/// # Safety
///
/// Invoke with the JNI native-method calling convention. The VM that owns any
/// registered protector callback must remain alive until this call returns.
/// Do not call synchronously from that instance's protector callback.
#[no_mangle]
pub unsafe extern "system" fn Java_io_lantao_android_LantaoProxy_stop(
    _env: *mut JNIEnv,
    _class_or_obj: jobject,
    handle: jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        runtime::stop_instance(handle);
    }));
}

/// Returns the local listener port through the Java native-method entry point.
///
/// # Safety
///
/// Invoke with the JNI native-method calling convention. The environment and
/// receiver arguments are ignored; no JNI references are retained by this call.
#[no_mangle]
pub unsafe extern "system" fn Java_io_lantao_android_LantaoProxy_getPort(
    _env: *mut JNIEnv,
    _class_or_obj: jobject,
    handle: jlong,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| runtime::get_port(handle) as jint)).unwrap_or(0)
}

/// Returns JSON status as a Java String local reference.
///
/// # Safety
///
/// `env` must be a valid JNI environment for the calling thread, with no pending
/// exception on entry. The returned local reference belongs to that environment
/// and must follow JNI local-reference lifetime and thread rules.
#[no_mangle]
pub unsafe extern "system" fn Java_io_lantao_android_LantaoProxy_statusJson(
    env: *mut JNIEnv,
    _class_or_obj: jobject,
    handle: jlong,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| runtime::status_json(handle)))
        .unwrap_or_else(|_| "{}".to_owned());
    rust_to_jstring(env, &json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jni_sys::{
        jboolean, jclass, jsize, jthrowable, JNIInvokeInterface, JNINativeInterface, JNI_TRUE,
    };
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockState {
        attached_threads: Mutex<Vec<std::thread::ThreadId>>,
        attach_calls: AtomicUsize,
        detach_calls: AtomicUsize,
        new_global_ref_calls: AtomicUsize,
        delete_global_ref_calls: AtomicUsize,
        delete_local_ref_calls: AtomicUsize,
        protect_fds: Mutex<Vec<i32>>,
        protect_return: AtomicBool,
        throw_in_protect: AtomicBool,
        missing_protect_method: AtomicBool,
        pending_exception: AtomicBool,
        exception_clears: AtomicUsize,
        thrown_exceptions: Mutex<Vec<(String, String)>>,
        created_strings: Mutex<Vec<String>>,
    }

    #[repr(C)]
    struct MockEnv {
        vtable: *const JNINativeInterface,
        vm: *mut MockVm,
        state: *const MockState,
    }

    #[repr(C)]
    struct MockVm {
        vtable: *const JNIInvokeInterface,
        env: *mut MockEnv,
        state: *const MockState,
    }

    unsafe fn env_state<'a>(env: *mut JNIEnv) -> &'a MockState {
        let mock = &*(env as *mut MockEnv);
        &*mock.state
    }

    unsafe fn vm_state<'a>(vm: *mut JavaVM) -> &'a MockState {
        let mock = &*(vm as *mut MockVm);
        &*mock.state
    }

    unsafe extern "system" fn mock_get_version(_env: *mut JNIEnv) -> jint {
        JNI_VERSION_1_6
    }

    unsafe extern "system" fn mock_find_class(_env: *mut JNIEnv, name: *const c_char) -> jclass {
        // Encode class name as heap-allocated CString pointer for ThrowNew to inspect & free in DeleteLocalRef.
        let s = CStr::from_ptr(name).to_string_lossy().into_owned();
        Box::into_raw(Box::new(s)) as jclass
    }

    unsafe extern "system" fn mock_throw_new(
        env: *mut JNIEnv,
        clazz: jclass,
        msg: *const c_char,
    ) -> jint {
        let state = env_state(env);
        let cls_name = if clazz.is_null() {
            String::new()
        } else {
            (*(clazz as *const String)).clone()
        };
        let message = CStr::from_ptr(msg).to_string_lossy().into_owned();
        state
            .thrown_exceptions
            .lock()
            .unwrap()
            .push((cls_name, message));
        state.pending_exception.store(true, Ordering::SeqCst);
        0
    }

    unsafe extern "system" fn mock_exception_occurred(_env: *mut JNIEnv) -> jthrowable {
        ptr::null_mut()
    }

    unsafe extern "system" fn mock_exception_clear(env: *mut JNIEnv) {
        let state = env_state(env);
        state.pending_exception.store(false, Ordering::SeqCst);
        state.exception_clears.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "system" fn mock_new_global_ref(env: *mut JNIEnv, lobj: jobject) -> jobject {
        env_state(env)
            .new_global_ref_calls
            .fetch_add(1, Ordering::SeqCst);
        lobj
    }

    unsafe extern "system" fn mock_delete_global_ref(env: *mut JNIEnv, _gref: jobject) {
        env_state(env)
            .delete_global_ref_calls
            .fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "system" fn mock_delete_local_ref(env: *mut JNIEnv, obj: jobject) {
        env_state(env)
            .delete_local_ref_calls
            .fetch_add(1, Ordering::SeqCst);
        if !obj.is_null() && obj != 0x1000 as jobject {
            drop(Box::from_raw(obj as *mut String));
        }
    }

    unsafe extern "system" fn mock_get_object_class(_env: *mut JNIEnv, _obj: jobject) -> jclass {
        0x1000 as jclass
    }

    unsafe extern "system" fn mock_get_method_id(
        env: *mut JNIEnv,
        _clazz: jclass,
        name: *const c_char,
        sig: *const c_char,
    ) -> jmethodID {
        let state = env_state(env);
        let n = CStr::from_ptr(name).to_str().unwrap_or("");
        let s = CStr::from_ptr(sig).to_str().unwrap_or("");
        if state.missing_protect_method.load(Ordering::SeqCst) || n != "protect" || s != "(I)Z" {
            state.pending_exception.store(true, Ordering::SeqCst);
            return ptr::null_mut();
        }
        0x2000 as jmethodID
    }

    unsafe extern "system" fn mock_call_boolean_method_a(
        env: *mut JNIEnv,
        _obj: jobject,
        _method_id: jmethodID,
        args: *const jvalue,
    ) -> jboolean {
        let state = env_state(env);
        let fd = (*args).i;
        state.protect_fds.lock().unwrap().push(fd);
        if state.throw_in_protect.load(Ordering::SeqCst) {
            state.pending_exception.store(true, Ordering::SeqCst);
            return JNI_TRUE;
        }
        if state.protect_return.load(Ordering::SeqCst) {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    }

    unsafe extern "system" fn mock_new_string_utf(env: *mut JNIEnv, utf: *const c_char) -> jstring {
        let s = CStr::from_ptr(utf).to_string_lossy().into_owned();
        env_state(env).created_strings.lock().unwrap().push(s);
        0x3000 as jstring
    }

    unsafe extern "system" fn mock_get_string_utf_length(_env: *mut JNIEnv, _s: jstring) -> jsize {
        0
    }

    unsafe extern "system" fn mock_get_string_utf_chars(
        _env: *mut JNIEnv,
        s: jstring,
        _is_copy: *mut jboolean,
    ) -> *const c_char {
        s as *const c_char
    }

    unsafe extern "system" fn mock_release_string_utf_chars(
        _env: *mut JNIEnv,
        _s: jstring,
        _chars: *const c_char,
    ) {
    }

    unsafe extern "system" fn mock_get_java_vm(env: *mut JNIEnv, vm_out: *mut *mut JavaVM) -> jint {
        let mock = &*(env as *mut MockEnv);
        *vm_out = mock.vm as *mut JavaVM;
        JNI_OK
    }

    unsafe extern "system" fn mock_exception_check(env: *mut JNIEnv) -> jboolean {
        if env_state(env).pending_exception.load(Ordering::SeqCst) {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    }

    unsafe extern "system" fn mock_destroy_java_vm(_vm: *mut JavaVM) -> jint {
        JNI_OK
    }

    unsafe extern "system" fn mock_attach_current_thread(
        vm: *mut JavaVM,
        penv: *mut *mut c_void,
        _args: *mut c_void,
    ) -> jint {
        let mock = &*(vm as *mut MockVm);
        let state = vm_state(vm);
        state.attach_calls.fetch_add(1, Ordering::SeqCst);
        let tid = std::thread::current().id();
        let mut threads = state.attached_threads.lock().unwrap();
        if !threads.contains(&tid) {
            threads.push(tid);
        }
        *penv = mock.env as *mut c_void;
        JNI_OK
    }

    unsafe extern "system" fn mock_detach_current_thread(vm: *mut JavaVM) -> jint {
        let state = vm_state(vm);
        state.detach_calls.fetch_add(1, Ordering::SeqCst);
        let tid = std::thread::current().id();
        state.attached_threads.lock().unwrap().retain(|&t| t != tid);
        JNI_OK
    }

    unsafe extern "system" fn mock_get_env(
        vm: *mut JavaVM,
        penv: *mut *mut c_void,
        version: jint,
    ) -> jint {
        assert_eq!(version, JNI_VERSION_1_6);
        let mock = &*(vm as *mut MockVm);
        let state = vm_state(vm);
        let tid = std::thread::current().id();
        if state.attached_threads.lock().unwrap().contains(&tid) {
            *penv = mock.env as *mut c_void;
            JNI_OK
        } else {
            *penv = ptr::null_mut();
            JNI_EDETACHED
        }
    }

    struct SyncVtable<T>(T);
    unsafe impl<T> Sync for SyncVtable<T> {}

    static MOCK_ENV_VTABLE: SyncVtable<JNINativeInterface> = SyncVtable(JNINativeInterface {
        reserved0: ptr::null(),
        reserved1: ptr::null(),
        reserved2: ptr::null(),
        reserved3: ptr::null(),
        GetVersion: mock_get_version,
        _slot_005_define_class: ptr::null(),
        FindClass: mock_find_class,
        _slots_007_013: [ptr::null(); 7],
        ThrowNew: mock_throw_new,
        ExceptionOccurred: mock_exception_occurred,
        _slot_016_exception_describe: ptr::null(),
        ExceptionClear: mock_exception_clear,
        _slots_018_020: [ptr::null(); 3],
        NewGlobalRef: mock_new_global_ref,
        DeleteGlobalRef: mock_delete_global_ref,
        DeleteLocalRef: mock_delete_local_ref,
        _slots_024_030: [ptr::null(); 7],
        GetObjectClass: mock_get_object_class,
        _slot_032_is_instance_of: ptr::null(),
        GetMethodID: mock_get_method_id,
        _slots_034_036: [ptr::null(); 3],
        _slot_037_call_boolean_method: ptr::null(),
        _slot_038_call_boolean_method_v: ptr::null(),
        CallBooleanMethodA: mock_call_boolean_method_a,
        _slots_040_166: [ptr::null(); 127],
        NewStringUTF: mock_new_string_utf,
        GetStringUTFLength: mock_get_string_utf_length,
        GetStringUTFChars: mock_get_string_utf_chars,
        ReleaseStringUTFChars: mock_release_string_utf_chars,
        _slots_171_218: [ptr::null(); 48],
        GetJavaVM: mock_get_java_vm,
        _slots_220_227: [ptr::null(); 8],
        ExceptionCheck: mock_exception_check,
        _slots_229_232: [ptr::null(); 4],
    });

    static MOCK_VM_VTABLE: SyncVtable<JNIInvokeInterface> = SyncVtable(JNIInvokeInterface {
        reserved0: ptr::null(),
        reserved1: ptr::null(),
        reserved2: ptr::null(),
        DestroyJavaVM: mock_destroy_java_vm,
        AttachCurrentThread: mock_attach_current_thread,
        DetachCurrentThread: mock_detach_current_thread,
        GetEnv: mock_get_env,
        AttachCurrentThreadAsDaemon: mock_attach_current_thread,
    });

    struct MockJvmFixture {
        state: Box<MockState>,
        env: Box<MockEnv>,
        _vm: Box<MockVm>,
    }

    impl MockJvmFixture {
        fn new() -> Self {
            let state = Box::new(MockState::default());
            state
                .attached_threads
                .lock()
                .unwrap()
                .push(std::thread::current().id());
            state.protect_return.store(true, Ordering::SeqCst);
            let state_ptr: *const MockState = &*state;
            let mut env = Box::new(MockEnv {
                vtable: &MOCK_ENV_VTABLE.0,
                vm: ptr::null_mut(),
                state: state_ptr,
            });
            let mut vm = Box::new(MockVm {
                vtable: &MOCK_VM_VTABLE.0,
                env: ptr::null_mut(),
                state: state_ptr,
            });
            env.vm = &mut *vm;
            vm.env = &mut *env;
            Self {
                state,
                env,
                _vm: vm,
            }
        }

        fn env_ptr(&mut self) -> *mut JNIEnv {
            (&mut *self.env as *mut MockEnv) as *mut JNIEnv
        }
    }

    fn sample_ephemeral_config_json(enable_quic: bool) -> CString {
        use lantao_proxy::config::{export_node_link, setup_server};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let uniq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lantao-android-jni-test-{}-{uniq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        setup_server(&dir, "127.0.0.1", "127.0.0.1:443").expect("setup sample server");
        let link = export_node_link(&dir.join("invitation.json")).expect("export link");
        let _ = std::fs::remove_dir_all(&dir);

        let json = serde_json::json!({
            "link": link,
            "listen_port": 0,
            "enable_quic": enable_quic
        })
        .to_string();
        CString::new(json).expect("cstr")
    }

    #[test]
    fn jni_onload_and_error_paths_throw_clean_exceptions() {
        assert_eq!(
            JNI_OnLoad(ptr::null_mut(), ptr::null_mut()),
            JNI_VERSION_1_6
        );

        let mut jvm = MockJvmFixture::new();
        let env = jvm.env_ptr();

        unsafe {
            // Null configJson throws IllegalArgumentException and returns 0.
            let handle = Java_io_lantao_android_LantaoProxy_start(
                env,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            assert_eq!(handle, 0);
            let thrown = jvm.state.thrown_exceptions.lock().unwrap().clone();
            assert_eq!(thrown.len(), 1);
            assert_eq!(thrown[0].0, "java/lang/IllegalArgumentException");
            assert!(thrown[0].1.contains("null"));

            // Simulate Java catching the thrown exception before next native call.
            jvm.state.pending_exception.store(false, Ordering::SeqCst);

            // Invalid protectCallback (missing protect(int)) throws IllegalArgumentException.
            jvm.state
                .missing_protect_method
                .store(true, Ordering::SeqCst);
            let cfg = CString::new("{}").unwrap();
            let handle2 = Java_io_lantao_android_LantaoProxy_start(
                env,
                ptr::null_mut(),
                cfg.as_ptr() as jstring,
                0x4000 as jobject,
            );
            assert_eq!(handle2, 0);
            let thrown2 = jvm.state.thrown_exceptions.lock().unwrap().clone();
            assert_eq!(thrown2.len(), 2);
            assert_eq!(thrown2[1].0, "java/lang/IllegalArgumentException");
            assert!(thrown2[1].1.contains("protect(int)"));
            assert!(jvm.state.delete_local_ref_calls.load(Ordering::SeqCst) >= 2);
            assert_eq!(jvm.state.new_global_ref_calls.load(Ordering::SeqCst), 0);

            // Unknown handles return 0 / "{}" cleanly.
            assert_eq!(
                Java_io_lantao_android_LantaoProxy_getPort(env, ptr::null_mut(), 0),
                0
            );
            Java_io_lantao_android_LantaoProxy_stop(env, ptr::null_mut(), 0);
            let status_ref = Java_io_lantao_android_LantaoProxy_statusJson(env, ptr::null_mut(), 0);
            assert!(!status_ref.is_null());
            assert_eq!(
                jvm.state
                    .created_strings
                    .lock()
                    .unwrap()
                    .last()
                    .map(String::as_str),
                Some("{}")
            );
        }
    }

    #[test]
    fn jni_start_protect_status_and_stop_end_to_end() {
        let mut jvm = MockJvmFixture::new();
        let env = jvm.env_ptr();
        let cfg = sample_ephemeral_config_json(true);

        unsafe {
            let handle = Java_io_lantao_android_LantaoProxy_start(
                env,
                ptr::null_mut(),
                cfg.as_ptr() as jstring,
                0x6000 as jobject,
            );
            assert!(handle >= 1, "expected valid handle");
            assert_eq!(jvm.state.new_global_ref_calls.load(Ordering::SeqCst), 1);
            // Socket protect(fd) is only wired through on Unix (Android); other
            // hosts build the client without a socket protector.
            #[cfg(unix)]
            {
                assert!(
                    !jvm.state.protect_fds.lock().unwrap().is_empty(),
                    "QUIC UDP socket(s) must invoke protect(fd) before start returns"
                );
            }

            let port = Java_io_lantao_android_LantaoProxy_getPort(env, ptr::null_mut(), handle);
            assert!(port > 0, "ephemeral SOCKS5 port should be bound");

            let status_ref =
                Java_io_lantao_android_LantaoProxy_statusJson(env, ptr::null_mut(), handle);
            assert!(!status_ref.is_null());
            let status_str = jvm
                .state
                .created_strings
                .lock()
                .unwrap()
                .last()
                .cloned()
                .unwrap_or_default();
            let parsed: serde_json::Value =
                serde_json::from_str(&status_str).expect("valid status json");
            assert_eq!(parsed["active_tcp_sessions"], 0);

            Java_io_lantao_android_LantaoProxy_stop(env, ptr::null_mut(), handle);
            assert_eq!(
                Java_io_lantao_android_LantaoProxy_getPort(env, ptr::null_mut(), handle),
                0
            );
            assert_eq!(jvm.state.delete_global_ref_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                jvm.state.attach_calls.load(Ordering::SeqCst),
                jvm.state.detach_calls.load(Ordering::SeqCst),
                "every attached Tokio worker thread must detach on runtime shutdown"
            );

            // Idempotent second stop does not double-delete GlobalRef.
            Java_io_lantao_android_LantaoProxy_stop(env, ptr::null_mut(), handle);
            assert_eq!(jvm.state.delete_global_ref_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn jni_tcp_only_start_skips_socket_protection_and_releases_callback_on_stop() {
        let mut jvm = MockJvmFixture::new();
        jvm.state.protect_return.store(false, Ordering::SeqCst);
        let env = jvm.env_ptr();
        // The JSON setting overrides the QUIC-enabled node link.
        let cfg = sample_ephemeral_config_json(false);

        unsafe {
            let handle = Java_io_lantao_android_LantaoProxy_start(
                env,
                ptr::null_mut(),
                cfg.as_ptr() as jstring,
                0x6000 as jobject,
            );
            assert!(
                handle > 0,
                "TCP-only startup should need no outbound socket"
            );
            let port = Java_io_lantao_android_LantaoProxy_getPort(env, ptr::null_mut(), handle);
            Java_io_lantao_android_LantaoProxy_stop(env, ptr::null_mut(), handle);
            assert!(port > 0);
        }

        assert!(jvm.state.protect_fds.lock().unwrap().is_empty());
        assert!(jvm.state.thrown_exceptions.lock().unwrap().is_empty());
        assert_eq!(jvm.state.new_global_ref_calls.load(Ordering::SeqCst), 1);
        assert_eq!(jvm.state.delete_global_ref_calls.load(Ordering::SeqCst), 1);
    }

    // protect(fd) rejection can only occur where the protector is wired in (Unix/Android).
    #[cfg(unix)]
    #[test]
    fn jni_start_cleans_up_global_ref_when_protect_rejects_initial_udp_socket() {
        let mut jvm = MockJvmFixture::new();
        jvm.state.protect_return.store(false, Ordering::SeqCst);
        let env = jvm.env_ptr();
        let cfg = sample_ephemeral_config_json(true);

        unsafe {
            let handle = Java_io_lantao_android_LantaoProxy_start(
                env,
                ptr::null_mut(),
                cfg.as_ptr() as jstring,
                0x7000 as jobject,
            );
            assert_eq!(handle, 0);
            let thrown = jvm.state.thrown_exceptions.lock().unwrap().clone();
            assert_eq!(thrown.len(), 1);
            assert_eq!(thrown[0].0, "java/lang/IllegalStateException");
            assert!(
                thrown[0].1.to_ascii_lowercase().contains("protect"),
                "expected protect rejection error, got: {}",
                thrown[0].1
            );
            assert!(!jvm.state.protect_fds.lock().unwrap().is_empty());
            assert_eq!(jvm.state.new_global_ref_calls.load(Ordering::SeqCst), 1);
            assert_eq!(jvm.state.delete_global_ref_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                jvm.state.attach_calls.load(Ordering::SeqCst),
                jvm.state.detach_calls.load(Ordering::SeqCst)
            );
        }
    }

    #[test]
    fn jni_protector_attaches_detaches_handles_exceptions_and_deletes_global_ref() {
        let mut jvm = MockJvmFixture::new();
        let env = jvm.env_ptr();

        let (protector, stopped) = unsafe {
            JniProtector::from_callback(env, 0x5000 as jobject).expect("build protector")
        };
        assert_eq!(jvm.state.new_global_ref_calls.load(Ordering::SeqCst), 1);

        // Invoke protect(fd) from a fresh detached worker thread; verify auto-attach and
        // automatic DetachCurrentThread via thread_local! Drop when thread exits.
        let p_worker = Arc::clone(&protector);
        let worker_ok = std::thread::spawn(move || {
            let ok1 = p_worker.protect(42);
            let ok2 = p_worker.protect(43);
            (ok1, ok2)
        })
        .join()
        .expect("worker thread join");
        assert_eq!(worker_ok, (true, true));
        assert_eq!(jvm.state.attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(jvm.state.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*jvm.state.protect_fds.lock().unwrap(), vec![42, 43]);

        // Java exception thrown inside protect(fd) must be cleared and return false.
        jvm.state.throw_in_protect.store(true, Ordering::SeqCst);
        assert!(!protector.protect(99));
        assert!(!jvm.state.pending_exception.load(Ordering::SeqCst));
        assert!(jvm.state.exception_clears.load(Ordering::SeqCst) >= 1);
        jvm.state.throw_in_protect.store(false, Ordering::SeqCst);

        // Setting stopped flag short-circuits without touching JNI.
        let count_before = jvm.state.protect_fds.lock().unwrap().len();
        stopped.store(true, Ordering::SeqCst);
        assert!(!protector.protect(100));
        assert_eq!(jvm.state.protect_fds.lock().unwrap().len(), count_before);

        // Dropping the last Arc<JniProtector> deletes the GlobalRef on the attached thread.
        drop(protector);
        assert_eq!(jvm.state.delete_global_ref_calls.load(Ordering::SeqCst), 1);
    }
}
