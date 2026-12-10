//! Minimal, exact JNI 1.6 C ABI definitions verified against JDK `jni.h`.
//!
//! Zero external crates are used so the workspace stays 100% `--offline --locked`
//! compatible without pulling `jni` / `jni-sys` from crates.io.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{c_char, c_void};

pub type jboolean = u8;
pub type jbyte = i8;
pub type jchar = u16;
pub type jshort = i16;
pub type jint = i32;
pub type jlong = i64;
pub type jfloat = f32;
pub type jdouble = f64;
pub type jsize = jint;

#[repr(C)]
pub struct _jobject {
    _private: [u8; 0],
}

#[repr(C)]
pub struct _jmethodID {
    _private: [u8; 0],
}

pub type jobject = *mut _jobject;
pub type jclass = jobject;
pub type jthrowable = jobject;
pub type jstring = jobject;
pub type jmethodID = *mut _jmethodID;

pub const JNI_FALSE: jboolean = 0;
pub const JNI_TRUE: jboolean = 1;

pub const JNI_OK: jint = 0;
pub const JNI_ERR: jint = -1;
pub const JNI_EDETACHED: jint = -2;
pub const JNI_EVERSION: jint = -3;

pub const JNI_VERSION_1_6: jint = 0x0001_0006;

#[repr(C)]
#[derive(Copy, Clone)]
pub union jvalue {
    pub z: jboolean,
    pub b: jbyte,
    pub c: jchar,
    pub s: jshort,
    pub i: jint,
    pub j: jlong,
    pub f: jfloat,
    pub d: jdouble,
    pub l: jobject,
}

/// C `JNIEnv` is `const struct JNINativeInterface_ *`.
pub type JNIEnv = *const JNINativeInterface;

/// C `JavaVM` is `const struct JNIInvokeInterface_ *`.
pub type JavaVM = *const JNIInvokeInterface;

/// JNI 1.6 `JNINativeInterface_` function pointer table (233 slots: 0..=232).
#[repr(C)]
pub struct JNINativeInterface {
    // Slots 0..=3: reserved0..reserved3
    pub reserved0: *const c_void,
    pub reserved1: *const c_void,
    pub reserved2: *const c_void,
    pub reserved3: *const c_void,

    // Slot 4
    pub GetVersion: unsafe extern "system" fn(env: *mut JNIEnv) -> jint,
    // Slot 5: DefineClass
    pub _slot_005_define_class: *const c_void,
    // Slot 6
    pub FindClass: unsafe extern "system" fn(env: *mut JNIEnv, name: *const c_char) -> jclass,
    // Slots 7..=13: FromReflectedMethod..Throw
    pub _slots_007_013: [*const c_void; 7],
    // Slot 14
    pub ThrowNew:
        unsafe extern "system" fn(env: *mut JNIEnv, clazz: jclass, msg: *const c_char) -> jint,
    // Slot 15
    pub ExceptionOccurred: unsafe extern "system" fn(env: *mut JNIEnv) -> jthrowable,
    // Slot 16: ExceptionDescribe
    pub _slot_016_exception_describe: *const c_void,
    // Slot 17
    pub ExceptionClear: unsafe extern "system" fn(env: *mut JNIEnv),
    // Slots 18..=20: FatalError, PushLocalFrame, PopLocalFrame
    pub _slots_018_020: [*const c_void; 3],
    // Slot 21
    pub NewGlobalRef: unsafe extern "system" fn(env: *mut JNIEnv, lobj: jobject) -> jobject,
    // Slot 22
    pub DeleteGlobalRef: unsafe extern "system" fn(env: *mut JNIEnv, gref: jobject),
    // Slot 23
    pub DeleteLocalRef: unsafe extern "system" fn(env: *mut JNIEnv, obj: jobject),
    // Slots 24..=30: IsSameObject..NewObjectA
    pub _slots_024_030: [*const c_void; 7],
    // Slot 31
    pub GetObjectClass: unsafe extern "system" fn(env: *mut JNIEnv, obj: jobject) -> jclass,
    // Slot 32: IsInstanceOf
    pub _slot_032_is_instance_of: *const c_void,
    // Slot 33
    pub GetMethodID: unsafe extern "system" fn(
        env: *mut JNIEnv,
        clazz: jclass,
        name: *const c_char,
        sig: *const c_char,
    ) -> jmethodID,
    // Slots 34..=36: CallObjectMethod, CallObjectMethodV, CallObjectMethodA
    pub _slots_034_036: [*const c_void; 3],
    // Slot 37: CallBooleanMethod (variadic - unused; we use non-variadic CallBooleanMethodA)
    pub _slot_037_call_boolean_method: *const c_void,
    // Slot 38: CallBooleanMethodV
    pub _slot_038_call_boolean_method_v: *const c_void,
    // Slot 39
    pub CallBooleanMethodA: unsafe extern "system" fn(
        env: *mut JNIEnv,
        obj: jobject,
        methodID: jmethodID,
        args: *const jvalue,
    ) -> jboolean,
    // Slots 40..=166 (127 slots): Call{Byte..Void}Method*, CallNonvirtual*, Field ops,
    // Static method/field ops, NewString..ReleaseStringChars
    pub _slots_040_166: [*const c_void; 127],
    // Slot 167
    pub NewStringUTF: unsafe extern "system" fn(env: *mut JNIEnv, utf: *const c_char) -> jstring,
    // Slot 168
    pub GetStringUTFLength: unsafe extern "system" fn(env: *mut JNIEnv, str_: jstring) -> jsize,
    // Slot 169
    pub GetStringUTFChars: unsafe extern "system" fn(
        env: *mut JNIEnv,
        str_: jstring,
        isCopy: *mut jboolean,
    ) -> *const c_char,
    // Slot 170
    pub ReleaseStringUTFChars:
        unsafe extern "system" fn(env: *mut JNIEnv, str_: jstring, chars: *const c_char),
    // Slots 171..=218 (48 slots): Array ops, RegisterNatives..MonitorExit
    pub _slots_171_218: [*const c_void; 48],
    // Slot 219
    pub GetJavaVM: unsafe extern "system" fn(env: *mut JNIEnv, vm: *mut *mut JavaVM) -> jint,
    // Slots 220..=227 (8 slots): GetStringRegion..DeleteWeakGlobalRef
    pub _slots_220_227: [*const c_void; 8],
    // Slot 228
    pub ExceptionCheck: unsafe extern "system" fn(env: *mut JNIEnv) -> jboolean,
    // Slots 229..=232 (4 slots): DirectByteBuffer ops + JNI 1.6 GetObjectRefType
    pub _slots_229_232: [*const c_void; 4],
}

/// JNI 1.6 `JNIInvokeInterface_` function pointer table (8 slots: 0..=7).
#[repr(C)]
pub struct JNIInvokeInterface {
    // Slots 0..=2
    pub reserved0: *const c_void,
    pub reserved1: *const c_void,
    pub reserved2: *const c_void,
    // Slot 3
    pub DestroyJavaVM: unsafe extern "system" fn(vm: *mut JavaVM) -> jint,
    // Slot 4
    pub AttachCurrentThread: unsafe extern "system" fn(
        vm: *mut JavaVM,
        penv: *mut *mut c_void,
        args: *mut c_void,
    ) -> jint,
    // Slot 5
    pub DetachCurrentThread: unsafe extern "system" fn(vm: *mut JavaVM) -> jint,
    // Slot 6
    pub GetEnv:
        unsafe extern "system" fn(vm: *mut JavaVM, penv: *mut *mut c_void, version: jint) -> jint,
    // Slot 7
    pub AttachCurrentThreadAsDaemon: unsafe extern "system" fn(
        vm: *mut JavaVM,
        penv: *mut *mut c_void,
        args: *mut c_void,
    ) -> jint,
}

/// Borrows the native interface table from a JNI environment, or returns None for null.
///
/// # Safety
///
/// A non-null `env` must point to an aligned, readable JNI environment for the
/// current attached thread. Its non-null table pointer must refer to an initialized
/// `JNINativeInterface` that remains valid and immutable for the returned lifetime
/// `'a`. The returned table does not make the environment usable on other threads.
#[inline]
pub unsafe fn env_vtable<'a>(env: *mut JNIEnv) -> Option<&'a JNINativeInterface> {
    if env.is_null() {
        return None;
    }
    let funcs = *env;
    if funcs.is_null() {
        return None;
    }
    Some(&*funcs)
}

/// Borrows a VM's invocation interface table, or returns None for null.
///
/// # Safety
///
/// A non-null `vm` must point to an aligned, readable JavaVM. Its non-null table
/// pointer must refer to an initialized `JNIInvokeInterface` that remains valid
/// and immutable for the returned lifetime `'a`; the VM must not be destroyed
/// while that reference or any invocation through it is in use.
#[inline]
pub unsafe fn vm_vtable<'a>(vm: *mut JavaVM) -> Option<&'a JNIInvokeInterface> {
    if vm.is_null() {
        return None;
    }
    let funcs = *vm;
    if funcs.is_null() {
        return None;
    }
    Some(&*funcs)
}

/// Detaches the calling thread from the VM, returning JNI_ERR for null.
///
/// # Safety
///
/// A non-null `vm` must satisfy [`vm_vtable`]'s requirements for this call. The
/// current thread must have no Java frames on its stack and must not use its old
/// JNIEnv or local references after a successful detach without attaching again.
#[inline]
pub unsafe fn detach_current_thread(vm: *mut JavaVM) -> jint {
    match vm_vtable(vm) {
        Some(vt) => (vt.DetachCurrentThread)(vm),
        None => JNI_ERR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn jni_native_interface_vtable_slots_match_jni_1_6_spec() {
        let ptr_sz = size_of::<*const c_void>();
        assert_eq!(offset_of!(JNINativeInterface, reserved0) / ptr_sz, 0);
        assert_eq!(offset_of!(JNINativeInterface, GetVersion) / ptr_sz, 4);
        assert_eq!(offset_of!(JNINativeInterface, FindClass) / ptr_sz, 6);
        assert_eq!(offset_of!(JNINativeInterface, ThrowNew) / ptr_sz, 14);
        assert_eq!(
            offset_of!(JNINativeInterface, ExceptionOccurred) / ptr_sz,
            15
        );
        assert_eq!(offset_of!(JNINativeInterface, ExceptionClear) / ptr_sz, 17);
        assert_eq!(offset_of!(JNINativeInterface, NewGlobalRef) / ptr_sz, 21);
        assert_eq!(offset_of!(JNINativeInterface, DeleteGlobalRef) / ptr_sz, 22);
        assert_eq!(offset_of!(JNINativeInterface, DeleteLocalRef) / ptr_sz, 23);
        assert_eq!(offset_of!(JNINativeInterface, GetObjectClass) / ptr_sz, 31);
        assert_eq!(offset_of!(JNINativeInterface, GetMethodID) / ptr_sz, 33);
        assert_eq!(
            offset_of!(JNINativeInterface, CallBooleanMethodA) / ptr_sz,
            39
        );
        assert_eq!(offset_of!(JNINativeInterface, NewStringUTF) / ptr_sz, 167);
        assert_eq!(
            offset_of!(JNINativeInterface, GetStringUTFLength) / ptr_sz,
            168
        );
        assert_eq!(
            offset_of!(JNINativeInterface, GetStringUTFChars) / ptr_sz,
            169
        );
        assert_eq!(
            offset_of!(JNINativeInterface, ReleaseStringUTFChars) / ptr_sz,
            170
        );
        assert_eq!(offset_of!(JNINativeInterface, GetJavaVM) / ptr_sz, 219);
        assert_eq!(offset_of!(JNINativeInterface, ExceptionCheck) / ptr_sz, 228);
        assert_eq!(size_of::<JNINativeInterface>() / ptr_sz, 233);
    }

    #[test]
    fn jni_invoke_interface_vtable_slots_match_jni_1_6_spec() {
        let ptr_sz = size_of::<*const c_void>();
        assert_eq!(offset_of!(JNIInvokeInterface, reserved0) / ptr_sz, 0);
        assert_eq!(offset_of!(JNIInvokeInterface, DestroyJavaVM) / ptr_sz, 3);
        assert_eq!(
            offset_of!(JNIInvokeInterface, AttachCurrentThread) / ptr_sz,
            4
        );
        assert_eq!(
            offset_of!(JNIInvokeInterface, DetachCurrentThread) / ptr_sz,
            5
        );
        assert_eq!(offset_of!(JNIInvokeInterface, GetEnv) / ptr_sz, 6);
        assert_eq!(
            offset_of!(JNIInvokeInterface, AttachCurrentThreadAsDaemon) / ptr_sz,
            7
        );
        assert_eq!(size_of::<JNIInvokeInterface>() / ptr_sz, 8);
    }

    #[test]
    fn jvalue_layout_matches_jni_spec() {
        assert_eq!(size_of::<jvalue>(), 8);
        assert!(align_of::<jvalue>() >= 4);
    }
}
