//! Clean C-ABI exports for non-JNI / JNA / FFI callers.

use crate::runtime::{self, ProtectorAttachment};
use lantao_proxy::transport::SocketProtector;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// C socket protector callback invoked before outbound sockets connect or bind.
/// Return non-zero if the socket was protected, or `0` to reject it.
pub type LantaoProtectFn = Option<unsafe extern "C" fn(fd: c_int, user_data: *mut c_void) -> c_int>;

struct CProtector {
    cb: unsafe extern "C" fn(fd: c_int, user_data: *mut c_void) -> c_int,
    user_data: *mut c_void,
    stopped: Arc<AtomicBool>,
}

// SAFETY: The C caller guarantees `cb` and `user_data` are safe to call concurrently from
// background worker threads until `lantao_android_stop(handle)` returns. `stopped` prevents
// invocations after stop begins, and `lantao_android_stop` waits for runtime shutdown.
unsafe impl Send for CProtector {}
unsafe impl Sync for CProtector {}

impl CProtector {
    fn protect(&self, fd: i32) -> bool {
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        let res = unsafe { (self.cb)(fd as c_int, self.user_data) };
        res != 0
    }
}

fn alloc_c_string(text: &str) -> *mut c_char {
    let cstr = match CString::new(text) {
        Ok(s) => s,
        Err(_) => {
            let sanitized: Vec<u8> = text
                .as_bytes()
                .iter()
                .map(|&b| if b == 0 { b' ' } else { b })
                .collect();
            CString::new(sanitized).unwrap_or_else(|_| CString::default())
        }
    };
    cstr.into_raw()
}

unsafe fn write_err(err_out: *mut *mut c_char, msg: &str) {
    if !err_out.is_null() {
        *err_out = alloc_c_string(msg);
    }
}

/// Starts a Lantao client from `config_json` (UTF-8 NUL-terminated).
///
/// Returns a positive handle (`>= 1`) on success, or `0` on failure. When returning `0`
/// and `err_out` is non-null, `*err_out` is set to a heap-allocated NUL-terminated error
/// message that the caller must free with [`lantao_android_free_string`].
///
/// # Safety
///
/// A non-null `config_json` must point to a readable NUL-terminated string that
/// remains valid and unchanged for this call. A non-null `err_out` must point to
/// aligned, writable storage for one pointer and must not alias `config_json`.
/// If supplied, `protect_cb` and its `user_data` must support concurrent calls
/// from worker threads and remain valid until startup fails or the call that
/// stops the returned handle finishes. The callback must not unwind, must return
/// promptly, and must not synchronously stop its own instance.
#[no_mangle]
pub unsafe extern "C" fn lantao_android_start(
    config_json: *const c_char,
    protect_cb: LantaoProtectFn,
    user_data: *mut c_void,
    err_out: *mut *mut c_char,
) -> i64 {
    if !err_out.is_null() {
        *err_out = ptr::null_mut();
    }

    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<i64, String> {
        if config_json.is_null() {
            return Err("config_json must not be null".to_owned());
        }
        let json = CStr::from_ptr(config_json)
            .to_str()
            .map_err(|e| format!("config_json is not valid UTF-8: {e}"))?;

        let attachment = protect_cb.map(|cb| {
            let stopped = Arc::new(AtomicBool::new(false));
            let c_protector = Arc::new(CProtector {
                cb,
                user_data,
                stopped: Arc::clone(&stopped),
            });
            let cb_ref = Arc::clone(&c_protector);
            let socket_protector: SocketProtector = Arc::new(move |fd: i32| cb_ref.protect(fd));
            ProtectorAttachment {
                protector: socket_protector,
                stopped,
                guard: Box::new(c_protector),
            }
        });

        runtime::start_instance(json, attachment).map_err(|e| e.message().to_owned())
    }));

    match outcome {
        Ok(Ok(handle)) => handle,
        Ok(Err(msg)) => {
            write_err(err_out, &msg);
            0
        }
        Err(_) => {
            write_err(err_out, "unexpected internal panic in lantao_android_start");
            0
        }
    }
}

/// Stops a running Lantao instance. Safe to call multiple times or with `0`.
#[no_mangle]
pub extern "C" fn lantao_android_stop(handle: i64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        runtime::stop_instance(handle);
    }));
}

/// Returns the bound local SOCKS5/HTTP port for `handle`, or `0` if not active.
#[no_mangle]
pub extern "C" fn lantao_android_port(handle: i64) -> i32 {
    catch_unwind(AssertUnwindSafe(|| runtime::get_port(handle) as i32)).unwrap_or(0)
}

/// Returns a heap-allocated NUL-terminated JSON status string for `handle` (or `"{}"` if
/// not active). Caller must free the returned pointer with [`lantao_android_free_string`].
#[no_mangle]
pub extern "C" fn lantao_android_status_json(handle: i64) -> *mut c_char {
    let json = catch_unwind(AssertUnwindSafe(|| runtime::status_json(handle)))
        .unwrap_or_else(|_| "{}".to_owned());
    alloc_c_string(&json)
}

/// Frees a NUL-terminated string allocated by `lantao_android_status_json` or `err_out`.
///
/// # Safety
///
/// `ptr` must be null or the exact pointer returned by this library, still owned
/// by the caller and not previously freed. Its allocation and terminating NUL
/// must be intact, and no other thread may access it during or after this call.
#[no_mangle]
pub unsafe extern "C" fn lantao_android_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            drop(CString::from_raw(ptr));
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_api_handles_null_and_invalid_inputs_without_panicking() {
        unsafe {
            lantao_android_free_string(ptr::null_mut());
            lantao_android_stop(0);
            lantao_android_stop(-42);
            assert_eq!(lantao_android_port(0), 0);

            let status_ptr = lantao_android_status_json(0);
            assert!(!status_ptr.is_null());
            let status = CStr::from_ptr(status_ptr).to_str().expect("utf8");
            assert_eq!(status, "{}");
            lantao_android_free_string(status_ptr);

            let mut err_ptr: *mut c_char = ptr::null_mut();
            let h = lantao_android_start(ptr::null(), None, ptr::null_mut(), &mut err_ptr);
            assert_eq!(h, 0);
            assert!(!err_ptr.is_null());
            let err_msg = CStr::from_ptr(err_ptr).to_str().expect("utf8");
            assert!(err_msg.contains("null"));
            lantao_android_free_string(err_ptr);

            let bad = CString::new("{invalid").expect("cstr");
            let mut err_ptr2: *mut c_char = ptr::null_mut();
            let h2 = lantao_android_start(bad.as_ptr(), None, ptr::null_mut(), &mut err_ptr2);
            assert_eq!(h2, 0);
            assert!(!err_ptr2.is_null());
            lantao_android_free_string(err_ptr2);
        }
    }
}
