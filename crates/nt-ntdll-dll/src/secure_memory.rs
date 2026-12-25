//! The secure memory cache callback exports; see [`nt_ntdll::rtl::secure_memory`].

use core::ffi::c_void;

use nt_ntdll::rtl::secure_memory::{Callback, STATUS_NOT_FOUND};
use nt_ntdll::STATUS_INVALID_PARAMETER;

use crate::process_lock::SECURE_MEMORY_CALLBACKS;

/// `RtlRegisterSecureMemoryCacheCallback(PRTL_SECURE_MEMORY_CACHE_CALLBACK) -> NTSTATUS`.
#[export_name = "RtlRegisterSecureMemoryCacheCallback"]
pub extern "system" fn rtl_register_secure_memory_cache_callback(
    callback: Option<Callback>,
) -> u32 {
    callback
        .ok_or(STATUS_INVALID_PARAMETER)
        .and_then(|callback| SECURE_MEMORY_CALLBACKS.register(callback))
        .err()
        .unwrap_or(0)
}

/// `RtlDeregisterSecureMemoryCacheCallback(PRTL_SECURE_MEMORY_CACHE_CALLBACK) -> NTSTATUS`.
#[export_name = "RtlDeregisterSecureMemoryCacheCallback"]
pub extern "system" fn rtl_deregister_secure_memory_cache_callback(
    callback: Option<Callback>,
) -> u32 {
    callback
        .ok_or(STATUS_NOT_FOUND)
        .and_then(|callback| SECURE_MEMORY_CALLBACKS.deregister(callback))
        .err()
        .unwrap_or(0)
}

/// `RtlFlushSecureMemoryCache(PVOID, SIZE_T) -> BOOLEAN`.
///
/// # Safety
/// The registered callbacks are still callable.
#[export_name = "RtlFlushSecureMemoryCache"]
pub unsafe extern "system" fn rtl_flush_secure_memory_cache(
    memory: *mut c_void,
    length: usize,
) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { SECURE_MEMORY_CALLBACKS.flush(memory, length) })
}

/// Linker retention anchor; never called.
pub unsafe extern "C" fn secure_memory_export_anchor() {
    core::hint::black_box([
        rtl_register_secure_memory_cache_callback as *const () as usize,
        rtl_deregister_secure_memory_cache_callback as *const () as usize,
        rtl_flush_secure_memory_cache as *const () as usize,
    ]);
}
