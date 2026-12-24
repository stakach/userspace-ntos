//! `sscanf` over `nt-ntdll`'s scanner.

use core::ffi::{c_void, VaList};

struct Pointers<'a>(VaList<'a>);

impl nt_ntdll::crt_scan::ScanArguments for Pointers<'_> {
    unsafe fn next(&mut self) -> *mut c_void {
        // SAFETY: every scan argument is a pointer.
        unsafe { self.0.next_arg::<*mut c_void>() }
    }
}

/// `sscanf(const char*, const char*, ...)`.
///
/// # Safety
/// The C scanf contract.
#[export_name = "sscanf"]
pub unsafe extern "C" fn sscanf(input: *const u8, format: *const u8, args: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { nt_ntdll::crt_scan::sscanf(input, format, &mut Pointers(args)) }
}
