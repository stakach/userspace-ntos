//! Bounds-aware and counting CRT formatting exports from the released ntdll. The buffer contracts
//! live in `nt_ntdll::crt_printf`; these exports only adapt the C variadic ABI.

use core::ffi::VaList;

use crate::exports::VaArguments;
use nt_ntdll::crt_printf;

#[export_name = "_vscprintf"]
pub unsafe extern "C" fn vscprintf(format: *const u8, list: VaList<'_>) -> i32 {
    unsafe { crt_printf::vscprintf(format, &mut VaArguments { list }) }
}

#[export_name = "_vscwprintf"]
pub unsafe extern "C" fn vscwprintf(format: *const u16, list: VaList<'_>) -> i32 {
    unsafe { crt_printf::vscprintf(format, &mut VaArguments { list }) }
}

#[export_name = "_vsnprintf_s"]
pub unsafe extern "C" fn vsnprintf_s(
    dst: *mut u8,
    size: usize,
    count: usize,
    format: *const u8,
    list: VaList<'_>,
) -> i32 {
    unsafe { crt_printf::vsnprintf_s(dst, size, count, format, &mut VaArguments { list }) }
}

#[export_name = "_vsnwprintf_s"]
pub unsafe extern "C" fn vsnwprintf_s(
    dst: *mut u16,
    size: usize,
    count: usize,
    format: *const u16,
    list: VaList<'_>,
) -> i32 {
    unsafe { crt_printf::vsnprintf_s(dst, size, count, format, &mut VaArguments { list }) }
}

#[export_name = "_snprintf_s"]
pub unsafe extern "C" fn snprintf_s(
    dst: *mut u8,
    size: usize,
    count: usize,
    format: *const u8,
    list: ...
) -> i32 {
    unsafe { crt_printf::vsnprintf_s(dst, size, count, format, &mut VaArguments { list }) }
}

#[export_name = "_snwprintf_s"]
pub unsafe extern "C" fn snwprintf_s(
    dst: *mut u16,
    size: usize,
    count: usize,
    format: *const u16,
    list: ...
) -> i32 {
    unsafe { crt_printf::vsnprintf_s(dst, size, count, format, &mut VaArguments { list }) }
}

#[export_name = "vsprintf_s"]
pub unsafe extern "C" fn vsprintf_s(
    dst: *mut u8,
    size: usize,
    format: *const u8,
    list: VaList<'_>,
) -> i32 {
    unsafe { crt_printf::vsprintf_s(dst, size, format, &mut VaArguments { list }) }
}

#[export_name = "vswprintf_s"]
pub unsafe extern "C" fn vswprintf_s(
    dst: *mut u16,
    size: usize,
    format: *const u16,
    list: VaList<'_>,
) -> i32 {
    unsafe { crt_printf::vsprintf_s(dst, size, format, &mut VaArguments { list }) }
}

#[export_name = "sprintf_s"]
pub unsafe extern "C" fn sprintf_s(dst: *mut u8, size: usize, format: *const u8, list: ...) -> i32 {
    unsafe { crt_printf::vsprintf_s(dst, size, format, &mut VaArguments { list }) }
}

#[export_name = "swprintf_s"]
pub unsafe extern "C" fn swprintf_s(
    dst: *mut u16,
    size: usize,
    format: *const u16,
    list: ...
) -> i32 {
    unsafe { crt_printf::vsprintf_s(dst, size, format, &mut VaArguments { list }) }
}
