//! CRT bounds-checked memory and string exports. The host-tested contracts live in
//! `nt_ntdll::crt_secure_string`; narrow `char` arguments are byte units.

use core::ffi::{c_char, c_void};
use nt_ntdll::crt_secure_string as safe;

/// `memcpy_s(dst, size, src, count) -> errno_t`.
///
/// # Safety
/// `dst` is null or writable for `size` bytes; `src` is null or readable for `count` bytes.
#[export_name = "memcpy_s"]
pub unsafe extern "C" fn memcpy_s(
    dst: *mut c_void,
    size: usize,
    src: *const c_void,
    count: usize,
) -> i32 {
    unsafe { safe::memcpy_s(dst.cast(), size, src.cast(), count) }
}

/// `memmove_s(dst, size, src, count) -> errno_t`.
///
/// # Safety
/// `dst` is null or writable for `size` bytes; `src` is null or readable for `count` bytes.
#[export_name = "memmove_s"]
pub unsafe extern "C" fn memmove_s(
    dst: *mut c_void,
    size: usize,
    src: *const c_void,
    count: usize,
) -> i32 {
    unsafe { safe::memmove_s(dst.cast(), size, src.cast(), count) }
}

macro_rules! copy_export {
    ($symbol:ident, $name:literal, $unit:ty, $core:ident, $core_unit:ty) => {
        #[doc = concat!("`", $name, "(dst, size, src) -> errno_t`.")]
        ///
        /// # Safety
        /// `dst` is null or writable for `size` units; `src` is null or NUL-terminated.
        #[export_name = $name]
        pub unsafe extern "C" fn $symbol(dst: *mut $unit, size: usize, src: *const $unit) -> i32 {
            unsafe { safe::$core::<$core_unit>(dst.cast(), size, src.cast()) }
        }
    };
}

macro_rules! bounded_copy_export {
    ($symbol:ident, $name:literal, $unit:ty, $core:ident, $core_unit:ty) => {
        #[doc = concat!("`", $name, "(dst, size, src, count) -> errno_t`.")]
        ///
        /// # Safety
        /// `dst` is null or writable for `size` units; `src` is null, NUL-terminated, or
        /// readable for `count` units.
        #[export_name = $name]
        pub unsafe extern "C" fn $symbol(
            dst: *mut $unit,
            size: usize,
            src: *const $unit,
            count: usize,
        ) -> i32 {
            unsafe { safe::$core::<$core_unit>(dst.cast(), size, src.cast(), count) }
        }
    };
}

copy_export!(strcpy_s, "strcpy_s", c_char, strcpy_s, u8);
copy_export!(strcat_s, "strcat_s", c_char, strcat_s, u8);
copy_export!(wcscpy_s, "wcscpy_s", u16, strcpy_s, u16);
copy_export!(wcscat_s, "wcscat_s", u16, strcat_s, u16);
bounded_copy_export!(strncpy_s, "strncpy_s", c_char, strncpy_s, u8);
bounded_copy_export!(strncat_s, "strncat_s", c_char, strncat_s, u8);
bounded_copy_export!(wcsncpy_s, "wcsncpy_s", u16, strncpy_s, u16);
bounded_copy_export!(wcsncat_s, "wcsncat_s", u16, strncat_s, u16);

/// `strnlen(s, maxlen) -> size_t`.
///
/// # Safety
/// `s` is readable for `maxlen` bytes or until its first NUL.
#[export_name = "strnlen"]
pub unsafe extern "C" fn strnlen(s: *const c_char, maxlen: usize) -> usize {
    unsafe { safe::strnlen(s.cast::<u8>(), maxlen) }
}

/// `wcsnlen(s, maxlen) -> size_t`.
///
/// # Safety
/// `s` is readable for `maxlen` UTF-16 units or until its first NUL.
#[export_name = "wcsnlen"]
pub unsafe extern "C" fn wcsnlen(s: *const u16, maxlen: usize) -> usize {
    unsafe { safe::strnlen(s, maxlen) }
}

/// `strtok_s(str, delim, context) -> char*`.
///
/// # Safety
/// `str` and `*context` are null or writable NUL-terminated strings; `delim` is null or
/// NUL-terminated; `context` is null or writable.
#[export_name = "strtok_s"]
pub unsafe extern "C" fn strtok_s(
    str: *mut c_char,
    delim: *const c_char,
    context: *mut *mut c_char,
) -> *mut c_char {
    unsafe { safe::strtok_s::<u8>(str.cast(), delim.cast(), context.cast()).cast() }
}

/// `wcstok_s(str, delim, context) -> wchar_t*`.
///
/// # Safety
/// `str` and `*context` are null or writable NUL-terminated strings; `delim` is null or
/// NUL-terminated; `context` is null or writable.
#[export_name = "wcstok_s"]
pub unsafe extern "C" fn wcstok_s(
    str: *mut u16,
    delim: *const u16,
    context: *mut *mut u16,
) -> *mut u16 {
    unsafe { safe::strtok_s(str, delim, context) }
}

/// `wcstok(str, delim) -> wchar_t*`: `wcstok_s` over the calling thread's reserved slot.
///
/// # Safety
/// `str` is null or a writable NUL-terminated string; `delim` is null or NUL-terminated.
#[export_name = "wcstok"]
pub unsafe extern "C" fn wcstok(str: *mut u16, delim: *const u16) -> *mut u16 {
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    {
        let teb: u64;
        // SAFETY: gs:[0x30] is the calling thread's TEB self pointer.
        unsafe {
            core::arch::asm!(
                "mov {}, gs:[0x30]",
                out(reg) teb,
                options(nostack, preserves_flags, readonly)
            )
        };
        unsafe { safe::wcstok(str, delim, teb) }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "windows")))]
    {
        let _ = (str, delim);
        core::ptr::null_mut()
    }
}

#[used]
pub static SAFE_STRINGS_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = safe_strings_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Only stored in a `#[used]` static.
pub unsafe extern "C" fn safe_strings_export_anchor() {
    core::hint::black_box([
        memcpy_s as *const () as usize,
        memmove_s as *const () as usize,
        strcpy_s as *const () as usize,
        strcat_s as *const () as usize,
        wcscpy_s as *const () as usize,
        wcscat_s as *const () as usize,
        strncpy_s as *const () as usize,
        strncat_s as *const () as usize,
        wcsncpy_s as *const () as usize,
        wcsncat_s as *const () as usize,
        strnlen as *const () as usize,
        wcsnlen as *const () as usize,
        strtok_s as *const () as usize,
        wcstok_s as *const () as usize,
        wcstok as *const () as usize,
    ]);
}
