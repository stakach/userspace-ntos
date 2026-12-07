//! CRT bounds-checked path composition and case-conversion exports. The host-tested contracts
//! live in `nt_ntdll::crt_path_case`; each `_s` case conversion applies the same per-unit mapping
//! as its non-`_s` export.

use core::ffi::c_char;
use nt_ntdll::crt_path_case as path_case;

macro_rules! splitpath_export {
    ($symbol:ident, $name:literal, $unit:ty, $core_unit:ty) => {
        #[doc = concat!("`", $name, "(path, drive, size, dir, size, fname, size, ext, size)`.")]
        ///
        /// # Safety
        /// `path` is null or NUL-terminated; each output is null or writable for its size.
        #[export_name = $name]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $symbol(
            path: *const $unit,
            drive: *mut $unit,
            drive_size: usize,
            dir: *mut $unit,
            dir_size: usize,
            fname: *mut $unit,
            fname_size: usize,
            ext: *mut $unit,
            ext_size: usize,
        ) -> i32 {
            unsafe {
                path_case::splitpath_s::<$core_unit>(
                    path.cast(),
                    drive.cast(),
                    drive_size,
                    dir.cast(),
                    dir_size,
                    fname.cast(),
                    fname_size,
                    ext.cast(),
                    ext_size,
                )
            }
        }
    };
}

macro_rules! makepath_export {
    ($symbol:ident, $name:literal, $unit:ty, $core_unit:ty) => {
        #[doc = concat!("`", $name, "(path, size, drive, dir, fname, ext) -> errno_t`.")]
        ///
        /// # Safety
        /// `path` is null or writable for `size` units; components are null or NUL-terminated.
        #[export_name = $name]
        pub unsafe extern "C" fn $symbol(
            path: *mut $unit,
            size: usize,
            drive: *const $unit,
            dir: *const $unit,
            fname: *const $unit,
            ext: *const $unit,
        ) -> i32 {
            unsafe {
                path_case::makepath_s::<$core_unit>(
                    path.cast(),
                    size,
                    drive.cast(),
                    dir.cast(),
                    fname.cast(),
                    ext.cast(),
                )
            }
        }
    };
}

splitpath_export!(splitpath_s, "_splitpath_s", c_char, u8);
splitpath_export!(wsplitpath_s, "_wsplitpath_s", u16, u16);
makepath_export!(makepath_s, "_makepath_s", c_char, u8);
makepath_export!(wmakepath_s, "_wmakepath_s", u16, u16);

/// `_strlwr_s(str, size) -> errno_t`.
///
/// # Safety
/// `str` is null or writable for `size` bytes.
#[export_name = "_strlwr_s"]
pub unsafe extern "C" fn strlwr_s(str: *mut c_char, size: usize) -> i32 {
    unsafe {
        path_case::convert_case_s(str.cast::<u8>(), size, |c| {
            nt_ntdll::crt::ascii_tolower(c as i32) as u8
        })
    }
}

/// `_strupr_s(str, size) -> errno_t`.
///
/// # Safety
/// `str` is null or writable for `size` bytes.
#[export_name = "_strupr_s"]
pub unsafe extern "C" fn strupr_s(str: *mut c_char, size: usize) -> i32 {
    unsafe {
        path_case::convert_case_s(str.cast::<u8>(), size, |c| {
            nt_ntdll::crt::ascii_toupper(c as i32) as u8
        })
    }
}

/// `_wcslwr_s(str, size) -> errno_t`: ASCII lowercasing, as `_wcslwr`.
///
/// # Safety
/// `str` is null or writable for `size` UTF-16 units.
#[export_name = "_wcslwr_s"]
pub unsafe extern "C" fn wcslwr_s(str: *mut u16, size: usize) -> i32 {
    unsafe {
        path_case::convert_case_s(str, size, |c| {
            if (0x41..=0x5a).contains(&c) {
                c + 0x20
            } else {
                c
            }
        })
    }
}

/// `_wcsupr_s(str, size) -> errno_t`: the NLS upcase table, as `_wcsupr`.
///
/// # Safety
/// `str` is null or writable for `size` UTF-16 units.
#[export_name = "_wcsupr_s"]
pub unsafe extern "C" fn wcsupr_s(str: *mut u16, size: usize) -> i32 {
    unsafe { path_case::convert_case_s(str, size, crate::exports::nls_upcase_unit) }
}
