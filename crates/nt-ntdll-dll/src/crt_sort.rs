//! CRT `qsort`/`qsort_s` and `bsearch`/`bsearch_s` exports. Validation and the algorithms live in
//! `nt_ntdll::crt_sort`; these exports adapt the C comparators, passing the secure forms' context
//! first.

use core::ffi::c_void;

use nt_ntdll::crt_sort;

type Compare = extern "C" fn(*const c_void, *const c_void) -> i32;
type CompareWithContext = extern "C" fn(*mut c_void, *const c_void, *const c_void) -> i32;

/// # Safety
/// `base` is writable for `num * size` bytes and `compar` is a valid C comparator.
#[export_name = "qsort"]
pub unsafe extern "C" fn qsort(
    base: *mut c_void,
    num: usize,
    size: usize,
    compar: Option<Compare>,
) {
    let compare = compar.map(|compar| move |a: *const u8, b: *const u8| compar(a.cast(), b.cast()));
    unsafe { crt_sort::qsort_s(base.cast(), num, size, compare) }
}

/// # Safety
/// `base` is writable for `num * size` bytes and `compar` is a valid C comparator for `context`.
#[export_name = "qsort_s"]
pub unsafe extern "C" fn qsort_s(
    base: *mut c_void,
    num: usize,
    size: usize,
    compar: Option<CompareWithContext>,
    context: *mut c_void,
) {
    let compare =
        compar.map(|compar| move |a: *const u8, b: *const u8| compar(context, a.cast(), b.cast()));
    unsafe { crt_sort::qsort_s(base.cast(), num, size, compare) }
}

/// # Safety
/// `base` is readable for `num * size` bytes and `compar` is a valid C comparator for `key`.
#[export_name = "bsearch"]
pub unsafe extern "C" fn bsearch(
    key: *const c_void,
    base: *const c_void,
    num: usize,
    size: usize,
    compar: Option<Compare>,
) -> *mut c_void {
    let compare = compar.map(|compar| move |element: *const u8| compar(key, element.cast()));
    unsafe { crt_sort::bsearch_s(base.cast(), num, size, compare) }
        .cast_mut()
        .cast()
}

/// # Safety
/// `base` is readable for `num * size` bytes and `compar` is a valid C comparator for `key` and
/// `context`.
#[export_name = "bsearch_s"]
pub unsafe extern "C" fn bsearch_s(
    key: *const c_void,
    base: *const c_void,
    num: usize,
    size: usize,
    compar: Option<CompareWithContext>,
    context: *mut c_void,
) -> *mut c_void {
    let compare =
        compar.map(|compar| move |element: *const u8| compar(context, key, element.cast()));
    unsafe { crt_sort::bsearch_s(base.cast(), num, size, compare) }
        .cast_mut()
        .cast()
}
