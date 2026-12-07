//! Bounds-checked CRT memory and string routines shared by ntdll's narrow and UTF-16 exports:
//! `memcpy_s`, `memmove_s`, `str/wcs{cpy,cat,ncpy,ncat}_s`, `str/wcsnlen` and `str/wcstok_s`.
//!
//! The contracts follow Wine's ntdll implementations, which agree with the native results its
//! msvcrt/msvcr90 tests pin on Windows. Like Wine's ntdll and ReactOS' `_LIBCNT_` CRT, these
//! routines report failures only through their return value and never write `errno`.

/// CRT `EINVAL`.
pub const EINVAL: i32 = 22;
/// CRT `ERANGE`.
pub const ERANGE: i32 = 34;
/// CRT `STRUNCATE`.
pub const STRUNCATE: i32 = 80;
/// CRT `_TRUNCATE` count.
pub const TRUNCATE: usize = usize::MAX;

/// A narrow or UTF-16 string code unit.
pub trait CrtUnit: Copy + Eq + From<u8> {
    /// The terminator.
    const NUL: Self;
}

impl CrtUnit for u8 {
    const NUL: Self = 0;
}

impl CrtUnit for u16 {
    const NUL: Self = 0;
}

/// `memcpy_s(dst, len, src, count) -> errno_t`. Overlap is tolerated; a null source or an
/// oversized count clears the whole destination.
///
/// # Safety
/// `dst` is null or writable for `len` bytes; `src` is null or readable for `count` bytes.
pub unsafe fn memcpy_s(dst: *mut u8, len: usize, src: *const u8, count: usize) -> i32 {
    if count == 0 {
        return 0;
    }
    if dst.is_null() {
        return EINVAL;
    }
    let status = if src.is_null() {
        EINVAL
    } else if count > len {
        ERANGE
    } else {
        // SAFETY: caller contract; `count <= len`.
        unsafe { crate::crt_memory::move_bytes(dst, src, count) };
        return 0;
    };
    // SAFETY: `dst` is writable for `len` bytes.
    unsafe { crate::crt_memory::set_bytes(dst, 0, len) };
    status
}

/// `memmove_s(dst, len, src, count) -> errno_t`. Failures leave the destination untouched.
///
/// # Safety
/// `dst` is null or writable for `len` bytes; `src` is null or readable for `count` bytes.
pub unsafe fn memmove_s(dst: *mut u8, len: usize, src: *const u8, count: usize) -> i32 {
    if count == 0 {
        return 0;
    }
    if dst.is_null() || src.is_null() {
        return EINVAL;
    }
    if count > len {
        return ERANGE;
    }
    // SAFETY: caller contract; `count <= len`.
    unsafe { crate::crt_memory::move_bytes(dst, src, count) };
    0
}

/// Copy units from `src` into `dst[start..len]` in increasing order, re-reading each source
/// unit after earlier stores as native does for overlapping buffers. Stops after copying a
/// terminator (`true`), after `limit` units, or at the end of the destination.
///
/// # Safety
/// `dst` is writable for `len` units and `src` is readable up to its terminator or the copy end.
unsafe fn copy_units<T: CrtUnit>(
    dst: *mut T,
    start: usize,
    len: usize,
    src: *const T,
    limit: usize,
) -> (usize, bool) {
    let mut copied = 0;
    while start + copied < len && copied < limit {
        // SAFETY: caller contract; the index is below `len`.
        let unit = unsafe { src.add(copied).read() };
        unsafe { dst.add(start + copied).write(unit) };
        if unit == T::NUL {
            return (copied, true);
        }
        copied += 1;
    }
    (copied, false)
}

/// `strcpy_s` / `wcscpy_s`.
///
/// # Safety
/// `dst` is null or writable for `len` units; `src` is null or NUL-terminated.
pub unsafe fn strcpy_s<T: CrtUnit>(dst: *mut T, len: usize, src: *const T) -> i32 {
    // SAFETY: caller contract.
    unsafe { strcat_from(dst, len, src, 0) }
}

/// `strcat_s` / `wcscat_s`.
///
/// # Safety
/// `dst` is null or writable for `len` units; `src` is null or NUL-terminated.
pub unsafe fn strcat_s<T: CrtUnit>(dst: *mut T, len: usize, src: *const T) -> i32 {
    if dst.is_null() || len == 0 {
        return EINVAL;
    }
    // SAFETY: caller contract.
    let used = unsafe { strnlen(dst, len) };
    unsafe { strcat_from(dst, len, src, used) }
}

/// Shared tail of `strcpy_s` and `strcat_s`: append `src` at `start`. Exhausting the destination
/// before the terminator clears `dst[0]` and reports `ERANGE`.
///
/// # Safety
/// `dst` is null or writable for `len` units; `src` is null or NUL-terminated.
unsafe fn strcat_from<T: CrtUnit>(dst: *mut T, len: usize, src: *const T, start: usize) -> i32 {
    if dst.is_null() || len == 0 {
        return EINVAL;
    }
    // SAFETY: `dst` is non-null and writable for `len > 0` units.
    if src.is_null() {
        unsafe { dst.write(T::NUL) };
        return EINVAL;
    }
    if let (_, true) = unsafe { copy_units(dst, start, len, src, usize::MAX) } {
        return 0;
    }
    unsafe { dst.write(T::NUL) };
    ERANGE
}

/// `strncpy_s` / `wcsncpy_s`.
///
/// # Safety
/// `dst` is null or writable for `len` units; `src` is null, NUL-terminated, or readable for
/// `count` units.
pub unsafe fn strncpy_s<T: CrtUnit>(dst: *mut T, len: usize, src: *const T, count: usize) -> i32 {
    if count == 0 {
        if !dst.is_null() && len != 0 {
            // SAFETY: caller contract.
            unsafe { dst.write(T::NUL) };
        }
        return 0;
    }
    if dst.is_null() || len == 0 {
        return EINVAL;
    }
    // SAFETY: `dst` is non-null and writable for `len > 0` units.
    if src.is_null() {
        unsafe { dst.write(T::NUL) };
        return EINVAL;
    }
    let end = if count != TRUNCATE && count < len {
        count
    } else {
        len - 1
    };
    // SAFETY: caller contract; `end < len`.
    let (copied, terminated) = unsafe { copy_units(dst, 0, end, src, end) };
    if terminated {
        return 0;
    }
    if count == TRUNCATE || end == count {
        unsafe { dst.add(copied).write(T::NUL) };
        return if count == TRUNCATE { STRUNCATE } else { 0 };
    }
    unsafe { dst.write(T::NUL) };
    ERANGE
}

/// `strncat_s` / `wcsncat_s`. An unterminated destination is `EINVAL`.
///
/// # Safety
/// `dst` is null or writable for `len` units; `src` is null, NUL-terminated, or readable for
/// `count` units.
pub unsafe fn strncat_s<T: CrtUnit>(dst: *mut T, len: usize, src: *const T, count: usize) -> i32 {
    if dst.is_null() || len == 0 {
        return EINVAL;
    }
    if count == 0 {
        return 0;
    }
    // SAFETY: `dst` is non-null and writable for `len > 0` units.
    if src.is_null() {
        unsafe { dst.write(T::NUL) };
        return EINVAL;
    }
    // SAFETY: caller contract.
    let used = unsafe { strnlen(dst, len) };
    if used == len {
        unsafe { dst.write(T::NUL) };
        return EINVAL;
    }
    // `_TRUNCATE` reserves the last unit for the terminator; a count shorter than the remaining
    // space stops there.
    let (end, limit) = if count == TRUNCATE {
        (len - 1, usize::MAX)
    } else {
        (len, count)
    };
    // SAFETY: caller contract; the copy stays below `end <= len`.
    let (copied, terminated) = unsafe { copy_units(dst, used, end, src, limit) };
    if terminated {
        return 0;
    }
    let tail = used + copied;
    if tail < len && (count == TRUNCATE || copied == count) {
        unsafe { dst.add(tail).write(T::NUL) };
        return if copied == count { 0 } else { STRUNCATE };
    }
    unsafe { dst.write(T::NUL) };
    ERANGE
}

/// `strnlen` / `wcsnlen`.
///
/// # Safety
/// `s` is null or readable for `max` units or up to its terminator.
pub unsafe fn strnlen<T: CrtUnit>(s: *const T, max: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut count = 0;
    // SAFETY: caller contract.
    while count < max && unsafe { s.add(count).read() } != T::NUL {
        count += 1;
    }
    count
}

/// Whether `unit` occurs in the NUL-terminated `set`.
///
/// # Safety
/// `set` is NUL-terminated.
unsafe fn contains<T: CrtUnit>(set: *const T, unit: T) -> bool {
    let mut index = 0;
    loop {
        // SAFETY: caller contract.
        let candidate = unsafe { set.add(index).read() };
        if candidate == T::NUL {
            return false;
        }
        if candidate == unit {
            return true;
        }
        index += 1;
    }
}

/// `strtok_s` / `wcstok_s`: the next token, with the resume point stored in `*context`.
///
/// # Safety
/// `str` and `*context` are null or writable NUL-terminated strings; `delim` is null or
/// NUL-terminated; `context` is null or writable.
pub unsafe fn strtok_s<T: CrtUnit>(str: *mut T, delim: *const T, context: *mut *mut T) -> *mut T {
    if delim.is_null() || context.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract for every access below.
    let mut token = if str.is_null() {
        unsafe { context.read() }
    } else {
        str
    };
    if token.is_null() {
        return core::ptr::null_mut();
    }
    unsafe {
        while token.read() != T::NUL && contains(delim, token.read()) {
            token = token.add(1);
        }
        if token.read() == T::NUL {
            context.write(token);
            return core::ptr::null_mut();
        }
        let mut next = token.add(1);
        while next.read() != T::NUL && !contains(delim, next.read()) {
            next = next.add(1);
        }
        if next.read() != T::NUL {
            next.write(T::NUL);
            next = next.add(1);
        }
        context.write(next);
    }
    token
}

/// Legacy `wcstok`: [`strtok_s`] over the calling thread's reserved resume slot, as Wine's msvcrt
/// does with its per-thread data.
///
/// # Safety
/// As for [`strtok_s`]; `teb` is the calling thread's TEB.
pub unsafe fn wcstok(str: *mut u16, delim: *const u16, teb: u64) -> *mut u16 {
    use crate::loader::process_tls::{crt_tls_slot, CRT_WCSTOK_TLS_INDEX};
    let context = crt_tls_slot(teb, CRT_WCSTOK_TLS_INDEX) as *mut *mut u16;
    // SAFETY: caller contract; the slot is reserved for this state on every thread.
    unsafe { strtok_s(str, delim, context) }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::ptr::{null, null_mut};
    use std::vec::Vec;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    // Wine msvcrt test_memcpy_s, verified against native Windows.
    #[test]
    fn memcpy_s_clears_on_failure_and_tolerates_overlap() {
        let tiny = *b"T\0INY\0";
        let big = *b"atoolongstring\0";
        let mut dest = [b'X'; 8];
        unsafe {
            assert_eq!(memcpy_s(dest.as_mut_ptr(), 8, tiny.as_ptr(), 6), 0);
            assert_eq!(&dest, b"T\0INY\0XX");
            dest = [b'X'; 8];
            assert_eq!(memcpy_s(dest.as_mut_ptr(), 8, big.as_ptr(), 15), ERANGE);
            assert_eq!(dest, [0; 8]);
            dest = [b'X'; 8];
            assert_eq!(memcpy_s(dest.as_mut_ptr(), 8, null(), 6), EINVAL);
            assert_eq!(dest, [0; 8]);
            dest = [b'X'; 8];
            assert_eq!(memcpy_s(dest.as_mut_ptr(), 0, tiny.as_ptr(), 6), ERANGE);
            assert_eq!(dest, [b'X'; 8]);
            assert_eq!(memcpy_s(null_mut(), 8, tiny.as_ptr(), 6), EINVAL);
            assert_eq!(memcpy_s(dest.as_mut_ptr(), 0, null(), 6), EINVAL);
            assert_eq!(dest, [b'X'; 8]);
            assert_eq!(memcpy_s(null_mut(), 0, null(), 0), 0);

            let mut buf = [0u8; 32];
            assert_eq!(memcpy_s(buf.as_mut_ptr(), 32, big.as_ptr(), 15), 0);
            assert_eq!(&buf[..15], &big);
            let base = buf.as_mut_ptr();
            assert_eq!(memcpy_s(base.add(1), 31, base, 15), 0);
            assert_eq!(&buf[1..16], &big);
            let base = buf.as_mut_ptr();
            assert_eq!(memcpy_s(base, 32, base.add(1), 15), 0);
            assert_eq!(&buf[..15], &big);
        }
    }

    // Wine msvcrt test_memmove_s, verified against native Windows.
    #[test]
    fn memmove_s_leaves_destination_on_failure() {
        let tiny = *b"T\0INY\0";
        let big = *b"atoolongstring\0";
        let mut dest = [b'X'; 8];
        unsafe {
            assert_eq!(memmove_s(dest.as_mut_ptr(), 8, tiny.as_ptr(), 6), 0);
            assert_eq!(&dest, b"T\0INY\0XX");
            dest.copy_from_slice(&big[..8]);
            let base = dest.as_mut_ptr();
            assert_eq!(memmove_s(base.add(1), 7, base, 7), 0);
            assert_eq!(&dest, b"aatoolon");
            dest = [b'X'; 8];
            assert_eq!(memmove_s(dest.as_mut_ptr(), 8, big.as_ptr(), 15), ERANGE);
            assert_eq!(memmove_s(dest.as_mut_ptr(), 8, null(), 6), EINVAL);
            assert_eq!(memmove_s(dest.as_mut_ptr(), 0, tiny.as_ptr(), 6), ERANGE);
            assert_eq!(memmove_s(null_mut(), 8, tiny.as_ptr(), 6), EINVAL);
            assert_eq!(memmove_s(dest.as_mut_ptr(), 0, null(), 6), EINVAL);
            assert_eq!(dest, [b'X'; 8]);
        }
    }

    // Wine msvcrt test_strcpy_s / test_strcat_s, verified against native Windows.
    #[test]
    fn strcpy_s_and_strcat_s_clear_only_the_first_unit() {
        let big = b"atoolongstringforthislittledestination\0";
        let mut dest = [b'X'; 8];
        unsafe {
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 8, b"small\0".as_ptr()), 0);
            assert_eq!(&dest, b"small\0XX");
            dest = [b'X'; 8];
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 0, big.as_ptr()), EINVAL);
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 0, null()), EINVAL);
            assert_eq!(dest, [b'X'; 8]);
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 8, big.as_ptr()), ERANGE);
            assert_eq!(&dest, b"\0toolong");
            dest = [b'X'; 8];
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 8, null()), EINVAL);
            assert_eq!(&dest, b"\0XXXXXXX");
            assert_eq!(strcpy_s(null_mut(), 8, b"small\0".as_ptr()), EINVAL);

            dest = [b'X'; 8];
            dest[0] = 0;
            assert_eq!(strcat_s(dest.as_mut_ptr(), 8, b"sma\0".as_ptr()), 0);
            assert_eq!(&dest, b"sma\0XXXX");
            assert_eq!(strcat_s(dest.as_mut_ptr(), 8, b"sma\0".as_ptr()), 0);
            assert_eq!(&dest, b"smasma\0X");
            assert_eq!(strcat_s(dest.as_mut_ptr(), 8, b"sma\0".as_ptr()), ERANGE);
            assert_eq!(&dest, b"\0masmasm");
            dest = *b"a\0XXXXXX";
            assert_eq!(strcat_s(dest.as_mut_ptr(), 0, b"sma\0".as_ptr()), EINVAL);
            assert_eq!(strcat_s(dest.as_mut_ptr(), 0, null()), EINVAL);
            assert_eq!(&dest, b"a\0XXXXXX");
            assert_eq!(strcat_s(dest.as_mut_ptr(), 8, null()), EINVAL);
            assert_eq!(&dest, b"\0\0XXXXXX");
            assert_eq!(strcat_s(null_mut(), 8, b"sma\0".as_ptr()), EINVAL);
        }
    }

    // Wine msvcrt test_wcscpy_s (wcscpy_s and wcsncpy_s), verified against native Windows.
    #[test]
    fn wide_copies_match_native_contract() {
        let long = wide("ThisALongstring");
        let mut dest = [0u16; 18];
        let mut short = [0u16; 8];
        unsafe {
            assert_eq!(strcpy_s(null_mut(), 18, long.as_ptr()), EINVAL);
            dest[0] = u16::from(b'A');
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 18, null()), EINVAL);
            assert_eq!(dest[0], 0);
            dest[0] = u16::from(b'A');
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 0, long.as_ptr()), EINVAL);
            assert_eq!(dest[0], u16::from(b'A'));
            assert_eq!(strcpy_s(dest.as_mut_ptr(), 18, long.as_ptr()), 0);
            assert_eq!(&dest[..16], long.as_slice());
            let base = dest.as_mut_ptr();
            assert_eq!(strcpy_s(base, 18, base), 0);
            assert_eq!(&dest[..16], long.as_slice());
            assert_eq!(strcpy_s(short.as_mut_ptr(), 8, long.as_ptr()), ERANGE);
            assert_eq!(short[0], 0);

            assert_eq!(strncpy_s(null_mut(), 18, long.as_ptr(), 16), EINVAL);
            dest[0] = u16::from(b'A');
            assert_eq!(strncpy_s(dest.as_mut_ptr(), 18, null(), 1), EINVAL);
            assert_eq!(dest[0], 0);
            dest[0] = u16::from(b'A');
            assert_eq!(strncpy_s(dest.as_mut_ptr(), 18, null(), 0), 0);
            assert_eq!(dest[0], 0);
            dest[0] = u16::from(b'A');
            assert_eq!(strncpy_s(dest.as_mut_ptr(), 0, long.as_ptr(), 16), EINVAL);
            assert_eq!(dest[0], u16::from(b'A'));
            assert_eq!(strncpy_s(dest.as_mut_ptr(), 18, long.as_ptr(), 16), 0);
            assert_eq!(&dest[..16], long.as_slice());
            assert_eq!(strncpy_s(short.as_mut_ptr(), 8, long.as_ptr(), 16), ERANGE);
            assert_eq!(short[0], 0);
            assert_eq!(
                strncpy_s(dest.as_mut_ptr(), 5, long.as_ptr(), TRUNCATE),
                STRUNCATE
            );
            assert_eq!(&dest[..5], &wide("This")[..]);
            assert_eq!(
                strncpy_s::<u16>(null_mut(), 0, 0xdead_beef as *const u16, 0),
                0
            );
            // The forward copy re-reads units it has already written.
            short[0] = u16::from(b'1');
            short[1] = 0;
            let base = short.as_mut_ptr();
            assert_eq!(strncpy_s(base.add(1), 4, base, TRUNCATE), STRUNCATE);
            assert_eq!(&short[..5], &wide("1111")[..]);
        }
    }

    // Wine msvcrt test_strncat_s / test_wcsncat_s, verified against native Windows.
    #[test]
    fn bounded_concatenation_matches_native_contract() {
        fn run<T: CrtUnit + From<u8> + core::fmt::Debug>() {
            let unit = |c: u8| T::from(c);
            let src = [unit(b'a'), unit(b'b'), unit(b'c'), T::NUL];
            let mut dst = [unit(b'a'), T::NUL, T::NUL, T::NUL];
            unsafe {
                assert_eq!(strncat_s(null_mut(), 4, src.as_ptr(), 4), EINVAL);
                assert_eq!(strncat_s(dst.as_mut_ptr(), 0, src.as_ptr(), 4), EINVAL);
                assert_eq!(dst[0], unit(b'a'));
                assert_eq!(
                    strncat_s(dst.as_mut_ptr(), 0, src.as_ptr(), TRUNCATE),
                    EINVAL
                );
                assert_eq!(dst[0], unit(b'a'));
                assert_eq!(strncat_s(dst.as_mut_ptr(), 4, null(), 1), EINVAL);
                assert_eq!(dst[0], T::NUL);
                assert_eq!(strncat_s(null_mut(), 4, src.as_ptr(), 0), EINVAL);
                dst = [unit(b'a'), T::NUL, T::NUL, T::NUL];
                assert_eq!(strncat_s(dst.as_mut_ptr(), 4, null(), 0), 0);
                assert_eq!(dst[0], unit(b'a'));

                dst[0] = T::NUL;
                assert_eq!(strncat_s(dst.as_mut_ptr(), 2, src.as_ptr(), 4), ERANGE);
                dst[0] = T::NUL;
                assert_eq!(
                    strncat_s(dst.as_mut_ptr(), 2, src.as_ptr(), TRUNCATE),
                    STRUNCATE
                );
                assert_eq!(&dst[..2], &[unit(b'a'), T::NUL]);
                dst = [unit(b'a'), unit(b'b'), unit(b'c'), unit(b'd')];
                assert_eq!(strncat_s(dst.as_mut_ptr(), 4, src.as_ptr(), 4), EINVAL);
                assert_eq!(dst[0], T::NUL);

                // A count shorter than the source stops and terminates there.
                dst = [unit(b'a'), T::NUL, T::NUL, T::NUL];
                assert_eq!(strncat_s(dst.as_mut_ptr(), 4, src.as_ptr(), 1), 0);
                assert_eq!(&dst[..3], &[unit(b'a'), unit(b'a'), T::NUL]);

                // A count that exactly fills the declared size leaves no room for the
                // terminator: ERANGE, and nothing is written past `len`.
                let mut backing = [unit(b'a'), T::NUL, T::NUL, T::NUL, unit(b'Z')];
                assert_eq!(strncat_s(backing.as_mut_ptr(), 4, src.as_ptr(), 3), ERANGE);
                assert_eq!(
                    backing,
                    [T::NUL, unit(b'a'), unit(b'b'), unit(b'c'), unit(b'Z')]
                );
            }
        }
        run::<u8>();
        run::<u16>();
    }

    // Wine msvcrt test_strnlen, verified against native Windows.
    #[test]
    fn bounded_length_stops_at_limit_or_terminator() {
        unsafe {
            assert_eq!(strnlen(b"string\0".as_ptr(), 20), 6);
            assert_eq!(strnlen(b"string\0".as_ptr(), 3), 3);
            assert_eq!(strnlen::<u8>(null(), 0), 0);
            let units = [1u16, 2, 0, 3];
            assert_eq!(strnlen(units.as_ptr(), 2), 2);
            assert_eq!(strnlen(units.as_ptr(), 4), 2);
        }
    }

    // Wine msvcr90 test_strtok_s, verified against native Windows.
    #[test]
    fn tokenizer_keeps_caller_context() {
        fn run<T: CrtUnit + From<u8> + core::fmt::Debug>() {
            let unit = |c: u8| T::from(c);
            let delim = [unit(b'/'), T::NUL];
            let mut test = [unit(b'a'), unit(b'/'), unit(b'b'), T::NUL];
            let mut empty = [T::NUL];
            let mut space = [unit(b' '), T::NUL];
            unsafe {
                let base = test.as_mut_ptr();
                let mut context = 0xdead_beef as *mut T;
                assert_eq!(strtok_s(base, delim.as_ptr(), &mut context), base);
                assert_eq!(context, base.add(2));
                assert_eq!(test[1], T::NUL);
                assert_eq!(
                    strtok_s(null_mut(), delim.as_ptr(), &mut context),
                    base.add(2)
                );
                assert_eq!(context, base.add(3));
                assert_eq!(
                    strtok_s(null_mut(), delim.as_ptr(), &mut context),
                    null_mut()
                );
                assert_eq!(context, base.add(3));

                let base = empty.as_mut_ptr();
                context = null_mut();
                assert_eq!(strtok_s(base, delim.as_ptr(), &mut context), null_mut());
                assert_eq!(context, base);
                assert_eq!(
                    strtok_s(null_mut(), delim.as_ptr(), &mut context),
                    null_mut()
                );
                assert_eq!(context, base);

                let base = space.as_mut_ptr();
                context = null_mut();
                assert_eq!(strtok_s(base, delim.as_ptr(), &mut context), base);
                assert_eq!(context, base.add(1));
                assert_eq!(
                    strtok_s(null_mut(), delim.as_ptr(), &mut context),
                    null_mut()
                );
                assert_eq!(context, base.add(1));

                // Invalid delimiter or context pointers return null without effects.
                context = null_mut();
                assert_eq!(
                    strtok_s(null_mut(), delim.as_ptr(), &mut context),
                    null_mut()
                );
                assert_eq!(strtok_s(base, null(), &mut context), null_mut());
                assert_eq!(strtok_s(base, delim.as_ptr(), null_mut()), null_mut());
            }
        }
        run::<u8>();
        run::<u16>();
    }

    // Wine msvcrt testcases_strtok offsets, driven through the reentrant tokenizer.
    #[test]
    fn tokenizer_matches_native_token_offsets() {
        for (text, delim, offsets) in [
            ("red cabernet", " ", [Some(0), Some(4), None]),
            (
                "sparkling white riesling",
                " ",
                [Some(0), Some(10), Some(16)],
            ),
            (" pale cream sherry", "e ", [Some(1), Some(6), Some(9)]),
        ] {
            let mut text = wide(text);
            let delim = wide(delim);
            let base = text.as_mut_ptr();
            let mut context = null_mut();
            let mut next = base;
            for offset in offsets {
                let token = unsafe { strtok_s(next, delim.as_ptr(), &mut context) };
                next = null_mut();
                assert_eq!(
                    (!token.is_null()).then(|| unsafe { token.offset_from(base) } as usize),
                    offset
                );
            }
        }
    }
}
