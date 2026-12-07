//! CRT `printf`-family buffer contracts shared by ntdll's narrow and UTF-16 exports: the plain
//! bounded `_vsnprintf` form, the secure `_vsnprintf_s` form and the `_vscprintf` count.
//!
//! Formatting itself is `nt-printf`; this module only owns where units land, where the terminator
//! goes and what the caller is told. The secure contract follows the native results pinned by
//! Wine's ntdll `_snprintf_s` and msvcrt `_vsnwprintf_s` tests. Like Wine's ntdll and ReactOS'
//! `_LIBCNT_` CRT, nothing here writes `errno`.

use crate::crt_secure_string::{CrtUnit, TRUNCATE};
use crate::printf::{Arguments, Output};

/// A format/output code unit: bytes for the narrow family, UTF-16 for the wide family.
pub trait PrintfUnit: CrtUnit {
    /// Narrow a formatter output unit to this width.
    fn from_output(unit: u16) -> Self;

    /// Render `format` with `args` into `output`.
    ///
    /// # Safety
    /// `format` and every pointer it describes must satisfy the C printf contract.
    unsafe fn render<A: Arguments, O: Output>(
        format: *const Self,
        args: &mut A,
        output: &mut O,
    ) -> Result<usize, ()>;
}

impl PrintfUnit for u8 {
    fn from_output(unit: u16) -> Self {
        unit as u8
    }

    unsafe fn render<A: Arguments, O: Output>(
        format: *const Self,
        args: &mut A,
        output: &mut O,
    ) -> Result<usize, ()> {
        unsafe { crate::printf::format_narrow(format, args, output) }
    }
}

impl PrintfUnit for u16 {
    fn from_output(unit: u16) -> Self {
        unit
    }

    unsafe fn render<A: Arguments, O: Output>(
        format: *const Self,
        args: &mut A,
        output: &mut O,
    ) -> Result<usize, ()> {
        unsafe { crate::printf::format_wide(format, args, output) }
    }
}

/// A caller buffer that accepts at most `capacity` units and reports how many it holds.
pub struct BoundedOutput<T> {
    buffer: *mut T,
    capacity: usize,
    written: usize,
}

impl<T> BoundedOutput<T> {
    /// # Safety
    /// `buffer` is writable for `capacity` units (alignment is not required).
    pub unsafe fn new(buffer: *mut T, capacity: usize) -> Self {
        Self {
            buffer,
            capacity,
            written: 0,
        }
    }

    /// Units written so far.
    pub fn written(&self) -> usize {
        self.written
    }
}

impl<T: PrintfUnit> Output for BoundedOutput<T> {
    fn write(&mut self, unit: u16) -> bool {
        if self.written == self.capacity {
            return false;
        }
        // SAFETY: `new`'s caller supplied `capacity` writable units.
        unsafe {
            self.buffer
                .add(self.written)
                .write_unaligned(T::from_output(unit))
        };
        self.written += 1;
        true
    }
}

struct CountingOutput;

impl Output for CountingOutput {
    fn write(&mut self, _unit: u16) -> bool {
        true
    }
}

fn length_result(result: Result<usize, ()>) -> i32 {
    match result {
        Ok(length) if length <= i32::MAX as usize => length as i32,
        _ => -1,
    }
}

/// `_vsnprintf` / `_vsnwprintf`: render at most `capacity` units, terminate only when room
/// remains (an exact fit is unterminated) and return the length or `-1` on overflow. A null
/// buffer only counts.
///
/// # Safety
/// `buffer` is null or writable for `capacity` units; `format` and `args` satisfy the C printf
/// contract.
pub unsafe fn vsnprintf<T: PrintfUnit, A: Arguments>(
    buffer: *mut T,
    capacity: usize,
    format: *const T,
    args: &mut A,
) -> i32 {
    if buffer.is_null() {
        return length_result(unsafe { T::render(format, args, &mut CountingOutput) });
    }
    let mut output = unsafe { BoundedOutput::new(buffer, capacity) };
    let result = unsafe { T::render(format, args, &mut output) };
    if let Ok(length) = result {
        if length < capacity {
            unsafe { buffer.add(length).write_unaligned(T::NUL) };
        }
    }
    length_result(result)
}

/// `_vscprintf` / `_vscwprintf`: the units `format` renders to, excluding the terminator.
///
/// # Safety
/// `format` and `args` satisfy the C printf contract.
pub unsafe fn vscprintf<T: PrintfUnit, A: Arguments>(format: *const T, args: &mut A) -> i32 {
    unsafe { vsnprintf(core::ptr::null_mut(), 0, format, args) }
}

/// `_vsnprintf_s` / `_vsnwprintf_s`: render at most `min(count, size - 1)` units and always
/// terminate. Overflow returns `-1`; it keeps the truncated text when the caller bounded it with a
/// smaller `count` or `_TRUNCATE`, and clears the destination when `size` alone was too small.
///
/// # Safety
/// `dst` is null or writable for `size` units; `format` and `args` satisfy the C printf contract.
pub unsafe fn vsnprintf_s<T: PrintfUnit, A: Arguments>(
    dst: *mut T,
    size: usize,
    count: usize,
    format: *const T,
    args: &mut A,
) -> i32 {
    if dst.is_null() || size == 0 || format.is_null() {
        return -1;
    }
    let limit = count.min(size - 1);
    let rendered = unsafe { vsnprintf(dst, limit, format, args) };
    let (terminator, result) = match usize::try_from(rendered) {
        Ok(length) if length <= limit => (length, rendered),
        _ if count < size || count == TRUNCATE => (limit, -1),
        _ => (0, -1),
    };
    unsafe { dst.add(terminator).write_unaligned(T::NUL) };
    result
}

/// `vsprintf_s` / `vswprintf_s`: the secure form bounded only by the destination size.
///
/// # Safety
/// As [`vsnprintf_s`].
pub unsafe fn vsprintf_s<T: PrintfUnit, A: Arguments>(
    dst: *mut T,
    size: usize,
    format: *const T,
    args: &mut A,
) -> i32 {
    unsafe { vsnprintf_s(dst, size, size, format, args) }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::printf::ArgumentKind;
    use std::vec::Vec;

    struct Values<'a> {
        values: &'a [u64],
        index: usize,
    }

    impl Arguments for Values<'_> {
        unsafe fn next(&mut self, _kind: ArgumentKind) -> u64 {
            let value = self.values[self.index];
            self.index += 1;
            value
        }
    }

    fn args(values: &[u64]) -> Values<'_> {
        Values { values, index: 0 }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// Wine `ntdll/tests/string.c` `test__snprintf_s`, which pins native ntdll.
    fn snprintf_s(size: usize, count: usize, format: &[u8], values: &[u64]) -> (i32, [u8; 32]) {
        let mut buf = [0xcc; 32];
        let result = unsafe {
            vsnprintf_s(
                buf.as_mut_ptr(),
                size,
                count,
                format.as_ptr(),
                &mut args(values),
            )
        };
        (result, buf)
    }

    #[test]
    fn snprintf_s_matches_native_ntdll_results() {
        let (result, buf) = snprintf_s(32, 32, b"test\0", &[]);
        assert_eq!((result, &buf[..5]), (4, &b"test\0"[..]));
        let (result, buf) = snprintf_s(4, 4, b"test\0", &[]);
        assert_eq!((result, buf[0]), (-1, 0));
        let (result, buf) = snprintf_s(5, 4, b"test\0", &[]);
        assert_eq!((result, &buf[..5]), (4, &b"test\0"[..]));
        let (result, buf) = snprintf_s(5, 3, b"test\0", &[]);
        assert_eq!((result, &buf[..4]), (-1, &b"tes\0"[..]));
        let (result, buf) = snprintf_s(4, 10, b"test\0", &[]);
        assert_eq!((result, buf[0]), (-1, 0));
        let (result, buf) = snprintf_s(6, 5, b"test%c\0", &[0]);
        assert_eq!((result, &buf[..6]), (5, &b"test\0\0"[..]));
    }

    /// Wine `msvcrt/tests/printf.c` `test_vsnwprintf_s`, pinned on Windows.
    #[test]
    fn vsnwprintf_s_truncate_keeps_the_fitting_prefix() {
        let format = wide("AB%uC");
        for (size, result, text) in [
            (14, 6, "AB123C"),
            (12, 6, "AB123C"),
            (7, 6, "AB123C"),
            (6, -1, "AB123"),
            (2, -1, "A"),
            (1, -1, ""),
        ] {
            let mut buf = [0xccccu16; 14];
            let got = unsafe {
                vsnprintf_s(
                    buf.as_mut_ptr(),
                    size,
                    TRUNCATE,
                    format.as_ptr(),
                    &mut args(&[123]),
                )
            };
            let expected = wide(text);
            assert_eq!(
                (got, &buf[..expected.len()]),
                (result, &expected[..]),
                "size {size}"
            );
        }
    }

    #[test]
    fn secure_forms_reject_missing_buffer_size_or_format() {
        let mut buf = [0xccu8; 4];
        let format = b"x\0";
        assert_eq!(
            unsafe { vsnprintf_s(core::ptr::null_mut(), 4, 4, format.as_ptr(), &mut args(&[])) },
            -1
        );
        assert_eq!(
            unsafe { vsnprintf_s(buf.as_mut_ptr(), 0, 4, format.as_ptr(), &mut args(&[])) },
            -1
        );
        assert_eq!(
            unsafe { vsnprintf_s(buf.as_mut_ptr(), 4, 4, core::ptr::null(), &mut args(&[])) },
            -1
        );
        assert_eq!(buf, [0xcc; 4]);
    }

    /// Wine ntdll `vsprintf_s`/`vswprintf_s`: the secure form with `count == size`, so overflow
    /// clears rather than truncates.
    #[test]
    fn vsprintf_s_clears_on_overflow_and_terminates_on_fit() {
        let mut buf = [0xccu8; 8];
        let format = b"%s %d\0";
        let text = b"number\0";
        let values = [text.as_ptr() as u64, 1];
        assert_eq!(
            unsafe { vsprintf_s(buf.as_mut_ptr(), 8, format.as_ptr(), &mut args(&values)) },
            -1
        );
        assert_eq!(buf[0], 0);
        let mut buf = [0xccu16; 9];
        let format = wide("%s %d");
        let text = wide("number");
        let values = [text.as_ptr() as u64, 1];
        assert_eq!(
            unsafe { vsprintf_s(buf.as_mut_ptr(), 9, format.as_ptr(), &mut args(&values)) },
            8
        );
        assert_eq!(&buf[..], &wide("number 1")[..]);
    }

    /// Wine `msvcrt/tests/printf.c` `test_vscprintf`, pinned on Windows.
    #[test]
    fn vscprintf_counts_units_without_the_terminator() {
        let text = b"number\0";
        let values = [text.as_ptr() as u64, 1];
        assert_eq!(
            unsafe { vscprintf(b"%s %d\0".as_ptr(), &mut args(&values)) },
            8
        );
        assert_eq!(
            unsafe { vscprintf::<u8, _>(core::ptr::null(), &mut args(&[])) },
            -1
        );
    }

    #[test]
    fn vsnprintf_leaves_an_exact_fit_unterminated() {
        let mut buf = [0xccu8; 5];
        assert_eq!(
            unsafe { vsnprintf(buf.as_mut_ptr(), 4, b"test\0".as_ptr(), &mut args(&[])) },
            4
        );
        assert_eq!(buf, *b"test\xcc");
        assert_eq!(
            unsafe { vsnprintf(buf.as_mut_ptr(), 3, b"test\0".as_ptr(), &mut args(&[])) },
            -1
        );
    }
}
