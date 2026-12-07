//! Bounds-checked CRT path composition and in-place case conversion shared by ntdll's narrow and
//! UTF-16 exports: `_splitpath_s`, `_makepath_s` and the `_str/wcs{lwr,upr}_s` family.
//!
//! The contracts follow Wine's ntdll and the native results its msvcrt tests pin on Windows. Like
//! the rest of ntdll's CRT, these routines report failures only through their return value.

use crate::crt_secure_string::{strnlen, CrtUnit, EINVAL, ERANGE};

/// A caller output buffer and its declared size in units.
struct Output<T> {
    buffer: *mut T,
    size: usize,
}

/// `_splitpath_s` / `_wsplitpath_s`. Each output must be a null/zero or non-null/non-zero pair.
/// The split is planned before any write: if a supplied output cannot hold its component and
/// terminator, every supplied output is cleared and nothing else is written.
///
/// # Safety
/// `path` is null or NUL-terminated; each output is null or writable for its declared size.
#[allow(clippy::too_many_arguments)]
pub unsafe fn splitpath_s<T: CrtUnit>(
    path: *const T,
    drive: *mut T,
    drive_size: usize,
    dir: *mut T,
    dir_size: usize,
    fname: *mut T,
    fname_size: usize,
    ext: *mut T,
    ext_size: usize,
) -> i32 {
    let outputs = [
        Output {
            buffer: drive,
            size: drive_size,
        },
        Output {
            buffer: dir,
            size: dir_size,
        },
        Output {
            buffer: fname,
            size: fname_size,
        },
        Output {
            buffer: ext,
            size: ext_size,
        },
    ];
    if path.is_null()
        || outputs
            .iter()
            .any(|output| output.buffer.is_null() != (output.size == 0))
    {
        return EINVAL;
    }
    // SAFETY: caller contract; `path` is NUL-terminated.
    let path = unsafe { core::slice::from_raw_parts(path, strnlen(path, usize::MAX)) };
    let spans = crate::crt::split_path_spans(path);
    let components = [spans.drive, spans.dir, spans.fname, spans.ext];
    let fits = outputs
        .iter()
        .zip(&components)
        .all(|(output, span)| output.buffer.is_null() || span.len() < output.size);
    for (output, span) in outputs.iter().zip(&components) {
        if output.buffer.is_null() {
            continue;
        }
        let component = if fits { &path[span.clone()] } else { &[][..] };
        // SAFETY: `component.len() < output.size` when `fits`; otherwise only `[0]` is written.
        unsafe {
            core::ptr::copy_nonoverlapping(component.as_ptr(), output.buffer, component.len());
            output.buffer.add(component.len()).write(T::NUL);
        }
    }
    if fits {
        0
    } else {
        ERANGE
    }
}

/// `_makepath_s` / `_wmakepath_s`: `drive[0]` and `:`, the directory with a trailing `\\` if it
/// lacks a separator, the filename, then the extension with a leading `.` if it lacks one. Each
/// component's length is taken before it is copied, so components may alias `path`. On `ERANGE`,
/// native leaves the partial output it had copied and clears `path[0]`; this follows Wine's ntdll
/// step for step, which reproduces the partial outputs its msvcrt tests pin on Windows.
///
/// # Safety
/// `path` is null or writable for `size` units; each component is null or NUL-terminated and may
/// alias `path`.
pub unsafe fn makepath_s<T: CrtUnit>(
    path: *mut T,
    mut size: usize,
    drive: *const T,
    dir: *const T,
    fname: *const T,
    ext: *const T,
) -> i32 {
    if path.is_null() || size == 0 {
        return EINVAL;
    }
    let present = |part: *const T| !part.is_null() && unsafe { part.read() } != T::NUL;
    let unit = |c: u8| T::from(c);
    let mut p = path;
    // SAFETY: caller contract for every access below; every store is below `path + size`.
    let complete = unsafe {
        'compose: {
            if present(drive) {
                if size <= 2 {
                    break 'compose false;
                }
                p.write(drive.read());
                p.add(1).write(unit(b':'));
                p = p.add(2);
                size -= 2;
            }
            if present(dir) {
                let len = strnlen(dir, usize::MAX);
                let last = dir.add(len - 1).read();
                let needs_separator = last != unit(b'/') && last != unit(b'\\');
                if size < 2 {
                    break 'compose false;
                }
                let copied = len.min(size - 1);
                core::ptr::copy(dir, p, copied);
                if size <= len {
                    break 'compose false;
                }
                p = p.add(copied);
                size -= copied;
                if needs_separator {
                    if size < 2 {
                        break 'compose false;
                    }
                    p.write(unit(b'\\'));
                    p = p.add(1);
                    size -= 1;
                }
            }
            if present(fname) {
                let len = strnlen(fname, usize::MAX);
                if size < 2 {
                    break 'compose false;
                }
                core::ptr::copy(fname, p, len.min(size - 1));
                if size <= len {
                    break 'compose false;
                }
                p = p.add(len);
                size -= len;
            }
            if present(ext) {
                let len = strnlen(ext, usize::MAX);
                if size < 2 {
                    break 'compose false;
                }
                if ext.read() != unit(b'.') {
                    p.write(unit(b'.'));
                    p = p.add(1);
                    size -= 1;
                }
                core::ptr::copy(ext, p, len.min(size - 1));
                if size <= len {
                    break 'compose false;
                }
                p = p.add(len);
            }
            p.write(T::NUL);
            true
        }
    };
    if complete {
        0
    } else {
        // SAFETY: `path` is non-null and `size` was non-zero.
        unsafe { path.write(T::NUL) };
        ERANGE
    }
}

/// The `_s` case conversions: `map` is the matching non-`_s` export's per-unit conversion. A
/// string without a terminator inside `size` units is `EINVAL` and has `str[0]` cleared.
///
/// # Safety
/// `str` is null or writable for `size` units.
pub unsafe fn convert_case_s<T: CrtUnit>(str: *mut T, size: usize, map: impl Fn(T) -> T) -> i32 {
    if str.is_null() {
        return EINVAL;
    }
    // SAFETY: caller contract.
    let len = unsafe { strnlen(str, size) };
    if len == size {
        // `size` may be zero; native still clears the first unit.
        unsafe { str.write(T::NUL) };
        return EINVAL;
    }
    for index in 0..len {
        // SAFETY: `index < len < size`.
        unsafe { str.add(index).write(map(str.add(index).read())) };
    }
    0
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::ptr::{null, null_mut};
    use std::vec::Vec;

    const MAX_PATH: usize = 260;

    /// Marks a component that aliases the output buffer.
    const BUFF: Option<&str> = Some("\u{1}");

    fn units<T: CrtUnit>(s: &str) -> Vec<T> {
        s.bytes().map(T::from).chain([T::NUL]).collect()
    }

    unsafe fn run_makepath<T: CrtUnit>(
        buffer: &mut [T],
        size: usize,
        parts: [Option<&str>; 4],
    ) -> i32 {
        let owned: Vec<Option<Vec<T>>> = parts
            .iter()
            .map(|part| part.filter(|&p| p != "\u{1}").map(units::<T>))
            .collect();
        let base = buffer.as_mut_ptr();
        let arg = |i: usize| match parts[i] {
            Some("\u{1}") => base as *const T,
            Some(_) => owned[i].as_ref().unwrap().as_ptr(),
            None => null(),
        };
        unsafe { makepath_s(base, size, arg(0), arg(1), arg(2), arg(3)) }
    }

    fn prefilled<T: CrtUnit>(initial: Option<&str>) -> Vec<T> {
        let mut buffer = std::vec![T::from(b'X'); MAX_PATH];
        if let Some(initial) = initial {
            for (slot, unit) in buffer.iter_mut().zip(units::<T>(initial)) {
                *slot = unit;
            }
        }
        buffer
    }

    // Wine msvcrt makepath_cases, verified against native Windows.
    #[rustfmt::skip]
    const MAKEPATH_CASES: &[(Option<&str>, [Option<&str>; 4], &str)] = &[
        (None, [None, None, None, None], ""),
        (None, [Some("c"), None, None, None], "c:"),
        (None, [Some("c:"), None, None, None], "c:"),
        (None, [Some("c:\\"), None, None, None], "c:"),
        (None, [None, Some("dir"), None, None], "dir\\"),
        (None, [None, Some("dir\\"), None, None], "dir\\"),
        (None, [None, Some("\\dir"), None, None], "\\dir\\"),
        (None, [None, None, Some("file"), None], "file"),
        (None, [None, None, Some("\\file"), None], "\\file"),
        (None, [None, None, None, Some("ext")], ".ext"),
        (None, [None, None, None, Some(".ext")], ".ext"),
        (Some("foo"), [None, None, None, None], ""),
        (Some("foo"), [BUFF, None, None, None], "f:"),
        (Some("foo"), [None, BUFF, None, None], "foo\\"),
        (Some("foo"), [None, None, BUFF, None], "foo"),
        (Some("foo"), [None, BUFF, Some("file"), None], "foo\\file"),
        (Some("foo"), [None, BUFF, Some("file"), Some("ext")], "foo\\file.ext"),
        (Some("foo"), [None, None, BUFF, Some("ext")], "foo.ext"),
        (None, [Some("c"), Some("dir"), Some("file"), Some("ext")], "c:dir\\file.ext"),
        (None, [Some("c:"), Some("dir"), Some("file"), Some("ext")], "c:dir\\file.ext"),
        (None, [Some("c:\\"), Some("dir"), Some("file"), Some("ext")], "c:dir\\file.ext"),
    ];

    // Wine msvcrt makepath_s_cases (insufficient sizes), verified against native Windows. `\0`
    // marks the cleared first unit; the rest is the partial output native leaves behind.
    #[rustfmt::skip]
    const MAKEPATH_S_RANGE_CASES: &[(Option<&str>, usize, [Option<&str>; 4], &str)] = &[
        (None, 1, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0XXXXXXXXXXXX"),
        (None, 2, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0XXXXXXXXXXXX"),
        (None, 3, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:XXXXXXXXXXX"),
        (None, 4, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:dXXXXXXXXXX"),
        (None, 5, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\XXXXXXXXX"),
        (None, 6, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\fXXXXXXXX"),
        (None, 7, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\fiXXXXXXX"),
        (None, 8, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\filXXXXXX"),
        (None, 9, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\fileXXXXX"),
        (None, 10, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\file.XXXX"),
        (None, 11, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\file.eXXX"),
        (None, 12, [Some("c:"), Some("d\\"), Some("file"), Some("ext")], "\0:d\\file.exXX"),
        (None, 3, [Some("c:"), Some("dir"), Some("f"), Some("ext")], "\0:XXXXXXXX"),
        (None, 4, [Some("c:"), Some("dir"), Some("f"), Some("ext")], "\0:dXXXXXXX"),
        (None, 5, [Some("c:"), Some("dir"), Some("f"), Some("ext")], "\0:diXXXXXX"),
        (None, 6, [Some("c:"), Some("dir"), Some("f"), Some("ext")], "\0:dirXXXXX"),
        (None, 7, [Some("c:"), Some("dir"), Some("f"), Some("ext")], "\0:dir\\XXXX"),
        (Some("foo"), 2, [BUFF, None, None, None], "\0oo"),
        (Some("foo"), 4, [None, BUFF, None, None], "\0oo\0X"),
        (Some("foo"), 3, [None, None, BUFF, None], "\0oo\0"),
        (Some("foo"), 4, [None, BUFF, Some("file"), None], "\0oo\0XXXXX"),
        (Some("foo"), 8, [None, BUFF, Some("file"), None], "\0oo\\filXX"),
        (Some("foo"), 4, [None, BUFF, Some("file"), Some("ext")], "\0oo\0XXXXXXXXX"),
        (Some("foo"), 8, [None, BUFF, Some("file"), Some("ext")], "\0oo\\filXXXXXX"),
        (Some("foo"), 12, [None, BUFF, Some("file"), Some("ext")], "\0oo\\file.exXX"),
        (Some("foo"), 4, [None, None, BUFF, Some("ext")], "\0oo\0XXXX"),
        (Some("foo"), 7, [None, None, BUFF, Some("ext")], "\0oo.exXX"),
    ];

    fn makepath_matches_native<T: CrtUnit + core::fmt::Debug>() {
        let mut buffer = prefilled::<T>(None);
        unsafe {
            assert_eq!(
                makepath_s::<T>(null_mut(), 0, null(), null(), null(), null()),
                EINVAL
            );
            assert_eq!(run_makepath(&mut buffer, 0, [None; 4]), EINVAL);
        }
        for (index, (initial, parts, expected)) in MAKEPATH_CASES.iter().enumerate() {
            let mut buffer = prefilled::<T>(*initial);
            assert_eq!(
                unsafe { run_makepath(&mut buffer, MAX_PATH, *parts) },
                0,
                "case {index}"
            );
            assert_eq!(
                &buffer[..expected.len() + 1],
                &units::<T>(expected)[..],
                "case {index}"
            );
        }
        for (index, (initial, size, parts, expected)) in MAKEPATH_S_RANGE_CASES.iter().enumerate() {
            let mut buffer = prefilled::<T>(*initial);
            assert_eq!(
                unsafe { run_makepath(&mut buffer, *size, *parts) },
                ERANGE,
                "case {index}"
            );
            let expected: Vec<T> = expected.bytes().map(T::from).collect();
            assert_eq!(&buffer[..expected.len()], &expected[..], "case {index}");
        }
    }

    #[test]
    fn makepath_s_matches_native_cases() {
        makepath_matches_native::<u8>();
        makepath_matches_native::<u16>();
    }

    struct Split<T> {
        drive: [T; 3],
        dir: [T; 16],
        fname: [T; 16],
        ext: [T; 8],
    }

    impl<T: CrtUnit> Split<T> {
        fn new() -> Self {
            let x = T::from(b'X');
            Self {
                drive: [x; 3],
                dir: [x; 16],
                fname: [x; 16],
                ext: [x; 8],
            }
        }

        unsafe fn run(&mut self, path: *const T, sizes: [usize; 4]) -> i32 {
            unsafe {
                splitpath_s(
                    path,
                    self.drive.as_mut_ptr(),
                    sizes[0],
                    self.dir.as_mut_ptr(),
                    sizes[1],
                    self.fname.as_mut_ptr(),
                    sizes[2],
                    self.ext.as_mut_ptr(),
                    sizes[3],
                )
            }
        }

        fn parts(&self) -> [Vec<T>; 4] {
            fn text<T: CrtUnit>(units: &[T]) -> Vec<T> {
                units.iter().copied().take_while(|&u| u != T::NUL).collect()
            }
            [
                text(&self.drive),
                text(&self.dir),
                text(&self.fname),
                text(&self.ext),
            ]
        }
    }

    fn plain<T: CrtUnit>(s: &str) -> Vec<T> {
        s.bytes().map(T::from).collect()
    }

    fn splitpath_contract<T: CrtUnit + core::fmt::Debug>() {
        const FULL: [usize; 4] = [3, 16, 16, 8];
        let path = units::<T>("c:\\dir.d\\file.tar.gz");
        let mut split = Split::<T>::new();
        unsafe {
            assert_eq!(split.run(path.as_ptr(), FULL), 0);
            assert_eq!(
                split.parts(),
                [
                    plain("c:"),
                    plain("\\dir.d\\"),
                    plain("file.tar"),
                    plain(".gz")
                ]
            );

            // Wine msvcrt test_splitpath, SBCS rows: no multibyte lead-byte handling in ntdll.
            let path: Vec<T> = b"c:\\\x83\x5c\x83\x74\x83\x67.bin\0"
                .iter()
                .map(|&b| T::from(b))
                .collect();
            assert_eq!(split.run(path.as_ptr(), FULL), 0);
            assert_eq!(
                split.parts(),
                [
                    plain("c:"),
                    [b'\\', 0x83, 0x5c].iter().map(|&b| T::from(b)).collect(),
                    [0x83, 0x74, 0x83, 0x67]
                        .iter()
                        .map(|&b| T::from(b))
                        .collect(),
                    plain(".bin"),
                ]
            );

            // A dot in the directory is not an extension; no drive, no directory.
            let path = units::<T>("a.b/c");
            assert_eq!(split.run(path.as_ptr(), FULL), 0);
            assert_eq!(
                split.parts(),
                [plain(""), plain("a.b/"), plain("c"), plain("")]
            );
            let path = units::<T>("");
            assert_eq!(split.run(path.as_ptr(), FULL), 0);
            assert_eq!(split.parts(), [plain(""), plain(""), plain(""), plain("")]);

            // Outputs may be omitted as null/zero pairs.
            let path = units::<T>("c:\\d\\f.e");
            let mut fname = [T::from(b'X'); 4];
            assert_eq!(
                splitpath_s(
                    path.as_ptr(),
                    null_mut(),
                    0,
                    null_mut(),
                    0,
                    fname.as_mut_ptr(),
                    4,
                    null_mut(),
                    0
                ),
                0
            );
            assert_eq!(&fname[..2], &units::<T>("f")[..]);

            // Mismatched pointer/size pairs and a null path are EINVAL without writes.
            let mut split = Split::<T>::new();
            assert_eq!(split.run(null(), FULL), EINVAL);
            assert_eq!(split.run(path.as_ptr(), [0, 16, 16, 8]), EINVAL);
            assert_eq!(split.run(path.as_ptr(), [3, 16, 16, 0]), EINVAL);
            assert_eq!(
                splitpath_s(
                    path.as_ptr(),
                    null_mut(),
                    3,
                    null_mut(),
                    0,
                    null_mut(),
                    0,
                    null_mut(),
                    0
                ),
                EINVAL
            );
            assert_eq!(split.drive, [T::from(b'X'); 3]);

            // Any component too large is ERANGE and clears every supplied output. The split is
            // planned before anything is published, so nothing else is written.
            let path = units::<T>("c:\\d\\file.extension");
            assert_eq!(split.run(path.as_ptr(), FULL), ERANGE);
            assert_eq!(split.parts(), [plain(""), plain(""), plain(""), plain("")]);
            assert_eq!(split.drive[1], T::from(b'X'));
            assert_eq!(split.fname[1], T::from(b'X'));
            let mut split = Split::<T>::new();
            assert_eq!(split.run(path.as_ptr(), [2, 16, 16, 16]), ERANGE);
            assert_eq!(split.drive[0], T::NUL);
        }
    }

    #[test]
    fn splitpath_s_plans_before_publishing() {
        splitpath_contract::<u8>();
        splitpath_contract::<u16>();
    }

    fn lower<T: CrtUnit + Into<u32> + TryFrom<u32>>(unit: T) -> T {
        let value: u32 = unit.into();
        if (0x41..=0x5a).contains(&value) {
            T::try_from(value + 0x20).ok().unwrap()
        } else {
            unit
        }
    }

    fn upper<T: CrtUnit + Into<u32> + TryFrom<u32>>(unit: T) -> T {
        let value: u32 = unit.into();
        if (0x61..=0x7a).contains(&value) {
            T::try_from(value - 0x20).ok().unwrap()
        } else {
            unit
        }
    }

    // Wine msvcrt test__strlwr_s, verified against native Windows.
    #[test]
    fn strlwr_s_requires_a_terminator_within_size() {
        let mut buffer = [0u8; 20];
        unsafe {
            assert_eq!(convert_case_s(null_mut(), 0, lower::<u8>), EINVAL);
            assert_eq!(convert_case_s(null_mut(), 20, lower::<u8>), EINVAL);
            buffer[0] = b'Q';
            assert_eq!(convert_case_s(buffer.as_mut_ptr(), 0, lower::<u8>), EINVAL);
            buffer[..10].copy_from_slice(b"GoRrIsTeR\0");
            assert_eq!(convert_case_s(buffer.as_mut_ptr(), 5, lower::<u8>), EINVAL);
            assert_eq!(&buffer[..10], b"\0oRrIsTeR\0");
            buffer[..10].copy_from_slice(b"GoRrIsTeR\0");
            assert_eq!(convert_case_s(buffer.as_mut_ptr(), 9, lower::<u8>), EINVAL);
            assert_eq!(&buffer[..10], b"\0oRrIsTeR\0");
            buffer[..10].copy_from_slice(b"GoRrIsTeR\0");
            assert_eq!(convert_case_s(buffer.as_mut_ptr(), 10, lower::<u8>), 0);
            assert_eq!(&buffer[..10], b"gorrister\0");
            buffer[..16].copy_from_slice(b"GoRrIsTeR\0ELLEN\0");
            assert_eq!(convert_case_s(buffer.as_mut_ptr(), 20, lower::<u8>), 0);
            assert_eq!(&buffer[..16], b"gorrister\0ELLEN\0");
        }
    }

    // Wine msvcrt test__wcsupr_s / test__wcslwr_s, verified against native Windows.
    #[test]
    fn wide_case_s_matches_native_contract() {
        let mixed = units::<u16>("MiXeDlowerUPPER");
        let mut buffer = [0u16; 32];
        let reset = |buffer: &mut [u16; 32]| buffer[..16].copy_from_slice(&mixed);
        unsafe {
            for map in [upper::<u16> as fn(u16) -> u16, lower::<u16>] {
                assert_eq!(convert_case_s(null_mut(), 0, map), EINVAL);
                assert_eq!(convert_case_s(null_mut(), 32, map), EINVAL);
                buffer[0] = 0;
                assert_eq!(convert_case_s(buffer.as_mut_ptr(), 0, map), EINVAL);
                assert_eq!(convert_case_s(buffer.as_mut_ptr(), 1, map), 0);
                assert_eq!(buffer[0], 0);
                buffer[0] = u16::from(b'x');
                assert_eq!(convert_case_s(buffer.as_mut_ptr(), 0, map), EINVAL);
                assert_eq!(buffer[0], 0);
                buffer[0] = u16::from(b'x');
                assert_eq!(convert_case_s(buffer.as_mut_ptr(), 1, map), EINVAL);
                assert_eq!(buffer[0], 0);
                reset(&mut buffer);
                assert_eq!(convert_case_s(buffer.as_mut_ptr(), 15, map), EINVAL);
                assert_eq!(buffer[0], 0);
            }
            reset(&mut buffer);
            assert_eq!(convert_case_s(buffer.as_mut_ptr(), 16, upper::<u16>), 0);
            assert_eq!(&buffer[..16], &units::<u16>("MIXEDLOWERUPPER")[..]);
            reset(&mut buffer);
            assert_eq!(convert_case_s(buffer.as_mut_ptr(), 32, lower::<u16>), 0);
            assert_eq!(&buffer[..16], &units::<u16>("mixedlowerupper")[..]);
        }
    }
}
