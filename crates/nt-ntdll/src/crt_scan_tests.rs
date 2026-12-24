//! Results follow Wine's ntdll `_vsscanf` and its `test_sscanf`.

extern crate std;

use super::*;
use core::ffi::c_void;
use std::{ffi::CString, vec::Vec};

struct Pointers(std::vec::IntoIter<*mut c_void>);

impl ScanArguments for Pointers {
    unsafe fn next(&mut self) -> *mut c_void {
        self.0.next().expect("the scan asked for an argument it was not given")
    }
}

fn scan(input: &str, format: &str, outputs: &[*mut c_void]) -> i32 {
    let (input, format) = (CString::new(input).unwrap(), CString::new(format).unwrap());
    let mut arguments = Pointers(outputs.to_vec().into_iter());
    // SAFETY: each test passes outputs of the types its format names.
    unsafe { sscanf(input.as_ptr().cast(), format.as_ptr().cast(), &mut arguments) }
}

fn out<T>(value: &mut T) -> *mut c_void {
    core::ptr::from_mut(value).cast()
}

fn int(input: &str, format: &str) -> (i32, i32) {
    let mut value = 0x55;
    (scan(input, format, &[out(&mut value)]), value)
}

fn text(input: &str, format: &str) -> (i32, Vec<u8>) {
    let mut buffer = [b'#'; 16];
    let count = scan(input, format, &[out(&mut buffer)]);
    (count, buffer.split(|b| *b == b'#').next().unwrap().to_vec())
}

#[test]
fn integers_in_every_base() {
    assert_eq!(int("10", "%d"), (1, 10));
    assert_eq!(int("  -17x", "%d"), (1, -17));
    assert_eq!(int("+8", "%u"), (1, 8));
    assert_eq!(int("0x1fG", "%x"), (1, 0x1f));
    assert_eq!(int("DEAD", "%X"), (1, 0xdead));
    assert_eq!(int("0778", "%o"), (1, 0o77));
    assert_eq!(int("0x20", "%i"), (1, 32));
    assert_eq!(int("020", "%i"), (1, 16));
    assert_eq!(int("20", "%i"), (1, 20));
    assert_eq!(int("0", "%i"), (1, 0));
    assert_eq!(int("0x", "%x"), (0, 0x55));
    assert_eq!(int("-", "%d"), (0, 0x55));
    assert_eq!(int("12345", "%3d"), (1, 123));
}

#[test]
fn length_prefixes_choose_the_width_written() {
    let mut value = -1i64;
    assert_eq!(scan("4294967297", "%I64d", &[out(&mut value)]), 1);
    assert_eq!(value, 4_294_967_297);
    assert_eq!(scan("-2", "%lld", &[out(&mut value)]), 1);
    assert_eq!(value, -2);
    value = 0;
    assert_eq!(scan("-1", "%hd", &[out(&mut value)]), 1);
    assert_eq!(value, 0xffff);
    value = 0;
    assert_eq!(scan("-1", "%ld", &[out(&mut value)]), 1);
    assert_eq!(value, 0xffff_ffff);
    assert_eq!(scan("7ffe00000010", "%p", &[out(&mut value)]), 1);
    assert_eq!(value, 0x7ffe_0000_0010);
}

#[test]
fn there_are_no_floating_point_conversions() {
    for format in ["%f", "%g", "%e", "%lf", "%lg", "%le"] {
        assert_eq!(scan("10", format, &[]), 0, "{format}");
    }
}

#[test]
fn strings_characters_and_sets() {
    assert_eq!(text("  hello world", "%s"), (1, b"hello\0".to_vec()));
    assert_eq!(text("hello", "%3s"), (1, b"hel\0".to_vec()));
    assert_eq!(text(" ab", "%c"), (1, b" ".to_vec()));
    assert_eq!(text("abcd", "%3c"), (1, b"abc".to_vec()));
    assert_eq!(text("abcz1", "%[a-c]"), (1, b"abc\0".to_vec()));
    assert_eq!(text("abcz1", "%[c-a]"), (1, b"abc\0".to_vec()));
    assert_eq!(text("ab]c", "%[^]]"), (1, b"ab\0".to_vec()));
    assert_eq!(text("]]a", "%[]]"), (1, b"]]\0".to_vec()));
    assert_eq!(text("a-b.", "%[a-]"), (1, b"a-\0".to_vec()));
    assert_eq!(text("-a.", "%[-a]"), (1, b"-a\0".to_vec()));
    assert_eq!(text("xyz", "%[a-c]"), (0, b"\0".to_vec()));
}

#[test]
fn wide_outputs_take_one_unit_per_byte() {
    for format in ["%S", "%ls", "%ws"] {
        let mut wide = [0xffffu16; 4];
        assert_eq!(scan("ab c", format, &[out(&mut wide)]), 1, "{format}");
        assert_eq!(wide, [97, 98, 0, 0xffff]);
    }
    let mut wide = [0xffffu16; 2];
    assert_eq!(scan("ab", "%C", &[out(&mut wide)]), 1);
    assert_eq!(wide, [97, 0xffff]);
    assert_eq!(text("ab", "%hS"), (1, b"ab\0".to_vec()));
}

#[test]
fn literals_suppression_and_position() {
    let (mut a, mut b, mut at) = (0, 0, 0);
    assert_eq!(scan("1.22", "%d.%d%n", &[out(&mut a), out(&mut b), out(&mut at)]), 2);
    assert_eq!((a, b, at), (1, 22, 4));
    assert_eq!(scan("5 6", "%*d %d", &[out(&mut a)]), 1);
    assert_eq!(a, 6);
    assert_eq!(scan("50% 7", "%d%% %d", &[out(&mut a), out(&mut b)]), 2);
    assert_eq!((a, b), (50, 7));
    assert_eq!(scan("1,2", "%d;%d", &[out(&mut a)]), 1);
}

#[test]
fn ends_of_input_and_format() {
    assert_eq!(scan("", "%d", &[]), -1);
    assert_eq!(scan("", "", &[]), 0);
    assert_eq!(scan("x", "", &[]), 0);
    assert_eq!(scan("a", "a%", &[]), 0);
    let mut buffer = [0u8; 4];
    assert_eq!(scan("ab", "%[ab", &[out(&mut buffer)]), 1);
    assert_eq!(&buffer, b"ab\0\0");
}
