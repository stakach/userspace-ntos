//! #1463: fastfat.sys compares names of files and changes their case with the kernel's string
//! functions, also those with letters beyond ASCII and at odd addresses.

mod compiled_module;

#[test]
fn a_driver_compares_and_changes_the_case_of_names() {
    let module = include_str!("../../../components/ntos-executive/src/hosted_driver_rtl_strings.rs");
    compiled_module::run("rtl_strings", &[], SUPPORT, module, CASES);
}

const SUPPORT: &str = r##"
use std::ptr::{read_unaligned, write_unaligned};
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const UNICODE_STRING_LENGTH_OFFSET: u64 = 0;
const UNICODE_STRING_MAXIMUM_LENGTH_OFFSET: u64 = 2;
const UNICODE_STRING_BUFFER_OFFSET: u64 = 8;
mod nt_compat_exports {
    pub mod rtl {
        pub fn upcase_char(unit: u16) -> u16 {
            match unit { 0x61..=0x7a | 0xe0..=0xf6 | 0xf8..=0xfe => unit - 0x20, _ => unit }
        }
    }
}
fn s_rtl_downcase_unicode_char(unit: u16) -> u16 {
    match unit { 0x41..=0x5a | 0xc0..=0xd6 | 0xd8..=0xde => unit + 0x20, _ => unit }
}
struct DriverExportRegistry;
impl DriverExportRegistry { fn bind(&mut self, _: &str, _: u64) {} }
fn pool_alloc(bytes: u64) -> u64 { Box::leak(vec![0xAAu8; bytes as usize].into_boxed_slice()).as_mut_ptr() as u64 }
unsafe fn unicode_string_triplet(string: u64) -> Option<(u16, u16, u64)> {
    (string != 0).then(|| (read_unaligned(string as *const u16), read_unaligned((string + 2) as *const u16),
        read_unaligned((string + 8) as *const u64)))
}
"##;

const CASES: &str = r##"
use module::*;

#[repr(C)]
struct Counted { length: u16, maximum: u16, buffer: u64 }
impl Counted {
    /// At an odd address.
    fn of(bytes: &[u8]) -> Self {
        let mut data = vec![0u8];
        data.extend(bytes);
        let data = data.leak();
        Self { length: bytes.len() as u16, maximum: bytes.len() as u16, buffer: data.as_ptr() as u64 + 1 }
    }
    fn wide(text: &str) -> Self {
        Self::of(&text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>())
    }
    fn at(&self) -> u64 { self as *const Self as u64 }
    fn bytes(&self) -> Vec<u8> {
        (0..u64::from(self.length)).map(|at| unsafe { *((self.buffer + at) as *const u8) }).collect()
    }
    fn text(&self) -> String {
        let units: Vec<u16> = self.bytes().chunks(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        String::from_utf16(&units).unwrap()
    }
}

#[test]
fn names_are_compared() { unsafe {
    let wide = |left, right, ignore| compare_unicode(Counted::wide(left).at(), Counted::wide(right).at(), ignore);
    assert_eq!((wide("abc", "abc", 0), wide("abc", "ab", 0), wide("ab", "b", 0)), (0, 1, -1));
    assert_ne!(wide("Müller", "MÜLLER", 0), 0);
    assert_eq!(wide("Müller", "MÜLLER", 1), 0);
    let equal = |left: &[u8], right: &[u8], ignore| equal_ansi(Counted::of(left).at(), Counted::of(right).at(), ignore);
    assert_eq!((equal(b"io.SYS", b"IO.sys", 1), equal(b"io.SYS", b"IO.sys", 0)), (1, 0));
    assert_eq!((equal(b"\xfc", b"\xdc", 1), equal(b"\xf7", b"\xd7", 1), equal(b"a", b"", 1)), (1, 0, 0));
    let prefix = |prefix, string, ignore| is_prefix(Counted::wide(prefix).at(), Counted::wide(string).at(), ignore);
    assert_eq!((prefix("\\a", "\\ABC", 1), prefix("\\a", "\\ABC", 0)), (1, 0));
    assert_eq!((prefix("abc", "ab", 1), prefix("", "ab", 1)), (0, 1));
    assert_eq!(equal_unicode(Counted { length: 0, maximum: 0, buffer: 0 }.at(), Counted::wide("").at(), 0), 1);
} }

#[test]
fn names_change_their_case() { unsafe {
    let source = Counted::wide("Grüße.txt");
    let made = Counted { length: 0, maximum: 0, buffer: 0 };
    assert_eq!(upcase_unicode(made.at(), source.at(), 1), 0);
    assert_eq!((made.text().as_str(), made.maximum), ("GRÜßE.TXT", 18));
    // In place.
    assert_eq!(downcase_unicode(made.at(), made.at(), 0), 0);
    assert_eq!(made.text(), "grüße.txt");
    let small = Counted::wide("four");
    assert_eq!(upcase_unicode(small.at(), source.at(), 0), 0x8000_0005u32 as i32);
    assert_eq!(small.text(), "four");
    let short = Counted::of(b"....");
    upper_ansi(short.at(), Counted::of(b"config").at());
    assert_eq!(short.bytes(), b"CONF");
} }
"##;
