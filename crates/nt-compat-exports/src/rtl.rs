//! Real, host-tested implementations of the `Rtl*` string primitives that
//! `win32k.sys` imports. These are pure (no subsystem dependency) so they can be
//! provided directly by the export surface and unit-tested on the host. Phase 2's
//! win32k component binds these to the corresponding IAT slots.
//!
//! The Windows `UNICODE_STRING`/`ANSI_STRING` are counted (not NUL-terminated):
//! `length` and `maximum_length` are **byte** counts. We model them with borrowed
//! slices; the trampoline layer marshals the real structs.

use alloc::vec::Vec;

pub mod guid;
pub mod classpnp;

mod ntstatus_to_dos_error_map;

use ntstatus_to_dos_error_map::*;

pub const ERROR_MR_MID_NOT_FOUND: u32 = 317;

/// Kernel version exported to NT 5.2 drivers and user-mode compatibility code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub platform_id: u32,
}

pub const NT_VERSION: NtVersion = NtVersion {
    major: 5,
    minor: 2,
    build: 3790,
    platform_id: 2,
};

/// `RtlAreAllAccessesGranted`: every desired access bit must be present in the granted mask.
pub const fn are_all_accesses_granted(granted: u32, desired: u32) -> bool {
    desired & !granted == 0
}

fn nt_status_table_entry(status: u32) -> Option<u32> {
    let (start, table): (u32, &[u32]) = match status {
        0x0000_0102..=0x0000_0121 => (0x0000_0102, &TABLE_00000102),
        0x4000_0002..=0x4000_0025 => (0x4000_0002, &TABLE_40000002),
        0x4000_0370 => (0x4000_0370, &TABLE_40000370),
        0x4002_0056 => (0x4002_0056, &TABLE_40020056),
        0x4002_00AF => (0x4002_00AF, &TABLE_400200AF),
        0x8000_0001..=0x8000_0027 => (0x8000_0001, &TABLE_80000001),
        0x8000_0288..=0x8000_0289 => (0x8000_0288, &TABLE_80000288),
        0x8009_0300..=0x8009_0347 => (0x8009_0300, &TABLE_80090300),
        0x8009_2010..=0x8009_2013 => (0x8009_2010, &TABLE_80092010),
        0x8009_6004 => (0x8009_6004, &TABLE_80096004),
        0x8013_0001..=0x8013_0005 => (0x8013_0001, &TABLE_80130001),
        0xC000_0001..=0xC000_019B => (0xC000_0001, &TABLE_C0000001),
        0xC000_0202..=0xC000_038D => (0xC000_0202, &TABLE_C0000202),
        0xC002_0001..=0xC002_0063 => (0xC002_0001, &TABLE_C0020001),
        0xC003_0001..=0xC003_000C => (0xC003_0001, &TABLE_C0030001),
        0xC003_0059..=0xC003_0061 => (0xC003_0059, &TABLE_C0030059),
        0xC00A_0001..=0xC00A_0036 => (0xC00A_0001, &TABLE_C00A0001),
        0xC013_0001..=0xC013_0016 => (0xC013_0001, &TABLE_C0130001),
        0xC015_0001..=0xC015_0027 => (0xC015_0001, &TABLE_C0150001),
        _ => return None,
    };
    Some(table[(status - start) as usize])
}

/// Convert an `NTSTATUS` to its Win32 error using the complete ReactOS/NT range table.
pub fn nt_status_to_dos_error(mut status: u32) -> u32 {
    if status == 0 || status & 0x2000_0000 != 0 {
        return status;
    }
    if status & 0xF000_0000 == 0xD000_0000 {
        status &= !0x1000_0000;
    }
    match nt_status_table_entry(status) {
        Some(0) => return ERROR_MR_MID_NOT_FOUND,
        Some(error) => return error,
        None => {}
    }
    if matches!(status >> 16, 0xC001 | 0x8007) {
        return status & 0xFFFF;
    }
    ERROR_MR_MID_NOT_FOUND
}

/// A counted UTF-16 string (Windows `UNICODE_STRING`), byte lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnicodeString {
    /// Backing UTF-16 code units (up to `maximum_length / 2`).
    pub buffer: Vec<u16>,
    /// Used length in **bytes** (`buffer.len() * 2` for a full buffer).
    pub length: u16,
    /// Capacity in **bytes**.
    pub maximum_length: u16,
}

impl UnicodeString {
    /// `RtlInitUnicodeString`: initialise a counted string from a UTF-16 slice.
    /// `length` = `maximum_length` = the slice's byte length (a read-only view).
    pub fn init(src: &[u16]) -> Self {
        let bytes = (src.len() * 2) as u16;
        UnicodeString {
            buffer: src.to_vec(),
            length: bytes,
            maximum_length: bytes,
        }
    }

    /// `RtlCreateUnicodeString`: allocate a NUL-terminated copy. `maximum_length`
    /// includes room for the trailing NUL.
    pub fn create(src: &[u16]) -> Self {
        let mut buf = src.to_vec();
        buf.push(0);
        UnicodeString {
            length: (src.len() * 2) as u16,
            maximum_length: (buf.len() * 2) as u16,
            buffer: buf,
        }
    }

    /// `RtlFreeUnicodeString`: release the buffer, zeroing the descriptor.
    pub fn free(&mut self) {
        self.buffer.clear();
        self.length = 0;
        self.maximum_length = 0;
    }

    /// The number of used code units (`length` is a byte count).
    pub fn units(&self) -> usize {
        (self.length as usize) / 2
    }

    /// The used code units (excludes any spare capacity / NUL).
    pub fn as_units(&self) -> &[u16] {
        &self.buffer[..self.units().min(self.buffer.len())]
    }

    /// `RtlCopyUnicodeString`: copy `src` into `self`, truncating to
    /// `maximum_length` and terminating when a UTF-16 unit remains.
    /// Returns the number of code units copied.
    pub fn copy_from(&mut self, src: &UnicodeString) -> usize {
        let cap = (self.maximum_length as usize) / 2;
        let n = src.units().min(cap);
        self.buffer.truncate(0);
        self.buffer.extend_from_slice(&src.as_units()[..n]);
        if n < cap {
            self.buffer.push(0);
        }
        self.length = (n * 2) as u16;
        n
    }

    /// `RtlAppendUnicodeToString`: append UTF-16 units, failing (returns `false`)
    /// if they would exceed `maximum_length`.
    pub fn append_units(&mut self, extra: &[u16]) -> bool {
        let cap = (self.maximum_length as usize) / 2;
        if self.units() + extra.len() > cap {
            return false;
        }
        // Keep only the used prefix, then append.
        self.buffer.truncate(self.units());
        self.buffer.extend_from_slice(extra);
        self.length = (self.buffer.len() * 2) as u16;
        true
    }
}

/// Copy an x64 `UNICODE_STRING` into its caller-owned destination buffer.
///
/// Lengths are byte counts. Copy only complete UTF-16 units and terminate when a
/// complete unit remains in the destination's capacity. A null source or an
/// inconsistent source descriptor clears only the destination Length.
///
/// # Safety
/// Each non-null descriptor must be a readable 16-byte native descriptor, and the
/// destination's Length field must be writable. For consistent descriptors the
/// non-null buffers must be readable for the source Length and writable for the
/// destination MaximumLength, respectively.
pub unsafe fn copy_unicode_string_native(destination: *mut u8, source: *const u8) {
    if destination.is_null() {
        return;
    }

    // SAFETY: the descriptors and buffer extents are supplied by the native caller.
    // Check the lengths and null pointers before accessing either buffer.
    unsafe {
        let destination_length = destination.cast::<u16>();
        let destination_capacity =
            core::ptr::read_unaligned(destination.add(2).cast::<u16>()) & !1;
        let destination_buffer =
            core::ptr::read_unaligned(destination.add(8).cast::<u64>()) as *mut u8;
        if source.is_null() || destination_buffer.is_null() || destination_capacity == 0 {
            core::ptr::write_unaligned(destination_length, 0);
            return;
        }

        let source_length = core::ptr::read_unaligned(source.cast::<u16>());
        let source_capacity = core::ptr::read_unaligned(source.add(2).cast::<u16>());
        let source_buffer =
            core::ptr::read_unaligned(source.add(8).cast::<u64>()) as *const u8;
        if source_length > source_capacity || (source_length != 0 && source_buffer.is_null()) {
            core::ptr::write_unaligned(destination_length, 0);
            return;
        }

        let copied = (source_length & !1).min(destination_capacity);
        if copied != 0 {
            core::ptr::copy(source_buffer, destination_buffer, usize::from(copied));
        }
        if copied < destination_capacity {
            core::ptr::write_unaligned(destination_buffer.add(usize::from(copied)).cast::<u16>(), 0);
        }
        core::ptr::write_unaligned(destination_length, copied);
    }
}

/// `RtlCompareUnicodeString`: lexical comparison (`Less`/`Equal`/`Greater`).
/// `case_insensitive` upper-cases ASCII before comparing.
pub fn compare_unicode(a: &[u16], b: &[u16], case_insensitive: bool) -> core::cmp::Ordering {
    let up = |c: u16| -> u16 {
        if case_insensitive {
            upcase_char(c)
        } else {
            c
        }
    };
    let mut ia = a.iter().copied().map(up);
    let mut ib = b.iter().copied().map(up);
    loop {
        match (ia.next(), ib.next()) {
            (Some(x), Some(y)) => match x.cmp(&y) {
                core::cmp::Ordering::Equal => continue,
                ord => return ord,
            },
            (Some(_), None) => return core::cmp::Ordering::Greater,
            (None, Some(_)) => return core::cmp::Ordering::Less,
            (None, None) => return core::cmp::Ordering::Equal,
        }
    }
}

/// `RtlEqualUnicodeString`: equality (a thin wrapper over [`compare_unicode`]).
pub fn equal_unicode(a: &[u16], b: &[u16], case_insensitive: bool) -> bool {
    compare_unicode(a, b, case_insensitive) == core::cmp::Ordering::Equal
}

/// `RtlPrefixUnicodeString`: compare a counted UTF-16 prefix, including embedded NUL units.
pub fn prefix_unicode(prefix: &[u16], string: &[u16], case_insensitive: bool) -> bool {
    prefix.len() <= string.len()
        && equal_unicode(prefix, &string[..prefix.len()], case_insensitive)
}

/// `RtlUpcaseUnicodeChar`: upper-case a single code unit. Covers ASCII a-z and
/// Latin-1 supplement à-þ (the ranges win32k needs for class-name folding);
/// other code units pass through unchanged.
pub fn upcase_char(c: u16) -> u16 {
    match c {
        0x61..=0x7A => c - 0x20,              // a-z
        0xE0..=0xFE if c != 0xF7 => c - 0x20, // à-þ (excl. ÷)
        _ => c,
    }
}

/// `RtlAnsiCharToUnicodeChar`: widen one ANSI (code page 1252 ASCII subset) byte.
pub fn ansi_char_to_unicode(c: u8) -> u16 {
    c as u16
}

/// `RtlCompareMemory`: number of leading bytes that are equal.
pub fn compare_memory(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// CRT `memcmp`: difference of the first unequal byte in two equal-length slices.
pub fn compare_bytes_lexicographic(a: &[u8], b: &[u8]) -> i32 {
    for (&left, &right) in a.iter().zip(b.iter()) {
        if left != right {
            return left as i32 - right as i32;
        }
    }
    0
}

/// `_stricmp`: compare two complete narrow strings with ASCII case folding.
///
/// The return value is the difference between the first distinct folded bytes. A missing byte is
/// treated as the terminating NUL, matching the NT CRT contract without allocating folded copies.
pub fn compare_ascii_case_insensitive(a: &[u8], b: &[u8]) -> i32 {
    let mut index = 0usize;
    loop {
        let left = a.get(index).copied().unwrap_or(0).to_ascii_lowercase();
        let right = b.get(index).copied().unwrap_or(0).to_ascii_lowercase();
        if left != right || left == 0 {
            return left as i32 - right as i32;
        }
        index += 1;
    }
}

/// `_wcsnicmp`: compare at most `count` UTF-16 code units with the kernel CRT's ASCII folding.
///
/// Missing units are treated as terminating NULs so host tests can use ordinary slices. The
/// comparison stops at the first shared NUL and returns the difference between the first distinct
/// folded units, matching the ReactOS/NT kernel implementation without locale state.
pub fn compare_utf16_case_insensitive_n(a: &[u16], b: &[u16], count: usize) -> i32 {
    for index in 0..count {
        let left = fold_ascii_utf16(a.get(index).copied().unwrap_or(0));
        let right = fold_ascii_utf16(b.get(index).copied().unwrap_or(0));
        if left != right {
            return left as i32 - right as i32;
        }
        if left == 0 {
            break;
        }
    }
    0
}

fn fold_ascii_utf16(unit: u16) -> u16 {
    match unit {
        0x41..=0x5a => unit + 0x20,
        _ => unit,
    }
}

/// `wcschr`: locate one UTF-16 code unit in a string that excludes its trailing NUL.
pub fn find_utf16_unit(string: &[u16], unit: u16) -> Option<usize> {
    string.iter().position(|candidate| *candidate == unit)
}

/// `RtlInitAnsiString`: byte length of a NUL-terminated ANSI string (the counted
/// `ANSI_STRING.Length`, excluding the terminator).
pub fn init_ansi_len(bytes_until_nul: &[u8]) -> u16 {
    bytes_until_nul
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(bytes_until_nul.len()) as u16
}

/// `RtlIntegerToUnicodeString`: format an unsigned integer in `base`
/// (2/8/10/16) into UTF-16 units. Returns `None` for an unsupported base.
pub fn integer_to_unicode(value: u32, base: u32) -> Option<Vec<u16>> {
    let mut buffer = [0u16; 32];
    let length = integer_to_unicode_into(value, base, &mut buffer)?;
    Some(buffer[..length].to_vec())
}

/// Allocation-free `RtlIntegerToUnicodeString` formatting for kernel import trampolines.
///
/// Returns the number of UTF-16 units written into `buffer`, or `None` for an unsupported base.
pub fn integer_to_unicode_into(value: u32, base: u32, buffer: &mut [u16; 32]) -> Option<usize> {
    if !matches!(base, 2 | 8 | 10 | 16) {
        return None;
    }
    let mut length = 0usize;
    let mut v = value;
    loop {
        let d = (v % base) as u8;
        let ch = if d < 10 { b'0' + d } else { b'A' + (d - 10) };
        buffer[length] = ch as u16;
        length += 1;
        v /= base;
        if v == 0 {
            break;
        }
    }
    buffer[..length].reverse();
    Some(length)
}

/// `RtlUnicodeStringToInteger`: parse a counted UTF-16 integer in `base`.
///
/// Base zero recognizes the native lowercase `0b`, `0o`, and `0x` prefixes. Arithmetic wraps as a
/// Windows `ULONG`; a valid base with no leading digits produces zero. `None` only denotes an
/// unsupported explicit base.
pub fn unicode_string_to_integer(s: &[u16], base: u32) -> Option<u32> {
    parse_integer(s.len(), |i| s[i], base)
}

/// The single-byte `RtlCharToInteger` grammar. The caller owns NUL termination;
/// this slice contains exactly the bytes before that terminator.
pub fn char_to_integer(s: &[u8], base: u32) -> Option<u32> {
    parse_integer(s.len(), |i| u16::from(s[i]), base)
}

fn parse_integer(len: usize, at: impl Fn(usize) -> u16, mut base: u32) -> Option<u32> {
    let mut i = 0;
    while i < len && at(i) <= b' ' as u16 {
        i += 1;
    }
    let negative = if i < len && at(i) == b'+' as u16 {
        i += 1;
        false
    } else if i < len && at(i) == b'-' as u16 {
        i += 1;
        true
    } else {
        false
    };
    if base == 0 {
        base = 10;
        if i + 1 < len && at(i) == b'0' as u16 {
            base = match at(i + 1) {
                c if c == b'b' as u16 => 2,
                c if c == b'o' as u16 => 8,
                c if c == b'x' as u16 => 16,
                _ => 10,
            };
            if base != 10 {
                i += 2;
            }
        }
    } else if !matches!(base, 2 | 8 | 10 | 16) {
        return None;
    }
    let mut acc: u32 = 0;
    while i < len {
        let c = at(i);
        let d = match c {
            0x30..=0x39 => (c - 0x30) as u32,
            0x41..=0x5a => (c - 0x41 + 10) as u32,
            0x61..=0x7a => (c - 0x61 + 10) as u32,
            _ => break,
        };
        if d >= base {
            break;
        }
        acc = acc.wrapping_mul(base).wrapping_add(d);
        i += 1;
    }
    if negative {
        Some(0u32.wrapping_sub(acc))
    } else {
        Some(acc)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn u(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn char_integer_matches_native_unsigned_semantics() {
        assert_eq!(char_to_integer(b"  -0x10tail", 0), Some(0xffff_fff0));
        assert_eq!(char_to_integer(b"+11", 10), Some(11));
        assert_eq!(char_to_integer(b"0b101", 0), Some(5));
        assert_eq!(char_to_integer(b"FFFFFFFFF", 16), Some(u32::MAX));
        assert_eq!(char_to_integer(b"anything", 10), Some(0));
        assert_eq!(char_to_integer(b"12", 3), None);
    }

    #[test]
    fn init_and_copy() {
        let src = UnicodeString::init(&u("Window"));
        assert_eq!(src.length, 12);
        assert_eq!(src.maximum_length, 12);
        assert_eq!(src.as_units(), &u("Window")[..]);

        let mut dst = UnicodeString {
            buffer: Vec::new(),
            length: 0,
            maximum_length: 20,
        };
        assert_eq!(dst.copy_from(&src), 6);
        assert_eq!(dst.as_units(), &u("Window")[..]);
    }

    #[test]
    fn copy_truncates_to_maximum_length() {
        let src = UnicodeString::init(&u("LongClassName"));
        let mut dst = UnicodeString {
            buffer: Vec::new(),
            length: 0,
            maximum_length: 8, // 4 code units
        };
        assert_eq!(dst.copy_from(&src), 4);
        assert_eq!(dst.as_units(), &u("Long")[..]);
    }

    #[test]
    fn copy_terminates_when_destination_has_spare_utf16_unit() {
        let src = UnicodeString::init(&u("Font"));
        let mut dst = UnicodeString {
            buffer: alloc::vec![0xaaaa; 8],
            length: 0,
            maximum_length: 16,
        };
        assert_eq!(dst.copy_from(&src), 4);
        assert_eq!(dst.length, 8);
        assert_eq!(dst.buffer[4], 0);
    }

    #[test]
    fn create_is_nul_terminated() {
        let s = UnicodeString::create(&u("Btn"));
        assert_eq!(s.length, 6);
        assert_eq!(s.maximum_length, 8); // 3 units + NUL
        assert_eq!(*s.buffer.last().unwrap(), 0);
        assert_eq!(s.as_units(), &u("Btn")[..]);
    }

    #[test]
    fn append_respects_capacity() {
        let mut s = UnicodeString {
            buffer: u("Foo"),
            length: 6,
            maximum_length: 12, // 6 units
        };
        assert!(s.append_units(&u("Bar")));
        assert_eq!(s.as_units(), &u("FooBar")[..]);
        // Now full — a further append fails and leaves the string intact.
        assert!(!s.append_units(&u("X")));
        assert_eq!(s.as_units(), &u("FooBar")[..]);
    }

    #[test]
    fn free_zeroes() {
        let mut s = UnicodeString::create(&u("x"));
        s.free();
        assert_eq!(s.length, 0);
        assert_eq!(s.maximum_length, 0);
        assert!(s.buffer.is_empty());
    }

    #[test]
    fn compare_case_sensitivity() {
        assert_eq!(
            compare_unicode(&u("abc"), &u("abc"), false),
            core::cmp::Ordering::Equal
        );
        assert_ne!(
            compare_unicode(&u("abc"), &u("ABC"), false),
            core::cmp::Ordering::Equal
        );
        assert!(equal_unicode(&u("Button"), &u("BUTTON"), true));
        assert!(!equal_unicode(&u("Button"), &u("BUTTONX"), true));
        // Prefix orders before the longer string.
        assert_eq!(
            compare_unicode(&u("ab"), &u("abc"), false),
            core::cmp::Ordering::Less
        );
    }

    #[test]
    fn upcase() {
        assert_eq!(upcase_char(b'a' as u16), b'A' as u16);
        assert_eq!(upcase_char(b'Z' as u16), b'Z' as u16);
        assert_eq!(upcase_char(0xE9), 0xC9); // é -> É
        assert_eq!(upcase_char(0xF7), 0xF7); // ÷ unchanged
        assert_eq!(upcase_char(b'5' as u16), b'5' as u16);
    }

    #[test]
    fn compare_memory_prefix() {
        assert_eq!(compare_memory(b"hello", b"help"), 3);
        assert_eq!(compare_memory(b"abc", b"abc"), 3);
        assert_eq!(compare_memory(b"", b"x"), 0);
    }

    #[test]
    fn memcmp_uses_unsigned_byte_order_and_not_matching_prefix_length() {
        assert_eq!(compare_bytes_lexicographic(b"abc", b"abc"), 0);
        assert_eq!(compare_bytes_lexicographic(b"abc", b"abd"), -1);
        assert_eq!(compare_bytes_lexicographic(&[0xff], &[0x01]), 254);
    }

    #[test]
    fn kernel_crt_string_primitives_match_nt_contract() {
        assert_eq!(compare_ascii_case_insensitive(b"AcPi", b"aCpI"), 0);
        assert!(compare_ascii_case_insensitive(b"Alpha", b"Alpine") < 0);
        assert_eq!(compare_ascii_case_insensitive(b"a", b"ab"), -(b'b' as i32));
        assert_eq!(compare_ascii_case_insensitive(&[0xff], &[0xfe]), 1);

        let path = u("System32\\drivers");
        assert_eq!(find_utf16_unit(&path, b'\\' as u16), Some(8));
        assert_eq!(find_utf16_unit(&path, b'%' as u16), None);

        assert_eq!(
            compare_utf16_case_insensitive_n(&u("Mailslot"), &u("MAIL"), 4),
            0
        );
        assert!(compare_utf16_case_insensitive_n(&u("Mailslot"), &u("Mailstop"), 8) < 0);
        assert_eq!(compare_utf16_case_insensitive_n(&u("a"), &u("ab"), 1), 0);
        assert_eq!(
            compare_utf16_case_insensitive_n(&[b'a' as u16, 0, b'x' as u16], &u("A"), 3),
            0
        );
        assert_eq!(compare_utf16_case_insensitive_n(&u("a"), &u("z"), 0), 0);
    }

    #[test]
    fn kernel_version_and_access_mask_contracts_match_nt52() {
        assert_eq!(NT_VERSION.major, 5);
        assert_eq!(NT_VERSION.minor, 2);
        assert_eq!(NT_VERSION.build, 3790);
        assert_eq!(NT_VERSION.platform_id, 2);

        assert!(are_all_accesses_granted(0, 0));
        assert!(are_all_accesses_granted(0x001f_0003, 0x0002));
        assert!(!are_all_accesses_granted(0x0001, 0x0003));
    }

    #[test]
    fn ntstatus_mapping_covers_tables_aliases_and_unmapped_values() {
        assert_eq!(nt_status_to_dos_error(0), 0);
        assert_eq!(nt_status_to_dos_error(0x0000_0102), 1460);
        assert_eq!(nt_status_to_dos_error(0xC000_0022), 5);
        assert_eq!(nt_status_to_dos_error(0xD000_0022), 5);
        assert_eq!(nt_status_to_dos_error(0xC001_1234), 0x1234);
        assert_eq!(nt_status_to_dos_error(0x8007_0057), 0x57);
        assert_eq!(nt_status_to_dos_error(0xDEAD_BEEF), ERROR_MR_MID_NOT_FOUND);
    }

    #[test]
    fn ansi_len() {
        assert_eq!(init_ansi_len(b"BUTTON\0extra"), 6);
        assert_eq!(init_ansi_len(b"nonul"), 5);
    }

    #[test]
    fn integer_roundtrip() {
        assert_eq!(integer_to_unicode(0, 10).unwrap(), u("0"));
        assert_eq!(integer_to_unicode(255, 16).unwrap(), u("FF"));
        assert_eq!(integer_to_unicode(10, 2).unwrap(), u("1010"));
        assert_eq!(integer_to_unicode(64, 8).unwrap(), u("100"));
        assert!(integer_to_unicode(1, 7).is_none());

        let mut buffer = [0u16; 32];
        let length = integer_to_unicode_into(0x1234_abcd, 16, &mut buffer).unwrap();
        assert_eq!(&buffer[..length], &u("1234ABCD"));

        assert_eq!(unicode_string_to_integer(&u("255"), 10), Some(255));
        assert_eq!(unicode_string_to_integer(&u("0xFF"), 0), Some(255));
        assert_eq!(unicode_string_to_integer(&u("  42"), 10), Some(42));
        assert_eq!(unicode_string_to_integer(&u("1010"), 2), Some(10));
        assert_eq!(
            unicode_string_to_integer(&u("-0o10"), 0),
            Some(u32::MAX - 7)
        );
        assert_eq!(unicode_string_to_integer(&u("0b1010"), 0), Some(10));
        assert_eq!(unicode_string_to_integer(&u("notanumber"), 10), Some(0));
        assert_eq!(unicode_string_to_integer(&u("1"), 3), None);
    }
}
