//! Counted strings for hosted drivers: comparisons and upper and lower case. Names on a disk stand
//! at any address, so characters are read and written unaligned.

use super::*;

/// A character of a `UNICODE_STRING` or an `ANSI_STRING`.
trait Character: Copy + Eq {
    fn upcase(self) -> Self;
    fn value(self) -> i32;
}

impl Character for u16 {
    fn upcase(self) -> Self {
        nt_compat_exports::rtl::upcase_char(self)
    }
    fn value(self) -> i32 {
        i32::from(self)
    }
}

impl Character for u8 {
    /// From 0xA0 on, the ANSI code page is the start of Unicode.
    fn upcase(self) -> Self {
        nt_compat_exports::rtl::upcase_char(u16::from(self)) as u8
    }
    fn value(self) -> i32 {
        i32::from(self)
    }
}

/// The characters of a counted string. One without a buffer or a descriptor is empty.
#[derive(Clone, Copy)]
struct Characters<C> {
    first: *const C,
    count: usize,
}

impl<C: Character> Characters<C> {
    unsafe fn of(string: u64) -> Self {
        // The two descriptors have the same layout.
        let (length, _, buffer) = unicode_string_triplet(string).unwrap_or((0, 0, 0));
        let count = if buffer == 0 { 0 } else { usize::from(length) / core::mem::size_of::<C>() };
        Self { first: buffer as *const C, count }
    }

    unsafe fn at(self, index: usize) -> C {
        read_unaligned(self.first.add(index))
    }

    /// The difference at the first characters that differ within the first `count`.
    unsafe fn difference(self, other: Self, count: usize, ignore_case: bool) -> i32 {
        for index in 0..count {
            let (mut left, mut right) = (self.at(index), other.at(index));
            if ignore_case { (left, right) = (left.upcase(), right.upcase()); }
            if left != right { return left.value() - right.value(); }
        }
        0
    }
}

unsafe fn compare<C: Character>(left: u64, right: u64, ignore_case: u8) -> i32 {
    let (left, right) = (Characters::<C>::of(left), Characters::of(right));
    match left.difference(right, left.count.min(right.count), ignore_case != 0) {
        0 => left.count as i32 - right.count as i32,
        difference => difference,
    }
}

/// `LONG RtlCompareUnicodeString(PCUNICODE_STRING, PCUNICODE_STRING, BOOLEAN CaseInsensitive)`.
unsafe extern "win64" fn compare_unicode(left: u64, right: u64, ignore_case: u8) -> i32 {
    compare::<u16>(left, right, ignore_case)
}

/// `LONG RtlCompareString(const STRING *, const STRING *, BOOLEAN)`.
unsafe extern "win64" fn compare_ansi(left: u64, right: u64, ignore_case: u8) -> i32 {
    compare::<u8>(left, right, ignore_case)
}

unsafe extern "win64" fn equal_unicode(left: u64, right: u64, ignore_case: u8) -> u8 {
    u8::from(compare::<u16>(left, right, ignore_case) == 0)
}

unsafe extern "win64" fn equal_ansi(left: u64, right: u64, ignore_case: u8) -> u8 {
    u8::from(compare::<u8>(left, right, ignore_case) == 0)
}

/// `BOOLEAN RtlPrefixUnicodeString(PCUNICODE_STRING Prefix, PCUNICODE_STRING, BOOLEAN)`.
unsafe extern "win64" fn is_prefix(prefix: u64, string: u64, ignore_case: u8) -> u8 {
    let (prefix, string) = (Characters::<u16>::of(prefix), Characters::of(string));
    u8::from(prefix.count <= string.count
        && prefix.difference(string, prefix.count, ignore_case != 0) == 0)
}

/// Write `source`, changed by `change`, to `destination`. Both may be the same string.
unsafe fn change_case(
    destination: u64, source: u64, allocate: bool, change: impl Fn(u16) -> u16,
) -> i32 {
    if destination == 0 || source == 0 { return STATUS_INVALID_PARAMETER; }
    let source = Characters::<u16>::of(source);
    let length = (source.count * 2) as u16;
    let (_, mut maximum, mut buffer) = unicode_string_triplet(destination).unwrap_or((0, 0, 0));
    if allocate {
        maximum = length.max(2);
        buffer = pool_alloc(u64::from(maximum));
        if buffer == 0 { return STATUS_INSUFFICIENT_RESOURCES; }
        write_unaligned((destination + UNICODE_STRING_MAXIMUM_LENGTH_OFFSET) as *mut u16, maximum);
        write_unaligned((destination + UNICODE_STRING_BUFFER_OFFSET) as *mut u64, buffer);
    } else if length > maximum {
        return STATUS_BUFFER_OVERFLOW as i32;
    }
    for index in 0..source.count {
        write_unaligned((buffer as *mut u16).add(index), change(source.at(index)));
    }
    write_unaligned((destination + UNICODE_STRING_LENGTH_OFFSET) as *mut u16, length);
    STATUS_SUCCESS
}

/// `NTSTATUS RtlUpcaseUnicodeString(PUNICODE_STRING, PCUNICODE_STRING, BOOLEAN Allocate)`.
unsafe extern "win64" fn upcase_unicode(destination: u64, source: u64, allocate: u8) -> i32 {
    change_case(destination, source, allocate != 0, Character::upcase)
}

/// `NTSTATUS RtlDowncaseUnicodeString(PUNICODE_STRING, PCUNICODE_STRING, BOOLEAN Allocate)`.
unsafe extern "win64" fn downcase_unicode(destination: u64, source: u64, allocate: u8) -> i32 {
    change_case(destination, source, allocate != 0, |unit| s_rtl_downcase_unicode_char(unit))
}

/// `VOID RtlUpperString(PSTRING Destination, const STRING *Source)`: as much as fits.
unsafe extern "win64" fn upper_ansi(destination: u64, source: u64) {
    let source = Characters::<u8>::of(source);
    let Some((_, maximum, buffer)) = unicode_string_triplet(destination) else { return; };
    let count = source.count.min(usize::from(maximum));
    for index in 0..count {
        write_unaligned((buffer as *mut u8).add(index), source.at(index).upcase());
    }
    write_unaligned((destination + UNICODE_STRING_LENGTH_OFFSET) as *mut u16, count as u16);
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("RtlCompareUnicodeString", compare_unicode as *const () as usize as u64);
    reg.bind("RtlEqualUnicodeString", equal_unicode as *const () as usize as u64);
    reg.bind("RtlPrefixUnicodeString", is_prefix as *const () as usize as u64);
    reg.bind("RtlUpcaseUnicodeString", upcase_unicode as *const () as usize as u64);
    reg.bind("RtlDowncaseUnicodeString", downcase_unicode as *const () as usize as u64);
    reg.bind("RtlCompareString", compare_ansi as *const () as usize as u64);
    reg.bind("RtlEqualString", equal_ansi as *const () as usize as u64);
    reg.bind("RtlUpperString", upper_ansi as *const () as usize as u64);
}
