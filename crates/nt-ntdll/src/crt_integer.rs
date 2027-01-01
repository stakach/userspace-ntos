//! Integer conversion exports from ntdll's CRT: the `_*toa_s` / `_*tow_s` family and the `strtol`
//! family of parsers.
//!
//! The secure renderers return the exact units an export stores at the caller's `str[0..]`, so the
//! DLL layer only validates its pointer and copies. Narrow and wide exports share the same ASCII
//! digits.

use alloc::vec::Vec;

/// CRT `EINVAL`.
pub const EINVAL: i32 = 22;
/// CRT `ERANGE`.
pub const ERANGE: i32 = 34;

/// The result of a secure integer conversion into a caller buffer of `size` units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureIntegerText {
    /// The CRT error number returned by the export (`0` on success).
    pub errno: i32,
    /// The units written from `str[0]`; empty when the destination is left untouched.
    pub units: Vec<u8>,
}

/// `_itoa_s` / `_ltoa_s` (`long` is 32 bits on Win64). Only radix 10 is signed.
pub fn itoa_s(value: i32, size: usize, radix: i32) -> SecureIntegerText {
    if value < 0 && radix == 10 {
        secure_text(value.unsigned_abs() as u64, true, size, radix)
    } else {
        secure_text(value as u32 as u64, false, size, radix)
    }
}

/// `_ultoa_s`.
pub fn ultoa_s(value: u32, size: usize, radix: i32) -> SecureIntegerText {
    secure_text(value as u64, false, size, radix)
}

/// `_i64toa_s`. Only radix 10 is signed.
pub fn i64toa_s(value: i64, size: usize, radix: i32) -> SecureIntegerText {
    if value < 0 && radix == 10 {
        secure_text(value.unsigned_abs(), true, size, radix)
    } else {
        secure_text(value as u64, false, size, radix)
    }
}

/// `_ui64toa_s`.
pub fn ui64toa_s(value: u64, size: usize, radix: i32) -> SecureIntegerText {
    secure_text(value, false, size, radix)
}

/// The native CRT contract shared by every secure conversion: a zero-sized destination is left
/// untouched, an invalid radix clears `str[0]`, and a destination too small for the rendered text
/// receives the least-significant digits in reverse order (after the sign slot) before `str[0]`
/// is cleared. This is the behavior Wine's msvcrt tests pin on Windows and ReactOS' CRT shares.
fn secure_text(magnitude: u64, negative: bool, size: usize, radix: i32) -> SecureIntegerText {
    if size == 0 {
        return SecureIntegerText {
            errno: EINVAL,
            units: Vec::new(),
        };
    }
    if !(2..=36).contains(&radix) {
        return SecureIntegerText {
            errno: EINVAL,
            units: alloc::vec![0],
        };
    }
    let reversed = reversed_digits(magnitude, radix as u64);
    let length = reversed.len() + usize::from(negative) + 1;
    if length > size {
        let mut units = Vec::with_capacity(size);
        if negative {
            units.push(0);
        }
        units.extend_from_slice(&reversed[..size - units.len()]);
        units[0] = 0;
        return SecureIntegerText {
            errno: ERANGE,
            units,
        };
    }
    let mut units = Vec::with_capacity(length);
    if negative {
        units.push(b'-');
    }
    units.extend(reversed.iter().rev());
    units.push(0);
    SecureIntegerText { errno: 0, units }
}

/// Lowercase digits of `value`, least significant first.
fn reversed_digits(mut value: u64, radix: u64) -> Vec<u8> {
    let mut digits = Vec::new();
    loop {
        let digit = (value % radix) as u8;
        digits.push(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
        value /= radix;
        if value == 0 {
            return digits;
        }
    }
}

/// First code points of the Unicode decimal-digit blocks Wine's ntdll folds to `0..=9`, sorted.
const WIDE_ZEROS: [u16; 17] = [
    0x0660, 0x06f0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0c66, 0x0ce6, 0x0d66, 0x0e50, 0x0ed0,
    0x0f20, 0x1040, 0x17e0, 0x1810, 0xff10,
];

/// Wine's `wctoint`: an ASCII alphanumeric or folded Unicode decimal digit value.
fn wide_digit_value(unit: u16) -> Option<u32> {
    match unit {
        0x30..=0x39 => Some(u32::from(unit - 0x30)),
        0x41..=0x5a => Some(u32::from(unit - 0x41) + 10),
        0x61..=0x7a => Some(u32::from(unit - 0x61) + 10),
        _ => WIDE_ZEROS
            .iter()
            .find(|&&zero| (zero..=zero + 9).contains(&unit))
            .map(|&zero| u32::from(unit - zero)),
    }
}

/// An integer read by [`scan_number`].
struct Number {
    negative: bool,
    /// The digits' value, or `u64::MAX` when it is larger.
    magnitude: u64,
    /// `endptr`: past the digits, or the start of the string when there is no digit.
    end: usize,
}

impl Number {
    /// The value in the signed range `-limit - 1..=limit`; what lies outside takes the nearer end.
    fn signed(&self, limit: i64) -> i64 {
        if self.negative {
            (-limit - 1).saturating_add_unsigned((limit as u64 + 1).saturating_sub(self.magnitude))
        } else {
            self.magnitude.min(limit as u64) as i64
        }
    }

    /// The value in the unsigned range `0..=limit`, negated after it was cut to the range.
    fn unsigned(&self, limit: u64) -> u64 {
        let magnitude = self.magnitude.min(limit);
        if self.negative {
            magnitude.wrapping_neg()
        } else {
            magnitude
        }
    }
}

/// The grammar of the whole `strtol` family: white space, one sign, `0x` for base 16 or 0, a
/// leading `0` for octal in base 0, then digits. `None` for an invalid base. `unit` gives the
/// text, and zero from its terminator on.
fn scan_number(
    unit: impl Fn(usize) -> u16,
    is_space: impl Fn(u16) -> bool,
    base: i32,
) -> Option<Number> {
    if base < 0 || base == 1 || base > 36 {
        return None;
    }
    let mut i = 0;
    while is_space(unit(i)) {
        i += 1;
    }
    let negative = unit(i) == u16::from(b'-');
    if negative || unit(i) == u16::from(b'+') {
        i += 1;
    }
    let leading_zero = wide_digit_value(unit(i)) == Some(0);
    let base = match base as u32 {
        0 | 16 if leading_zero && matches!(unit(i + 1), 0x58 | 0x78) => {
            i += 2;
            16
        }
        0 if leading_zero => 8,
        0 => 10,
        base => base,
    };
    let digits = i;
    let mut magnitude = 0u64;
    while let Some(digit) = wide_digit_value(unit(i)).filter(|&digit| digit < base) {
        magnitude = magnitude
            .saturating_mul(u64::from(base))
            .saturating_add(u64::from(digit));
        i += 1;
    }
    Some(Number {
        negative,
        magnitude,
        end: if i == digits { 0 } else { i },
    })
}

fn scan_wide(s: &[u16], base: i32) -> Option<Number> {
    scan_number(
        |i| s.get(i).copied().unwrap_or(0),
        |unit| crate::crt::wide_is_space(u32::from(unit)) != 0,
        base,
    )
}

/// Bytes name only ASCII digits: the wide digit blocks start above 0xff.
fn scan_narrow(s: &[u8], base: i32) -> Option<Number> {
    scan_number(
        |i| s.get(i).copied().map_or(0, u16::from),
        |unit| crate::crt::ascii_is_space(i32::from(unit)),
        base,
    )
}

/// A parsed value and its `endptr` offset; `None` leaves `endptr` untouched.
type Parsed<T> = (T, Option<usize>);

/// Overflow saturates toward the sign. `long` is 32 bits on Win64.
fn long(number: Option<Number>) -> Parsed<i32> {
    number.map_or((0, None), |n| (n.signed(i64::from(i32::MAX)) as i32, Some(n.end)))
}

/// The magnitude saturates before a leading `-` negates it.
fn unsigned_long(number: Option<Number>) -> Parsed<u32> {
    number.map_or((0, None), |n| (n.unsigned(u64::from(u32::MAX)) as u32, Some(n.end)))
}

/// `strtol`.
pub fn strtol(s: &[u8], base: i32) -> Parsed<i32> {
    long(scan_narrow(s, base))
}

/// `strtoul`.
pub fn strtoul(s: &[u8], base: i32) -> Parsed<u32> {
    unsigned_long(scan_narrow(s, base))
}

/// `wcstol`.
pub fn wcstol(s: &[u16], base: i32) -> Parsed<i32> {
    long(scan_wide(s, base))
}

/// `wcstoul`.
pub fn wcstoul(s: &[u16], base: i32) -> Parsed<u32> {
    unsigned_long(scan_wide(s, base))
}

/// `_wcstoi64`.
pub fn wcstoi64(s: &[u16], base: i32) -> Parsed<i64> {
    scan_wide(s, base).map_or((0, None), |n| (n.signed(i64::MAX), Some(n.end)))
}

/// `_wcstoui64`.
pub fn wcstoui64(s: &[u16], base: i32) -> Parsed<u64> {
    scan_wide(s, base).map_or((0, None), |n| (n.unsigned(u64::MAX), Some(n.end)))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn ok(text: &str) -> SecureIntegerText {
        let mut units = text.as_bytes().to_vec();
        units.push(0);
        SecureIntegerText { errno: 0, units }
    }

    fn err(errno: i32, units: &[u8]) -> SecureIntegerText {
        SecureIntegerText {
            errno,
            units: units.to_vec(),
        }
    }

    // Wine msvcrt test__itoa_s, verified against native Windows.
    #[test]
    fn itoa_s_matches_native_parameter_and_range_contract() {
        assert_eq!(itoa_s(0, 0, 0), err(EINVAL, b""));
        assert_eq!(itoa_s(0, 33, 0), err(EINVAL, b"\0"));
        assert_eq!(itoa_s(0, 33, 64), err(EINVAL, b"\0"));
        assert_eq!(itoa_s(12345678, 4, 10), err(ERANGE, b"\x00765"));
        assert_eq!(itoa_s(12345678, 8, 10), err(ERANGE, b"\x007654321"));
        // The sign position is skipped before the reversed digits are stored.
        assert_eq!(itoa_s(-12345678, 9, 10), err(ERANGE, b"\x0087654321"));
        assert_eq!(itoa_s(12345678, 9, 10), ok("12345678"));
        assert_eq!(itoa_s(43690, 33, 2), ok("1010101010101010"));
        assert_eq!(itoa_s(1092009, 33, 36), ok("nell"));
        assert_eq!(itoa_s(5704, 33, 18), ok("hag"));
        assert_eq!(itoa_s(-12345678, 33, 10), ok("-12345678"));
        // Only radix 10 is signed; other radixes render the 32-bit pattern.
        assert_eq!(itoa_s(-1, 33, 16), ok("ffffffff"));
        assert_eq!(itoa_s(i32::MIN, 12, 10), ok("-2147483648"));
        assert_eq!(itoa_s(i32::MIN, 11, 10), err(ERANGE, b"\x008463847412"));
    }

    // Wine msvcrt test__ultoa_s, verified against native Windows.
    #[test]
    fn ultoa_s_matches_native_parameter_and_range_contract() {
        assert_eq!(ultoa_s(0, 0, 0), err(EINVAL, b""));
        assert_eq!(ultoa_s(0, 33, 0), err(EINVAL, b"\0"));
        assert_eq!(ultoa_s(0, 33, 64), err(EINVAL, b"\0"));
        assert_eq!(ultoa_s(12345678, 4, 10), err(ERANGE, b"\x00765"));
        assert_eq!(ultoa_s(12345678, 8, 10), err(ERANGE, b"\x007654321"));
        assert_eq!(ultoa_s(12345678, 9, 10), ok("12345678"));
        assert_eq!(ultoa_s(43690, 33, 2), ok("1010101010101010"));
        assert_eq!(ultoa_s(1092009, 33, 36), ok("nell"));
        assert_eq!(ultoa_s(5704, 33, 18), ok("hag"));
        assert_eq!(ultoa_s(u32::MAX, 33, 10), ok("4294967295"));
    }

    #[test]
    fn sixty_four_bit_secure_conversions_share_the_contract() {
        assert_eq!(i64toa_s(0, 0, 10), err(EINVAL, b""));
        assert_eq!(i64toa_s(0, 1, 1), err(EINVAL, b"\0"));
        assert_eq!(i64toa_s(0, 1, 37), err(EINVAL, b"\0"));
        assert_eq!(i64toa_s(0, 1, 10), err(ERANGE, b"\0"));
        assert_eq!(i64toa_s(0, 2, 10), ok("0"));
        assert_eq!(i64toa_s(i64::MIN, 21, 10), ok("-9223372036854775808"));
        assert_eq!(i64toa_s(i64::MIN, 4, 10), err(ERANGE, b"\x00808"));
        assert_eq!(i64toa_s(-1, 17, 16), ok("ffffffffffffffff"));
        assert_eq!(i64toa_s(-255, 33, 16), ok("ffffffffffffff01"));

        assert_eq!(ui64toa_s(0, 0, 2), err(EINVAL, b""));
        assert_eq!(ui64toa_s(1, 8, 0), err(EINVAL, b"\0"));
        assert_eq!(ui64toa_s(u64::MAX, 21, 10), ok("18446744073709551615"));
        assert_eq!(
            ui64toa_s(u64::MAX, 20, 10),
            err(ERANGE, b"\x001615590737044764481")
        );
        let binary = ui64toa_s(u64::MAX, 65, 2);
        assert_eq!(binary.errno, 0);
        assert_eq!(&binary.units[..64], [b'1'; 64].as_slice());
        assert_eq!(binary.units[64], 0);
        assert_eq!(ui64toa_s(35, 2, 36), ok("z"));
    }

    fn w(units: &[u16]) -> Vec<u16> {
        let mut v = units.to_vec();
        v.push(0);
        v
    }

    fn ws(s: &str) -> Vec<u16> {
        w(&s.encode_utf16().collect::<Vec<_>>())
    }

    // Wine msvcrt test__wcstoi64 rows (base 0 unless stated), verified against native Windows.
    #[test]
    fn wcstoi64_and_wcstoui64_match_wine_rows() {
        #[rustfmt::skip]
        let rows: &[(Vec<u16>, i64, u64, i32)] = &[
            (ws("9"), 9, 9, 10),
            (ws(" "), 0, 0, 0),
            (ws("-1234"), -1234, (-1234i64) as u64, 0),
            (ws("\t\n\x0b\x0c\r -123"), -123, (-123i64) as u64, 0),
            (w(&[0x3231]), 0, 0, 0), // PARENTHESIZED IDEOGRAPH STOCK
            (w(&[0x4e00]), 0, 0, 0), // CJK Ideograph, First
            (w(&[0x0bef]), 0, 0, 0), // TAMIL DIGIT NINE
            (w(&[0x0e59]), 9, 9, 0), // THAI DIGIT NINE
            (w(&[0xff19]), 9, 9, 0), // FULLWIDTH DIGIT NINE
            (w(&[0x00b9]), 0, 0, 0), // SUPERSCRIPT ONE
            (w(&[b'-' as u16, 0x0e50, b'x' as u16, 0xff19, b'1' as u16]), -0x91, (-0x91i64) as u64, 0),
            (w(&[b'+' as u16, 0x0e50, 0xff17, b'1' as u16]), 0o71, 0o71, 0),
            (w(&[0xff19, b'f' as u16, 0x0e59, 0xff46]), 0x9f9, 0x9f9, 16),
            (ws("4294967295"), 4294967295, 4294967295, 0),
            (ws("4294967296"), 4294967296, 4294967296, 0),
            (ws("9223372036854775807"), i64::MAX, 9223372036854775807, 0),
            (ws("9223372036854775808"), i64::MAX, 9223372036854775808, 0),
            (ws("18446744073709551615"), i64::MAX, u64::MAX, 0),
            (ws("18446744073709551616"), i64::MAX, u64::MAX, 0),
            (ws("-4294967295"), -4294967295, (-4294967295i64) as u64, 0),
            (ws("-4294967296"), -4294967296, (-4294967296i64) as u64, 0),
            (ws("-9223372036854775807"), -i64::MAX, (-i64::MAX) as u64, 0),
            (ws("-9223372036854775808"), i64::MIN, 9223372036854775808, 0),
            (ws("-18446744073709551615"), i64::MIN, 1, 0),
            (ws("-18446744073709551616"), i64::MIN, 1, 0),
        ];
        for (text, signed, unsigned, base) in rows {
            let (value, end) = wcstoi64(text, *base);
            assert_eq!(value, *signed, "{text:x?}");
            if value == 0 {
                assert_eq!(end, Some(0), "{text:x?}");
            }
            assert_eq!(wcstoui64(text, *base).0, *unsigned, "{text:x?}");
        }
    }

    #[test]
    fn wide_parsers_accept_every_wine_unicode_zero_block() {
        let zeros = [
            0x660, 0x6f0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xc66, 0xce6, 0xd66, 0xe50, 0xed0,
            0xf20, 0x1040, 0x17e0, 0x1810, 0xff10,
        ];
        for zero in zeros {
            assert_eq!(wcstoi64(&w(&[zero + 4, zero, zero + 5]), 0), (405, Some(3)));
            assert_eq!(wcstoi64(&w(&[zero + 4, zero + 10]), 16), (4, Some(1)));
            assert_eq!(
                wcstoui64(&w(&[zero + 4, zero, zero + 5]), 0),
                (405, Some(3))
            );
        }
    }

    #[test]
    fn wide_parsers_report_end_and_reject_invalid_bases() {
        assert_eq!(wcstoi64(&ws("  -0x2a tail"), 0), (-0x2a, Some(7)));
        assert_eq!(
            wcstoui64(&ws("  -0x2a tail"), 0),
            (0u64.wrapping_sub(0x2a), Some(7))
        );
        assert_eq!(wcstoi64(&ws("0x"), 0), (0, Some(0)));
        assert_eq!(wcstoi64(&ws("0"), 0), (0, Some(1)));
        assert_eq!(wcstoi64(&ws("019"), 0), (1, Some(2)));
        assert_eq!(wcstoi64(&ws("zz"), 36), (1295, Some(2)));
        assert_eq!(wcstoi64(&[b'7' as u16], 10), (7, Some(1)));
        for base in [-1, 1, 37] {
            assert_eq!(wcstoi64(&ws("12"), base), (0, None));
            assert_eq!(wcstoui64(&ws("12"), base), (0, None));
        }
        // Whitespace follows this ntdll's `iswspace` table (ReactOS Latin-1 classification):
        // U+00A0 is skipped, U+2002 is not.
        assert_eq!(
            wcstoi64(&w(&[0xa0, b'+' as u16, b'4' as u16]), 0),
            (4, Some(3))
        );
        assert_eq!(wcstoi64(&w(&[0x2002, b'4' as u16]), 0), (0, Some(0)));
    }

    // Wine ntdll `test_wcstol`, verified against native Windows.
    #[test]
    fn wcstol_and_wcstoul_match_wine_rows() {
        #[rustfmt::skip]
        let rows: &[(Vec<u16>, i32, u32, i32)] = &[
            (ws("9"), 9, 9, 10),
            (ws(" "), 0, 0, 0),
            (ws("-1234"), -1234, -1234i32 as u32, 0),
            (ws("\t\n\x0b\x0c\r -123"), -123, -123i32 as u32, 0),
            (ws("\u{a0} +44"), 44, 44, 0),
            (ws("\u{2002}\u{2003} +55"), 0, 0, 0),
            (ws("\u{3000} +66"), 0, 0, 0),
            (w(&[0x3231]), 0, 0, 0),
            (w(&[0x0bef]), 0, 0, 0),
            (w(&[0x0e59]), 9, 9, 0),
            (w(&[0x00b9]), 0, 0, 0),
            (w(&[0x2d, 0x0e50, 0x78, 0xff19, 0x31]), -0x91, -0x91i32 as u32, 0),
            (w(&[0x2b, 0x0e50, 0xff17, 0x31]), 0o71, 0o71, 0),
            (w(&[0xff19, 0x66, 0x0e59, 0xff46]), 0x9f9, 0x9f9, 16),
            (ws("2147483647"), i32::MAX, 2147483647, 0),
            (ws("2147483648"), i32::MAX, 2147483648, 0),
            (ws("4294967295"), i32::MAX, 4294967295, 0),
            (ws("4294967296"), i32::MAX, u32::MAX, 0),
            (ws("9223372036854775807"), i32::MAX, u32::MAX, 0),
            (ws("-2147483647"), -2147483647, -2147483647i32 as u32, 0),
            (ws("-2147483648"), i32::MIN, i32::MIN as u32, 0),
            (ws("-4294967295"), i32::MIN, 1, 0),
            (ws("-4294967296"), i32::MIN, 1, 0),
            (ws("-9223372036854775807"), i32::MIN, 1, 0),
        ];
        for (text, signed, unsigned, base) in rows {
            let (value, end) = wcstol(text, *base);
            assert_eq!(value, *signed, "{text:x?}");
            assert!(value != 0 || end == Some(0), "{text:x?}");
            assert_eq!(wcstoul(text, *base).0, *unsigned, "{text:x?}");
        }
    }

    #[test]
    fn strtol_reads_one_number_and_says_where_it_ends() {
        assert_eq!(strtol(b"80:443\0", 10), (80, Some(2)));
        assert_eq!(strtol(b"abc\0", 10), (0, Some(0)));
        assert_eq!(strtol(b"  -0x1F,\0", 16), (-31, Some(7)));
        assert_eq!(strtoul(b"0X1F\0", 0), (31, Some(4)));
        assert_eq!(strtol(b"010\0", 0), (8, Some(3)));
        assert_eq!(strtoul(b"zz\0", 36), (1295, Some(2)));
        assert_eq!(strtol(b"2147483648\0", 10).0, i32::MAX);
        assert_eq!(strtoul(b"4294967296\0", 10).0, u32::MAX);
        assert_eq!(strtoul(b"-1\0", 10).0, u32::MAX);
        assert_eq!(strtol(b"12\0", 1), (0, None));
        assert_eq!(strtol(b"12\x0034", 10), (12, Some(2)));
        assert_eq!(strtol(b"12", 10), (12, Some(2)));
        // 0xa0 is white space in wide text only.
        assert_eq!(strtol(b"\xa012\0", 10), (0, Some(0)));
    }
}
