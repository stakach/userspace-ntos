//! The C runtime's ASCII character classes and `atoi`.
//!
//! `ntdll.dll` and `ntoskrnl.exe` both export these, so both take them from here.

#![no_std]
#![forbid(unsafe_code)]

pub fn ascii_is_ascii(c: i32) -> bool {
    (0..=0x7F).contains(&c)
}

pub fn ascii_to_ascii(c: i32) -> i32 {
    c & 0x7F
}

pub fn ascii_tolower(c: i32) -> i32 {
    if ascii_is_upper(c) {
        c + 0x20
    } else {
        c
    }
}

pub fn ascii_toupper(c: i32) -> i32 {
    if ascii_is_lower(c) {
        c - 0x20
    } else {
        c
    }
}

pub fn ascii_is_alpha(c: i32) -> bool {
    ascii_is_upper(c) || ascii_is_lower(c)
}

pub fn ascii_is_digit(c: i32) -> bool {
    (b'0' as i32..=b'9' as i32).contains(&c)
}

pub fn ascii_is_alnum(c: i32) -> bool {
    ascii_is_alpha(c) || ascii_is_digit(c)
}

pub fn ascii_is_cntrl(c: i32) -> bool {
    (0..=0x1F).contains(&c) || c == 0x7F
}

pub fn ascii_is_graph(c: i32) -> bool {
    (0x21..=0x7E).contains(&c)
}

pub fn ascii_is_print(c: i32) -> bool {
    (0x20..=0x7E).contains(&c)
}

pub fn ascii_is_punct(c: i32) -> bool {
    ascii_is_graph(c) && !ascii_is_alnum(c)
}

pub fn ascii_is_space(c: i32) -> bool {
    matches!(c, 0x09..=0x0D | 0x20)
}

pub fn ascii_is_upper(c: i32) -> bool {
    (b'A' as i32..=b'Z' as i32).contains(&c)
}

pub fn ascii_is_lower(c: i32) -> bool {
    (b'a' as i32..=b'z' as i32).contains(&c)
}

pub fn ascii_is_xdigit(c: i32) -> bool {
    ascii_is_digit(c)
        || (b'A' as i32..=b'F' as i32).contains(&c)
        || (b'a' as i32..=b'f' as i32).contains(&c)
}

pub fn ascii_is_csymf(c: i32) -> bool {
    ascii_is_alpha(c) || c == b'_' as i32
}

pub fn ascii_is_csym(c: i32) -> bool {
    ascii_is_csymf(c) || ascii_is_digit(c)
}

/// `atoi`: skip white space, take one sign, then decimal digits up to the first other character
/// (the terminating NUL included). Only the low 32 bits of the value are kept. Nothing past that first
/// other character is taken from `text`.
pub fn atoi(text: impl IntoIterator<Item = u8>) -> i32 {
    let mut text = text
        .into_iter()
        .skip_while(|&byte| ascii_is_space(i32::from(byte)))
        .peekable();
    let negative = match text.peek() {
        Some(&sign @ (b'-' | b'+')) => {
            text.next();
            sign == b'-'
        }
        _ => false,
    };
    let mut value = 0i32;
    while let Some(digit) = text.next_if(u8::is_ascii_digit) {
        value = value
            .wrapping_mul(10)
            .wrapping_add(i32::from(digit - b'0'));
    }
    if negative { value.wrapping_neg() } else { value }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atoi_reads_one_signed_number_and_stops() {
        for (text, value) in [
            (&b"0"[..], 0),
            (b" \t\r\n42", 42),
            (b"-17x9", -17),
            (b"+5", 5),
            (b"+-5", 0),
            (b"- 5", 0),
            (b"", 0),
            (b"abc", 0),
            (b"12\x0034", 12),
            // Wine ntdll's `str2long` rows.
            (b"2147483648", i32::MIN),
            (b"4294967294", -2),
            (b"4294967295", -1),
            (b"4294967296", 0),
            (b"9999999999", 1410065407),
            (b"-2147483649", i32::MAX),
            (b"-4294967295", 1),
        ] {
            assert_eq!(atoi(text.iter().copied()), value, "{text:?}");
        }
    }

    #[test]
    fn atoi_reads_nothing_after_the_character_that_ends_the_number() {
        let mut taken = 0;
        let text = b"12\0unmapped";
        atoi(text.iter().map(|&byte| {
            taken += 1;
            byte
        }));
        assert_eq!(taken, 3);
    }

    #[test]
    fn classes_cover_only_ascii() {
        assert!(ascii_is_xdigit(i32::from(b'f')) && ascii_is_xdigit(i32::from(b'9')));
        assert!(!ascii_is_xdigit(i32::from(b'g')) && !ascii_is_xdigit(-1));
        assert!(ascii_is_space(0x0B) && !ascii_is_space(0xA0) && !ascii_is_space(0));
        assert!(ascii_is_lower(i32::from(b'z')) && !ascii_is_lower(0xE9));
    }
}
