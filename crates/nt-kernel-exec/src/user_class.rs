//! Layout helpers for USER32 window-class registration.

pub const WNDCLASSEXW_SIZE: usize = 0x50;
pub const CLASS_ATOM_NAME_CAP: usize = 255;

/// Fields that ReactOS validates before registering any window class. Its invalid-parameter
/// path can still call UserRegisterClass with an empty captured name, so reject these at the
/// cross-VSpace boundary before the provider sees them.
pub fn valid_register_class_header(raw: &[u8]) -> bool {
    if raw.len() < WNDCLASSEXW_SIZE {
        return false;
    }
    let u32_at = |offset: usize| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
    let i32_at = |offset: usize| i32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
    let u64_at = |offset: usize| u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
    u32_at(0) as usize == WNDCLASSEXW_SIZE
        && i32_at(0x10) >= 0
        && i32_at(0x14) >= 0
        && u64_at(0x18) != 0
}

/// A zero-length class or version name must carry a real integer atom. A zero-length menu
/// name may also be absent; nonzero counted strings are validated during capture.
pub fn valid_register_class_name(length: u64, buffer: u64) -> bool {
    length != 0 || (1..=u16::MAX as u64).contains(&buffer)
}

pub fn valid_register_class_menu_name(length: u64, buffer: u64) -> bool {
    length != 0 || buffer <= u16::MAX as u64
}

pub fn register_class_tail_addresses(sp: u64) -> Option<[u64; 3]> {
    if sp == 0 {
        return None;
    }
    Some([
        sp.checked_add(0x28)?,
        sp.checked_add(0x30)?,
        sp.checked_add(0x38)?,
    ])
}
pub const SCROLLBAR_CLASS_NAME: [u16; 9] = [
    b'S' as u16,
    b'c' as u16,
    b'r' as u16,
    b'o' as u16,
    b'l' as u16,
    b'l' as u16,
    b'B' as u16,
    b'a' as u16,
    b'r' as u16,
];

pub fn is_scrollbar_class_name(units: &[u16]) -> bool {
    units == SCROLLBAR_CLASS_NAME
}

pub fn integer_atom_name(atom: u16, out: &mut [u16]) -> Option<usize> {
    if atom >= 0xC000 {
        return None;
    }
    let mut digits = [0u16; 5];
    let mut n = atom as u32;
    let mut digit_count = 0usize;
    if n == 0 {
        digits[0] = b'0' as u16;
        digit_count = 1;
    } else {
        while n > 0 {
            digits[digit_count] = (b'0' + (n % 10) as u8) as u16;
            n /= 10;
            digit_count += 1;
        }
    }
    let len = 1 + digit_count;
    if out.len() < len {
        return None;
    }
    out[0] = b'#' as u16;
    for index in 0..digit_count {
        out[1 + index] = digits[digit_count - 1 - index];
    }
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_class_headers_before_win32k_dispatch() {
        let mut valid = wnd_class();
        assert!(valid_register_class_header(&valid));
        for size in [0, 0x48, 0x4f, 0x51, u32::MAX] {
            valid[..4].copy_from_slice(&size.to_le_bytes());
            assert!(!valid_register_class_header(&valid), "cbSize={size:#x}");
        }
        assert!(!valid_register_class_header(&wnd_class()[..3]));
        valid = wnd_class();
        valid[0x10..0x14].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(!valid_register_class_header(&valid));
        valid = wnd_class();
        valid[0x14..0x18].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(!valid_register_class_header(&valid));
        valid = wnd_class();
        valid[0x18..0x20].fill(0);
        assert!(!valid_register_class_header(&valid));
    }

    #[test]
    fn rejects_zero_length_nonatom_class_names_and_invalid_menu_names() {
        assert!(valid_register_class_name(2, 0x1_0000));
        assert!(valid_register_class_name(0, 1));
        assert!(valid_register_class_name(0, 0xffff));
        assert!(!valid_register_class_name(0, 0));
        assert!(!valid_register_class_name(0, 0x1_0000));
        assert!(valid_register_class_menu_name(0, 0));
        assert!(valid_register_class_menu_name(0, 0xffff));
        assert!(!valid_register_class_menu_name(0, 0x1_0000));
    }

    #[test]
    fn register_class_tail_requires_a_nonwrapping_stack_pointer() {
        assert_eq!(
            register_class_tail_addresses(0x1000),
            Some([0x1028, 0x1030, 0x1038])
        );
        assert_eq!(register_class_tail_addresses(0), None);
        assert_eq!(register_class_tail_addresses(u64::MAX - 0x30), None);
    }

    fn wnd_class() -> [u8; WNDCLASSEXW_SIZE] {
        let mut raw = [0u8; WNDCLASSEXW_SIZE];
        raw[0..4].copy_from_slice(&(WNDCLASSEXW_SIZE as u32).to_le_bytes());
        raw[4..8].copy_from_slice(&0x4008u32.to_le_bytes());
        raw[8..16].copy_from_slice(&0x8012_3456u64.to_le_bytes());
        raw[0x14..0x18].copy_from_slice(&0x30i32.to_le_bytes());
        raw[0x18..0x20].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        raw[0x28..0x30].copy_from_slice(&0x0002_0044u64.to_le_bytes());
        raw
    }

    #[test]
    fn integer_atom_name_uses_makeintatom_decimal_form() {
        let mut out = [0u16; 8];
        let len = integer_atom_name(0x8002, &mut out).unwrap();
        let expected: alloc::vec::Vec<u16> = "#32770".encode_utf16().collect();
        assert_eq!(&out[..len], &expected[..]);
        assert_eq!(integer_atom_name(0xc000, &mut out), None);
        assert_eq!(integer_atom_name(42, &mut [0u16; 2]), None);
    }

    #[test]
    fn scrollbar_class_name_matches_reactos_system_class() {
        assert!(is_scrollbar_class_name(&SCROLLBAR_CLASS_NAME));
        assert!(!is_scrollbar_class_name(&[
            b's' as u16,
            b'c' as u16,
            b'r' as u16,
            b'o' as u16,
            b'l' as u16,
            b'l' as u16,
            b'B' as u16,
            b'a' as u16,
            b'r' as u16,
        ]));
        assert!(!is_scrollbar_class_name(&SCROLLBAR_CLASS_NAME[..8]));
    }
}
