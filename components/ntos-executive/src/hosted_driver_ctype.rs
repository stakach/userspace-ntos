//! `atoi` and the character classes `ntoskrnl.exe` exports to drivers.

pub(super) extern "win64" fn is_lower(character: i32) -> i32 {
    i32::from(nt_ctype::ascii_is_lower(character))
}

pub(super) extern "win64" fn is_space(character: i32) -> i32 {
    i32::from(nt_ctype::ascii_is_space(character))
}

pub(super) extern "win64" fn is_xdigit(character: i32) -> i32 {
    i32::from(nt_ctype::ascii_is_xdigit(character))
}

/// `int atoi(const char *)` on the caller's NUL-terminated string.
pub(super) unsafe extern "win64" fn to_int(text: *const u8) -> i32 {
    // `atoi` takes nothing past the character that ends the number, so no byte after the
    // terminator is read.
    nt_ctype::atoi((0..).map(|index| unsafe { text.add(index).read() }))
}
