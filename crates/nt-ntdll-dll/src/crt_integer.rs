//! Bounded CRT integer conversions (`_*toa_s`, `_*tow_s`) and the UTF-16 `_wcstoi64` /
//! `_wcstoui64` parsers. The host-tested contracts live in `nt_ntdll::crt_integer`.

use nt_ntdll::crt_integer::{self, SecureIntegerText, EINVAL};

/// Store a secure conversion's units from `str[0]`; a null destination is `EINVAL`.
///
/// # Safety
/// `str` is null or writable for the caller-declared `size` units; `text` never holds more.
unsafe fn store<T: From<u8>>(str: *mut T, text: impl FnOnce() -> SecureIntegerText) -> i32 {
    if str.is_null() {
        return EINVAL;
    }
    let text = text();
    for (index, &unit) in text.units.iter().enumerate() {
        // SAFETY: `units` never exceeds the caller's declared size.
        unsafe { str.add(index).write(T::from(unit)) };
    }
    text.errno
}

macro_rules! secure_conversion {
    ($symbol:ident, $name:literal, $value:ty, $unit:ty, $render:path) => {
        #[doc = concat!("`", $name, "(value, str, size, radix) -> errno_t`.")]
        ///
        /// # Safety
        /// `str` is null or writable for `size` units.
        #[export_name = $name]
        pub unsafe extern "C" fn $symbol(
            value: $value,
            str: *mut $unit,
            size: usize,
            radix: i32,
        ) -> i32 {
            // SAFETY: caller contract.
            unsafe { store(str, || $render(value, size, radix)) }
        }
    };
}

// `long` is 32 bits on Win64, so the `l` forms share the `int` contracts.
secure_conversion!(itoa_s, "_itoa_s", i32, u8, crt_integer::itoa_s);
secure_conversion!(ltoa_s, "_ltoa_s", i32, u8, crt_integer::itoa_s);
secure_conversion!(ultoa_s, "_ultoa_s", u32, u8, crt_integer::ultoa_s);
secure_conversion!(i64toa_s, "_i64toa_s", i64, u8, crt_integer::i64toa_s);
secure_conversion!(ui64toa_s, "_ui64toa_s", u64, u8, crt_integer::ui64toa_s);
secure_conversion!(itow_s, "_itow_s", i32, u16, crt_integer::itoa_s);
secure_conversion!(ltow_s, "_ltow_s", i32, u16, crt_integer::itoa_s);
secure_conversion!(ultow_s, "_ultow_s", u32, u16, crt_integer::ultoa_s);
secure_conversion!(i64tow_s, "_i64tow_s", i64, u16, crt_integer::i64toa_s);
secure_conversion!(ui64tow_s, "_ui64tow_s", u64, u16, crt_integer::ui64toa_s);

/// Apply a parser's `endptr` offset; `None` leaves `*endptr` untouched.
///
/// # Safety
/// `endptr` is null or writable; `offset` lies within the parsed string.
pub(crate) unsafe fn store_end<T>(endptr: *mut *mut T, s: *const T, offset: Option<usize>) {
    if let (false, Some(offset)) = (endptr.is_null(), offset) {
        // SAFETY: caller contract.
        unsafe { *endptr = s.add(offset).cast_mut() };
    }
}

/// The UTF-16 units before `s`'s terminator (none for a null pointer).
///
/// # Safety
/// `s` is null or NUL-terminated.
unsafe fn wide_units<'a>(s: *const u16) -> &'a [u16] {
    if s.is_null() {
        return &[];
    }
    // SAFETY: caller contract.
    unsafe { core::slice::from_raw_parts(s, crate::exports::wcslen_raw(s)) }
}

/// `_wcstoi64(const wchar_t* s, wchar_t** endptr, int base) -> __int64`.
///
/// # Safety
/// `s` NUL-terminated; `endptr` null or writable.
#[export_name = "_wcstoi64"]
pub unsafe extern "C" fn wcstoi64(s: *const u16, endptr: *mut *mut u16, base: i32) -> i64 {
    // SAFETY: caller contract.
    let units = unsafe { wide_units(s) };
    let (value, end) = crt_integer::wcstoi64(units, base);
    // SAFETY: `end` indexes `units`.
    unsafe { store_end(endptr, s, end) };
    value
}

/// `_wcstoui64(const wchar_t* s, wchar_t** endptr, int base) -> unsigned __int64`.
///
/// # Safety
/// `s` NUL-terminated; `endptr` null or writable.
#[export_name = "_wcstoui64"]
pub unsafe extern "C" fn wcstoui64(s: *const u16, endptr: *mut *mut u16, base: i32) -> u64 {
    // SAFETY: caller contract.
    let units = unsafe { wide_units(s) };
    let (value, end) = crt_integer::wcstoui64(units, base);
    // SAFETY: `end` indexes `units`.
    unsafe { store_end(endptr, s, end) };
    value
}
