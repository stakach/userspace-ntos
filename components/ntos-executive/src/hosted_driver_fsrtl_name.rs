//! File names for file system drivers: search expressions, legal characters, paths, and which
//! error codes a driver may let through.

use super::*;
use nt_fsrtl::file_name::{self, Allowed};
use nt_fsrtl::name_expression;
use nt_ntdll_layout::UnicodeString;
use nt_status::NtStatus;

/// `ANSI_STRING`.
#[repr(C)]
struct AnsiString {
    length: u16,
    maximum_length: u16,
    buffer: *const u8,
}

unsafe fn units<'a>(string: *const UnicodeString) -> &'a [u16] {
    let string = string.read_unaligned();
    if string.buffer == 0 { return &[]; }
    core::slice::from_raw_parts(string.buffer as *const u16, usize::from(string.length) / 2)
}

/// The upper case of a character, by the file system's own table when it passes one.
fn upcase(table: *const u16) -> impl Fn(u16) -> u16 {
    move |unit| {
        if table.is_null() {
            crate::ntoskrnl_shared::s_rtl_upcase_unicode_char(unit)
        } else {
            // The table covers every character.
            unsafe { *table.add(usize::from(unit)) }
        }
    }
}

unsafe extern "win64" fn has_wildcards(name: *const UnicodeString) -> u8 {
    u8::from(name_expression::has_wildcards(units(name)))
}

/// `BOOLEAN FsRtlIsNameInExpression(PUNICODE_STRING, PUNICODE_STRING, BOOLEAN, PWCH)`. The
/// expression is in upper case already when case does not matter.
unsafe extern "win64" fn is_name_in_expression(
    expression: *const UnicodeString,
    name: *const UnicodeString,
    ignore_case: u8,
    table: *const u16,
) -> u8 {
    let (expression, name) = (units(expression), units(name));
    let upcase = upcase(table);
    u8::from(name_expression::is_name_in_expression(expression, name, |pattern, unit| {
        pattern == unit || ignore_case != 0 && pattern == upcase(unit)
    }))
}

unsafe extern "win64" fn are_names_equal(
    left: *const UnicodeString,
    right: *const UnicodeString,
    ignore_case: u8,
    table: *const u16,
) -> u8 {
    let (left, right) = (units(left), units(right));
    let upcase = upcase(table);
    u8::from(left.len() == right.len() && left.iter().zip(right).all(|(left, right)| {
        left == right || ignore_case != 0 && upcase(*left) == upcase(*right)
    }))
}

/// `VOID FsRtlDissectName(UNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING)`. The first string is
/// passed by value, which for this size means by address.
unsafe extern "win64" fn dissect_name(
    path: *const UnicodeString,
    first: *mut UnicodeString,
    remaining: *mut UnicodeString,
) {
    // The caller may pass an output that is the input.
    let path = units(path);
    let (first_part, rest) = file_name::dissect(path);
    let string = |part: core::ops::Range<usize>| {
        let mut string = UnicodeString::default();
        string.length = (part.len() * 2) as u16;
        string.maximum_length = string.length;
        string.buffer = path[part].as_ptr() as u64;
        string
    };
    first.write_unaligned(if path.is_empty() { UnicodeString::default() } else { string(first_part) });
    remaining.write_unaligned(rest.map_or_else(UnicodeString::default, string));
}

unsafe fn bytes<'a>(string: *const AnsiString) -> &'a [u8] {
    let string = string.read_unaligned();
    if string.buffer.is_null() { return &[]; }
    core::slice::from_raw_parts(string.buffer, usize::from(string.length))
}

/// `BOOLEAN FsRtlIsDbcsInExpression(PANSI_STRING Expression, PANSI_STRING Name)`. The caller put
/// both in upper case. The system's OEM code pages have no double-byte characters.
unsafe extern "win64" fn is_oem_name_in_expression(
    expression: *const AnsiString,
    name: *const AnsiString,
) -> u8 {
    let same = |expected, byte| expected == byte;
    u8::from(name_expression::is_name_in_expression(bytes(expression), bytes(name), same))
}

/// `BOOLEAN FsRtlIsFatDbcsLegal(ANSI_STRING, BOOLEAN, BOOLEAN, BOOLEAN)`. The system's OEM code
/// pages have no double-byte characters.
unsafe extern "win64" fn is_fat_name(
    name: *const AnsiString,
    wildcards: u8,
    path: u8,
    leading_backslash: u8,
) -> u8 {
    if name.read_unaligned().buffer.is_null() { return 0; }
    let name = bytes(name);
    let allowed = Allowed {
        wildcards: wildcards != 0,
        path: path != 0,
        leading_backslash: leading_backslash != 0,
    };
    u8::from(file_name::is_fat_name(name, allowed, |_| false))
}

/// `BOOLEAN FsRtlIsNtstatusExpected(NTSTATUS)`: false for the faults of a defective driver, which
/// no file system may handle as an error of its request.
extern "win64" fn is_status_expected(status: i32) -> u8 {
    const DEFECTS: [NtStatus; 4] = [
        NtStatus::DATATYPE_MISALIGNMENT,
        NtStatus::ACCESS_VIOLATION,
        NtStatus::ILLEGAL_INSTRUCTION,
        NtStatus::INSTRUCTION_MISALIGNMENT,
    ];
    u8::from(DEFECTS.iter().all(|defect| defect.raw() != status))
}

extern "win64" fn normalize_status(status: i32, otherwise: i32) -> i32 {
    if is_status_expected(status) != 0 { status } else { otherwise }
}

/// `BOOLEAN FsRtlIsTotalDeviceFailure(NTSTATUS)`: false when the device lost only this block.
extern "win64" fn is_total_device_failure(status: i32) -> u8 {
    u8::from(NtStatus(status).is_total_device_failure())
}

/// `FsRtlLegalAnsiCharacterArray` is a pointer to the table.
pub(super) fn legal_characters() -> u64 {
    file_name::LEGAL_ANSI.as_ptr() as u64
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 9] = [
        ("FsRtlDoesNameContainWildCards", has_wildcards as *const () as u64),
        ("FsRtlIsNameInExpression", is_name_in_expression as *const () as u64),
        ("FsRtlIsDbcsInExpression", is_oem_name_in_expression as *const () as u64),
        ("FsRtlAreNamesEqual", are_names_equal as *const () as u64),
        ("FsRtlDissectName", dissect_name as *const () as u64),
        ("FsRtlIsFatDbcsLegal", is_fat_name as *const () as u64),
        ("FsRtlIsNtstatusExpected", is_status_expected as *const () as u64),
        ("FsRtlNormalizeNtstatus", normalize_status as *const () as u64),
        ("FsRtlIsTotalDeviceFailure", is_total_device_failure as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
