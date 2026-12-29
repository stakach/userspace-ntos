//! Shared, driver-agnostic `ntoskrnl.exe` trampolines.
//!
//! These are the PURE, stateless import trampolines — no per-component arena or
//! per-class behavior — that every hosted `.sys` (FSD/npfs, Subsystem/win32k,
//! KMDF) needs identically. They live here ONCE, in the executive image, and are
//! registered by name into each driver class's [`DriverExportRegistry`]
//! ([`crate::driver_launch`]'s `FSD_EXPORTS`, [`crate::win32k_subsystem`]'s
//! `WIN32K_EXPORTS`). Because they run as executive `.text` mapped into each
//! component's isolated VSpace (RWX-shared code), a single definition resolves to
//! one VA reachable in every component.
//!
//! Only genuinely-pure primitives belong here. Trampolines with per-class state
//! (pool arenas bound to a component-specific VA, DbgPrint→serial forwarding,
//! the subtly-different Rtl string-init semantics on the win32k paint path) stay
//! in their owning module — moving them would change behavior, not share logic.
//! Where a pure primitive has real host-tested crate logic, the trampoline calls
//! it (`nt_compat_exports::rtl`): a trampoline that just calls real crate logic
//! is the convergence target from `feedback_implement_kernel_api_for_real.md`.

/// `void* memcpy(void* dst, const void* src, size_t n)` — byte copy.
/// Volatile byte-at-a-time (never elided/reordered); overlap not handled (use memmove).
pub extern "win64" fn s_memcpy(dst: u64, src: u64, n: u64) -> u64 {
    unsafe {
        let mut i = 0u64;
        while i < n {
            core::ptr::write_volatile(
                (dst + i) as *mut u8,
                core::ptr::read_volatile((src + i) as *const u8),
            );
            i += 1;
        }
    }
    dst
}

/// `void* memmove(void* dst, const void* src, size_t n)` — overlap-safe byte copy.
pub extern "win64" fn s_memmove(dst: u64, src: u64, n: u64) -> u64 {
    unsafe {
        if dst < src || dst >= src + n {
            let mut i = 0u64;
            while i < n {
                core::ptr::write_volatile(
                    (dst + i) as *mut u8,
                    core::ptr::read_volatile((src + i) as *const u8),
                );
                i += 1;
            }
        } else {
            let mut i = n;
            while i > 0 {
                i -= 1;
                core::ptr::write_volatile(
                    (dst + i) as *mut u8,
                    core::ptr::read_volatile((src + i) as *const u8),
                );
            }
        }
    }
    dst
}

/// `void* memset(void* dst, int c, size_t n)` — byte fill.
pub extern "win64" fn s_memset(dst: u64, c: u64, n: u64) -> u64 {
    unsafe {
        let b = c as u8;
        let mut i = 0u64;
        while i < n {
            core::ptr::write_volatile((dst + i) as *mut u8, b);
            i += 1;
        }
    }
    dst
}

/// `SIZE_T RtlCompareMemory(const void*, const void*, SIZE_T)` — count of leading equal bytes.
pub extern "win64" fn s_rtl_compare_memory(a: u64, b: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if a == 0 || b == 0 {
        return 0;
    }
    // Real, host-tested slice logic in nt-compat-exports::rtl.
    unsafe {
        let sa = core::slice::from_raw_parts(a as *const u8, n as usize);
        let sb = core::slice::from_raw_parts(b as *const u8, n as usize);
        nt_compat_exports::rtl::compare_memory(sa, sb) as u64
    }
}

/// `int memcmp(const void*, const void*, size_t)` compares unsigned bytes in order.
pub extern "win64" fn s_memcmp(a: u64, b: u64, n: u64) -> i32 {
    if n == 0 {
        return 0;
    }
    let left = unsafe { core::slice::from_raw_parts(a as *const u8, n as usize) };
    let right = unsafe { core::slice::from_raw_parts(b as *const u8, n as usize) };
    nt_compat_exports::rtl::compare_bytes_lexicographic(left, right)
}

/// Kernel-callable `ZwQuerySystemInformation` for the fixed classes backed by live machine facts.
/// Unsupported classes return the native invalid-class status without fabricated data.
pub extern "win64" fn s_query_system_information(
    class: u32,
    buffer: u64,
    buffer_length: u32,
    return_length: *mut u32,
) -> i32 {
    use nt_syscall::system_information::{
        query_plan, SystemInformationKind, SYSTEM_BASIC_INFORMATION_CLASS,
        SYSTEM_PROCESSOR_INFORMATION_CLASS,
    };

    const STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005u32 as i32;
    const STATUS_DATATYPE_MISALIGNMENT: i32 = 0x8000_0002u32 as i32;
    const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003u32 as i32;

    if !return_length.is_null() {
        if return_length as u64 & 3 != 0 {
            return STATUS_DATATYPE_MISALIGNMENT;
        }
        unsafe { core::ptr::write_unaligned(return_length, 0) };
    }
    if !matches!(
        class,
        SYSTEM_BASIC_INFORMATION_CLASS | SYSTEM_PROCESSOR_INFORMATION_CLASS
    ) {
        return STATUS_INVALID_INFO_CLASS;
    }
    let plan = match query_plan(class, buffer_length as usize) {
        Ok(plan) => plan,
        Err(error) => {
            if !return_length.is_null() {
                unsafe { core::ptr::write_unaligned(return_length, error.return_length) };
            }
            return error.status as i32;
        }
    };
    if buffer == 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    if buffer & 3 != 0 {
        return STATUS_DATATYPE_MISALIGNMENT;
    }
    if !return_length.is_null() {
        unsafe { core::ptr::write_unaligned(return_length, plan.return_length) };
    }

    unsafe {
        match plan.kind {
            SystemInformationKind::Basic => {
                let output = crate::exec_handler::native_basic_system_information().encode();
                core::ptr::copy_nonoverlapping(output.as_ptr(), buffer as *mut u8, plan.copy_length);
            }
            SystemInformationKind::Processor => {
                let output = crate::exec_handler::native_processor_information().encode();
                core::ptr::copy_nonoverlapping(output.as_ptr(), buffer as *mut u8, plan.copy_length);
            }
            _ => return STATUS_INVALID_INFO_CLASS,
        }
    }
    0
}

const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const UNICODE_STRING_LENGTH: u64 = 0;
const UNICODE_STRING_MAXIMUM_LENGTH: u64 = 2;
const UNICODE_STRING_BUFFER: u64 = 8;

/// `NTSTATUS RtlIntegerToUnicodeString(ULONG, ULONG, PUNICODE_STRING)`.
pub extern "win64" fn s_rtl_integer_to_unicode_string(value: u32, base: u32, dst: u64) -> i32 {
    if dst == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let radix = if base == 0 { 10 } else { base };
    let mut units = [0u16; 32];
    let Some(unit_count) =
        nt_compat_exports::rtl::integer_to_unicode_into(value, radix, &mut units)
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let bytes = unit_count * 2;
    unsafe {
        let maximum =
            core::ptr::read_unaligned((dst + UNICODE_STRING_MAXIMUM_LENGTH) as *const u16) as usize;
        let buffer = core::ptr::read_unaligned((dst + UNICODE_STRING_BUFFER) as *const u64);
        if bytes > maximum {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if buffer == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        for (index, unit) in units[..unit_count].iter().copied().enumerate() {
            core::ptr::write_unaligned((buffer + index as u64 * 2) as *mut u16, unit);
        }
        core::ptr::write_unaligned((dst + UNICODE_STRING_LENGTH) as *mut u16, bytes as u16);
        if bytes + 2 <= maximum {
            core::ptr::write_unaligned((buffer + bytes as u64) as *mut u16, 0);
        }
    }
    STATUS_SUCCESS
}

/// `NTSTATUS RtlUnicodeStringToInteger(PCUNICODE_STRING, ULONG, PULONG)`.
pub extern "win64" fn s_rtl_unicode_string_to_integer(src: u64, base: u32, out: u64) -> i32 {
    if src == 0 || out == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        let bytes = core::ptr::read_unaligned((src + UNICODE_STRING_LENGTH) as *const u16) as usize;
        let buffer = core::ptr::read_unaligned((src + UNICODE_STRING_BUFFER) as *const u64);
        if bytes & 1 != 0 || (bytes != 0 && buffer == 0) {
            return STATUS_INVALID_PARAMETER;
        }
        let units = if bytes == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(buffer as *const u16, bytes / 2)
        };
        let Some(value) = nt_compat_exports::rtl::unicode_string_to_integer(units, base) else {
            return STATUS_INVALID_PARAMETER;
        };
        core::ptr::write_unaligned(out as *mut u32, value);
    }
    STATUS_SUCCESS
}

/// `WCHAR RtlUpcaseUnicodeChar(WCHAR)`.
pub extern "win64" fn s_rtl_upcase_unicode_char(unit: u16) -> u16 {
    nt_compat_exports::rtl::upcase_char(unit)
}

/// `WCHAR RtlDowncaseUnicodeChar(WCHAR)`.
pub extern "win64" fn s_rtl_downcase_unicode_char(unit: u16) -> u16 {
    downcase_utf16(unit)
}

/// `BOOLEAN RtlValidSid(PSID)`: revision 1 with at most fifteen sub-authorities.
pub extern "win64" fn s_rtl_valid_sid(sid: *const u8) -> u8 {
    const SID_REVISION: u8 = 1;
    const SID_MAX_SUB_AUTHORITIES: u8 = 15;
    if sid.is_null() {
        return 0;
    }
    let (revision, count) = unsafe { (sid.read() & 0xf, sid.add(1).read()) };
    u8::from(revision == SID_REVISION && count <= SID_MAX_SUB_AUTHORITIES)
}

/// `NTSTATUS RtlInitUnicodeStringEx(PUNICODE_STRING, PCWSTR)`: refuses a source too long to
/// count, and then leaves the string alone.
pub unsafe extern "win64" fn s_rtl_init_unicode_string_ex(string: u64, source: *const u16) -> i32 {
    const STATUS_NAME_TOO_LONG: i32 = 0xC000_0106u32 as i32;
    const MAX_UNITS: usize = 0x7ffe;
    let mut units = 0usize;
    if !source.is_null() {
        while source.add(units).read_unaligned() != 0 {
            units += 1;
            if units > MAX_UNITS {
                return STATUS_NAME_TOO_LONG;
            }
        }
    }
    let length = (units * 2) as u16;
    let maximum = if source.is_null() { 0 } else { length + 2 };
    core::ptr::write_unaligned((string + UNICODE_STRING_LENGTH) as *mut u16, length);
    core::ptr::write_unaligned((string + UNICODE_STRING_LENGTH + 2) as *mut u16, maximum);
    core::ptr::write_unaligned((string + UNICODE_STRING_BUFFER) as *mut u64, source as u64);
    STATUS_SUCCESS
}

/// `VOID RtlTimeToTimeFields(PLARGE_INTEGER, PTIME_FIELDS)`.
pub extern "win64" fn s_rtl_time_to_time_fields(time: *const i64, fields: *mut i16) {
    if time.is_null() || fields.is_null() {
        return;
    }
    let value = unsafe { core::ptr::read_unaligned(time) };
    let fields_value = nt_kernel_exec::rtl_time::time_to_time_fields(value);
    unsafe {
        for (index, value) in [
            fields_value.year,
            fields_value.month,
            fields_value.day,
            fields_value.hour,
            fields_value.minute,
            fields_value.second,
            fields_value.milliseconds,
            fields_value.weekday,
        ]
        .into_iter()
        .enumerate()
        {
            core::ptr::write_unaligned(fields.add(index), value);
        }
    }
}

/// `LARGE_INTEGER KeQueryPerformanceCounter(PLARGE_INTEGER Frequency)`.
pub extern "win64" fn s_ke_query_performance_counter(frequency: *mut u64) -> u64 {
    if !frequency.is_null() {
        unsafe { core::ptr::write_unaligned(frequency, 10_000_000) };
    }
    crate::monotonic_time_100ns()
}

/// `VOID InitializeSListHead(PSLIST_HEADER)`.
pub extern "win64" fn s_initialize_slist_head(head: *mut u8) {
    if !unsafe { nt_kernel_exec::slist::initialize(head) } {
        unsafe { crate::provider_bugcheck::report(0xc4, [0x534c_494e, 0, 0, 0]) }
    }
}

/// `PSLIST_ENTRY ExpInterlockedPushEntrySList(PSLIST_HEADER, PSLIST_ENTRY)`.
pub extern "win64" fn s_exp_interlocked_push_entry_slist(head: *mut u8, entry: u64) -> u64 {
    unsafe { nt_kernel_exec::slist::push(head, entry) }
}

/// `PSLIST_ENTRY ExpInterlockedPopEntrySList(PSLIST_HEADER)`.
pub extern "win64" fn s_exp_interlocked_pop_entry_slist(head: *mut u8) -> u64 {
    unsafe { nt_kernel_exec::slist::pop(head) }
}

/// `PSLIST_ENTRY ExpInterlockedFlushSList(PSLIST_HEADER)`.
pub extern "win64" fn s_exp_interlocked_flush_slist(head: *mut u8) -> u64 {
    unsafe { nt_kernel_exec::slist::flush(head) }
}

/// `USHORT ExQueryDepthSList(PSLIST_HEADER)`.
pub extern "win64" fn s_ex_query_depth_slist(head: *const u8) -> u16 {
    if head.is_null() {
        0
    } else {
        unsafe { nt_kernel_exec::slist::query_depth(head) }
    }
}

/// `size_t wcslen(const wchar_t*)` — NUL-terminated UTF-16 length (bounded).
pub extern "win64" fn s_wcslen(s: u64) -> u64 {
    if s == 0 {
        return 0;
    }
    let mut n = 0u64;
    unsafe {
        while n < 32768 && core::ptr::read_unaligned((s + n * 2) as *const u16) != 0 {
            n += 1;
        }
    }
    n
}

fn bounded_strlen(string: u64) -> usize {
    if string == 0 {
        return 0;
    }
    let mut length = 0usize;
    unsafe {
        while length < 32768
            && core::ptr::read_unaligned((string + length as u64) as *const u8) != 0
        {
            length += 1;
        }
    }
    length
}

/// `_stricmp(const char*, const char*)` — allocation-free ASCII case-insensitive comparison.
pub extern "win64" fn s_stricmp(left: u64, right: u64) -> i32 {
    if left == 0 || right == 0 {
        return i32::from(left != 0) - i32::from(right != 0);
    }
    let left_len = bounded_strlen(left);
    let right_len = bounded_strlen(right);
    unsafe {
        nt_compat_exports::rtl::compare_ascii_case_insensitive(
            core::slice::from_raw_parts(left as *const u8, left_len),
            core::slice::from_raw_parts(right as *const u8, right_len),
        )
    }
}

/// `_strnicmp(const char*, const char*, size_t)`: the same for at most `count` characters.
pub extern "win64" fn s_strnicmp(left: u64, right: u64, count: usize) -> i32 {
    // Neither string has to end within `count`, so nothing after a difference may be read.
    for index in 0..count as u64 {
        let [left, right] = [left, right].map(|text| {
            unsafe { core::ptr::read((text + index) as *const u8) }.to_ascii_lowercase()
        });
        if left != right || left == 0 {
            return i32::from(left) - i32::from(right);
        }
    }
    0
}

/// `wcschr(const wchar_t*, wchar_t)` — return the matching code-unit address, including the
/// terminating NUL when `unit` is zero.
pub extern "win64" fn s_wcschr(string: u64, unit: u16) -> u64 {
    if string == 0 {
        return 0;
    }
    let length = s_wcslen(string) as usize;
    if unit == 0 {
        return string + length as u64 * 2;
    }
    let units = unsafe { core::slice::from_raw_parts(string as *const u16, length) };
    nt_compat_exports::rtl::find_utf16_unit(units, unit)
        .map(|index| string + index as u64 * 2)
        .unwrap_or(0)
}

/// `_wcsnicmp(const wchar_t*, const wchar_t*, size_t)` — allocation-free kernel CRT compare.
pub extern "win64" fn s_wcsnicmp(left: u64, right: u64, count: u64) -> i32 {
    if count == 0 {
        return 0;
    }
    if left == 0 || right == 0 {
        return i32::from(left != 0) - i32::from(right != 0);
    }
    let mut index = 0u64;
    while index < count {
        let left_unit = unsafe { core::ptr::read_unaligned((left + index * 2) as *const u16) };
        let right_unit = unsafe { core::ptr::read_unaligned((right + index * 2) as *const u16) };
        let difference = nt_compat_exports::rtl::compare_utf16_case_insensitive_n(
            &[left_unit],
            &[right_unit],
            1,
        );
        if difference != 0 || left_unit == 0 {
            return difference;
        }
        index += 1;
    }
    0
}

fn downcase_utf16(unit: u16) -> u16 {
    match unit {
        0x0041..=0x005A => unit + 0x20,
        0x00C0..=0x00D6 | 0x00D8..=0x00DE => unit + 0x20,
        _ => unit,
    }
}

/// `_wcsicmp(const wchar_t*, const wchar_t*)` — case-insensitive UTF-16 compare (bounded).
pub extern "win64" fn s_wcsicmp(left: u64, right: u64) -> i32 {
    let mut i = 0u64;
    unsafe {
        while i < 32768 {
            let a = if left == 0 {
                0
            } else {
                core::ptr::read_unaligned((left + i * 2) as *const u16)
            };
            let b = if right == 0 {
                0
            } else {
                core::ptr::read_unaligned((right + i * 2) as *const u16)
            };
            let fa = downcase_utf16(a);
            let fb = downcase_utf16(b);
            if fa != fb || a == 0 || b == 0 {
                return fa as i32 - fb as i32;
            }
            i += 1;
        }
    }
    0
}
