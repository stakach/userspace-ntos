//! `CONTEXT_EX` exports over the published `XSTATE_CONFIGURATION`.

use core::{ffi::c_void, ptr};

use nt_ntdll::rtl::extended_context::{self as context, ContextEx, XstateConfiguration};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

fn configuration() -> &'static XstateConfiguration {
    const ADDRESS: usize = 0x7ffe_0000 + nt_ntdll_layout::kuser::XSTATE_ENABLED_FEATURES;
    // SAFETY: every process maps KUSER_SHARED_DATA at this fixed address.
    unsafe { &*(ADDRESS as *const XstateConfiguration) }
}

fn status(result: Result<(), u32>) -> u32 {
    result.err().unwrap_or(STATUS_SUCCESS)
}

/// # Safety
/// `length` is writable.
#[export_name = "RtlGetExtendedContextLength2"]
pub unsafe extern "system" fn rtl_get_extended_context_length2(
    flags: u32,
    length: *mut u32,
    compaction_mask: u64,
) -> u32 {
    let required = context::extended_context_length(flags, compaction_mask, configuration());
    status(required.map(|required| unsafe { ptr::write_unaligned(length, required) }))
}

/// # Safety
/// `length` is writable.
#[export_name = "RtlGetExtendedContextLength"]
pub unsafe extern "system" fn rtl_get_extended_context_length(flags: u32, length: *mut u32) -> u32 {
    unsafe { rtl_get_extended_context_length2(flags, length, u64::MAX) }
}

/// # Safety
/// `buffer` holds the bytes `RtlGetExtendedContextLength2` reports; `record` is writable.
#[export_name = "RtlInitializeExtendedContext2"]
pub unsafe extern "system" fn rtl_initialize_extended_context2(
    buffer: *mut c_void,
    flags: u32,
    record: *mut *mut ContextEx,
    compaction_mask: u64,
) -> u32 {
    let laid_out = unsafe {
        context::initialize_extended_context(
            buffer.cast(),
            flags,
            compaction_mask,
            configuration(),
        )
    };
    status(laid_out.map(|laid_out| unsafe { ptr::write_unaligned(record, laid_out) }))
}

/// # Safety
/// As [`rtl_initialize_extended_context2`].
#[export_name = "RtlInitializeExtendedContext"]
pub unsafe extern "system" fn rtl_initialize_extended_context(
    buffer: *mut c_void,
    flags: u32,
    record: *mut *mut ContextEx,
) -> u32 {
    unsafe { rtl_initialize_extended_context2(buffer, flags, record, u64::MAX) }
}

/// # Safety
/// `record` is a valid `CONTEXT_EX`; `length` is null or writable.
#[export_name = "RtlLocateLegacyContext"]
pub unsafe extern "system" fn rtl_locate_legacy_context(
    record: *const ContextEx,
    length: *mut u32,
) -> *mut c_void {
    let (context, held) = unsafe { context::legacy_context(record) };
    if !length.is_null() {
        unsafe { ptr::write_unaligned(length, held) };
    }
    context.cast()
}

/// # Safety
/// `record` is a valid `CONTEXT_EX`.
#[export_name = "RtlGetExtendedFeaturesMask"]
pub unsafe extern "system" fn rtl_get_extended_features_mask(record: *const ContextEx) -> u64 {
    unsafe { context::extended_features_mask(record) }
}

/// # Safety
/// `record` is a valid `CONTEXT_EX` with a writable extended area.
#[export_name = "RtlSetExtendedFeaturesMask"]
pub unsafe extern "system" fn rtl_set_extended_features_mask(record: *mut ContextEx, mask: u64) {
    unsafe { context::set_extended_features_mask(record, mask, configuration()) }
}

/// Only the published configuration describes a context this process can hold.
///
/// # Safety
/// `record` is a valid `CONTEXT_EX`; `length` is null or writable.
#[export_name = "RtlLocateExtendedFeature2"]
pub unsafe extern "system" fn rtl_locate_extended_feature2(
    record: *const ContextEx,
    id: u32,
    described_by: *const XstateConfiguration,
    length: *mut u32,
) -> *mut c_void {
    if !ptr::eq(described_by, configuration()) {
        return ptr::null_mut();
    }
    let located = unsafe { context::locate_extended_feature(record, id, configuration()) };
    let Some((size, address)) = located else {
        return ptr::null_mut();
    };
    if !length.is_null() {
        unsafe { ptr::write_unaligned(length, size) };
    }
    address.cast()
}

/// # Safety
/// As [`rtl_locate_extended_feature2`].
#[export_name = "RtlLocateExtendedFeature"]
pub unsafe extern "system" fn rtl_locate_extended_feature(
    record: *const ContextEx,
    id: u32,
    length: *mut u32,
) -> *mut c_void {
    unsafe { rtl_locate_extended_feature2(record, id, configuration(), length) }
}

/// # Safety
/// Both contexts are valid and the destination is writable.
#[export_name = "RtlCopyContext"]
pub unsafe extern "system" fn rtl_copy_context(
    destination: *mut c_void,
    flags: u32,
    source: *const c_void,
) -> u32 {
    if destination.is_null() || source.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    status(unsafe {
        context::copy_context(destination.cast(), flags, source.cast(), configuration())
    })
}

/// # Safety
/// Both records are valid and the destination is writable.
#[export_name = "RtlCopyExtendedContext"]
pub unsafe extern "system" fn rtl_copy_extended_context(
    destination: *mut ContextEx,
    flags: u32,
    source: *const ContextEx,
) -> u32 {
    if destination.is_null() || source.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    status(unsafe { context::copy_extended_context(destination, flags, source, configuration()) })
}

#[used]
pub static EXTENDED_CONTEXT_EXPORT_ANCHOR_FN: unsafe extern "C" fn() =
    extended_context_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// This routine is only stored in a `#[used]` static.
pub unsafe extern "C" fn extended_context_export_anchor() {
    core::hint::black_box(rtl_get_extended_context_length2 as *const () as usize);
    core::hint::black_box(rtl_get_extended_context_length as *const () as usize);
    core::hint::black_box(rtl_initialize_extended_context2 as *const () as usize);
    core::hint::black_box(rtl_initialize_extended_context as *const () as usize);
    core::hint::black_box(rtl_locate_legacy_context as *const () as usize);
    core::hint::black_box(rtl_get_extended_features_mask as *const () as usize);
    core::hint::black_box(rtl_set_extended_features_mask as *const () as usize);
    core::hint::black_box(rtl_locate_extended_feature2 as *const () as usize);
    core::hint::black_box(rtl_locate_extended_feature as *const () as usize);
    core::hint::black_box(rtl_copy_context as *const () as usize);
    core::hint::black_box(rtl_copy_extended_context as *const () as usize);
}
