//! Start-context and dynamic unwind-table exports.

use core::{ffi::c_void, ptr};

use crate::process_lock::dynamic_function_tables;

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_NO_MEMORY: u32 = 0xc000_0017;
const STATUS_BAD_INITIAL_STACK: u32 = 0xc000_0009;

/// Construct the start register state specified by the ReactOS AMD64 contract.
///
/// # Safety
/// `context` names a writable 0x4d0-byte AMD64 CONTEXT.
#[export_name = "RtlInitializeContext"]
pub unsafe extern "system" fn rtl_initialize_context(
    _process_handle: *mut c_void,
    context: *mut c_void,
    start_parameter: *mut c_void,
    start_address: *mut c_void,
    stack_base: *mut c_void,
) {
    if stack_base as usize & 15 != 0 {
        unsafe { crate::exports::rtl_raise_status(STATUS_BAD_INITIAL_STACK) };
        return;
    }
    unsafe {
        nt_ntdll::rtl::start_context::initialize(
            context.cast(),
            start_parameter as u64,
            start_address as u64,
            stack_base as u64,
        );
    }
}

/// Register a growable unwind table and return its process-local opaque handle.
///
/// # Safety
/// The caller owns `functions` for every subsequently published row.
#[export_name = "RtlAddGrowableFunctionTable"]
pub unsafe extern "system" fn rtl_add_growable_function_table(
    table: *mut *mut c_void,
    functions: *mut c_void,
    count: u32,
    maximum_count: u32,
    base: usize,
    end: usize,
) -> u32 {
    if table.is_null()
        || count > maximum_count
        || base >= end
        || (maximum_count != 0 && functions.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(handle) = (unsafe {
        dynamic_function_tables().add_growable(
            functions.cast(),
            count,
            maximum_count,
            base as u64,
            end as u64,
        )
    }) else {
        return STATUS_NO_MEMORY;
    };
    unsafe { ptr::write(table, handle) };
    STATUS_SUCCESS
}

#[export_name = "RtlGrowFunctionTable"]
pub extern "system" fn rtl_grow_function_table(table: *mut c_void, count: u32) {
    dynamic_function_tables().grow(table, count);
}

#[export_name = "RtlDeleteGrowableFunctionTable"]
pub extern "system" fn rtl_delete_growable_function_table(table: *mut c_void) {
    dynamic_function_tables().delete_growable(table);
}

#[used]
pub static CONTEXT_FUNCTION_EXPORT_ANCHOR_FN: unsafe extern "C" fn() =
    context_function_export_anchor;

pub unsafe extern "C" fn context_function_export_anchor() {
    core::hint::black_box(rtl_initialize_context as *const () as usize);
    core::hint::black_box(rtl_add_growable_function_table as *const () as usize);
    core::hint::black_box(rtl_grow_function_table as *const () as usize);
    core::hint::black_box(rtl_delete_growable_function_table as *const () as usize);
}
