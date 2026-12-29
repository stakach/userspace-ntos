//! Splay trees and `RTL_GENERIC_TABLE` for hosted drivers. The logic is in `nt_rtl`.

use core::ffi::c_void;
use nt_compat_exports::DriverExportRegistry;
use nt_rtl::generic_table::{self, AllocateRoutine, CompareRoutine, FreeRoutine, RtlGenericTable};
use nt_rtl::splay::{self, SplayLinks};

extern "win64" fn rtl_initialize_generic_table(
    table: *mut RtlGenericTable,
    compare: Option<CompareRoutine>,
    allocate: Option<AllocateRoutine>,
    free: Option<FreeRoutine>,
    context: *mut c_void,
) {
    unsafe { generic_table::initialize_generic_table(table, compare, allocate, free, context) }
}

extern "win64" fn rtl_insert_element_generic_table(
    table: *mut RtlGenericTable,
    buffer: *mut c_void,
    size: u32,
    new_element: *mut u8,
) -> *mut c_void {
    unsafe { generic_table::insert_element_generic_table(table, buffer, size, new_element) }
}

extern "win64" fn rtl_lookup_element_generic_table(
    table: *mut RtlGenericTable,
    buffer: *mut c_void,
) -> *mut c_void {
    unsafe { generic_table::lookup_element_generic_table(table, buffer) }
}

extern "win64" fn rtl_delete_element_generic_table(
    table: *mut RtlGenericTable,
    buffer: *mut c_void,
) -> u8 {
    unsafe { generic_table::delete_element_generic_table(table, buffer) as u8 }
}

extern "win64" fn rtl_enumerate_generic_table_without_splaying(
    table: *mut RtlGenericTable,
    restart_key: *mut *mut c_void,
) -> *mut c_void {
    unsafe { generic_table::enumerate_generic_table_without_splaying(table, restart_key) }
}

extern "win64" fn rtl_splay(links: *mut SplayLinks) -> *mut SplayLinks {
    unsafe { splay::splay(links) }
}

extern "win64" fn rtl_delete(links: *mut SplayLinks) -> *mut SplayLinks {
    unsafe { splay::delete(links) }
}

pub(crate) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("RtlInitializeGenericTable", rtl_initialize_generic_table as *const () as usize as u64);
    reg.bind("RtlInsertElementGenericTable", rtl_insert_element_generic_table as *const () as usize as u64);
    reg.bind("RtlLookupElementGenericTable", rtl_lookup_element_generic_table as *const () as usize as u64);
    reg.bind("RtlDeleteElementGenericTable", rtl_delete_element_generic_table as *const () as usize as u64);
    reg.bind("RtlEnumerateGenericTableWithoutSplaying", rtl_enumerate_generic_table_without_splaying as *const () as usize as u64);
    reg.bind("RtlSplay", rtl_splay as *const () as usize as u64);
    reg.bind("RtlDelete", rtl_delete as *const () as usize as u64);
}
