//! `DllInitialize` for the DLLs a hosted driver image brings with it.
//!
//! The root records each dependency that exports the routine; the component calls them in load
//! order before `DriverEntry`. A dependency's own `DriverEntry` belongs to its service and is
//! never called here.

use super::*;

/// Dependencies one image may bring, so also the most records.
pub(super) const CAPACITY: u64 = 16;
/// `routine: u64, name_len: u64, name: [u8; HOSTED_DEP_PROVIDER_MAX]`.
const RECORD_BYTES: u64 = 0x10 + HOSTED_DEP_PROVIDER_MAX as u64;
const RECORD_NAME_LEN: u64 = 0x08;
const RECORD_NAME: u64 = 0x10;

pub(super) const ARENA_BYTES: u64 = CAPACITY * RECORD_BYTES;

fn record(shared_va: u64, index: u64) -> u64 {
    shared_va + SH_DLL_INITIALIZE_RECORDS + index * RECORD_BYTES
}

pub(super) unsafe fn clear(shared_va: u64) {
    write_volatile((shared_va + SH_DLL_INITIALIZE_COUNT) as *mut u32, 0);
    write_volatile((shared_va + SH_DLL_INITIALIZE_STATUS) as *mut i32, 0);
}

/// Root side: have the component call `routine` in the image `name`.
pub(super) unsafe fn append(
    shared_va: u64,
    name: &HostedAscii<HOSTED_DEP_PROVIDER_MAX>,
    routine: u64,
) -> Option<()> {
    let count = u64::from(read_volatile(
        (shared_va + SH_DLL_INITIALIZE_COUNT) as *const u32,
    ));
    if count >= CAPACITY {
        return None;
    }
    let record = record(shared_va, count);
    let name = name.as_str().as_bytes();
    write_volatile(record as *mut u64, routine);
    write_volatile((record + RECORD_NAME_LEN) as *mut u64, name.len() as u64);
    for (index, &byte) in name.iter().enumerate() {
        write_volatile((record + RECORD_NAME + index as u64) as *mut u8, byte);
    }
    write_volatile(
        (shared_va + SH_DLL_INITIALIZE_COUNT) as *mut u32,
        count as u32 + 1,
    );
    Some(())
}

/// Component side: call every recorded routine. The first failure stops the load.
pub(super) unsafe fn run(shared_va: u64) -> i32 {
    let count = u64::from(read_volatile(
        (shared_va + SH_DLL_INITIALIZE_COUNT) as *const u32,
    ));
    let mut status = STATUS_SUCCESS;
    for index in 0..count.min(CAPACITY) {
        status = call(record(shared_va, index));
        if status < 0 {
            break;
        }
    }
    write_volatile((shared_va + SH_DLL_INITIALIZE_STATUS) as *mut i32, status);
    status.min(STATUS_SUCCESS)
}

unsafe fn call(record: u64) -> i32 {
    let mut name = [0u8; HOSTED_DEP_PROVIDER_MAX];
    let length = read_volatile((record + RECORD_NAME_LEN) as *const u64) as usize;
    let Some(name) = name.get_mut(..length) else {
        return STATUS_INVALID_PARAMETER;
    };
    for (index, byte) in name.iter_mut().enumerate() {
        *byte = read_volatile((record + RECORD_NAME + index as u64) as *const u8);
    }
    let Ok(name) = core::str::from_utf8(name) else {
        return STATUS_INVALID_PARAMETER;
    };
    let foreign_call = read_volatile((FSD_SHARED_VADDR + SH_SEH_FOREIGN_CALL2_VA) as *const u64);
    if foreign_call == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    // The path lives only for the call, as in `MmCallDllInitialize`.
    let bytes = nt_hosted_runtime::dll_initialize_registry_path(name).count() as u64 * 2;
    let string = pool_alloc(0x10 + bytes);
    if string == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let buffer = string + 0x10;
    for (index, unit) in nt_hosted_runtime::dll_initialize_registry_path(name).enumerate() {
        write_unaligned((buffer + index as u64 * 2) as *mut u16, unit);
    }
    write_unaligned(string as *mut u16, bytes as u16);
    write_unaligned((string + 2) as *mut u16, bytes as u16);
    write_unaligned((string + 8) as *mut u64, buffer);

    let routine = read_volatile(record as *const u64);
    let enter: unsafe extern "win64" fn(u64, u64, u64) -> i32 =
        core::mem::transmute(foreign_call as *const ());
    let status = enter(routine, string, 0);
    pool_free(string);
    status
}
