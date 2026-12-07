//! Process- and thread-handle identity queries used by kernelbase and WOW64 helpers. The decision
//! is `nt_ntdll::rtl::current_object`; these exports supply the caller's client id and the basic
//! information query.

use core::ffi::c_void;

use nt_ntdll::rtl::current_object::{is_current, NT_CURRENT_PROCESS, NT_CURRENT_THREAD};

/// `PROCESS_BASIC_INFORMATION.UniqueProcessId` and `THREAD_BASIC_INFORMATION.ClientId.UniqueThread`
/// on x64, both 48-byte records.
const BASIC_INFORMATION_SIZE: usize = 48;
const UNIQUE_PROCESS_ID_OFFSET: usize = 32;
const UNIQUE_THREAD_ID_OFFSET: usize = 24;
const PROCESS_BASIC_INFORMATION: u64 = 0;
const THREAD_BASIC_INFORMATION: u64 = 0;

/// The caller's `TEB.ClientId` field at `gs:[offset]`.
#[cfg(target_arch = "x86_64")]
fn client_id(offset: usize) -> u64 {
    let id: u64;
    // SAFETY: the current NT TEB holds ClientId.UniqueProcess at GS:[0x40], UniqueThread at 0x48.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[{}]",
            out(reg) id,
            in(reg) offset,
            options(nostack, preserves_flags, readonly)
        );
    }
    id
}

/// Query a handle's 48-byte basic information and read the id at `id_offset`.
#[cfg(target_arch = "x86_64")]
fn queried_id(
    query: unsafe extern "win64" fn(u64, u64, u64, u64, u64) -> u64,
    class: u64,
    id_offset: usize,
) -> impl FnOnce(u64) -> Result<u64, u32> {
    move |handle| {
        let mut information = [0u8; BASIC_INFORMATION_SIZE];
        // SAFETY: the local output is the 48-byte x64 basic-information record.
        let status = unsafe {
            query(
                handle,
                class,
                information.as_mut_ptr() as u64,
                BASIC_INFORMATION_SIZE as u64,
                0,
            )
        } as u32;
        if status & 0x8000_0000 != 0 {
            return Err(status);
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&information[id_offset..id_offset + 8]);
        Ok(u64::from_le_bytes(id))
    }
}

/// `RtlIsCurrentProcess(HANDLE) -> BOOLEAN`.
#[export_name = "RtlIsCurrentProcess"]
pub extern "system" fn rtl_is_current_process(handle: *mut c_void) -> u8 {
    #[cfg(target_arch = "x86_64")]
    {
        u8::from(is_current(
            handle as u64,
            NT_CURRENT_PROCESS,
            client_id(0x40),
            queried_id(
                nt_ntdll::trap_stubs::nt_query_information_process,
                PROCESS_BASIC_INFORMATION,
                UNIQUE_PROCESS_ID_OFFSET,
            ),
        ))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        u8::from(is_current(handle as u64, NT_CURRENT_PROCESS, 0, |_| {
            Err(0xC000_0002)
        }))
    }
}

/// `RtlIsCurrentThread(HANDLE) -> BOOLEAN`.
#[export_name = "RtlIsCurrentThread"]
pub extern "system" fn rtl_is_current_thread(handle: *mut c_void) -> u8 {
    #[cfg(target_arch = "x86_64")]
    {
        u8::from(is_current(
            handle as u64,
            NT_CURRENT_THREAD,
            client_id(0x48),
            queried_id(
                nt_ntdll::trap_stubs::nt_query_information_thread,
                THREAD_BASIC_INFORMATION,
                UNIQUE_THREAD_ID_OFFSET,
            ),
        ))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        u8::from(is_current(handle as u64, NT_CURRENT_THREAD, 0, |_| {
            Err(0xC000_0002)
        }))
    }
}

#[used]
pub static CURRENT_PROCESS_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = current_process_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Only stored in a `#[used]` static.
pub unsafe extern "C" fn current_process_export_anchor() {
    core::hint::black_box([
        rtl_is_current_process as *const () as usize,
        rtl_is_current_thread as *const () as usize,
    ]);
}
