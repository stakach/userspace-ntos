//! NDIS library calls that work only with the calling driver's own objects, run by that driver
//! (#1444): events, strings, the buffers of a packet, work items and the driver's unload routine.

use super::*;

const EXECUTIVE: u32 = 0;
const KERNEL_MODE: u32 = 0;
const NOTIFICATION_EVENT: u32 = 0;

/// `NDIS_PACKET.Private`.
const PACKET_HEAD: u64 = 0x08;
const PACKET_TAIL: u64 = 0x10;
const PACKET_VALID_COUNTS: u64 = 0x28;

/// `NDIS_HANDLE` of an I/O work item: a `WORK_QUEUE_ITEM`, then the caller's routine and context.
const WORK_ITEM_ROUTINE: u64 = 0x10;
const WORK_ITEM_PARAMETER: u64 = 0x18;
const WORK_ITEM_CALLERS_ROUTINE: u64 = 0x20;
const WORK_ITEM_CALLERS_CONTEXT: u64 = 0x28;
const WORK_ITEM_BYTES: u64 = 0x30;
const NON_PAGED_POOL: u64 = 0;
const WORK_ITEM_TAG: u64 = u32::from_le_bytes(*b"NDwi") as u64;
const DELAYED_WORK_QUEUE: u32 = 1;

pub(super) fn export(dll: &str, name: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("ndis.sys") {
        return None;
    }
    Some(match name {
        "NdisInitializeEvent" => initialize_event as *const () as u64,
        "NdisSetEvent" => set_event as *const () as u64,
        "NdisResetEvent" => reset_event as *const () as u64,
        "NdisWaitEvent" => wait_event as *const () as u64,
        "NdisInitializeString" => initialize_string as *const () as u64,
        "NdisUnchainBufferAtFront" => unchain_buffer_at_front as *const () as u64,
        "NdisMRegisterUnloadHandler" => register_unload_handler as *const () as u64,
        "NdisAllocateIoWorkItem" => allocate_io_work_item as *const () as u64,
        "NdisQueueIoWorkItem" => queue_io_work_item as *const () as u64,
        "NdisFreeIoWorkItem" => free_io_work_item as *const () as u64,
        _ => return None,
    })
}

pub(super) extern "win64" fn initialize_event(event: u64) {
    s_ke_initialize_event(event, NOTIFICATION_EVENT, 0);
}

pub(super) extern "win64" fn set_event(event: u64) {
    s_ke_set_event(event, 0, 0);
}

pub(super) extern "win64" fn reset_event(event: u64) {
    s_ke_reset_event(event);
}

/// Whether the event was set in time. No time at all means to wait for ever.
pub(super) extern "win64" fn wait_event(event: u64, milliseconds: u32) -> u8 {
    let due = i64::from(milliseconds) * -10_000;
    let timeout = if milliseconds == 0 { 0 } else { &due as *const i64 as u64 };
    u8::from(s_ke_wait_for_single_object(event, EXECUTIVE, KERNEL_MODE, 0, timeout) == 0)
}

/// `NdisFreeString` frees the text with `NdisFreeMemory`.
pub(super) extern "win64" fn initialize_string(destination: u64, source: u64) {
    let mut ansi = [0u64; 2];
    let ansi = ansi.as_mut_ptr() as u64;
    s_rtl_init_ansi_string(ansi, source);
    if s_rtl_ansi_string_to_unicode_string(destination, ansi, 1) != 0 {
        unsafe { write_unaligned(destination as *mut [u64; 2], [0; 2]) };
    }
}

pub(super) extern "win64" fn unchain_buffer_at_front(packet: u64, first: *mut u64) {
    unsafe {
        let buffer = read_unaligned((packet + PACKET_HEAD) as *const u64);
        write_unaligned(first, buffer);
        if buffer == 0 {
            return;
        }
        // An `NDIS_BUFFER` is an MDL, and its first field is the next one.
        let next = read_unaligned(buffer as *const u64);
        write_unaligned((packet + PACKET_HEAD) as *mut u64, next);
        if next == 0 {
            write_unaligned((packet + PACKET_TAIL) as *mut u64, 0);
        }
        write_unaligned(buffer as *mut u64, 0);
        write_unaligned((packet + PACKET_VALID_COUNTS) as *mut u8, 0);
    }
}

/// Root reads the routine from the driver object when the driver has initialized.
pub(super) extern "win64" fn register_unload_handler(_wrapper: u64, routine: u64) {
    unsafe {
        let driver = read_volatile((FSD_SHARED_VADDR + SH_DRVOBJ) as *const u64);
        if driver != 0 {
            write_unaligned((driver + WDM_X64_DRIVER_UNLOAD_OFFSET as u64) as *mut u64, routine);
        }
    }
}

/// The adapter that the handle names cannot go away earlier: its driver has to free the item first.
pub(super) extern "win64" fn allocate_io_work_item(_object: u64) -> u64 {
    let item = s_ex_alloc_pool_tag(NON_PAGED_POOL, WORK_ITEM_BYTES, WORK_ITEM_TAG);
    if item != 0 {
        unsafe { core::ptr::write_bytes(item as *mut u8, 0, WORK_ITEM_BYTES as usize) };
    }
    item
}

pub(super) extern "win64" fn queue_io_work_item(item: u64, routine: u64, context: u64) {
    unsafe {
        write_unaligned((item + WORK_ITEM_ROUTINE) as *mut u64, run_io_work_item as *const () as u64);
        write_unaligned((item + WORK_ITEM_PARAMETER) as *mut u64, item);
        write_unaligned((item + WORK_ITEM_CALLERS_ROUTINE) as *mut u64, routine);
        write_unaligned((item + WORK_ITEM_CALLERS_CONTEXT) as *mut u64, context);
    }
    s_ex_queue_work_item(item, DELAYED_WORK_QUEUE);
}

/// The routine may queue the item again or free it.
unsafe extern "win64" fn run_io_work_item(item: u64) {
    let routine = read_unaligned((item + WORK_ITEM_CALLERS_ROUTINE) as *const u64);
    let context = read_unaligned((item + WORK_ITEM_CALLERS_CONTEXT) as *const u64);
    let routine: unsafe extern "win64" fn(u64, u64) = core::mem::transmute(routine);
    routine(context, item);
}

pub(super) extern "win64" fn free_io_work_item(item: u64) {
    s_ex_free_pool_tag(item, WORK_ITEM_TAG);
}
