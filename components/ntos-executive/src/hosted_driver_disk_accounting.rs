//! For whom a file system transfers data: disk counters, system threads and priorities.

use super::*;

const IO_PRIORITY_NORMAL: u32 = 2;

/// `IO_PRIORITY_INFO`.
#[repr(C)]
struct PriorityInfo {
    size: u32,
    thread_priority: u32,
    page_priority: u32,
    io_priority: u32,
}

/// `BOOLEAN PsIsDiskCountersEnabled(VOID)`: nobody keeps the counters of `PsUpdateDiskCounters`.
extern "win64" fn is_disk_accounting_enabled() -> u8 {
    0
}

/// `VOID PsUpdateDiskCounters(PEPROCESS, ULONG64 BytesRead, ULONG64 BytesWritten, ULONG Reads,
/// ULONG Writes, ULONG Flushes)`.
extern "win64" fn update_process_counters(
    _process: u64, _read: u64, _written: u64, _reads: u32, _writes: u32, _flushes: u32,
) {
}

/// `VOID FsRtlUpdateDiskCounters(ULONG64 BytesRead, ULONG64 BytesWritten)`: for a performance
/// counter of the kernel that does not exist here.
extern "win64" fn update_disk_counters(_read: u64, _written: u64) {}

/// `BOOLEAN IoIsSystemThread(PETHREAD)`. Every thread of the System process is one.
unsafe extern "win64" fn is_system_thread(thread: u64) -> u8 {
    let system = read_unaligned(
        hosted_driver_process_state::INITIAL_SYSTEM_PROCESS_CELL_VA as *const u64);
    u8::from(system != 0 && s_io_thread_to_process(thread) == system)
}

/// `NTSTATUS IoRetrievePriorityInfo(PIRP, PFILE_OBJECT, PETHREAD, PIO_PRIORITY_INFO)`. Nothing
/// here can give a request, file or thread a priority of its own, so all have the normal one.
unsafe extern "win64" fn retrieve_priority(
    _irp: u64, _file: u64, _thread: u64, info: *mut PriorityInfo,
) -> i32 {
    let mut value = info.read_unaligned();
    if value.size as usize != core::mem::size_of::<PriorityInfo>() {
        return STATUS_INVALID_PARAMETER;
    }
    value.io_priority = IO_PRIORITY_NORMAL;
    info.write_unaligned(value);
    STATUS_SUCCESS
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("PsIsDiskCountersEnabled", is_disk_accounting_enabled as *const () as usize as u64);
    reg.bind("PsUpdateDiskCounters", update_process_counters as *const () as usize as u64);
    reg.bind("FsRtlUpdateDiskCounters", update_disk_counters as *const () as usize as u64);
    reg.bind("IoIsSystemThread", is_system_thread as *const () as usize as u64);
    reg.bind("IoRetrievePriorityInfo", retrieve_priority as *const () as usize as u64);
}
