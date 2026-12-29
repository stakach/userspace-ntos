//! The process that sent an IRP, for a hosted driver.
//!
//! Root maps the thread's body before it writes the thread into a packet, and the packet's
//! requestor reference keeps the body alive until the packet is retired. The answer is what the
//! driver sees, never authority: root checks a process it is given by itself.

use nt_io_manager::{WDM_X64_IRP_APC_ENVIRONMENT_OFFSET, WDM_X64_IRP_THREAD_OFFSET};
use nt_kernel_abi::ps_hosted_x64::{EPROCESS_UNIQUE_PROCESS_ID, KTHREAD_PROCESS};

const ORIGINAL_APC_ENVIRONMENT: u8 = 0;

/// `PEPROCESS IoGetRequestorProcess(PIRP)`.
pub(super) fn requestor_process(irp: u64) -> u64 {
    unsafe {
        let thread =
            core::ptr::read_unaligned((irp + WDM_X64_IRP_THREAD_OFFSET as u64) as *const u64);
        if thread == 0 {
            return 0;
        }
        let environment = (irp + WDM_X64_IRP_APC_ENVIRONMENT_OFFSET as u64) as *const u8;
        if environment.read() == ORIGINAL_APC_ENVIRONMENT {
            // A thread's own process never changes.
            return core::ptr::read_unaligned((thread + KTHREAD_PROCESS as u64) as *const u64);
        }
    }
    // The thread may have detached since it built the packet; root holds the process it was
    // attached to then.
    super::attached_requestor_process(irp)
}

/// `ULONG IoGetRequestorProcessId(PIRP)`: zero for a packet that no thread sent.
pub(super) fn requestor_process_id(irp: u64) -> u32 {
    match requestor_process(irp) {
        0 => 0,
        // Root maps the body before a driver can see its address, and a process keeps its id.
        process => unsafe {
            core::ptr::read_unaligned((process + EPROCESS_UNIQUE_PROCESS_ID as u64) as *const u64)
                as u32
        },
    }
}
