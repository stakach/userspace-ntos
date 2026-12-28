//! How often root took a hold on a packet that a driver works on for a caller.
//!
//! Root holds such a packet while a lower driver or a StartIo queue has it. The count is in the
//! driver's data page, so that a dispatch can tell without a message that no hold was taken since
//! it began. Root still checks every hold itself before it retires a packet.

use super::*;
use core::sync::atomic::AtomicU64 as Count;
use core::sync::atomic::Ordering::{Acquire, Release};
use nt_io_manager::source_irp_ledger::SourceIrpOwner;

/// The count in the data page at `data`.
pub(super) unsafe fn count(data: u64) -> u64 {
    (*((data + FSD_DATA_CALLER_PINS_OFF) as *const Count)).load(Acquire)
}

/// Root took a hold on a packet of `owner`. The driver sees it before root's answer.
pub(super) unsafe fn note(owner: SourceIrpOwner) {
    if let SourceIrpOwner::HostedCaller(instance) = owner {
        let window = ExecVaWindow::try_for_instance(instance).expect("a held packet has a driver");
        let _ = (*((window.data_va + FSD_DATA_CALLER_PINS_OFF) as *const Count))
            .fetch_add(1, Release);
    }
}
