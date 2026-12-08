//! A root settlement owner's broken bookkeeping invariant (#382 S3). The owner's own records
//! disagree, so nothing can be contained: the service loop stops under the fault's own name,
//! after the site's bounded receipt.

use super::hosted_connect_live::ConnectPumpFault;
use super::hosted_file_owners::FilePumpFault;
use super::hosted_work_queue_owner::QueueFault;

/// Which settlement owner found its invariant broken, and how.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SettlementFault {
    Queue(QueueFault),
    FilePump(FilePumpFault),
    ConnectPump(ConnectPumpFault),
}

impl SettlementFault {
    /// The loop's stop reason. Exhaustive, with no default arm.
    pub(crate) const fn reason(self) -> &'static [u8] {
        match self {
            Self::Queue(fault) => fault.reason(),
            Self::FilePump(fault) => fault.reason(),
            Self::ConnectPump(fault) => fault.reason(),
        }
    }
}

/// Keep an orphaned owner for good (#382 S3). Its row is gone or in the wrong phase, so the
/// root's own records disagree and the loop stops right after. It is never dropped: a dropped
/// `ParkedParentHandle` hands its refused row back to the root for retry
/// (`component_ingress_nested.rs`), and a dropped File invocation or return would release an
/// IRP no row holds. This is the only place a settlement owner forgets a value.
pub(crate) fn retain_orphan<T>(orphan: T) {
    core::mem::forget(orphan)
}

impl From<QueueFault> for SettlementFault {
    fn from(fault: QueueFault) -> Self {
        Self::Queue(fault)
    }
}

impl From<FilePumpFault> for SettlementFault {
    fn from(fault: FilePumpFault) -> Self {
        Self::FilePump(fault)
    }
}

impl From<ConnectPumpFault> for SettlementFault {
    fn from(fault: ConnectPumpFault) -> Self {
        Self::ConnectPump(fault)
    }
}
