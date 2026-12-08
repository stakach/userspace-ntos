//! A root settlement owner's broken bookkeeping invariant (#382 S3). The owner's own records
//! disagree, so nothing can be contained: the service loop stops under the fault's own name,
//! after the site's bounded receipt.

use super::hosted_file_owners::FilePumpFault;
use super::hosted_work_queue_owner::QueueFault;

/// Which settlement owner found its invariant broken, and how.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SettlementFault {
    Queue(QueueFault),
    FilePump(FilePumpFault),
}

impl SettlementFault {
    /// The loop's stop reason. Exhaustive, with no default arm.
    pub(crate) const fn reason(self) -> &'static [u8] {
        match self {
            Self::Queue(fault) => fault.reason(),
            Self::FilePump(fault) => fault.reason(),
        }
    }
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
