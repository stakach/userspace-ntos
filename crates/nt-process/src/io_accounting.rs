//! The I/O a process has asked for: `EPROCESS.ReadOperationCount` and its five companions, and
//! the totals of the whole system.
//!
//! NT counts a request with the process that made it. A process takes its counts with it when it
//! is deleted, but the system keeps them in its totals, and a job in its own.

use crate::{job::IoCounters, ProcessId, ProcessManager};

/// `IOP_TRANSFER_TYPE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoTransferKind {
    Read,
    Write,
    Other,
}

impl IoCounters {
    /// Count one request that transferred `bytes`.
    pub fn count(&mut self, kind: IoTransferKind, bytes: u64) {
        let (operations, transferred) = match kind {
            IoTransferKind::Read => (&mut self.read_operation_count, &mut self.read_transfer_count),
            IoTransferKind::Write => {
                (&mut self.write_operation_count, &mut self.write_transfer_count)
            }
            IoTransferKind::Other => {
                (&mut self.other_operation_count, &mut self.other_transfer_count)
            }
        };
        *operations = operations.wrapping_add(1);
        *transferred = transferred.wrapping_add(bytes);
    }

    pub fn add(&mut self, other: Self) {
        let sum = |own: &mut u64, other: u64| *own = own.wrapping_add(other);
        sum(&mut self.read_operation_count, other.read_operation_count);
        sum(&mut self.write_operation_count, other.write_operation_count);
        sum(&mut self.other_operation_count, other.other_operation_count);
        sum(&mut self.read_transfer_count, other.read_transfer_count);
        sum(&mut self.write_transfer_count, other.write_transfer_count);
        sum(&mut self.other_transfer_count, other.other_transfer_count);
    }

    /// The fields in the order of `IO_COUNTERS`.
    pub const fn fields(&self) -> [u64; 6] {
        [
            self.read_operation_count,
            self.write_operation_count,
            self.other_operation_count,
            self.read_transfer_count,
            self.write_transfer_count,
            self.other_transfer_count,
        ]
    }
}

impl ProcessManager {
    /// Count one finished request of a process.
    pub fn count_io(&mut self, process: ProcessId, kind: IoTransferKind, bytes: u64) {
        self.system_io.count(kind, bytes);
        if let Some(process) = self.processes.get_mut(&process) {
            process.io.count(kind, bytes);
        }
    }

    /// `IoReadOperationCount` and its companions.
    pub fn system_io(&self) -> IoCounters {
        self.system_io
    }
}
