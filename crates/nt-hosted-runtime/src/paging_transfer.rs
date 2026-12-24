//! One page moving through a file's own driver with a paging IRP.
//!
//! The row owns the transfer from dispatch until the driver's exact terminal has been
//! acknowledged. Only then may its owner reuse the frame or the file range. A terminal that does
//! not belong to this transfer says nothing about what the driver did, so the outcome is
//! uncertain and the transfer must never be repeated.

use crate::CompletionStep;
use alloc::vec::Vec;

const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
const STATUS_IO_DEVICE_ERROR: u32 = 0xC000_0185;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingDirection {
    Read,
    Write,
}

/// What a driver reported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagingTerminal {
    pub status: u32,
    pub information: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingDispatch {
    Completed(PagingTerminal),
    Pending(u64),
    /// No IRP was retained: a definite failure.
    Refused(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingObservation {
    Waiting,
    Terminal(PagingTerminal),
    /// A terminal of some other request.
    Foreign,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingOutcome {
    Done,
    Failed(u32),
    Uncertain,
}

pub trait PagingTransferIo {
    /// A completed read has filled `bytes`.
    fn dispatch(&mut self, bytes: &mut [u8]) -> PagingDispatch;
    fn observe(&mut self, irp: u64) -> PagingObservation;
    fn copy(&mut self, irp: u64, offset: usize, bytes: &mut [u8]) -> CompletionStep<usize>;
    fn acknowledge(&mut self, irp: u64) -> CompletionStep<()>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Dispatch,
    Pending(u64),
    Copy { irp: u64, offset: usize },
    Acknowledge { irp: u64, outcome: PagingOutcome },
    Settled(PagingOutcome),
}

#[derive(Debug)]
pub struct PagingTransferRow {
    direction: PagingDirection,
    bytes: Vec<u8>,
    phase: Phase,
}

impl PagingTransferRow {
    /// `bytes` is a write's data or a read's destination.
    pub fn new(direction: PagingDirection, bytes: Vec<u8>) -> Self {
        Self { direction, bytes, phase: Phase::Dispatch }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Whether a driver may still hold this transfer.
    pub fn is_in_flight(&self) -> bool {
        !matches!(self.phase, Phase::Dispatch | Phase::Settled(_))
    }

    /// The IRP whose completion is awaited, if the driver has not finished.
    pub fn pending_irp(&self) -> Option<u64> {
        match self.phase {
            Phase::Pending(irp) => Some(irp),
            _ => None,
        }
    }

    /// Success is exactly the requested length.
    fn outcome(&self, terminal: PagingTerminal) -> PagingOutcome {
        let length = self.bytes.len() as u64;
        if (terminal.status as i32) < 0 {
            PagingOutcome::Failed(terminal.status)
        } else if terminal.information == length {
            PagingOutcome::Done
        } else if terminal.information > length {
            PagingOutcome::Failed(STATUS_IO_DEVICE_ERROR)
        } else {
            PagingOutcome::Failed(STATUS_UNSUCCESSFUL)
        }
    }

    /// Go as far as possible without waiting. Returns the outcome once it is settled.
    pub fn advance(&mut self, io: &mut impl PagingTransferIo) -> Option<PagingOutcome> {
        loop {
            self.phase = match self.phase {
                Phase::Dispatch => match io.dispatch(&mut self.bytes) {
                    PagingDispatch::Completed(terminal) => Phase::Settled(self.outcome(terminal)),
                    PagingDispatch::Pending(irp) => Phase::Pending(irp),
                    PagingDispatch::Refused(status) => {
                        Phase::Settled(PagingOutcome::Failed(status))
                    }
                },
                Phase::Pending(irp) => match io.observe(irp) {
                    PagingObservation::Waiting => return None,
                    PagingObservation::Foreign => Phase::Settled(PagingOutcome::Uncertain),
                    PagingObservation::Terminal(terminal) => match self.outcome(terminal) {
                        PagingOutcome::Done if self.direction == PagingDirection::Read => {
                            Phase::Copy { irp, offset: 0 }
                        }
                        outcome => Phase::Acknowledge { irp, outcome },
                    },
                },
                Phase::Copy { irp, offset } => {
                    let left = &mut self.bytes[offset..];
                    let wanted = left.len();
                    let failed = |status| Phase::Acknowledge {
                        irp,
                        outcome: PagingOutcome::Failed(status),
                    };
                    match io.copy(irp, offset, left) {
                        CompletionStep::Retry => return None,
                        CompletionStep::Failed(status) => failed(status),
                        CompletionStep::Done(0) => failed(STATUS_IO_DEVICE_ERROR),
                        CompletionStep::Done(copied) if copied > wanted => {
                            failed(STATUS_IO_DEVICE_ERROR)
                        }
                        CompletionStep::Done(copied) if copied == wanted => {
                            Phase::Acknowledge { irp, outcome: PagingOutcome::Done }
                        }
                        CompletionStep::Done(copied) => {
                            Phase::Copy { irp, offset: offset + copied }
                        }
                    }
                }
                // Owned until the completion is released, whatever refuses it.
                Phase::Acknowledge { irp, outcome } => match io.acknowledge(irp) {
                    CompletionStep::Done(()) => Phase::Settled(outcome),
                    CompletionStep::Retry | CompletionStep::Failed(_) => return None,
                },
                Phase::Settled(outcome) => return Some(outcome),
            };
        }
    }
}

#[cfg(test)]
#[path = "paging_transfer_tests.rs"]
mod tests;
