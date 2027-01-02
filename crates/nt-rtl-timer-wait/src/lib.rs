//! The state of the RTL timer queues and registered waits of a process.
//!
//! The adapter serializes access to these models. It performs the wake, signal, wait and close
//! actions that they return only after it has released its lock. Callbacks of the program also run
//! without that lock, because they may update and delete timers and waits.

#![no_std]

extern crate alloc;

pub mod registered_wait;
pub mod timer;

pub use nt_slot_table::{Full, Refusal, Room, SlotTable};

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_NO_MEMORY: u32 = 0xC000_0017;

/// How a delete caller wants completion reported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionMode {
    /// A null completion event. ReactOS returns `STATUS_PENDING`, even when already idle.
    Async,
    /// Signal the caller's event when destruction finishes.
    Event(u64),
    /// The adapter owns this internal event and waits when `wait_event` is returned.
    Synchronous(u64),
}

impl CompletionMode {
    const fn event(self) -> Option<u64> {
        match self {
            Self::Async => None,
            Self::Event(event) | Self::Synchronous(event) => Some(event),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeletePlan {
    pub status: u32,
    /// Signal this event: everything is gone already.
    pub signal_event: Option<u64>,
    /// Wait for this event: callbacks still run.
    pub wait_event: Option<u64>,
}

impl DeletePlan {
    const fn new(mode: CompletionMode, idle: bool, idle_status: u32) -> Self {
        let status = match mode {
            CompletionMode::Async => STATUS_PENDING,
            CompletionMode::Event(_) if idle => idle_status,
            CompletionMode::Event(_) => STATUS_PENDING,
            CompletionMode::Synchronous(_) => STATUS_SUCCESS,
        };
        match (mode, idle) {
            (CompletionMode::Event(event), true) => Self {
                status,
                signal_event: Some(event),
                wait_event: None,
            },
            (CompletionMode::Synchronous(event), false) => Self {
                status,
                signal_event: None,
                wait_event: Some(event),
            },
            _ => Self {
                status,
                signal_event: None,
                wait_event: None,
            },
        }
    }

    const fn timer(mode: CompletionMode, idle: bool) -> Self {
        Self::new(mode, idle, STATUS_SUCCESS)
    }

    /// The event of a queue reports its end, so the call itself is always pending.
    const fn queue(mode: CompletionMode, idle: bool) -> Self {
        Self::new(mode, idle, STATUS_PENDING)
    }
}

#[cfg(test)]
mod tests;
