//! Preserve an outer receive while deferred work invokes capabilities on the same root TCB.

use crate::executor;
use core::sync::atomic::Ordering;
use nt_component_suspension::{ReceivedMessage, IPC_BUFFER_WORDS};

type Words = [u64; IPC_BUFFER_WORDS];

/// The received message as it was. A pass of the service loop takes about fifty of these, so the
/// words are moved as one block each way. Only this thread's system calls change the buffer, and
/// their assembly is a barrier for every memory access.
pub(crate) struct SavedMessageBuffer {
    base: *mut Words,
    words: Words,
}

impl SavedMessageBuffer {
    pub(crate) unsafe fn capture() -> Self {
        let base = executor::local().ipc_buffer.load(Ordering::Relaxed) as *mut Words;
        assert!(!base.is_null(), "deferred IPC has no root message buffer");
        Self { base, words: core::ptr::read(base) }
    }
}

impl Drop for SavedMessageBuffer {
    fn drop(&mut self) {
        // The root TCB and its IPC mapping outlive the entire service loop. Nested snapshots
        // restore in stack order; deferred capability replies are consumed before this restore.
        unsafe { core::ptr::copy_nonoverlapping(&self.words, self.base, 1) };
    }
}

/// Run `work` with the root TCB's received message restored afterwards; see
/// [`nt_component_suspension::preserving_message_buffer`].
pub(crate) unsafe fn preserving_received<R>(work: impl FnOnce() -> R) -> R {
    let base = executor::local().ipc_buffer.load(Ordering::Relaxed) as *mut u64;
    assert!(!base.is_null(), "maintenance has no root message buffer");
    nt_component_suspension::preserving_message_buffer(
        |index| unsafe { core::ptr::read_volatile(base.add(index)) },
        |index, word| unsafe { core::ptr::write_volatile(base.add(index), word) },
        work,
    )
}

pub(crate) unsafe fn capture_received(
    badge: u64,
    info: u64,
    registers: [u64; 4],
) -> ReceivedMessage {
    let base = executor::local().ipc_buffer.load(Ordering::Relaxed) as *const u64;
    assert!(!base.is_null(), "receive has no root message buffer");
    // A held Call can outlive the request that is being served.
    let _durable = crate::allocator::enter_durable();
    ReceivedMessage::receive(badge, info, registers, |index| {
        core::ptr::read_volatile(base.add(index))
    })
}

/// Materialize a retained receive for legacy handlers that still read the root IPC bank.
/// Fast MRs remain in ReceivedMessage::registers; this restores the exact original buffer.
pub(crate) unsafe fn restore_received(message: &ReceivedMessage) {
    let base = executor::local().ipc_buffer.load(Ordering::Relaxed) as *mut u64;
    assert!(!base.is_null(), "received message has no root IPC buffer");
    message.restore_buffer(|index, word| core::ptr::write_volatile(base.add(index), word));
}
