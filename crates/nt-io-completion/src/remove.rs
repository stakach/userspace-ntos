//! Caller-side contracts of a completion remove: where packets are stored, and whether a pending
//! user APC goes first.

use super::*;

/// `sizeof(FILE_IO_COMPLETION_INFORMATION)`: key context, APC context, then IO_STATUS_BLOCK.
pub const COMPLETION_INFORMATION_SIZE: u64 = 32;

/// Caller addresses receiving removed packets. They are opaque here; the executive validates them
/// before parking and writes them in the caller's process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionOutput {
    /// `NtRemoveIoCompletion`: one packet through three separate pointers.
    Single {
        key_context: u64,
        apc_context: u64,
        io_status_block: u64,
    },
    /// `NtRemoveIoCompletionEx`: an array of entries and a count.
    Array { entries: u64, removed: u64 },
}

impl Default for CompletionOutput {
    fn default() -> Self {
        Self::Single {
            key_context: 0,
            apc_context: 0,
            io_status_block: 0,
        }
    }
}

impl CompletionOutput {
    /// Store packet `index`, stopping at the first write that fails.
    pub fn store_packet(
        self,
        index: u32,
        packet: CompletionPacket,
        write: &mut dyn FnMut(u64, &[u8]) -> bool,
    ) -> bool {
        let (key_context, apc_context, io_status_block) = match self {
            Self::Single {
                key_context,
                apc_context,
                io_status_block,
            } => (key_context, apc_context, io_status_block),
            Self::Array { entries, .. } => {
                let offset = u64::from(index) * COMPLETION_INFORMATION_SIZE;
                let Some(entry) = entries
                    .checked_add(offset)
                    .filter(|entry| entry.checked_add(COMPLETION_INFORMATION_SIZE).is_some())
                else {
                    return false;
                };
                (entry, entry + 8, entry + 16)
            }
        };
        let Some(information) = io_status_block.checked_add(8) else {
            return false;
        };
        write(apc_context, &packet.apc_context.to_le_bytes())
            && write(key_context, &packet.key_context.to_le_bytes())
            && write(io_status_block, &packet.status.to_le_bytes())
            && write(information, &packet.information.to_le_bytes())
    }

    /// Store how many entries were filled, where the service reports it.
    pub fn store_count(self, count: u32, write: &mut dyn FnMut(u64, &[u8]) -> bool) -> bool {
        match self {
            Self::Single { .. } => true,
            Self::Array { removed, .. } => write(removed, &count.to_le_bytes()),
        }
    }
}

impl<const PACKETS: usize> CompletionPortTable<PACKETS> {
    /// Associate a thread with the port it removes from. A thread has one port at a time.
    pub fn associate_thread(&mut self, id: u32, thread_id: u64) -> Result<(), u32> {
        self.port(id)?;
        if let Some(row) = self.associations.iter_mut().find(|row| row.0 == thread_id) {
            row.1 = id;
            return Ok(());
        }
        self.associations
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.associations.push((thread_id, id));
        Ok(())
    }

    pub fn forget_thread(&mut self, thread_id: u64) {
        self.associations.retain(|row| row.0 != thread_id);
    }

    /// Whether a pending user APC ends this alertable remove. A queued packet goes first only for
    /// a thread already associated with the same port (Wine `server/completion.c`).
    pub fn apc_precedes_remove(&self, id: u32, thread_id: u64, packet_queued: bool) -> bool {
        !(packet_queued && self.associations.contains(&(thread_id, id)))
    }
}

impl CompletionWaiterTable {
    /// The thread's parked remove, if a user APC may still end it.
    pub fn alertable_for_thread(&self, thread_id: u64) -> Option<CompletionWaiter> {
        self.oldest_matching(|waiter| {
            waiter.thread_id == thread_id
                && waiter.phase == CompletionWaiterPhase::Waiting
                && waiter.user_apc.is_some()
        })
    }

    /// Whether this row is still inside the reply that `begin_reply_exact` entered.
    pub fn owns_reply_exact(&self, waiter: CompletionWaiter) -> bool {
        self.oldest_matching(|current| {
            current.reply_cap == waiter.reply_cap
                && current.process == waiter.process
                && current.sequence == waiter.sequence
                && current.phase == CompletionWaiterPhase::ReplyEntered
        })
        .is_some()
    }

    fn oldest_matching(
        &self,
        matches: impl Fn(&CompletionWaiter) -> bool,
    ) -> Option<CompletionWaiter> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| matches(waiter))
            .min_by_key(|waiter| waiter.sequence)
            .copied()
    }
}
