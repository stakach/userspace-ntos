//! Pure private timer-worker request contract.
//!
//! These copied words select a queue-issued job; they do not authorize a timer wake or hosted
//! Reply by themselves. Root must retain the exact queue claim, physical worker, and Reply.

use nt_component_suspension::ExecutorTimerWait;

pub const TIMER_PARK_REQUEST_INFO: u64 = (0x384 << 12) | 1;
pub const TIMER_DUE_REQUEST_INFO: u64 = (0x385 << 12) | 1;
pub const TIMER_PARKED_REPLY_INFO: u64 = (0x386 << 12) | 2;
pub const TIMER_DONE_REPLY_INFO: u64 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedTimerTicket {
    nonce: u64,
    queue_identity: u64,
    queue_sequence: u64,
    thread_generation: u64,
}

impl PublishedTimerTicket {
    /// Decode root-published words. This creates no authority to enter a worker or send a Reply.
    pub const fn from_words(
        nonce: u64,
        queue_identity: u64,
        queue_sequence: u64,
        thread_generation: u64,
    ) -> Self {
        Self {
            nonce,
            queue_identity,
            queue_sequence,
            thread_generation,
        }
    }

    pub fn from_executor_wait(wait: ExecutorTimerWait) -> Self {
        Self::from_words(
            wait.job().nonce(),
            wait.queue_identity(),
            wait.queue_sequence(),
            wait.thread_generation(),
        )
    }

    pub const fn nonce(self) -> u64 {
        self.nonce
    }
    pub const fn queue_identity(self) -> u64 {
        self.queue_identity
    }
    pub const fn queue_sequence(self) -> u64 {
        self.queue_sequence
    }
    pub const fn thread_generation(self) -> u64 {
        self.thread_generation
    }

    pub const fn valid(self) -> bool {
        self.nonce != 0
            && self.queue_identity != 0
            && self.queue_sequence != 0
            && self.thread_generation != 0
    }

    /// A repeated job or queue ticket cannot be admitted as another private park.
    pub fn accepts_park(self, info: u64, word: u64, previous: Option<Self>) -> bool {
        self.valid()
            && info == TIMER_PARK_REQUEST_INFO
            && word == self.nonce
            && previous.is_none_or(|old| {
                old.nonce != self.nonce
                    && (old.queue_identity, old.queue_sequence)
                        != (self.queue_identity, self.queue_sequence)
            })
    }

    /// Due must match the ticket captured by the worker's prior park receive exactly.
    pub const fn accepts_due(self, info: u64, word: u64, parked: Self) -> bool {
        self.valid()
            && self.nonce == parked.nonce
            && self.queue_identity == parked.queue_identity
            && self.queue_sequence == parked.queue_sequence
            && self.thread_generation == parked.thread_generation
            && info == TIMER_DUE_REQUEST_INFO
            && word == parked.nonce
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICKET: PublishedTimerTicket = PublishedTimerTicket::from_words(41, 7, 11, 13);

    #[test]
    fn park_requires_exact_label_nonce_and_nonzero_ticket() {
        assert!(TICKET.accepts_park(TIMER_PARK_REQUEST_INFO, 41, None));
        assert!(!TICKET.accepts_park(TIMER_DUE_REQUEST_INFO, 41, None));
        assert!(!TICKET.accepts_park(TIMER_PARK_REQUEST_INFO, 40, None));
        for invalid in [
            PublishedTimerTicket::from_words(0, 7, 11, 13),
            PublishedTimerTicket::from_words(41, 0, 11, 13),
            PublishedTimerTicket::from_words(41, 7, 0, 13),
            PublishedTimerTicket::from_words(41, 7, 11, 0),
        ] {
            assert!(!invalid.accepts_park(TIMER_PARK_REQUEST_INFO, 41, None));
        }
        assert!(!TICKET.accepts_park(TIMER_PARK_REQUEST_INFO, 41, Some(TICKET)));
    }

    #[test]
    fn due_rejects_changed_or_replayed_park_ticket() {
        assert!(TICKET.accepts_due(TIMER_DUE_REQUEST_INFO, 41, TICKET));
        assert!(!TICKET.accepts_due(TIMER_PARK_REQUEST_INFO, 41, TICKET));
        assert!(!TICKET.accepts_due(TIMER_DUE_REQUEST_INFO, 42, TICKET));
        assert!(
            !PublishedTimerTicket::from_words(41, 7, 12, 13).accepts_due(
                TIMER_DUE_REQUEST_INFO,
                41,
                TICKET
            )
        );
        assert!(
            !PublishedTimerTicket::from_words(41, 7, 11, 14).accepts_due(
                TIMER_DUE_REQUEST_INFO,
                41,
                TICKET
            )
        );
        let next = PublishedTimerTicket::from_words(42, 7, 12, 13);
        assert!(next.accepts_park(TIMER_PARK_REQUEST_INFO, 42, Some(TICKET)));
        assert!(
            !PublishedTimerTicket::from_words(42, 7, 11, 13).accepts_park(
                TIMER_PARK_REQUEST_INFO,
                42,
                Some(TICKET)
            )
        );
        assert!(
            !PublishedTimerTicket::from_words(41, 7, 12, 13).accepts_park(
                TIMER_PARK_REQUEST_INFO,
                41,
                Some(TICKET)
            )
        );
    }
}
