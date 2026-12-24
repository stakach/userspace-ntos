//! Whether a fault waits for the pager to make memory available (NT5
//! `MiEnsureAvailablePageOrWait`).
//!
//! A waiting fault repeats its instruction. Waiting starts while a few pages are left, because a
//! service that is half done cannot wait and must still find one.

/// Pages a user fault leaves to the system.
pub const FAULT_RESERVE_PAGES: u64 = 256;

/// Rounds without a page before trimming is given up. The first may have started in the middle.
const FRUITLESS_ROUNDS: u8 = 2;

/// What the pager has in hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagerWork {
    /// A written page still holds its frame.
    pub standby: bool,
    /// A page is on its way to a paging file.
    pub writing: bool,
    /// A page has left its working set but is not written.
    pub modified: bool,
    /// Another page fits in a paging file, now or after growth.
    pub room: bool,
}

/// How the pager's search for memory is going.
#[derive(Debug)]
pub struct Reclaim {
    /// The process trimmed last; they take turns in ascending order.
    last_trimmed: u64,
    fruitless_rounds: u8,
    write_failed: bool,
}

impl Reclaim {
    pub const fn new() -> Self {
        Self { last_trimmed: u64::MAX, fruitless_rounds: 0, write_failed: false }
    }

    pub fn last_trimmed(&self) -> u64 {
        self.last_trimmed
    }

    /// `owner` was asked for pages and gave `taken`.
    pub fn trimmed(&mut self, owner: u64, taken: u64) {
        let new_round = self.last_trimmed != u64::MAX && owner <= self.last_trimmed;
        self.last_trimmed = owner;
        if taken != 0 {
            self.fruitless_rounds = 0;
        } else if new_round {
            self.fruitless_rounds = self.fruitless_rounds.saturating_add(1);
        }
    }

    /// A page write or a file's growth ended.
    pub fn wrote(&mut self, succeeded: bool) {
        self.write_failed = !succeeded;
    }

    /// Whether the pager can still make a page available.
    fn can_free(&self, work: PagerWork) -> bool {
        let can_trim = self.fruitless_rounds < FRUITLESS_ROUNDS;
        work.standby
            || (!self.write_failed && (work.writing || (work.room && (work.modified || can_trim))))
    }

    pub fn fault_must_wait(&self, available_pages: u64, work: PagerWork) -> bool {
        available_pages < FAULT_RESERVE_PAGES && self.can_free(work)
    }
}

#[cfg(test)]
#[path = "memory_balance_tests.rs"]
mod tests;
