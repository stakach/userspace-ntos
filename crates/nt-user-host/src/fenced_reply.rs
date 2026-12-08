//! Fenced caller Replies: the exact caller each fenced Reply belongs to (#382 S4a, D3).
//!
//! A fenced Reply leaves root's slot unanswered and is held for good, like the Reply of a hung
//! NT thread. A thread has at most one Call in flight, so it has at most one fenced Reply. The
//! row keys on the caller's full identity: the process generation, the thread and its TCB. A
//! numeric pi/tid alone is not authority, because a later process generation may reuse it.
//!
//! The table stores no capability semantics of its own. A slot is reserved before the Reply
//! leaves root's slot, so a refusal never strands a Reply that the table cannot hold.

use crate::process_identity::ProcessIdentity;

/// The exact thread whose Call a fenced Reply answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FencedCaller {
    pub pi: usize,
    pub process: ProcessIdentity,
    pub tid: u64,
    pub tcb: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FencedReply {
    pub caller: FencedCaller,
    pub reply: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceRefusal {
    /// Every slot holds a fenced Reply.
    Capacity,
    /// This exact caller already has a fenced Reply, so a second Call cannot be its own.
    CallerAlreadyFenced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceCommitError {
    /// The reservation does not name a free slot of this table.
    StaleReservation,
    /// Zero is not a Reply capability.
    ZeroReply,
}

/// A free slot reserved for one exact caller. It holds nothing until committed.
#[derive(Debug, PartialEq, Eq)]
pub struct FenceReservation {
    slot: usize,
    caller: FencedCaller,
}

impl FenceReservation {
    pub fn slot(&self) -> usize {
        self.slot
    }
}

pub struct FencedReplyTable<const N: usize> {
    rows: [Option<FencedReply>; N],
}

impl<const N: usize> FencedReplyTable<N> {
    pub const fn new() -> Self {
        Self { rows: [None; N] }
    }

    /// Reserve a slot for `caller` before its Reply leaves root's slot.
    pub fn reserve(&self, caller: FencedCaller) -> Result<FenceReservation, FenceRefusal> {
        if self.fenced(caller).is_some() {
            return Err(FenceRefusal::CallerAlreadyFenced);
        }
        let slot = self
            .rows
            .iter()
            .position(Option::is_none)
            .ok_or(FenceRefusal::Capacity)?;
        Ok(FenceReservation { slot, caller })
    }

    /// Record the exact Reply taken from root's slot under its reservation.
    pub fn commit(
        &mut self,
        reservation: FenceReservation,
        reply: u64,
    ) -> Result<usize, FenceCommitError> {
        if reply == 0 {
            return Err(FenceCommitError::ZeroReply);
        }
        let row = self
            .rows
            .get_mut(reservation.slot)
            .filter(|row| row.is_none())
            .ok_or(FenceCommitError::StaleReservation)?;
        *row = Some(FencedReply { caller: reservation.caller, reply });
        Ok(reservation.slot)
    }

    /// The fenced Reply of exactly this caller, if it has one.
    pub fn fenced(&self, caller: FencedCaller) -> Option<FencedReply> {
        self.rows
            .iter()
            .flatten()
            .copied()
            .find(|row| row.caller == caller)
    }
}

impl<const N: usize> Default for FencedReplyTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_identity::ProcessGeneration;

    fn caller(generation: u64, tid: u64, tcb: u64) -> FencedCaller {
        FencedCaller {
            pi: 3,
            process: ProcessIdentity { pid: 0x44, generation: ProcessGeneration::Hosted(generation) },
            tid,
            tcb,
        }
    }

    #[test]
    fn a_reserved_slot_records_the_exact_caller_and_reply() {
        let mut table = FencedReplyTable::<2>::new();
        let reservation = table.reserve(caller(1, 0x2a, 0x900)).unwrap();
        assert_eq!(table.commit(reservation, 0x77), Ok(0));
        assert_eq!(
            table.fenced(caller(1, 0x2a, 0x900)),
            Some(FencedReply { caller: caller(1, 0x2a, 0x900), reply: 0x77 })
        );
    }

    #[test]
    fn the_same_exact_caller_cannot_be_fenced_twice() {
        let mut table = FencedReplyTable::<2>::new();
        let reservation = table.reserve(caller(1, 0x2a, 0x900)).unwrap();
        table.commit(reservation, 0x77).unwrap();
        assert_eq!(
            table.reserve(caller(1, 0x2a, 0x900)),
            Err(FenceRefusal::CallerAlreadyFenced)
        );
    }

    #[test]
    fn a_later_generation_reusing_the_numeric_pi_and_tid_is_another_caller() {
        let mut table = FencedReplyTable::<2>::new();
        let reservation = table.reserve(caller(1, 0x2a, 0x900)).unwrap();
        table.commit(reservation, 0x77).unwrap();
        assert_eq!(table.fenced(caller(2, 0x2a, 0x900)), None);
        let reservation = table.reserve(caller(2, 0x2a, 0x900)).unwrap();
        assert_eq!(table.commit(reservation, 0x78), Ok(1));
    }

    #[test]
    fn a_rebound_tcb_is_another_caller() {
        let mut table = FencedReplyTable::<2>::new();
        let reservation = table.reserve(caller(1, 0x2a, 0x900)).unwrap();
        table.commit(reservation, 0x77).unwrap();
        assert_eq!(table.fenced(caller(1, 0x2a, 0x901)), None);
    }

    #[test]
    fn a_full_table_refuses_before_any_reply_moves() {
        let mut table = FencedReplyTable::<1>::new();
        let reservation = table.reserve(caller(1, 0x2a, 0x900)).unwrap();
        table.commit(reservation, 0x77).unwrap();
        assert_eq!(table.reserve(caller(1, 0x2b, 0x901)), Err(FenceRefusal::Capacity));
    }

    #[test]
    fn a_zero_reply_or_stale_reservation_is_refused() {
        let mut table = FencedReplyTable::<1>::new();
        let reservation = table.reserve(caller(1, 0x2a, 0x900)).unwrap();
        assert_eq!(table.commit(reservation, 0), Err(FenceCommitError::ZeroReply));
        let first = table.reserve(caller(1, 0x2a, 0x900)).unwrap();
        let second = table.reserve(caller(1, 0x2b, 0x901)).unwrap();
        table.commit(first, 0x77).unwrap();
        assert_eq!(table.commit(second, 0x78), Err(FenceCommitError::StaleReservation));
    }
}
