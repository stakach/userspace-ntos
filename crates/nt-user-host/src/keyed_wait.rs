//! Root-owned keyed-event waiters. Native Reply transport remains with the executive.

use alloc::vec::Vec;
use nt_delay_execution::{Deadline, TimeSnapshot};

#[derive(Clone, Copy)]
pub struct KeyedWaiterRecord<I: Copy + Eq> {
    pub key: u64,
    pub reply_cap: u64,
    pub tid: u64,
    pub deadline: Deadline,
    pub owner: KeyedWaitReplyOwner<I>,
    /// Next attempt to finish an already acknowledged send. This never authorizes a resend.
    pub reconcile_at_100ns: u64,
}

pub struct KeyedWaiterTable<I: Copy + Eq> {
    entries: Vec<Option<KeyedWaiterRecord<I>>>,
    allocation_failures: u64,
    store_failures: u64,
}

impl<I: Copy + Eq> KeyedWaiterTable<I> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            allocation_failures: 0,
            store_failures: 0,
        }
    }

    pub fn reset(&mut self, initial_reserve: usize) -> bool {
        self.entries.clear();
        if self.entries.capacity() < initial_reserve
            && self.entries.try_reserve(initial_reserve).is_err()
        {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return false;
        }
        true
    }

    fn reserve_slot(&mut self) -> Option<usize> {
        if let Some(index) = self.entries.iter().position(Option::is_none) {
            return Some(index);
        }
        if self.entries.len() == self.entries.capacity() {
            if self.entries.try_reserve(1).is_err() {
                self.allocation_failures = self.allocation_failures.saturating_add(1);
                self.store_failures = self.store_failures.saturating_add(1);
                return None;
            }
        }
        let index = self.entries.len();
        self.entries.push(None);
        Some(index)
    }

    pub fn park(&mut self, record: KeyedWaiterRecord<I>) -> bool {
        if record.key == u64::MAX || record.reply_cap == 0 || record.tid == 0
            || record.owner.phase() != KeyedWaitReplyPhase::Parked
        { return false; }
        let Some(index) = self.reserve_slot() else {
            return false;
        };
        self.entries[index] = Some(record);
        true
    }

    pub fn record(&self, slot: usize) -> Option<KeyedWaiterRecord<I>> {
        self.entries.get(slot).copied().flatten()
    }

    pub fn begin_send(&mut self, slot: usize, identity: I) -> Option<KeyedWaiterRecord<I>> {
        let entry = self.entries.get_mut(slot)?.as_mut()?;
        if !entry.owner.begin_send(identity) { return None; }
        Some(*entry)
    }

    pub fn finish_send(
        &mut self, slot: usize, identity: I, acknowledged: bool, now_100ns: u64,
    ) -> Option<KeyedWaiterRecord<I>> {
        let record = self.entries.get_mut(slot)?.as_mut()?;
        if !record.owner.finish_send(identity, acknowledged) { return None; }
        record.reconcile_at_100ns = now_100ns;
        Some(*record)
    }

    pub fn defer_acknowledged_send(
        &mut self, slot: usize, identity: I, retry_at_100ns: u64,
    ) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if record.owner.identity() != identity
            || record.owner.phase() != KeyedWaitReplyPhase::SendAcknowledged
        { return false; }
        record.reconcile_at_100ns = retry_at_100ns;
        true
    }

    pub fn retire_acknowledged_send(
        &mut self, slot: usize, identity: I,
    ) -> Option<KeyedWaiterRecord<I>> {
        let entry = self.entries.get_mut(slot)?;
        let record = entry.as_mut()?;
        if !record.owner.retire_acknowledged_send(identity) { return None; }
        let record = *record;
        *entry = None;
        Some(record)
    }

    pub fn begin_cancel(&mut self, slot: usize, identity: I) -> Option<KeyedWaiterRecord<I>> {
        let entry = self.entries.get_mut(slot)?.as_mut()?;
        if !entry.owner.begin_cancel(identity) { return None; }
        Some(*entry)
    }

    pub fn acknowledge_cancel(&mut self, slot: usize, identity: I, now_100ns: u64) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if !record.owner.acknowledge_cancel(identity) { return false; }
        record.reconcile_at_100ns = now_100ns;
        true
    }

    pub fn acknowledge_private_delete(&mut self, slot: usize, identity: I, now_100ns: u64) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if !record.owner.acknowledge_private_delete(identity) { return false; }
        record.reconcile_at_100ns = now_100ns;
        true
    }

    pub fn private_delete_no_effect(&mut self, slot: usize, identity: I) -> bool {
        self.entries.get_mut(slot).and_then(Option::as_mut)
            .is_some_and(|record| record.owner.private_delete_no_effect(identity))
    }

    pub fn enter_private_delete(&mut self, slot: usize, identity: I) -> bool {
        self.entries.get_mut(slot).and_then(Option::as_mut)
            .is_some_and(|record| record.owner.enter_private_delete(identity))
    }

    pub fn acknowledge_private_retype(&mut self, slot: usize, identity: I, now_100ns: u64) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if !record.owner.acknowledge_private_retype(identity) { return false; }
        record.reconcile_at_100ns = now_100ns;
        true
    }

    pub fn enter_private_retype(&mut self, slot: usize, identity: I) -> bool {
        self.entries.get_mut(slot).and_then(Option::as_mut)
            .is_some_and(|record| record.owner.enter_private_retype(identity))
    }

    pub fn private_retype_no_effect(&mut self, slot: usize, identity: I) -> bool {
        self.entries.get_mut(slot).and_then(Option::as_mut)
            .is_some_and(|record| record.owner.private_retype_no_effect(identity))
    }

    pub fn private_retype_uncertain(&mut self, slot: usize, identity: I) -> bool {
        self.entries.get_mut(slot).and_then(Option::as_mut)
            .is_some_and(|record| record.owner.private_retype_uncertain(identity))
    }

    pub fn defer_cancel(&mut self, slot: usize, identity: I, retry_at_100ns: u64) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if record.owner.identity() != identity || !matches!(record.owner.phase(),
            KeyedWaitReplyPhase::CancelAcknowledged
                | KeyedWaitReplyPhase::PrivateDeleteReady
                | KeyedWaitReplyPhase::PrivateDeleted
                | KeyedWaitReplyPhase::PrivateRetypeEntered
                | KeyedWaitReplyPhase::PrivateRetypeUncertain)
        { return false; }
        record.reconcile_at_100ns = retry_at_100ns;
        true
    }

    pub fn finish_cancel(
        &mut self, slot: usize, identity: I, acknowledged: bool,
    ) -> Option<KeyedWaiterRecord<I>> {
        let entry = self.entries.get_mut(slot)?;
        let record = entry.as_mut()?;
        if !record.owner.finish_cancel(identity, acknowledged) { return None; }
        let record = *record;
        *entry = None;
        Some(record)
    }

    pub fn find_key(&self, key: u64) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.is_some_and(|record| record.key == key))
    }

    pub fn next_deadline(&self, now: TimeSnapshot) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(Option::as_ref)
            .filter_map(|entry| match entry.owner.phase() {
                KeyedWaitReplyPhase::Parked => entry.deadline.monotonic_target(now),
                KeyedWaitReplyPhase::SendAcknowledged
                | KeyedWaitReplyPhase::CancelAcknowledged
                | KeyedWaitReplyPhase::PrivateDeleteReady
                | KeyedWaitReplyPhase::PrivateDeleted
                | KeyedWaitReplyPhase::PrivateRetypeEntered
                | KeyedWaitReplyPhase::PrivateRetypeUncertain => Some(entry.reconcile_at_100ns),
                _ => None,
            })
            .min()
    }

    /// An occupied row retains its exact Reply through an entered or uncertain
    /// effect, including phases that have no retry deadline.
    pub fn has_retained_reply(&self) -> bool {
        self.entries.iter().any(Option::is_some)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn stats(&self) -> (usize, usize, usize, u64, u64) {
        (
            self.entries.iter().filter(|entry| entry.is_some()).count(),
            self.entries.len(),
            self.entries.capacity(),
            self.allocation_failures,
            self.store_failures,
        )
    }
}

/// One keyed wait's exact caller and Reply owner. The native adapter must capture both
/// generations before parking; a numeric key, TID or Reply cap alone is not this identity.
/// The phase is sealed before a native effect, so an ambiguous return cannot replay it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyedWaitReplyOwner<I: Copy + Eq> {
    identity: I,
    phase: KeyedWaitReplyPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyedWaitReplyPhase {
    Parked,
    SendEntered,
    SendAcknowledged,
    SendUncertain,
    CancelEntered,
    CancelAcknowledged,
    PrivateDeleteReady,
    PrivateDeleted,
    PrivateRetypeEntered,
    PrivateRetypeUncertain,
    CancelUncertain,
    Retired,
}

impl<I: Copy + Eq> KeyedWaitReplyOwner<I> {
    pub const fn new(identity: I) -> Self {
        Self {
            identity,
            phase: KeyedWaitReplyPhase::Parked,
        }
    }

    pub const fn identity(&self) -> I {
        self.identity
    }
    pub const fn phase(&self) -> KeyedWaitReplyPhase {
        self.phase
    }

    /// Called only after the adapter validates the same live caller and used Reply generation.
    pub fn begin_send(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::Parked {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::SendEntered;
        true
    }

    /// `acknowledged` means the adapter has an exact transport receipt. Settlement and pool
    /// release are separate; they may need reconciliation without sending again.
    pub fn finish_send(&mut self, observed: I, acknowledged: bool) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::SendEntered {
            return false;
        }
        self.phase = if acknowledged {
            KeyedWaitReplyPhase::SendAcknowledged
        } else {
            KeyedWaitReplyPhase::SendUncertain
        };
        acknowledged
    }

    pub fn retire_acknowledged_send(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::SendAcknowledged {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::Retired;
        true
    }

    /// Cancellation has a different native effect and cannot race or replace an entered send.
    pub fn begin_cancel(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::Parked {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::CancelEntered;
        true
    }

    pub fn acknowledge_cancel(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::CancelEntered {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::CancelAcknowledged;
        true
    }

    pub fn acknowledge_private_delete(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::CancelEntered {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::PrivateDeleted;
        true
    }

    /// A checked Delete refusal left the original Reply in place. Only its exact owner may
    /// re-enter Delete; a successful Delete moves to PrivateDeleted and can never come back.
    pub fn private_delete_no_effect(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::CancelEntered {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::PrivateDeleteReady;
        true
    }

    pub fn enter_private_delete(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::PrivateDeleteReady {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::CancelEntered;
        true
    }

    pub fn acknowledge_private_retype(&mut self, observed: I) -> bool {
        if observed != self.identity || !matches!(self.phase,
            KeyedWaitReplyPhase::PrivateRetypeEntered
                | KeyedWaitReplyPhase::PrivateRetypeUncertain)
        { return false; }
        self.phase = KeyedWaitReplyPhase::CancelAcknowledged;
        true
    }

    pub fn enter_private_retype(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::PrivateDeleted {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::PrivateRetypeEntered;
        true
    }

    pub fn private_retype_no_effect(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::PrivateRetypeEntered {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::PrivateDeleted;
        true
    }

    pub fn private_retype_uncertain(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::PrivateRetypeEntered {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::PrivateRetypeUncertain;
        true
    }

    pub fn finish_cancel(&mut self, observed: I, acknowledged: bool) -> bool {
        if observed != self.identity { return false; }
        if self.phase == KeyedWaitReplyPhase::CancelEntered && !acknowledged {
            self.phase = KeyedWaitReplyPhase::CancelUncertain;
            return false;
        }
        if self.phase != KeyedWaitReplyPhase::CancelAcknowledged || !acknowledged {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::Retired;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{
        KeyedWaitReplyOwner, KeyedWaitReplyPhase as Phase, KeyedWaiterRecord, KeyedWaiterTable,
    };
    use nt_delay_execution::{Deadline, TimeSnapshot};

    fn record(key: u64, deadline: Deadline) -> KeyedWaiterRecord<u64> {
        KeyedWaiterRecord {
            key,
            reply_cap: key + 100,
            tid: key + 200,
            deadline,
            owner: KeyedWaitReplyOwner::new(key + 300),
            reconcile_at_100ns: 0,
        }
    }

    #[test]
    fn cleared_slot_is_reused_without_changing_key_order() {
        let mut table = KeyedWaiterTable::new();
        assert!(table.reset(2));
        assert!(table.park(record(7, Deadline::Infinite)));
        assert!(table.park(record(7, Deadline::Infinite)));
        assert_eq!(table.find_key(7), Some(0));
        assert!(table.begin_send(0, 307).is_some());
        assert!(table.finish_send(0, 307, true, 0).is_some());
        assert!(table.retire_acknowledged_send(0, 307).is_some());
        assert_eq!(table.find_key(7), Some(1));
        assert!(table.park(record(9, Deadline::Infinite)));
        assert_eq!(table.find_key(9), Some(0));
        assert_eq!(table.stats().0, 2);
        assert_eq!(table.len(), 2);
        assert_eq!(table.record(0).unwrap().reply_cap, 109);
    }

    #[test]
    fn earliest_live_deadline_ignores_empty_and_infinite_slots() {
        let mut table = KeyedWaiterTable::new();
        let now = TimeSnapshot {
            monotonic_100ns: 10,
            system_time_100ns: 100,
            clock_generation: 0,
        };
        assert!(table.park(record(1, Deadline::Infinite)));
        assert!(table.park(record(
            2,
            Deadline::Relative {
                monotonic_100ns: 80
            }
        )));
        assert!(table.park(record(
            3,
            Deadline::Absolute {
                system_time_100ns: 130
            }
        )));
        assert_eq!(table.next_deadline(now), Some(40));
        assert!(table.begin_send(2, 303).is_some());
        assert!(table.finish_send(2, 303, true, 0).is_some());
        assert!(table.retire_acknowledged_send(2, 303).is_some());
        assert_eq!(table.next_deadline(now), Some(80));
        assert!(table.begin_cancel(1, 302).is_some());
        assert!(table.acknowledge_cancel(1, 302, 0));
        assert!(table.finish_cancel(1, 302, true).is_some());
        assert_eq!(table.next_deadline(now), None);
    }

    #[test]
    fn table_retains_uncertain_waiter_and_does_not_reschedule_its_deadline() {
        let mut table = KeyedWaiterTable::new();
        let now = TimeSnapshot {
            monotonic_100ns: 10, system_time_100ns: 100, clock_generation: 0,
        };
        assert!(table.park(record(5, Deadline::Relative { monotonic_100ns: 10 })));
        assert_eq!(table.next_deadline(now), Some(10));
        assert!(table.begin_send(0, 304).is_none(), "stale Reply cannot enter a send");
        assert!(table.begin_send(0, 305).is_some());
        assert!(table.finish_send(0, 305, false, 10).is_none());
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::SendUncertain);
        assert_eq!(table.find_key(5), Some(0), "the first waiter fences the same key");
        assert_eq!(table.next_deadline(now), None, "no timer resend after uncertainty");
        assert!(table.begin_send(0, 305).is_none());
        assert!(table.begin_cancel(0, 305).is_none());
        assert_eq!(table.stats().0, 1);
    }

    #[test]
    fn acknowledged_send_retries_only_cleanup_for_the_exact_owner() {
        let mut table = KeyedWaiterTable::new();
        let now = TimeSnapshot {
            monotonic_100ns: 10, system_time_100ns: 100, clock_generation: 0,
        };
        assert!(table.park(record(5, Deadline::Infinite)));
        assert!(table.begin_send(0, 305).is_some());
        assert!(table.finish_send(0, 305, true, 10).is_some());
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::SendAcknowledged);
        assert!(table.begin_send(0, 305).is_none(), "an ACK cannot resend");
        assert!(table.begin_cancel(0, 305).is_none(), "an ACK cannot become a cancel");
        assert_eq!(table.next_deadline(now), Some(10));
        assert!(!table.defer_acknowledged_send(0, 304, 25), "stale Reply");
        assert!(table.defer_acknowledged_send(0, 305, 25));
        assert_eq!(table.next_deadline(now), Some(25));
        assert!(table.retire_acknowledged_send(0, 304).is_none());
        assert!(table.retire_acknowledged_send(0, 305).is_some());
        assert_eq!(table.next_deadline(now), None);
        assert_eq!(table.stats().0, 0);
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Identity {
        caller_generation: u64,
        reply_generation: u64,
    }

    #[test]
    fn uncertain_send_keeps_the_exact_reply_and_refuses_every_replay() {
        let first = Identity {
            caller_generation: 7,
            reply_generation: 11,
        };
        let stale_caller = Identity {
            caller_generation: 6,
            ..first
        };
        let stale_reply = Identity {
            reply_generation: 10,
            ..first
        };
        let mut owner = KeyedWaitReplyOwner::new(first);
        assert!(!owner.begin_send(stale_caller));
        assert!(!owner.begin_send(stale_reply));
        assert_eq!(owner.phase(), Phase::Parked);
        assert!(owner.begin_send(first));
        assert_eq!(owner.phase(), Phase::SendEntered);
        assert!(!owner.begin_send(first));
        assert!(!owner.begin_cancel(first));
        assert!(!owner.finish_send(stale_reply, true));
        assert_eq!(owner.phase(), Phase::SendEntered);
        assert!(!owner.finish_send(first, false));
        assert_eq!(owner.phase(), Phase::SendUncertain);
        assert!(
            !owner.begin_send(first),
            "an entered Reply cannot be sent twice"
        );
        assert!(
            !owner.begin_cancel(first),
            "uncertain send is not a cancellation proof"
        );
        assert!(
            !owner.finish_send(first, true),
            "a late receipt cannot name an old effect"
        );
        assert_eq!(owner.identity(), first);
        assert_eq!(owner.phase(), Phase::SendUncertain);
    }

    #[test]
    fn uncertain_cancel_keeps_the_owner_and_acknowledged_effect_retires_once() {
        let first = Identity {
            caller_generation: 7,
            reply_generation: 11,
        };
        let stale = Identity {
            reply_generation: 12,
            ..first
        };
        let mut cancelled = KeyedWaitReplyOwner::new(first);
        assert!(!cancelled.begin_cancel(stale));
        assert!(cancelled.begin_cancel(first));
        assert!(!cancelled.begin_cancel(first));
        assert!(!cancelled.begin_send(first));
        assert!(!cancelled.finish_cancel(first, false));
        assert_eq!(cancelled.phase(), Phase::CancelUncertain);
        assert!(!cancelled.begin_cancel(first));
        assert!(!cancelled.finish_cancel(first, true));

        let mut sent = KeyedWaitReplyOwner::new(first);
        assert!(sent.begin_send(first));
        assert!(sent.finish_send(first, true));
        assert_eq!(sent.phase(), Phase::SendAcknowledged);
        assert!(!sent.retire_acknowledged_send(stale));
        assert!(sent.retire_acknowledged_send(first));
        assert_eq!(sent.phase(), Phase::Retired);
        assert!(!sent.begin_send(first));
        assert!(!sent.begin_cancel(first));

        let mut stopped = KeyedWaitReplyOwner::new(first);
        assert!(stopped.begin_cancel(first));
        assert!(stopped.acknowledge_cancel(first));
        assert!(stopped.finish_cancel(first, true));
        assert_eq!(stopped.phase(), Phase::Retired);
        assert!(!stopped.begin_send(first));
    }

    #[test]
    fn confirmed_cancel_and_private_delete_retain_only_remaining_effects() {
        let mut table = KeyedWaiterTable::new();
        let now = TimeSnapshot {
            monotonic_100ns: 10, system_time_100ns: 100, clock_generation: 0,
        };
        assert!(table.park(record(5, Deadline::Infinite)));
        assert!(table.begin_cancel(0, 305).is_some());
        assert!(table.acknowledge_cancel(0, 305, 10));
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::CancelAcknowledged);
        assert!(table.begin_cancel(0, 305).is_none());
        assert!(table.finish_cancel(0, 305, false).is_none());
        assert!(table.defer_cancel(0, 305, 25));
        assert_eq!(table.next_deadline(now), Some(25));
        assert!(table.finish_cancel(0, 304, true).is_none());
        assert!(table.finish_cancel(0, 305, true).is_some());

        assert!(table.park(record(6, Deadline::Infinite)));
        assert!(table.begin_cancel(0, 306).is_some());
        assert!(table.acknowledge_private_delete(0, 306, 10));
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::PrivateDeleted);
        assert!(table.begin_cancel(0, 306).is_none());
        assert!(table.enter_private_retype(0, 306));
        assert!(table.private_retype_no_effect(0, 306));
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::PrivateDeleted);
        assert!(table.enter_private_retype(0, 306));
        assert!(table.private_retype_uncertain(0, 306));
        assert!(!table.enter_private_retype(0, 306));
        assert!(table.acknowledge_private_retype(0, 306, 30));
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::CancelAcknowledged);
        assert!(table.finish_cancel(0, 306, true).is_some());

        assert!(table.park(record(7, Deadline::Infinite)));
        assert!(table.begin_cancel(0, 307).is_some());
        assert!(table.private_delete_no_effect(0, 307));
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::PrivateDeleteReady);
        assert!(!table.enter_private_delete(0, 306), "stale Reply generation");
        assert!(table.defer_cancel(0, 307, 40));
        assert_eq!(table.next_deadline(now), Some(40));
        assert!(table.enter_private_delete(0, 307));
        assert!(table.acknowledge_private_delete(0, 307, 40));
        assert!(!table.enter_private_delete(0, 307), "Delete ACK cannot replay");
    }
}
