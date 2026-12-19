//! Root-owned keyed-event waiters. Native Reply transport remains with the executive.

use crate::keyed_event::KeyedEventRendezvous;
use alloc::vec::Vec;
use nt_delay_execution::{Deadline, TimeSnapshot};

#[derive(Clone, Copy)]
pub struct KeyedWaiterRecord<I: Copy + Eq> {
    pub rendezvous: KeyedEventRendezvous,
    pub reply_cap: u64,
    pub tid: u64,
    pub deadline: Deadline,
    pub owner: KeyedWaitReplyOwner<I>,
    /// Monotonic retry boundary for a refused deadline or retained settlement.
    /// Only a still-parked owner may enter a new send; this never authorizes a resend.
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
        if self.has_retained() { return false; }
        self.entries.clear();
        if self.entries.capacity() < initial_reserve
            && self.entries.try_reserve(initial_reserve).is_err()
        {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return false;
        }
        true
    }

    pub fn reserve_slot(&mut self) -> Option<usize> {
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
        if record.reply_cap == 0 || record.tid == 0
            || record.owner.phase() != KeyedWaitReplyPhase::Parked
        { return false; }
        let Some(index) = self.reserve_slot() else {
            return false;
        };
        self.commit_reserved(index, record);
        true
    }

    /// The serialized adapter reserved this vacant slot before retaining the object.
    pub fn commit_reserved(&mut self, slot: usize, record: KeyedWaiterRecord<I>) {
        self.entries[slot] = Some(record);
    }

    pub fn record(&self, slot: usize) -> Option<KeyedWaiterRecord<I>> {
        self.entries.get(slot).copied().flatten()
    }

    pub fn begin_send(&mut self, slot: usize, identity: I) -> Option<KeyedWaiterRecord<I>> {
        let entry = self.entries.get_mut(slot)?.as_mut()?;
        if !entry.owner.begin_send(identity) { return None; }
        Some(*entry)
    }

    /// Pace an expired timeout whose send was refused before entry. Preserve the
    /// original NT deadline (including its clock domain) and the exact parked owner.
    pub fn defer_parked_timeout(
        &mut self, slot: usize, identity: I, now: TimeSnapshot, retry_at_100ns: u64,
    ) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if record.owner.identity() != identity
            || record.owner.phase() != KeyedWaitReplyPhase::Parked
            || !record.deadline.is_due(now)
            || record.reconcile_at_100ns > now.monotonic_100ns
            || retry_at_100ns <= now.monotonic_100ns
        { return false; }
        record.reconcile_at_100ns = retry_at_100ns;
        true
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
        Some(*record)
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
        Some(*record)
    }

    /// A positively settled rendezvous no longer fences another waiter. An entered or
    /// uncertain first match still cannot be replayed or replaced by a different waiter.
    pub fn find_pair(&self, rendezvous: KeyedEventRendezvous) -> Option<usize> {
        self.entries.iter().enumerate().find(|(_, entry)| entry.is_some_and(|record|
            record.rendezvous.pairs_with(rendezvous) && !matches!(record.owner.phase(),
                KeyedWaitReplyPhase::SendAcknowledged | KeyedWaitReplyPhase::CancelAcknowledged
                | KeyedWaitReplyPhase::ObjectReferencePending | KeyedWaitReplyPhase::ObjectReleaseEntered
                | KeyedWaitReplyPhase::Retired)))
            .and_then(|(slot, entry)| entry.filter(|record|
                record.owner.phase() == KeyedWaitReplyPhase::Parked).map(|_| slot))
    }

    /// A checked park refusal never acquired transport authority. Keep only the reference
    /// settlement, even when the caller proceeds with an ordinary syscall Reply.
    pub fn rollback_unparked(&mut self, slot: usize, identity: I, now_100ns: u64) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if !record.owner.rollback_unparked(identity) { return false; }
        record.reconcile_at_100ns = now_100ns;
        true
    }

    /// Seal the object decrement before entering it. A missing terminal receipt must retain
    /// the row without ever replaying a possibly effective decrement.
    pub fn begin_object_release(&mut self, slot: usize, identity: I) -> bool {
        self.entries.get_mut(slot).and_then(Option::as_mut)
            .is_some_and(|record| record.owner.begin_object_release(identity))
    }

    pub fn defer_object_reference(&mut self, slot: usize, identity: I, retry_at_100ns: u64) -> bool {
        let Some(record) = self.entries.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        if !record.owner.object_release_no_effect(identity) { return false; }
        record.reconcile_at_100ns = retry_at_100ns;
        true
    }

    /// Called only after the checked object-reference decrement succeeds.
    pub fn retire_object_reference(&mut self, slot: usize, identity: I) -> bool {
        let Some(entry) = self.entries.get_mut(slot) else { return false; };
        let Some(record) = entry.as_mut() else { return false; };
        if !record.owner.retire_object_reference(identity) { return false; }
        *entry = None;
        true
    }

    pub fn next_deadline(&self, now: TimeSnapshot) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(Option::as_ref)
            .filter_map(|entry| match entry.owner.phase() {
                KeyedWaitReplyPhase::Parked => entry.deadline.monotonic_target(now)
                    .map(|target| target.max(entry.reconcile_at_100ns)),
                KeyedWaitReplyPhase::SendAcknowledged
                | KeyedWaitReplyPhase::CancelAcknowledged
                | KeyedWaitReplyPhase::PrivateDeleteReady
                | KeyedWaitReplyPhase::PrivateDeleted
                | KeyedWaitReplyPhase::PrivateRetypeEntered
                | KeyedWaitReplyPhase::PrivateRetypeUncertain
                | KeyedWaitReplyPhase::ObjectReferencePending => Some(entry.reconcile_at_100ns),
                _ => None,
            })
            .min()
    }

    pub fn has_retained(&self) -> bool {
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
    // The Reply was positively released (or parking refused before any transfer). Only
    // the generation-qualified object reference remains. The numeric Reply may be reused.
    ObjectReferencePending,
    ObjectReleaseEntered,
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
        self.phase = KeyedWaitReplyPhase::ObjectReferencePending;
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
        self.phase = KeyedWaitReplyPhase::ObjectReferencePending;
        true
    }

    pub fn rollback_unparked(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::Parked {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::ObjectReferencePending;
        true
    }

    pub fn begin_object_release(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::ObjectReferencePending {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::ObjectReleaseEntered;
        true
    }

    pub fn object_release_no_effect(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::ObjectReleaseEntered {
            return false;
        }
        self.phase = KeyedWaitReplyPhase::ObjectReferencePending;
        true
    }

    pub fn retire_object_reference(&mut self, observed: I) -> bool {
        if observed != self.identity || self.phase != KeyedWaitReplyPhase::ObjectReleaseEntered {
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
    use crate::keyed_event::{KeyedEventRendezvous, KeyedEventSide};
    use crate::process_identity::{ProcessGeneration, ProcessIdentity};
    use nt_delay_execution::{Deadline, TimeSnapshot};

    fn rendezvous(key: u64, side: KeyedEventSide) -> KeyedEventRendezvous {
        KeyedEventRendezvous::admit(71, ProcessIdentity {
            pid: 23, generation: ProcessGeneration::Hosted(73),
        }, key * 2, 3, side).unwrap()
    }

    fn partner(key: u64) -> KeyedEventRendezvous { rendezvous(key, KeyedEventSide::Release) }

    fn record(key: u64, deadline: Deadline) -> KeyedWaiterRecord<u64> {
        KeyedWaiterRecord {
            rendezvous: rendezvous(key, KeyedEventSide::Wait),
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
        assert_eq!(table.find_pair(partner(7)), Some(0));
        assert!(table.begin_send(0, 307).is_some());
        assert!(table.finish_send(0, 307, true, 0).is_some());
        assert!(table.retire_acknowledged_send(0, 307).is_some());
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::ObjectReferencePending);
        assert!(table.begin_object_release(0, 307));
        assert!(table.retire_object_reference(0, 307));
        assert_eq!(table.find_pair(partner(7)), Some(1));
        assert!(table.park(record(9, Deadline::Infinite)));
        assert_eq!(table.find_pair(partner(9)), Some(0));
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
        assert_eq!(table.record(2).unwrap().owner.phase(), Phase::ObjectReferencePending);
        assert!(table.begin_object_release(2, 303));
        assert!(table.retire_object_reference(2, 303));
        assert_eq!(table.next_deadline(now), Some(80));
        assert!(table.begin_cancel(1, 302).is_some());
        assert!(table.acknowledge_cancel(1, 302, 0));
        assert!(table.finish_cancel(1, 302, true).is_some());
        assert_eq!(table.record(1).unwrap().owner.phase(), Phase::ObjectReferencePending);
        assert!(table.begin_object_release(1, 302));
        assert!(table.retire_object_reference(1, 302));
        assert_eq!(table.next_deadline(now), None);
    }

    #[test]
    fn parked_timeout_retry_preserves_absolute_clock_projection_and_exact_owner() {
        let mut table = KeyedWaiterTable::new();
        let due = TimeSnapshot {
            monotonic_100ns: 10, system_time_100ns: 130, clock_generation: 0,
        };
        let deadline = Deadline::Absolute { system_time_100ns: 130 };
        assert!(table.park(record(5, deadline)));
        assert!(table.park(record(6, Deadline::Infinite)));
        assert!(!table.defer_parked_timeout(0, 304, due, 25));
        assert!(!table.defer_parked_timeout(1, 306, due, 25));
        assert!(!table.defer_parked_timeout(0, 305, due, 10));
        assert!(table.defer_parked_timeout(0, 305, due, 25));
        assert_eq!(table.record(0).unwrap().deadline, deadline);
        assert_eq!(table.next_deadline(due), Some(25));

        let adjusted = TimeSnapshot {
            monotonic_100ns: 11, system_time_100ns: 50, clock_generation: 1,
        };
        assert_eq!(table.next_deadline(adjusted), Some(91));
        assert!(!table.defer_parked_timeout(0, 305, adjusted, 100));
        let due_again = TimeSnapshot {
            monotonic_100ns: 12, system_time_100ns: 140, clock_generation: 2,
        };
        assert_eq!(table.next_deadline(due_again), Some(25));
        assert!(!table.defer_parked_timeout(0, 305, due_again, 30));
        assert!(table.begin_send(0, 305).is_some());
        assert!(!table.defer_parked_timeout(0, 305, due_again, 30));
        assert_eq!(table.next_deadline(due_again), None);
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
        assert_eq!(table.find_pair(partner(5)), None, "the first uncertain waiter fences the same rendezvous");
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
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::ObjectReferencePending);
        assert!(table.begin_object_release(0, 305));
        assert!(table.retire_object_reference(0, 305));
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
        assert_eq!(sent.phase(), Phase::ObjectReferencePending);
        assert!(sent.begin_object_release(first));
        assert!(sent.retire_object_reference(first));
        assert_eq!(sent.phase(), Phase::Retired);
        assert!(!sent.begin_send(first));
        assert!(!sent.begin_cancel(first));

        let mut stopped = KeyedWaitReplyOwner::new(first);
        assert!(stopped.begin_cancel(first));
        assert!(stopped.acknowledge_cancel(first));
        assert!(stopped.finish_cancel(first, true));
        assert_eq!(stopped.phase(), Phase::ObjectReferencePending);
        assert!(stopped.begin_object_release(first));
        assert!(stopped.retire_object_reference(first));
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
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::ObjectReferencePending);
        assert!(table.begin_object_release(0, 305));
        assert!(table.retire_object_reference(0, 305));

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
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::ObjectReferencePending);
        assert!(table.begin_object_release(0, 306));
        assert!(table.retire_object_reference(0, 306));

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

    #[test]
    fn object_only_row_is_not_matchable_or_reusable_before_reference_settlement() {
        let mut table = KeyedWaiterTable::new();
        let now = TimeSnapshot { monotonic_100ns: 10, system_time_100ns: 100,
            clock_generation: 0 };
        assert!(table.park(record(5, Deadline::Infinite)));
        assert!(table.park(record(5, Deadline::Infinite)));
        assert!(table.begin_send(0, 305).is_some());
        assert!(table.finish_send(0, 305, true, 10).is_some());
        assert!(table.retire_acknowledged_send(0, 305).is_some());
        assert!(table.begin_object_release(0, 305));
        assert!(table.defer_object_reference(0, 305, 25));
        assert_eq!(table.next_deadline(now), Some(25));
        assert_eq!(table.find_pair(partner(5)), Some(1));
        assert!(table.begin_send(0, 305).is_none());
        assert!(table.begin_cancel(0, 305).is_none());
        assert!(!table.retire_object_reference(0, 306));
        assert_eq!(table.reserve_slot(), Some(2));
        assert!(table.begin_object_release(0, 305));
        assert!(table.retire_object_reference(0, 305));
        assert_eq!(table.reserve_slot(), Some(0));
    }

    #[test]
    fn refused_park_rolls_back_only_the_exact_object_reference() {
        let mut table = KeyedWaiterTable::new();
        assert!(table.park(record(5, Deadline::Infinite)));
        assert!(!table.rollback_unparked(0, 306, 10));
        assert!(table.rollback_unparked(0, 305, 10));
        assert_eq!(table.find_pair(partner(5)), None);
        assert!(table.begin_send(0, 305).is_none());
        assert!(table.begin_cancel(0, 305).is_none());
        assert!(table.begin_object_release(0, 305));
        assert!(table.retire_object_reference(0, 305));
    }

    #[test]
    fn reset_cannot_discard_an_entered_object_decrement() {
        let mut table = KeyedWaiterTable::new();
        assert!(table.park(record(5, Deadline::Infinite)));
        assert!(table.rollback_unparked(0, 305, 10));
        assert!(table.begin_object_release(0, 305));
        assert!(!table.reset(16));
        assert_eq!(table.record(0).unwrap().owner.phase(), Phase::ObjectReleaseEntered);
        assert!(!table.begin_object_release(0, 305));
        assert!(!table.retire_object_reference(0, 306));
        assert!(table.retire_object_reference(0, 305));
        assert!(!table.has_retained());
        assert!(table.reset(16));
    }
}
