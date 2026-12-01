#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::{
    convert::Infallible,
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_QUEUE_IDENTITY: AtomicU64 = AtomicU64::new(1);

pub use nt_time::{Deadline, TimeSnapshot};

mod calibrated_tsc;
pub use calibrated_tsc::{CalibratedTscEpoch, TscClockError};

#[cfg(test)]
mod calibrated_tsc_tests;

mod split_counter;
pub use split_counter::read_split_counter;

mod disciplined_tsc;
pub use disciplined_tsc::{
    DisciplinedTsc, MonotonicTime, Published, ReferenceSample, TscObservation, TscPhase, TscRead,
    CHECK_INTERVAL_100NS, CHECK_READS, CLEAN_WINDOWS_TO_ADMIT, FORGIVENESS_WINDOWS,
    MAX_BRACKET_100NS, MAX_EXCURSIONS, RATE_TOLERANCE_PPM, RATE_WINDOW_100NS,
};

#[cfg(test)]
mod disciplined_tsc_tests;

pub fn due_time(interval: i64, monotonic_now: u64, system_now: u64) -> Deadline {
    Deadline::from_nt_timeout(
        Some(interval),
        TimeSnapshot {
            monotonic_100ns: monotonic_now,
            system_time_100ns: system_now,
            clock_generation: 0,
        },
    )
}

pub fn ticks_to_100ns(ticks: u64, period_fs: u64) -> u64 {
    ((ticks as u128 * period_fs as u128) / 100_000_000u128).min(u64::MAX as u128) as u64
}

pub fn counter_epoch_offset(epoch_now_100ns: u64, counter_now_100ns: u64) -> i64 {
    let delta = epoch_now_100ns as i128 - counter_now_100ns as i128;
    if delta > i64::MAX as i128 {
        i64::MAX
    } else if delta < i64::MIN as i128 {
        i64::MIN
    } else {
        delta as i64
    }
}

pub fn epoch_time_from_counter(counter_now_100ns: u64, offset_100ns: i64) -> u64 {
    if offset_100ns >= 0 {
        counter_now_100ns.saturating_add(offset_100ns as u64)
    } else {
        counter_now_100ns.saturating_sub(offset_100ns.unsigned_abs())
    }
}

pub fn counter_time_from_epoch(epoch_time_100ns: u64, offset_100ns: i64) -> u64 {
    if offset_100ns >= 0 {
        epoch_time_100ns.saturating_sub(offset_100ns as u64)
    } else {
        epoch_time_100ns.saturating_add(offset_100ns.unsigned_abs())
    }
}

pub fn hundred_ns_to_ticks_ceil(value: u64, period_fs: u64) -> u64 {
    if value == 0 || period_fs == 0 {
        return 0;
    }
    let numerator = value as u128 * 100_000_000u128;
    numerator.div_ceil(period_fs as u128).min(u64::MAX as u128) as u64
}

pub fn timer_arm_target_ticks(
    deadline_100ns: u64,
    period_fs: u64,
    now_ticks: u64,
    min_delta_ticks: u64,
) -> u64 {
    let deadline_ticks = hundred_ns_to_ticks_ceil(deadline_100ns, period_fs);
    deadline_ticks.max(now_ticks.saturating_add(min_delta_ticks.max(1)))
}

pub fn timer_min_delta_ticks(min_delta_100ns: u64, period_fs: u64, floor_ticks: u64) -> u64 {
    hundred_ns_to_ticks_ceil(min_delta_100ns, period_fs)
        .max(floor_ticks)
        .max(1)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitDiagnostic {
    pub process_id: u64,
    pub process_generation: u64,
    pub thread_generation: u64,
    pub process_index: usize,
    pub parked_at_100ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitActivation {
    pub process: nt_types::ProcessIdentity,
    pub thread_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitOwner<E = Infallible> {
    RootReply(NonZeroU64),
    /// A route-owned wait selected by an executor on due delivery. The `E` value can identify
    /// a deferred CALLS row; it does not imply a physical worker remains occupied while waiting.
    Executor(E),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Waiter<E = Infallible> {
    pub deadline: Deadline,
    pub sequence: u64,
    pub owner: WaitOwner<E>,
    pub thread_id: u64,
    pub badge: u64,
    /// Required lifetime authority. The diagnostic below is optional timing only.
    pub activation: WaitActivation,
    /// Copied timing only; queue ordering and wake admission never inspect it.
    pub observation: Option<WaitDiagnostic>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WaitPhase {
    ReservedExecutor,
    Waiting,
    DueEntered,
    CancelEntered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WaitSlot<E> {
    waiter: Waiter<E>,
    phase: WaitPhase,
    due_attempt: u64,
}

/// A due effect entered for this exact queue record. Only the queue can mint it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DueClaim<E = Infallible> {
    queue_identity: u64,
    waiter: Waiter<E>,
    due_attempt: u64,
}

impl<E: Copy> DueClaim<E> {
    pub const fn waiter(self) -> Waiter<E> {
        self.waiter
    }
}

/// A cancellation effect entered for this exact queue record. Only the queue can mint it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CancelClaim<E = Infallible> {
    queue_identity: u64,
    waiter: Waiter<E>,
}

/// Capacity and a nonwrapping ticket reserved for one executor wait before its hosted Reply
/// is parked. The row is invisible to due selection until that exact park is checked.
#[must_use = "activate after checked Reply park or retain through a proven no-effect abort"]
#[derive(Debug)]
pub struct ExecutorWaitReservation<E> {
    queue_identity: u64,
    sequence: u64,
    _owner: core::marker::PhantomData<E>,
}

impl<E> ExecutorWaitReservation<E> {
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub const fn queue_identity(&self) -> u64 {
        self.queue_identity
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorReserveError {
    WrongOwner,
    InvalidActivation,
    Insert(InsertError),
}

impl<E: Copy> CancelClaim<E> {
    pub const fn waiter(self) -> Waiter<E> {
        self.waiter
    }
}

pub struct Queue<E = Infallible> {
    slots: Vec<Option<WaitSlot<E>>>,
    identity: u64,
    next_sequence: u64,
    next_due_attempt: u64,
    allocation_failures: u64,
    store_failures: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InsertError {
    IdentityExhausted,
    SequenceExhausted,
    Capacity,
}

impl<E: Copy + Eq> Queue<E> {
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            identity: 0,
            next_sequence: 1,
            next_due_attempt: 1,
            allocation_failures: 0,
            store_failures: 0,
        }
    }

    /// Physical instance identity exists only after this queue has published its first waiter.
    /// It is a selector to pair a parked ticket with this queue, not authority over a row.
    pub fn identity(&self) -> Option<NonZeroU64> {
        NonZeroU64::new(self.identity)
    }

    /// Reserve total record capacity without discarding waiters or restarting FIFO identity.
    pub fn reserve_capacity(&mut self, minimum: usize) -> bool {
        if self.slots.capacity() < minimum {
            // Vec reservation is relative to length, not existing capacity.
            let additional = minimum - self.slots.len();
            if self.slots.try_reserve(additional).is_err() {
                self.allocation_failures = self.allocation_failures.saturating_add(1);
                return false;
            }
        }
        true
    }

    /// Store a waiter and return its exact, nonzero queue ticket.
    pub fn insert(&mut self, waiter: Waiter<E>) -> Result<u64, InsertError> {
        self.insert_with_identity_source(waiter, &NEXT_QUEUE_IDENTITY)
    }

    fn insert_with_identity_source(
        &mut self,
        waiter: Waiter<E>,
        source: &AtomicU64,
    ) -> Result<u64, InsertError> {
        self.store_with_phase(waiter, WaitPhase::Waiting, source)
    }

    fn store_with_phase(
        &mut self,
        mut waiter: Waiter<E>,
        phase: WaitPhase,
        source: &AtomicU64,
    ) -> Result<u64, InsertError> {
        let Some(next_sequence) = self.next_sequence.checked_add(1) else {
            self.store_failures = self.store_failures.saturating_add(1);
            return Err(InsertError::SequenceExhausted);
        };
        let issued_sequence = self.next_sequence;
        let free_slot = self.slots.iter().position(Option::is_none);
        if free_slot.is_none()
            && self.slots.len() == self.slots.capacity()
            && self.slots.try_reserve(1).is_err()
        {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            self.store_failures = self.store_failures.saturating_add(1);
            return Err(InsertError::Capacity);
        }
        if self.identity == 0 {
            let identity = source.try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                if next == 0 {
                    None
                } else {
                    next.checked_add(1)
                }
            });
            let Ok(identity) = identity else {
                self.store_failures = self.store_failures.saturating_add(1);
                return Err(InsertError::IdentityExhausted);
            };
            self.identity = identity;
        }
        waiter.sequence = issued_sequence;
        self.next_sequence = next_sequence;
        let entry = Some(WaitSlot {
            waiter,
            phase,
            due_attempt: 0,
        });
        if let Some(slot) = free_slot {
            self.slots[slot] = entry;
        } else {
            self.slots.push(entry);
        }
        Ok(issued_sequence)
    }

    /// Issue an exact queue ticket and reserve storage without making the wait timer-visible.
    /// The caller must retain the returned reservation across a possible private Call effect.
    pub fn reserve_executor_wait(
        &mut self,
        waiter: Waiter<E>,
    ) -> Result<ExecutorWaitReservation<E>, ExecutorReserveError> {
        if !matches!(waiter.owner, WaitOwner::Executor(_)) {
            return Err(ExecutorReserveError::WrongOwner);
        }
        if waiter.thread_id == 0 || waiter.activation.thread_generation == 0 {
            return Err(ExecutorReserveError::InvalidActivation);
        }
        let sequence = self
            .store_with_phase(waiter, WaitPhase::ReservedExecutor, &NEXT_QUEUE_IDENTITY)
            .map_err(ExecutorReserveError::Insert)?;
        Ok(ExecutorWaitReservation {
            queue_identity: self.identity,
            sequence,
            _owner: core::marker::PhantomData,
        })
    }

    /// Read only the current reserved row; a copied sequence is not enough to enter a worker.
    pub fn reserved_executor_waiter(
        &self,
        reservation: &ExecutorWaitReservation<E>,
    ) -> Option<Waiter<E>> {
        if self.identity == 0 || self.identity != reservation.queue_identity {
            return None;
        }
        self.slots
            .iter()
            .flatten()
            .find(|slot| {
                slot.phase == WaitPhase::ReservedExecutor
                    && slot.waiter.sequence == reservation.sequence
            })
            .map(|slot| slot.waiter)
    }

    /// Publish a reserved timer only after its native owner checked that the hosted Reply was
    /// parked. An uncertain park keeps the reservation instead.
    ///
    /// # Safety
    /// The caller must have retained the exact hosted Reply and positively checked its native
    /// park. No private worker Call may be inferred from the hosted Reply park.
    pub unsafe fn activate_reserved_executor_after_park(
        &mut self,
        reservation: ExecutorWaitReservation<E>,
        expected_owner: E,
        expected_activation: WaitActivation,
    ) -> Result<Waiter<E>, ExecutorWaitReservation<E>> {
        if self.identity == 0 || self.identity != reservation.queue_identity {
            return Err(reservation);
        }
        let Some(slot) = self.slots.iter_mut().flatten().find(|slot| {
            slot.phase == WaitPhase::ReservedExecutor
                && slot.waiter.sequence == reservation.sequence
                && slot.waiter.owner == WaitOwner::Executor(expected_owner)
                && slot.waiter.activation == expected_activation
        }) else {
            return Err(reservation);
        };
        slot.phase = WaitPhase::Waiting;
        Ok(slot.waiter)
    }

    /// Undo only a still-reserved row when no private Call was entered. Its issued sequence
    /// remains spent, so a later replacement cannot be reached by the old ticket.
    ///
    /// # Safety
    /// The caller must prove that no worker Call, timer wake, or hosted Reply send was entered.
    /// Detaching root's Reply selector is allowed only while a durable owner retains that Reply
    /// and can finish an exact no-effect abort without replay.
    pub unsafe fn remove_reserved_executor_no_effect(
        &mut self,
        reservation: ExecutorWaitReservation<E>,
        expected_owner: E,
        expected_activation: WaitActivation,
    ) -> Result<Waiter<E>, ExecutorWaitReservation<E>> {
        if self.identity == 0 || self.identity != reservation.queue_identity {
            return Err(reservation);
        }
        let Some(slot) = self.slots.iter_mut().find(|slot| {
            slot.as_ref().is_some_and(|slot| {
                slot.phase == WaitPhase::ReservedExecutor
                    && slot.waiter.sequence == reservation.sequence
                    && slot.waiter.owner == WaitOwner::Executor(expected_owner)
                    && slot.waiter.activation == expected_activation
            })
        }) else {
            return Err(reservation);
        };
        Ok(slot.take().expect("checked reserved row").waiter)
    }

    pub fn next_deadline(&self, now: TimeSnapshot) -> Option<u64> {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| slot.phase == WaitPhase::Waiting)
            .filter_map(|slot| slot.waiter.deadline.monotonic_target(now))
            .min()
    }

    /// Read the queue-issued entry only before a due or cancellation effect has
    /// entered. A copied sequence alone is not authority to start a worker timer.
    pub fn waiting_by_sequence(&self, sequence: u64) -> Option<Waiter<E>> {
        if sequence == 0 {
            return None;
        }
        self.slots
            .iter()
            .flatten()
            .find(|slot| slot.phase == WaitPhase::Waiting && slot.waiter.sequence == sequence)
            .map(|slot| slot.waiter)
    }

    /// Claim the oldest due owner without releasing it. A failed or uncertain
    /// native effect keeps this phase and cannot rearm or resend it.
    pub fn begin_due(&mut self, now: TimeSnapshot) -> Option<DueClaim<E>> {
        self.begin_due_matching(now, |_| true)
    }

    /// Root may enter only a due row that owns a hosted Reply. An earlier executor
    /// row remains waiting for its own timer route and cannot hide a later root row.
    pub fn begin_root_due(&mut self, now: TimeSnapshot) -> Option<DueClaim<E>> {
        self.begin_due_matching(now, |waiter| {
            matches!(waiter.owner, WaitOwner::RootReply(_))
        })
    }

    /// A timer worker may claim only an executor-owned wait. An earlier root Reply remains
    /// available to the root path and cannot become a worker terminal by accident.
    pub fn begin_executor_due(&mut self, now: TimeSnapshot) -> Option<DueClaim<E>> {
        self.begin_due_matching(now, |waiter| matches!(waiter.owner, WaitOwner::Executor(_)))
    }

    /// Claim only this queue's exact waiting executor row. A copied waiter from another
    /// queue or an earlier activation cannot enter a different due row on mismatch.
    pub fn begin_executor_due_exact(
        &mut self,
        queue_identity: NonZeroU64,
        now: TimeSnapshot,
        expected: Waiter<E>,
    ) -> Option<DueClaim<E>> {
        if self.identity != queue_identity.get()
            || !matches!(expected.owner, WaitOwner::Executor(_))
        {
            return None;
        }
        self.begin_due_matching(now, |waiter| waiter == expected)
    }

    fn begin_due_matching(
        &mut self,
        now: TimeSnapshot,
        matches_waiter: impl Fn(Waiter<E>) -> bool,
    ) -> Option<DueClaim<E>> {
        if self.identity == 0 {
            return None;
        }
        let index = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                slot.filter(|slot| slot.phase == WaitPhase::Waiting)
                    .map(|slot| (index, slot.waiter))
            })
            .filter(|(_, waiter)| matches_waiter(*waiter) && waiter.deadline.is_due(now))
            .min_by_key(|(_, waiter)| (waiter.deadline.ordering_key(now), waiter.sequence))
            .map(|(index, _)| index)?;
        let next_attempt = self.next_due_attempt.checked_add(1)?;
        let slot = self.slots[index].as_mut()?;
        let due_attempt = self.next_due_attempt;
        self.next_due_attempt = next_attempt;
        slot.phase = WaitPhase::DueEntered;
        slot.due_attempt = due_attempt;
        Some(DueClaim {
            queue_identity: self.identity,
            waiter: slot.waiter,
            due_attempt,
        })
    }

    /// Confirm that this queue still owns the exact due-entered claim. A Stop
    /// may move the same retained waiter into CancelEntered before the worker
    /// effect is attempted; its old DueClaim must then cease to select a wake.
    pub fn due_claim_is_current(&self, claim: DueClaim<E>) -> bool {
        if self.identity == 0 || claim.queue_identity != self.identity {
            return false;
        }
        self.slots.iter().flatten().any(|slot| {
            slot.phase == WaitPhase::DueEntered
                && slot.waiter == claim.waiter
                && slot.due_attempt == claim.due_attempt
        })
    }

    /// Reoffer one executor due claim when the table proves its private Call had no effect.
    /// The original sequence and activation remain unchanged. Cancellation, a replacement row,
    /// or a foreign queue cannot be reopened by this claim.
    ///
    /// # Safety
    /// The exact native worker job must have returned a no-effect receipt; no timer result or
    /// hosted Reply send may have entered for this claim.
    pub unsafe fn reoffer_executor_due_no_effect(&mut self, claim: DueClaim<E>) -> bool {
        if !matches!(claim.waiter.owner, WaitOwner::Executor(_))
            || self.next_due_attempt.checked_add(1).is_none()
            || !self.due_claim_is_current(claim)
        {
            return false;
        }
        let Some(slot) = self.slots.iter_mut().flatten().find(|slot| {
            slot.phase == WaitPhase::DueEntered
                && slot.waiter == claim.waiter
                && slot.due_attempt == claim.due_attempt
        }) else {
            return false;
        };
        slot.phase = WaitPhase::Waiting;
        true
    }

    /// A native root wake may use only the Reply owned by this exact entered claim.
    /// Executor rows stay in the same queue without becoming root Reply authority.
    pub fn checked_root_reply_due(&self, claim: DueClaim<E>) -> Option<NonZeroU64> {
        if !self.due_claim_is_current(claim) {
            return None;
        }
        match claim.waiter.owner {
            WaitOwner::RootReply(reply) => Some(reply),
            WaitOwner::Executor(_) => None,
        }
    }

    /// Select only the lifetime currently being torn down, even if its TID was recycled.
    pub fn oldest_thread_exact(
        &self,
        thread_id: u64,
        activation: WaitActivation,
    ) -> Option<Waiter<E>> {
        self.oldest_thread_exact_matching(thread_id, activation, |_| true)
    }

    /// Root teardown may cancel its own Reply rows without entering an earlier
    /// executor row. The executor row still prevents the thread from retiring.
    pub fn oldest_root_thread_exact(
        &self,
        thread_id: u64,
        activation: WaitActivation,
    ) -> Option<Waiter<E>> {
        self.oldest_thread_exact_matching(thread_id, activation, |owner| {
            matches!(owner, WaitOwner::RootReply(_))
        })
    }

    fn oldest_thread_exact_matching(
        &self,
        thread_id: u64,
        activation: WaitActivation,
        matches_owner: impl Fn(WaitOwner<E>) -> bool,
    ) -> Option<Waiter<E>> {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| {
                slot.waiter.thread_id == thread_id
                    && slot.waiter.activation == activation
                    && slot.phase != WaitPhase::CancelEntered
                    && matches_owner(slot.waiter.owner)
            })
            .min_by_key(|slot| slot.waiter.sequence)
            .map(|slot| slot.waiter)
    }

    /// A native Stop may cancel a due effect that was already entered. Its exact owner stays
    /// retained until cancellation is positively acknowledged.
    pub fn begin_cancel_exact(&mut self, waiter: Waiter<E>) -> Option<CancelClaim<E>> {
        if self.identity == 0 {
            return None;
        }
        let slot = self
            .slots
            .iter_mut()
            .flatten()
            .find(|slot| slot.waiter == waiter)?;
        if matches!(
            slot.phase,
            WaitPhase::ReservedExecutor | WaitPhase::CancelEntered
        ) {
            return None;
        }
        slot.phase = WaitPhase::CancelEntered;
        Some(CancelClaim {
            queue_identity: self.identity,
            waiter: slot.waiter,
        })
    }

    /// Enter cancellation only for this queue's exact waiting executor row. An entered due
    /// effect must settle through its worker; changing it to CancelEntered would invalidate
    /// the due claim while its private Call and hosted Reply remain outstanding.
    pub fn begin_executor_cancel_waiting_exact(
        &mut self,
        queue_identity: NonZeroU64,
        waiter: Waiter<E>,
    ) -> Option<CancelClaim<E>> {
        if self.identity != queue_identity.get() || !matches!(waiter.owner, WaitOwner::Executor(_))
        {
            return None;
        }
        let slot = self
            .slots
            .iter_mut()
            .flatten()
            .find(|slot| slot.waiter == waiter && slot.phase == WaitPhase::Waiting)?;
        slot.phase = WaitPhase::CancelEntered;
        Some(CancelClaim {
            queue_identity: self.identity,
            waiter: slot.waiter,
        })
    }

    /// Confirm that this queue still retains the exact entered cancellation. A copied claim
    /// from another queue or a retired row cannot authorize an executor teardown effect.
    pub fn cancel_claim_is_current(&self, claim: CancelClaim<E>) -> bool {
        if self.identity == 0 || claim.queue_identity != self.identity {
            return false;
        }
        self.slots
            .iter()
            .flatten()
            .any(|slot| slot.phase == WaitPhase::CancelEntered && slot.waiter == claim.waiter)
    }

    /// A native root cancellation may use only its current RootReply owner.
    pub fn checked_root_reply_cancel(&self, claim: CancelClaim<E>) -> Option<NonZeroU64> {
        if !self.cancel_claim_is_current(claim) {
            return None;
        }
        match claim.waiter.owner {
            WaitOwner::RootReply(reply) => Some(reply),
            WaitOwner::Executor(_) => None,
        }
    }

    /// A positive due receipt may retire only the same due-entered activation.
    pub fn finish_due_exact(&mut self, claim: DueClaim<E>, completed: bool) -> Option<Waiter<E>> {
        if !completed || self.identity == 0 || claim.queue_identity != self.identity {
            return None;
        }
        let slot = self.slots.iter_mut().find(|slot| {
            slot.as_ref().is_some_and(|slot| {
                slot.waiter == claim.waiter
                    && slot.phase == WaitPhase::DueEntered
                    && slot.due_attempt == claim.due_attempt
            })
        })?;
        slot.take().map(|slot| slot.waiter)
    }

    /// A positive Stop/cancel receipt may retire only the same cancel-entered activation.
    pub fn finish_cancel_exact(
        &mut self,
        claim: CancelClaim<E>,
        completed: bool,
    ) -> Option<Waiter<E>> {
        if !completed || self.identity == 0 || claim.queue_identity != self.identity {
            return None;
        }
        let slot = self.slots.iter_mut().find(|slot| {
            slot.as_ref().is_some_and(|slot| {
                slot.waiter == claim.waiter && slot.phase == WaitPhase::CancelEntered
            })
        })?;
        slot.take().map(|slot| slot.waiter)
    }

    pub fn has_thread_exact(&self, waiter: Waiter<E>) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|slot| slot.waiter == waiter)
    }

    /// Read-only teardown preflight: a thread with no delay owner needs no activation lookup.
    pub fn has_thread_id(&self, thread_id: u64) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|slot| slot.waiter.thread_id == thread_id)
    }

    pub fn has_thread_activation(&self, thread_id: u64, activation: WaitActivation) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|slot| slot.waiter.thread_id == thread_id && slot.waiter.activation == activation)
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(|slot| slot.is_none())
    }

    pub fn records(&self) -> usize {
        self.slots.len()
    }

    pub fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub fn allocation_failures(&self) -> u64 {
        self.allocation_failures
    }

    pub fn store_failures(&self) -> u64 {
        self.store_failures
    }

    pub fn has_badge_other_than(&self, badge: u64) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|slot| slot.waiter.badge != badge)
    }
}

impl<E: Copy + Eq> Default for Queue<E> {
    fn default() -> Self {
        Self::new()
    }
}

// Existing ordering and capacity tests use positively acknowledged transitions. These helpers
// keep that fixture concise while production must enter and finish an exact effect separately.
#[cfg(test)]
impl<E: Copy + Eq> Queue<E> {
    fn pop_due(&mut self, now: TimeSnapshot) -> Option<Waiter<E>> {
        let claim = self.begin_due(now)?;
        self.finish_due_exact(claim, true)
    }

    fn pop_thread(&mut self, thread_id: u64) -> Option<Waiter<E>> {
        let waiter = self
            .slots
            .iter()
            .flatten()
            .filter(|slot| slot.phase == WaitPhase::Waiting && slot.waiter.thread_id == thread_id)
            .min_by_key(|slot| slot.waiter.sequence)?
            .waiter;
        let claim = self.begin_cancel_exact(waiter)?;
        self.finish_cancel_exact(claim, true)
    }
}

#[cfg(test)]
#[path = "queue_reservation_tests.rs"]
mod queue_reservation_tests;

#[cfg(test)]
#[path = "queue_owner_red_tests.rs"]
mod queue_owner_red_tests;

#[cfg(test)]
#[path = "queue_executor_reservation_tests.rs"]
mod queue_executor_reservation_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(monotonic_100ns: u64, system_time_100ns: u64) -> TimeSnapshot {
        TimeSnapshot {
            monotonic_100ns,
            system_time_100ns,
            clock_generation: 0,
        }
    }

    fn waiter(deadline: Deadline, thread_id: u64) -> Waiter {
        Waiter {
            deadline,
            sequence: 99,
            owner: WaitOwner::RootReply(NonZeroU64::new(thread_id + 100).unwrap()),
            thread_id,
            badge: thread_id + 10,
            activation: WaitActivation {
                process: nt_types::ProcessIdentity {
                    pid: 4,
                    generation: nt_types::ProcessGeneration::Hosted(1),
                },
                thread_generation: thread_id,
            },
            observation: None,
        }
    }

    #[test]
    fn zero_and_past_absolute_are_immediate() {
        let now = snapshot(10, 100);
        assert!(due_time(0, 10, 100).is_due(now));
        assert!(due_time(99, 10, 100).is_due(now));
        assert!(due_time(100, 10, 100).is_due(now));
    }

    #[test]
    fn relative_and_future_absolute_retain_their_domains() {
        assert_eq!(
            due_time(-25, 10, 100),
            Deadline::Relative {
                monotonic_100ns: 35
            }
        );
        assert_eq!(
            due_time(125, 10, 100),
            Deadline::Absolute {
                system_time_100ns: 125
            }
        );
        assert_eq!(
            due_time(i64::MIN, 1, 100),
            Deadline::Relative {
                monotonic_100ns: 1 + (1u64 << 63)
            }
        );
    }

    #[test]
    fn kernel_thread_delay_keeps_full_interval_and_correct_clock_domain() {
        let initial = snapshot(1_000_000, 500_000_000);
        let relative = Deadline::from_nt_timeout(Some(-50_000_000), initial); // five seconds
        assert!(!relative.is_due(snapshot(1_010_000, 600_000_000)));
        assert!(relative.is_due(snapshot(51_000_000, 400_000_000)));

        let absolute = Deadline::from_nt_timeout(Some(550_000_000), initial);
        assert!(!absolute.is_due(snapshot(100_000_000, 549_999_999)));
        assert!(absolute.is_due(snapshot(1_000_001, 550_000_000)));
    }

    #[test]
    fn hpet_conversion_rounds_deadlines_up() {
        let period_fs = 10_000_000;
        assert_eq!(ticks_to_100ns(10, period_fs), 1);
        assert_eq!(hundred_ns_to_ticks_ceil(1, period_fs), 10);
        assert_eq!(hundred_ns_to_ticks_ceil(2, period_fs), 20);
    }

    #[test]
    fn counter_epoch_offset_preserves_preexisting_epoch() {
        let offset = counter_epoch_offset(5_000, 4_250);
        assert_eq!(offset, 750);
        assert_eq!(epoch_time_from_counter(4_250, offset), 5_000);
        assert_eq!(counter_time_from_epoch(5_000, offset), 4_250);
    }

    #[test]
    fn counter_epoch_offset_can_shift_running_counter_back() {
        let offset = counter_epoch_offset(2_000, 3_250);
        assert_eq!(offset, -1_250);
        assert_eq!(epoch_time_from_counter(3_250, offset), 2_000);
        assert_eq!(counter_time_from_epoch(2_000, offset), 3_250);
    }

    #[test]
    fn counter_epoch_conversion_saturates_at_bounds() {
        assert_eq!(epoch_time_from_counter(u64::MAX - 1, 8), u64::MAX);
        assert_eq!(epoch_time_from_counter(4, -8), 0);
        assert_eq!(counter_time_from_epoch(4, 8), 0);
        assert_eq!(counter_time_from_epoch(u64::MAX - 1, -8), u64::MAX);
    }

    #[test]
    fn timer_arm_target_keeps_comparator_in_the_future() {
        let period_fs = 10_000_000;
        assert_eq!(timer_arm_target_ticks(200, period_fs, 1000, 32), 2000);
        assert_eq!(timer_arm_target_ticks(101, period_fs, 1000, 32), 1032);
        assert_eq!(timer_arm_target_ticks(90, period_fs, 1000, 32), 1032);
        assert_eq!(
            timer_arm_target_ticks(90, period_fs, u64::MAX - 5, 32),
            u64::MAX
        );
        assert_eq!(timer_arm_target_ticks(90, period_fs, 1000, 0), 1001);
    }

    #[test]
    fn timer_min_delta_uses_time_guard_with_tick_floor() {
        let period_fs = 10_000_000;
        assert_eq!(timer_min_delta_ticks(10_000, period_fs, 4096), 100_000);
        assert_eq!(timer_min_delta_ticks(1, period_fs, 4096), 4096);
        assert_eq!(timer_min_delta_ticks(0, period_fs, 0), 1);
    }

    #[test]
    fn queue_returns_due_waiters_in_deadline_then_fifo_order() {
        let mut queue = Queue::new();
        queue
            .insert(waiter(
                Deadline::Relative {
                    monotonic_100ns: 20,
                },
                1,
            ))
            .unwrap();
        queue
            .insert(waiter(
                Deadline::Relative {
                    monotonic_100ns: 10,
                },
                2,
            ))
            .unwrap();
        queue
            .insert(waiter(
                Deadline::Relative {
                    monotonic_100ns: 10,
                },
                3,
            ))
            .unwrap();
        assert_eq!(queue.next_deadline(snapshot(0, 100)), Some(10));
        assert_eq!(queue.pop_due(snapshot(9, 109)), None);
        assert_eq!(queue.pop_due(snapshot(10, 110)).unwrap().thread_id, 2);
        assert_eq!(queue.pop_due(snapshot(10, 110)).unwrap().thread_id, 3);
        assert_eq!(queue.pop_due(snapshot(20, 120)).unwrap().thread_id, 1);
    }

    #[test]
    fn queue_grows_and_cancels_terminated_threads() {
        let mut queue = Queue::new();
        assert!(queue.reserve_capacity(1));
        queue.insert(waiter(due_time(-10, 0, 100), 1)).unwrap();
        queue.insert(waiter(due_time(-20, 0, 100), 1)).unwrap();
        queue.insert(waiter(due_time(-30, 0, 100), 2)).unwrap();
        queue.insert(waiter(due_time(-40, 0, 100), 3)).unwrap();
        assert_eq!(queue.records(), 4);
        assert!(queue.capacity() >= 4);
        assert_eq!(queue.allocation_failures(), 0);
        assert_eq!(queue.store_failures(), 0);
        assert_eq!(queue.pop_thread(1).unwrap().thread_id, 1);
        assert_eq!(queue.pop_thread(1).unwrap().thread_id, 1);
        assert_eq!(queue.pop_thread(1), None);
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.pop_due(snapshot(30, 130)).unwrap().thread_id, 2);
        assert_eq!(queue.pop_due(snapshot(40, 140)).unwrap().thread_id, 3);
    }

    #[test]
    fn absolute_queue_deadlines_follow_system_clock_changes() {
        let mut queue = Queue::new();
        queue
            .insert(waiter(due_time(2_000, 100, 1_000), 1))
            .unwrap();
        queue
            .insert(waiter(due_time(3_000, 100, 1_000), 2))
            .unwrap();
        assert_eq!(queue.next_deadline(snapshot(100, 1_000)), Some(1_100));

        assert_eq!(queue.next_deadline(snapshot(200, 4_000)), Some(200));
        assert_eq!(queue.pop_due(snapshot(200, 4_000)).unwrap().thread_id, 1);
        assert_eq!(queue.pop_due(snapshot(200, 4_000)).unwrap().thread_id, 2);
    }

    #[test]
    fn infinite_waiter_does_not_arm_or_expire() {
        let mut queue = Queue::new();
        queue.insert(waiter(Deadline::Infinite, 1)).unwrap();
        assert_eq!(queue.next_deadline(snapshot(10, 100)), None);
        assert_eq!(queue.pop_due(snapshot(u64::MAX, u64::MAX)), None);
        assert_eq!(queue.len(), 1);
    }
}
