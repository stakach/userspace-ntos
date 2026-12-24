//! Kernel-owned continuation state for blocking NT LPC services.
//!
//! The broker owns ports, messages, and connection identity. This crate owns the small piece of
//! kernel policy needed between a broker `STATUS_PENDING` result and the eventual syscall resume:
//! reserve storage before the broker transition, publish exactly one typed wait, and take it
//! exactly once when completion, refusal, disconnect, cancellation, or copyout ends the wait.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

const DEFAULT_INITIAL_RESERVE: usize = 16;

/// Native service operation represented by a blocked receive continuation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveOperation {
    Listen,
    ReplyWaitReceive,
}

/// Broker endpoint and native output addresses retained while a receive is blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiveRequest {
    pub port_handle: u64,
    pub receive_message: u64,
    pub port_context: u64,
    pub operation: ReceiveOperation,
}

impl ReceiveRequest {
    pub const fn is_valid(self) -> bool {
        self.port_handle != 0
            && self.receive_message != 0
            && (matches!(self.operation, ReceiveOperation::ReplyWaitReceive)
                || self.port_context == 0)
    }
}

/// One typed blocked receive plus the executive-specific continuation needed to resume it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingReceive<C> {
    pub request: ReceiveRequest,
    pub continuation: C,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    slot: usize,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    Full,
    InvalidRequest,
    StaleReservation,
}

/// Result of releasing an unpublished reservation. Only `NoEffect` proves the slot was never
/// published, so only it permits a no-effect retry or a terminal reply. A stale reservation may
/// already belong to another effect owner and must be retained, never retried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationRelease {
    NoEffect,
    Indeterminate,
}

impl From<Result<(), TableError>> for ReservationRelease {
    fn from(result: Result<(), TableError>) -> Self {
        match result {
            Ok(()) => Self::NoEffect,
            Err(_) => Self::Indeterminate,
        }
    }
}

enum Slot<T> {
    Empty,
    Reserved { generation: u64 },
    Occupied { generation: u64, value: T },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectCompletionPhase {
    Waiting,
    Publishing,
    ReplyPending,
    CancellationPending,
    Indeterminate,
}

struct ConnectOwner<C, R> {
    wait: PendingConnect<C>,
    phase: ConnectCompletionPhase,
    terminal: Option<R>,
    status: Option<u32>,
}

/// The parked Reply stays in its row across uncertain native effects. A different waiter may
/// still be selected while this one awaits reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitEffectPhase {
    Waiting,
    ReplyEntered,
    CancelEntered,
    ReplyIndeterminate,
    CancelIndeterminate,
    ReconcileStopEntered,
    ReconcileStopIndeterminate,
}

struct WaitEffectOwner<W> {
    wait: W,
    phase: WaitEffectPhase,
    status: Option<u32>,
}

/// One exact parked waiter effect; neither a slot number nor a Reply capability is authority.
pub struct WaitEffectTicket {
    slot: usize,
    generation: u64,
}

/// Exact, generation-bound completion admission. Its fields cannot be supplied by callers.
pub struct ConnectCompletionTicket {
    slot: usize,
    generation: u64,
    connection_id: u64,
}

struct GenerationTable<T> {
    slots: Vec<Slot<T>>,
    initial_reserve: usize,
    next_generation: u64,
}

impl<T> GenerationTable<T> {
    const fn with_initial_reserve(initial_reserve: usize) -> Self {
        Self {
            slots: Vec::new(),
            initial_reserve,
            next_generation: 1,
        }
    }

    fn reset(&mut self) -> Result<(), TableError> {
        self.slots.clear();
        if self.slots.capacity() < self.initial_reserve {
            self.slots
                .try_reserve(self.initial_reserve - self.slots.capacity())
                .map_err(|_| TableError::Full)?;
        }
        for _ in 0..self.initial_reserve {
            self.slots.push(Slot::Empty);
        }
        Ok(())
    }

    fn reserve(&mut self) -> Result<Reservation, TableError> {
        let available = self
            .slots
            .iter()
            .position(|entry| matches!(entry, Slot::Empty));
        let slot = if let Some(slot) = available {
            slot
        } else {
            self.slots.try_reserve(1).map_err(|_| TableError::Full)?;
            let slot = self.slots.len();
            self.slots.push(Slot::Empty);
            slot
        };
        let generation = self.next_generation.max(1);
        self.next_generation = generation.wrapping_add(1).max(1);
        self.slots[slot] = Slot::Reserved { generation };
        Ok(Reservation { slot, generation })
    }

    fn cancel(&mut self, reservation: Reservation) -> Result<(), TableError> {
        match self.slots.get(reservation.slot) {
            Some(Slot::Reserved { generation }) if *generation == reservation.generation => {
                self.slots[reservation.slot] = Slot::Empty;
                Ok(())
            }
            _ => Err(TableError::StaleReservation),
        }
    }

    fn publish(&mut self, reservation: Reservation, value: T) -> Result<usize, TableError> {
        match self.slots.get(reservation.slot) {
            Some(Slot::Reserved { generation }) if *generation == reservation.generation => {
                self.slots[reservation.slot] = Slot::Occupied {
                    generation: reservation.generation,
                    value,
                };
                Ok(reservation.slot)
            }
            _ => Err(TableError::StaleReservation),
        }
    }

    fn get(&self, slot: usize) -> Option<&T> {
        match self.slots.get(slot) {
            Some(Slot::Occupied { value, .. }) => Some(value),
            _ => None,
        }
    }

    fn occupied_slots(&self) -> impl Iterator<Item = usize> + '_ {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| matches!(entry, Slot::Occupied { .. }).then_some(slot))
    }

    fn next_occupied_after(&self, generation: u64) -> Option<(usize, u64, &T)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| match entry {
                Slot::Occupied {
                    generation: current,
                    value,
                } if *current > generation => Some((slot, *current, value)),
                _ => None,
            })
            .min_by_key(|(_, current, _)| *current)
    }

    fn take(&mut self, slot: usize) -> Option<T> {
        let entry = self.slots.get_mut(slot)?;
        if !matches!(entry, Slot::Occupied { .. }) {
            return None;
        }
        let old = core::mem::replace(entry, Slot::Empty);
        match old {
            Slot::Occupied { value, .. } => Some(value),
            _ => unreachable!(),
        }
    }

    fn is_empty(&self) -> bool {
        self.slots.iter().all(|slot| matches!(slot, Slot::Empty))
    }

    fn slot_count(&self) -> usize {
        self.slots.len()
    }

    fn allocation_capacity(&self) -> usize {
        self.slots.capacity()
    }
}

impl<W> GenerationTable<WaitEffectOwner<W>> {
    fn get_wait(&self, slot: usize) -> Option<&W> {
        self.get(slot).map(|owner| &owner.wait)
    }

    fn next_waiting_after(&self, generation: u64) -> Option<(usize, u64, &W)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| match entry {
                Slot::Occupied {
                    generation: current,
                    value,
                } if *current > generation && value.phase == WaitEffectPhase::Waiting => {
                    Some((slot, *current, &value.wait))
                }
                _ => None,
            })
            .min_by_key(|(_, current, _)| *current)
    }

    fn begin_effect(
        &mut self,
        slot: usize,
        phase: WaitEffectPhase,
        status: Option<u32>,
    ) -> Result<WaitEffectTicket, TableError> {
        let Some(Slot::Occupied { generation, value }) = self.slots.get_mut(slot) else {
            return Err(TableError::InvalidRequest);
        };
        if value.phase != WaitEffectPhase::Waiting {
            return Err(TableError::InvalidRequest);
        }
        value.phase = phase;
        value.status = status;
        Ok(WaitEffectTicket {
            slot,
            generation: *generation,
        })
    }

    fn finish_effect(
        &mut self,
        ticket: WaitEffectTicket,
        phase: WaitEffectPhase,
        acknowledged: bool,
    ) -> Option<W> {
        let Some(Slot::Occupied { generation, value }) = self.slots.get_mut(ticket.slot) else {
            return None;
        };
        if *generation != ticket.generation || value.phase != phase {
            return None;
        }
        if !acknowledged {
            value.phase = match phase {
                WaitEffectPhase::ReplyEntered => WaitEffectPhase::ReplyIndeterminate,
                WaitEffectPhase::CancelEntered => WaitEffectPhase::CancelIndeterminate,
                WaitEffectPhase::ReconcileStopEntered => {
                    WaitEffectPhase::ReconcileStopIndeterminate
                }
                _ => return None,
            };
            return None;
        }
        self.take(ticket.slot).map(|owner| owner.wait)
    }

    /// A failed Reply can be settled by an independently proved physical Stop. Publish the
    /// one-shot reconciliation before touching the broker or native caller; failed Stop is never
    /// replayed, and an unrelated waiter remains selectable.
    fn begin_reconcile_stop(&mut self, slot: usize) -> Result<WaitEffectTicket, TableError> {
        let Some(Slot::Occupied { generation, value }) = self.slots.get_mut(slot) else {
            return Err(TableError::InvalidRequest);
        };
        if value.phase != WaitEffectPhase::ReplyIndeterminate {
            return Err(TableError::InvalidRequest);
        }
        value.phase = WaitEffectPhase::ReconcileStopEntered;
        Ok(WaitEffectTicket {
            slot,
            generation: *generation,
        })
    }

    fn take_waiting(&mut self, slot: usize) -> Option<W> {
        if self.get(slot)?.phase != WaitEffectPhase::Waiting {
            return None;
        }
        self.take(slot).map(|owner| owner.wait)
    }
}

/// Growable, generation-exact ownership table for pending LPC receives.
///
/// Allocation happens only in [`Self::reserve`], before the broker is allowed to commit the reply
/// half of `NtReplyWaitReceivePort`. Publishing and completing a wait cannot allocate.
pub struct ReceiveWaitTable<C> {
    inner: GenerationTable<WaitEffectOwner<PendingReceive<C>>>,
}

impl<C> Default for ReceiveWaitTable<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> ReceiveWaitTable<C> {
    pub const fn new() -> Self {
        Self::with_initial_reserve(DEFAULT_INITIAL_RESERVE)
    }

    pub const fn with_initial_reserve(initial_reserve: usize) -> Self {
        Self {
            inner: GenerationTable::with_initial_reserve(initial_reserve),
        }
    }

    pub fn reset(&mut self) -> Result<(), TableError> {
        if self.inner.occupied_slots().next().is_some() {
            return Err(TableError::InvalidRequest);
        }
        self.inner.reset()
    }

    pub fn reserve(&mut self) -> Result<Reservation, TableError> {
        self.inner.reserve()
    }

    pub fn cancel(&mut self, reservation: Reservation) -> Result<(), TableError> {
        self.inner.cancel(reservation)
    }

    pub fn publish(
        &mut self,
        reservation: Reservation,
        value: PendingReceive<C>,
    ) -> Result<usize, TableError> {
        if !value.request.is_valid() {
            return Err(TableError::InvalidRequest);
        }
        self.inner.publish(
            reservation,
            WaitEffectOwner {
                wait: value,
                phase: WaitEffectPhase::Waiting,
                status: None,
            },
        )
    }

    pub fn get(&self, slot: usize) -> Option<&PendingReceive<C>> {
        self.inner.get_wait(slot)
    }

    pub fn occupied_slots(&self) -> impl Iterator<Item = usize> + '_ {
        self.inner.occupied_slots()
    }

    /// Return the next occupied slot in reservation order. This keeps receive polling FIFO even
    /// after a low-numbered slot has been freed and reused by a newer waiter.
    pub fn next_occupied_after(&self, generation: u64) -> Option<(usize, u64, &PendingReceive<C>)> {
        self.inner
            .next_occupied_after(generation)
            .map(|(slot, generation, owner)| (slot, generation, &owner.wait))
    }

    pub fn next_waiting_after(&self, generation: u64) -> Option<(usize, u64, &PendingReceive<C>)> {
        self.inner.next_waiting_after(generation)
    }

    /// The earliest deadline of the receivers still waiting, as `deadline` reads it.
    pub fn earliest_waiting(&self, deadline: impl Fn(&C) -> Option<u64>) -> Option<u64> {
        core::iter::successors(self.next_waiting_after(0), |(_, generation, _)| {
            self.next_waiting_after(*generation)
        })
        .filter_map(|(_, _, wait)| deadline(&wait.continuation))
        .min()
    }

    pub fn begin_reply(
        &mut self,
        slot: usize,
        status: u32,
    ) -> Result<WaitEffectTicket, TableError> {
        self.inner
            .begin_effect(slot, WaitEffectPhase::ReplyEntered, Some(status))
    }

    pub fn finish_reply(
        &mut self,
        ticket: WaitEffectTicket,
        acknowledged: bool,
    ) -> Option<PendingReceive<C>> {
        self.inner
            .finish_effect(ticket, WaitEffectPhase::ReplyEntered, acknowledged)
    }

    pub fn begin_cancel(&mut self, slot: usize) -> Result<WaitEffectTicket, TableError> {
        self.inner
            .begin_effect(slot, WaitEffectPhase::CancelEntered, None)
    }

    pub fn finish_cancel(
        &mut self,
        ticket: WaitEffectTicket,
        acknowledged: bool,
    ) -> Option<PendingReceive<C>> {
        self.inner
            .finish_effect(ticket, WaitEffectPhase::CancelEntered, acknowledged)
    }

    pub fn begin_reconcile_stop(&mut self, slot: usize) -> Result<WaitEffectTicket, TableError> {
        self.inner.begin_reconcile_stop(slot)
    }

    pub fn finish_reconcile_stop(
        &mut self,
        ticket: WaitEffectTicket,
        acknowledged: bool,
    ) -> Option<PendingReceive<C>> {
        self.inner
            .finish_effect(ticket, WaitEffectPhase::ReconcileStopEntered, acknowledged)
    }

    pub fn take(&mut self, slot: usize) -> Option<PendingReceive<C>> {
        self.inner.take_waiting(slot)
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn slot_count(&self) -> usize {
        self.inner.slot_count()
    }

    pub fn allocation_capacity(&self) -> usize {
        self.inner.allocation_capacity()
    }
}

/// Native connect operation represented by a blocked continuation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectOperation {
    Connect,
    SecureConnect,
}

/// Broker connection identity and caller output addresses retained while a connect is blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectRequest {
    pub connection_id: u64,
    pub port_handle: u64,
    pub connection_information: u64,
    pub connection_information_length: u64,
    pub connection_information_capacity: u32,
    pub operation: ConnectOperation,
}

impl ConnectRequest {
    pub const fn is_valid(self) -> bool {
        self.connection_id != 0 && self.port_handle != 0
    }
}

/// One typed blocked connect plus the executive-specific continuation needed to resume it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingConnect<C> {
    pub request: ConnectRequest,
    pub continuation: C,
}

/// Broker identity and native reply address retained while `NtRequestWaitReplyPort` is blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestWaitRequest {
    pub port_handle: u64,
    pub reply_message: u64,
    pub client_process: u64,
    pub client_thread: u64,
    pub message_id: u32,
}

impl RequestWaitRequest {
    pub const fn is_valid(self) -> bool {
        self.port_handle != 0
            && self.reply_message != 0
            && self.client_process != 0
            && self.client_thread != 0
            && self.message_id != 0
    }
}

/// One typed blocked synchronous request plus the executive continuation needed to resume it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingRequestWait<C> {
    pub request: RequestWaitRequest,
    pub continuation: C,
}

/// Exact broker-side identity of a synchronous LPC request awaiting its reply.
///
/// Unlike [`RequestWaitRequest`], this identity deliberately contains no native output address.
/// It is suitable for readiness polling when ownership of the suspended native continuation is
/// held by another subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokerRequestIdentity {
    pub port_handle: u64,
    pub client_process: u64,
    pub client_thread: u64,
    pub message_id: u32,
}

impl BrokerRequestIdentity {
    pub const fn is_valid(self) -> bool {
        self.port_handle != 0
            && self.client_process != 0
            && self.client_thread != 0
            && self.message_id != 0
    }
}

/// One broker request identity plus the continuation key owned by its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingBrokerRequest<C> {
    pub identity: BrokerRequestIdentity,
    pub continuation: C,
}

/// Growable, generation-exact readiness table for synchronous broker requests.
///
/// This table owns only broker polling identity. It does not own a native reply buffer or the
/// physical suspended continuation. Allocation happens in [`Self::reserve`], before the broker
/// request is started; publishing and taking a request cannot allocate.
pub struct BrokerRequestWaitTable<C> {
    inner: GenerationTable<PendingBrokerRequest<C>>,
}

impl<C> Default for BrokerRequestWaitTable<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> BrokerRequestWaitTable<C> {
    pub const fn new() -> Self {
        Self::with_initial_reserve(DEFAULT_INITIAL_RESERVE)
    }

    pub const fn with_initial_reserve(initial_reserve: usize) -> Self {
        Self {
            inner: GenerationTable::with_initial_reserve(initial_reserve),
        }
    }

    pub fn reset(&mut self) -> Result<(), TableError> {
        self.inner.reset()
    }

    pub fn reserve(&mut self) -> Result<Reservation, TableError> {
        self.inner.reserve()
    }

    pub fn cancel(&mut self, reservation: Reservation) -> Result<(), TableError> {
        self.inner.cancel(reservation)
    }

    /// Release an unpublished reservation with the effect distinction its callers must keep.
    pub fn release_unpublished(&mut self, reservation: Reservation) -> ReservationRelease {
        self.inner.cancel(reservation).into()
    }

    pub fn publish(
        &mut self,
        reservation: Reservation,
        value: PendingBrokerRequest<C>,
    ) -> Result<usize, TableError> {
        if !value.identity.is_valid()
            || self.inner.occupied_slots().any(|slot| {
                self.inner
                    .get(slot)
                    .is_some_and(|wait| wait.identity == value.identity)
            })
        {
            return Err(TableError::InvalidRequest);
        }
        self.inner.publish(reservation, value)
    }

    pub fn get(&self, slot: usize) -> Option<&PendingBrokerRequest<C>> {
        self.inner.get(slot)
    }

    pub fn next_occupied_after(
        &self,
        generation: u64,
    ) -> Option<(usize, u64, &PendingBrokerRequest<C>)> {
        self.inner.next_occupied_after(generation)
    }

    pub fn take(&mut self, slot: usize) -> Option<PendingBrokerRequest<C>> {
        self.inner.take(slot)
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Whether a committed broker reply needs inspection after the current native reply.
    ///
    /// The server's native syscall must observe its result before the retained component client can
    /// resume. Conversely, an idle system cannot depend on an unrelated future endpoint event to
    /// discover that reply. This predicate keeps the barrier conditional on exact retained ownership.
    pub fn requires_post_reply_inspection(&self, reply_published: bool) -> bool {
        reply_published && !self.is_empty()
    }

    pub fn slot_count(&self) -> usize {
        self.inner.slot_count()
    }

    pub fn allocation_capacity(&self) -> usize {
        self.inner.allocation_capacity()
    }
}

/// Growable, generation-exact ownership table for synchronous LPC request waiters.
pub struct RequestWaitTable<C> {
    inner: GenerationTable<WaitEffectOwner<PendingRequestWait<C>>>,
}

impl<C> Default for RequestWaitTable<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> RequestWaitTable<C> {
    pub const fn new() -> Self {
        Self::with_initial_reserve(DEFAULT_INITIAL_RESERVE)
    }

    pub const fn with_initial_reserve(initial_reserve: usize) -> Self {
        Self {
            inner: GenerationTable::with_initial_reserve(initial_reserve),
        }
    }

    pub fn reset(&mut self) -> Result<(), TableError> {
        if self.inner.occupied_slots().next().is_some() {
            return Err(TableError::InvalidRequest);
        }
        self.inner.reset()
    }

    pub fn reserve(&mut self) -> Result<Reservation, TableError> {
        self.inner.reserve()
    }

    pub fn cancel(&mut self, reservation: Reservation) -> Result<(), TableError> {
        self.inner.cancel(reservation)
    }

    pub fn publish(
        &mut self,
        reservation: Reservation,
        value: PendingRequestWait<C>,
    ) -> Result<usize, TableError> {
        if !value.request.is_valid() {
            return Err(TableError::InvalidRequest);
        }
        if self.inner.occupied_slots().any(|slot| {
            self.inner.get(slot).is_some_and(|wait| {
                wait.wait.request.port_handle == value.request.port_handle
                    && wait.wait.request.client_process == value.request.client_process
                    && wait.wait.request.client_thread == value.request.client_thread
                    && wait.wait.request.message_id == value.request.message_id
            })
        }) {
            return Err(TableError::InvalidRequest);
        }
        self.inner.publish(
            reservation,
            WaitEffectOwner {
                wait: value,
                phase: WaitEffectPhase::Waiting,
                status: None,
            },
        )
    }

    pub fn get(&self, slot: usize) -> Option<&PendingRequestWait<C>> {
        self.inner.get_wait(slot)
    }

    pub fn occupied_slots(&self) -> impl Iterator<Item = usize> + '_ {
        self.inner.occupied_slots()
    }

    pub fn next_occupied_after(
        &self,
        generation: u64,
    ) -> Option<(usize, u64, &PendingRequestWait<C>)> {
        self.inner
            .next_occupied_after(generation)
            .map(|(slot, generation, owner)| (slot, generation, &owner.wait))
    }

    pub fn next_waiting_after(
        &self,
        generation: u64,
    ) -> Option<(usize, u64, &PendingRequestWait<C>)> {
        self.inner.next_waiting_after(generation)
    }

    pub fn begin_reply(
        &mut self,
        slot: usize,
        status: u32,
    ) -> Result<WaitEffectTicket, TableError> {
        self.inner
            .begin_effect(slot, WaitEffectPhase::ReplyEntered, Some(status))
    }

    pub fn finish_reply(
        &mut self,
        ticket: WaitEffectTicket,
        acknowledged: bool,
    ) -> Option<PendingRequestWait<C>> {
        self.inner
            .finish_effect(ticket, WaitEffectPhase::ReplyEntered, acknowledged)
    }

    pub fn begin_cancel(&mut self, slot: usize) -> Result<WaitEffectTicket, TableError> {
        self.inner
            .begin_effect(slot, WaitEffectPhase::CancelEntered, None)
    }

    pub fn finish_cancel(
        &mut self,
        ticket: WaitEffectTicket,
        acknowledged: bool,
    ) -> Option<PendingRequestWait<C>> {
        self.inner
            .finish_effect(ticket, WaitEffectPhase::CancelEntered, acknowledged)
    }

    pub fn begin_reconcile_stop(&mut self, slot: usize) -> Result<WaitEffectTicket, TableError> {
        self.inner.begin_reconcile_stop(slot)
    }

    pub fn finish_reconcile_stop(
        &mut self,
        ticket: WaitEffectTicket,
        acknowledged: bool,
    ) -> Option<PendingRequestWait<C>> {
        self.inner
            .finish_effect(ticket, WaitEffectPhase::ReconcileStopEntered, acknowledged)
    }

    pub fn take(&mut self, slot: usize) -> Option<PendingRequestWait<C>> {
        self.inner.take_waiting(slot)
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn slot_count(&self) -> usize {
        self.inner.slot_count()
    }

    pub fn allocation_capacity(&self) -> usize {
        self.inner.allocation_capacity()
    }
}

/// Growable, generation-exact ownership table for pending LPC connects.
pub struct ConnectWaitTable<C, R = ()> {
    inner: GenerationTable<ConnectOwner<C, R>>,
}

impl<C, R> Default for ConnectWaitTable<C, R> {
    fn default() -> Self {
        Self::with_completion_storage(DEFAULT_INITIAL_RESERVE)
    }
}

impl<C> ConnectWaitTable<C> {
    pub const fn new() -> Self {
        Self::with_initial_reserve(DEFAULT_INITIAL_RESERVE)
    }

    pub const fn with_initial_reserve(initial_reserve: usize) -> Self {
        Self::with_completion_storage(initial_reserve)
    }
}

impl<C, R> ConnectWaitTable<C, R> {
    pub const fn with_completion_storage(initial_reserve: usize) -> Self {
        Self {
            inner: GenerationTable::with_initial_reserve(initial_reserve),
        }
    }

    pub fn reset(&mut self) -> Result<(), TableError> {
        if !self.inner.is_empty() {
            return Err(TableError::InvalidRequest);
        }
        self.inner.reset()
    }

    pub fn reserve(&mut self) -> Result<Reservation, TableError> {
        self.inner.reserve()
    }

    pub fn cancel(&mut self, reservation: Reservation) -> Result<(), TableError> {
        self.inner.cancel(reservation)
    }

    pub fn publish(
        &mut self,
        reservation: Reservation,
        value: PendingConnect<C>,
    ) -> Result<usize, TableError> {
        if !value.request.is_valid() {
            return Err(TableError::InvalidRequest);
        }
        if self.inner.occupied_slots().any(|slot| {
            self.inner.get(slot).is_some_and(|owner| {
                owner.wait.request.connection_id == value.request.connection_id
            })
        }) {
            return Err(TableError::InvalidRequest);
        }
        self.inner.publish(
            reservation,
            ConnectOwner {
                wait: value,
                phase: ConnectCompletionPhase::Waiting,
                terminal: None,
                status: None,
            },
        )
    }

    pub fn get(&self, slot: usize) -> Option<&PendingConnect<C>> {
        self.inner.get(slot).map(|owner| &owner.wait)
    }

    pub fn occupied_slots(&self) -> impl Iterator<Item = usize> + '_ {
        self.inner.occupied_slots()
    }

    pub fn find_connection(&self, connection_id: u64) -> Option<(usize, &PendingConnect<C>)> {
        self.inner.occupied_slots().find_map(|slot| {
            let wait = &self.inner.get(slot)?.wait;
            (wait.request.connection_id == connection_id).then_some((slot, wait))
        })
    }

    pub fn take(&mut self, slot: usize) -> Option<PendingConnect<C>> {
        if self.inner.get(slot)?.phase != ConnectCompletionPhase::Waiting {
            return None;
        }
        self.inner.take(slot).map(|owner| owner.wait)
    }

    pub fn begin_completion(
        &mut self,
        connection_id: u64,
        terminal: R,
    ) -> Result<ConnectCompletionTicket, (TableError, R)> {
        let Some(slot) = self.inner.occupied_slots().find(|&slot| {
            self.inner
                .get(slot)
                .is_some_and(|owner| owner.wait.request.connection_id == connection_id)
        }) else {
            return Err((TableError::InvalidRequest, terminal));
        };
        let Slot::Occupied { generation, value } = &mut self.inner.slots[slot] else {
            unreachable!();
        };
        if value.phase != ConnectCompletionPhase::Waiting {
            return Err((TableError::InvalidRequest, terminal));
        }
        value.terminal = Some(terminal);
        value.phase = ConnectCompletionPhase::Publishing;
        Ok(ConnectCompletionTicket {
            slot,
            generation: *generation,
            connection_id,
        })
    }

    fn completion_owner(&self, ticket: &ConnectCompletionTicket) -> Option<&ConnectOwner<C, R>> {
        match self.inner.slots.get(ticket.slot)? {
            Slot::Occupied { generation, value }
                if *generation == ticket.generation
                    && value.wait.request.connection_id == ticket.connection_id =>
            {
                Some(value)
            }
            _ => None,
        }
    }

    pub fn completion(&self, ticket: &ConnectCompletionTicket) -> Option<&R> {
        self.completion_owner(ticket)?.terminal.as_ref()
    }

    pub fn begin_reply(
        &mut self,
        ticket: &ConnectCompletionTicket,
        status: u32,
    ) -> Result<(), TableError> {
        if self
            .completion_owner(ticket)
            .is_none_or(|owner| owner.phase != ConnectCompletionPhase::Publishing)
        {
            return Err(TableError::InvalidRequest);
        }
        let Slot::Occupied { value, .. } = &mut self.inner.slots[ticket.slot] else {
            unreachable!();
        };
        value.status = Some(status);
        value.phase = ConnectCompletionPhase::ReplyPending;
        Ok(())
    }

    pub fn finish_reply(
        &mut self,
        ticket: ConnectCompletionTicket,
        acknowledged: bool,
    ) -> Option<(PendingConnect<C>, R)> {
        if self.completion_owner(&ticket)?.phase != ConnectCompletionPhase::ReplyPending {
            return None;
        }
        if !acknowledged {
            let Slot::Occupied { value, .. } = &mut self.inner.slots[ticket.slot] else {
                unreachable!();
            };
            value.phase = ConnectCompletionPhase::Indeterminate;
            return None;
        }
        let owner = self.inner.take(ticket.slot)?;
        Some((
            owner.wait,
            owner
                .terminal
                .expect("completion intent retains its terminal payload"),
        ))
    }

    pub fn begin_cancel(
        &mut self,
        connection_id: u64,
    ) -> Result<ConnectCompletionTicket, TableError> {
        let Some(slot) = self.inner.occupied_slots().find(|&slot| {
            self.inner
                .get(slot)
                .is_some_and(|owner| owner.wait.request.connection_id == connection_id)
        }) else {
            return Err(TableError::InvalidRequest);
        };
        let Slot::Occupied { generation, value } = &mut self.inner.slots[slot] else {
            unreachable!();
        };
        if value.phase != ConnectCompletionPhase::Waiting {
            return Err(TableError::InvalidRequest);
        }
        value.phase = ConnectCompletionPhase::CancellationPending;
        Ok(ConnectCompletionTicket {
            slot,
            generation: *generation,
            connection_id,
        })
    }

    pub fn finish_cancel(
        &mut self,
        ticket: ConnectCompletionTicket,
        acknowledged: bool,
    ) -> Option<PendingConnect<C>> {
        if self.completion_owner(&ticket)?.phase != ConnectCompletionPhase::CancellationPending {
            return None;
        }
        if !acknowledged {
            let Slot::Occupied { value, .. } = &mut self.inner.slots[ticket.slot] else {
                unreachable!();
            };
            value.phase = ConnectCompletionPhase::Indeterminate;
            return None;
        }
        self.inner.take(ticket.slot).map(|owner| owner.wait)
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn slot_count(&self) -> usize {
        self.inner.slot_count()
    }

    pub fn allocation_capacity(&self) -> usize {
        self.inner.allocation_capacity()
    }
}

#[cfg(test)]
mod connect_completion_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn receive(port_handle: u64, token: u64) -> PendingReceive<u64> {
        PendingReceive {
            request: ReceiveRequest {
                port_handle,
                receive_message: 0x1000 + token,
                port_context: 0x2000 + token,
                operation: ReceiveOperation::ReplyWaitReceive,
            },
            continuation: token,
        }
    }

    #[test]
    fn reservation_is_generation_exact() {
        let mut table = ReceiveWaitTable::with_initial_reserve(1);
        table.reset().unwrap();
        let stale = table.reserve().unwrap();
        table.cancel(stale).unwrap();
        let current = table.reserve().unwrap();
        assert_ne!(stale, current);
        assert_eq!(
            table.publish(stale, receive(1, 10)),
            Err(TableError::StaleReservation)
        );
        assert_eq!(table.publish(current, receive(1, 11)), Ok(0));
        assert_eq!(table.take(0).unwrap().continuation, 11);
        assert!(table.is_empty());
    }

    #[test]
    fn multiple_receivers_may_wait_on_one_endpoint() {
        let mut table = ReceiveWaitTable::new();
        for token in 1..=3 {
            let reservation = table.reserve().unwrap();
            table.publish(reservation, receive(7, token)).unwrap();
        }
        let slots: alloc::vec::Vec<_> = table.occupied_slots().collect();
        assert_eq!(slots, [0, 1, 2]);
        assert_eq!(table.take(1).unwrap().continuation, 2);
        assert_eq!(table.get(0).unwrap().continuation, 1);
        assert_eq!(table.get(2).unwrap().continuation, 3);
    }

    #[test]
    fn only_waiting_receivers_have_a_deadline() {
        let mut table = ReceiveWaitTable::new();
        for deadline in [Some(30u64), None, Some(20)] {
            let reservation = table.reserve().unwrap();
            let value = PendingReceive {
                request: receive(1, 1).request,
                continuation: deadline,
            };
            table.publish(reservation, value).unwrap();
        }
        assert_eq!(table.earliest_waiting(|deadline| *deadline), Some(20));
        // A receiver whose reply was sent but not acknowledged can no longer time out.
        let ticket = table.begin_reply(2, 0).unwrap();
        assert_eq!(table.earliest_waiting(|deadline| *deadline), Some(30));
        assert!(table.finish_reply(ticket, false).is_none());
        assert_eq!(table.earliest_waiting(|deadline| *deadline), Some(30));
        table.take(0).unwrap();
        assert_eq!(table.earliest_waiting(|deadline| *deadline), None);
    }

    #[test]
    fn invalid_native_output_state_is_rejected_without_consuming_reservation() {
        let mut table = ReceiveWaitTable::new();
        let reservation = table.reserve().unwrap();
        let invalid = PendingReceive {
            request: ReceiveRequest {
                port_handle: 1,
                receive_message: 0,
                port_context: 0,
                operation: ReceiveOperation::Listen,
            },
            continuation: 9,
        };
        assert_eq!(
            table.publish(reservation, invalid),
            Err(TableError::InvalidRequest)
        );
        table.cancel(reservation).unwrap();
    }

    #[test]
    fn reset_preserves_reserve_and_invalidates_old_tokens() {
        let mut table = ReceiveWaitTable::with_initial_reserve(4);
        let stale = table.reserve().unwrap();
        table.reset().unwrap();
        assert!(table.allocation_capacity() >= 4);
        assert_eq!(table.slot_count(), 4);
        assert_eq!(table.cancel(stale), Err(TableError::StaleReservation));
        let current = table.reserve().unwrap();
        assert_ne!(stale, current);
        table.publish(current, receive(2, 4)).unwrap();
    }

    #[test]
    fn occupied_iteration_preserves_wait_order_after_slot_reuse() {
        let mut table = ReceiveWaitTable::new();
        for token in 1..=3 {
            let reservation = table.reserve().unwrap();
            table.publish(reservation, receive(7, token)).unwrap();
        }
        table.take(0).unwrap();
        let reused = table.reserve().unwrap();
        table.publish(reused, receive(7, 4)).unwrap();

        let mut generation = 0;
        let mut tokens = alloc::vec::Vec::new();
        while let Some((_, current, wait)) = table.next_occupied_after(generation) {
            generation = current;
            tokens.push(wait.continuation);
        }
        assert_eq!(tokens, [2, 3, 4]);
    }

    fn connect(connection_id: u64, token: u64) -> PendingConnect<u64> {
        PendingConnect {
            request: ConnectRequest {
                connection_id,
                port_handle: 0x4000 + token,
                connection_information: 0x5000 + token,
                connection_information_length: 0x6000 + token,
                connection_information_capacity: 32,
                operation: ConnectOperation::Connect,
            },
            continuation: token,
        }
    }

    #[test]
    fn connect_reservation_is_generation_exact() {
        let mut table = ConnectWaitTable::with_initial_reserve(1);
        table.reset().unwrap();
        let stale = table.reserve().unwrap();
        table.cancel(stale).unwrap();
        let current = table.reserve().unwrap();
        assert_eq!(
            table.publish(stale, connect(7, 10)),
            Err(TableError::StaleReservation)
        );
        assert_eq!(table.publish(current, connect(7, 11)), Ok(0));
        assert_eq!(table.find_connection(7).unwrap().1.continuation, 11);
    }

    #[test]
    fn connect_completion_is_selected_by_broker_identity() {
        let mut table = ConnectWaitTable::new();
        for (connection_id, token) in [(41, 1), (43, 2), (42, 3)] {
            let reservation = table.reserve().unwrap();
            table
                .publish(reservation, connect(connection_id, token))
                .unwrap();
        }
        let (slot, wait) = table.find_connection(42).unwrap();
        assert_eq!(wait.continuation, 3);
        assert_eq!(table.take(slot).unwrap().request.connection_id, 42);
        assert!(table.find_connection(42).is_none());
        assert!(table.find_connection(41).is_some());
        assert!(table.find_connection(43).is_some());
    }

    #[test]
    fn duplicate_or_invalid_connect_identity_is_rejected() {
        let mut table = ConnectWaitTable::new();
        let first = table.reserve().unwrap();
        table.publish(first, connect(9, 1)).unwrap();

        let duplicate = table.reserve().unwrap();
        assert_eq!(
            table.publish(duplicate, connect(9, 2)),
            Err(TableError::InvalidRequest)
        );
        table.cancel(duplicate).unwrap();

        let invalid = table.reserve().unwrap();
        assert_eq!(
            table.publish(invalid, connect(0, 3)),
            Err(TableError::InvalidRequest)
        );
        table.cancel(invalid).unwrap();
    }

    fn request_wait(message_id: u32, token: u64) -> PendingRequestWait<u64> {
        PendingRequestWait {
            request: RequestWaitRequest {
                port_handle: 0x7000,
                reply_message: 0x8000 + token,
                client_process: 4,
                client_thread: 8 + token,
                message_id,
            },
            continuation: token,
        }
    }

    fn broker_request(message_id: u32, token: u64) -> PendingBrokerRequest<u64> {
        PendingBrokerRequest {
            identity: BrokerRequestIdentity {
                port_handle: 0x9000,
                client_process: 4,
                client_thread: 8 + token,
                message_id,
            },
            continuation: token,
        }
    }

    #[test]
    fn broker_request_rejects_invalid_identity_without_consuming_reservation() {
        let mut table = BrokerRequestWaitTable::new();
        let reservation = table.reserve().unwrap();
        let mut invalid = broker_request(7, 1);
        invalid.identity.client_process = 0;
        assert_eq!(
            table.publish(reservation, invalid),
            Err(TableError::InvalidRequest)
        );
        table.cancel(reservation).unwrap();
        assert!(table.is_empty());
    }

    #[test]
    fn stale_release_of_a_published_or_reused_reservation_is_indeterminate() {
        let mut table = BrokerRequestWaitTable::with_initial_reserve(1);
        table.reset().unwrap();
        let unpublished = table.reserve().unwrap();
        assert_eq!(
            table.release_unpublished(unpublished),
            ReservationRelease::NoEffect
        );
        // A second release of the same reservation proves nothing.
        assert_eq!(
            table.release_unpublished(unpublished),
            ReservationRelease::Indeterminate
        );

        let published = table.reserve().unwrap();
        table.publish(published, broker_request(9, 3)).unwrap();
        assert_eq!(
            table.release_unpublished(published),
            ReservationRelease::Indeterminate
        );
        // The published request is untouched: an indeterminate release consumed nothing.
        assert_eq!(table.get(published.slot).unwrap().identity.message_id, 9);

        let reused = table.reserve().unwrap();
        assert_ne!(reused, unpublished);
        assert_eq!(
            table.release_unpublished(unpublished),
            ReservationRelease::Indeterminate
        );
        assert_eq!(
            table.release_unpublished(reused),
            ReservationRelease::NoEffect
        );
    }

    #[test]
    fn broker_request_reservation_is_generation_exact() {
        let mut table = BrokerRequestWaitTable::with_initial_reserve(1);
        table.reset().unwrap();
        let stale = table.reserve().unwrap();
        table.cancel(stale).unwrap();
        let current = table.reserve().unwrap();
        assert_ne!(stale, current);
        assert_eq!(
            table.publish(stale, broker_request(7, 1)),
            Err(TableError::StaleReservation)
        );
        assert_eq!(table.publish(current, broker_request(8, 2)), Ok(0));
        assert_eq!(table.get(0).unwrap().continuation, 2);
        assert_eq!(table.take(0).unwrap().identity.message_id, 8);
    }

    #[test]
    fn broker_request_requires_post_reply_inspection_only_for_owned_reply() {
        let mut table = BrokerRequestWaitTable::new();
        assert!(!table.requires_post_reply_inspection(false));
        assert!(!table.requires_post_reply_inspection(true));

        let reservation = table.reserve().unwrap();
        table.publish(reservation, broker_request(8, 2)).unwrap();
        assert!(!table.requires_post_reply_inspection(false));
        assert!(table.requires_post_reply_inspection(true));

        assert_eq!(table.take(0).unwrap().identity.message_id, 8);
        assert!(!table.requires_post_reply_inspection(true));
    }

    #[test]
    fn broker_request_fifo_order_survives_slot_reuse() {
        let mut table = BrokerRequestWaitTable::with_initial_reserve(2);
        table.reset().unwrap();
        for (message_id, token) in [(7, 1), (8, 2), (9, 3)] {
            let reservation = table.reserve().unwrap();
            table
                .publish(reservation, broker_request(message_id, token))
                .unwrap();
        }
        assert_eq!(table.take(0).unwrap().continuation, 1);
        let reused = table.reserve().unwrap();
        table.publish(reused, broker_request(10, 4)).unwrap();

        let mut generation = 0;
        let mut tokens = alloc::vec::Vec::new();
        while let Some((_, current, wait)) = table.next_occupied_after(generation) {
            generation = current;
            tokens.push(wait.continuation);
        }
        assert_eq!(tokens, [2, 3, 4]);
        assert_eq!(table.slot_count(), 3);
        assert!(table.allocation_capacity() >= 3);
    }

    #[test]
    fn broker_request_rejects_duplicate_exact_identity() {
        let mut table = BrokerRequestWaitTable::new();
        let first = table.reserve().unwrap();
        let first_wait = broker_request(7, 1);
        table.publish(first, first_wait).unwrap();

        let duplicate = table.reserve().unwrap();
        assert_eq!(
            table.publish(
                duplicate,
                PendingBrokerRequest {
                    identity: first_wait.identity,
                    continuation: 99,
                },
            ),
            Err(TableError::InvalidRequest)
        );
        table.cancel(duplicate).unwrap();

        let distinct = table.reserve().unwrap();
        let mut distinct_wait = first_wait;
        distinct_wait.identity.message_id = 8;
        distinct_wait.continuation = 2;
        assert_eq!(table.publish(distinct, distinct_wait), Ok(1));
    }

    #[test]
    fn request_waiters_preserve_broker_identity_and_fifo_order() {
        let mut table = RequestWaitTable::with_initial_reserve(2);
        table.reset().unwrap();
        for (message_id, token) in [(7, 1), (8, 2), (9, 3)] {
            let reservation = table.reserve().unwrap();
            table
                .publish(reservation, request_wait(message_id, token))
                .unwrap();
        }
        let mut generation = 0;
        let mut identities = alloc::vec::Vec::new();
        while let Some((_, current, wait)) = table.next_occupied_after(generation) {
            generation = current;
            identities.push(wait.request.message_id);
        }
        assert_eq!(identities, [7, 8, 9]);
        assert!(table.allocation_capacity() >= 3);
    }

    #[test]
    fn duplicate_or_invalid_request_wait_identity_is_rejected() {
        let mut table = RequestWaitTable::new();
        let first = table.reserve().unwrap();
        table.publish(first, request_wait(7, 1)).unwrap();

        let duplicate = table.reserve().unwrap();
        let mut same_identity = request_wait(7, 2);
        same_identity.request.client_thread = 9;
        assert_eq!(
            table.publish(duplicate, same_identity),
            Err(TableError::InvalidRequest)
        );
        table.cancel(duplicate).unwrap();

        let invalid = table.reserve().unwrap();
        let mut missing_reply = request_wait(8, 3);
        missing_reply.request.reply_message = 0;
        assert_eq!(
            table.publish(invalid, missing_reply),
            Err(TableError::InvalidRequest)
        );
        table.cancel(invalid).unwrap();
    }

    #[test]
    fn uncertain_receive_reply_keeps_exact_owner_and_unrelated_waiter_progress() {
        let mut table = ReceiveWaitTable::new();
        let first = table.reserve().unwrap();
        table.publish(first, receive(7, 1)).unwrap();
        let second = table.reserve().unwrap();
        table.publish(second, receive(7, 2)).unwrap();
        let ticket = table.begin_reply(0, 0).unwrap();
        assert!(table.finish_reply(ticket, false).is_none());
        assert_eq!(table.get(0).unwrap().continuation, 1);
        assert!(table.take(0).is_none());
        assert_eq!(table.next_waiting_after(0).unwrap().2.continuation, 2);
        let ticket = table.begin_reply(1, 0).unwrap();
        assert_eq!(table.finish_reply(ticket, true).unwrap().continuation, 2);
        assert!(!table.is_empty());
        assert_eq!(
            table.begin_cancel(0).err(),
            Some(TableError::InvalidRequest)
        );
    }

    #[test]
    fn uncertain_request_cancel_keeps_reply_and_blocks_slot_reuse() {
        let mut table = RequestWaitTable::with_initial_reserve(1);
        let reservation = table.reserve().unwrap();
        table.publish(reservation, request_wait(7, 1)).unwrap();
        let ticket = table.begin_cancel(0).unwrap();
        assert!(table.finish_cancel(ticket, false).is_none());
        assert!(table.take(0).is_none());
        assert_eq!(table.get(0).unwrap().request.message_id, 7);
        assert!(table.next_waiting_after(0).is_none());
        let fresh = table.reserve().unwrap();
        assert_ne!(fresh.slot, reservation.slot);
        table.cancel(fresh).unwrap();
        assert_eq!(table.reset(), Err(TableError::InvalidRequest));
    }

    #[test]
    fn uncertain_receive_reply_can_settle_by_one_exact_stop() {
        let mut table = ReceiveWaitTable::new();
        let reservation = table.reserve().unwrap();
        table.publish(reservation, receive(7, 1)).unwrap();
        let reply = table.begin_reply(0, 0).unwrap();
        assert!(table.finish_reply(reply, false).is_none());
        assert_eq!(
            table.begin_cancel(0).err(),
            Some(TableError::InvalidRequest)
        );
        let stop = table.begin_reconcile_stop(0).unwrap();
        assert!(table.begin_reconcile_stop(0).is_err());
        assert_eq!(
            table
                .finish_reconcile_stop(stop, true)
                .unwrap()
                .continuation,
            1
        );
        assert!(table.is_empty());
    }

    #[test]
    fn uncertain_stop_keeps_exact_request_reply_and_never_replays() {
        let mut table = RequestWaitTable::new();
        let reservation = table.reserve().unwrap();
        table.publish(reservation, request_wait(7, 1)).unwrap();
        let reply = table.begin_reply(0, 0).unwrap();
        assert!(table.finish_reply(reply, false).is_none());
        let stop = table.begin_reconcile_stop(0).unwrap();
        assert!(table.finish_reconcile_stop(stop, false).is_none());
        assert!(table.begin_reconcile_stop(0).is_err());
        assert_eq!(table.get(0).unwrap().request.message_id, 7);
        assert!(table.next_waiting_after(0).is_none());
        assert_eq!(table.reset(), Err(TableError::InvalidRequest));
    }

    #[test]
    fn acknowledged_request_cancel_releases_exact_owner_without_reviving_stale_ticket() {
        let mut table = RequestWaitTable::with_initial_reserve(1);
        let first = table.reserve().unwrap();
        table.publish(first, request_wait(7, 1)).unwrap();
        let ticket = table.begin_cancel(0).unwrap();
        assert_eq!(
            table
                .finish_cancel(ticket, true)
                .unwrap()
                .request
                .message_id,
            7
        );
        assert!(table.is_empty());
        let next = table.reserve().unwrap();
        table.publish(next, request_wait(8, 2)).unwrap();
        assert_ne!(first, next);
        assert_eq!(table.get(0).unwrap().request.message_id, 8);
    }
}
