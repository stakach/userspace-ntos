//! A service whose inner pump stopped unfinished (#420).
//!
//! Lane X calls a root service, and the service pumps another component. If that inner pump
//! stops before its dispatch finishes (a held lane, or a nested restore it is owed), the
//! service's result does not exist yet. Replying anyway would show X a failure for an
//! operation that later completes. Instead the service registers an owned post-pump step and
//! keeps the inner pump, and X stays parked:
//!
//! 1. X's pump reaches its reply. What it was about to send is only an envelope (the Reply
//!    object and transport shape). It is intercepted and never sent, and X's pump yields its
//!    parent's restore to X's owner.
//! 2. While the inner pump is unfinished, X's owner sees that restore as a no-effect refusal
//!    and retries it later. Nothing is replied.
//! 3. When the kept pump finishes, the step runs exactly once on its true result and produces
//!    the reply. Only then is X's parent handed back for release.
//! 4. X's owner restores X and takes the reply once; it is sent as the receive's first act.
//!
//! When the pump has finished but its tail sees a no-effect Busy, the row keeps the true result
//! and redrives only that tail. A stale or uncertain tail is fenced with its parent and Reply.
//! A fenced inner pump likewise never runs its step or replies: every resource stays held.

extern crate alloc;
use alloc::vec::Vec;

/// A terminal native operation may release its owned result to a Reply only while both
/// the original source route and the exact publication still match. A refusal returns
/// the same move-only owner so the caller can keep it beside the original Reply.
pub fn gate_terminal_reply<T>(
    owner: T, source_current: bool, publication_exact: bool,
) -> Result<T, T> {
    if source_current && publication_exact { Ok(owner) }
    else { Err(owner) }
}

/// Why a registration was refused. Every owned value is handed back, so nothing is lost.
#[derive(Debug, Eq, PartialEq)]
pub struct RegistrationRefused<T, S, P> {
    pub reason: RegistrationRefusal,
    pub parent: T,
    pub step: S,
    pub pump: P,
}

/// A tail-only registration returns every owner when its exact parent already has a row.
#[derive(Debug, Eq, PartialEq)]
pub struct TailRegistrationRefused<T, S> {
    pub reason: RegistrationRefusal,
    pub parent: T,
    pub step: S,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationRefusal {
    /// No row could be reserved.
    Capacity,
    /// That parent already has a registered service.
    Duplicate,
}

/// A parent handed back for release. It exists only once its reply is stored.
#[must_use = "the parent's release is owed: X's owner cannot restore it otherwise"]
#[derive(Debug, Eq, PartialEq)]
pub struct SettledParent<K, T> {
    pub key: K,
    pub parent: T,
}

enum Phase<T, S, P, E, R> {
    /// The step and pump are kept; X has not reached its reply yet.
    Registered { parent: T, step: S, pump: P },
    /// The provider already returned; X has not reached its intercepted reply yet.
    RegisteredTail { parent: T, step: S },
    /// X's reply envelope was intercepted. The pump is driven at root boundaries.
    Awaiting { parent: T, step: S, pump: P, envelope: E },
    /// The provider result is in `step`; only the no-effect tail may be retried.
    TailPending { parent: T, step: S, envelope: E },
    /// The pump is out with its driver. Nothing else may drive it meanwhile.
    Driving { parent: T, step: S, envelope: E },
    /// The pump finished and the step is out with its runner, which owes the reply.
    Completing { parent: T, envelope: E },
    /// The step ran and its reply is kept. The parent has been handed back.
    Settled { envelope: E, reply: R },
    /// A duplicate stopped source appeared while the step was completing. Keep its exact
    /// answer and intercepted envelope, but never hand the parent back or release a Reply.
    FencedReply { parent: T, envelope: E, reply: R },
    /// The pump entered an uncertain effect. Nothing is replied and nothing is released.
    Fenced { _parent: T, _step: Option<S>, _pump: Option<P>, _envelope: E },
    /// Only observable inside one transition of this module.
    Moving,
}

struct Row<K, T, S, P, E, R> {
    key: K,
    phase: Phase<T, S, P, E, R>,
    quarantined: bool,
}

/// The registered services, keyed by the parked parent of the lane that called them.
///
/// Driving a pump or running a step may reenter this owner (a nested service registers, a
/// nested lane replies). Every transition therefore moves its value out and back in separate
/// calls; no borrow of a row is held while the caller runs a pump or a step.
pub struct ServiceContinuations<K, T, S, P, E, R> {
    rows: Vec<Row<K, T, S, P, E, R>>,
    /// Rows promised to outstanding [`ServiceReservation`]s; their capacity is already held.
    reserved: usize,
    /// Counts each row made drivable by progress: an intercepted reply or a kept follow-on pump.
    progress: u64,
}

/// One row's capacity, held before a service enters its dispatch. Registering with it can
/// never be refused for capacity, so no refusal can follow an entered effect.
#[must_use = "a reservation is consumed by register_reserved or returned by release"]
#[derive(Debug, Eq, PartialEq)]
pub struct ServiceReservation {
    _private: (),
}

/// What a step produced when it ran.
#[derive(Debug, Eq, PartialEq)]
pub enum Completion<S, P, R> {
    /// The service's true reply.
    Reply(R),
    /// The step's own tail entered another pump that stopped unfinished: keep the remaining
    /// step and that pump for the same parked parent.
    Again(S, P),
    /// The provider finished, but a no-effect tail check was busy. Never drive its pump again.
    RetryTail(S),
    /// The post-provider tail lost exact identity or entered an uncertain effect. Keep all owners.
    FenceTail(S),
    /// The step moved into another quarantined owner. Fence this row's parent and Reply
    /// without inventing a step result or dropping the intercepted envelope.
    FenceNoTail,
}

/// The outcome of one tail attempt. A newly entered unfinished pump is retained, never replayed.
#[derive(Debug, Eq, PartialEq)]
pub enum TailCompletion<S, P, R> {
    Reply(R),
    Retry(S),
    Fence(S),
    /// The tail entered another pump that stopped unfinished; drive that pump for this row.
    Again(S, P),
}

impl<K: Copy + Eq, T, S, P, E, R> ServiceContinuations<K, T, S, P, E, R> {
    pub const fn new() -> Self { Self { rows: Vec::new(), reserved: 0, progress: 0 } }

    /// Hold one row's capacity before the service enters anything.
    pub fn reserve(&mut self) -> Result<ServiceReservation, RegistrationRefusal> {
        // Capacity for every row, every outstanding reservation and this one.
        self.rows.try_reserve(self.reserved + 1).map_err(|_| RegistrationRefusal::Capacity)?;
        self.reserved += 1;
        Ok(ServiceReservation { _private: () })
    }

    /// Return an unused reservation.
    pub fn release(&mut self, reservation: ServiceReservation) {
        let ServiceReservation { _private: () } = reservation;
        self.reserved -= 1;
    }

    /// [`Self::register`] with capacity held since before entry; only a duplicate is refused.
    pub fn register_reserved(
        &mut self, reservation: ServiceReservation, key: K, parent: T, step: S, pump: P,
    ) -> Result<(), RegistrationRefused<T, S, P>> {
        self.release(reservation);
        if self.rows.iter().any(|row| row.key == key) {
            return Err(RegistrationRefused {
                reason: RegistrationRefusal::Duplicate, parent, step, pump,
            });
        }
        debug_assert!(self.rows.capacity() > self.rows.len() + self.reserved);
        self.rows.push(Row { key, phase: Phase::Registered { parent, step, pump }, quarantined: false });
        Ok(())
    }

    /// Register an already completed provider's tail before X's reply is intercepted.
    /// Capacity was held before provider entry; this transition cannot allocate.
    pub fn register_tail_reserved(
        &mut self, reservation: ServiceReservation, key: K, parent: T, step: S,
    ) -> Result<(), TailRegistrationRefused<T, S>> {
        self.release(reservation);
        if self.rows.iter().any(|row| row.key == key) {
            return Err(TailRegistrationRefused {
                reason: RegistrationRefusal::Duplicate, parent, step,
            });
        }
        debug_assert!(self.rows.capacity() > self.rows.len() + self.reserved);
        self.rows.push(Row { key, phase: Phase::RegisteredTail { parent, step }, quarantined: false });
        Ok(())
    }

    fn row(&mut self, key: K) -> Option<&mut Row<K, T, S, P, E, R>> {
        self.rows.iter_mut().find(|row| row.key == key)
    }

    /// A second stopped source claimed this exact parent. Its caller retains that second
    /// owner separately; this row still intercepts X's envelope, but no pump, tail or reply
    /// may advance past the duplicate until an explicit owner-specific resolution exists.
    pub fn quarantine_key(&mut self, key: K) -> bool {
        let Some(row) = self.row(key) else { return false };
        row.quarantined = true;
        true
    }

    /// Keep `step` and the unfinished `pump` for the parked `parent` of lane X. The row is
    /// reserved here, so no later transition allocates.
    pub fn register(
        &mut self, key: K, parent: T, step: S, pump: P,
    ) -> Result<(), RegistrationRefused<T, S, P>> {
        let reason = if self.rows.iter().any(|row| row.key == key) {
            Some(RegistrationRefusal::Duplicate)
        } else if self.rows.try_reserve(self.reserved + 1).is_err() {
            Some(RegistrationRefusal::Capacity)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(RegistrationRefused { reason, parent, step, pump });
        }
        self.rows.push(Row { key, phase: Phase::Registered { parent, step, pump }, quarantined: false });
        Ok(())
    }

    /// Called before a reply is sent on a lane. A reply to a lane with a registered service
    /// is not sent: its envelope is kept and the key of the parent whose restore X's owner
    /// now awaits is returned. Any other reply is handed back unchanged.
    pub fn intercept(&mut self, owns: impl Fn(K) -> bool, envelope: E) -> Result<K, E> {
        let Some(row) = self.rows.iter_mut()
            .find(|row| matches!(row.phase,
                Phase::Registered { .. } | Phase::RegisteredTail { .. }) && owns(row.key))
        else { return Err(envelope) };
        row.phase = match core::mem::replace(&mut row.phase, Phase::Moving) {
            Phase::Registered { parent, step, pump } =>
                Phase::Awaiting { parent, step, pump, envelope },
            Phase::RegisteredTail { parent, step } =>
                Phase::TailPending { parent, step, envelope },
            _ => unreachable!("matched above"),
        };
        let key = row.key;
        self.progress = self.progress.wrapping_add(1);
        Ok(key)
    }

    /// Whether `key`'s service is still unsettled. Its parent's restore is then a no-effect
    /// refusal: the owner retries later and must not fence the lane.
    pub fn awaiting(&self, key: K) -> bool {
        self.rows.iter().any(|row| row.key == key && matches!(row.phase,
            Phase::Registered { .. } | Phase::RegisteredTail { .. }
                | Phase::Awaiting { .. } | Phase::TailPending { .. }
                | Phase::Driving { .. } | Phase::Completing { .. }))
    }

    /// The exact row has intercepted its lane's Reply. A merely registered service cannot
    /// authorize an outer returned receive, and a settled row no longer owns that wait.
    pub fn intercepted(&self, key: K) -> bool {
        self.rows.iter().any(|row| row.key == key && matches!(row.phase,
            Phase::Awaiting { .. } | Phase::TailPending { .. }
                | Phase::Driving { .. } | Phase::Completing { .. }))
    }

    /// The service has stored its true reply and handed its parent back for restoration.
    /// The envelope remains in this row until that parent has actually been restored.
    pub fn settled(&self, key: K) -> bool {
        self.rows.iter().any(|row| row.key == key
            && !row.quarantined && matches!(row.phase, Phase::Settled { .. }))
    }

    /// The services whose lane has replied and whose pump may be driven, in registration
    /// order. A lane that has not reached its reply yet is never driven.
    pub fn drivable(&self) -> impl Iterator<Item = K> + '_ {
        self.rows.iter()
            .filter(|row| !row.quarantined && matches!(row.phase, Phase::Awaiting { .. }))
            .map(|row| row.key)
    }

    /// Whether any service's pump may be driven.
    pub fn has_drivable(&self) -> bool { self.drivable().next().is_some() }

    /// The identity of the drivable pumps and tails, or `None` if there are none (#656). It
    /// changes when a lane's reply is intercepted or a step keeps another pump, never when a
    /// drive is refused with no effect, so a root polling once per identity cannot spin.
    pub fn ready_identity(&self) -> Option<u64> {
        (self.has_drivable() || self.drivable_tails().next().is_some()).then_some(self.progress)
    }

    /// Tails whose provider result is already retained and whose Reply was intercepted.
    pub fn drivable_tails(&self) -> impl Iterator<Item = K> + '_ {
        self.rows.iter()
            .filter(|row| !row.quarantined && matches!(row.phase, Phase::TailPending { .. }))
            .map(|row| row.key)
    }

    /// Take one no-pump tail; its owner must call `continue_tail`, `fence_tail`, or `settle`.
    pub fn take_tail(&mut self, key: K) -> Option<S> {
        let row = self.row(key).filter(|row| !row.quarantined && matches!(row.phase, Phase::TailPending { .. }))?;
        let Phase::TailPending { parent, step, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Completing { parent, envelope };
        Some(step)
    }

    /// Take `key`'s pump to drive it once. It must come back through [`Self::unfinished`],
    /// [`Self::fenced`] or [`Self::finished`].
    pub fn take_pump(&mut self, key: K) -> Option<P> {
        let row = self.row(key).filter(|row| !row.quarantined && matches!(row.phase, Phase::Awaiting { .. }))?;
        let Phase::Awaiting { parent, step, pump, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Driving { parent, step, envelope };
        Some(pump)
    }

    /// The pump is still unfinished; keep it for the next drive.
    pub fn unfinished(&mut self, key: K, pump: P) -> Result<(), P> {
        let Some(row) = self.row(key).filter(|row| matches!(row.phase, Phase::Driving { .. }))
        else { return Err(pump) };
        let Phase::Driving { parent, step, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Awaiting { parent, step, pump, envelope };
        Ok(())
    }

    /// The pump entered an uncertain effect: keep everything and never drive or reply again.
    pub fn fenced(&mut self, key: K, pump: P) -> Result<(), P> {
        let Some(row) = self.row(key).filter(|row| matches!(row.phase, Phase::Driving { .. }))
        else { return Err(pump) };
        let Phase::Driving { parent, step, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Fenced {
            _parent: parent, _step: Some(step), _pump: Some(pump), _envelope: envelope,
        };
        Ok(())
    }

    /// The pump finished. Its step is handed out exactly once; its runner owes
    /// [`Self::settle`] with the reply the step produced.
    pub fn finished(&mut self, key: K) -> Option<S> {
        let row = self.row(key).filter(|row| matches!(row.phase, Phase::Driving { .. }))?;
        let Phase::Driving { parent, step, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Completing { parent, envelope };
        Some(step)
    }

    /// The step's tail kept another pump: drive that pump for the same parent and run the
    /// remaining step when it finishes. Nothing is replied meanwhile.
    pub fn continue_with(&mut self, key: K, step: S, pump: P) -> Result<(), (S, P)> {
        let Some(row) = self.row(key).filter(|row| matches!(row.phase, Phase::Completing { .. }))
        else { return Err((step, pump)) };
        let Phase::Completing { parent, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Awaiting { parent, step, pump, envelope };
        self.progress = self.progress.wrapping_add(1);
        Ok(())
    }

    /// A completed provider's target check was Busy before copyout. Retain its exact result
    /// and Reply envelope for another no-effect tail attempt.
    pub fn continue_tail(&mut self, key: K, step: S) -> Result<(), S> {
        let Some(row) = self.row(key).filter(|row| matches!(row.phase, Phase::Completing { .. }))
        else { return Err(step) };
        let Phase::Completing { parent, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::TailPending { parent, step, envelope };
        Ok(())
    }

    /// Stale identity or uncertain post-provider effect: keep parent, result and Reply forever.
    pub fn fence_tail(&mut self, key: K, step: S) -> Result<(), S> {
        let Some(row) = self.row(key).filter(|row| matches!(row.phase, Phase::Completing { .. }))
        else { return Err(step) };
        let Phase::Completing { parent, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Fenced {
            _parent: parent, _step: Some(step), _pump: None, _envelope: envelope,
        };
        Ok(())
    }

    /// The completing step was transferred to a stopped child owner. Its original service
    /// row still holds the exact parent and intercepted Reply, permanently without a reply.
    pub fn fence_no_tail(&mut self, key: K) -> bool {
        let Some(row) = self.row(key).filter(|row| matches!(row.phase, Phase::Completing { .. }))
        else { return false };
        let Phase::Completing { parent, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        row.phase = Phase::Fenced {
            _parent: parent, _step: None, _pump: None, _envelope: envelope,
        };
        true
    }

    /// Store the step's reply, then hand back the parent for release.
    pub fn settle(&mut self, key: K, reply: R) -> Option<SettledParent<K, T>> {
        let row = self.row(key).filter(|row| matches!(row.phase, Phase::Completing { .. }))?;
        let Phase::Completing { parent, envelope } =
            core::mem::replace(&mut row.phase, Phase::Moving)
        else { unreachable!("matched above") };
        if row.quarantined {
            row.phase = Phase::FencedReply { parent, envelope, reply };
            return None;
        }
        row.phase = Phase::Settled { envelope, reply };
        Some(SettledParent { key, parent })
    }

    /// After X's parent is restored, release its reply exactly once.
    pub fn take_reply(&mut self, key: K) -> Option<(E, R)> {
        let index = self.rows.iter().position(|row|
            row.key == key && !row.quarantined && matches!(row.phase, Phase::Settled { .. }))?;
        match self.rows.swap_remove(index).phase {
            Phase::Settled { envelope, reply } => Some((envelope, reply)),
            _ => unreachable!("matched above"),
        }
    }

    pub fn is_empty(&self) -> bool { self.rows.is_empty() }
}

impl<K: Copy + Eq, T, S, P, E, R> Default for ServiceContinuations<K, T, S, P, E, R> {
    fn default() -> Self { Self::new() }
}

/// What one drive of a kept inner pump did.
#[derive(Debug, Eq, PartialEq)]
pub enum PumpProgress<P, O> {
    /// Still unfinished; the same pump is kept for the next drive.
    Unfinished(P),
    /// The dispatch finished with this true outcome.
    Finished(O),
    /// The pump entered an uncertain effect. It is kept and never driven again.
    Fenced(P),
}

/// Drive `key`'s pump once through `owner`, which is reborrowed for each transition only.
/// A finished pump's step runs once on its true outcome and the parent is returned only after
/// the reply is stored.
pub fn drive_one<K: Copy + Eq, T, S, P, E, R, O, Owner>(
    owner: &mut Owner,
    services: impl Fn(&mut Owner) -> &mut ServiceContinuations<K, T, S, P, E, R>,
    key: K,
    progress: impl FnOnce(P) -> PumpProgress<P, O>,
    complete: impl FnOnce(S, O) -> Completion<S, P, R>,
) -> Option<SettledParent<K, T>> {
    let pump = services(owner).take_pump(key)?;
    match progress(pump) {
        PumpProgress::Unfinished(pump) => { let _ = services(owner).unfinished(key, pump); None }
        PumpProgress::Fenced(pump) => { let _ = services(owner).fenced(key, pump); None }
        PumpProgress::Finished(outcome) => {
            let step = services(owner).finished(key)?;
            match complete(step, outcome) {
                Completion::Reply(reply) => services(owner).settle(key, reply),
                Completion::Again(step, pump) => {
                    // The row is Completing here, so this always succeeds.
                    let _ = services(owner).continue_with(key, step, pump);
                    None
                }
                Completion::RetryTail(step) => {
                    let _ = services(owner).continue_tail(key, step);
                    None
                }
                Completion::FenceTail(step) => {
                    let _ = services(owner).fence_tail(key, step);
                    None
                }
                Completion::FenceNoTail => {
                    let _ = services(owner).fence_no_tail(key);
                    None
                }
            }
        }
    }
}

/// Redrive a retained tail without replaying the pump that produced it. The tail may enter a
/// new pump, which is then owned by this same parent and envelope until its true completion.
/// The row is moved out before `complete`, so a nested service may register during copyout.
pub fn drive_tail_one<K: Copy + Eq, T, S, P, E, R, Owner>(
    owner: &mut Owner,
    services: impl Fn(&mut Owner) -> &mut ServiceContinuations<K, T, S, P, E, R>,
    key: K,
    complete: impl FnOnce(S) -> TailCompletion<S, P, R>,
) -> Option<SettledParent<K, T>> {
    let step = services(owner).take_tail(key)?;
    match complete(step) {
        TailCompletion::Reply(reply) => services(owner).settle(key, reply),
        TailCompletion::Retry(step) => {
            let _ = services(owner).continue_tail(key, step);
            None
        }
        TailCompletion::Fence(step) => {
            let _ = services(owner).fence_tail(key, step);
            None
        }
        TailCompletion::Again(step, pump) => {
            let _ = services(owner).continue_with(key, step, pump);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Parent handle, step, pump (drives left before it finishes), envelope and reply.
    type Services = ServiceContinuations<u32, &'static str, u8, u8, u64, (u64, i32)>;

    fn intercepted(key: u32, pump: u8) -> Services {
        let mut services = Services::new();
        services.register(key, "parent", 7, pump).unwrap();
        assert_eq!(services.intercept(|owner| owner == key, 0xE), Ok(key),
            "the lane's envelope is kept, never sent");
        services
    }

    /// One drive: a pump at 0 finishes with outcome 0x10.
    fn advance(pump: u8) -> PumpProgress<u8, i32> {
        if pump == 0 { PumpProgress::Finished(0x10) } else { PumpProgress::Unfinished(pump - 1) }
    }

    fn drive(services: &mut Services, key: u32,
        complete: impl FnOnce(u8, i32) -> (u64, i32)) -> Option<SettledParent<u32, &'static str>> {
        drive_one(services, |services| services, key, advance,
            |step, outcome| Completion::Reply(complete(step, outcome)))
    }

    /// #656: the root polls once per identity of ready kept pumps, so the identity must move
    /// with progress and stay put across a no-effect refusal.
    #[test]
    fn the_ready_identity_moves_only_with_progress() {
        let mut services = Services::new();
        assert_eq!(services.ready_identity(), None, "nothing registered is ready");
        services.register(3, "parent", 7, 2).unwrap();
        assert_eq!(services.ready_identity(), None, "a lane that has not replied is not ready");
        assert_eq!(services.intercept(|owner| owner == 3, 0xE), Ok(3));
        let first = services.ready_identity().expect("an intercepted lane is ready");
        assert_eq!(drive(&mut services, 3, |_, _| panic!("step ran early")), None);
        assert_eq!(services.ready_identity(), Some(first), "a refused drive is not progress");
        services.register(4, "parent", 7, 0).unwrap();
        assert_eq!(services.intercept(|owner| owner == 4, 0xF), Ok(4));
        let second = services.ready_identity().expect("two lanes are ready");
        assert_ne!(second, first, "another lane's reply is new ready work");
        let pump = services.take_pump(4).unwrap();
        assert_eq!(advance(pump), PumpProgress::Finished(0x10));
        let step = services.finished(4).unwrap();
        services.continue_with(4, step, 1).ok().unwrap();
        assert_ne!(services.ready_identity(), Some(second), "a kept follow-on pump is progress");
    }

    #[test]
    fn no_reply_exists_before_the_inner_pump_finishes() {
        let mut services = intercepted(3, 2);
        assert!(services.take_reply(3).is_none());
        assert_eq!(drive(&mut services, 3, |_, _| panic!("step ran early")), None);
        assert!(services.awaiting(3), "the owner sees a no-effect refusal and retries");
        assert!(services.take_reply(3).is_none());
    }

    #[test]
    fn the_step_runs_exactly_once_on_the_true_outcome() {
        let mut services = intercepted(3, 1);
        let mut runs = vec![];
        let mut released = vec![];
        for _ in 0..4 {
            if let Some(parent) = drive(&mut services, 3,
                |step, outcome| { runs.push((step, outcome)); (1, outcome) })
            { released.push(parent); }
        }
        assert_eq!(runs, vec![(7, 0x10)]);
        assert_eq!(released, vec![SettledParent { key: 3, parent: "parent" }]);
        assert!(services.finished(3).is_none(), "the step is never handed out twice");
    }

    #[test]
    fn a_fenced_inner_pump_never_replies() {
        let mut services = intercepted(3, 9);
        assert_eq!(drive_one(&mut services, |services| services, 3, PumpProgress::Fenced,
            |_, _: i32| -> Completion<u8, u8, (u64, i32)> { panic!("a fenced pump ran its step") }), None);
        assert_eq!(drive_one(&mut services, |services| services, 3,
            |_| -> PumpProgress<u8, i32> { panic!("a fenced pump is never driven again") },
            |_, _| -> Completion<u8, u8, (u64, i32)> { panic!("step") }), None);
        assert!(!services.awaiting(3), "the owner must fence the lane, not retry it");
        assert!(!services.has_drivable() && services.take_reply(3).is_none());
    }

    #[test]
    fn a_stopped_component_keeps_the_exact_parent_step_pump_and_reply() {
        let mut services = intercepted(19, 9);
        assert_eq!(drive_one(&mut services, |services| services, 19, PumpProgress::Fenced,
            |_, _: i32| -> Completion<u8, u8, (u64, i32)> {
                panic!("a stopped component cannot complete its service")
            }), None);
        let row = services.rows.iter().find(|row| row.key == 19).unwrap();
        match &row.phase {
            Phase::Fenced { _parent, _step, _pump, _envelope } => {
                assert_eq!(*_parent, "parent");
                assert_eq!(*_step, Some(7));
                assert_eq!(*_pump, Some(9));
                assert_eq!(*_envelope, 0xE);
            }
            _ => panic!("the stopped service lost its exact owner"),
        }
        assert!(!services.has_drivable());
        assert_eq!(services.take_reply(19), None);
    }

    #[test]
    fn a_duplicate_wall_before_reply_intercepts_but_never_drives_the_original() {
        let mut services = Services::new();
        services.register(19, "first", 7, 9).unwrap();
        let slot = services.reserve().unwrap();
        let refused = services.register_reserved(slot, 19, "wall", 8, 10).unwrap_err();
        assert_eq!(refused.reason, RegistrationRefusal::Duplicate);
        assert!(services.quarantine_key(19));
        assert_eq!(services.intercept(|key| key == 19, 0xE), Ok(19));
        assert!(!services.has_drivable());
        assert_eq!(services.take_reply(19), None);
        let row = services.rows.iter().find(|row| row.key == 19).unwrap();
        assert!(matches!(row.phase, Phase::Awaiting { .. }));
    }

    #[test]
    fn a_duplicate_wall_after_reply_keeps_the_original_envelope() {
        let mut services = intercepted(19, 9);
        assert!(services.quarantine_key(19));
        assert!(!services.has_drivable());
        assert_eq!(services.take_reply(19), None);
        let row = services.rows.iter().find(|row| row.key == 19).unwrap();
        match &row.phase {
            Phase::Awaiting { parent, step, pump, envelope } =>
                assert_eq!((*parent, *step, *pump, *envelope), ("parent", 7, 9, 0xE)),
            _ => panic!("quarantine lost the intercepted Reply"),
        }
    }

    #[test]
    fn a_duplicate_wall_during_completion_keeps_the_returned_answer() {
        let mut services = intercepted(19, 0);
        let pump = services.take_pump(19).unwrap();
        assert_eq!(advance(pump), PumpProgress::Finished(0x10));
        let step = services.finished(19).unwrap();
        assert!(services.quarantine_key(19));
        assert_eq!(services.settle(19, (1, i32::from(step))), None);
        assert_eq!(services.take_reply(19), None);
        let row = services.rows.iter().find(|row| row.key == 19).unwrap();
        match &row.phase {
            Phase::FencedReply { parent, envelope, reply } =>
                assert_eq!((*parent, *envelope, *reply), ("parent", 0xE, (1, 7))),
            _ => panic!("quarantine lost the completing answer"),
        }
    }

    #[test]
    fn a_moved_wall_step_fences_its_original_parent_and_reply_without_an_answer() {
        let mut services = intercepted(23, 0);
        let pump = services.take_pump(23).unwrap();
        assert_eq!(advance(pump), PumpProgress::Finished(0x10));
        let step = services.finished(23).unwrap();
        assert_eq!(step, 7, "the caller moves the step into the wall owner");
        assert!(services.fence_no_tail(23));
        assert_eq!(services.take_reply(23), None);
        let row = services.rows.iter().find(|row| row.key == 23).unwrap();
        match &row.phase {
            Phase::Fenced { _parent, _step, _pump, _envelope } => {
                assert_eq!(*_parent, "parent");
                assert_eq!(*_step, None);
                assert_eq!(*_pump, None);
                assert_eq!(*_envelope, 0xE);
            }
            _ => panic!("moved wall step released its original Reply"),
        }
    }

    #[test]
    fn the_parent_is_released_only_after_the_reply_exists() {
        let mut services = intercepted(5, 0);
        let pump = services.take_pump(5).unwrap();
        assert_eq!(advance(pump), PumpProgress::Finished(0x10));
        let step = services.finished(5).unwrap();
        assert!(services.take_reply(5).is_none(), "no reply while the step is out");
        assert!(services.awaiting(5));
        let parent = services.settle(5, (1, i32::from(step))).unwrap();
        assert_eq!(parent, SettledParent { key: 5, parent: "parent" });
        assert!(!services.awaiting(5));
        assert_eq!(services.take_reply(5), Some((0xE, (1, 7))));
    }

    #[test]
    fn the_reply_is_released_once() {
        let mut services = intercepted(5, 0);
        assert!(drive(&mut services, 5, |_, outcome| (1, outcome)).is_some());
        assert_eq!(services.take_reply(5), Some((0xE, (1, 0x10))));
        assert_eq!(services.take_reply(5), None, "a released reply is never sent twice");
        assert!(services.is_empty());
    }

    #[test]
    fn a_lane_that_has_not_replied_yet_is_not_driven() {
        let mut services = Services::new();
        services.register(3, "parent", 7, 0).unwrap();
        assert!(!services.has_drivable() && services.take_pump(3).is_none());
        assert!(services.awaiting(3));
    }

    #[test]
    fn a_pump_out_with_its_driver_admits_a_nested_service() {
        // Driving a pump can run another service that registers, and another lane's reply.
        let mut services = intercepted(3, 0);
        let pump = services.take_pump(3).unwrap();
        assert!(services.take_pump(3).is_none(), "a pump out with its driver is driven once");
        services.register(4, "nested", 8, 0).unwrap();
        assert_eq!(services.intercept(|key| key == 4, 0xF), Ok(4));
        assert_eq!(services.intercept(|key| key == 3, 0xA), Err(0xA),
            "the driven lane's reply was already intercepted");
        services.unfinished(3, pump).unwrap();
        assert_eq!(services.drivable().collect::<alloc::vec::Vec<_>>(), vec![3, 4]);
    }

    #[test]
    fn another_lane_replies_normally() {
        let mut services = Services::new();
        services.register(3, "parent", 7, 0).unwrap();
        assert_eq!(services.intercept(|key| key == 4, 0xA), Err(0xA));
        assert_eq!(services.intercept(|key| key == 3, 0xB), Ok(3));
        assert_eq!(services.intercept(|key| key == 3, 0xC), Err(0xC),
            "only the one reply the service owes is intercepted");
    }

    #[test]
    fn a_refused_registration_hands_everything_back() {
        let mut services = intercepted(3, 0);
        let refused = services.register(3, "again", 8, 1).unwrap_err();
        assert_eq!(refused, RegistrationRefused {
            reason: RegistrationRefusal::Duplicate, parent: "again", step: 8, pump: 1,
        });
    }

    #[test]
    fn a_reserved_registration_is_never_refused_for_capacity() {
        let mut services = Services::new();
        let first = services.reserve().unwrap();
        let second = services.reserve().unwrap();
        // Unreserved registrations cannot consume the reserved rows' capacity.
        services.register(9, "other", 1, 0).unwrap();
        let capacity = services.rows.capacity();
        services.register_reserved(first, 3, "parent", 7, 0).unwrap();
        services.register_reserved(second, 4, "parent", 8, 0).unwrap();
        assert_eq!(services.rows.capacity(), capacity, "a reserved row never allocates");
        assert!(services.awaiting(3) && services.awaiting(4));
    }

    #[test]
    fn a_released_reservation_returns_its_row() {
        let mut services = Services::new();
        let reservation = services.reserve().unwrap();
        services.release(reservation);
        assert_eq!(services.reserved, 0);
        assert!(services.is_empty());
    }

    #[test]
    fn a_step_that_keeps_another_pump_replies_only_after_that_pump_finishes() {
        let mut services = intercepted(3, 0);
        let mut runs = vec![];
        // The first step's tail entered a second pump (2 drives left) and keeps step 8.
        assert!(drive_one(&mut services, |services| services, 3, advance,
            |step, outcome| { runs.push((step, outcome)); Completion::Again(8, 2) }).is_none());
        assert!(services.awaiting(3), "the parent stays parked for the second pump");
        assert!(services.take_reply(3).is_none());
        let mut settled = None;
        for _ in 0..3 {
            if let Some(parent) = drive_one(&mut services, |services| services, 3, advance,
                |step, outcome| { runs.push((step, outcome)); Completion::Reply((1, outcome)) })
            { settled = Some(parent); }
        }
        assert_eq!(runs, vec![(7, 0x10), (8, 0x10)]);
        assert_eq!(settled, Some(SettledParent { key: 3, parent: "parent" }));
        assert_eq!(services.take_reply(3), Some((0xE, (1, 0x10))));
    }

    #[test]
    fn a_finished_provider_result_survives_busy_without_replaying_its_pump() {
        type TailServices = ServiceContinuations<u32, &'static str, (u8, i32), u8, u64, (u64, i32)>;
        let mut services = TailServices::new();
        services.register(3, "parent", (7, 0), 0).unwrap();
        assert_eq!(services.intercept(|owner| owner == 3, 0xE), Ok(3));
        let mut pump_drives = 0;
        assert_eq!(drive_one(&mut services, |services| services, 3,
            |_| { pump_drives += 1; PumpProgress::Finished(42) },
            |(target, _), result| Completion::RetryTail((target, result))), None);
        assert_eq!(pump_drives, 1);
        assert!(services.awaiting(3) && !services.has_drivable());
        assert_eq!(services.drivable_tails().collect::<alloc::vec::Vec<_>>(), vec![3]);
        assert_eq!(services.take_reply(3), None);
        assert_eq!(drive_tail_one(&mut services, |services| services, 3,
            |step| {
                assert_eq!(step, (7, 42), "the true provider result and target stay together");
                TailCompletion::Retry(step)
            }), None);
        assert_eq!(pump_drives, 1);
        assert_eq!(services.take_reply(3), None);
        assert_eq!(drive_tail_one(&mut services, |services| services, 3,
            |(target, result)| {
                assert_eq!(target, 7);
                TailCompletion::Reply((1, result))
            }), Some(SettledParent { key: 3, parent: "parent" }));
        assert_eq!(services.take_reply(3), Some((0xE, (1, 42))));
        assert_eq!(services.take_reply(3), None);
    }

    #[test]
    fn a_stale_tail_fences_the_parent_result_and_reply() {
        let mut services = intercepted(3, 0);
        assert_eq!(drive_one(&mut services, |services| services, 3, advance,
            |step, _| Completion::RetryTail(step)), None);
        assert_eq!(drive_tail_one(&mut services, |services| services, 3,
            TailCompletion::Fence), None);
        assert!(!services.awaiting(3));
        assert!(!services.has_drivable());
        assert_eq!(services.drivable_tails().next(), None);
        assert_eq!(services.take_reply(3), None);
        let row = services.row(3).unwrap();
        assert!(matches!(&row.phase, Phase::Fenced {
            _parent: "parent", _step: Some(7), _pump: None, _envelope: 0xE,
        }), "the exact target, parent and Reply envelope remain owned");
    }

    #[test]
    fn a_reserved_inline_tail_waits_for_its_exact_reply_envelope() {
        let mut services = Services::new();
        let slot = services.reserve().unwrap();
        let capacity = services.rows.capacity();
        services.register_tail_reserved(slot, 3, "parent", 7).unwrap();
        assert_eq!(services.rows.capacity(), capacity, "registration cannot allocate after entry");
        assert!(services.awaiting(3));
        assert_eq!(services.drivable_tails().next(), None);
        assert_eq!(drive_tail_one(&mut services, |services| services, 3,
            |_| -> TailCompletion<u8, u8, (u64, i32)> { panic!("no envelope yet") }), None);
        assert_eq!(services.intercept(|owner| owner == 3, 0xE), Ok(3));
        assert_eq!(drive_tail_one(&mut services, |services| services, 3,
            |step| TailCompletion::Reply((1, i32::from(step)))),
            Some(SettledParent { key: 3, parent: "parent" }));
        assert_eq!(services.take_reply(3), Some((0xE, (1, 7))));
    }

    #[test]
    fn duplicate_inline_tail_registration_returns_every_owner() {
        let mut services = intercepted(3, 0);
        let slot = services.reserve().unwrap();
        assert_eq!(services.register_tail_reserved(slot, 3, "other", 8),
            Err(TailRegistrationRefused {
                reason: RegistrationRefusal::Duplicate, parent: "other", step: 8,
            }));
        assert!(services.awaiting(3));
        assert_eq!(services.take_reply(3), None);
    }

    #[test]
    fn an_inline_tail_can_keep_a_new_pump_without_losing_its_reply() {
        let mut services = Services::new();
        let slot = services.reserve().unwrap();
        services.register_tail_reserved(slot, 3, "parent", 7).unwrap();
        assert_eq!(services.intercept(|owner| owner == 3, 0xE), Ok(3));
        assert_eq!(drive_tail_one(&mut services, |services| services, 3,
            |step| TailCompletion::Again(step + 1, 0)), None);
        assert!(services.awaiting(3));
        assert_eq!(services.take_reply(3), None);
        assert_eq!(services.drivable_tails().next(), None);
        assert_eq!(services.drivable().collect::<alloc::vec::Vec<_>>(), vec![3]);
        assert!(matches!(&services.row(3).unwrap().phase, Phase::Awaiting {
            parent: "parent", step: 8, pump: 0, envelope: 0xE,
        }), "the new pump inherits the exact parent, tail, and Reply envelope");
        let mut pump_drives = 0;
        assert_eq!(drive_one(&mut services, |services| services, 3,
            |_| { pump_drives += 1; PumpProgress::Finished(42) },
            |step, result| {
                assert_eq!(step, 8);
                Completion::Reply((1, result))
            }), Some(SettledParent { key: 3, parent: "parent" }));
        assert_eq!(pump_drives, 1);
        assert_eq!(services.take_reply(3), Some((0xE, (1, 42))));
        assert_eq!(services.take_reply(3), None);
    }
}
