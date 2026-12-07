//! Temporary ownership of one physical win32k shared page while nested pumps execute.
//!
//! The active dispatch identity is the authority. Before a nested dispatch overwrites the page,
//! its caller transfers the complete validated publication into the top lease. The lease is
//! returned once to the existing durable pending owner; it is not an independent identity cache.

use crate::{CallbackHeader, DispatchContext, DispatchReturnReceipt, SharedCallbackPublication};

/// Exact client identity attached to an active win32k dispatch and its shared request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPageClientIdentity {
    pub pi: u32,
    pub pid: u64,
    pub generation: u64,
    pub tid: u64,
    pub badge: u64,
    pub tcb: u64,
}

impl SharedPageClientIdentity {
    const fn is_executive(self) -> bool {
        self.pid == 0 && self.generation == 0 && self.tid == 0
            && self.badge == 0 && self.tcb == 0
    }

    /// A Ps process callout issued after the process's last thread retired (the provider's
    /// process-object finalizer) names the exact process generation and no thread.
    const fn is_process_scoped(self) -> bool {
        self.pid != 0 && self.generation != 0 && self.tid == 0 && self.tcb == 0
    }

    const fn is_valid(self) -> bool {
        self.is_executive()
            || self.is_process_scoped()
            || (self.pid != 0 && self.generation != 0 && self.tid != 0
                && self.badge != 0 && self.tcb > 1)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPageLeaseIdentity {
    pub dispatch: DispatchContext,
    pub client: SharedPageClientIdentity,
}

/// Identity known before lane admission or client-window effects. The native adapter
/// authenticates the request kind and retains the ingress Reply outside this copyable key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPageProvisionalIdentity {
    pub dispatch_id: u64,
    pub client: SharedPageClientIdentity,
    pub request_ssn: u64,
    pub request_kind: u64,
}

impl SharedPageProvisionalIdentity {
    pub(crate) const fn is_valid(self) -> bool {
        self.dispatch_id != 0 && self.client.is_valid()
    }
}

/// Report the aggregate effect of pre-lane selection and grants on cancellation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageReservationEffect {
    NoEffect,
    Applied,
    Uncertain,
}

impl SharedPageLeaseIdentity {
    pub(crate) const fn is_valid(self) -> bool {
        // Request-class authentication belongs to the native adapter; hosted Ps uses SSN 0.
        self.dispatch.lane.is_valid() && self.dispatch.dispatch_id != 0
            && self.client.is_valid()
    }
}

/// Dispatch-owned publication in the shared page. Global SAS, GDI, SSDT, and callout cells are
/// independent publications and must not be rewound when a parked dispatch reacquires the page.
/// The native adapter must read a stable header, request/context cells, and callback payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPageSnapshot {
    pub header: CallbackHeader,
    pub callback_payload: [u8; crate::CALLBACK_PAYLOAD_MAX],
    pub publication: SharedCallbackPublication,
    pub request_owner: SharedPageClientIdentity,
    pub request_ssn: u64,
}

impl SharedPageSnapshot {
    pub fn matches(self, identity: SharedPageLeaseIdentity) -> bool {
        self.header.matches_dispatch_identity(
            identity.dispatch.dispatch_id,
            identity.client.pi,
            identity.client.tid,
            identity.client.badge,
        ) && self.request_owner == identity.client
            && self.request_ssn == identity.dispatch.ssn
            && self.publication.request()[0] == self.request_ssn
    }
}

/// Restore the page the authority actually parked for this dispatch. A caller's older copy
/// may carry a full payload but predate handler-return and other nested publications.
pub fn select_authoritative_resume_snapshot(
    identity: SharedPageLeaseIdentity,
    retained_header: CallbackHeader,
    retained_ssn: u64,
    retained_full: Option<SharedPageSnapshot>,
    parked: SharedPageSnapshot,
) -> Option<SharedPageSnapshot> {
    if !retained_header.matches_dispatch_identity(
        identity.dispatch.dispatch_id, identity.client.pi,
        identity.client.tid, identity.client.badge,
    ) || retained_ssn != identity.dispatch.ssn
        || retained_full.is_some_and(|caller| !caller.matches(identity))
        || !parked.matches(identity)
    {
        return None;
    }
    Some(parked)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageLeaseError {
    InvalidIdentity,
    Duplicate,
    Capacity,
    Empty,
    NotTop,
    WrongSnapshot,
    AlreadyDisplaced,
    MissingSnapshot,
    UnexpectedCurrent,
    NotDisplaced,
    RestoreNotApplied,
    Uncertain,
}

/// Native restore is acknowledged only after the exact shared-page write completed. An
/// uncertain effect pins the old publication; it does not authorize retry or release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageRestoreEffect {
    Applied(SharedPageSnapshot),
    NoEffect,
    Uncertain,
}

#[derive(Clone, Copy)]
struct Lease {
    identity: SharedPageLeaseIdentity,
    state: LeaseState,
}

#[derive(Clone, Copy)]
enum LeaseState {
    Live,
    Displaced(SharedPageSnapshot),
    Uncertain(SharedPageSnapshot),
}

/// Fixed capacity follows the physical nested pump stack; no allocation occurs on overwrite.
pub struct SharedPageLeaseStack<const N: usize> {
    frames: [Option<Lease>; N],
    len: usize,
}

impl<const N: usize> SharedPageLeaseStack<N> {
    pub const fn new() -> Self {
        Self { frames: [None; N], len: 0 }
    }

    pub const fn len(&self) -> usize { self.len }

    /// Enter before a pump can issue nested win32k dispatches.
    pub fn begin(&mut self, identity: SharedPageLeaseIdentity) -> Result<(), SharedPageLeaseError> {
        if !identity.is_valid() { return Err(SharedPageLeaseError::InvalidIdentity); }
        if self.frames[..self.len].last().and_then(Option::as_ref)
            .is_some_and(|frame| matches!(frame.state, LeaseState::Uncertain(_)))
        {
            return Err(SharedPageLeaseError::Uncertain);
        }
        if self.frames[..self.len].iter().flatten().any(|frame|
            frame.identity.dispatch.dispatch_id == identity.dispatch.dispatch_id
        ) {
            return Err(SharedPageLeaseError::Duplicate);
        }
        if self.len == N { return Err(SharedPageLeaseError::Capacity); }
        self.frames[self.len] = Some(Lease { identity, state: LeaseState::Live });
        self.len += 1;
        Ok(())
    }

    /// Transfer a stable full publication before another dispatch's first shared-page write.
    pub fn displace(
        &mut self,
        identity: SharedPageLeaseIdentity,
        snapshot: SharedPageSnapshot,
    ) -> Result<(), SharedPageLeaseError> {
        let Some(frame) = self.frames[..self.len].last_mut().and_then(Option::as_mut) else {
            return Err(SharedPageLeaseError::Empty);
        };
        if frame.identity != identity { return Err(SharedPageLeaseError::NotTop); }
        match frame.state {
            LeaseState::Live => {}
            LeaseState::Displaced(_) => return Err(SharedPageLeaseError::AlreadyDisplaced),
            LeaseState::Uncertain(_) => return Err(SharedPageLeaseError::Uncertain),
        }
        if !snapshot.matches(identity) { return Err(SharedPageLeaseError::WrongSnapshot); }
        frame.state = LeaseState::Displaced(snapshot);
        Ok(())
    }

    /// Clear a displaced lease only after the exact old publication was physically restored.
    /// A no-effect refusal retains it; uncertain or mismatched applied evidence quarantines it
    /// without a replay path.
    pub fn acknowledge_restore(
        &mut self,
        identity: SharedPageLeaseIdentity,
        effect: SharedPageRestoreEffect,
    ) -> Result<(), SharedPageLeaseError> {
        let Some(frame) = self.frames[..self.len].last_mut().and_then(Option::as_mut) else {
            return Err(SharedPageLeaseError::Empty);
        };
        if frame.identity != identity { return Err(SharedPageLeaseError::NotTop); }
        let saved = match frame.state {
            LeaseState::Live => return Err(SharedPageLeaseError::NotDisplaced),
            LeaseState::Displaced(saved) => saved,
            LeaseState::Uncertain(_) => return Err(SharedPageLeaseError::Uncertain),
        };
        match effect {
            SharedPageRestoreEffect::Applied(restored) if restored == saved
                && restored.matches(identity) => {
                frame.state = LeaseState::Live;
                Ok(())
            }
            SharedPageRestoreEffect::Applied(_) => {
                frame.state = LeaseState::Uncertain(saved);
                Err(SharedPageLeaseError::WrongSnapshot)
            }
            SharedPageRestoreEffect::NoEffect => Err(SharedPageLeaseError::RestoreNotApplied),
            SharedPageRestoreEffect::Uncertain => {
                frame.state = LeaseState::Uncertain(saved);
                Err(SharedPageLeaseError::Uncertain)
            }
        }
    }

    /// Transfer once to the existing pending owner. Any refusal leaves the top lease intact.
    pub fn finish(
        &mut self,
        identity: SharedPageLeaseIdentity,
        current: Option<SharedPageSnapshot>,
    ) -> Result<SharedPageSnapshot, SharedPageLeaseError> {
        let Some(frame) = self.frames[..self.len].last().and_then(Option::as_ref) else {
            return Err(SharedPageLeaseError::Empty);
        };
        if frame.identity != identity { return Err(SharedPageLeaseError::NotTop); }
        let displaced = match frame.state {
            LeaseState::Live => None,
            LeaseState::Displaced(saved) => Some(saved),
            LeaseState::Uncertain(_) => return Err(SharedPageLeaseError::Uncertain),
        };
        let snapshot = match (displaced, current) {
            (Some(_), Some(_)) => return Err(SharedPageLeaseError::UnexpectedCurrent),
            (Some(snapshot), None) => snapshot,
            (None, Some(snapshot)) => snapshot,
            (None, None) => return Err(SharedPageLeaseError::MissingSnapshot),
        };
        if !snapshot.matches(identity) { return Err(SharedPageLeaseError::WrongSnapshot); }
        self.len -= 1;
        self.frames[self.len] = None;
        Ok(snapshot)
    }

    /// Release a child only after the native pump certified terminal completion and retained
    /// its Reply/output effects. A yielded child must use `finish` with its full publication.
    pub fn finish_terminal(
        &mut self,
        identity: SharedPageLeaseIdentity,
    ) -> Result<(), SharedPageLeaseError> {
        let Some(frame) = self.frames[..self.len].last().and_then(Option::as_ref) else {
            return Err(SharedPageLeaseError::Empty);
        };
        if frame.identity != identity { return Err(SharedPageLeaseError::NotTop); }
        match frame.state {
            LeaseState::Live => {}
            LeaseState::Displaced(_) => return Err(SharedPageLeaseError::AlreadyDisplaced),
            LeaseState::Uncertain(_) => return Err(SharedPageLeaseError::Uncertain),
        }
        self.len -= 1;
        self.frames[self.len] = None;
        Ok(())
    }
}

impl<const N: usize> Default for SharedPageLeaseStack<N> {
    fn default() -> Self { Self::new() }
}

#[derive(Clone, Copy)]
enum PageAuthorityState {
    Reserved(SharedPageProvisionalIdentity),
    Active(SharedPageLeaseIdentity),
    Restoring(SharedPageLeaseIdentity, SharedPageSnapshot),
    Uncertain(SharedPageLeaseIdentity, Option<SharedPageSnapshot>),
    UncertainReservation(SharedPageProvisionalIdentity),
}

/// Read-only physical holder identity, without the private saved page contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageCurrentHolder {
    None,
    Reserved(SharedPageProvisionalIdentity),
    Active(SharedPageLeaseIdentity),
    Restoring(SharedPageLeaseIdentity),
    Uncertain(SharedPageLeaseIdentity),
    UncertainReservation(SharedPageProvisionalIdentity),
}

/// Read-only scheduling result for an exact parked dispatch. Busy does not grant authority to
/// restore the parent or write the page; the owner must still call `reacquire` at that boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageReacquireReadiness {
    Ready,
    Busy(SharedPageCurrentHolder),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageActiveTransitionKind {
    Enter,
    Promote,
    Restore,
    Retained,
    AuditRepair,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPageActiveTransition {
    pub kind: SharedPageActiveTransitionKind,
    pub owner: SharedPageLeaseIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPageAuthorityAudit {
    pub holder: SharedPageCurrentHolder,
    /// The last transition of the current active holder; none when the page is not active.
    pub last_active_transition: Option<SharedPageActiveTransition>,
}

/// The singleton physical page has at most one writer. A parked dispatch retains its checked
/// publication until it reacquires the page; another dispatch may enter only after that park.
/// Native code must retain Replies and continuations separately before entering an effect.
pub struct SharedPageAuthority<const N: usize> {
    current: Option<PageAuthorityState>,
    parked: [Option<(SharedPageLeaseIdentity, SharedPageSnapshot)>; N],
    last_active_transition: Option<SharedPageActiveTransition>,
}

impl<const N: usize> SharedPageAuthority<N> {
    pub const fn new() -> Self {
        Self { current: None, parked: [None; N], last_active_transition: None }
    }

    /// Reserve the physical page before selecting a client or granting its Ps bodies.
    pub fn reserve<R>(
        &mut self, identity: SharedPageProvisionalIdentity, reply: R,
    ) -> Result<R, (SharedPageLeaseError, R)> {
        if !identity.is_valid() { return Err((SharedPageLeaseError::InvalidIdentity, reply)); }
        if matches!(self.current, Some(PageAuthorityState::Uncertain(..)
            | PageAuthorityState::UncertainReservation(..))) {
            return Err((SharedPageLeaseError::Uncertain, reply));
        }
        if self.current.is_some() { return Err((SharedPageLeaseError::NotTop, reply)); }
        if self.parked.iter().flatten().any(|(owner, _)|
            owner.dispatch.dispatch_id == identity.dispatch_id
        ) {
            return Err((SharedPageLeaseError::Duplicate, reply));
        }
        self.current = Some(PageAuthorityState::Reserved(identity));
        self.last_active_transition = None;
        Ok(reply)
    }

    /// Only a certified no-effect cancellation may release a pre-lane reservation.
    pub fn cancel_reservation(
        &mut self, identity: SharedPageProvisionalIdentity, effect: SharedPageReservationEffect,
    ) -> Result<(), SharedPageLeaseError> {
        match self.current {
            Some(PageAuthorityState::Reserved(owner)) if owner == identity => match effect {
                SharedPageReservationEffect::NoEffect => {
                    self.current = None;
                    self.last_active_transition = None;
                    Ok(())
                }
                SharedPageReservationEffect::Applied | SharedPageReservationEffect::Uncertain => {
                    self.current = Some(PageAuthorityState::UncertainReservation(identity));
                    self.last_active_transition = None;
                    Err(SharedPageLeaseError::Uncertain)
                }
            },
            Some(PageAuthorityState::Uncertain(..)
                | PageAuthorityState::UncertainReservation(..)) => Err(SharedPageLeaseError::Uncertain),
            Some(_) => Err(SharedPageLeaseError::NotTop),
            None => Err(SharedPageLeaseError::Empty),
        }
    }

    /// Bind the reservation to the exact admitted physical lane before first page write.
    pub fn promote(
        &mut self, identity: SharedPageProvisionalIdentity, admitted: SharedPageLeaseIdentity,
    ) -> Result<(), SharedPageLeaseError> {
        match self.current {
            Some(PageAuthorityState::Reserved(owner)) if owner == identity => {
                if !admitted.is_valid()
                    || admitted.dispatch.dispatch_id != identity.dispatch_id
                    || admitted.dispatch.ssn != identity.request_ssn
                    || admitted.client != identity.client
                {
                    return Err(SharedPageLeaseError::InvalidIdentity);
                }
                self.current = Some(PageAuthorityState::Active(admitted));
                self.last_active_transition = Some(SharedPageActiveTransition {
                    kind: SharedPageActiveTransitionKind::Promote, owner: admitted,
                });
                Ok(())
            }
            Some(PageAuthorityState::Uncertain(..)
                | PageAuthorityState::UncertainReservation(..)) => Err(SharedPageLeaseError::Uncertain),
            Some(_) => Err(SharedPageLeaseError::NotTop),
            None => Err(SharedPageLeaseError::Empty),
        }
    }

    /// Admission returns the incoming non-Copy Reply unchanged on every refusal. A caller must
    /// retain it and defer rather than manufacture a completed NT status while the page is busy.
    pub fn enter<R>(
        &mut self, identity: SharedPageLeaseIdentity, reply: R,
    ) -> Result<R, (SharedPageLeaseError, R)> {
        if !identity.is_valid() { return Err((SharedPageLeaseError::InvalidIdentity, reply)); }
        if matches!(self.current, Some(PageAuthorityState::Uncertain(..)
            | PageAuthorityState::UncertainReservation(..))) {
            return Err((SharedPageLeaseError::Uncertain, reply));
        }
        if self.current.is_some() { return Err((SharedPageLeaseError::NotTop, reply)); }
        if self.parked.iter().flatten().any(|(owner, _)|
            owner.dispatch.dispatch_id == identity.dispatch.dispatch_id
        ) {
            return Err((SharedPageLeaseError::Duplicate, reply));
        }
        self.current = Some(PageAuthorityState::Active(identity));
        self.last_active_transition = Some(SharedPageActiveTransition {
            kind: SharedPageActiveTransitionKind::Enter, owner: identity,
        });
        Ok(reply)
    }

    /// Transfer a stable, full publication into the exact parked owner before any foreign
    /// header or request write. On refusal the active owner remains in place.
    pub fn capture_and_park(
        &mut self, identity: SharedPageLeaseIdentity, snapshot: SharedPageSnapshot,
    ) -> Result<(), SharedPageLeaseError> {
        match self.current {
            Some(PageAuthorityState::Active(owner)) if owner == identity => {}
            Some(PageAuthorityState::Uncertain(..)
                | PageAuthorityState::UncertainReservation(..)) => return Err(SharedPageLeaseError::Uncertain),
            Some(_) => return Err(SharedPageLeaseError::NotTop),
            None => return Err(SharedPageLeaseError::Empty),
        }
        if !snapshot.matches(identity) { return Err(SharedPageLeaseError::WrongSnapshot); }
        let Some(slot) = self.parked.iter_mut().find(|slot| slot.is_none()) else {
            return Err(SharedPageLeaseError::Capacity);
        };
        *slot = Some((identity, snapshot));
        self.current = None;
        self.last_active_transition = None;
        Ok(())
    }

    /// A capture whose native effect cannot be certified pins the active identity and blocks
    /// all new writers. This state has no retry or release path.
    pub fn quarantine_active(
        &mut self, identity: SharedPageLeaseIdentity,
    ) -> Result<(), SharedPageLeaseError> {
        match self.current {
            Some(PageAuthorityState::Active(owner)) if owner == identity => {
                self.current = Some(PageAuthorityState::Uncertain(identity, None));
                self.last_active_transition = None;
                Ok(())
            }
            Some(PageAuthorityState::Uncertain(..)
                | PageAuthorityState::UncertainReservation(..)) => Err(SharedPageLeaseError::Uncertain),
            Some(_) => Err(SharedPageLeaseError::NotTop),
            None => Err(SharedPageLeaseError::Empty),
        }
    }

    /// Check an exact parked publication before consuming a Receive restoration permit or
    /// applying physical parent effects. This is only a scheduling hint: a later `reacquire`
    /// must revalidate exclusive authority immediately before any shared-page write.
    pub fn reacquire_readiness(
        &self, identity: SharedPageLeaseIdentity,
    ) -> Result<SharedPageReacquireReadiness, SharedPageLeaseError> {
        if !identity.is_valid() { return Err(SharedPageLeaseError::InvalidIdentity); }
        if !self.parked.iter().flatten().any(|(owner, _)| *owner == identity) {
            return Err(SharedPageLeaseError::Empty);
        }
        match self.audit_state().holder {
            SharedPageCurrentHolder::None => Ok(SharedPageReacquireReadiness::Ready),
            SharedPageCurrentHolder::Uncertain(..)
            | SharedPageCurrentHolder::UncertainReservation(..) => {
                Err(SharedPageLeaseError::Uncertain)
            }
            holder => Ok(SharedPageReacquireReadiness::Busy(holder)),
        }
    }

    /// Reacquisition moves the saved publication into an exclusive restoring state. No other
    /// dispatch may write while the native adapter reselects the client window and restores it.
    pub fn reacquire(
        &mut self, identity: SharedPageLeaseIdentity,
    ) -> Result<SharedPageSnapshot, SharedPageLeaseError> {
        if !identity.is_valid() { return Err(SharedPageLeaseError::InvalidIdentity); }
        if matches!(self.current, Some(PageAuthorityState::Uncertain(..)
            | PageAuthorityState::UncertainReservation(..))) {
            return Err(SharedPageLeaseError::Uncertain);
        }
        if self.current.is_some() { return Err(SharedPageLeaseError::NotTop); }
        let Some(slot) = self.parked.iter_mut().find(|slot|
            slot.as_ref().is_some_and(|(owner, _)| *owner == identity)
        ) else { return Err(SharedPageLeaseError::Empty) };
        let (_, snapshot) = slot.take().expect("exact parked entry was found");
        self.current = Some(PageAuthorityState::Restoring(identity, snapshot));
        self.last_active_transition = None;
        Ok(snapshot)
    }

    /// Return an exclusive claim to its parked owner only when the caller certifies that no
    /// parent, client-window, or page effect occurred. The claimed snapshot must be exact; a
    /// refusal leaves Restoring in place so no other dispatch can write the page.
    pub fn return_restoring_no_effect(
        &mut self, identity: SharedPageLeaseIdentity, claimed: SharedPageSnapshot,
    ) -> Result<(), SharedPageLeaseError> {
        if !identity.is_valid() { return Err(SharedPageLeaseError::InvalidIdentity); }
        let saved = match self.current {
            Some(PageAuthorityState::Restoring(owner, saved)) if owner == identity => saved,
            Some(PageAuthorityState::Uncertain(..)
                | PageAuthorityState::UncertainReservation(..)) => return Err(SharedPageLeaseError::Uncertain),
            Some(_) => return Err(SharedPageLeaseError::NotTop),
            None => return Err(SharedPageLeaseError::Empty),
        };
        if saved != claimed || !saved.matches(identity) {
            return Err(SharedPageLeaseError::WrongSnapshot);
        }
        if self.parked.iter().flatten().any(|(owner, _)|
            owner.dispatch.dispatch_id == identity.dispatch.dispatch_id
        ) {
            return Err(SharedPageLeaseError::Duplicate);
        }
        let Some(slot) = self.parked.iter_mut().find(|slot| slot.is_none()) else {
            return Err(SharedPageLeaseError::Capacity);
        };
        *slot = Some((identity, saved));
        self.current = None;
        self.last_active_transition = None;
        Ok(())
    }

    /// Only an exact, physically applied restoration makes the parked owner active again.
    /// Uncertain native writes or mismatched applied evidence pin the saved publication and
    /// cannot be replayed.
    pub fn acknowledge_restore(
        &mut self, identity: SharedPageLeaseIdentity, effect: SharedPageRestoreEffect,
    ) -> Result<(), SharedPageLeaseError> {
        let saved = match self.current {
            Some(PageAuthorityState::Restoring(owner, saved)) if owner == identity => saved,
            Some(PageAuthorityState::Uncertain(..)
                | PageAuthorityState::UncertainReservation(..)) => return Err(SharedPageLeaseError::Uncertain),
            Some(_) => return Err(SharedPageLeaseError::NotDisplaced),
            None => return Err(SharedPageLeaseError::Empty),
        };
        match effect {
            SharedPageRestoreEffect::Applied(restored) if restored == saved
                && restored.matches(identity) => {
                self.current = Some(PageAuthorityState::Active(identity));
                self.last_active_transition = Some(SharedPageActiveTransition {
                    kind: SharedPageActiveTransitionKind::Restore, owner: identity,
                });
                Ok(())
            }
            SharedPageRestoreEffect::Applied(_) => {
                self.current = Some(PageAuthorityState::Uncertain(identity, Some(saved)));
                self.last_active_transition = None;
                Err(SharedPageLeaseError::WrongSnapshot)
            }
            SharedPageRestoreEffect::NoEffect => Err(SharedPageLeaseError::RestoreNotApplied),
            SharedPageRestoreEffect::Uncertain => {
                self.current = Some(PageAuthorityState::Uncertain(identity, Some(saved)));
                self.last_active_transition = None;
                Err(SharedPageLeaseError::Uncertain)
            }
        }
    }

    /// The native owner calls this only after terminal completion and output/Reply retention.
    pub fn finish_active(
        &mut self, identity: SharedPageLeaseIdentity,
    ) -> Result<(), SharedPageLeaseError> {
        match self.current {
            Some(PageAuthorityState::Active(owner)) if owner == identity => {
                self.current = None;
                self.last_active_transition = None;
                Ok(())
            }
            Some(PageAuthorityState::Uncertain(..)
                | PageAuthorityState::UncertainReservation(..)) => Err(SharedPageLeaseError::Uncertain),
            Some(_) => Err(SharedPageLeaseError::NotTop),
            None => Err(SharedPageLeaseError::Empty),
        }
    }
}

impl<const N: usize> SharedPageAuthority<N> {
    /// The pre-lane reservation currently holding the page, if any.
    pub fn reservation(&self) -> Option<SharedPageProvisionalIdentity> {
        match self.current {
            Some(PageAuthorityState::Reserved(owner)) => Some(owner),
            _ => None,
        }
    }

    /// Forget the parked page of a dispatch whose continuation was discarded (an aborted user
    /// callback): it can never reacquire, and its slot must not fill the table. The current
    /// writer is never touched. Returns whether an entry was retired.
    pub fn retire_parked(&mut self, dispatch_id: u64) -> bool {
        let mut retired = false;
        for slot in self.parked.iter_mut() {
            if slot.as_ref().is_some_and(|(owner, _)| owner.dispatch.dispatch_id == dispatch_id) {
                *slot = None;
                retired = true;
            }
        }
        retired
    }

    /// How many dispatches are parked, for the census.
    pub fn parked_count(&self) -> usize {
        self.parked.iter().flatten().count()
    }

    /// Read the exact publication already parked by another rendezvous in this dispatch.
    /// This grants no write or reacquire authority; the caller must still claim the page.
    pub fn parked_snapshot(&self, identity: SharedPageLeaseIdentity) -> Option<SharedPageSnapshot> {
        self.parked.iter().flatten().find_map(|(owner, snapshot)|
            (*owner == identity).then_some(*snapshot))
    }
}

/// How one pump run left the dispatch that held the page. Every return of a pump that was
/// entered under the page settles exactly once, whichever pending owner later retains it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPagePumpSettlement {
    /// The dispatch suspended (callback, wait, yield). `None`: its exact page was not stable.
    Yielded(Option<SharedPageSnapshot>),
    /// The terminal contract completed: the page has no writer.
    Completed,
    /// Neither: a refused or uncertain return keeps the active owner and its page.
    Retained,
}

/// The terminal proof a completed pump owes its shared-page owner. Provider and source
/// requests complete at the transport boundary; SSDT service-wait resumes owe a handler return.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageTerminalContract {
    Transport,
    HandlerReturn,
}

/// A completed SSDT service-wait releases its page only when the matching provider handler
/// returned, or the provider refused it before entering the handler. Missing, zeroed,
/// transport-refused, or unauthenticated receipts leave its owner active.
pub fn completed_pump_page_settlement(
    contract: SharedPageTerminalContract,
    receipt: Option<DispatchReturnReceipt>,
    dispatch_id: u64,
    ssn: u64,
    result: u64,
    completed: bool,
) -> SharedPagePumpSettlement {
    if !completed {
        return SharedPagePumpSettlement::Retained;
    }
    if contract == SharedPageTerminalContract::Transport {
        return SharedPagePumpSettlement::Completed;
    }
    match receipt.map(|receipt| receipt.authenticate(dispatch_id, ssn, result, completed)) {
        Some(Ok(returned)) if returned.completes(result) => SharedPagePumpSettlement::Completed,
        _ => SharedPagePumpSettlement::Retained,
    }
}

impl<const N: usize> SharedPageAuthority<N> {
    /// Apply one pump return. A yield without its exact page pins the owner: another dispatch
    /// may not write over a publication nobody captured.
    pub fn settle(
        &mut self, identity: SharedPageLeaseIdentity, settlement: SharedPagePumpSettlement,
    ) -> Result<(), SharedPageLeaseError> {
        match settlement {
            SharedPagePumpSettlement::Yielded(Some(snapshot)) => {
                self.capture_and_park(identity, snapshot)
            }
            SharedPagePumpSettlement::Yielded(None) => {
                self.quarantine_active(identity)?;
                Err(SharedPageLeaseError::MissingSnapshot)
            }
            SharedPagePumpSettlement::Completed => self.finish_active(identity),
            SharedPagePumpSettlement::Retained => match self.current {
                Some(PageAuthorityState::Active(owner)) if owner == identity => {
                    self.last_active_transition = Some(SharedPageActiveTransition {
                        kind: SharedPageActiveTransitionKind::Retained, owner: identity,
                    });
                    Ok(())
                }
                Some(PageAuthorityState::Uncertain(..)
                    | PageAuthorityState::UncertainReservation(..)) => Err(SharedPageLeaseError::Uncertain),
                Some(_) => Err(SharedPageLeaseError::NotTop),
                None => Err(SharedPageLeaseError::Empty),
            },
        }
    }
}

/// What [`SharedPageAuthority`] held before an audit-mode repair: the evidence for a violation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPageAuditHolder {
    None,
    Reserved(u64),
    Active(u64),
    Restoring(u64),
    Uncertain(u64),
}

impl<const N: usize> SharedPageAuthority<N> {
    /// One atomic value snapshot for native diagnostics; it grants no page or Reply authority.
    pub fn audit_state(&self) -> SharedPageAuthorityAudit {
        let holder = match self.current {
            None => SharedPageCurrentHolder::None,
            Some(PageAuthorityState::Reserved(owner)) => SharedPageCurrentHolder::Reserved(owner),
            Some(PageAuthorityState::Active(owner)) => SharedPageCurrentHolder::Active(owner),
            Some(PageAuthorityState::Restoring(owner, _)) => SharedPageCurrentHolder::Restoring(owner),
            Some(PageAuthorityState::Uncertain(owner, _)) => SharedPageCurrentHolder::Uncertain(owner),
            Some(PageAuthorityState::UncertainReservation(owner)) =>
                SharedPageCurrentHolder::UncertainReservation(owner),
        };
        SharedPageAuthorityAudit {
            holder,
            last_active_transition: self.last_active_transition,
        }
    }

    /// Memory-only authority check for the exact current writer. A caller must also verify the
    /// physical publication before treating a Reply as safe to send.
    pub fn is_exact_active(&self, identity: SharedPageLeaseIdentity) -> bool {
        identity.is_valid()
            && matches!(self.current, Some(PageAuthorityState::Active(owner)) if owner == identity)
    }

    /// Transfer a retained Reply only when both the authority and the physical publication
    /// name the same live dispatch. Refusal gives the unchanged Reply back to its owner.
    pub fn admit_exact_reply<R>(
        &self, identity: SharedPageLeaseIdentity,
        physical: Option<&SharedPageSnapshot>, reply: R,
    ) -> Result<R, R> {
        if self.is_exact_active(identity)
            && physical.is_some_and(|page| page.matches(identity))
        {
            Ok(reply)
        } else {
            Err(reply)
        }
    }

    /// The dispatch currently holding the page, for audit reports.
    pub fn audit_holder(&self) -> SharedPageAuditHolder {
        match self.audit_state().holder {
            SharedPageCurrentHolder::None => SharedPageAuditHolder::None,
            SharedPageCurrentHolder::Reserved(owner)
            | SharedPageCurrentHolder::UncertainReservation(owner) => {
                SharedPageAuditHolder::Reserved(owner.dispatch_id)
            }
            SharedPageCurrentHolder::Active(owner) => {
                SharedPageAuditHolder::Active(owner.dispatch.dispatch_id)
            }
            SharedPageCurrentHolder::Restoring(owner) => {
                SharedPageAuditHolder::Restoring(owner.dispatch.dispatch_id)
            }
            SharedPageCurrentHolder::Uncertain(owner) => {
                SharedPageAuditHolder::Uncertain(owner.dispatch.dispatch_id)
            }
        }
    }

    /// Audit-mode repair after a refused transition: `identity` becomes the active writer and any
    /// parked entry of its dispatch is dropped. Enforcing mode never calls this.
    pub fn audit_force_active(&mut self, identity: SharedPageLeaseIdentity) {
        self.audit_drop_parked(identity.dispatch.dispatch_id);
        self.current = Some(PageAuthorityState::Active(identity));
        self.last_active_transition = Some(SharedPageActiveTransition {
            kind: SharedPageActiveTransitionKind::AuditRepair, owner: identity,
        });
    }

    /// Audit-mode repair after a refused reacquire: `identity` restores `saved` exclusively, so
    /// the restore that follows is judged on its own evidence rather than on the refusal.
    pub fn audit_force_restoring(&mut self, identity: SharedPageLeaseIdentity, saved: SharedPageSnapshot) {
        self.audit_drop_parked(identity.dispatch.dispatch_id);
        self.current = Some(PageAuthorityState::Restoring(identity, saved));
        self.last_active_transition = None;
    }

    /// Audit-mode repair: `identity` is parked (replacing any parked entry of its dispatch) and
    /// the page has no writer. A full table drops the oldest entry.
    pub fn audit_force_park(&mut self, identity: SharedPageLeaseIdentity, snapshot: SharedPageSnapshot) {
        self.audit_drop_parked(identity.dispatch.dispatch_id);
        let slot = match self.parked.iter().position(Option::is_none) {
            Some(slot) => slot,
            None => 0,
        };
        self.parked[slot] = Some((identity, snapshot));
        self.current = None;
        self.last_active_transition = None;
    }

    /// Audit-mode repair: the page has no writer, and `dispatch_id` holds no parked entry.
    pub fn audit_force_clear(&mut self, dispatch_id: u64) {
        self.audit_drop_parked(dispatch_id);
        self.current = None;
        self.last_active_transition = None;
    }

    fn audit_drop_parked(&mut self, dispatch_id: u64) {
        for slot in self.parked.iter_mut() {
            if slot.as_ref().is_some_and(|(owner, _)| owner.dispatch.dispatch_id == dispatch_id) {
                *slot = None;
            }
        }
    }

    /// Whether a writer holds the page (reserved, active, restoring or pinned).
    pub fn is_held(&self) -> bool {
        self.current.is_some()
    }
}

impl<const N: usize> Default for SharedPageAuthority<N> {
    fn default() -> Self { Self::new() }
}
