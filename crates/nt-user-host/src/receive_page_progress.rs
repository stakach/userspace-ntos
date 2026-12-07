//! Bounded progress evidence while one acknowledged Receive child waits for the shared page.
//! A returned native pump is not itself proof that the page holder advanced.

use nt_component_suspension::{
    peer_registry::PeerRoute, ExternalAdmissionKey, LaneDispatchIdentity, LaneHandle,
    NestedExecutionIdentity, SuspensionCaller, SuspensionKey, SuspensionOwner, TerminalIdentity,
    TerminalPhase,
};
use nt_user_callback::{SharedPageCurrentHolder, SharedPageLeaseIdentity};

/// Values only: route and dispatch must be exact generation-bearing identities supplied by
/// their owner. A badge, lane index, or acknowledgement is insufficient authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceWaitReadinessIdentity<Route, Dispatch> {
    pub route: Route,
    pub dispatch: Dispatch,
    pub reply: u64,
    pub token: u64,
}

/// Read-only observations of the ServiceWait retaining the current shared-page holder.
/// `None` means observation failed, not that the wait or Call is absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceWaitReadinessEvidence<Route, Dispatch> {
    pub expected: ServiceWaitReadinessIdentity<Route, Dispatch>,
    /// `Ok(Some(identity))` is an observed exact owner; absence or a failed read is uncertain.
    pub observed: Result<Option<ServiceWaitReadinessIdentity<Route, Dispatch>>, ()>,
    pub acknowledged: Option<bool>,
    pub can_resume: Option<bool>,
    pub next_call: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ServiceWaitReadiness {
    WrongIdentity = 0,
    Uncertain = 1,
    AwaitingAcknowledgement = 2,
    ExternalNotResumable = 3,
    NextCallAbsent = 4,
    Ready = 5,
}

impl<Route: Eq, Dispatch: Eq> ServiceWaitReadinessEvidence<Route, Dispatch> {
    pub fn classify(&self) -> ServiceWaitReadiness {
        match self.observed.as_ref() {
            Ok(Some(actual)) if actual != &self.expected =>
                return ServiceWaitReadiness::WrongIdentity,
            Ok(Some(_)) => {},
            Ok(None) | Err(_) => return ServiceWaitReadiness::Uncertain,
        }
        let (Some(acknowledged), Some(can_resume), Some(next_call)) =
            (self.acknowledged, self.can_resume, self.next_call) else {
                return ServiceWaitReadiness::Uncertain;
            };
        if !acknowledged {
            ServiceWaitReadiness::AwaitingAcknowledgement
        } else if !can_resume {
            ServiceWaitReadiness::ExternalNotResumable
        } else if !next_call {
            ServiceWaitReadiness::NextCallAbsent
        } else {
            ServiceWaitReadiness::Ready
        }
    }
}

/// The physical child admission and nested parent whose selected Receive is blocked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivePageProgressKey {
    pub parent: NestedExecutionIdentity,
    pub child: ExternalAdmissionKey,
}

/// One opportunity to acquire the exact page holder's next physical Call. The native adapter
/// must revalidate the route and Reply before any receive or scheduler effect.
#[must_use = "the selected child and ServiceWait stay retained until the exact next Call arrives"]
pub struct ReceivePageHolderIngressPermit {
    child: ReceivePageProgressKey,
    wait: ServiceWaitReadinessIdentity<PeerRoute, LaneDispatchIdentity>,
}

impl ReceivePageHolderIngressPermit {
    pub fn into_parts(self) -> (
        ReceivePageProgressKey,
        ServiceWaitReadinessIdentity<PeerRoute, LaneDispatchIdentity>,
    ) {
        (self.child, self.wait)
    }
}

/// Bounds physical ingress acquisition for one selected Receive child by time
/// ([`HOLDER_INGRESS_WINDOW_100NS`]), independently of the holder's frame-progress budget.
#[derive(Default)]
pub struct ReceivePageHolderIngressGate {
    /// The selected child and the instant its holder's window opened.
    window: Option<(ReceivePageProgressKey, u64)>,
}

/// How long one selected Receive child may wait for its page holder's next Call: 16 s.
pub const HOLDER_INGRESS_WINDOW_100NS: u64 = 160_000_000;

/// The timer shot the root arms before it blocks while a Receive child is parked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveChildWake {
    /// The holder's own acquisition deadline: only the holder's next Call is serviced.
    Holder(u64),
    /// The child's page-in, native block or DPC deadline.
    Child(u64),
}

/// Choose the shot for a parked Receive child's receive. `child` holds the page-in, native
/// block and DPC deadlines; `holder` is set for a holder-call receive.
///
/// A holder-call receive services only the holder's next Call: it cannot run the child's
/// page-in, a native block or a DPC (#675). Their deadlines, including a finished page-in
/// row's stale one, must not set its shot, or every wake would be already due.
pub fn receive_child_wake(
    now: u64,
    child: [Option<u64>; 3],
    holder: Option<u64>,
) -> Option<ReceiveChildWake> {
    match holder {
        Some(deadline) => (deadline > now).then_some(ReceiveChildWake::Holder(deadline)),
        None => child.into_iter().flatten().min().map(ReceiveChildWake::Child),
    }
}

impl ReceivePageHolderIngressGate {
    pub const fn new() -> Self {
        Self { window: None }
    }

    pub fn clear(&mut self) {
        self.window = None;
    }

    pub fn permit(
        &mut self,
        child: ReceivePageProgressKey,
        holder: ReceivePageProgressReceipt,
        // The authenticated pending-yield identity may name a different physical domain
        // than the holder frame's logical provider owner.
        yielded: ServiceWaitReadinessIdentity<PeerRoute, LaneDispatchIdentity>,
        wait: ServiceWaitReadinessEvidence<PeerRoute, LaneDispatchIdentity>,
        now: u64,
    ) -> Option<ReceivePageHolderIngressPermit> {
        let SharedPageCurrentHolder::Active(page) = holder.holder else { return None };
        let frame = holder.frame?;
        let identity = wait.expected;
        if wait.classify() != ServiceWaitReadiness::NextCallAbsent
            || identity != yielded
            || holder.terminal.is_some()
            || !holder.is_exact_for(page)
            || frame.phase != ReceivePageFramePhase::Waiting
            || frame.admission_sequence == 0
            || frame.key != SuspensionKey::service_wait(identity.token)
            || identity.route.identity().lane != frame.lane
            || identity.dispatch.lane() != frame.lane
            || identity.dispatch.epoch() == 0
            || identity.reply == 0
            || identity.token == 0
        {
            return None;
        }
        // The window is time, not wakes: notifications cannot exhaust it early (#675).
        let opened = match self.window {
            Some((selected, opened)) if selected == child => opened,
            _ => {
                self.window = Some((child, now));
                now
            }
        };
        if now.saturating_sub(opened) >= HOLDER_INGRESS_WINDOW_100NS {
            return None;
        }
        Some(ReceivePageHolderIngressPermit { child, wait: identity })
    }
}

/// The exact top frame selected for the current page holder. Sequence distinguishes re-arms
/// that reuse a wait key; the owner and lane generation prevent recycled-lane attribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivePageFrameReceipt {
    pub lane: LaneHandle,
    pub owner: SuspensionOwner,
    pub key: SuspensionKey,
    pub admission_sequence: u64,
    pub phase: ReceivePageFramePhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceivePageFramePhase {
    Waiting,
    Selected,
    Resuming,
    ChildParked,
    Quarantined,
    Cancelled,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivePageTerminalReceipt {
    pub identity: TerminalIdentity,
    pub phase: TerminalPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivePageProgressReceipt {
    pub holder: SharedPageCurrentHolder,
    pub frame: Option<ReceivePageFrameReceipt>,
    pub terminal: Option<ReceivePageTerminalReceipt>,
}

impl ReceivePageProgressReceipt {
    fn is_exact_for(self, page: SharedPageLeaseIdentity) -> bool {
        let matches_owner = |lane: LaneHandle, owner: SuspensionOwner| {
            lane == page.dispatch.lane
                && owner.dispatch_id == page.dispatch.dispatch_id
                && matches!(owner.caller, SuspensionCaller::Hosted(client)
                    if client.client_pi == page.client.pi
                        && client.client_generation == page.client.generation
                        && client.client_tid == page.client.tid
                        && client.client_badge == page.client.badge)
        };
        (self.frame.is_some() || self.terminal.is_some())
            && self
                .frame
                .is_none_or(|frame| matches_owner(frame.lane, frame.owner))
            && self.terminal.is_none_or(|terminal| {
                matches_owner(terminal.identity.lane(), terminal.identity.owner())
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceivePageProgressDecision {
    Retry,
    PageClear,
    NoProgress,
    BudgetExhausted,
}

/// Each root pass may drive only one exact holder. The limit bounds repeated immediate re-arms
/// of one selected child even when every new wait has a distinct admission sequence.
pub const MAX_SAME_CHILD_PROGRESS_PASSES: u8 = 16;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReceivePageProgressGate {
    key: Option<ReceivePageProgressKey>,
    passes: u8,
}

impl ReceivePageProgressGate {
    pub const fn new() -> Self {
        Self {
            key: None,
            passes: 0,
        }
    }

    pub fn clear(&mut self) {
        self.key = None;
        self.passes = 0;
    }

    pub fn observe(
        &mut self,
        key: ReceivePageProgressKey,
        before: ReceivePageProgressReceipt,
        after: ReceivePageProgressReceipt,
    ) -> ReceivePageProgressDecision {
        if self.key != Some(key) {
            self.key = Some(key);
            self.passes = 0;
        }
        let SharedPageCurrentHolder::Active(page) = before.holder else {
            return ReceivePageProgressDecision::NoProgress;
        };
        if after.holder == SharedPageCurrentHolder::None {
            self.clear();
            return ReceivePageProgressDecision::PageClear;
        }
        if after.holder != before.holder
            || !before.is_exact_for(page)
            || !after.is_exact_for(page)
            || (before.frame, before.terminal) == (after.frame, after.terminal)
        {
            return ReceivePageProgressDecision::NoProgress;
        }
        if self.passes == MAX_SAME_CHILD_PROGRESS_PASSES {
            return ReceivePageProgressDecision::BudgetExhausted;
        }
        self.passes += 1;
        ReceivePageProgressDecision::Retry
    }
}
