//! One structured exit receipt per Receive-child stop sub-cause (#727).
//!
//! Six root stops guard a selected Receive child and its held parent. Each records which
//! sub-cause ended the loop, so a reproduction names it without reading trace text. The
//! receipt also carries the containment class #727's design assigns to that sub-cause. The
//! class is a classification only: recording a receipt moves no owner and changes no flow.

use crate::receive_boundary_refusal::{
    ReceiveBoundaryCause, ReceiveBoundaryCheck, ReceiveBoundaryRefusal,
};
use nt_component_suspension::LaneError;

/// What #727 does with a stop sub-cause once containment exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopClass {
    /// (a) Contradictory or ownerless: the root keeps stopping.
    Stop,
    /// (b) An owner retains everything; contain it and keep the loop running.
    Contain,
    /// (c) Nothing took effect; a bounded retry is safe.
    Retry,
}

/// Why a shared root receive kept its Reply, child and parent retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveRetention {
    /// A refused handoff still lacks proof, so the root stays excluded.
    HandoffExcluded,
    /// The selected child's settlement boundary was refused.
    Boundary(ReceiveBoundaryRefusal),
    /// The hosted Reply could not be released, and its quarantine refused.
    ReleaseQuarantineRefused,
    /// A Reply with no hosted owner was not observed Free.
    ReplyNotFree,
    /// A refused hosted handoff was not readmitted.
    HandoffRefused,
    /// The Reply pool import was retained.
    ImportRetained,
    /// A selected child is pending and nothing this receive does can settle it (#751).
    UnsettledChild,
    /// The shared receive or its classification failed.
    ReceiveError,
    /// A root-origin autonomous retirement still owns unresolved physical custody.
    AutonomousRetirement,
    /// The selected held Zw wait no longer owns this exact receive scope.
    RetainedZwWait,
    /// A Reply that was not delivered could not be quarantined.
    UndeliveredReply,
}

impl ReceiveRetention {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::HandoffExcluded => b"handoff-excluded",
            Self::Boundary(_) => b"boundary",
            Self::ReleaseQuarantineRefused => b"release-quarantine-refused",
            Self::ReplyNotFree => b"reply-not-free",
            Self::HandoffRefused => b"handoff-refused",
            Self::ImportRetained => b"import-retained",
            Self::UnsettledChild => b"unsettled-child",
            Self::ReceiveError => b"receive-error",
            Self::AutonomousRetirement => b"autonomous-retirement",
            Self::RetainedZwWait => b"retained-zw-wait",
            Self::UndeliveredReply => b"undelivered-reply",
        }
    }

    pub fn class(self) -> StopClass {
        match self {
            Self::Boundary(refusal) => boundary_class(refusal),
            _ => StopClass::Stop,
        }
    }
}

/// Why the retained page-busy boundary retry stopped (`receive-page-boundary-retained`).
/// The retry never polls, so it cannot yield a message or an empty receive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageBoundaryStop {
    /// Another child's page is busy: two selected children cannot exist by construction.
    OtherBlocker { child: u64, parent: u64 },
    /// Another child's boundary was taken; it is now the loop's receive boundary.
    OtherBoundary { child: u64, parent: u64 },
    /// The parked child is no longer the exact pending child.
    ChildNotExact,
    /// The parked child's Reply is no longer hosted-owned.
    ReplyNotOwned,
    /// The root's main Reply slot holds another event's Reply.
    ReplyMainSlotBusy,
    /// The exact child has no boundary to take.
    NoBoundary,
    /// The boundary step named here refused.
    Boundary(ReceiveBoundaryRefusal),
}

/// The selected child fault capture that `service_receive_child_fault` served.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildFaultCapture {
    Resident,
    StackGuard,
    NativeImage,
}

/// Whether a refused child fault service may have taken effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildFaultEffect {
    /// An identity or region check refused before any service ran.
    NoEffect,
    /// A service ran and refused; its status does not prove that nothing took effect.
    Unproven,
}

/// A refused selected child fault (`receive-child-fault-retained`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildFaultStop {
    pub capture: ChildFaultCapture,
    pub effect: ChildFaultEffect,
    pub status: u32,
}

/// How far the child's ACK got, observed on its CALLS row after the receive refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildAckSend {
    /// No CALLS row owns the Reply any more.
    RowMissing,
    /// (A) The send was refused before any effect.
    NotSent,
    /// (B) The send was attempted and its result is unknown.
    Indeterminate,
    /// (C1) The send was acknowledged, but its settlement did not finish.
    AcknowledgedUnfinished,
    /// (C2) The send was acknowledged and its settlement was rejected.
    SettlementRejected,
    /// (D) The send was acknowledged and settled; the receive after it refused.
    Settled,
    /// The Call ended by restart or cancellation instead of a Reply.
    Ended,
}

/// A child's CALLS row, observed read-only after its ACK receive refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildAckRow {
    /// The Call has an attempted Reply whose result is unknown.
    pub attempt_pending: bool,
    /// The Call observed a positive Reply acknowledgement.
    pub acknowledged: bool,
    pub completion: ChildAckCompletion,
    /// The row's Receive settlement was rejected.
    pub settlement_rejected: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildAckCompletion {
    None,
    Acknowledged,
    /// Restarted or cancelled.
    Ended,
}

impl ChildAckSend {
    pub fn observe(row: Option<ChildAckRow>) -> Self {
        let Some(row) = row else { return Self::RowMissing };
        match row.completion {
            ChildAckCompletion::Ended => Self::Ended,
            ChildAckCompletion::Acknowledged if row.settlement_rejected =>
                Self::SettlementRejected,
            ChildAckCompletion::Acknowledged => Self::Settled,
            ChildAckCompletion::None if row.acknowledged => Self::AcknowledgedUnfinished,
            ChildAckCompletion::None if row.attempt_pending => Self::Indeterminate,
            ChildAckCompletion::None => Self::NotSent,
        }
    }
}

/// A refused ACK of a serviced child (`receive-child-ack-retained`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildAckStop {
    pub send: ChildAckSend,
    pub retention: ReceiveRetention,
}

/// The bounded holder progress decision that ended the page-busy turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageHolderDecision {
    NoProgress,
    BudgetExhausted,
}

/// The holder-Call acquisition stage at which the page-busy turn stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageHolderStage {
    NoHolderPass,
    NoWaitEvidence,
    NoPermit,
    CaptureRefused,
}

/// The page authority's current holder when the page-busy turn stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageHolderState {
    None,
    Reserved,
    UncertainReservation,
    Active,
    Restoring,
    Uncertain,
}

/// A page-busy turn that could not progress its holder (`receive-page-holder-retained`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageHolderStop {
    pub decision: PageHolderDecision,
    pub stage: PageHolderStage,
    pub holder: PageHolderState,
    pub dispatch: u64,
}

/// A delivery refused while a page-in owns the child's Reply (`receive-child-pagein-identity`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageInIdentityStop {
    /// (A1) The child delivered while its page-in was reading or mapped.
    SelectedWhileOwned,
    /// (A2) The child delivered again and settling its page-in left the Reply entered.
    ReplyStillEntered,
    /// (B1) The retained child delivered again; it has no row to return to.
    RetainedChildRedelivered,
    /// (B2) An unrelated Call may be only partly returned to its ingress row.
    UnrelatedDeferRefused,
}

/// Why the root could not arm a wake before a blocking receive (`receive-child-pagein-shot`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveWakeRefusal {
    /// No page-in, block or DPC deadline exists.
    NoDeadline,
    /// The holder-call deadline has already passed.
    HolderExpired,
    /// The delay timer has no handler or its IRQ is not active.
    TimerUnavailable,
    /// Programming the timer failed.
    TimerProgramFailed,
}

/// The exit receipt of one Receive-child stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveStopReceipt {
    PageBoundary { child: u64, parent: u64, stop: PageBoundaryStop },
    ChildFault(ChildFaultStop),
    ChildAck(ChildAckStop),
    PageHolder { child: u64, parent: u64, stop: PageHolderStop },
    PageInIdentity(PageInIdentityStop),
    PageInShot(ReceiveWakeRefusal),
}

impl ReceiveStopReceipt {
    /// The loop exit reason, unchanged from the text each site recorded before #727.
    pub fn reason(self) -> &'static [u8] {
        match self {
            Self::PageBoundary { .. } => b"receive-page-boundary-retained",
            Self::ChildFault(_) => b"receive-child-fault-retained",
            Self::ChildAck(_) => b"receive-child-ack-retained",
            Self::PageHolder { .. } => b"receive-page-holder-retained",
            Self::PageInIdentity(_) => b"receive-child-pagein-identity",
            Self::PageInShot(_) => b"receive-child-pagein-shot",
        }
    }

    pub fn class(self) -> StopClass {
        match self {
            Self::PageBoundary { stop, .. } => match stop {
                PageBoundaryStop::Boundary(refusal) => boundary_class(refusal),
                // Main-slot reuse during the wait is unverified; nothing took effect.
                PageBoundaryStop::ReplyMainSlotBusy => StopClass::Retry,
                _ => StopClass::Stop,
            },
            Self::ChildFault(_) => StopClass::Contain,
            Self::ChildAck(ack) => match ack.send {
                ChildAckSend::NotSent | ChildAckSend::Indeterminate => StopClass::Contain,
                ChildAckSend::AcknowledgedUnfinished => StopClass::Retry,
                ChildAckSend::Settled => ack.retention.class(),
                ChildAckSend::RowMissing | ChildAckSend::SettlementRejected
                | ChildAckSend::Ended => StopClass::Stop,
            },
            Self::PageHolder { stop, .. } => match (stop.holder, stop.decision) {
                // The holder's own quarantine owns it; the child is not the owner.
                (PageHolderState::Uncertain | PageHolderState::UncertainReservation, _) =>
                    StopClass::Stop,
                (_, PageHolderDecision::BudgetExhausted) => StopClass::Contain,
                (_, PageHolderDecision::NoProgress) => StopClass::Retry,
            },
            Self::PageInIdentity(stop) => match stop {
                // Settling the page-in already reconciled an acknowledged Reply, a page-in is
                // retained only over a contradiction in its own row, and an untouched refused
                // Call is rejected alone (#727 7g). What is left has no safe continuation.
                PageInIdentityStop::SelectedWhileOwned
                | PageInIdentityStop::ReplyStillEntered
                | PageInIdentityStop::RetainedChildRedelivered
                | PageInIdentityStop::UnrelatedDeferRefused => StopClass::Stop,
            },
            // The root's only wake source is gone; no owner can contain that.
            Self::PageInShot(_) => StopClass::Stop,
        }
    }
}

/// The class of a refused boundary step, per #727's design (section 1.1).
pub fn boundary_class(refusal: ReceiveBoundaryRefusal) -> StopClass {
    match refusal.check {
        ReceiveBoundaryCheck::PageRejected | ReceiveBoundaryCheck::PageFenced =>
            StopClass::Contain,
        ReceiveBoundaryCheck::CallbackStorage => StopClass::Retry,
        // Install and Consume compare fixed identities: another try gives the same answer.
        ReceiveBoundaryCheck::Install
        | ReceiveBoundaryCheck::Consume
        | ReceiveBoundaryCheck::SettlementRejected
        | ReceiveBoundaryCheck::ParentMissing
        | ReceiveBoundaryCheck::ParentScope
        | ReceiveBoundaryCheck::ReceiveFrame
        | ReceiveBoundaryCheck::FrameIdentity
        | ReceiveBoundaryCheck::Readiness
        | ReceiveBoundaryCheck::LeaseSnapshot => StopClass::Stop,
    }
}

#[cfg(test)]
#[path = "receive_stop_receipt_tests.rs"]
mod tests;
