//! Why a selected Receive child's settlement boundary was refused (#696).
//!
//! `take_outer_boundary` builds the boundary in several checked steps before any one-shot
//! child permit, parent or page authority moves. Every refusal names its step and the
//! underlying lane or page error, so a retained child can be diagnosed from one receipt.

use nt_component_suspension::LaneError;
use nt_user_callback::SharedPageLeaseError;

/// The boundary step that refused, in the order `take_outer_boundary` runs them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveBoundaryCheck {
    /// The child's settlement row was already rejected.
    SettlementRejected,
    /// The acknowledged child has no bound parent.
    ParentMissing,
    /// Storage for the post-restore callback transfer could not be reserved.
    CallbackStorage,
    /// The parked parent row or its nested scope no longer matches.
    ParentScope,
    /// The parent's lane has no Receive frame for the child.
    ReceiveFrame,
    /// The Receive frame, its continuation or its yielded child does not match exactly.
    FrameIdentity,
    /// The lane's read-only restore readiness refused.
    Readiness,
    /// The parked page publication is missing or differs from the yielded one.
    LeaseSnapshot,
    /// The page authority rejected the exact parked claim.
    PageRejected,
    /// The page claim's no-effect return could not be certified; the claim is fenced.
    PageFenced,
    /// The parent refused installation of the claimed resources.
    Install,
    /// The child settlement permit could not be consumed.
    Consume,
}

/// The underlying error behind a refused check, when it has one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveBoundaryCause {
    None,
    Lane(LaneError),
    Page(SharedPageLeaseError),
    /// An executive ingress error, by its stable diagnostic code.
    Ingress(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveBoundaryRefusal {
    pub check: ReceiveBoundaryCheck,
    pub cause: ReceiveBoundaryCause,
}

impl ReceiveBoundaryRefusal {
    pub const fn new(check: ReceiveBoundaryCheck, cause: ReceiveBoundaryCause) -> Self {
        Self { check, cause }
    }

    /// Whether the shared page this parent needs is rejected or fenced for good (#727). A busy
    /// page is not a refusal.
    pub fn page_is_lost(self) -> bool {
        matches!(self.check, ReceiveBoundaryCheck::PageRejected | ReceiveBoundaryCheck::PageFenced)
    }

    /// Whether the parent waits outside the loop after this refusal (#727). Both cases are refused before the page claim, the child permit or the parent
    /// moves, and both end through other work: a busy lane, or no callback storage.
    pub fn leaves_parent_waiting(self) -> bool {
        matches!(
            (self.check, self.cause),
            (ReceiveBoundaryCheck::Readiness, ReceiveBoundaryCause::Lane(LaneError::Busy))
                | (ReceiveBoundaryCheck::CallbackStorage, ReceiveBoundaryCause::None)
        )
    }

    /// The one refusal that waits for the page holder instead of stopping the root (#696).
    ///
    /// Readiness refused `Busy`, and the caller proved with `fence_held_only_by_page_holder`
    /// that the execution fence is the only obstacle and that only the Active page holder's
    /// lane holds it. That fence is either the holder's running pump or its entered terminal
    /// mechanism. Two facts make this a wait:
    /// - It has no effect. Readiness is a read-only observation, taken before the page
    ///   claim, the child permit or the parent transfer. Nothing has moved yet.
    /// - It is transient for the same reason page contention is. Settling the holder's own
    ///   execution is exactly the progress the bounded page-busy turn drives and observes.
    ///
    /// Page contention needs no rule here. When the page is Active, Restoring or Reserved for
    /// another dispatch, the authority answers NotTop and the boundary is already PageBusy.
    ///
    /// Every other refusal stays terminal:
    /// - Readiness `NotTop`: frames are pushed only onto a Running lane, so no other dispatch
    ///   can bury a parked parent's Receive. A newer frame means the parent's own state moved.
    /// - Readiness `Busy` from a newer nested execution: that is an ordering obligation of
    ///   another scope, not the holder's progress.
    /// - Readiness `WrongBinding`, `InvalidPhase` and `NoCapacity`; frame identity and lease
    ///   snapshot mismatches; a rejected settlement.
    /// - Page `Uncertain`, `Empty` or `WrongSnapshot`, and every fenced claim: an uncertain
    ///   effect is never retried.
    /// - Install and consume refusals.
    pub fn waits_on_page_holder(self, fence_held_only_by_page_holder: bool) -> bool {
        fence_held_only_by_page_holder
            && self.check == ReceiveBoundaryCheck::Readiness
            && self.cause == ReceiveBoundaryCause::Lane(LaneError::Busy)
    }
}

#[cfg(test)]
mod tests {
    use super::{ReceiveBoundaryCause as Cause, ReceiveBoundaryCheck as Check, *};
    use nt_component_suspension::SuspensionError;

    fn refusal(check: Check, cause: Cause) -> ReceiveBoundaryRefusal {
        ReceiveBoundaryRefusal::new(check, cause)
    }

    /// #727 7e: a parent that waits outside the loop is tried again after a refusal that moved
    /// nothing and depends only on other work. Every other refusal is still reported.
    #[test]
    fn a_waiting_parent_is_tried_again_only_after_a_refusal_without_effect() {
        for again in [
            refusal(Check::Readiness, Cause::Lane(LaneError::Busy)),
            refusal(Check::CallbackStorage, Cause::None),
        ] {
            assert!(again.leaves_parent_waiting(), "{again:?}");
        }
        for reported in [
            refusal(Check::Readiness, Cause::Lane(LaneError::WrongBinding)),
            refusal(Check::Readiness, Cause::Lane(LaneError::Suspension(SuspensionError::NotTop))),
            refusal(Check::PageRejected, Cause::Page(SharedPageLeaseError::Uncertain)),
            refusal(Check::PageFenced, Cause::Page(SharedPageLeaseError::NotTop)),
            refusal(Check::ParentMissing, Cause::None),
            refusal(Check::Install, Cause::Ingress(11)),
            refusal(Check::Consume, Cause::Ingress(11)),
        ] {
            assert!(!reported.leaves_parent_waiting(), "{reported:?}");
        }
    }

    /// #727 7f: only a rejected or fenced page is lost for good; a busy one is not a refusal.
    #[test]
    fn only_a_rejected_or_fenced_page_is_lost() {
        assert!(refusal(Check::PageRejected, Cause::Page(SharedPageLeaseError::Uncertain)).page_is_lost());
        assert!(refusal(Check::PageFenced, Cause::Page(SharedPageLeaseError::NotTop)).page_is_lost());
        for kept in [Check::SettlementRejected, Check::ParentMissing, Check::CallbackStorage,
            Check::ParentScope, Check::ReceiveFrame, Check::FrameIdentity, Check::Readiness,
            Check::LeaseSnapshot, Check::Install, Check::Consume] {
            assert!(!refusal(kept, Cause::None).page_is_lost(), "{kept:?}");
        }
    }

    /// KVM 47980477602: the child was refused PageBusy, the page holder's lane then ran, and
    /// the retry refused. A fence held only by that holder must wait in the bounded page-busy
    /// loop; every identity, ownership and uncertain-effect refusal stays named and terminal.
    #[test]
    fn only_the_page_holders_execution_fence_waits() {
        let fenced = refusal(Check::Readiness, Cause::Lane(LaneError::Busy));
        assert!(fenced.waits_on_page_holder(true));
        assert!(!fenced.waits_on_page_holder(false),
            "a fence held by any other lane or nested execution is not the holder's progress");
        for terminal in [
            refusal(Check::Readiness, Cause::Lane(LaneError::Suspension(SuspensionError::NotTop))),
            refusal(Check::Readiness, Cause::Lane(LaneError::WrongBinding)),
            refusal(Check::Readiness, Cause::Lane(LaneError::InvalidPhase)),
            refusal(Check::Readiness, Cause::Lane(LaneError::NoCapacity)),
            refusal(Check::PageRejected, Cause::Page(SharedPageLeaseError::Uncertain)),
            refusal(Check::PageRejected, Cause::Page(SharedPageLeaseError::Empty)),
            refusal(Check::PageRejected, Cause::Page(SharedPageLeaseError::WrongSnapshot)),
            refusal(Check::PageFenced, Cause::Page(SharedPageLeaseError::NotTop)),
            refusal(Check::FrameIdentity, Cause::None),
            refusal(Check::LeaseSnapshot, Cause::None),
            refusal(Check::SettlementRejected, Cause::None),
            refusal(Check::ParentScope, Cause::Ingress(11)),
            refusal(Check::Install, Cause::Ingress(8)),
            refusal(Check::Consume, Cause::Ingress(11)),
        ] {
            assert!(!terminal.waits_on_page_holder(true), "{terminal:?} must stay terminal");
        }
    }
}
