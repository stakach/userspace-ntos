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
}
