//! Bounded progress evidence while one acknowledged Receive child waits for the shared page.
//! A returned native pump is not itself proof that the page holder advanced.

use nt_component_suspension::{
    ExternalAdmissionKey, LaneHandle, NestedExecutionIdentity, SuspensionCaller, SuspensionKey,
    SuspensionOwner, TerminalIdentity, TerminalPhase,
};
use nt_user_callback::{SharedPageCurrentHolder, SharedPageLeaseIdentity};

/// The physical child admission and nested parent whose selected Receive is blocked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivePageProgressKey {
    pub parent: NestedExecutionIdentity,
    pub child: ExternalAdmissionKey,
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
