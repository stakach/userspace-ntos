//! Where a Receive child's settlement stands in its CALLS row (#727).
//!
//! One state replaces the row's former `transferred` flag and `rejected` slot, so the
//! predicates that gate the root's loop all read the same answer. A selected child (still
//! settling, or holding a rejected settlement) owns the loop until its outer boundary
//! is transferred to the root.

/// The settlement state of one prepared Receive child. `S` is the child's settlement
/// receipt; a rejected receipt stays in the state, never dropped.
#[derive(Debug, Eq, PartialEq)]
pub enum ReceiveSettlementState<S> {
    /// The child is selected and its settlement has not been refused.
    Selected,
    /// The child's barrier refused this settlement. The child stays selected, and the
    /// parent's outer boundary names the refusal.
    Rejected(S),
    /// The child's Call is over and settled, but the shared page its parent needs is busy. The
    /// child no longer owns the loop; its boundary can still transfer.
    Waiting,
    /// The outer boundary went to the root; the child no longer owns the loop.
    Transferred,
    /// The child's Call cannot settle: its ACK was refused before any effect, or its result is
    /// unknown. Or the child finished and its parent's page is lost. The Call, its Reply and the parked parent stay retained in their rows and are
    /// never resumed; the child no longer owns the loop and the row is never recycled.
    Quarantined(ReceiveQuarantineCause),
}

/// Why a selected child's settlement was quarantined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveQuarantineCause {
    /// (A) The ACK was refused before any effect.
    AckNotSent,
    /// (B) The ACK was attempted and its result is unknown.
    AckIndeterminate,
    /// The child finished, but the shared page its parent needs is rejected or fenced for good.
    PageLost,
}

impl ReceiveQuarantineCause {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::AckNotSent => b"ack-not-sent",
            Self::AckIndeterminate => b"ack-indeterminate",
            Self::PageLost => b"page-lost",
        }
    }
}

/// A transition the current state does not allow. Nothing changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveSettlementStateError {
    NotSelected,
}

impl<S> ReceiveSettlementState<S> {
    pub const fn new() -> Self {
        Self::Selected
    }

    /// Whether the child still owns the root's loop: Selected or Rejected.
    pub fn is_selected(&self) -> bool {
        matches!(self, Self::Selected | Self::Rejected(_))
    }

    pub fn is_quarantined(&self) -> bool {
        matches!(self, Self::Quarantined(_))
    }

    pub fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected(_))
    }

    pub fn is_transferred(&self) -> bool {
        matches!(self, Self::Transferred)
    }

    pub fn is_waiting(&self) -> bool {
        matches!(self, Self::Waiting)
    }

    /// Whether a settlement can still arrive: Selected, not yet refused or transferred.
    pub fn can_settle(&self) -> bool {
        matches!(self, Self::Selected)
    }

    /// The only way to refuse or quarantine a settlement: borrow the state while it is
    /// Selected.
    pub fn selected_mut(&mut self) -> Option<SelectedReceive<'_, S>> {
        matches!(self, Self::Selected).then_some(SelectedReceive(self))
    }

    /// Hand the outer boundary to the root. Only a Selected, unrefused child or one whose
    /// parent waits for the page transfers.
    pub fn transfer(&mut self) -> Result<(), ReceiveSettlementStateError> {
        if !matches!(self, Self::Selected | Self::Waiting) {
            return Err(ReceiveSettlementStateError::NotSelected);
        }
        *self = Self::Transferred;
        Ok(())
    }

    /// Quarantine a finished child whose parent can never be restored. Allowed exactly where
    /// `transfer` is: the child owns the loop unrefused, or its parent waits for the page.
    pub fn quarantine_finished(
        &mut self,
        cause: ReceiveQuarantineCause,
    ) -> Result<(), ReceiveSettlementStateError> {
        if !matches!(self, Self::Selected | Self::Waiting) {
            return Err(ReceiveSettlementStateError::NotSelected);
        }
        *self = Self::Quarantined(cause);
        Ok(())
    }
}

/// A Selected child's state, borrowed before its Call settles. Refusing the settlement
/// through it cannot fail, so a refused receipt is always kept.
pub struct SelectedReceive<'a, S>(&'a mut ReceiveSettlementState<S>);

impl<S> SelectedReceive<'_, S> {
    /// Keep the refused settlement; the child stays selected.
    pub fn reject(self, settlement: S) {
        *self.0 = ReceiveSettlementState::Rejected(settlement);
    }

    /// Let the finished child's parent wait for the page while other work runs.
    pub fn wait_for_page(self) {
        *self.0 = ReceiveSettlementState::Waiting;
    }

    /// Quarantine a child whose Call cannot settle. Borrowed while Selected, so the
    /// transition cannot fail after the caller's other rows have changed.
    pub fn quarantine(self, cause: ReceiveQuarantineCause) {
        *self.0 = ReceiveSettlementState::Quarantined(cause);
    }
}

impl<S> Default for ReceiveSettlementState<S> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "receive_settlement_state_tests.rs"]
mod tests;
