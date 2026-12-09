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
    /// The outer boundary went to the root; the child no longer owns the loop.
    Transferred,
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
        !matches!(self, Self::Transferred)
    }

    pub fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected(_))
    }

    pub fn is_transferred(&self) -> bool {
        matches!(self, Self::Transferred)
    }

    /// Keep a refused settlement. Only a Selected child can be refused; otherwise the
    /// settlement is handed back unchanged.
    pub fn reject(&mut self, settlement: S) -> Result<(), S> {
        if !matches!(self, Self::Selected) {
            return Err(settlement);
        }
        *self = Self::Rejected(settlement);
        Ok(())
    }

    /// Hand the outer boundary to the root. Only a Selected, unrefused child transfers.
    pub fn transfer(&mut self) -> Result<(), ReceiveSettlementStateError> {
        if !matches!(self, Self::Selected) {
            return Err(ReceiveSettlementStateError::NotSelected);
        }
        *self = Self::Transferred;
        Ok(())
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
