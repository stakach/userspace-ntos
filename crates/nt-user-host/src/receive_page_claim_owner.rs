//! Durable, move-only resources for one selected Receive while its physical parent restores.
//!
//! Native code records this owner before consuming the child settlement. Each method records
//! a positive effect or certified no-effect refusal; it never performs or infers a native effect.

use crate::receive_page_progress::ReceivePageProgressKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimedReceivePhase {
    Claimed,
    ChildSettled,
    FrameResuming,
    ParentRestorePending,
    ParentRestored,
    PageRestored,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimedReceiveError {
    WrongKey,
    InvalidPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimedReceiveRollbackRefusal<E> {
    WrongKey,
    InvalidPhase,
    /// The attempted exact no-effect rollback failed; its resource remains with this owner.
    Fenced(E),
}

/// `C` is the native move-only page claim and any storage needed after parent restoration.
/// The owner lives with the retained physical parent, not on a disposable root-loop stack.
#[must_use = "retain the exact Receive claim until page restoration or a certified rollback"]
pub struct ClaimedReceiveOwner<C> {
    key: ReceivePageProgressKey,
    claim: Option<C>,
    phase: ClaimedReceivePhase,
}

impl<C> ClaimedReceiveOwner<C> {
    pub fn new(key: ReceivePageProgressKey, claim: C) -> Self {
        Self { key, claim: Some(claim), phase: ClaimedReceivePhase::Claimed }
    }

    pub const fn key(&self) -> ReceivePageProgressKey { self.key }
    pub const fn phase(&self) -> ClaimedReceivePhase { self.phase }
    pub const fn has_claim(&self) -> bool { self.claim.is_some() }

    /// Inspect the exact retained resource without transferring its lifetime. The page write
    /// must finish before the physical parent releases the move-only claim.
    pub fn claimed_resource(&self, key: ReceivePageProgressKey) -> Result<&C, ClaimedReceiveError> {
        self.require(key, ClaimedReceivePhase::ParentRestored)?;
        self.claim.as_ref().ok_or(ClaimedReceiveError::InvalidPhase)
    }

    fn require(&self, key: ReceivePageProgressKey, phase: ClaimedReceivePhase)
        -> Result<(), ClaimedReceiveError>
    {
        if self.key != key { return Err(ClaimedReceiveError::WrongKey); }
        if self.phase != phase { return Err(ClaimedReceiveError::InvalidPhase); }
        Ok(())
    }

    /// Call only after the selected child's one-shot settlement is acknowledged.
    pub fn child_settled(&mut self, key: ReceivePageProgressKey)
        -> Result<(), ClaimedReceiveError>
    {
        self.require(key, ClaimedReceivePhase::Claimed)?;
        self.phase = ClaimedReceivePhase::ChildSettled;
        Ok(())
    }

    /// Call only after the lane's Waiting-to-Resuming transition succeeds. A parent refusal
    /// keeps this phase or advances to ParentRestorePending; neither permits re-beginning it.
    pub fn frame_resuming(&mut self, key: ReceivePageProgressKey)
        -> Result<(), ClaimedReceiveError>
    {
        self.require(key, ClaimedReceivePhase::ChildSettled)?;
        self.phase = ClaimedReceivePhase::FrameResuming;
        Ok(())
    }

    /// A certified no-effect parent restore refusal retains the claim and allows only the
    /// physical parent restore stage to be retried.
    pub fn parent_restore_no_effect(&mut self, key: ReceivePageProgressKey)
        -> Result<(), ClaimedReceiveError>
    {
        if self.key != key { return Err(ClaimedReceiveError::WrongKey); }
        if !matches!(self.phase, ClaimedReceivePhase::FrameResuming
            | ClaimedReceivePhase::ParentRestorePending)
        { return Err(ClaimedReceiveError::InvalidPhase); }
        self.phase = ClaimedReceivePhase::ParentRestorePending;
        Ok(())
    }

    /// Once physical release may have entered, no local retry is authorized.
    pub fn parent_restore_uncertain(&mut self, key: ReceivePageProgressKey)
        -> Result<(), ClaimedReceiveError>
    {
        if self.key != key { return Err(ClaimedReceiveError::WrongKey); }
        if !matches!(self.phase, ClaimedReceivePhase::FrameResuming
            | ClaimedReceivePhase::ParentRestorePending)
        { return Err(ClaimedReceiveError::InvalidPhase); }
        self.phase = ClaimedReceivePhase::Quarantined;
        Ok(())
    }

    /// Call only after the original physical parent is positively restored.
    pub fn parent_restored(&mut self, key: ReceivePageProgressKey)
        -> Result<(), ClaimedReceiveError>
    {
        if self.key != key { return Err(ClaimedReceiveError::WrongKey); }
        if !matches!(self.phase, ClaimedReceivePhase::FrameResuming
            | ClaimedReceivePhase::ParentRestorePending)
        { return Err(ClaimedReceiveError::InvalidPhase); }
        self.phase = ClaimedReceivePhase::ParentRestored;
        Ok(())
    }

    /// A positively applied page write permits one atomic owner acknowledgement and resource
    /// transfer. No fallible owner step remains after the move-only resource leaves this row.
    pub fn acknowledge_restored_page(&mut self, key: ReceivePageProgressKey)
        -> Result<C, ClaimedReceiveError>
    {
        self.require(key, ClaimedReceivePhase::ParentRestored)?;
        let claim = self.claim.take().ok_or(ClaimedReceiveError::InvalidPhase)?;
        self.phase = ClaimedReceivePhase::PageRestored;
        Ok(claim)
    }

    pub fn page_restore_uncertain(&mut self, key: ReceivePageProgressKey)
        -> Result<(), ClaimedReceiveError>
    {
        if self.key != key { return Err(ClaimedReceiveError::WrongKey); }
        if self.phase != ClaimedReceivePhase::ParentRestored {
            return Err(ClaimedReceiveError::InvalidPhase);
        }
        self.phase = ClaimedReceivePhase::Quarantined;
        Ok(())
    }

    /// Only before child settlement may the caller certify no effects and return the page
    /// claim. A failed rollback returns this owner with the exact claim fenced inside it.
    pub fn rollback_unsettled<E>(
        mut self,
        key: ReceivePageProgressKey,
        rollback: impl FnOnce(C) -> Result<(), (E, C)>,
    ) -> Result<(), (ClaimedReceiveRollbackRefusal<E>, Self)> {
        if self.key != key {
            return Err((ClaimedReceiveRollbackRefusal::WrongKey, self));
        }
        if self.phase != ClaimedReceivePhase::Claimed {
            return Err((ClaimedReceiveRollbackRefusal::InvalidPhase, self));
        }
        let claim = self.claim.take().expect("claimed owner retains its resource");
        match rollback(claim) {
            Ok(()) => Ok(()),
            Err((error, claim)) => {
                self.claim = Some(claim);
                self.phase = ClaimedReceivePhase::Quarantined;
                Err((ClaimedReceiveRollbackRefusal::Fenced(error), self))
            }
        }
    }
}
