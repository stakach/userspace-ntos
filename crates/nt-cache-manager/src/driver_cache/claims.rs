//! Which pins may exist beside each other.
//!
//! A pin with `PIN_EXCLUSIVE` keeps every other owner's pin of the same bytes away, and waits for
//! those that exist. The owner is the thread that pinned, until `CcSetBcbOwnerPointer` names
//! another. Data that is only mapped is claimed by nobody.

use super::{CacheHost, DriverCache, STATUS_INSUFFICIENT_RESOURCES};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinClaim {
    /// Names the claim; one pin has one.
    pub ticket: u64,
    pub stream: u64,
    pub offset: u64,
    pub length: u32,
    pub owner: u64,
    pub exclusive: bool,
}

impl PinClaim {
    fn keeps_away(&self, other: &Self) -> bool {
        let end = |claim: &Self| claim.offset.saturating_add(u64::from(claim.length));
        self.stream == other.stream
            && self.offset < end(other)
            && other.offset < end(self)
            && self.owner != other.owner
            && (self.exclusive || other.exclusive)
    }
}

impl<H: CacheHost> DriverCache<H> {
    /// Claim a range before it is pinned. False when that needs a wait and `wait` is false.
    pub fn claim(&self, wanted: PinClaim, wait: bool) -> Result<bool, i32> {
        self.host.lock();
        let result = loop {
            // SAFETY: the lock is held, and the borrow ends before it is given up.
            let claims: &mut Vec<PinClaim> = &mut unsafe { self.state() }.claims;
            if !claims.iter().any(|held| held.keeps_away(&wanted)) {
                break claims
                    .try_reserve(1)
                    .map(|()| claims.push(wanted))
                    .map(|()| true)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES);
            }
            if !wait {
                break Ok(false);
            }
            self.host.wait();
        };
        self.host.unlock();
        result
    }

    /// The pin is given back.
    pub fn end_claim(&self, ticket: u64) {
        self.host.lock();
        // SAFETY: the lock is held.
        let claims = &mut unsafe { self.state() }.claims;
        if let Some(position) = claims.iter().position(|claim| claim.ticket == ticket) {
            claims.swap_remove(position);
            self.host.notify();
        }
        self.host.unlock();
    }

    /// `CcSetBcbOwnerPointer`: the pin belongs to `owner` now, and no more to a thread.
    pub fn set_claim_owner(&self, ticket: u64, owner: u64) {
        self.host.lock();
        // SAFETY: the lock is held.
        let claims = &mut unsafe { self.state() }.claims;
        if let Some(claim) = claims.iter_mut().find(|claim| claim.ticket == ticket) {
            claim.owner = owner;
        }
        self.host.unlock();
    }
}
