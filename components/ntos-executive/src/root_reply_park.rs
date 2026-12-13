//! Park the current root Call without inventing a replacement for shared ingress.

use crate::spawn_hosts::shared_ingress::owner::runtime;
use crate::*;

pub(crate) struct RootReplyPark {
    active: u64,
    replacement: Option<(usize, u64)>,
}

/// Reserve a replacement before an entered callback can return with an uncertain provider
/// Call. The pure Reply table keeps that spare unavailable to nested work until commit/cancel.
pub(crate) struct RootReplyReservation {
    park: RootReplyPark,
    lease: Option<nt_component_suspension::RootReplyReplacementLease>,
    active_identity: nt_component_suspension::RootReplyIdentity,
}

/// A refusal has no pool effect and still carries the lease. An uncertain result has already
/// changed the pool and must never hand that lease back as though it were cancellable.
pub(crate) enum RootReplyReservationCommit {
    Committed,
    Refused(RootReplyReservation),
    Uncertain,
}

impl RootReplyReservation {
    pub(crate) fn active(&self) -> u64 { self.park.active }

    pub(crate) fn active_identity(&self)
        -> nt_component_suspension::RootReplyIdentity
    {
        self.active_identity
    }

    pub(crate) unsafe fn before_native() -> Option<Self> {
        let park = RootReplyPark::prepare()?;
        let active_identity = wait_reply_pool_ref().find_cap(park.active)?;
        let lease = if let Some((index, cap)) = park.replacement {
            let pool = wait_reply_pool_mut();
            let replacement = pool.at(index)?;
            if replacement.cap() != cap { return None; }
            Some(pool.reserve(active_identity, replacement).ok()?)
        } else {
            None
        };
        Some(Self { park, lease, active_identity })
    }

    pub(crate) unsafe fn cancel_no_effects(self) -> bool {
        match self.lease {
            Some(lease) => wait_reply_pool_mut().cancel_no_effects(lease).is_ok(),
            None => true,
        }
    }

    /// The replacement was reserved only for a selector transition that never took place.
    /// Cancelling that pure table reservation does not cancel the driver's native operation.
    pub(crate) unsafe fn try_cancel_unused(self) -> Result<(), Self> {
        match self.lease {
            Some(lease) => if wait_reply_pool_mut().cancel_no_effects(lease).is_ok() {
                Ok(())
            } else {
                Err(self)
            },
            None => Ok(()),
        }
    }

    pub(crate) unsafe fn commit(self) -> bool {
        matches!(self.try_commit(), RootReplyReservationCommit::Committed)
    }

    /// Keep the exact pre-effect lease with its semantic owner if the root selector changed
    /// before publication. The caller must retain the returned reservation and withhold its
    /// ordinary Reply; a failed transition is not permission to reuse either capability.
    pub(crate) unsafe fn try_commit(self) -> RootReplyReservationCommit {
        if REPLY_MAIN_SLOT.load(Ordering::Relaxed) != self.park.active {
            return RootReplyReservationCommit::Refused(self);
        }
        if wait_reply_pool_ref().find_cap(self.park.active) != Some(self.active_identity) {
            return RootReplyReservationCommit::Refused(self);
        }
        match self.lease {
            Some(lease) => {
                let Some((_, cap)) = self.park.replacement else {
                    return RootReplyReservationCommit::Refused(self);
                };
                let identity = match wait_reply_pool_mut().commit(lease) {
                    Ok(identity) => identity,
                    // The pool's commit checks its exact lease and active state before writing.
                    Err(_) => return RootReplyReservationCommit::Refused(self),
                };
                if identity.cap() != cap {
                    return RootReplyReservationCommit::Uncertain;
                }
                REPLY_MAIN_SLOT.store(cap, Ordering::Relaxed);
                RootReplyReservationCommit::Committed
            }
            None => if self.park.commit_prepared() {
                RootReplyReservationCommit::Committed
            } else {
                RootReplyReservationCommit::Refused(self)
            },
        }
    }
}

/// A different root Reply may receive unrelated work while a refused transfer retains its
/// original Call. An active hosted Reply is still bound to its own Call, so it is not eligible.
/// This samples only existing authority and never allocates or changes the Reply pool.
pub(crate) unsafe fn current_receive_authority(
    retained: nt_component_suspension::RootReplyIdentity,
) -> Option<u64> {
    let current = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    if current == 0 { return Some(0); }
    let pool = wait_reply_pool_ref();
    let identity = pool.find_cap(current)?;
    if identity == retained
        || pool.state(identity).ok() != Some(nt_component_suspension::RootReplySlotState::Used)
        || runtime::owns_ingress_reply(current)
        || runtime::owns_hosted_reply(current)
        || spawn_hosts::query_component_reply_binding(
            crate::executive_ingress::ROOT_THREAD_CAP, current)
            != Ok(nt_component_suspension::ReplyBindingObservation::Free)
    {
        return None;
    }
    Some(current)
}

impl RootReplyPark {
    pub(crate) unsafe fn prepare() -> Option<Self> {
        let active = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
        let identity = wait_reply_pool_ref().find_cap(active)?;
        if wait_reply_pool_ref().state(identity).ok() != Some(
            nt_component_suspension::RootReplySlotState::Used)
        {
            return None;
        }
        let replacement = if runtime::owns_ingress_reply(active) {
            if !runtime::can_park_hosted_reply(active) {
                return None;
            }
            None
        } else {
            Some(wait_reply_pool_find_free()?)
        };
        Some(Self {
            active,
            replacement,
        })
    }

    /// A selected held-parent pass may park only its exact hosted root Reply. It cannot
    /// publish a replacement cap or borrow another caller's Reply pool generation.
    pub(crate) unsafe fn prepare_exact_hosted(expected: u64) -> Option<Self> {
        let prepared = Self::prepare()?;
        (prepared.active == expected && prepared.replacement.is_none()
            && runtime::can_park_hosted_reply(expected)).then_some(prepared)
    }

    /// The semantic continuation (or the returned transfer value) must retain `active`.
    pub(crate) unsafe fn commit(self) {
        if self.try_commit().is_err() {
            panic!("parked root Call lost its prepared Reply ownership");
        }
    }

    /// Park a Reply whose semantic owner is already retained after a native effect. Every
    /// refusal is checked before touching the pool or main slot, so the owner can keep the
    /// original Reply without a panic or an uncertain replacement.
    pub(crate) unsafe fn try_commit(self) -> Result<(), Self> {
        if self.commit_prepared() { Ok(()) } else { Err(self) }
    }

    unsafe fn commit_prepared(&self) -> bool {
        if REPLY_MAIN_SLOT.load(Ordering::Relaxed) != self.active {
            return false;
        }
        let Some(active_identity) = wait_reply_pool_ref().find_cap(self.active) else {
            return false;
        };
        if wait_reply_pool_ref().state(active_identity).ok() != Some(
            nt_component_suspension::RootReplySlotState::Used)
        {
            return false;
        }
        match self.replacement {
            None => {
                if !runtime::can_park_hosted_reply(self.active) {
                    return false;
                }
                REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
            }
            Some((index, cap)) => {
                if !wait_reply_pool_ref().at(index).is_some_and(|identity| {
                    identity.cap() == cap && wait_reply_pool_ref().state(identity).ok()
                        == Some(nt_component_suspension::RootReplySlotState::Free)
                }) || runtime::owns_ingress_reply(cap) {
                    return false;
                }
                if !wait_reply_pool_mark_used(index) { return false; }
                REPLY_MAIN_SLOT.store(cap, Ordering::Relaxed);
            }
        }
        true
    }
}

/// The exact root selector, its pool record and the pool's record census. Equality before and
/// after a hosted Reply import proves that the import left no root-pool effect.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct RootSelectorObservation {
    main: u64,
    record: Option<(nt_component_suspension::RootReplyIdentity,
        Option<nt_component_suspension::RootReplySlotState>)>,
    live: usize,
    used: usize,
}

pub(crate) unsafe fn observe_root_selector() -> RootSelectorObservation {
    let pool = wait_reply_pool_ref();
    let main = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    RootSelectorObservation {
        main,
        record: pool.find_cap(main).map(|identity| (identity, pool.state(identity).ok())),
        live: pool.live_count(),
        used: pool.used_count(),
    }
}

/// Whether a numeric Reply has any root-pool record or is the current root selector.
pub(crate) unsafe fn root_pool_records_reply(reply: u64) -> bool {
    reply == 0 || REPLY_MAIN_SLOT.load(Ordering::Relaxed) == reply
        || wait_reply_pool_ref().find_cap(reply).is_some()
}

/// Keep a refused hosted Call's Reply in its existing shared owner while allowing the root
/// receiver to accept a different Call. This does not cancel, reuse, or retry the old Reply.
/// The used pool record stays unavailable until its exact retained owner settles it.
pub(crate) unsafe fn quarantine_current_hosted_reply() -> bool {
    let active = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let Some(identity) = wait_reply_pool_ref().find_cap(active) else {
        return false;
    };
    if active == 0
        || wait_reply_pool_ref().state(identity).ok()
            != Some(nt_component_suspension::RootReplySlotState::Used)
        || !runtime::owns_hosted_reply(active)
    {
        return false;
    }
    REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
    true
}
