//! Bounded storage for retained Calls, reserved before native receive or Reply handoff.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::peer_registry::{PeerRegistry, PeerRoute};
use crate::{ComponentIngress, RetainedIngress, RetainedIngressError};

static NEXT_RESERVATION: AtomicU64 = AtomicU64::new(1);

mod stopped_route;
mod external;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedWorkError {
    InvalidConfiguration,
    NoCapacity,
    IdentityExhausted,
    WrongOwner,
    WrongEndpoint,
    ReplyInUse,
    InvalidReply,
    NotFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedWorkFinishError {
    Store(RetainedWorkError),
    Call(RetainedIngressError<Infallible>),
}

/// Read-only description of a Reply retained in the receiver ledger. A numeric Reply alone is
/// never authority to finish or recycle the entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedReplyKind {
    External,
    Reserved,
    Stored,
    CheckedOut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedReplyOwner {
    pub kind: RetainedReplyKind,
    pub route: Option<PeerRoute>,
    pub admitted: bool,
}

/// Dropping a reservation does not release capacity while a native receive may be in flight.
///
/// ```compile_fail
/// use nt_component_suspension::RetainedWorkReservation;
/// fn duplicate(ticket: RetainedWorkReservation) { let _ = ticket.clone(); }
/// ```
#[must_use = "commit the retained Call or explicitly release this reservation"]
pub struct RetainedWorkReservation {
    slot: usize,
    identity: u64,
    reply: u64,
}

impl RetainedWorkReservation {
    pub(crate) fn identity(&self) -> u64 {
        self.identity
    }
}

/// The store keeps this Call's slot, route and Reply registered until restoration or exact finish.
///
/// ```compile_fail
/// use nt_component_suspension::RetainedWorkCheckout;
/// fn duplicate(ticket: RetainedWorkCheckout<u64>) { let _ = ticket.clone(); }
/// ```
#[must_use = "restore or finish this retained Call through its owning store"]
pub struct RetainedWorkCheckout<M> {
    slot: usize,
    identity: u64,
    call: RetainedIngress<M>,
}

impl<M> RetainedWorkCheckout<M> {
    pub fn call(&self) -> &RetainedIngress<M> {
        &self.call
    }

    pub fn begin_reply(&mut self) -> Result<crate::IngressReplyAttempt, crate::IngressError> {
        self.call.begin_reply()
    }

    pub fn observe_reply(
        &mut self,
        attempt: &mut crate::IngressReplyAttempt,
        observation: crate::IngressReplyObservation,
    ) -> Result<(), crate::IngressError> {
        self.call.observe_reply(attempt, observation)
    }

    pub fn begin_dispatch<C, R, T, E>(
        &mut self,
        lanes: &mut crate::ComponentSuspensionLanes<C, R, T>,
        peers: &PeerRegistry,
        domain: u64,
        generation: u64,
        query: impl FnMut(u64, u64) -> Result<crate::ReplyBindingObservation, E>,
    ) -> Result<crate::RetainedDispatch, crate::RetainedDispatchError<E>> {
        lanes.begin_retained_dispatch(peers, &mut self.call, domain, generation, query)
    }

    pub fn finish_dispatch<C, R, T>(
        &mut self,
        lanes: &mut crate::ComponentSuspensionLanes<C, R, T>,
    ) -> Result<(), crate::RetainedDispatchError<Infallible>> {
        lanes.finish_retained_dispatch(&mut self.call)
    }
}

enum Slot<M> {
    Vacant,
    External {
        identity: u64,
        reply: u64,
    },
    Reserved {
        identity: u64,
        reply: u64,
    },
    Stored {
        identity: u64,
        call: RetainedIngress<M>,
    },
    CheckedOut {
        identity: u64,
        route: PeerRoute,
        reply: u64,
    },
}

/// Native adapters must reserve before receiving and keep this store alive until all Calls and
/// reservations are drained. No operation after construction allocates. This owns storage, not
/// execution permission; canonical admission and kernel Reply authentication remain separate.
pub struct RetainedWork<M> {
    endpoint: u64,
    slots: Vec<Slot<M>>,
    /// One past the last slot in use. A reservation takes the first vacant slot, so this stays
    /// near the number of Calls held, and a search need not read all of the capacity.
    used_end: usize,
}

impl<M> RetainedWork<M> {
    pub fn new(endpoint: u64, capacity: usize) -> Result<Self, RetainedWorkError> {
        if endpoint == 0 || capacity == 0 {
            return Err(RetainedWorkError::InvalidConfiguration);
        }
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| RetainedWorkError::NoCapacity)?;
        slots.resize_with(capacity, || Slot::Vacant);
        Ok(Self { endpoint, slots, used_end: 0 })
    }

    pub fn endpoint(&self) -> u64 {
        self.endpoint
    }

    fn used(&self) -> &[Slot<M>] {
        &self.slots[..self.used_end]
    }

    fn vacate(&mut self, slot: usize) {
        self.slots[slot] = Slot::Vacant;
        self.trim_used();
    }

    fn trim_used(&mut self) {
        while self.used_end > 0 && matches!(self.slots[self.used_end - 1], Slot::Vacant) {
            self.used_end -= 1;
        }
    }

    pub fn available(&self) -> usize {
        let taken = self.used().iter().filter(|slot| !matches!(slot, Slot::Vacant)).count();
        self.slots.len() - taken
    }

    pub fn excludes_reply(&self, reply: u64) -> bool {
        self.used().iter().any(|slot| match slot {
            Slot::Stored { call, .. } => call.reply() == reply,
            Slot::CheckedOut { reply: owned, .. } => *owned == reply,
            Slot::Reserved { reply: owned, .. } => *owned == reply,
            Slot::External { reply: owned, .. } => *owned == reply,
            _ => false,
        })
    }

    /// Inspect exact in-memory ownership without changing a reservation or native Reply binding.
    pub fn reply_owner(&self, reply: u64) -> Option<RetainedReplyOwner> {
        self.used().iter().find_map(|slot| match slot {
            Slot::External { reply: owned, .. } if *owned == reply => Some(RetainedReplyOwner {
                kind: RetainedReplyKind::External, route: None, admitted: false,
            }),
            Slot::Reserved { reply: owned, .. } if *owned == reply => Some(RetainedReplyOwner {
                kind: RetainedReplyKind::Reserved, route: None, admitted: false,
            }),
            Slot::Stored { call, .. } if call.reply() == reply => Some(RetainedReplyOwner {
                kind: RetainedReplyKind::Stored, route: Some(call.route()),
                admitted: call.admitted.is_some(),
            }),
            Slot::CheckedOut { reply: owned, route, .. } if *owned == reply => Some(RetainedReplyOwner {
                kind: RetainedReplyKind::CheckedOut, route: Some(*route), admitted: false,
            }),
            _ => None,
        })
    }

    /// A checked-out Call's admitted marker is temporarily outside this store. Conservatively
    /// exclude its lane until restoration rather than treating absent payload as no admission.
    pub(crate) fn excludes_bootstrap_dispatch(&self, dispatch: crate::LaneDispatchIdentity) -> bool {
        self.used().iter().any(|slot| match slot {
            Slot::Stored { call, .. } => call.admitted == Some(dispatch),
            Slot::CheckedOut { route, .. } => route.identity().lane == dispatch.lane(),
            _ => false,
        })
    }

    pub fn reserve(&mut self, reply: u64) -> Result<RetainedWorkReservation, RetainedWorkError> {
        self.reserve_with_counter(reply, &NEXT_RESERVATION)
    }

    fn reserve_with_counter(
        &mut self,
        reply: u64,
        counter: &AtomicU64,
    ) -> Result<RetainedWorkReservation, RetainedWorkError> {
        if reply == 0 || reply == self.endpoint {
            return Err(RetainedWorkError::InvalidReply);
        }
        if self.excludes_reply(reply) {
            return Err(RetainedWorkError::ReplyInUse);
        }
        let slot = self
            .slots
            .iter()
            .position(|slot| matches!(slot, Slot::Vacant))
            .ok_or(RetainedWorkError::NoCapacity)?;
        let identity = counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                if next == 0 {
                    None
                } else {
                    next.checked_add(1)
                }
            })
            .map_err(|_| RetainedWorkError::IdentityExhausted)?;
        self.slots[slot] = Slot::Reserved { identity, reply };
        self.used_end = self.used_end.max(slot + 1);
        Ok(RetainedWorkReservation {
            slot,
            identity,
            reply,
        })
    }

    pub(crate) fn owns_reservation(&self, reservation: &RetainedWorkReservation) -> bool {
        reservation.identity != 0
            && matches!(self.slots.get(reservation.slot),
            Some(Slot::Reserved { identity, reply }) if *identity == reservation.identity && *reply == reservation.reply)
    }

    /// Only release a never-started receive, proven NoCall, or completed native cancellation.
    /// An ambiguous receive remains reserved even when no RetainedIngress was committed.
    pub fn release_reservation(
        &mut self,
        reservation: &mut RetainedWorkReservation,
    ) -> Result<(), RetainedWorkError> {
        if !self.owns_reservation(reservation) {
            return Err(RetainedWorkError::WrongOwner);
        }
        self.vacate(reservation.slot);
        reservation.identity = 0;
        Ok(())
    }

    pub fn commit(
        &mut self,
        reservation: RetainedWorkReservation,
        call: RetainedIngress<M>,
    ) -> Result<
        (),
        (
            RetainedWorkError,
            RetainedWorkReservation,
            RetainedIngress<M>,
        ),
    > {
        let error = if !self.owns_reservation(&reservation) {
            Some(RetainedWorkError::WrongOwner)
        } else if call.route().endpoint() != self.endpoint {
            Some(RetainedWorkError::WrongEndpoint)
        } else if call.reply() != reservation.reply {
            Some(RetainedWorkError::InvalidReply)
        } else {
            None
        };
        if let Some(error) = error {
            return Err((error, reservation, call));
        }
        self.slots[reservation.slot] = Slot::Stored {
            identity: reservation.identity,
            call,
        };
        Ok(())
    }

    pub fn checkout(
        &mut self,
        route: PeerRoute,
    ) -> Result<RetainedWorkCheckout<M>, RetainedWorkError> {
        self.checkout_matching(route, None)
    }

    pub(crate) fn checkout_reply(
        &mut self,
        route: PeerRoute,
        reply: u64,
    ) -> Result<RetainedWorkCheckout<M>, RetainedWorkError> {
        self.checkout_matching(route, Some(reply))
    }

    fn checkout_matching(
        &mut self,
        route: PeerRoute,
        reply: Option<u64>,
    ) -> Result<RetainedWorkCheckout<M>, RetainedWorkError> {
        let index = self
            .used()
            .iter()
            .position(|slot| {
                matches!(slot,
            Slot::Stored { call, .. } if call.route() == route && reply.is_none_or(|reply| call.reply() == reply))
            })
            .ok_or(RetainedWorkError::NotFound)?;
        let Slot::Stored { identity, call } =
            core::mem::replace(&mut self.slots[index], Slot::Vacant)
        else {
            unreachable!("selected stored Call")
        };
        self.slots[index] = Slot::CheckedOut {
            identity,
            route,
            reply: call.reply(),
        };
        Ok(RetainedWorkCheckout {
            slot: index,
            identity,
            call,
        })
    }

    pub(crate) fn stored_call_mut(
        &mut self,
        route: PeerRoute,
    ) -> Result<&mut RetainedIngress<M>, RetainedWorkError> {
        self.slots[..self.used_end]
            .iter_mut()
            .find_map(|slot| match slot {
                Slot::Stored { call, .. } if call.route() == route => Some(call),
                _ => None,
            })
            .ok_or(RetainedWorkError::NotFound)
    }

    pub(crate) fn next_unadmitted(&self, route: PeerRoute) -> Option<&RetainedIngress<M>> {
        self.used().iter().find_map(|slot| match slot {
            Slot::Stored { call, .. }
                if call.route() == route && call.admitted.is_none() && call.is_held() => Some(call),
            _ => None,
        })
    }

    pub(crate) fn stored_dispatch_mut(
        &mut self,
        route: PeerRoute,
        dispatch: crate::LaneDispatchIdentity,
    ) -> Result<&mut RetainedIngress<M>, RetainedWorkError> {
        self.slots[..self.used_end]
            .iter_mut()
            .find_map(|slot| match slot {
                Slot::Stored { call, .. }
                    if call.route() == route && call.admitted == Some(dispatch) =>
                {
                    Some(call)
                }
                _ => None,
            })
            .ok_or(RetainedWorkError::NotFound)
    }

    pub(crate) fn stored_reply(
        &self,
        route: PeerRoute,
        reply: u64,
    ) -> Result<&RetainedIngress<M>, RetainedWorkError> {
        self.used()
            .iter()
            .find_map(|slot| match slot {
                Slot::Stored { call, .. } if call.route() == route && call.reply() == reply => {
                    Some(call)
                }
                _ => None,
            })
            .ok_or(RetainedWorkError::NotFound)
    }

    pub(crate) fn stored_reply_mut(
        &mut self,
        route: PeerRoute,
        reply: u64,
    ) -> Result<&mut RetainedIngress<M>, RetainedWorkError> {
        self.slots[..self.used_end]
            .iter_mut()
            .find_map(|slot| match slot {
                Slot::Stored { call, .. } if call.route() == route && call.reply() == reply => {
                    Some(call)
                }
                _ => None,
            })
            .ok_or(RetainedWorkError::NotFound)
    }

    pub(crate) fn owns_checkout(&self, checkout: &RetainedWorkCheckout<M>) -> bool {
        matches!(self.slots.get(checkout.slot), Some(Slot::CheckedOut { identity, route, reply })
            if *identity == checkout.identity && *route == checkout.call.route() && *reply == checkout.call.reply())
    }

    pub fn restore(
        &mut self,
        checkout: RetainedWorkCheckout<M>,
    ) -> Result<(), (RetainedWorkError, RetainedWorkCheckout<M>)> {
        if !self.owns_checkout(&checkout) {
            return Err((RetainedWorkError::WrongOwner, checkout));
        }
        self.slots[checkout.slot] = Slot::Stored {
            identity: checkout.identity,
            call: checkout.call,
        };
        Ok(())
    }

    pub fn finish_checkout(
        &mut self,
        checkout: RetainedWorkCheckout<M>,
        peers: &mut PeerRegistry,
    ) -> Result<(ComponentIngress<M>, M), (RetainedWorkFinishError, RetainedWorkCheckout<M>)> {
        if !self.owns_checkout(&checkout) {
            return Err((
                RetainedWorkFinishError::Store(RetainedWorkError::WrongOwner),
                checkout,
            ));
        }
        let RetainedWorkCheckout {
            slot,
            identity,
            call,
        } = checkout;
        match call.finish(peers) {
            Ok(completed) => {
                self.vacate(slot);
                Ok(completed)
            }
            Err((error, call)) => Err((
                RetainedWorkFinishError::Call(error),
                RetainedWorkCheckout {
                    slot,
                    identity,
                    call,
                },
            )),
        }
    }
}

#[cfg(test)]
#[path = "retained_work_tests.rs"]
mod tests;
