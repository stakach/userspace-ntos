//! Fixed-capacity ownership of spare ingress Replies, checked again before each handoff.

use alloc::vec::Vec;
mod external;
mod initial;
mod refusal;
pub use refusal::AdmissionRefusal;
use core::convert::Infallible;

use crate::peer_registry::PeerRoute;
use crate::{peer_registry::PeerRegistry, ReservedReceiveError};
use crate::{
    ComponentIngress, ComponentSuspensionLanes, IngressExecutionOwner, IngressReceiver,
    ReplyBindingObservation, ReservedReceivePhase, RetainedIngressError,
};
use crate::{LaneDispatchIdentity, LanePhase, RetainedDispatchError, RetainedWorkError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyAdmissionError<E> {
    Pool(ReplyPoolError<E>),
    Store(RetainedWorkError),
    Dispatch(RetainedDispatchError<E>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyPoolError<E> {
    InvalidConfiguration,
    NoCapacity,
    Empty,
    WrongEndpoint,
    NotReady,
    ReplyInUse,
    NotFree,
    Query(E),
    Retain(ReservedReceiveError<E>),
    External(crate::ExternalIngressError<E>),
}

/// Each entry is an owned Ready ingress, never a reconstructed numeric Reply capability.
/// Native adapters must preserve capability lifetimes and exclude aliases in other domains,
/// pools and native owners. Query callbacks may observe only and must not reenter ownership.
/// Dropping this pool does not delete capabilities or authorize their reuse.
///
/// ```compile_fail
/// use nt_component_suspension::IngressReplyPool;
/// fn duplicate(pool: IngressReplyPool<u64>) { let _ = pool.clone(); }
/// ```
#[must_use = "retain owned spare ingress Replies"]
pub struct IngressReplyPool<M> {
    endpoint: u64,
    capacity: usize,
    entries: Vec<ComponentIngress<M>>,
}

impl<M> IngressReplyPool<M> {
    /// A read-only scheduling hint. `admit` still validates the exact Call and Reply bindings.
    pub fn ready_for_admission<C, R, T>(
        &self,
        receiver: &IngressReceiver<M>,
        route: PeerRoute,
        lanes: &ComponentSuspensionLanes<C, R, T>,
    ) -> bool {
        self.admission_readiness(receiver, route, lanes).is_ok()
    }

    /// Read-only local reason why this exact route cannot currently admit its retained Call.
    /// This is diagnostic scheduling evidence; `admit` still validates physical Reply bindings
    /// and peer identity before any effect.
    pub fn admission_readiness<C, R, T>(
        &self,
        receiver: &IngressReceiver<M>,
        route: PeerRoute,
        lanes: &ComponentSuspensionLanes<C, R, T>,
    ) -> Result<(), AdmissionRefusal> {
        if receiver.endpoint() != self.endpoint || route.endpoint() != self.endpoint {
            return Err(AdmissionRefusal::WrongEndpoint);
        }
        if receiver.phase().is_some() {
            return Err(AdmissionRefusal::ReceiveInProgress);
        }
        if self.entries.len() == self.capacity {
            return Err(AdmissionRefusal::ReplacementPoolFull);
        }
        if lanes.phase(route.identity().lane) != Ok(LanePhase::Idle) {
            return Err(AdmissionRefusal::LaneNotIdle);
        }
        let binding = lanes.binding(route.identity().lane)
            .map_err(|_| AdmissionRefusal::LaneNotIdle)?;
        let old = binding.reply_object;
        if receiver.excludes_reply(old) || self.excludes_reply(old) {
            return Err(AdmissionRefusal::ReplyAliased);
        }
        let (incoming, _) = receiver.next_unadmitted(route)
            .ok_or(AdmissionRefusal::NoRetainedCall)?;
        if self.excludes_reply(incoming) {
            return Err(AdmissionRefusal::ReplyAliased);
        }
        Ok(())
    }

    /// Admit a stored Call and recycle the displaced canonical Reply in one transaction.
    /// All fallible pool checks precede dispatch mutation; the final push uses reserved capacity
    /// and the Free proof collected by canonical admission, not another native query.
    /// Queries must be observational and nonreentrant. The Call stays in its charged receiver
    /// slot throughout queries, admission and execution; no local checkout can lose ownership.
    pub fn admit<C, R, T, E>(
        &mut self,
        receiver: &mut IngressReceiver<M>,
        route: PeerRoute,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        peers: &PeerRegistry,
        domain: u64,
        generation: u64,
        query: impl FnMut(u64, u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<LaneDispatchIdentity, ReplyAdmissionError<E>> {
        if receiver.endpoint() != self.endpoint || route.endpoint() != self.endpoint {
            return Err(ReplyAdmissionError::Pool(ReplyPoolError::WrongEndpoint));
        }
        if receiver.phase().is_some() {
            return Err(ReplyAdmissionError::Pool(ReplyPoolError::NotReady));
        }
        if self.entries.len() == self.capacity {
            return Err(ReplyAdmissionError::Pool(ReplyPoolError::NoCapacity));
        }
        let binding = lanes
            .binding(route.identity().lane)
            .map_err(|error| ReplyAdmissionError::Dispatch(RetainedDispatchError::Lane(error)))?;
        let old = binding.reply_object;
        if receiver.excludes_reply(old) || self.excludes_reply(old) {
            return Err(ReplyAdmissionError::Pool(ReplyPoolError::ReplyInUse));
        }
        let replacement = ComponentIngress::new(self.endpoint, old)
            .map_err(|_| ReplyAdmissionError::Pool(ReplyPoolError::InvalidConfiguration))?;
        let call = receiver
            .stored_call_mut(route)
            .map_err(ReplyAdmissionError::Store)?;
        if self.excludes_reply(call.reply()) {
            return Err(ReplyAdmissionError::Pool(ReplyPoolError::ReplyInUse));
        }
        let receipt = lanes
            .begin_retained_dispatch(peers, call, domain, generation, query)
            .map_err(ReplyAdmissionError::Dispatch)?;
        debug_assert_eq!(receipt.displaced_reply, old);
        self.entries.push(replacement);
        Ok(receipt.dispatch)
    }

    pub fn new(endpoint: u64, capacity: usize) -> Result<Self, ReplyPoolError<Infallible>> {
        if endpoint == 0 || capacity == 0 {
            return Err(ReplyPoolError::InvalidConfiguration);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(capacity)
            .map_err(|_| ReplyPoolError::NoCapacity)?;
        Ok(Self {
            endpoint,
            capacity,
            entries,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn excludes_reply(&self, reply: u64) -> bool {
        self.entries.iter().any(|owner| owner.reply() == reply)
    }

    /// Local eligibility for one more read-only binding query after a Held retain refusal.
    /// This neither proves the physical Reply binding nor permits a new receive, completion,
    /// or capability reuse. Native adapters must authenticate the captured badge and physical
    /// source generation, and bound any retry independently.
    pub fn held_query_retry_eligible<C, R, T, E>(
        &self,
        receiver: &IngressReceiver<M>,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        execution: IngressExecutionOwner,
        route: PeerRoute,
        original_reply: u64,
        replacement_reply: u64,
        refusal: &ReplyPoolError<E>,
    ) -> bool {
        if !matches!(
            refusal,
            ReplyPoolError::Query(_)
                | ReplyPoolError::Retain(ReservedReceiveError::Retain(
                    RetainedIngressError::Query(_)
                ))
        ) || receiver.endpoint() != self.endpoint
            || route.endpoint() != self.endpoint
            || receiver.reply() != original_reply
            || receiver.recovery_for_owner(lanes, execution) != Ok(ReservedReceivePhase::Held)
            || match execution {
                IngressExecutionOwner::Dispatch(dispatch) => dispatch.lane() != route.identity().lane,
                IngressExecutionOwner::Startup(startup_route) => startup_route != route,
                IngressExecutionOwner::Idle => false,
            }
            || lanes.peer_route(route.identity().lane) != Ok(Some(route))
            || !lanes.binding(route.identity().lane).is_ok_and(|binding| {
                binding.executor_id == route.identity().executor
                    && binding.receive_endpoint == self.endpoint
            })
        {
            return false;
        }
        let Some(replacement) = self.entries.last() else { return false; };
        replacement.reply() == replacement_reply
            && self.validate_local::<C, R, T, E>(replacement, receiver, lanes).is_ok()
    }

    fn validate_local<C, R, T, E>(
        &self,
        owner: &ComponentIngress<M>,
        receiver: &IngressReceiver<M>,
        lanes: &ComponentSuspensionLanes<C, R, T>,
    ) -> Result<(), ReplyPoolError<E>> {
        if owner.endpoint() != self.endpoint || receiver.endpoint() != self.endpoint {
            return Err(ReplyPoolError::WrongEndpoint);
        }
        if !owner.is_ready() {
            return Err(ReplyPoolError::NotReady);
        }
        if receiver.excludes_reply(owner.reply())
            || lanes.slots.iter().any(|slot| {
                slot.lane
                    .as_ref()
                    .is_some_and(|lane| lane.binding.reply_object == owner.reply())
            })
        {
            return Err(ReplyPoolError::ReplyInUse);
        }
        Ok(())
    }

    fn validate<C, R, T, E>(
        &self,
        owner: &ComponentIngress<M>,
        receiver: &IngressReceiver<M>,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        query: impl FnOnce(u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<(), ReplyPoolError<E>> {
        self.validate_local(owner, receiver, lanes)?;
        if query(owner.reply()).map_err(ReplyPoolError::Query)? != ReplyBindingObservation::Free {
            return Err(ReplyPoolError::NotFree);
        }
        Ok(())
    }

    pub fn insert<C, R, T, E>(
        &mut self,
        owner: ComponentIngress<M>,
        receiver: &IngressReceiver<M>,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        query: impl FnOnce(u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<(), (ReplyPoolError<E>, ComponentIngress<M>)> {
        let mut pending = Some(owner);
        self.insert_pending(&mut pending, receiver, lanes, query)
            .map_err(|error| (error, pending.take().expect("refused Reply remains owned")))
    }

    /// Keep native pending ownership published through all binding queries. Only a successful
    /// in-memory insertion consumes the slot; every refusal leaves it unchanged.
    pub fn insert_pending<C, R, T, E>(
        &mut self,
        pending: &mut Option<ComponentIngress<M>>,
        receiver: &IngressReceiver<M>,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        query: impl FnOnce(u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<(), ReplyPoolError<E>> {
        let owner = pending.as_ref().ok_or(ReplyPoolError::Empty)?;
        if self.entries.len() == self.capacity {
            return Err(ReplyPoolError::NoCapacity);
        }
        if self.excludes_reply(owner.reply()) {
            return Err(ReplyPoolError::ReplyInUse);
        }
        self.validate(owner, receiver, lanes, query)?;
        self.entries.push(pending.take().expect("validated pending Reply"));
        Ok(())
    }

    /// Transfer a spare only as part of committing the receiver's held Call. Refusal restores the
    /// same owned replacement into its reserved vector capacity, without allocation or a public
    /// checkout interval. Both queries must be observational and nonreentrant.
    pub fn retain<C, R, T, E>(
        &mut self,
        receiver: &mut IngressReceiver<M>,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        peers: &mut PeerRegistry,
        badge: u64,
        free_query: impl FnOnce(u64) -> Result<ReplyBindingObservation, E>,
        binding_query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<(), ReplyPoolError<E>> {
        let owner = self.entries.last().ok_or(ReplyPoolError::Empty)?;
        self.validate(owner, receiver, lanes, free_query)?;
        let owner = self.entries.pop().expect("validated last spare Reply");
        match receiver.retain(lanes, owner, peers, badge, binding_query) {
            Ok(()) => Ok(()),
            Err((error, owner)) => {
                self.entries.push(owner);
                Err(ReplyPoolError::Retain(error))
            }
        }
    }
}

#[cfg(test)]
#[path = "reply_pool_tests.rs"]
mod tests;
