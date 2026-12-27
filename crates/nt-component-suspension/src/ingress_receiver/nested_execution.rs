//! Temporarily lend execution to another provider without retiring the parent Call.

use super::*;
use crate::{LaneDispatchIdentity, LanePhase};
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_SCOPE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedExecutionError<E> {
    WrongOwner,
    Busy,
    InvalidReplyState,
    BindingMismatch,
    NoCapacity,
    Consumed,
    Query(E),
}

/// Read-only facts at one exact nested parent restore boundary. A newer scope or busy
/// execution fences restoration; this census grants no authority to resume either lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedRestoreCensus {
    pub scope_current: bool,
    pub execution_busy: bool,
    pub newest_nested_execution: Option<(crate::LaneHandle, u64, crate::LaneBinding)>,
}

/// No native effect is performed by this scope. The adapter must keep the parent stopped while
/// nested work runs, including after an ACK: a Free Reply alone does not stop its physical TCB.
/// Dropping this owner deliberately leaves the parent fenced, never implicitly resumable.
#[must_use = "retain and explicitly restore the parent execution scope"]
#[derive(Debug)]
pub struct NestedExecutionScope {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    sequence: u64,
    expected: ReplyBindingObservation,
    consumed: bool,
}

/// Sealed equality witness for an actual nested scope. It does not authorize execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedExecutionIdentity {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    sequence: u64,
}

impl NestedExecutionIdentity {
    /// The exact nested lane epoch. Callers must compare it with the active lane phase before
    /// transferring a retained continuation; route and dispatch alone can outlive this epoch.
    pub const fn sequence(self) -> u64 { self.sequence }
    pub const fn dispatch(self) -> LaneDispatchIdentity {
        self.dispatch
    }
    pub const fn route(self) -> PeerRoute {
        self.route
    }
}

impl NestedExecutionScope {
    pub const fn identity(&self) -> NestedExecutionIdentity {
        NestedExecutionIdentity {
            route: self.route,
            dispatch: self.dispatch,
            sequence: self.sequence,
        }
    }
    pub const fn dispatch(&self) -> LaneDispatchIdentity {
        self.dispatch
    }
    pub const fn route(&self) -> PeerRoute {
        self.route
    }
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }
}

impl<C, R, T> ComponentSuspensionLanes<C, R, T> {
    pub fn nested_restore_census(&self, scope: &NestedExecutionScope) -> NestedRestoreCensus {
        let scope_current = self.lane(scope.dispatch.lane()).is_ok_and(|lane| {
            lane.phase == LanePhase::NestedExecution(scope.sequence)
                && lane.shared_peer == Some(scope.route)
                && lane.dispatch == Some(scope.dispatch)
                && lane.binding.reply_object == scope.reply
                && !scope.consumed
        });
        NestedRestoreCensus {
            scope_current,
            execution_busy: self.execution_busy(),
            newest_nested_execution: self.newer_nested_executions(scope)
                .max_by_key(|(_, sequence, _)| *sequence),
        }
    }

    /// Whether a restore of this parent would pass the order: nothing runs, and no newer parent
    /// is on the root stack. The parent under which this is asked is one of those.
    pub fn nested_restore_turn(&self, scope: &NestedExecutionScope) -> bool {
        self.validate_receive_scope(scope).is_ok()
            && !self.execution_busy()
            && !self.newer_nested_execution(scope)
    }

    /// Take a parked parent out of the newest-first order. Its frames have left the root stack
    /// and a ticket brings it back later, so no older parent sits below it. Older parents must
    /// not wait for it: the work it waits for may need one of them (#1196). The mark ends when
    /// the parent is restored or parked again.
    pub fn leave_nested_order(
        &mut self,
        scope: &NestedExecutionScope,
    ) -> Result<(), NestedExecutionError<core::convert::Infallible>> {
        self.validate_receive_scope(scope)
            .map_err(|_| NestedExecutionError::WrongOwner)?;
        self.lane_mut(scope.dispatch.lane())
            .map_err(|_| NestedExecutionError::WrongOwner)?
            .nested_off_stack = true;
        Ok(())
    }
}

impl<M> IngressReceiver<M> {
    fn nested_call_state<C, R, T>(
        &self,
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        peers: &PeerRegistry,
    ) -> Result<(u64, ReplyBindingObservation), NestedExecutionError<core::convert::Infallible>>
    {
        let bad = NestedExecutionError::WrongOwner;
        if self.phase().is_some()
            || self.endpoint() != route.endpoint()
            || peers
                .resolve_lane(
                    route.badge(),
                    route.identity().domain,
                    route.identity().domain_generation,
                    lanes,
                )
                .ok()
                != Some(route)
        {
            return Err(bad);
        }
        let lane = lanes.lane(dispatch.lane()).map_err(|_| bad)?;
        if lane.shared_peer != Some(route)
            || lane.dispatch != Some(dispatch)
            || dispatch.lane() != route.identity().lane
            || lane.binding.executor_id != route.identity().executor
            || lane.binding.receive_endpoint != route.endpoint()
            || lane.terminal.is_some()
        {
            return Err(bad);
        }
        if lane.bootstrap_dispatch == Some((dispatch, lane.binding.reply_object))
            && !self.store.excludes_bootstrap_dispatch(dispatch)
            && !self.excludes_reply(lane.binding.reply_object)
        {
            return Ok((lane.binding.reply_object, ReplyBindingObservation::Free));
        }
        let call = self
            .store
            .stored_reply(route, lane.binding.reply_object)
            .map_err(|_| bad)?;
        if call.admitted != Some(dispatch) {
            return Err(bad);
        }
        let expected = if call.is_acknowledged() {
            ReplyBindingObservation::Free
        } else if call.is_admitted_held() {
            ReplyBindingObservation::BoundToTarget
        } else {
            return Err(NestedExecutionError::InvalidReplyState);
        };
        Ok((call.reply(), expected))
    }

    /// Park a canonical admitted Call or sealed bootstrap epoch, preserving semantic owners. Before
    /// calling, native code must exclude parent execution independently (Held Call, or an exact
    /// stopped pump continuation after ACK). An indeterminate Reply attempt cannot be parked.
    pub fn suspend_for_nested_execution<C, R, T, E>(
        &mut self,
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        peers: &PeerRegistry,
        query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<NestedExecutionScope, NestedExecutionError<E>> {
        if lanes
            .validate_ingress_execution(IngressExecutionOwner::Dispatch(dispatch))
            .is_err()
        {
            return Err(NestedExecutionError::WrongOwner);
        }
        let (reply, expected) = self
            .nested_call_state(route, dispatch, lanes, peers)
            .map_err(widen)?;
        if query(route.identity().executor, reply).map_err(NestedExecutionError::Query)? != expected
        {
            return Err(NestedExecutionError::BindingMismatch);
        }
        let sequence = NEXT_SCOPE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                if next == 0 {
                    None
                } else {
                    next.checked_add(1)
                }
            })
            .map_err(|_| NestedExecutionError::NoCapacity)?;
        let lane = lanes.lane_mut(dispatch.lane()).expect("preflight parent");
        lane.phase = LanePhase::NestedExecution(sequence);
        lane.nested_off_stack = false;
        lanes.running = None;
        Ok(NestedExecutionScope {
            route,
            dispatch,
            reply,
            sequence,
            expected,
            consumed: false,
        })
    }

    /// Restore exactly once, and newest first among the parents on the root stack. Failed queries, active child execution and
    /// changed Calls keep both the scope and the parked epoch intact. No native resume occurs.
    pub fn resume_nested_execution<C, R, T, E>(
        &mut self,
        scope: &mut NestedExecutionScope,
        lanes: &mut ComponentSuspensionLanes<C, R, T>,
        peers: &PeerRegistry,
        query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<(), NestedExecutionError<E>> {
        if scope.consumed {
            return Err(NestedExecutionError::Consumed);
        }
        if !lanes.receive_scope_restorable(scope) {
            return Err(NestedExecutionError::WrongOwner);
        }
        if lanes.execution_busy() || lanes.newer_nested_execution(scope) {
            return Err(NestedExecutionError::Busy);
        }
        let (reply, expected) = self
            .nested_call_state(scope.route, scope.dispatch, lanes, peers)
            .map_err(widen)?;
        if lanes.phase(scope.dispatch.lane()) != Ok(LanePhase::NestedExecution(scope.sequence))
            || reply != scope.reply
            || expected != scope.expected
        {
            return Err(NestedExecutionError::WrongOwner);
        }
        if query(scope.route.identity().executor, reply).map_err(NestedExecutionError::Query)?
            != expected
        {
            return Err(NestedExecutionError::BindingMismatch);
        }
        lanes
            .lane_mut(scope.dispatch.lane())
            .expect("preflight parent")
            .phase = LanePhase::Running;
        lanes.running = Some(scope.dispatch.lane());
        scope.consumed = true;
        Ok(())
    }
}

fn widen<E>(error: NestedExecutionError<core::convert::Infallible>) -> NestedExecutionError<E> {
    match error {
        NestedExecutionError::WrongOwner => NestedExecutionError::WrongOwner,
        NestedExecutionError::InvalidReplyState => NestedExecutionError::InvalidReplyState,
        _ => unreachable!("nested Call validation returns only ownership errors"),
    }
}

#[cfg(test)]
mod tests;
