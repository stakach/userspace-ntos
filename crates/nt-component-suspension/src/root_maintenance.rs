//! Exact native continuation ownership across one outer root maintenance pass.
//!
//! Maintenance is an internal scheduler checkpoint. It has no provider completion payload and
//! cannot acknowledge or manufacture the original syscall Reply.

use crate::*;

/// A no-effect capture receipt for the receive that returned behind an intercepted service.
/// Its durable native row keeps all Reply owners and decides when that exact parent may redrive.
#[must_use = "move the returned result into its durable owner before redrive"]
#[derive(Debug)]
pub struct RootMaintenanceNestedResult<V> {
    original_reply: u64,
    root_reply: u64,
    active_reply: u64,
    result: V,
}

impl<V> RootMaintenanceNestedResult<V> {
    pub const fn original_reply(&self) -> u64 { self.original_reply }
    pub const fn root_reply(&self) -> u64 { self.root_reply }
    pub const fn active_reply(&self) -> u64 { self.active_reply }
    pub const fn result(&self) -> &V { &self.result }

    /// Move the validated result into a durable owner that retains the same Reply identities.
    /// This does not authorize executing it; its service parent still gates redrive.
    pub fn into_durable_result(self) -> V { self.result }
}

impl<C, R> ComponentSuspensionStack<C, R> {
    /// Pop a resumed checkpoint only after the terminal pipeline has acknowledged its Reply.
    /// This is deliberately separate from `complete_dispatch`, which requires a real `R`.
    pub(super) fn retire_root_maintenance(
        &mut self,
        key: SuspensionKey,
        owner: SuspensionOwner,
    ) -> Result<C, SuspensionError> {
        let frame = self.frames.last().ok_or(SuspensionError::NotFound)?;
        if frame.key != key { return Err(SuspensionError::NotTop); }
        if frame.owner != owner { return Err(SuspensionError::InvalidIdentity); }
        if key.kind != SuspensionKind::RootMaintenance
            || !matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. })
            || self.frames.len() != 1
        {
            return Err(SuspensionError::InvalidPhase);
        }
        Ok(self.frames.pop().unwrap().continuation)
    }
}

impl<C, R, T> ComponentSuspensionLanes<C, R, T> {
    /// Capture a returned receive while an intercepted service owns the adopted Reply. The
    /// Running-only return gate is intentionally separate: this lane is parked by its nested
    /// parent scope while the service owns the intercepted Reply.
    /// Every refusal returns the effectful result unchanged.
    pub fn capture_root_maintenance_nested_result_owned<K: Copy + Eq, P, S, U, E, A, V>(
        &self,
        route: peer_registry::PeerRoute,
        dispatch: LaneDispatchIdentity,
        key: SuspensionKey,
        owner: SuspensionOwner,
        original_reply: u64,
        root_reply: u64,
        active_reply: u64,
        nested: NestedExecutionIdentity,
        service_ticket: K,
        services: &ServiceContinuations<K, P, S, U, E, A>,
        result: V,
    ) -> Result<RootMaintenanceNestedResult<V>, V> {
        let handle = route.identity().lane;
        let valid = original_reply != 0 && root_reply != 0 && active_reply != 0
            && nested.sequence() != 0 && nested.route() == route
            && nested.dispatch() == dispatch && dispatch.lane() == handle
            && key.kind == SuspensionKind::RootMaintenance
            && self.is_dispatch_identity_active(dispatch)
            && services.intercepted(service_ticket)
            && self.phase(handle) == Ok(LanePhase::NestedExecution(nested.sequence()))
            && self.external_depth(handle) == Ok(0)
            && self.suspension_count(handle) == Ok(1)
            && self.peer_route(handle) == Ok(Some(route))
            && self.binding(handle).is_ok_and(|binding| {
                binding.reply_object == active_reply
                    && binding.executor_id == route.identity().executor
                    && binding.receive_endpoint == route.endpoint()
            })
            && self.frame(handle, key).ok().flatten().is_some_and(|frame| {
                frame.key == key && frame.owner == owner
                    && matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. })
            });
        if !valid { return Err(result); }
        Ok(RootMaintenanceNestedResult {
            original_reply, root_reply, active_reply, result,
        })
    }

    /// Authenticate the canonical Reply returned by a resumed maintenance pump. An acknowledged
    /// interim Call may have replaced the Reply bound when the checkpoint was first parked, but
    /// it cannot change the route, dispatch, frame, or owner that will receive the terminal.
    pub fn validate_root_maintenance_return_reply(
        &self,
        route: peer_registry::PeerRoute,
        dispatch: LaneDispatchIdentity,
        key: SuspensionKey,
        owner: SuspensionOwner,
        reply_object: u64,
    ) -> Result<(), LaneError> {
        let handle = route.identity().lane;
        if reply_object == 0 || dispatch.lane() != handle
            || key.kind != SuspensionKind::RootMaintenance
            || !self.is_dispatch_identity_active(dispatch)
        {
            return Err(LaneError::InvalidIdentity);
        }
        self.validate_running(handle, reply_object)?;
        let lane = self.lane(handle)?;
        if lane.shared_peer != Some(route)
            || lane.binding.executor_id != route.identity().executor
            || lane.binding.receive_endpoint != route.endpoint()
        {
            return Err(LaneError::InvalidIdentity);
        }
        if lane.terminal.is_some() || lane.suspensions.len() != 1 {
            return Err(LaneError::InvalidPhase);
        }
        let frame = lane.suspensions.top().ok_or(LaneError::InvalidPhase)?;
        if frame.key != key || frame.owner != owner {
            return Err(LaneError::InvalidIdentity);
        }
        if !matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. }) {
            return Err(LaneError::InvalidPhase);
        }
        Ok(())
    }

    /// Park the current dispatch until a later completed outer service-loop pass. Rejection
    /// returns the original continuation, so the caller can retain its physical Reply.
    pub fn admit_root_maintenance_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        captured_pass: u64,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        if key.kind != SuspensionKind::RootMaintenance
            || dispatch.lane() != handle
            || !self.is_dispatch_identity_active(dispatch)
        {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        // This checkpoint owns an entire running native dispatch. A lower suspension would
        // require a distinct parent-restoration transition when this one completes.
        if self.suspension_count(handle) != Ok(0)
            || self.external_depth(handle) != Ok(0)
        {
            return Err((LaneError::InvalidPhase, continuation));
        }
        self.admit_running_owned_internal(
            handle, reply_object, key, admission_sequence, owner, continuation, true,
        )?;
        let frame = self.lane_mut(handle)
            .expect("admitted maintenance lane")
            .suspensions.frames.last_mut()
            .expect("admitted maintenance frame");
        frame.phase = SuspensionPhase::MaintenanceWaiting { captured_pass };
        Ok(())
    }

    /// Record one completed, strictly newer outer service-loop pass for the exact checkpoint.
    /// This grants readiness only; it does not complete the provider or original syscall.
    pub fn mark_root_maintenance_pass(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        key: SuspensionKey,
        owner: SuspensionOwner,
        observed_pass: u64,
    ) -> Result<(), LaneError> {
        self.validate(handle, reply_object)?;
        if key.kind != SuspensionKind::RootMaintenance
            || dispatch.lane() != handle
            || !self.is_dispatch_identity_active(dispatch)
        {
            return Err(LaneError::InvalidIdentity);
        }
        let lane = self.lane_mut(handle)?;
        if lane.phase != LanePhase::Suspended || lane.terminal.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        let frame = lane.suspensions.top().ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        if frame.key != key { return Err(LaneError::Suspension(SuspensionError::NotTop)); }
        if frame.owner != owner { return Err(LaneError::InvalidIdentity); }
        let captured_pass = match &frame.phase {
            SuspensionPhase::MaintenanceWaiting { captured_pass } => *captured_pass,
            _ => return Err(LaneError::InvalidPhase),
        };
        if observed_pass <= captured_pass { return Err(LaneError::InvalidPhase); }
        lane.suspensions.frames.last_mut().unwrap().phase =
            SuspensionPhase::MaintenanceReady { observed_pass };
        Ok(())
    }

    /// Reacquire the exact lane once, without inventing an `R` completion payload.
    pub fn begin_root_maintenance_resume(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        key: SuspensionKey,
        owner: SuspensionOwner,
    ) -> Result<u64, LaneError> {
        self.validate(handle, reply_object)?;
        if key.kind != SuspensionKind::RootMaintenance
            || dispatch.lane() != handle
            || !self.is_dispatch_identity_active(dispatch)
        {
            return Err(LaneError::InvalidIdentity);
        }
        if self.running == Some(handle) { return Err(LaneError::InvalidPhase); }
        if self.execution_busy() { return Err(LaneError::Busy); }
        let max_depth = self.max_depth_per_lane;
        let lane = self.lane_mut(handle)?;
        if lane.phase != LanePhase::Suspended || lane.terminal.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        let frame = lane.suspensions.top().ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        if frame.key != key { return Err(LaneError::Suspension(SuspensionError::NotTop)); }
        if frame.owner != owner { return Err(LaneError::InvalidIdentity); }
        let observed_pass = match &frame.phase {
            SuspensionPhase::MaintenanceReady { observed_pass } => *observed_pass,
            _ => return Err(LaneError::InvalidPhase),
        };
        let next_epoch = lane.resume_epoch.checked_add(1).ok_or(LaneError::NoCapacity)?;
        if lane.external_tokens.len() >= max_depth {
            return Err(LaneError::Suspension(SuspensionError::Overflow));
        }
        lane.external_tokens.try_reserve(1).map_err(|_| LaneError::NoCapacity)?;
        lane.suspensions.frames.last_mut().unwrap().phase =
            SuspensionPhase::MaintenanceResuming { observed_pass };
        lane.resume_epoch = next_epoch;
        lane.phase = LanePhase::Running;
        self.running = Some(handle);
        Ok(observed_pass)
    }

    /// Repark the same physical dispatch after its receive half encountered another overdue
    /// independent outer task. No provider request or hosted Reply is replayed; the old
    /// continuation is returned only after the new one has replaced it in the retained frame.
    pub fn repark_root_maintenance_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        key: SuspensionKey,
        owner: SuspensionOwner,
        captured_pass: u64,
        admission_sequence: u64,
        continuation: C,
    ) -> Result<C, (LaneError, C)> {
        if key.kind != SuspensionKind::RootMaintenance
            || dispatch.lane() != handle
            || !self.is_dispatch_identity_active(dispatch)
            || admission_sequence == 0
        {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        if let Err(error) = self.validate_running(handle, reply_object)
            .and_then(|()| self.validate_dispatch_owner(handle, owner))
        {
            return Err((error, continuation));
        }
        let lane = self.lane_mut(handle).expect("validated maintenance lane");
        if lane.suspensions.len() != 1 || !lane.external_tokens.is_empty() {
            return Err((LaneError::InvalidPhase, continuation));
        }
        let Some(frame) = lane.suspensions.frames.last_mut() else {
            return Err((LaneError::Suspension(SuspensionError::NotFound), continuation));
        };
        let observed_pass = match frame.phase {
            SuspensionPhase::MaintenanceResuming { observed_pass } => observed_pass,
            _ => return Err((LaneError::InvalidPhase, continuation)),
        };
        if frame.key != key || frame.owner != owner
            || captured_pass < observed_pass
            || admission_sequence <= frame.admission_sequence
        {
            return Err((LaneError::InvalidPhase, continuation));
        }
        let old = core::mem::replace(&mut frame.continuation, continuation);
        frame.admission_sequence = admission_sequence;
        frame.phase = SuspensionPhase::MaintenanceWaiting { captured_pass };
        lane.phase = LanePhase::Suspended;
        self.running = None;
        Ok(old)
    }

}
