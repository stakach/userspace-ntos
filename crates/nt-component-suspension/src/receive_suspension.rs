//! A parent Receive remains fenced until its exact retained child Call has settled.
//!
//! The root loop serves the child, so an admitted parent's frames leave the root stack and it leaves
//! the newest-first restore order. The child may need an older parent, such as the disk driver that
//! a page fault waits for (#1590).

use crate::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NestedChildAdmission {
    pub(crate) kind: SuspensionKind,
    pub(crate) scope: NestedExecutionIdentity,
    pub(crate) child: ExternalAdmissionKey,
    pub(crate) restored: bool,
}

/// A bounded, read-only receipt from one Receive restore preflight. The terminal count includes
/// lanes beyond the four copied identities; `terminal_foreign` still covers every such lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveRestoreFenceSnapshot {
    pub scope: Result<(), LaneError>,
    pub waiting_frame: Result<u64, LaneError>,
    pub running: Option<LaneHandle>,
    pub terminal_lanes: [Option<LaneHandle>; 4],
    pub terminal_count: usize,
    pub terminal_foreign: bool,
    pub newest_nested_execution: Option<(LaneHandle, u64, LaneBinding)>,
    pub execution_busy: bool,
    pub sole_holder_fence: bool,
}

impl<C, R, T> ComponentSuspensionLanes<C, R, T> {
    /// Reuse any resumed component wait frame; reserve handoff before the next hold.
    pub fn reserve_receive_rearm_capacity(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        completed_key: SuspensionKey,
        owner: SuspensionOwner,
    ) -> Result<(), LaneError> {
        self.validate_running(handle, reply_object)?;
        self.validate_dispatch_owner(handle, owner)?;
        let max_depth = self.max_depth_per_lane;
        let lane = self.lane_mut(handle)?;
        let frame = lane
            .suspensions
            .top()
            .ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        if frame.key != completed_key {
            return Err(LaneError::Suspension(SuspensionError::NotTop));
        }
        if frame.owner != owner
            || match completed_key.kind {
                SuspensionKind::Receive =>
                    !frame.nested_child.is_some_and(|admission| {
                        admission.kind == completed_key.kind && admission.restored
                    }),
                SuspensionKind::ServiceWait | SuspensionKind::ProviderWait
                    | SuspensionKind::LpcRequest | SuspensionKind::RootMaintenance => frame.nested_child.is_some(),
                SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout => true,
            }
            || !matches!(frame.phase, SuspensionPhase::Resuming { .. }
                | SuspensionPhase::MaintenanceResuming { .. })
        {
            return Err(LaneError::InvalidPhase);
        }
        lane.resume_epoch
            .checked_add(1)
            .ok_or(LaneError::NoCapacity)?;
        if lane.external_tokens.len() >= max_depth {
            return Err(LaneError::Suspension(SuspensionError::Overflow));
        }
        lane.external_tokens
            .try_reserve(1)
            .map_err(|_| LaneError::NoCapacity)
    }

    /// Replace one resumed component wait with a freshly held child.
    /// Every rejection preserves the current frame and returns the offered continuation.
    pub fn rearm_receive_owned(
        &mut self,
        scope: &NestedExecutionScope,
        completed_key: SuspensionKey,
        next_key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
        continuation: C,
    ) -> Result<C, (LaneError, C)> {
        let handle = scope.dispatch().lane();
        let validation = self
            .validate_receive_scope(scope)
            .and_then(|()| self.validate_dispatch_owner(handle, owner));
        if let Err(error) = validation {
            return Err((error, continuation));
        }
        if next_key.kind != SuspensionKind::Receive
            || next_key.id != child.admission_sequence()
            || admission_sequence == 0
        {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        if self.slots.iter().any(|slot| {
            slot.lane.as_ref().is_some_and(|lane| {
                lane.suspensions
                    .frames()
                    .iter()
                    .any(|frame| frame.key == next_key)
            })
        }) {
            return Err((
                LaneError::Suspension(SuspensionError::DuplicateIdentity),
                continuation,
            ));
        }
        let lane = self.lane_mut(handle).expect("validated receive rearm lane");
        let Some(frame) = lane.suspensions.frames.last_mut() else {
            return Err((
                LaneError::Suspension(SuspensionError::NotFound),
                continuation,
            ));
        };
        if frame.key != completed_key {
            return Err((LaneError::Suspension(SuspensionError::NotTop), continuation));
        }
        if frame.owner != owner
            || !matches!(frame.phase, SuspensionPhase::Resuming { .. }
                | SuspensionPhase::MaintenanceResuming { .. })
            || admission_sequence <= frame.admission_sequence
        {
            return Err((LaneError::WrongBinding, continuation));
        }
        match (completed_key.kind, frame.nested_child) {
            (SuspensionKind::Receive, Some(previous))
                if previous.kind == completed_key.kind && previous.restored
                    && previous.scope.dispatch() == scope.dispatch()
                    && previous.scope.route() == scope.route()
                    && previous.scope.sequence() < scope.identity().sequence()
                    && previous.child != child => {}
            (SuspensionKind::ServiceWait | SuspensionKind::ProviderWait
                | SuspensionKind::LpcRequest | SuspensionKind::RootMaintenance, None) => {}
            _ => return Err((LaneError::WrongBinding, continuation)),
        }
        if lane.external_tokens.len() >= lane.external_tokens.capacity() {
            return Err((LaneError::NoCapacity, continuation));
        }
        frame.key = next_key;
        frame.admission_sequence = admission_sequence;
        frame.phase = SuspensionPhase::Waiting;
        frame.nested_child = Some(NestedChildAdmission {
            kind: SuspensionKind::Receive,
            scope: scope.identity(),
            child,
            restored: false,
        });
        lane.nested_off_stack = true;
        Ok(core::mem::replace(&mut frame.continuation, continuation))
    }

    /// Reserve before the adapter parks the physical parent. This changes no execution owner.
    pub fn reserve_receive_capacity(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        owner: SuspensionOwner,
    ) -> Result<(), LaneError> {
        self.validate_running(handle, reply_object)?;
        self.validate_dispatch_owner(handle, owner)?;
        let max_depth = self.max_depth_per_lane;
        let lane = self.lane_mut(handle)?;
        lane.resume_epoch
            .checked_add(1)
            .ok_or(LaneError::NoCapacity)?;
        if lane.suspensions.len() >= max_depth || lane.external_tokens.len() >= max_depth {
            return Err(LaneError::Suspension(SuspensionError::Overflow));
        }
        lane.suspensions
            .frames
            .try_reserve(1)
            .map_err(|_| LaneError::NoCapacity)?;
        lane.external_tokens
            .try_reserve(1)
            .map_err(|_| LaneError::NoCapacity)
    }

    pub(crate) fn validate_receive_scope(&self, scope: &NestedExecutionScope) -> Result<(), LaneError> {
        if scope.is_consumed() {
            return Err(LaneError::InvalidPhase);
        }
        let dispatch = scope.dispatch();
        let lane = self.lane(dispatch.lane())?;
        if lane.phase != LanePhase::NestedExecution(scope.identity().sequence())
            || lane.dispatch != Some(dispatch)
            || lane.shared_peer != Some(scope.route())
            || lane.terminal.is_some()
        {
            return Err(LaneError::WrongBinding);
        }
        Ok(())
    }

    /// Read-only preflight for the exact Waiting Receive child. This is an observation, not a
    /// permit: `begin_receive_restore` rechecks it before changing the frame. Native callers
    /// can use it before claiming a singleton page or consuming the child settlement.
    pub fn receive_restore_readiness(
        &self,
        scope: &NestedExecutionScope,
        key: SuspensionKey,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
    ) -> Result<(), LaneError> {
        self.receive_restore_epoch(scope, key, owner, child).map(|_| ())
    }

    /// Read-only (#696): the exact Waiting Receive child would be ready except that the
    /// execution fence is held, and every holder of that fence is `lane`. A running pump and
    /// an entered terminal mechanism both hold it. A newer nested execution, or any other
    /// refusal, answers false. Nothing is selected, resumed or consumed here.
    pub fn receive_restore_fenced_only_by(
        &self,
        scope: &NestedExecutionScope,
        key: SuspensionKey,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
        lane: LaneHandle,
    ) -> bool {
        self.validate_receive_scope(scope).is_ok()
            && !self.newer_nested_execution(scope)
            && self.execution_busy()
            && self.running.is_none_or(|running| running == lane)
            && self.invoking_terminal_lanes().all(|invoking| invoking == lane)
            && self.waiting_receive_epoch(scope, key, owner, child).is_ok()
    }

    /// Copy the exact fence predicates at a refused Receive boundary, including terminal lanes
    /// that do not fit in the bounded identity array. This neither selects nor resumes a frame.
    pub fn receive_restore_fence_snapshot(
        &self,
        scope: &NestedExecutionScope,
        key: SuspensionKey,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
        holder_lane: Option<LaneHandle>,
    ) -> ReceiveRestoreFenceSnapshot {
        let mut terminal_lanes = [None; 4];
        let mut terminal_count = 0;
        let mut terminal_foreign = false;
        for lane in self.invoking_terminal_lanes() {
            if terminal_count < terminal_lanes.len() {
                terminal_lanes[terminal_count] = Some(lane);
            }
            terminal_count += 1;
            terminal_foreign |= Some(lane) != holder_lane;
        }
        ReceiveRestoreFenceSnapshot {
            scope: self.validate_receive_scope(scope),
            waiting_frame: self.waiting_receive_epoch(scope, key, owner, child),
            running: self.running,
            terminal_lanes,
            terminal_count,
            terminal_foreign,
            newest_nested_execution: self.newer_nested_executions(scope)
                .max_by_key(|(_, sequence, _)| *sequence),
            execution_busy: self.execution_busy(),
            sole_holder_fence: holder_lane.is_some_and(|lane|
                self.receive_restore_fenced_only_by(scope, key, owner, child, lane)),
        }
    }

    /// Newer parents on the root stack. A parent that left it has no older one below it.
    pub(crate) fn newer_nested_executions(
        &self,
        scope: &NestedExecutionScope,
    ) -> impl Iterator<Item = (LaneHandle, u64, LaneBinding)> + '_ {
        let parent_sequence = scope.identity().sequence();
        self.slots.iter().enumerate().filter_map(move |(index, slot)| {
            let lane = slot.lane.as_ref()?;
            let LanePhase::NestedExecution(sequence) = lane.phase else { return None };
            (sequence > parent_sequence && !lane.nested_off_stack).then_some((
                LaneHandle { index: index as u32, generation: slot.generation },
                sequence,
                lane.binding,
            ))
        })
    }

    pub(crate) fn newer_nested_execution(&self, scope: &NestedExecutionScope) -> bool {
        self.newer_nested_executions(scope).next().is_some()
    }

    fn receive_restore_epoch(
        &self,
        scope: &NestedExecutionScope,
        key: SuspensionKey,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
    ) -> Result<u64, LaneError> {
        self.validate_receive_scope(scope)?;
        if self.execution_busy() || self.newer_nested_execution(scope) {
            return Err(LaneError::Busy);
        }
        self.waiting_receive_epoch(scope, key, owner, child)
    }

    /// The exact Receive child is the top Waiting frame of its parent's lane.
    fn waiting_receive_epoch(
        &self,
        scope: &NestedExecutionScope,
        key: SuspensionKey,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
    ) -> Result<u64, LaneError> {
        let lane = self.lane(scope.dispatch().lane())?;
        let frame = lane.suspensions.top()
            .ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        if frame.key != key {
            return Err(LaneError::Suspension(SuspensionError::NotTop));
        }
        if key.kind != SuspensionKind::Receive
            || frame.owner != owner
            || frame.nested_child != Some(NestedChildAdmission {
                kind: SuspensionKind::Receive,
                scope: scope.identity(),
                child,
                restored: false,
            })
        {
            return Err(LaneError::WrongBinding);
        }
        if !matches!(frame.phase, SuspensionPhase::Waiting) {
            return Err(LaneError::InvalidPhase);
        }
        lane.resume_epoch.checked_add(1).ok_or(LaneError::NoCapacity)
    }

    /// Publish only into pre-reserved capacity; rejection returns the original continuation.
    pub fn admit_receive_owned(
        &mut self,
        scope: &NestedExecutionScope,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        let handle = scope.dispatch().lane();
        let check = self
            .validate_receive_scope(scope)
            .and_then(|()| self.validate_dispatch_owner(handle, owner));
        if let Err(error) = check {
            return Err((error, continuation));
        }
        if key.kind != SuspensionKind::Receive {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        if self.slots.iter().any(|slot| {
            slot.lane.as_ref().is_some_and(|lane| {
                lane.suspensions
                    .frames()
                    .iter()
                    .any(|frame| frame.key == key || frame.owner.same_dispatch(owner))
            })
        }) {
            return Err((
                LaneError::Suspension(SuspensionError::DuplicateIdentity),
                continuation,
            ));
        }
        let lane = self.lane_mut(handle).expect("validated receive lane");
        if lane.external_tokens.len() >= lane.external_tokens.capacity()
            || lane.external_tokens.len() >= lane.suspensions.max_depth
        {
            return Err((LaneError::NoCapacity, continuation));
        }
        lane.suspensions
            .admit_owned_with_capacity(key, admission_sequence, owner, continuation, |frames| {
                if frames.len() < frames.capacity() {
                    Ok(())
                } else {
                    Err(SuspensionError::NoCapacity)
                }
            })
            .map_err(|(error, continuation)| (LaneError::Suspension(error), continuation))?;
        lane.suspensions
            .get_mut_internal(key)
            .expect("admitted receive")
            .nested_child = Some(NestedChildAdmission {
            kind: SuspensionKind::Receive,
            scope: scope.identity(),
            child,
            restored: false,
        });
        lane.nested_off_stack = true;
        Ok(())
    }

    /// Replace a completed callback's exact external token with its held Receive child.
    /// The child remains sealed by the ordinary Receive settlement and nested scope checks.
    pub fn transfer_callback_to_receive_owned(
        &mut self,
        scope: &NestedExecutionScope,
        callback_token: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        child: ExternalAdmissionKey,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        if callback_token == 0 {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        if let Err(error) = self.validate_receive_scope(scope) {
            return Err((error, continuation));
        }
        let handle = scope.dispatch().lane();
        if self.lane(handle).expect("validated receive lane")
            .external_tokens.last().copied() != Some(callback_token)
        {
            return Err((LaneError::InvalidPhase, continuation));
        }
        self.admit_receive_owned(scope, key, admission_sequence, owner, child, continuation)?;
        self.lane_mut(handle).expect("admitted receive lane").external_tokens.pop();
        Ok(())
    }

    pub(crate) fn receive_scope_restorable(&self, scope: &NestedExecutionScope) -> bool {
        let Ok(lane) = self.lane(scope.dispatch().lane()) else {
            return false;
        };
        // A checkpointed nested child frame outlives its physical parent scope while the
        // component pump continues. An uncheckpointed child, another route, or a future scope
        // must still fence restoration.
        lane.suspensions.frames().iter().all(|frame| {
            (!matches!(frame.phase, SuspensionPhase::ResumingChildParked { .. }
                | SuspensionPhase::ResumingChildQuarantined { .. })
                && frame.key.kind != SuspensionKind::Receive
                && frame.nested_child.is_none())
                || (matches!(frame.key.kind, SuspensionKind::Receive)
                    && frame.nested_child.is_some_and(|admission| {
                        admission.kind == frame.key.kind
                            && admission.restored
                            && admission.scope.route() == scope.route()
                            && admission.scope.dispatch() == scope.dispatch()
                            && admission.scope.sequence() <= scope.identity().sequence()
                    })
                    && matches!(frame.phase, SuspensionPhase::Resuming { .. }))
        })
    }
}

impl<C, R: Clone, T> ComponentSuspensionLanes<C, R, T> {
    /// The adapter retains its non-copy child permit through physical parent restoration.
    /// This consumes only the frame's Waiting phase, not the child receipt or nested scope.
    pub fn begin_receive_restore(
        &mut self,
        scope: &NestedExecutionScope,
        key: SuspensionKey,
        owner: SuspensionOwner,
        settlement: &ExternalSettlement,
        completion: R,
    ) -> Result<SuspensionResume<R>, LaneError> {
        let epoch = self.receive_restore_epoch(
            scope, key, owner, settlement.admission_key(),
        )?;
        let lane = self.lane_mut(scope.dispatch().lane())?;
        let frame = lane
            .suspensions
            .frames
            .last_mut()
            .expect("receive restore readiness verified the exact top frame");
        frame.phase = SuspensionPhase::Resuming {
            completion: completion.clone(),
            cancelled: false,
        };
        frame
            .nested_child
            .as_mut()
            .expect("validated receive admission")
            .restored = true;
        lane.resume_epoch = epoch;
        Ok(SuspensionResume {
            key,
            completion,
            cancelled: false,
        })
    }
}
