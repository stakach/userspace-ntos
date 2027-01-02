//! Retain native terminal authority after the physical component has returned.

use super::*;

mod shared_completion;
mod shared_continue_repark;
pub use shared_continue_repark::{ContinueReparkOutcome, ContinueReparkPhase, SharedContinueRepark};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminalIdentity {
    dispatch: LaneDispatchIdentity,
    resume_epoch: u64,
    binding: LaneBinding,
    key: SuspensionKey,
    owner: SuspensionOwner,
    external_token: Option<u64>,
}

impl TerminalIdentity {
    pub const fn lane(self) -> LaneHandle {
        self.dispatch.lane()
    }

    pub const fn key(self) -> SuspensionKey {
        self.key
    }

    pub const fn owner(self) -> SuspensionOwner {
        self.owner
    }

    pub const fn external_token(self) -> Option<u64> {
        self.external_token
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalStage {
    Output,
    Context,
    Publication,
    Reply,
    /// Deliver to an executive-local recipient; no hosted context or Reply is involved.
    LocalDelivery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalPhase {
    Ready {
        stage: TerminalStage,
        last_error: Option<u32>,
    },
    Invoking {
        stage: TerminalStage,
        attempt: u64,
    },
    Indeterminate {
        stage: TerminalStage,
        status: u32,
    },
    Acknowledged {
        local_error: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalStageOutcome {
    Acknowledged,
    /// The adapter proves the selected operation performed no effects and may be retried.
    NoEffects(u32),
    /// The operation may have entered. Retain authority without replaying it.
    Indeterminate(u32),
}

/// Exact, single-use evidence for one entered stage. Dropping it never makes replay safe.
///
/// ```compile_fail
/// use nt_component_suspension::TerminalAttempt;
/// fn duplicate(attempt: TerminalAttempt) {
///     let _copy = attempt.clone();
/// }
/// ```
#[derive(Debug)]
pub struct TerminalAttempt {
    identity: TerminalIdentity,
    stage: TerminalStage,
    attempt: u64,
    consumed: bool,
}

impl TerminalAttempt {
    /// Routing metadata only; the coordinator still authenticates the outstanding ticket.
    pub const fn identity(&self) -> TerminalIdentity {
        self.identity
    }

    pub const fn stage(&self) -> TerminalStage {
        self.stage
    }
}

pub struct TerminalView<'a, C, R, T> {
    pub frame: &'a SuspensionFrame<C, R>,
    pub payload: &'a T,
    pub phase: TerminalPhase,
}

pub struct RetiredTerminal<C, R, T> {
    pub suspension: CompletedSuspension<C, R>,
    pub payload: T,
}

/// Restore a terminal's previously reserved external token after local retirement succeeds.
/// Admission checked uniqueness and capacity while the terminal held the lane exclusively.
fn restore_terminal_external_token<C, R, T>(
    lane: &mut Lane<C, R, T>,
    identity: TerminalIdentity,
) {
    if let Some(token) = identity.external_token {
        assert!(lane.external_tokens.len() < lane.external_tokens.capacity());
        debug_assert!(!lane.external_tokens.contains(&token));
        lane.external_tokens.push(token);
    }
}

/// A maintenance checkpoint has no provider completion value. Its native result and original
/// continuation are released only after the ordinary terminal stages acknowledge the Reply.
pub struct RetiredRootMaintenance<C, T> {
    pub key: SuspensionKey,
    pub owner: SuspensionOwner,
    pub continuation: C,
    pub payload: T,
}

/// A nested restore has no provider completion value. The original continuation is released
/// only after a real receive-half terminal and its ordinary Reply stages acknowledge.
pub struct RetiredNestedRestore<C, T> {
    pub key: SuspensionKey,
    pub owner: SuspensionOwner,
    pub continuation: C,
    pub payload: T,
}

pub(super) struct TerminalRecord<T> {
    identity: TerminalIdentity,
    payload: T,
    pub(crate) phase: TerminalPhase,
    next_attempt: u64,
    pending_nested_callback: Option<PendingNestedCallback>,
}

#[derive(Clone, Copy)]
pub(super) struct PendingNestedCallback {
    outer_token: Option<u64>,
    new_token: u64,
}

#[derive(Clone, Copy)]
enum TerminalRetentionMode {
    Provider,
    RootMaintenanceLocal,
    RootMaintenanceShared(peer_registry::PeerRoute),
}

impl<C, R, T> ComponentSuspensionLanes<C, R, T> {
    /// Provider execution and entered terminal mechanisms share the same execution fence.
    pub fn execution_busy(&self) -> bool {
        self.running.is_some() || self.terminal_execution_busy()
    }

    /// Fresh component publication must wait until a returned pump's Reply and shared page
    /// have moved to their next durable owner. Internal parent restoration may still proceed.
    pub fn fresh_dispatch_busy(&self) -> bool {
        self.running.is_some() || self.fresh_dispatch_fenced_after_park()
    }

    /// The part of that fence which parking the running lane does not lift: an entered terminal
    /// mechanism, or a returned pump that still owns the shared page. A nested child runs only
    /// after its parent parks, so this decides whether it can publish (#628).
    pub fn fresh_dispatch_fenced_after_park(&self) -> bool {
        self.terminal_execution_busy() || self.returning_pump_is_unsettled()
    }

    /// A physical lane can park before its returned pump, Reply and shared publication have
    /// been transferred to the next wait or terminal owner. A fresh dispatch cannot borrow
    /// that publication during this interval.
    ///
    /// A kernel job resumed from a provider wait has no such publication: its resume restores
    /// none, and while its provider is parked in its own service Call that retained service
    /// wait owns the Reply. That entered frame is settled, so the job's inline terminal may
    /// dispatch. Every other kernel-owned frame kind keeps the fence.
    fn returning_pump_is_unsettled(&self) -> bool {
        self.slots.iter().any(|slot| slot.lane.as_ref().is_some_and(|lane| {
            let kernel_service_park = lane.phase == LanePhase::Suspended
                && !lane.external_tokens.is_empty();
            lane.suspensions.frames().iter().any(|frame| match frame.phase {
                SuspensionPhase::Resuming { .. } => !(kernel_service_park
                    && frame.key.kind == SuspensionKind::ProviderWait
                    && matches!(frame.owner.caller, SuspensionCaller::Kernel { .. })),
                SuspensionPhase::ResumingChildQuarantined { .. }
                | SuspensionPhase::MaintenanceResuming { .. } => true,
                _ => false,
            })
        }))
    }

    pub(super) fn terminal_execution_busy(&self) -> bool {
        self.invoking_terminal_lanes().next().is_some()
    }

    /// Lanes whose entered terminal mechanism holds the execution fence.
    pub(super) fn invoking_terminal_lanes(&self) -> impl Iterator<Item = LaneHandle> + '_ {
        self.slots.iter().enumerate().filter_map(|(index, slot)| {
            let record = slot.lane.as_ref()?.terminal.as_ref()?;
            matches!(record.phase, TerminalPhase::Invoking { .. }).then_some(LaneHandle {
                index: index as u32,
                generation: slot.generation,
            })
        })
    }

    /// Atomically retain a real terminal from a restored nested parent. The caller's physical
    /// owner still holds the original root Reply. `current_reply` is the authenticated
    /// receive-next Reply bound to this running lane; the nested key retains the original
    /// parent Reply. This pure transition does not synthesize `R` or enter a native effect.
    /// The caller must first validate `nested` against its retained `NestedRestoreFrame`:
    /// the lane cannot recover the historical parent Reply after receive-next adoption.
    /// Every refusal returns both owned values unchanged.
    pub fn retain_nested_restored_terminal_owned(
        &mut self,
        nested: NestedRestoreKey,
        current_reply: u64,
        outer_callback_token: Option<u64>,
        admission_sequence: u64,
        continuation: C,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, C, T)> {
        self.retain_nested_restored_terminal_with_callback_owned(
            nested, current_reply, outer_callback_token, None, admission_sequence,
            continuation, payload,
        )
    }

    /// Retain a newly published callback above the optional still-running outer callback.
    /// The new token becomes live in the lane only after all native terminal stages acknowledge.
    /// The caller must validate the immutable `nested` key against its retained frame before
    /// offering `current_reply`, which is checked against the running lane binding here.
    pub fn retain_nested_restored_callback_terminal_owned(
        &mut self,
        nested: NestedRestoreKey,
        current_reply: u64,
        outer_callback_token: Option<u64>,
        new_callback_token: u64,
        admission_sequence: u64,
        continuation: C,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, C, T)> {
        self.retain_nested_restored_terminal_with_callback_owned(
            nested, current_reply, outer_callback_token, Some(new_callback_token), admission_sequence,
            continuation, payload,
        )
    }

    /// Retain the terminal of a call whose user callback has already returned (#1295). The
    /// returned callback's token must be the top one and is given up here, so that the lane
    /// passes from that callback to this terminal without an idle window. An enclosing
    /// callback's token below it stays live, and `new_callback_token` is published above it.
    /// Every refusal keeps the returned token and gives both owned values back.
    pub fn retain_nested_restored_callback_return_owned(
        &mut self,
        nested: NestedRestoreKey,
        current_reply: u64,
        returned_token: u64,
        new_callback_token: Option<u64>,
        admission_sequence: u64,
        continuation: C,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, C, T)> {
        let handle = nested.scope().dispatch().lane();
        if returned_token == 0 || new_callback_token == Some(returned_token) {
            return Err((LaneError::InvalidIdentity, continuation, payload));
        }
        let taken = self.validate_running(handle, current_reply).and_then(|()| {
            let tokens = &mut self.lane_mut(handle)?.external_tokens;
            if tokens.last().copied() != Some(returned_token) {
                return Err(LaneError::InvalidPhase);
            }
            tokens.pop();
            Ok(tokens.last().copied())
        });
        let enclosing = match taken {
            Ok(enclosing) => enclosing,
            Err(error) => return Err((error, continuation, payload)),
        };
        let retained = self.retain_nested_restored_terminal_with_callback_owned(
            nested, current_reply, enclosing, new_callback_token, admission_sequence,
            continuation, payload,
        );
        if retained.is_err() {
            // The refusal changed nothing, so the token goes back into the space it left.
            self.lane_mut(handle).expect("validated running lane").external_tokens
                .push(returned_token);
        }
        retained
    }

    /// Admit a completed ordinary GUI receive half directly to the existing terminal stages.
    /// The caller retains its root Reply until terminal retirement acknowledges the transfer.
    /// Inside a user callback, `outer_callback_token` names that callback's exact live token;
    /// the terminal returns through it and leaves it live.
    pub fn retain_gui_copyout_terminal_owned(
        &mut self,
        route: peer_registry::PeerRoute,
        dispatch: LaneDispatchIdentity,
        reply: u64,
        owner: SuspensionOwner,
        generation: u64,
        outer_callback_token: Option<u64>,
        admission_sequence: u64,
        continuation: C,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, C, T)> {
        self.retain_external_terminal_with_callback_owned(
            route, dispatch, reply, owner, SuspensionKey::gui_copyout(generation),
            outer_callback_token, None, admission_sequence, continuation, payload,
        )
    }

    /// Transfer one captured GUI callback above the already running ordinary dispatch, and
    /// above its exact outer callback when that dispatch itself runs inside one.
    pub fn retain_gui_copyout_callback_terminal_owned(
        &mut self,
        route: peer_registry::PeerRoute,
        dispatch: LaneDispatchIdentity,
        reply: u64,
        owner: SuspensionOwner,
        generation: u64,
        outer_callback_token: Option<u64>,
        callback_token: u64,
        admission_sequence: u64,
        continuation: C,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, C, T)> {
        if callback_token == 0 {
            return Err((LaneError::InvalidIdentity, continuation, payload));
        }
        self.retain_external_terminal_with_callback_owned(
            route, dispatch, reply, owner, SuspensionKey::gui_copyout(generation),
            outer_callback_token, Some(callback_token), admission_sequence, continuation, payload,
        )
    }

    fn retain_nested_restored_terminal_with_callback_owned(
        &mut self,
        nested: NestedRestoreKey,
        current_reply: u64,
        outer_callback_token: Option<u64>,
        new_callback_token: Option<u64>,
        admission_sequence: u64,
        continuation: C,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, C, T)> {
        let scope = nested.scope();
        let route = scope.route();
        let dispatch = scope.dispatch();
        self.retain_external_terminal_with_callback_owned(
            route, dispatch, current_reply, nested.owner(),
            SuspensionKey::nested_restore(scope.sequence()), outer_callback_token,
            new_callback_token, admission_sequence, continuation, payload,
        )
    }

    fn retain_external_terminal_with_callback_owned(
        &mut self,
        route: peer_registry::PeerRoute,
        dispatch: LaneDispatchIdentity,
        reply: u64,
        owner: SuspensionOwner,
        key: SuspensionKey,
        outer_callback_token: Option<u64>,
        new_callback_token: Option<u64>,
        admission_sequence: u64,
        continuation: C,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, C, T)> {
        let handle = dispatch.lane();
        let preflight = (|| -> Result<(u64, LaneBinding), LaneError> {
            if admission_sequence == 0 || !owner.is_valid() || !key.is_valid()
                || route.identity().lane != handle || dispatch.lane() != handle
            {
                return Err(LaneError::InvalidIdentity);
            }
            self.validate_running(handle, reply)?;
            self.validate_dispatch_owner(handle, owner)?;
            let lane = self.lane(handle)?;
            if lane.dispatch != Some(dispatch) || lane.shared_peer != Some(route)
                || lane.binding.executor_id != route.identity().executor
                || lane.binding.receive_endpoint != route.endpoint()
            {
                return Err(LaneError::InvalidIdentity);
            }
            if lane.terminal.is_some() || !lane.suspensions.is_empty()
                || match outer_callback_token {
                    Some(token) => token == 0 || lane.external_tokens.last().copied() != Some(token),
                    None => !lane.external_tokens.is_empty(),
                }
            {
                return Err(LaneError::InvalidPhase);
            }
            if let Some(token) = new_callback_token {
                if token == 0 || lane.external_tokens.contains(&token) {
                    return Err(LaneError::InvalidIdentity);
                }
                if lane.external_tokens.len() >= self.max_depth_per_lane {
                    return Err(LaneError::Suspension(SuspensionError::Overflow));
                }
            }
            if lane.suspensions.frames.len() >= lane.suspensions.max_depth {
                return Err(LaneError::Suspension(SuspensionError::Overflow));
            }
            if self.slots.iter().any(|slot| slot.lane.as_ref().is_some_and(|other| {
                other.suspensions.frames.iter().any(|frame| {
                    frame.key == key || frame.owner == owner
                })
            })) {
                return Err(LaneError::Suspension(SuspensionError::DuplicateIdentity));
            }
            let next_epoch = lane.resume_epoch.checked_add(1).ok_or(LaneError::NoCapacity)?;
            let binding = lane.binding;
            self.lane_mut(handle)?.suspensions.frames.try_reserve(1)
                .map_err(|_| LaneError::NoCapacity)?;
            if new_callback_token.is_some() {
                self.lane_mut(handle)?.external_tokens.try_reserve(1)
                    .map_err(|_| LaneError::NoCapacity)?;
            }
            Ok((next_epoch, binding))
        })();
        let (next_epoch, binding) = match preflight {
            Ok(value) => value,
            Err(error) => return Err((error, continuation, payload)),
        };
        let lane = self.lane_mut(handle).expect("validated nested terminal lane");
        lane.suspensions.frames.push(SuspensionFrame {
            key, admission_sequence, owner, phase: SuspensionPhase::NestedTerminal,
            continuation, nested_child: None,
        });
        let identity = TerminalIdentity {
            dispatch, resume_epoch: next_epoch, binding, key, owner,
            external_token: new_callback_token.or(outer_callback_token),
        };
        lane.terminal = Some(TerminalRecord {
            identity, payload,
            phase: TerminalPhase::Ready { stage: TerminalStage::Output, last_error: None },
            next_attempt: 1,
            pending_nested_callback: new_callback_token.map(|new_token| PendingNestedCallback {
                outer_token: outer_callback_token, new_token,
            }),
        });
        lane.resume_epoch = next_epoch;
        lane.phase = LanePhase::Terminal;
        self.running = None;
        Ok(identity)
    }

    /// Publish the returned result without releasing its original suspension or native authority.
    /// The resume epoch was reserved before the provider ran; this transition cannot allocate.
    /// Rejection returns the owned payload without changing the source suspension.
    pub fn retain_terminal_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, T)> {
        self.retain_running(handle, reply_object, key, owner, None, TerminalStage::Output,
            TerminalRetentionMode::Provider, payload)
    }

    /// Retain a returned result whose sole mechanism is delivery to a local recipient.
    /// Its exact ticket must be acknowledged before the original frame can be retired.
    pub fn retain_local_terminal_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, T)> {
        self.retain_running(handle, reply_object, key, owner, None, TerminalStage::LocalDelivery,
            TerminalRetentionMode::Provider, payload)
    }

    /// Retain a callback transfer without releasing its original native reply or suspension.
    /// begin_resume reserved the token capacity before entering the provider.
    pub fn retain_external_terminal_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
        token: u64,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, T)> {
        if token == 0 {
            return Err((LaneError::InvalidIdentity, payload));
        }
        self.retain_running(handle, reply_object, key, owner, Some(token), TerminalStage::Output,
            TerminalRetentionMode::Provider, payload)
    }

    /// Retain a normally returned root-maintenance continuation under the original dispatch.
    /// The checkpoint does not manufacture a provider completion or release the native Reply.
    pub fn retain_root_maintenance_terminal_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        key: SuspensionKey,
        owner: SuspensionOwner,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, T)> {
        if key.kind != SuspensionKind::RootMaintenance
            || dispatch.lane() != handle
            || !self.is_dispatch_identity_active(dispatch)
        {
            return Err((LaneError::InvalidIdentity, payload));
        }
        self.retain_running(handle, reply_object, key, owner, None, TerminalStage::Output,
            TerminalRetentionMode::RootMaintenanceLocal, payload)
    }

    /// A shared peer keeps its physical dispatch after the user's Reply is acknowledged.
    /// The exact route and dispatch are required before retaining the terminal payload.
    pub fn retain_shared_root_maintenance_terminal_running(
        &mut self,
        route: peer_registry::PeerRoute,
        dispatch: LaneDispatchIdentity,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, T)> {
        if key.kind != SuspensionKind::RootMaintenance
            || dispatch.lane() != handle
            || !self.is_dispatch_identity_active(dispatch)
        {
            return Err((LaneError::InvalidIdentity, payload));
        }
        self.retain_running(handle, reply_object, key, owner, None, TerminalStage::Output,
            TerminalRetentionMode::RootMaintenanceShared(route), payload)
    }

    /// A maintenance receive half may yield a genuine user callback. Keep its external token
    /// under the same typed maintenance terminal until callback restart is acknowledged.
    pub fn retain_shared_root_maintenance_external_terminal_running(
        &mut self,
        route: peer_registry::PeerRoute,
        dispatch: LaneDispatchIdentity,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
        token: u64,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, T)> {
        if token == 0 || key.kind != SuspensionKind::RootMaintenance
            || dispatch.lane() != handle || !self.is_dispatch_identity_active(dispatch)
        {
            return Err((LaneError::InvalidIdentity, payload));
        }
        self.retain_running(handle, reply_object, key, owner, Some(token), TerminalStage::Output,
            TerminalRetentionMode::RootMaintenanceShared(route), payload)
    }

    fn retain_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
        external_token: Option<u64>,
        first_stage: TerminalStage,
        mode: TerminalRetentionMode,
        payload: T,
    ) -> Result<TerminalIdentity, (LaneError, T)> {
        let identity = match self.validate_terminal_retention(handle, reply_object, key, owner, external_token, mode) {
            Ok(identity) => identity,
            Err(error) => return Err((error, payload)),
        };
        let lane = self.lane_mut(handle).unwrap();
        lane.terminal = Some(TerminalRecord {
            identity,
            payload,
            phase: TerminalPhase::Ready {
                stage: first_stage,
                last_error: None,
            },
            next_attempt: 1,
            pending_nested_callback: None,
        });
        lane.phase = LanePhase::Terminal;
        self.running = None;
        Ok(identity)
    }

    fn validate_terminal_retention(
        &self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
        external_token: Option<u64>,
        mode: TerminalRetentionMode,
    ) -> Result<TerminalIdentity, LaneError> {
        self.validate_running(handle, reply_object)?;
        let max_depth = self.max_depth_per_lane;
        let lane = self.lane(handle)?;
        let frame = lane
            .suspensions
            .top()
            .ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        if frame.key != key {
            return Err(LaneError::Suspension(SuspensionError::NotTop));
        }
        if frame.owner != owner {
            return Err(LaneError::Suspension(SuspensionError::InvalidIdentity));
        }
        if lane.terminal.is_some()
            || lane.resume_epoch == 0
            || frame.nested_child.is_some_and(|admission| !admission.restored)
            || if !matches!(mode, TerminalRetentionMode::Provider) {
                key.kind != SuspensionKind::RootMaintenance
                    || !matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. })
                    || lane.suspensions.len() != 1
                    || !lane.external_tokens.is_empty()
                    || match mode {
                        TerminalRetentionMode::RootMaintenanceLocal => lane.shared_peer.is_some(),
                        TerminalRetentionMode::RootMaintenanceShared(route) => {
                            lane.shared_peer != Some(route)
                                || route.identity().lane != handle
                                || lane.binding.executor_id != route.identity().executor
                                || lane.binding.receive_endpoint != route.endpoint()
                        }
                        TerminalRetentionMode::Provider => false,
                    }
            } else {
                !matches!(frame.phase, SuspensionPhase::Resuming { .. })
            }
        {
            return Err(LaneError::InvalidPhase);
        }
        if let Some(token) = external_token {
            if lane.external_tokens.contains(&token) {
                return Err(LaneError::InvalidIdentity);
            }
            if lane.external_tokens.len() >= max_depth {
                return Err(LaneError::Suspension(SuspensionError::Overflow));
            }
            if lane.external_tokens.len() >= lane.external_tokens.capacity() {
                return Err(LaneError::NoCapacity);
            }
        }
        Ok(TerminalIdentity {
            dispatch: lane.dispatch.ok_or(LaneError::InvalidPhase)?,
            resume_epoch: lane.resume_epoch,
            binding: lane.binding,
            key,
            owner,
            external_token,
        })
    }

    pub fn terminal(
        &self,
        identity: TerminalIdentity,
        reply_object: u64,
    ) -> Result<TerminalView<'_, C, R, T>, LaneError> {
        let record = self.terminal_record(identity, reply_object)?;
        let frame = self
            .lane(identity.lane())?
            .suspensions
            .top()
            .ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        Ok(TerminalView {
            frame,
            payload: &record.payload,
            phase: record.phase,
        })
    }

    pub fn terminal_identities(&self) -> impl Iterator<Item = TerminalIdentity> + '_ {
        self.slots.iter().filter_map(|slot| {
            slot.lane
                .as_ref()?
                .terminal
                .as_ref()
                .map(|record| record.identity)
        })
    }

    /// Oldest actionable terminal result. An acknowledged result is eligible only for local
    /// retirement; in-flight and uncertain mechanisms are never selected for replay.
    pub fn next_terminal(&self) -> Option<TerminalIdentity> {
        self.next_terminal_if(|_, _| true)
    }

    /// Skip ineligible terminal results without changing their ownership or stage. Selection is
    /// ordered by admission sequence and lane index, allowing a bounded drain to advance past a
    /// failed local retirement while retaining it for a later local-only retry.
    pub fn next_terminal_if(
        &self,
        mut predicate: impl FnMut(TerminalIdentity, &TerminalView<'_, C, R, T>) -> bool,
    ) -> Option<TerminalIdentity> {
        if self.execution_busy() {
            return None;
        }
        self.slots
            .iter()
            .filter_map(|slot| {
                let lane = slot.lane.as_ref()?;
                let record = lane.terminal.as_ref()?;
                if !matches!(
                    record.phase,
                    TerminalPhase::Ready { .. } | TerminalPhase::Acknowledged { .. }
                ) {
                    return None;
                }
                let frame = lane.suspensions.top()?;
                let view = TerminalView {
                    frame,
                    payload: &record.payload,
                    phase: record.phase,
                };
                if !predicate(record.identity, &view) {
                    return None;
                }
                Some((
                    (frame.admission_sequence, record.identity.lane().index),
                    record.identity,
                ))
            })
            .min_by_key(|(sequence, _)| *sequence)
            .map(|(_, identity)| identity)
    }

    pub fn has_terminal_in_scope(&self, scope: SuspensionScope) -> bool {
        scope.is_valid()
            && self.slots.iter().any(|slot| {
                slot.lane.as_ref().is_some_and(|lane| {
                    lane.terminal.is_some() && lane.suspensions.contains_scope(scope)
                })
            })
    }

    pub fn begin_terminal_stage(
        &mut self,
        identity: TerminalIdentity,
        reply_object: u64,
        expected: TerminalStage,
    ) -> Result<TerminalAttempt, LaneError> {
        if self.execution_busy() {
            return Err(LaneError::Busy);
        }
        self.terminal_record(identity, reply_object)?;
        let record = self.lane_mut(identity.lane())?.terminal.as_mut().unwrap();
        if !matches!(record.phase, TerminalPhase::Ready { stage, .. } if stage == expected) {
            return Err(LaneError::InvalidPhase);
        }
        let attempt = record.next_attempt;
        record.next_attempt = attempt.checked_add(1).ok_or(LaneError::NoCapacity)?;
        record.phase = TerminalPhase::Invoking {
            stage: expected,
            attempt,
        };
        Ok(TerminalAttempt {
            identity,
            stage: expected,
            attempt,
            consumed: false,
        })
    }

    pub fn record_terminal_stage(
        &mut self,
        attempt: &mut TerminalAttempt,
        reply_object: u64,
        outcome: TerminalStageOutcome,
    ) -> Result<(), LaneError> {
        self.validate_terminal_attempt(attempt, reply_object)?;
        let record = self
            .lane_mut(attempt.identity.lane())?
            .terminal
            .as_mut()
            .unwrap();
        record.phase = next_phase(attempt.stage, outcome);
        attempt.consumed = true;
        Ok(())
    }

    /// Access the retained payload only under the exact outstanding stage attempt. The closure
    /// must perform local work only; release this borrow before invoking an external mechanism.
    /// Taking an owned payload out does not change Invoking or authorize stage replay.
    pub fn with_terminal_payload<O>(
        &mut self,
        attempt: &TerminalAttempt,
        reply_object: u64,
        access: impl FnOnce(&mut T) -> O,
    ) -> Result<O, LaneError> {
        self.validate_terminal_attempt(attempt, reply_object)?;
        let record = self.lane_mut(attempt.identity.lane())?.terminal.as_mut().unwrap();
        Ok(access(&mut record.payload))
    }

    /// Atomically acknowledge output processing and retain its final native status/payload.
    /// Copyout failure can be a completed output stage; it must not replay on a later Reply error.
    pub fn record_terminal_stage_with_payload(
        &mut self,
        attempt: &mut TerminalAttempt,
        reply_object: u64,
        payload: T,
    ) -> Result<(), LaneError> {
        self.validate_terminal_attempt(attempt, reply_object)?;
        if attempt.stage != TerminalStage::Output {
            return Err(LaneError::InvalidPhase);
        }
        let record = self
            .lane_mut(attempt.identity.lane())?
            .terminal
            .as_mut()
            .unwrap();
        record.payload = payload;
        record.phase = next_phase(attempt.stage, TerminalStageOutcome::Acknowledged);
        attempt.consumed = true;
        Ok(())
    }

    fn terminal_record(
        &self,
        identity: TerminalIdentity,
        reply_object: u64,
    ) -> Result<&TerminalRecord<T>, LaneError> {
        self.validate(identity.lane(), reply_object)?;
        let lane = self.lane(identity.lane())?;
        if lane.binding != identity.binding {
            return Err(LaneError::WrongBinding);
        }
        let record = lane.terminal.as_ref().ok_or(LaneError::InvalidPhase)?;
        if record.identity != identity {
            return Err(LaneError::InvalidIdentity);
        }
        let frame = lane.suspensions.top().ok_or(LaneError::InvalidPhase)?;
        if lane.phase != LanePhase::Terminal
            || lane.dispatch != Some(identity.dispatch)
            || frame.key != identity.key
            || frame.owner != identity.owner
            || !matches!(frame.phase, SuspensionPhase::Resuming { .. }
                | SuspensionPhase::MaintenanceResuming { .. }
                | SuspensionPhase::NestedTerminal)
        {
            return Err(LaneError::InvalidPhase);
        }
        Ok(record)
    }

    fn validate_terminal_attempt(
        &self,
        attempt: &TerminalAttempt,
        reply_object: u64,
    ) -> Result<(), LaneError> {
        let record = self.terminal_record(attempt.identity, reply_object)?;
        if attempt.consumed
            || record.phase
                != (TerminalPhase::Invoking {
                    stage: attempt.stage,
                    attempt: attempt.attempt,
                })
        {
            return Err(LaneError::InvalidPhase);
        }
        Ok(())
    }

    /// Retire a maintenance checkpoint only after every terminal mechanism has acknowledged.
    /// A failed local retirement keeps the exact Reply, dispatch, continuation, and payload.
    pub fn finish_root_maintenance_terminal(
        &mut self,
        identity: TerminalIdentity,
        reply_object: u64,
        local_retirement: Result<(), u32>,
    ) -> Result<Option<RetiredRootMaintenance<C, T>>, LaneError> {
        // A shared peer still owns the physical dispatch after semantic Reply retirement.
        // Its typed shared transition must retain the dispatch epoch for ingress completion.
        if self.lane(identity.lane())?.shared_peer.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        self.finish_root_maintenance_terminal_with_execution(
            identity, reply_object, local_retirement, false,
        )
    }

    fn finish_root_maintenance_terminal_with_execution(
        &mut self,
        identity: TerminalIdentity,
        reply_object: u64,
        local_retirement: Result<(), u32>,
        preserve_execution: bool,
    ) -> Result<Option<RetiredRootMaintenance<C, T>>, LaneError> {
        let record = self.terminal_record(identity, reply_object)?;
        if identity.key.kind != SuspensionKind::RootMaintenance
            || !matches!(record.phase, TerminalPhase::Acknowledged { .. })
            || !self.lane(identity.lane())?.suspensions.top()
                .is_some_and(|frame| matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. }))
            || (!preserve_execution && record.identity.external_token.is_some())
        {
            return Err(LaneError::InvalidPhase);
        }
        let lane = self.lane_mut(identity.lane())?;
        if let Err(status) = local_retirement {
            lane.terminal.as_mut().unwrap().phase = TerminalPhase::Acknowledged {
                local_error: Some(status),
            };
            return Ok(None);
        }
        let continuation = lane.suspensions
            .retire_root_maintenance(identity.key, identity.owner)
            .map_err(LaneError::Suspension)?;
        let record = lane.terminal.take().unwrap();
        restore_terminal_external_token(lane, record.identity);
        lane.phase = if preserve_execution { LanePhase::Running } else { LanePhase::Idle };
        if !preserve_execution { lane.dispatch = None; }
        if preserve_execution { self.running = Some(identity.lane()); }
        Ok(Some(RetiredRootMaintenance {
            key: identity.key,
            owner: identity.owner,
            continuation,
            payload: record.payload,
        }))
    }
}

impl<C, R: Clone, T> ComponentSuspensionLanes<C, R, T> {
    /// Retire only after every mechanism ACK and exact local native-authority bookkeeping.
    /// A local failure retains the acknowledged result and permits only another local attempt.
    pub fn finish_terminal(
        &mut self,
        identity: TerminalIdentity,
        reply_object: u64,
        local_retirement: Result<(), u32>,
    ) -> Result<Option<RetiredTerminal<C, R, T>>, LaneError> {
        // An admitted shared Call still owns the physical dispatch after semantic delivery.
        // Only finish_shared_terminal may transfer its authority back to ingress completion.
        let lane = self.lane(identity.lane())?;
        if lane.shared_peer.is_some() && lane.dispatch.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        self.finish_terminal_with_execution(identity, reply_object, local_retirement, false)
    }

    fn finish_terminal_with_execution(
        &mut self,
        identity: TerminalIdentity,
        reply_object: u64,
        local_retirement: Result<(), u32>,
        preserve_execution: bool,
    ) -> Result<Option<RetiredTerminal<C, R, T>>, LaneError> {
        let record = self.terminal_record(identity, reply_object)?;
        if !matches!(record.phase, TerminalPhase::Acknowledged { .. }) {
            return Err(LaneError::InvalidPhase);
        }
        let lane = self.lane_mut(identity.lane())?;
        if let Err(status) = local_retirement {
            lane.terminal.as_mut().unwrap().phase = TerminalPhase::Acknowledged {
                local_error: Some(status),
            };
            return Ok(None);
        }
        let suspension = lane
            .suspensions
            .complete_dispatch(identity.key, identity.owner)
            .map_err(LaneError::Suspension)?;
        let record = lane.terminal.take().unwrap();
        restore_terminal_external_token(lane, record.identity);
        lane.phase = if preserve_execution {
            LanePhase::Running
        } else if lane.suspensions.is_empty() && lane.external_tokens.is_empty() {
            LanePhase::Idle
        } else {
            LanePhase::Suspended
        };
        if lane.phase == LanePhase::Idle {
            lane.dispatch = None;
        }
        if preserve_execution {
            self.running = Some(identity.lane());
        }
        Ok(Some(RetiredTerminal {
            suspension,
            payload: record.payload,
        }))
    }
}

fn next_phase(stage: TerminalStage, outcome: TerminalStageOutcome) -> TerminalPhase {
    match outcome {
        TerminalStageOutcome::Acknowledged => match stage {
            TerminalStage::LocalDelivery => TerminalPhase::Acknowledged { local_error: None },
            TerminalStage::Output => TerminalPhase::Ready {
                stage: TerminalStage::Context,
                last_error: None,
            },
            TerminalStage::Context => TerminalPhase::Ready {
                stage: TerminalStage::Publication,
                last_error: None,
            },
            TerminalStage::Publication => TerminalPhase::Ready {
                stage: TerminalStage::Reply,
                last_error: None,
            },
            TerminalStage::Reply => TerminalPhase::Acknowledged { local_error: None },
        },
        TerminalStageOutcome::NoEffects(status) => TerminalPhase::Ready {
            stage,
            last_error: Some(status),
        },
        TerminalStageOutcome::Indeterminate(status) => {
            TerminalPhase::Indeterminate { stage, status }
        }
    }
}

#[cfg(test)]
mod tests;
