//! Cross-kind ownership for a component's retained synchronous Calls.
//!
//! A component may have multiple physical execution lanes. Readiness is independent across lanes,
//! but only the top physical frame of one lane may resume. A resumed dispatch that blocks again can
//! rearm under another typed key while keeping its one native continuation.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_DISPATCH_EPOCH: AtomicU64 = AtomicU64::new(1);

mod terminal;
mod external_stop;
mod external_ingress;
pub use external_ingress::{
    ExternalAdmissionKey, ExternalIngress, ExternalIngressError, ExternalRestartObservation,
    ExternalSettlement, ExternalSettlementOutcome,
};
mod external_selection;
mod pending_lane_selection;
pub use pending_lane_selection::{next_ready_pending_lane, PendingLaneReadiness};
pub use external_selection::{
    oldest_external_ingress, oldest_receive_external_ingress,
    oldest_receive_external_ingress_matching, ExternalReceiveState,
};
mod ingress;
mod inline_irq_checkpoint;
mod nested_pre_entry_checkpoint;
mod nested_file_work_path;
mod parked_receive;
mod turn_mailbox;
pub use turn_mailbox::{TurnMailbox, TurnMailboxError, TurnMailboxPhase};
pub use parked_receive::{
    arrival_owner, executive_remainder, ArrivalOwner, ExecutiveEventSeen, ParkedArrivalKind,
};
pub use nested_file_work_path::{nested_file_work_path, NestedFileWorkPath};
pub use nested_pre_entry_checkpoint::{
    NestedPreEntryCheckpoint, NestedPreEntryChildReceipt, NestedPreEntryError,
    NestedPreEntryPhase, NestedPreEntryRestoreEffect,
    NestedPreEntryParentParkReceipt, NestedPreEntryParentRestoreReceipt,
};
pub use inline_irq_checkpoint::{
    InlineIrqCheckpoint, InlineIrqCheckpointError, InlineIrqCheckpointMismatch,
    InlineIrqCheckpointObservation,
};
pub mod badge;
pub mod source_registry;
mod message;
mod service_wait;
mod primary_wait;
mod primary_child_work;
mod nested_child_receive;
mod no_entry_admission_wait;
pub use no_entry_admission_wait::{
    NoEntryAdmissionOutcome, NoEntryAdmissionSource, NoEntryAdmissionWait,
};
mod nested_child_redrive;
mod nested_receive_classification;
pub use nested_receive_classification::{
    classify_nested_receive_yield, NestedReceiveDisposition, NestedReceiveYields,
};
pub use nested_child_redrive::{
    combine_nested_child_redrives, fold_nested_child_redrive, nested_child_redrive,
    nested_child_redrive_for_owned_effect_rows, nested_child_redrive_for_owned_publication_rows,
    nested_rows_pass, AdmissionCounts, NestedChildDecision, NestedChildRedrive,
    NestedOwnedCompletion, NestedOwnedEffectPhase, NestedOwnedEffectRow,
    NestedOwnedPublicationPhase, NestedOwnedPublicationRow, NestedPublicationObservation,
    NestedRetainedReplyPhase, NestedRowAttempt,
};
pub use primary_wait::{primary_dispatch_parked, primary_dispatch_suspended_with_wait};
pub use primary_child_work::{
    primary_child_work_divertible, transient_nested_primary_worker,
    NestedWorkerRefusal,
    IndependentDispatchWorker, PrimaryChildWorkObservation, RetainedChildWorkParent,
    TransientNestedParent, TransientNestedPrimary,
};
pub use nested_child_receive::{
    nested_child_receive_disposition, nested_child_receive_refusal_bits,
    nested_child_scheduler_turn, NestedChildSchedulerPhase, NestedChildSchedulerTurn,
    NestedChildReceiveDisposition, NestedChildReceiveFlags, NestedChildReceiveObservation,
};
mod resume_refusal;
pub use resume_refusal::RefusedClientDelivery;
pub use service_wait::{retire_finished_rows, ServiceWaitOccupancy, ServiceWaitTokenIssuer};
mod receive_probe;
pub mod peer_registry;
mod lane_peer;
mod peer_installation;
pub use peer_installation::{AutonomousStartError, PeerAdmissionFence, PeerCapabilityDestination, PeerSpaceBinding, PeerInstallation, PeerInstallationError, PeerInstallationPhase, PeerStartupError, PeerRetirementEffect, PeerRetirementError, PeerRetirementPhase, StoppedAutonomousTransport};
mod retained_ingress;
mod retained_dispatch;
mod retained_child_dispatch;
mod root_child_retirement;
pub use root_child_retirement::{RootChildRetirementError, RootChildRetirementWatches};
mod hosted_work_queue_claim;
pub use hosted_work_queue_claim::{HostedWorkQueueClaim, HostedWorkQueueClaimError};
mod hosted_work_queue_claims;
pub use hosted_work_queue_claims::{
    HostedWorkQueueClaims, HostedWorkQueueClaimsError, HostedWorkQueueWorker,
};
mod queued_callback_continuation;
pub use queued_callback_continuation::{
    queued_callback_lane_admission, queued_callback_row_fenced,
    queued_callback_row_waits_on_quarantined, queued_callback_rows_unsettled,
    queued_callback_service_epoch_advances,
    take_queued_callback_notification_credit,
    oldest_due_owned_wait,
    select_queued_callback_row, QueuedCallbackContinuation, QueuedCallbackLaneAdmission,
    QueuedCallbackOccupancy,
};
mod hosted_work_queue_admission;
pub use hosted_work_queue_admission::{
    HostedWorkQueueAdmission, HostedWorkQueueAdmissionError, HostedWorkQueueCursors,
    HostedWorkQueuePending,
    HostedWorkQueueReady,
    HostedWorkQueueReservation,
};
pub use retained_child_dispatch::{
    RetainedChildDispatch, RetainedChildDispatchError, RetainedChildDispatchPhase,
};
mod retained_work;
mod reserved_receive;
mod ingress_receiver;
pub use ingress_receiver::{NestedExecutionError, NestedExecutionIdentity, NestedExecutionScope,
    NestedRestoreCensus};
pub use ingress_receiver::{CancelledStoppedCall, StoppedRouteError};
mod reply_pool;
mod root_reply_replacement;
mod ingress_resources;
pub use ingress_resources::{IngressResources, IngressResourceKind, IngressResourcePhase, IngressResourceRecord, IngressResourceError};
pub use reply_pool::{AdmissionRefusal, IngressReplyPool, ReplyAdmissionError, ReplyPoolError};
pub use root_reply_replacement::{
    RootReplyIdentity, RootReplyReplacementError, RootReplyReplacementLease,
    RootReplySpareLease,
    RootReplyRetypeOutcome,
    RootReplySlotState, RootReplySlotTable,
};
pub use ingress_receiver::{BootstrapAdoptionError, CanonicalCompletionError, IngressReceiver, InterimAdoptionError, InterimCallSelection, StartupFaultError, StartupReadyError, StoredCompletionError, StoredReplyError};
pub use reserved_receive::{ReservedIngressReceive, ReservedReceiveError, ReservedReceivePhase};
mod startup;
pub use startup::StartupError;
pub use startup::StartupStopError;
pub use startup::StartupDetachError;
pub use startup::StartupDeleteError;
pub use retained_work::{RetainedReplyKind, RetainedReplyOwner, RetainedWork, RetainedWorkCheckout, RetainedWorkError, RetainedWorkFinishError, RetainedWorkReservation};
pub use retained_dispatch::{RetainedDispatch, RetainedDispatchError};
pub use retained_ingress::{RetainedIngress, RetainedIngressError};
pub use lane_peer::PeerLaneError;
pub use receive_probe::{
    classify_received_call, require_free_reply, ReceiveProbeError, ReplyBindingObservation,
};
pub use message::{preserving_message_buffer, IpcBufferSnapshot, ReceivedMessage, IPC_BUFFER_WORDS};
pub use ingress::{
    IngressExecutionOwner,
    ComponentIngress, IngressError, IngressObservation, IngressReceiveAttempt, IngressReplyAttempt,
    IngressReplyObservation, IngressReceiveDisposition,
};
mod resume_pass;
mod receive_suspension;
pub use receive_suspension::ReceiveRestoreFenceSnapshot;
mod root_maintenance;
pub use root_maintenance::RootMaintenanceNestedResult;
mod nested_restore_frame;
pub use nested_restore_frame::{
    NestedRestoreFrame, NestedRestoreFrameError, NestedRestoreKey, NestedRestorePhase,
    NestedRestoreTransferRefusal,
};
mod nested_restore_result;
pub use nested_restore_result::{
    NestedRestoreResult, NestedRestoreResultError, NestedRestoreResultKey,
    NestedRestoreResultPhase,
};
mod nested_restore_chain;
pub use nested_restore_chain::NestedRestoreChain;
mod root_restore_queue;
pub use root_restore_queue::{drain_root_restores, QueuedRestoreState, RootRestoreDrain};
mod scheduler_yield_restore;
pub use scheduler_yield_restore::{RestoreRetry, SchedulerServiceEnd, SchedulerYieldStep};
mod deferred_reply;
pub use deferred_reply::{DeferralCapacity, DeferredReplies};
mod parked_dispatch;
pub use parked_dispatch::{
    kept_dispatch_turn, may_yield_at_root, parked_dispatch_receive, settle_unfinished,
    settle_unfinished_with_root_retry, KeptDispatchTurn,
    ParkedDispatch, ParkedDispatchReceive, UnfinishedSettle,
};
mod root_pump_wait;
mod service_loop_hold;
pub use service_loop_hold::{ServiceLoopHold, ServiceLoopHolds};
pub use root_pump_wait::{await_root_pump, await_root_pump_refusable, RootPass, RootPumpWait};
mod kept_tail_chain;
pub use kept_tail_chain::{run_tails, ChainEnd, TailRun};
mod service_continuation;
pub use service_continuation::{
    drive_one, drive_tail_one, gate_terminal_reply, Completion, PumpProgress, RegistrationRefusal,
    RegistrationRefused, ServiceContinuations, ServiceReservation, SettledParent,
    TailCompletion,
};
pub use resume_pass::ResumePass;
mod resume_wake;
pub use resume_wake::{ResumeDemand, ResumeWake, ResumeWakeError, ResumeWakePass};
mod executor_table;
pub use executor_table::{
    ExactPassiveReceiveProof, ExecutorError, ExecutorFaultBinding, ExecutorFaultReport,
    ExecutorHandle, ExecutorResume, ExecutorRun, ExecutorState, ExecutorTable,
    ExecutorWait,
    ExecutorYield, FaultReplyRetirementObservation, FaultRetirementObservation,
    HostedIngressClaim, HostedJobOrigin, LiveHostedReplySettlementObservation, LiveJobId, LiveJobNoEffect, LiveJobSettlement, LiveNormalTerminal, RootTurn, RunToken,
    NoBatchDrive, ParkedRun, ParkedRuns, TurnJobId, TurnParked,
    TurnTerminal,
};
mod executor_pool;
pub use executor_pool::{
    stack_high_water, ExecutorPool, PoolMemberError, PoolReceipt, StackHighWaterReport,
    TurnNesting, STACK_PAINT,
    TOP_LEVEL_FREE_RESERVE,
};
pub mod executor_local;
pub use executor_local::PhysicalWorkerEndpointClaim;
#[cfg(test)]
mod executor_local_tests;
pub use terminal::{
    ContinueReparkOutcome, ContinueReparkPhase, SharedContinueRepark,
    RetiredNestedRestore, RetiredRootMaintenance, RetiredTerminal, TerminalAttempt, TerminalIdentity, TerminalPhase, TerminalStage,
    TerminalStageOutcome, TerminalView,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuspensionKind {
    ProviderWait,
    LpcRequest,
    ServiceWait,
    Receive,
    /// A root service-loop pass, without a provider completion or user Reply.
    RootMaintenance,
    /// A restored nested parent whose receive half produced a real terminal result.
    NestedRestore,
    /// An ordinary GUI copyout whose original Call was retained through pool contention.
    GuiCopyout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuspensionKey {
    pub kind: SuspensionKind,
    pub id: u64,
}

impl SuspensionKey {
    pub const fn receive(id: u64) -> Self {
        Self { kind: SuspensionKind::Receive, id }
    }
    pub const fn provider_wait(id: u64) -> Self {
        Self {
            kind: SuspensionKind::ProviderWait,
            id,
        }
    }

    pub const fn lpc_request(id: u64) -> Self {
        Self {
            kind: SuspensionKind::LpcRequest,
            id,
        }
    }

    pub const fn service_wait(id: u64) -> Self {
        Self { kind: SuspensionKind::ServiceWait, id }
    }

    pub const fn root_maintenance(id: u64) -> Self {
        Self { kind: SuspensionKind::RootMaintenance, id }
    }

    pub const fn nested_restore(id: u64) -> Self {
        Self { kind: SuspensionKind::NestedRestore, id }
    }

    pub const fn gui_copyout(id: u64) -> Self {
        Self { kind: SuspensionKind::GuiCopyout, id }
    }

    pub const fn is_valid(self) -> bool {
        self.id != 0
    }
}

mod owner;
mod gui_copyout_reply_gate;
mod running_transition;
pub use running_transition::{RunningOp, RunningTransition, RunningTransitions};
pub use gui_copyout_reply_gate::GuiCopyoutReplyGate;
pub use owner::{SuspensionCaller, SuspensionHostedClient, SuspensionOwner, SuspensionScope};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SuspensionPhase<R> {
    Waiting,
    Selected { completion: R },
    Resuming { completion: R, cancelled: bool },
    /// The exact resuming pump is stopped while its full publication is owned by a
    /// nested checkpoint. Its continuation and completion remain in this frame.
    ResumingChildParked { completion: R, cancelled: bool, scope: NestedExecutionIdentity },
    /// An uncertain child or restore permanently fences this parent epoch.
    ResumingChildQuarantined { completion: R, cancelled: bool, scope: NestedExecutionIdentity },
    /// The resume was refused before its continuation re-entered the provider. Only this lane
    /// is quarantined; the frame is never selected or resumed again.
    ResumeRefused { completion: R, cancelled: bool, status: u32, client: RefusedClientDelivery },
    Cancelled { completion: R },
    MaintenanceWaiting { captured_pass: u64 },
    MaintenanceReady { observed_pass: u64 },
    MaintenanceResuming { observed_pass: u64 },
    NestedTerminal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuspensionFrame<C, R> {
    pub key: SuspensionKey,
    pub admission_sequence: u64,
    pub owner: SuspensionOwner,
    pub phase: SuspensionPhase<R>,
    pub continuation: C,
    nested_child: Option<receive_suspension::NestedChildAdmission>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuspensionResume<R> {
    pub key: SuspensionKey,
    pub completion: R,
    pub cancelled: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletedSuspension<C, R> {
    pub key: SuspensionKey,
    pub owner: SuspensionOwner,
    pub completion: R,
    pub cancelled: bool,
    pub continuation: C,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuspensionError {
    InvalidIdentity,
    DuplicateIdentity,
    Overflow,
    NoCapacity,
    NotFound,
    NotTop,
    InvalidPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneHandle {
    pub index: u32,
    pub generation: u64,
}

impl LaneHandle {
    pub const INVALID: Self = Self {
        index: 0,
        generation: 0,
    };

    pub const fn is_valid(self) -> bool {
        self.generation != 0
    }
}

/// One admitted job on one exact physical lane generation. This identity survives every suspension
/// and resume in that job but becomes invalid when the lane becomes idle. Epochs are checked and
/// globally issued so separate or replacement lane tables cannot alias an earlier job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneDispatchIdentity {
    lane: LaneHandle,
    epoch: u64,
}

impl LaneDispatchIdentity {
    pub const fn lane(self) -> LaneHandle {
        self.lane
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneBinding {
    pub executor_id: u64,
    pub receive_endpoint: u64,
    pub reply_object: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneAddressLayout {
    pub base: u64,
    pub stride: u64,
    pub stack_bytes: u64,
    pub ipc_buffer_offset: u64,
    pub capacity: usize,
}

impl LaneAddressLayout {
    pub const fn is_valid(self) -> bool {
        self.base != 0
            && self.stride != 0
            && self.stack_bytes != 0
            && self.stack_bytes <= self.ipc_buffer_offset
            && self.ipc_buffer_offset <= self.stride.saturating_sub(0x1000)
            && self.capacity != 0
    }

    /// Return the mapped stack interval for the lane containing this stack pointer.
    pub fn stack_bounds_for_stack_pointer(self, stack_pointer: u64) -> Option<(u64, u64)> {
        if !self.is_valid() || stack_pointer < self.base {
            return None;
        }
        let relative = stack_pointer - self.base;
        let lane = relative / self.stride;
        let lane_offset = relative % self.stride;
        if lane >= self.capacity as u64 || lane_offset >= self.stack_bytes {
            return None;
        }
        let low = self.base.checked_add(lane.checked_mul(self.stride)?)?;
        let high = low.checked_add(self.stack_bytes)?;
        Some((low, high))
    }

    pub fn ipc_buffer_for_stack_pointer(self, stack_pointer: u64) -> Option<u64> {
        let (low, _) = self.stack_bounds_for_stack_pointer(stack_pointer)?;
        low.checked_add(self.ipc_buffer_offset)
    }
}

impl LaneBinding {
    pub const fn is_valid(self) -> bool {
        self.executor_id != 0 && self.receive_endpoint != 0 && self.reply_object != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LanePhase {
    /// Canonical resources reserved; no physical execution has been admitted.
    Staged,
    /// Startup owns the component execution fence but has no ordinary dispatch epoch.
    Starting,
    /// Stop entered; an absent or failed acknowledgment must not be replayed.
    StartupStopping,
    /// Suspension acknowledged; the exact Reply still needs cancellation verification.
    StartupStopAcknowledged,
    /// Suspension and Reply cancellation verified; resources and execution fence remain owned.
    StartupStopped,
    /// Scheduling-context detachment entered; no replay is authorized without acknowledgment.
    StartupDetaching,
    /// Scheduling context detached; resources and the execution fence remain owned.
    StartupDetached,
    /// Scheduler capability deletion entered; absence of ACK does not authorize replay.
    StartupSchedulerDeleting,
    /// Scheduler capability deletion acknowledged; empty slot and all other resources retained.
    StartupSchedulerDeleted,
    Idle,
    Running,
    /// Execution lent to a nested provider; only its retained scope may restore this epoch.
    NestedExecution(u64),
    Suspended,
    /// A stopped executor still owns an entered dispatch and cannot be selected or reused.
    Quarantined,
    Terminal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaneResume<R> {
    pub lane: LaneHandle,
    pub binding: LaneBinding,
    pub suspension: SuspensionResume<R>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneError {
    InvalidIdentity,
    DuplicateBinding,
    NoCapacity,
    NotFound,
    StaleGeneration,
    WrongBinding,
    Busy,
    InvalidPhase,
    Suspension(SuspensionError),
}

struct Lane<C, R, T> {
    binding: LaneBinding,
    shared_peer: Option<peer_registry::PeerRoute>,
    phase: LanePhase,
    /// The nested scope of this lane left the root stack, so older scopes do not wait for it.
    nested_off_stack: bool,
    dispatch: Option<LaneDispatchIdentity>,
    bootstrap_dispatch: Option<(LaneDispatchIdentity, u64)>,
    external_tokens: Vec<u64>,
    suspensions: ComponentSuspensionStack<C, R>,
    terminal: Option<terminal::TerminalRecord<T>>,
    resume_epoch: u64,
}

struct LaneSlot<C, R, T> {
    generation: u64,
    lane: Option<Lane<C, R, T>>,
}

struct DomainIdleEpoch {
    domain: u64,
    generation: u64,
    epoch: u64,
}

/// Owns the physical execution lanes for one shared-state component.
///
/// The table serializes component execution while allowing independent lanes to retain physical
/// stacks and reply objects. A suspended lane therefore never prevents a selected top frame on a
/// different lane from resuming.
pub struct ComponentSuspensionLanes<C, R, T = ()> {
    slots: Vec<LaneSlot<C, R, T>>,
    max_lanes: usize,
    max_depth_per_lane: usize,
    running: Option<LaneHandle>,
    /// #732: read-only evidence of the last changes to `running`.
    running_transitions: RunningTransitions,
    /// Advanced each time a lane becomes admissible (Idle), so work queued for a lane is
    /// retried on exactly that event (#427).
    idle_epoch: u64,
    /// Shared lanes in one physical domain wake only work owned by that domain.
    domain_idle_epochs: Vec<DomainIdleEpoch>,
}

pub struct ComponentSuspensionStack<C, R> {
    frames: Vec<SuspensionFrame<C, R>>,
    max_depth: usize,
}

impl<C, R> ComponentSuspensionStack<C, R> {
    pub const fn new(max_depth: usize) -> Self {
        Self {
            frames: Vec::new(),
            max_depth,
        }
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn top(&self) -> Option<&SuspensionFrame<C, R>> {
        self.frames.last()
    }

    pub fn frames(&self) -> &[SuspensionFrame<C, R>] {
        &self.frames
    }

    pub fn get(&self, key: SuspensionKey) -> Option<&SuspensionFrame<C, R>> {
        self.frames.iter().find(|frame| frame.key == key)
    }

    pub fn get_mut(&mut self, key: SuspensionKey) -> Option<&mut SuspensionFrame<C, R>> {
        self.get_mut_internal(key).filter(|frame| {
            !matches!(frame.key.kind, SuspensionKind::Receive | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout)
                && frame.nested_child.is_none()
        })
    }

    fn get_mut_internal(&mut self, key: SuspensionKey) -> Option<&mut SuspensionFrame<C, R>> {
        self.frames.iter_mut().find(|frame| frame.key == key)
    }

    pub fn contains_scope(&self, scope: SuspensionScope) -> bool {
        scope.is_valid() && self.frames.iter().any(|frame| scope.matches(frame.owner))
    }

    pub fn next_cancellable_in_scope(&self, scope: SuspensionScope) -> Option<SuspensionKey> {
        if !scope.is_valid() {
            return None;
        }
        self.frames.iter().find_map(|frame| {
            (scope.matches(frame.owner)
                && !matches!(frame.key.kind, SuspensionKind::Receive)
                && frame.nested_child.is_none()
                && matches!(
                    frame.phase,
                    SuspensionPhase::Waiting | SuspensionPhase::Selected { .. }
                        | SuspensionPhase::MaintenanceWaiting { .. }
                        | SuspensionPhase::MaintenanceReady { .. }
                ))
            .then_some(frame.key)
        })
    }

    pub fn admit(
        &mut self,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), SuspensionError> {
        self.admit_owned(key, admission_sequence, owner, continuation)
            .map_err(|(error, _continuation)| error)
    }

    /// Return the original continuation on rejection; reserve before publishing its frame.
    pub fn admit_owned(
        &mut self,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), (SuspensionError, C)> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::RootMaintenance
            | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err((SuspensionError::InvalidPhase, continuation));
        }
        self.admit_owned_with_capacity(key, admission_sequence, owner, continuation, |frames| {
            frames.try_reserve(1).map_err(|_| SuspensionError::NoCapacity)
        })
    }

    fn admit_owned_with_capacity(
        &mut self,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
        reserve: impl FnOnce(&mut Vec<SuspensionFrame<C, R>>) -> Result<(), SuspensionError>,
    ) -> Result<(), (SuspensionError, C)> {
        if !key.is_valid() || admission_sequence == 0 || !owner.is_valid() {
            return Err((SuspensionError::InvalidIdentity, continuation));
        }
        if self.frames.iter().any(|frame| {
            frame.key == key
                || frame.owner.same_dispatch(owner)
        }) {
            return Err((SuspensionError::DuplicateIdentity, continuation));
        }
        if self.frames.len() >= self.max_depth {
            return Err((SuspensionError::Overflow, continuation));
        }
        if let Err(error) = reserve(&mut self.frames) {
            return Err((error, continuation));
        }
        self.frames.push(SuspensionFrame {
            key,
            admission_sequence,
            owner,
            phase: SuspensionPhase::Waiting,
            continuation,
            nested_child: None,
        });
        Ok(())
    }

    pub fn rollback_admission(&mut self, key: SuspensionKey) -> Result<C, SuspensionError> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err(SuspensionError::InvalidPhase);
        }
        if self.get(key).is_some_and(|frame| frame.nested_child.is_some()) { return Err(SuspensionError::InvalidPhase); }
        let frame = self.frames.last().ok_or(SuspensionError::NotFound)?;
        if frame.key != key {
            return Err(SuspensionError::NotTop);
        }
        if !matches!(frame.phase, SuspensionPhase::Waiting
            | SuspensionPhase::MaintenanceWaiting { .. }) {
            return Err(SuspensionError::InvalidPhase);
        }
        Ok(self.frames.pop().unwrap().continuation)
    }

    pub fn select(&mut self, key: SuspensionKey, completion: R) -> Result<(), SuspensionError> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::RootMaintenance
            | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err(SuspensionError::InvalidPhase);
        }
        if self.get(key).is_some_and(|frame| frame.nested_child.is_some()) { return Err(SuspensionError::InvalidPhase); }
        let frame = self
            .frames
            .iter_mut()
            .find(|frame| frame.key == key)
            .ok_or(SuspensionError::NotFound)?;
        if !matches!(frame.phase, SuspensionPhase::Waiting) {
            return Err(SuspensionError::InvalidPhase);
        }
        frame.phase = SuspensionPhase::Selected { completion };
        Ok(())
    }

    pub fn cancel(&mut self, key: SuspensionKey, completion: R) -> Result<(), SuspensionError> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err(SuspensionError::InvalidPhase);
        }
        if self.get(key).is_some_and(|frame| frame.nested_child.is_some()) { return Err(SuspensionError::InvalidPhase); }
        let frame = self
            .frames
            .iter_mut()
            .find(|frame| frame.key == key)
            .ok_or(SuspensionError::NotFound)?;
        if !matches!(
            frame.phase,
            SuspensionPhase::Waiting | SuspensionPhase::Selected { .. }
                | SuspensionPhase::MaintenanceWaiting { .. }
                | SuspensionPhase::MaintenanceReady { .. }
        ) {
            return Err(SuspensionError::InvalidPhase);
        }
        frame.phase = SuspensionPhase::Cancelled { completion };
        Ok(())
    }
}

impl<C, R: Clone> ComponentSuspensionStack<C, R> {
    pub fn top_resume(&self) -> Option<SuspensionResume<R>> {
        let frame = self.frames.last()?;
        match &frame.phase {
            SuspensionPhase::Selected { completion } => Some(SuspensionResume {
                key: frame.key,
                completion: completion.clone(),
                cancelled: false,
            }),
            SuspensionPhase::Cancelled { completion } => Some(SuspensionResume {
                key: frame.key,
                completion: completion.clone(),
                cancelled: true,
            }),
            SuspensionPhase::Waiting | SuspensionPhase::Resuming { .. }
            | SuspensionPhase::ResumingChildParked { .. }
            | SuspensionPhase::ResumingChildQuarantined { .. }
            | SuspensionPhase::ResumeRefused { .. }
            | SuspensionPhase::MaintenanceWaiting { .. }
            | SuspensionPhase::MaintenanceReady { .. }
            | SuspensionPhase::MaintenanceResuming { .. }
            | SuspensionPhase::NestedTerminal => None,
        }
    }

    pub fn begin_resume(
        &mut self,
        key: SuspensionKey,
    ) -> Result<SuspensionResume<R>, SuspensionError> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err(SuspensionError::InvalidPhase);
        }
        if self.get(key).is_some_and(|frame| frame.nested_child.is_some()) { return Err(SuspensionError::InvalidPhase); }
        let frame = self.frames.last_mut().ok_or(SuspensionError::NotFound)?;
        if frame.key != key {
            return Err(SuspensionError::NotTop);
        }
        let resume = match &frame.phase {
            SuspensionPhase::Selected { completion } => SuspensionResume {
                key,
                completion: completion.clone(),
                cancelled: false,
            },
            SuspensionPhase::Cancelled { completion } => SuspensionResume {
                key,
                completion: completion.clone(),
                cancelled: true,
            },
            _ => return Err(SuspensionError::InvalidPhase),
        };
        frame.phase = SuspensionPhase::Resuming {
            completion: resume.completion.clone(),
            cancelled: resume.cancelled,
        };
        Ok(resume)
    }

    pub fn rearm(
        &mut self,
        completed_key: SuspensionKey,
        next_key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), SuspensionError> {
        self.rearm_owned(
            completed_key,
            next_key,
            admission_sequence,
            owner,
            continuation,
        )
        .map(|_previous| ())
        .map_err(|(error, _continuation)| error)
    }

    /// Rejection preserves both continuations; success returns the replaced continuation.
    pub fn rearm_owned(
        &mut self,
        completed_key: SuspensionKey,
        next_key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<C, (SuspensionError, C)> {
        if matches!(next_key.kind, SuspensionKind::Receive | SuspensionKind::RootMaintenance
            | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err((SuspensionError::InvalidPhase, continuation));
        }
        if !next_key.is_valid() || admission_sequence == 0 || !owner.is_valid() {
            return Err((SuspensionError::InvalidIdentity, continuation));
        }
        if self.frames.iter().any(|frame| frame.key == next_key) {
            return Err((SuspensionError::DuplicateIdentity, continuation));
        }
        let Some(frame) = self.frames.last_mut() else {
            return Err((SuspensionError::NotFound, continuation));
        };
        if frame.key != completed_key {
            return Err((SuspensionError::NotTop, continuation));
        }
        if frame.nested_child.is_some_and(|admission| !admission.restored) {
            return Err((SuspensionError::InvalidPhase, continuation));
        }
        if !matches!(frame.phase, SuspensionPhase::Resuming { .. }
            | SuspensionPhase::MaintenanceResuming { .. }) || frame.owner != owner {
            return Err((SuspensionError::InvalidPhase, continuation));
        }
        frame.key = next_key;
        frame.admission_sequence = admission_sequence;
        frame.phase = SuspensionPhase::Waiting;
        frame.nested_child = None;
        Ok(core::mem::replace(&mut frame.continuation, continuation))
    }

    pub fn complete_dispatch(
        &mut self,
        key: SuspensionKey,
        owner: SuspensionOwner,
    ) -> Result<CompletedSuspension<C, R>, SuspensionError> {
        let frame = self.frames.last().ok_or(SuspensionError::NotFound)?;
        if frame.key != key {
            return Err(SuspensionError::NotTop);
        }
        if frame.owner != owner {
            return Err(SuspensionError::InvalidIdentity);
        }
        if frame.nested_child.is_some_and(|admission| !admission.restored) {
            return Err(SuspensionError::InvalidPhase);
        }
        let (completion, cancelled) = match &frame.phase {
            SuspensionPhase::Resuming {
                completion,
                cancelled,
            } => (completion.clone(), *cancelled),
            _ => return Err(SuspensionError::InvalidPhase),
        };
        let frame = self.frames.pop().unwrap();
        Ok(CompletedSuspension {
            key: frame.key,
            owner: frame.owner,
            completion,
            cancelled,
            continuation: frame.continuation,
        })
    }
}

impl<C, R, T> ComponentSuspensionLanes<C, R, T> {
    pub const fn new(max_lanes: usize, max_depth_per_lane: usize) -> Self {
        Self {
            slots: Vec::new(),
            max_lanes,
            max_depth_per_lane,
            running: None,
            running_transitions: RunningTransitions::new(),
            idle_epoch: 0,
            domain_idle_epochs: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.lane.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub const fn running(&self) -> Option<LaneHandle> {
        self.running
    }

    /// #732: the operations that last started and stopped a running lane.
    pub const fn running_transitions(&self) -> RunningTransitions {
        self.running_transitions
    }

    /// The only writer of `running`; records which operation changed it.
    fn set_running(&mut self, next: Option<LaneHandle>, op: RunningOp) {
        let with_epoch = |handle: LaneHandle| {
            (handle, self.lane(handle).ok().and_then(|lane| lane.dispatch).map(|d| d.epoch()))
        };
        let (previous, next_record) = (self.running.map(with_epoch), next.map(with_epoch));
        self.running = next;
        self.running_transitions.record(op, previous, next_record);
    }

    pub fn next_idle(&self) -> Option<(LaneHandle, LaneBinding)> {
        if self.execution_busy() {
            return None;
        }
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let lane = slot.lane.as_ref()?;
            (lane.phase == LanePhase::Idle
                && lane.dispatch.is_none()
                && lane.external_tokens.is_empty()
                && lane.suspensions.is_empty())
            .then_some((
                LaneHandle {
                    index: index as u32,
                    generation: slot.generation,
                },
                lane.binding,
            ))
        })
    }

    /// A fresh root dispatch may add a physical lane only when the component is not executing,
    /// every registered lane is retained, and the configured lane bound has not been reached.
    pub fn needs_idle_lane(&self) -> bool {
        !self.fresh_dispatch_busy() && self.next_idle().is_none() && self.len() < self.max_lanes
    }

    /// A provider that has already checked its own idle lanes may grow while unrelated
    /// providers still have idle workers in this shared catalog.
    pub fn can_add_lane(&self) -> bool {
        !self.fresh_dispatch_busy() && self.len() < self.max_lanes
    }

    pub fn allocate(&mut self, binding: LaneBinding) -> Result<LaneHandle, LaneError> {
        self.allocate_with_phase(binding, LanePhase::Idle, false)
    }

    /// Reserve canonical identity without making the worker eligible for dispatch.
    pub fn allocate_staged(&mut self, binding: LaneBinding) -> Result<LaneHandle, LaneError> {
        self.allocate_with_phase(binding, LanePhase::Staged, false)
    }

    fn allocate_with_phase(
        &mut self,
        binding: LaneBinding,
        phase: LanePhase,
        shared_endpoint: bool,
    ) -> Result<LaneHandle, LaneError> {
        if !binding.is_valid() || self.max_depth_per_lane == 0 {
            return Err(LaneError::InvalidIdentity);
        }
        if self.slots.iter().any(|slot| {
            slot.lane.as_ref().is_some_and(|lane| {
                lane.binding.executor_id == binding.executor_id
                    || (!shared_endpoint && lane.binding.receive_endpoint == binding.receive_endpoint)
                    || lane.binding.reply_object == binding.reply_object
            })
        }) {
            return Err(LaneError::DuplicateBinding);
        }

        if let Some((index, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.lane.is_none())
        {
            slot.generation = slot
                .generation
                .checked_add(1)
                .ok_or(LaneError::NoCapacity)?;
            slot.lane = Some(Lane {
                binding,
                shared_peer: None,
                phase,
                nested_off_stack: false,
                dispatch: None,
                bootstrap_dispatch: None,
                external_tokens: Vec::new(),
                suspensions: ComponentSuspensionStack::new(self.max_depth_per_lane),
                terminal: None,
                resume_epoch: 0,
            });
            return Ok(LaneHandle {
                index: index as u32,
                generation: slot.generation,
            });
        }

        if self.slots.len() >= self.max_lanes || self.slots.len() > u32::MAX as usize {
            return Err(LaneError::NoCapacity);
        }
        self.slots
            .try_reserve(1)
            .map_err(|_| LaneError::NoCapacity)?;
        let handle = LaneHandle {
            index: self.slots.len() as u32,
            generation: 1,
        };
        self.slots.push(LaneSlot {
            generation: handle.generation,
            lane: Some(Lane {
                binding,
                shared_peer: None,
                phase,
                nested_off_stack: false,
                dispatch: None,
                bootstrap_dispatch: None,
                external_tokens: Vec::new(),
                suspensions: ComponentSuspensionStack::new(self.max_depth_per_lane),
                terminal: None,
                resume_epoch: 0,
            }),
        });
        Ok(handle)
    }

    pub fn release(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
    ) -> Result<LaneBinding, LaneError> {
        self.validate(handle, reply_object)?;
        let slot = &mut self.slots[handle.index as usize];
        let lane = slot.lane.as_ref().ok_or(LaneError::NotFound)?;
        if lane.phase != LanePhase::Idle
            || lane.dispatch.is_some()
            || !lane.external_tokens.is_empty()
            || !lane.suspensions.is_empty()
        {
            return Err(LaneError::Busy);
        }
        let released = slot.lane.take().unwrap();
        if let Some(route) = released.shared_peer {
            let identity = route.identity();
            if !self.slots.iter().any(|slot| slot.lane.as_ref().and_then(|lane| lane.shared_peer)
                .is_some_and(|peer| peer.identity().domain == identity.domain
                    && peer.identity().domain_generation == identity.domain_generation)) {
                self.domain_idle_epochs.retain(|row| row.domain != identity.domain
                    || row.generation != identity.domain_generation);
            }
        }
        Ok(released.binding)
    }

    pub fn binding(&self, handle: LaneHandle) -> Result<LaneBinding, LaneError> {
        Ok(self.lane(handle)?.binding)
    }

    pub fn phase(&self, handle: LaneHandle) -> Result<LanePhase, LaneError> {
        Ok(self.lane(handle)?.phase)
    }

    /// Return the current job in either its running or suspended phase. Idle lanes have no job;
    /// staged/startup lanes reject job lookup, and stale generations never recover a replacement.
    pub fn active_dispatch_identity(
        &self,
        handle: LaneHandle,
    ) -> Result<Option<LaneDispatchIdentity>, LaneError> {
        let lane = self.lane(handle)?;
        if lane.phase == LanePhase::Idle {
            return Ok(None);
        }
        lane.dispatch.map(Some).ok_or(LaneError::InvalidPhase)
    }

    pub fn is_dispatch_identity_active(&self, identity: LaneDispatchIdentity) -> bool {
        self.active_dispatch_identity(identity.lane) == Ok(Some(identity))
    }

    fn validate_dispatch_owner(
        &self,
        handle: LaneHandle,
        owner: SuspensionOwner,
    ) -> Result<(), LaneError> {
        if let SuspensionCaller::Kernel { lane } = owner.caller {
            let dispatch = self
                .active_dispatch_identity(handle)?
                .ok_or(LaneError::InvalidIdentity)?;
            if !owner.is_valid() || lane != handle || owner.dispatch_id != dispatch.epoch() {
                return Err(LaneError::InvalidIdentity);
            }
        }
        Ok(())
    }

    pub fn suspension_count(&self, handle: LaneHandle) -> Result<usize, LaneError> {
        Ok(self.lane(handle)?.suspensions.len())
    }

    pub fn external_depth(&self, handle: LaneHandle) -> Result<usize, LaneError> {
        Ok(self.lane(handle)?.external_tokens.len())
    }

    pub fn external_top(&self, handle: LaneHandle) -> Result<Option<u64>, LaneError> {
        Ok(self.lane(handle)?.external_tokens.last().copied())
    }

    pub fn total_suspensions(&self) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| slot.lane.as_ref())
            .map(|lane| lane.suspensions.len())
            .sum()
    }

    pub fn frames(&self) -> impl Iterator<Item = (LaneHandle, &SuspensionFrame<C, R>)> {
        self.slots.iter().enumerate().flat_map(|(index, slot)| {
            let handle = LaneHandle {
                index: index as u32,
                generation: slot.generation,
            };
            slot.lane.as_ref().into_iter().flat_map(move |lane| {
                lane.suspensions
                    .frames()
                    .iter()
                    .map(move |frame| (handle, frame))
            })
        })
    }

    pub fn top(&self, handle: LaneHandle) -> Result<Option<&SuspensionFrame<C, R>>, LaneError> {
        Ok(self.lane(handle)?.suspensions.top())
    }

    pub fn frame(
        &self,
        handle: LaneHandle,
        key: SuspensionKey,
    ) -> Result<Option<&SuspensionFrame<C, R>>, LaneError> {
        Ok(self.lane(handle)?.suspensions.get(key))
    }

    pub fn frame_mut(
        &mut self,
        handle: LaneHandle,
        key: SuspensionKey,
    ) -> Result<Option<&mut SuspensionFrame<C, R>>, LaneError> {
        let lane = self.lane_mut(handle)?;
        if lane.terminal.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        let frame = lane.suspensions.get_mut_internal(key);
        if frame.as_ref().is_some_and(|frame| {
            matches!(frame.key.kind, SuspensionKind::Receive) || frame.nested_child.is_some()
        }) {
            return Err(LaneError::InvalidPhase);
        }
        Ok(frame)
    }

    /// Update captured continuation state without exposing settlement, owner or phase metadata.
    /// A terminal effect retains exclusive access until its checked completion.
    pub fn continuation_mut(
        &mut self,
        handle: LaneHandle,
        key: SuspensionKey,
        owner: SuspensionOwner,
    ) -> Result<Option<&mut C>, LaneError> {
        let lane = self.lane_mut(handle)?;
        if lane.terminal.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        let Some(frame) = lane.suspensions.get_mut_internal(key) else {
            return Ok(None);
        };
        if frame.owner != owner {
            return Err(LaneError::WrongBinding);
        }
        Ok(Some(&mut frame.continuation))
    }

    pub fn locate(&self, key: SuspensionKey) -> Option<(LaneHandle, &SuspensionFrame<C, R>)> {
        let handle = self.lane_for_key(key)?;
        self.lane(handle)
            .ok()?
            .suspensions
            .get(key)
            .map(|frame| (handle, frame))
    }

    pub fn begin_dispatch(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
    ) -> Result<(), LaneError> {
        self.begin_dispatch_with_counter(handle, reply_object, &NEXT_DISPATCH_EPOCH)
    }

    fn begin_dispatch_with_counter(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        counter: &AtomicU64,
    ) -> Result<(), LaneError> {
        if self.execution_busy() {
            return Err(LaneError::Busy);
        }
        self.validate(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if lane.phase != LanePhase::Idle
            || lane.dispatch.is_some()
            || !lane.external_tokens.is_empty()
            || !lane.suspensions.is_empty()
        {
            return Err(LaneError::InvalidPhase);
        }
        let epoch = counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                if next == 0 {
                    None
                } else {
                    next.checked_add(1)
                }
            })
            .map_err(|_| LaneError::NoCapacity)?;
        lane.dispatch = Some(LaneDispatchIdentity {
            lane: handle,
            epoch,
        });
        lane.phase = LanePhase::Running;
        self.set_running(Some(handle), RunningOp::BeginDispatch);
        Ok(())
    }

    pub fn finish_dispatch(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
    ) -> Result<(), LaneError> {
        self.validate_running(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if !lane.external_tokens.is_empty() || !lane.suspensions.is_empty() {
            return Err(LaneError::InvalidPhase);
        }
        lane.phase = LanePhase::Idle;
        lane.dispatch = None;
        self.set_running(None, RunningOp::FinishDispatch);
        self.lane_became_idle(handle);
        Ok(())
    }

    /// Advanced each time any lane becomes admissible again.
    pub const fn idle_epoch(&self) -> u64 {
        self.idle_epoch
    }

    /// Scheduling hint for one exact hosted-domain lifetime.
    pub fn idle_epoch_for_domain(&self, domain: u64, generation: u64) -> Option<u64> {
        self.domain_idle_epochs.iter()
            .find(|row| row.domain == domain && row.generation == generation)
            .map(|row| row.epoch)
    }

    pub(crate) fn lane_became_idle(&mut self, handle: LaneHandle) {
        self.idle_epoch = self.idle_epoch.wrapping_add(1);
        let Some(route) = self.lane(handle).ok().and_then(|lane| lane.shared_peer) else {
            return;
        };
        let identity = route.identity();
        let row = self.domain_idle_epochs.iter_mut()
            .find(|row| row.domain == identity.domain
                && row.generation == identity.domain_generation)
            .expect("registered shared lane has a domain epoch");
        row.epoch = row.epoch.wrapping_add(1);
    }

    /// Park a running lane in an external continuation such as a user-mode callback.
    pub fn suspend_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        token: u64,
    ) -> Result<(), LaneError> {
        if token == 0 {
            return Err(LaneError::InvalidIdentity);
        }
        self.validate_running(handle, reply_object)?;
        let max_depth = self.max_depth_per_lane;
        let lane = self.lane_mut(handle)?;
        if lane.external_tokens.len() >= max_depth {
            return Err(LaneError::Suspension(SuspensionError::Overflow));
        }
        lane.external_tokens
            .try_reserve(1)
            .map_err(|_| LaneError::NoCapacity)?;
        lane.external_tokens.push(token);
        lane.phase = LanePhase::Suspended;
        self.set_running(None, RunningOp::Suspend);
        Ok(())
    }

    /// Admit a service wait after its provider has already parked the exact external token.
    /// The token remains owned by the same suspended dispatch until ACK resume retires it.
    pub fn admit_service_wait_external_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        external_token: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        if key.kind != SuspensionKind::ServiceWait || external_token == 0 {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        if let Err(error) = self.validate_service_wait_external(
            handle, reply_object, dispatch, external_token,
        ).and_then(|()| self.validate_dispatch_owner(handle, owner)) {
            return Err((error, continuation));
        }
        if self.slots.iter().any(|slot| slot.lane.as_ref().is_some_and(|lane| {
            lane.suspensions.get(key).is_some()
                || lane.suspensions.frames().iter().any(|frame| frame.owner.same_dispatch(owner))
        })) {
            return Err((LaneError::Suspension(SuspensionError::DuplicateIdentity), continuation));
        }
        self.lane_mut(handle)
            .expect("validated service wait lane")
            .suspensions
            .admit_owned(key, admission_sequence, owner, continuation)
            .map_err(|(error, continuation)| (LaneError::Suspension(error), continuation))
    }

    /// Transfer a completed callback's lower external token into a new service-wait frame.
    /// The newly parked service token remains on top throughout the transfer.
    pub fn transfer_callback_to_service_wait_external_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        callback_token: u64,
        service_token: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        if let Err(error) = self.validate_callback_below_service(
            handle, reply_object, dispatch, callback_token, service_token,
        ) { return Err((error, continuation)); }
        self.admit_service_wait_external_owned(
            handle, reply_object, dispatch, service_token, key,
            admission_sequence, owner, continuation,
        )?;
        let lane = self.lane_mut(handle).expect("admitted service wait lane");
        let callback_index = lane.external_tokens.len() - 2;
        lane.external_tokens.remove(callback_index);
        Ok(())
    }

    /// Admit a service wait reached by a syscall while the lower callback is still running.
    /// Unlike a completed NtCallbackReturn, the lower callback remains on the external stack.
    pub fn admit_in_callback_service_wait_external_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        callback_token: u64,
        service_token: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        if let Err(error) = self.validate_callback_below_service(
            handle, reply_object, dispatch, callback_token, service_token,
        ) { return Err((error, continuation)); }
        self.admit_service_wait_external_owned(
            handle, reply_object, dispatch, service_token, key,
            admission_sequence, owner, continuation,
        )
    }

    fn validate_callback_below_service(
        &self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        callback_token: u64,
        service_token: u64,
    ) -> Result<(), LaneError> {
        if callback_token == 0 || callback_token == service_token {
            return Err(LaneError::InvalidIdentity);
        }
        self.validate_service_wait_external(handle, reply_object, dispatch, service_token)?;
        let lane = self.lane(handle).expect("validated service wait lane");
        if lane.external_tokens.len() < 2
            || lane.external_tokens[lane.external_tokens.len() - 2] != callback_token
        {
            return Err(LaneError::InvalidPhase);
        }
        Ok(())
    }

    /// Replace any resumed component wait or settled Receive after an exact external park.
    /// Both the new external token and the old continuation survive a rejected rearm.
    pub fn rearm_service_wait_external_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        external_token: u64,
        completed_key: SuspensionKey,
        next_key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<C, (LaneError, C)>
    where
        R: Clone,
    {
        if next_key.kind != SuspensionKind::ServiceWait
            || external_token == 0
        {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        if let Err(error) = self.validate_service_wait_external(
            handle, reply_object, dispatch, external_token,
        ).and_then(|()| self.validate_dispatch_owner(handle, owner)) {
            return Err((error, continuation));
        }
        if self.slots.iter().any(|slot| slot.lane.as_ref().is_some_and(|lane| {
            lane.suspensions.get(next_key).is_some()
        })) {
            return Err((LaneError::Suspension(SuspensionError::DuplicateIdentity), continuation));
        }
        if matches!(completed_key.kind, SuspensionKind::Receive) {
            let lane = self.lane(handle).expect("validated service wait lane");
            let restored_on_route = lane.suspensions.top()
                .filter(|frame| frame.key == completed_key)
                .and_then(|frame| frame.nested_child)
                .is_some_and(|receive| receive.restored
                    && receive.scope.dispatch() == dispatch
                    && lane.shared_peer == Some(receive.scope.route()));
            if !restored_on_route {
                return Err((LaneError::WrongBinding, continuation));
            }
        }
        self.lane_mut(handle)
            .expect("validated service wait lane")
            .suspensions
            .rearm_owned(completed_key, next_key, admission_sequence, owner, continuation)
            .map_err(|(error, continuation)| (LaneError::Suspension(error), continuation))
    }

    fn validate_service_wait_external(
        &self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        external_token: u64,
    ) -> Result<(), LaneError> {
        self.validate(handle, reply_object)?;
        if dispatch.lane() != handle || !self.is_dispatch_identity_active(dispatch) {
            return Err(LaneError::InvalidIdentity);
        }
        let lane = self.lane(handle)?;
        if self.execution_busy()
            || lane.phase != LanePhase::Suspended
            || lane.external_tokens.last().copied() != Some(external_token)
            || lane.terminal.is_some()
        {
            return Err(LaneError::InvalidPhase);
        }
        Ok(())
    }

    /// Reacquire the execution token for a lane parked by [`Self::suspend_running`].
    pub fn resume_external(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        token: u64,
    ) -> Result<(), LaneError> {
        if self.execution_busy() {
            return Err(LaneError::Busy);
        }
        self.validate(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if lane.phase != LanePhase::Suspended || lane.external_tokens.last().copied() != Some(token)
        {
            return Err(LaneError::InvalidPhase);
        }
        lane.phase = LanePhase::Running;
        self.set_running(Some(handle), RunningOp::ResumeExternal);
        Ok(())
    }

    pub fn can_resume_external(
        &self,
        handle: LaneHandle,
        reply_object: u64,
        token: u64,
    ) -> Result<bool, LaneError> {
        self.validate(handle, reply_object)?;
        let lane = self.lane(handle)?;
        Ok(!self.execution_busy()
            && lane.phase == LanePhase::Suspended
            && lane.external_tokens.last().copied() == Some(token))
    }

    pub fn repark_external(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        token: u64,
    ) -> Result<(), LaneError> {
        self.validate_running(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if lane.external_tokens.last().copied() != Some(token) {
            return Err(LaneError::InvalidPhase);
        }
        lane.phase = LanePhase::Suspended;
        self.set_running(None, RunningOp::ReparkExternal);
        Ok(())
    }

    pub fn complete_external(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        token: u64,
    ) -> Result<(), LaneError> {
        self.validate_running(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if lane.external_tokens.last().copied() != Some(token) {
            return Err(LaneError::InvalidPhase);
        }
        lane.external_tokens.pop();
        lane.phase = if lane.external_tokens.is_empty() && lane.suspensions.is_empty() {
            LanePhase::Idle
        } else {
            LanePhase::Suspended
        };
        if lane.phase == LanePhase::Idle {
            lane.dispatch = None;
        }
        self.set_running(None, RunningOp::CompleteExternal);
        Ok(())
    }

    /// Retire the top external continuation while retaining the lane's running token. The caller
    /// must immediately finish, repark, or admit the component work that the callback resumed.
    pub fn retire_external_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        token: u64,
    ) -> Result<(), LaneError> {
        self.validate_running(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if lane.external_tokens.last().copied() != Some(token) {
            return Err(LaneError::InvalidPhase);
        }
        lane.external_tokens.pop();
        Ok(())
    }

    /// Consume an acknowledged external service wait and leave its typed continuation eligible
    /// for selection. No unrelated dispatch can enter between external ACK and typed resume.
    pub fn retire_service_wait_external_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        dispatch: LaneDispatchIdentity,
        external_token: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
    ) -> Result<(), LaneError> {
        if key.kind != SuspensionKind::ServiceWait || external_token == 0 {
            return Err(LaneError::InvalidIdentity);
        }
        self.validate_running(handle, reply_object)?;
        if dispatch.lane() != handle || !self.is_dispatch_identity_active(dispatch) {
            return Err(LaneError::InvalidIdentity);
        }
        self.validate_dispatch_owner(handle, owner)?;
        let lane = self.lane_mut(handle)?;
        if lane.external_tokens.last().copied() != Some(external_token)
            || lane.terminal.is_some()
        {
            return Err(LaneError::InvalidPhase);
        }
        let frame = lane.suspensions.top().ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        if frame.key != key {
            return Err(LaneError::Suspension(SuspensionError::NotTop));
        }
        if frame.owner != owner {
            return Err(LaneError::WrongBinding);
        }
        if !matches!(frame.phase, SuspensionPhase::Waiting) {
            return Err(LaneError::Suspension(SuspensionError::InvalidPhase));
        }
        lane.external_tokens.pop();
        lane.phase = LanePhase::Suspended;
        self.set_running(None, RunningOp::RetireServiceWaitExternal);
        Ok(())
    }

    pub fn replace_external_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        completed_token: u64,
        next_token: u64,
    ) -> Result<(), LaneError> {
        if next_token == 0 {
            return Err(LaneError::InvalidIdentity);
        }
        self.validate_running(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if lane.external_tokens.last().copied() != Some(completed_token) {
            return Err(LaneError::InvalidPhase);
        }
        *lane.external_tokens.last_mut().unwrap() = next_token;
        lane.phase = LanePhase::Suspended;
        self.set_running(None, RunningOp::ReplaceExternal);
        Ok(())
    }

    /// Replace the running top external continuation with a typed component suspension.
    ///
    /// A callback return can resume the component directly into a provider or LPC wait. The
    /// callback token and the new wait then describe one continuous physical-lane ownership chain;
    /// exposing an idle or merely-running lane between them would allow unrelated work to enter.
    pub fn transfer_external_to_suspension_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        external_token: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), LaneError> {
        self.transfer_external_to_suspension_running_owned(
            handle,
            reply_object,
            external_token,
            key,
            admission_sequence,
            owner,
            continuation,
        )
        .map_err(|(error, _continuation)| error)
    }

    /// Rejection retains the external token and returns the unadmitted continuation.
    pub fn transfer_external_to_suspension_running_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        external_token: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::ServiceWait
            | SuspensionKind::RootMaintenance | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err((LaneError::InvalidPhase, continuation));
        }
        if external_token == 0 {
            return Err((LaneError::InvalidIdentity, continuation));
        }
        if let Err(error) = self
            .validate_running(handle, reply_object)
            .and_then(|()| self.validate_dispatch_owner(handle, owner))
        {
            return Err((error, continuation));
        }
        if self.slots.iter().any(|slot| {
            slot.lane.as_ref().is_some_and(|lane| {
                lane.suspensions.get(key).is_some()
                    || lane.suspensions.frames().iter().any(|frame| {
                        frame.owner.same_dispatch(owner)
                    })
            })
        }) {
            return Err((
                LaneError::Suspension(SuspensionError::DuplicateIdentity),
                continuation,
            ));
        }
        let lane = match self.lane_mut(handle) {
            Ok(lane) => lane,
            Err(error) => return Err((error, continuation)),
        };
        if lane.external_tokens.last().copied() != Some(external_token) {
            return Err((LaneError::InvalidPhase, continuation));
        }
        lane.suspensions
            .admit_owned(key, admission_sequence, owner, continuation)
            .map_err(|(error, continuation)| (LaneError::Suspension(error), continuation))?;
        lane.external_tokens.pop();
        lane.phase = LanePhase::Suspended;
        self.set_running(None, RunningOp::TransferExternalToSuspension);
        Ok(())
    }

    pub fn admit_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), LaneError> {
        self.admit_running_owned(
            handle,
            reply_object,
            key,
            admission_sequence,
            owner,
            continuation,
        )
        .map_err(|(error, _continuation)| error)
    }

    /// Transfer a continuation only after every lane and frame admission check succeeds.
    pub fn admit_running_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), (LaneError, C)> {
        self.admit_running_owned_internal(handle, reply_object, key, admission_sequence,
            owner, continuation, false)
    }

    fn admit_running_owned_internal(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
        root_maintenance: bool,
    ) -> Result<(), (LaneError, C)> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::ServiceWait
            | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout)
            || (key.kind == SuspensionKind::RootMaintenance && !root_maintenance)
        {
            return Err((LaneError::InvalidPhase, continuation));
        }
        if let Err(error) = self
            .validate_running(handle, reply_object)
            .and_then(|()| self.validate_dispatch_owner(handle, owner))
        {
            return Err((error, continuation));
        }
        if self.slots.iter().any(|slot| {
            slot.lane.as_ref().is_some_and(|lane| {
                lane.suspensions.get(key).is_some()
                    || lane.suspensions.frames().iter().any(|frame| {
                        frame.owner.same_dispatch(owner)
                    })
            })
        }) {
            return Err((
                LaneError::Suspension(SuspensionError::DuplicateIdentity),
                continuation,
            ));
        }
        let lane = match self.lane_mut(handle) {
            Ok(lane) => lane,
            Err(error) => return Err((error, continuation)),
        };
        lane.suspensions
            .admit_owned_with_capacity(key, admission_sequence, owner, continuation, |frames| {
                frames.try_reserve(1).map_err(|_| SuspensionError::NoCapacity)
            })
            .map_err(|(error, continuation)| (LaneError::Suspension(error), continuation))?;
        lane.phase = LanePhase::Suspended;
        self.set_running(None, RunningOp::AdmitRunning);
        Ok(())
    }

    pub fn rollback_admission(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
    ) -> Result<C, LaneError> {
        if self.execution_busy() {
            return Err(LaneError::Busy);
        }
        self.validate(handle, reply_object)?;
        let lane = self.lane_mut(handle)?;
        if lane.phase != LanePhase::Suspended {
            return Err(LaneError::InvalidPhase);
        }
        let continuation = lane
            .suspensions
            .rollback_admission(key)
            .map_err(LaneError::Suspension)?;
        lane.phase = LanePhase::Running;
        self.set_running(Some(handle), RunningOp::RollbackAdmission);
        Ok(continuation)
    }

    pub fn select(&mut self, key: SuspensionKey, completion: R) -> Result<(), LaneError> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err(LaneError::InvalidPhase);
        }
        let handle = self
            .lane_for_key(key)
            .ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        let lane = self.lane_mut(handle)?;
        if lane.terminal.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        lane.suspensions
            .select(key, completion)
            .map_err(LaneError::Suspension)
    }

    pub fn cancel(&mut self, key: SuspensionKey, completion: R) -> Result<(), LaneError> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err(LaneError::InvalidPhase);
        }
        let handle = self
            .lane_for_key(key)
            .ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        let lane = self.lane_mut(handle)?;
        if lane.terminal.is_some() {
            return Err(LaneError::InvalidPhase);
        }
        lane.suspensions
            .cancel(key, completion)
            .map_err(LaneError::Suspension)
    }

    pub fn contains_scope(&self, scope: SuspensionScope) -> bool {
        self.slots.iter().any(|slot| {
            slot.lane
                .as_ref()
                .is_some_and(|lane| lane.suspensions.contains_scope(scope))
        })
    }

    pub fn next_cancellable_in_scope(
        &self,
        scope: SuspensionScope,
    ) -> Option<(LaneHandle, SuspensionKey)> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let lane = slot.lane.as_ref()?;
            if lane.terminal.is_some() {
                return None;
            }
            lane.suspensions
                .next_cancellable_in_scope(scope)
                .map(|key| {
                    (
                        LaneHandle {
                            index: index as u32,
                            generation: slot.generation,
                        },
                        key,
                    )
                })
        })
    }

    /// The lane's external token stack, oldest first, for refusal diagnostics.
    pub fn external_tokens(&self, handle: LaneHandle) -> Result<&[u64], LaneError> {
        self.lane(handle).map(|lane| lane.external_tokens.as_slice())
    }

    fn lane(&self, handle: LaneHandle) -> Result<&Lane<C, R, T>, LaneError> {
        if !handle.is_valid() {
            return Err(LaneError::InvalidIdentity);
        }
        let slot = self
            .slots
            .get(handle.index as usize)
            .ok_or(LaneError::NotFound)?;
        if slot.generation != handle.generation {
            return Err(LaneError::StaleGeneration);
        }
        slot.lane.as_ref().ok_or(LaneError::NotFound)
    }

    fn lane_mut(&mut self, handle: LaneHandle) -> Result<&mut Lane<C, R, T>, LaneError> {
        if !handle.is_valid() {
            return Err(LaneError::InvalidIdentity);
        }
        let slot = self
            .slots
            .get_mut(handle.index as usize)
            .ok_or(LaneError::NotFound)?;
        if slot.generation != handle.generation {
            return Err(LaneError::StaleGeneration);
        }
        slot.lane.as_mut().ok_or(LaneError::NotFound)
    }

    fn validate(&self, handle: LaneHandle, reply_object: u64) -> Result<(), LaneError> {
        if self.lane(handle)?.binding.reply_object != reply_object || reply_object == 0 {
            return Err(LaneError::WrongBinding);
        }
        Ok(())
    }

    fn validate_running(&self, handle: LaneHandle, reply_object: u64) -> Result<(), LaneError> {
        self.validate(handle, reply_object)?;
        if self.running != Some(handle) || self.lane(handle)?.phase != LanePhase::Running {
            return Err(LaneError::InvalidPhase);
        }
        Ok(())
    }

    fn lane_for_key(&self, key: SuspensionKey) -> Option<LaneHandle> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let lane = slot.lane.as_ref()?;
            lane.suspensions.get(key).map(|_| LaneHandle {
                index: index as u32,
                generation: slot.generation,
            })
        })
    }
}

impl<C, R: Clone, T> ComponentSuspensionLanes<C, R, T> {
    pub fn next_resumable(&self) -> Option<LaneResume<R>> {
        self.next_resumable_if(|_| true)
    }

    pub fn begin_resume(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
    ) -> Result<SuspensionResume<R>, LaneError> {
        self.begin_resume_with_capacity(handle, reply_object, key, |tokens| {
            tokens.try_reserve(1).map_err(|_| LaneError::NoCapacity)
        })
    }

    fn begin_resume_with_capacity(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        key: SuspensionKey,
        reserve: impl FnOnce(&mut Vec<u64>) -> Result<(), LaneError>,
    ) -> Result<SuspensionResume<R>, LaneError> {
        if matches!(key.kind, SuspensionKind::Receive | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err(LaneError::InvalidPhase);
        }
        if self.execution_busy() {
            return Err(LaneError::Busy);
        }
        self.validate(handle, reply_object)?;
        let max_depth = self.max_depth_per_lane;
        let lane = self.lane_mut(handle)?;
        if lane.phase != LanePhase::Suspended {
            return Err(LaneError::InvalidPhase);
        }
        let frame = lane.suspensions.top()
            .ok_or(LaneError::Suspension(SuspensionError::NotFound))?;
        if frame.key != key {
            return Err(LaneError::Suspension(SuspensionError::NotTop));
        }
        if !matches!(frame.phase, SuspensionPhase::Selected { .. } | SuspensionPhase::Cancelled { .. }) {
            return Err(LaneError::Suspension(SuspensionError::InvalidPhase));
        }
        let resume_epoch = lane
            .resume_epoch
            .checked_add(1)
            .ok_or(LaneError::NoCapacity)?;
        if lane.external_tokens.len() >= max_depth {
            return Err(LaneError::Suspension(SuspensionError::Overflow));
        }
        // A resumed provider can request a callback. Reserve its transfer slot before entry;
        // once the provider has run, failure cannot be repaired by dropping its continuation.
        reserve(&mut lane.external_tokens)?;
        let resume = lane
            .suspensions
            .begin_resume(key)
            .map_err(LaneError::Suspension)?;
        lane.resume_epoch = resume_epoch;
        lane.phase = LanePhase::Running;
        self.set_running(Some(handle), RunningOp::BeginResume);
        Ok(resume)
    }

    pub fn rearm_running(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        completed_key: SuspensionKey,
        next_key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<(), LaneError> {
        self.rearm_running_owned(
            handle,
            reply_object,
            completed_key,
            next_key,
            admission_sequence,
            owner,
            continuation,
        )
        .map(|_previous| ())
        .map_err(|(error, _continuation)| error)
    }

    /// Preserve both continuations on rejected repark; return the replaced one on success.
    pub fn rearm_running_owned(
        &mut self,
        handle: LaneHandle,
        reply_object: u64,
        completed_key: SuspensionKey,
        next_key: SuspensionKey,
        admission_sequence: u64,
        owner: SuspensionOwner,
        continuation: C,
    ) -> Result<C, (LaneError, C)> {
        if matches!(next_key.kind, SuspensionKind::Receive | SuspensionKind::ServiceWait
            | SuspensionKind::RootMaintenance | SuspensionKind::NestedRestore | SuspensionKind::GuiCopyout) {
            return Err((LaneError::InvalidPhase, continuation));
        }
        if let Err(error) = self
            .validate_running(handle, reply_object)
            .and_then(|()| self.validate_dispatch_owner(handle, owner))
        {
            return Err((error, continuation));
        }
        if self.slots.iter().any(|slot| {
            slot.lane
                .as_ref()
                .is_some_and(|lane| lane.suspensions.get(next_key).is_some())
        }) {
            return Err((
                LaneError::Suspension(SuspensionError::DuplicateIdentity),
                continuation,
            ));
        }
        let lane = match self.lane_mut(handle) {
            Ok(lane) => lane,
            Err(error) => return Err((error, continuation)),
        };
        let previous = lane.suspensions
            .rearm_owned(
                completed_key,
                next_key,
                admission_sequence,
                owner,
                continuation,
            )
            .map_err(|(error, continuation)| (LaneError::Suspension(error), continuation))?;
        lane.phase = LanePhase::Suspended;
        self.set_running(None, RunningOp::Rearm);
        Ok(previous)
    }

}

#[cfg(test)]
impl<C, R: Clone> ComponentSuspensionLanes<C, R> {
    fn deliver_terminal_for_test(
        &mut self,
        lane: LaneHandle,
        reply: u64,
        key: SuspensionKey,
        owner: SuspensionOwner,
    ) -> Result<CompletedSuspension<C, R>, LaneError> {
        let identity = self.retain_terminal_running(lane, reply, key, owner, ())
            .map_err(|(error, ())| error)?;
        for stage in [
            TerminalStage::Output,
            TerminalStage::Context,
            TerminalStage::Publication,
            TerminalStage::Reply,
        ] {
            let mut attempt = self.begin_terminal_stage(identity, reply, stage)?;
            self.record_terminal_stage(&mut attempt, reply, TerminalStageOutcome::Acknowledged)?;
        }
        Ok(self
            .finish_terminal(identity, reply, Ok(()))?
            .unwrap()
            .suspension)
    }
}

#[cfg(test)]
mod dispatch_identity_tests;

#[cfg(test)]
mod running_transition_tests;

#[cfg(test)]
mod kernel_owner_tests;

#[cfg(test)]
mod owned_continuation_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(dispatch_id: u64) -> SuspensionOwner {
        SuspensionOwner {
            provider_domain: 3,
            provider_generation: 7,
            caller: SuspensionCaller::Hosted(SuspensionHostedClient {
                client_pi: 2,
                client_generation: 11,
                client_tid: 24 + dispatch_id,
                client_badge: 4 + dispatch_id,
            }),
            dispatch_id,
        }
    }

    #[test]
    fn buried_provider_selection_waits_for_top_lpc() {
        let mut stack = ComponentSuspensionStack::new(4);
        let provider = SuspensionKey::provider_wait(1);
        let lpc = SuspensionKey::lpc_request(2);
        stack.admit(provider, 1, owner(1), "provider").unwrap();
        stack.admit(lpc, 2, owner(2), "lpc").unwrap();
        stack.select(provider, 0u32).unwrap();
        assert_eq!(stack.top_resume(), None);
        stack.select(lpc, 0u32).unwrap();
        stack.begin_resume(lpc).unwrap();
        stack.complete_dispatch(lpc, owner(2)).unwrap();
        assert_eq!(stack.top_resume().unwrap().key, provider);
    }

    #[test]
    fn buried_lpc_selection_waits_for_top_provider() {
        let mut stack = ComponentSuspensionStack::new(4);
        let lpc = SuspensionKey::lpc_request(1);
        let provider = SuspensionKey::provider_wait(2);
        stack.admit(lpc, 1, owner(1), "lpc").unwrap();
        stack.admit(provider, 2, owner(2), "provider").unwrap();
        stack.select(lpc, 7u32).unwrap();
        assert_eq!(stack.top_resume(), None);
        stack.select(provider, 8u32).unwrap();
        stack.begin_resume(provider).unwrap();
        stack.complete_dispatch(provider, owner(2)).unwrap();
        assert_eq!(stack.top_resume().unwrap().completion, 7);
    }

    #[test]
    fn same_dispatch_rearms_across_kinds_without_growing() {
        let mut stack = ComponentSuspensionStack::new(2);
        let first = SuspensionKey::lpc_request(1);
        let second = SuspensionKey::provider_wait(2);
        stack.admit(first, 1, owner(1), 10u64).unwrap();
        stack.select(first, 0u32).unwrap();
        stack.begin_resume(first).unwrap();
        stack.rearm(first, second, 2, owner(1), 11).unwrap();
        assert_eq!(stack.len(), 1);
        assert_eq!(stack.top().unwrap().continuation, 11);
        assert!(matches!(
            stack.top().unwrap().phase,
            SuspensionPhase::Waiting
        ));
    }

    #[test]
    fn duplicate_key_or_dispatch_owner_is_rejected() {
        let mut stack = ComponentSuspensionStack::<u64, u32>::new(4);
        let key = SuspensionKey::provider_wait(1);
        stack.admit(key, 1, owner(1), 1).unwrap();
        assert_eq!(
            stack.admit(key, 2, owner(2), 2),
            Err(SuspensionError::DuplicateIdentity)
        );
        assert_eq!(
            stack.admit(SuspensionKey::lpc_request(2), 2, owner(1), 2),
            Err(SuspensionError::DuplicateIdentity)
        );
    }

    #[test]
    fn select_cancel_and_resume_are_exactly_once() {
        let mut stack = ComponentSuspensionStack::new(2);
        let key = SuspensionKey::lpc_request(1);
        stack.admit(key, 1, owner(1), 9u64).unwrap();
        stack.select(key, 5u32).unwrap();
        assert_eq!(stack.select(key, 5), Err(SuspensionError::InvalidPhase));
        stack.cancel(key, 6).unwrap();
        let resume = stack.begin_resume(key).unwrap();
        assert!(resume.cancelled);
        assert_eq!(resume.completion, 6);
        assert_eq!(stack.begin_resume(key), Err(SuspensionError::InvalidPhase));
        assert_eq!(
            stack.complete_dispatch(key, owner(1)).unwrap().continuation,
            9
        );
        assert!(stack.is_empty());
    }

    #[test]
    fn wrong_owner_cannot_complete_or_rearm() {
        let mut stack = ComponentSuspensionStack::new(2);
        let key = SuspensionKey::provider_wait(1);
        stack.admit(key, 1, owner(1), 1u64).unwrap();
        stack.select(key, 0u32).unwrap();
        stack.begin_resume(key).unwrap();
        assert_eq!(
            stack.complete_dispatch(key, owner(2)),
            Err(SuspensionError::InvalidIdentity)
        );
        assert_eq!(
            stack.rearm(key, SuspensionKey::lpc_request(2), 2, owner(2), 2),
            Err(SuspensionError::InvalidPhase)
        );
    }

    #[test]
    fn buried_cancellation_preserves_lifo_order() {
        let mut stack = ComponentSuspensionStack::new(3);
        let outer = SuspensionKey::provider_wait(1);
        let inner = SuspensionKey::lpc_request(2);
        stack.admit(outer, 1, owner(1), 1u64).unwrap();
        stack.admit(inner, 2, owner(2), 2u64).unwrap();
        stack.cancel(outer, 0xC000_0120u32).unwrap();
        assert_eq!(stack.top_resume(), None);
        stack.select(inner, 0).unwrap();
        stack.begin_resume(inner).unwrap();
        stack.complete_dispatch(inner, owner(2)).unwrap();
        assert!(stack.top_resume().unwrap().cancelled);
    }

    #[test]
    fn teardown_scope_is_generation_exact() {
        let mut stack = ComponentSuspensionStack::<u64, u32>::new(4);
        let key = SuspensionKey::provider_wait(1);
        stack.admit(key, 1, owner(1), 1).unwrap();
        assert!(!stack.contains_scope(SuspensionScope::Process {
            domain: 3,
            provider_generation: 7,
            client_pi: 2,
            client_generation: 10,
        }));
        assert_eq!(
            stack.next_cancellable_in_scope(SuspensionScope::Thread {
                domain: 3,
                provider_generation: 7,
                client_pi: 2,
                client_generation: 11,
                client_tid: 25,
                client_badge: 5,
            }),
            Some(key)
        );
    }

    #[test]
    fn overflow_and_rollback_preserve_owned_state() {
        let mut stack = ComponentSuspensionStack::<u64, u32>::new(1);
        let key = SuspensionKey::provider_wait(1);
        stack.admit(key, 1, owner(1), 77).unwrap();
        assert_eq!(
            stack.admit(SuspensionKey::lpc_request(2), 2, owner(2), 88),
            Err(SuspensionError::Overflow)
        );
        assert_eq!(stack.rollback_admission(key).unwrap(), 77);
        assert!(stack.is_empty());
    }

    #[test]
    fn invalid_identity_fails_closed() {
        let mut stack = ComponentSuspensionStack::<u64, u32>::new(2);
        assert_eq!(
            stack.admit(SuspensionKey::lpc_request(0), 1, owner(1), 1),
            Err(SuspensionError::InvalidIdentity)
        );
        assert_eq!(
            stack.admit(SuspensionKey::lpc_request(1), 0, owner(1), 1),
            Err(SuspensionError::InvalidIdentity)
        );
        let mut invalid = owner(1);
        invalid.provider_generation = 0;
        assert_eq!(
            stack.admit(SuspensionKey::lpc_request(1), 1, invalid, 1),
            Err(SuspensionError::InvalidIdentity)
        );
    }

    fn binding(id: u64) -> LaneBinding {
        LaneBinding {
            executor_id: 0x100 + id,
            receive_endpoint: 0x200 + id,
            reply_object: 0x300 + id,
        }
    }

    #[test]
    fn selected_lane_resumes_past_an_unrelated_permanent_waiter() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(4, 4);
        let winlogon = lanes.allocate(binding(1)).unwrap();
        let desktop = lanes.allocate(binding(2)).unwrap();
        let lpc = SuspensionKey::lpc_request(1);
        let provider = SuspensionKey::provider_wait(2);

        lanes
            .begin_dispatch(winlogon, binding(1).reply_object)
            .unwrap();
        lanes
            .admit_running(winlogon, binding(1).reply_object, lpc, 1, owner(1), 10u64)
            .unwrap();
        lanes
            .begin_dispatch(desktop, binding(2).reply_object)
            .unwrap();
        lanes
            .admit_running(desktop, binding(2).reply_object, provider, 2, owner(2), 20)
            .unwrap();

        lanes.select(lpc, 0u32).unwrap();
        assert_eq!(lanes.total_suspensions(), 2);
        assert_eq!(lanes.locate(lpc).map(|(lane, _)| lane), Some(winlogon));
        assert_eq!(lanes.frames().count(), 2);
        let ready = lanes.next_resumable().unwrap();
        assert_eq!(ready.lane, winlogon);
        assert_eq!(ready.suspension.key, lpc);
        lanes
            .begin_resume(winlogon, binding(1).reply_object, lpc)
            .unwrap();
        assert_eq!(
            lanes
                .deliver_terminal_for_test(winlogon, binding(1).reply_object, lpc, owner(1))
                .unwrap()
                .continuation,
            10
        );
        assert_eq!(lanes.phase(winlogon), Ok(LanePhase::Idle));
        assert_eq!(lanes.phase(desktop), Ok(LanePhase::Suspended));
        assert_eq!(lanes.suspension_count(desktop), Ok(1));
    }

    #[test]
    fn eligibility_skips_rejected_oldest_and_keeps_oldest_valid_sibling() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(3, 2);
        let mut handles = alloc::vec::Vec::new();
        // Allocation order differs from admission order to exercise sequence-based selection.
        for id in 1..=3 {
            handles.push(lanes.allocate(binding(id)).unwrap());
        }
        for (index, sequence) in [(0, 1), (1, 3), (2, 2)] {
            let lane = handles[index];
            let reply = binding(index as u64 + 1).reply_object;
            let key = SuspensionKey::lpc_request(sequence);
            lanes.begin_dispatch(lane, reply).unwrap();
            lanes.admit_running(lane, reply, key, sequence, owner(sequence), sequence).unwrap();
            lanes.select(key, sequence as u32).unwrap();
        }
        let rejected = lanes.top(handles[0]).unwrap().unwrap().clone();
        let ready = lanes.next_resumable_if(|frame| frame.continuation != 1).unwrap();
        assert_eq!(ready.lane, handles[2]);
        assert_eq!(ready.suspension.key, SuspensionKey::lpc_request(2));
        assert_eq!(lanes.top(handles[0]).unwrap(), Some(&rejected));
        assert_eq!(lanes.phase(handles[0]), Ok(LanePhase::Suspended));
        assert_eq!(lanes.running(), None);
        assert_eq!(lanes.next_resumable().unwrap().lane, handles[0]);
    }

    #[test]
    fn eligibility_rejecting_every_top_preserves_frames_and_phases() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(2, 2);
        let first = lanes.allocate(binding(1)).unwrap();
        let second = lanes.allocate(binding(2)).unwrap();
        for (id, lane) in [(1, first), (2, second)] {
            let key = SuspensionKey::provider_wait(id);
            lanes.begin_dispatch(lane, binding(id).reply_object).unwrap();
            lanes.admit_running(lane, binding(id).reply_object, key, id, owner(id), id).unwrap();
            lanes.select(key, id as u32).unwrap();
        }
        let first_before = lanes.top(first).unwrap().unwrap().clone();
        let second_before = lanes.top(second).unwrap().unwrap().clone();
        let mut examined = 0;
        assert_eq!(lanes.next_resumable_if(|_| { examined += 1; false }), None);
        assert_eq!(examined, 2);
        assert_eq!(lanes.total_suspensions(), 2);
        assert_eq!(lanes.top(first).unwrap(), Some(&first_before));
        assert_eq!(lanes.top(second).unwrap(), Some(&second_before));
        assert_eq!(lanes.phase(first), Ok(LanePhase::Suspended));
        assert_eq!(lanes.phase(second), Ok(LanePhase::Suspended));
        assert_eq!(lanes.running(), None);
        assert_eq!(lanes.next_resumable().unwrap().lane, first);
    }

    #[test]
    fn rejecting_inner_top_never_admits_eligible_outer_frame() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(1, 3);
        let lane = lanes.allocate(binding(1)).unwrap();
        let reply = binding(1).reply_object;
        let outer = SuspensionKey::lpc_request(1);
        let inner = SuspensionKey::provider_wait(2);
        lanes.begin_dispatch(lane, reply).unwrap();
        lanes.admit_running(lane, reply, outer, 1, owner(1), 10u64).unwrap();
        lanes.select(outer, 7u32).unwrap();
        lanes.begin_resume(lane, reply, outer).unwrap();
        lanes.admit_running(lane, reply, inner, 2, owner(2), 20).unwrap();
        let mut examined = alloc::vec::Vec::new();
        assert_eq!(lanes.next_resumable_if(|frame| { examined.push(frame.key); true }), None);
        assert!(examined.is_empty());
        lanes.select(inner, 8).unwrap();
        let before = lanes.top(lane).unwrap().unwrap().clone();
        assert_eq!(lanes.next_resumable_if(|frame| {
            examined.push(frame.key);
            frame.key == outer
        }), None);
        assert_eq!(examined, [inner]);
        assert_eq!(lanes.top(lane).unwrap(), Some(&before));
        assert_eq!(lanes.suspension_count(lane), Ok(2));
        assert_eq!(lanes.next_resumable().unwrap().suspension.key, inner);
    }

    #[test]
    fn eligibility_does_not_run_while_any_lane_is_running() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(2, 2);
        let suspended = lanes.allocate(binding(1)).unwrap();
        let running = lanes.allocate(binding(2)).unwrap();
        let key = SuspensionKey::lpc_request(1);
        lanes.begin_dispatch(suspended, binding(1).reply_object).unwrap();
        lanes.admit_running(suspended, binding(1).reply_object, key, 1, owner(1), 10u64).unwrap();
        lanes.select(key, 0u32).unwrap();
        lanes.begin_dispatch(running, binding(2).reply_object).unwrap();
        assert_eq!(lanes.next_resumable_if(|_| panic!("running provider excludes selection")), None);
        assert_eq!(lanes.phase(running), Ok(LanePhase::Running));
        assert_eq!(lanes.phase(suspended), Ok(LanePhase::Suspended));
        lanes.finish_dispatch(running, binding(2).reply_object).unwrap();
        assert_eq!(lanes.next_resumable_if(|_| true), lanes.next_resumable());
    }

    #[test]
    fn reparked_lane_does_not_mask_a_selected_sibling() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(3, 3);
        let first = lanes.allocate(binding(1)).unwrap();
        let sibling = lanes.allocate(binding(2)).unwrap();
        let first_wait = SuspensionKey::lpc_request(1);
        let sibling_wait = SuspensionKey::provider_wait(2);
        let rearmed_wait = SuspensionKey::lpc_request(3);

        lanes.begin_dispatch(first, binding(1).reply_object).unwrap();
        lanes
            .admit_running(first, binding(1).reply_object, first_wait, 1, owner(1), 10u64)
            .unwrap();
        lanes
            .begin_dispatch(sibling, binding(2).reply_object)
            .unwrap();
        lanes
            .admit_running(
                sibling,
                binding(2).reply_object,
                sibling_wait,
                2,
                owner(2),
                20,
            )
            .unwrap();
        lanes.select(first_wait, 7u32).unwrap();
        lanes.select(sibling_wait, 8u32).unwrap();

        let first_resume = lanes.next_resumable().unwrap();
        assert_eq!(first_resume.lane, first);
        lanes
            .begin_resume(first, binding(1).reply_object, first_wait)
            .unwrap();
        lanes
            .rearm_running(
                first,
                binding(1).reply_object,
                first_wait,
                rearmed_wait,
                3,
                owner(1),
                30,
            )
            .unwrap();

        assert_eq!(lanes.phase(first), Ok(LanePhase::Suspended));
        assert_eq!(lanes.top(first).unwrap().unwrap().key, rearmed_wait);
        let sibling_resume = lanes.next_resumable().unwrap();
        assert_eq!(sibling_resume.lane, sibling);
        assert_eq!(sibling_resume.suspension.key, sibling_wait);
    }

    #[test]
    fn selected_outer_frame_still_waits_for_its_same_lane_top() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(2, 4);
        let lane = lanes.allocate(binding(1)).unwrap();
        let outer = SuspensionKey::lpc_request(1);
        let inner = SuspensionKey::provider_wait(2);

        lanes.begin_dispatch(lane, binding(1).reply_object).unwrap();
        lanes
            .admit_running(lane, binding(1).reply_object, outer, 1, owner(1), 10u64)
            .unwrap();
        lanes.select(outer, 7u32).unwrap();
        lanes
            .begin_resume(lane, binding(1).reply_object, outer)
            .unwrap();
        lanes
            .admit_running(lane, binding(1).reply_object, inner, 2, owner(2), 20)
            .unwrap();

        assert_eq!(lanes.next_resumable(), None);
        lanes.select(inner, 8).unwrap();
        assert_eq!(lanes.next_resumable().unwrap().suspension.key, inner);
    }

    #[test]
    fn running_token_serializes_shared_component_state() {
        let mut lanes = ComponentSuspensionLanes::<u64, u32>::new(2, 2);
        let first = lanes.allocate(binding(1)).unwrap();
        let second = lanes.allocate(binding(2)).unwrap();
        lanes
            .begin_dispatch(first, binding(1).reply_object)
            .unwrap();
        assert_eq!(
            lanes.begin_dispatch(second, binding(2).reply_object),
            Err(LaneError::Busy)
        );
        lanes
            .finish_dispatch(first, binding(1).reply_object)
            .unwrap();
        lanes
            .begin_dispatch(second, binding(2).reply_object)
            .unwrap();
        assert_eq!(lanes.running(), Some(second));
    }

    #[test]
    fn physical_growth_is_requested_only_when_all_existing_lanes_are_retained() {
        let mut lanes = ComponentSuspensionLanes::<u64, u32>::new(3, 2);
        let first = lanes.allocate(binding(1)).unwrap();
        let second = lanes.allocate(binding(2)).unwrap();
        assert!(!lanes.needs_idle_lane());

        lanes.begin_dispatch(first, binding(1).reply_object).unwrap();
        assert!(!lanes.needs_idle_lane());
        lanes
            .admit_running(
                first,
                binding(1).reply_object,
                SuspensionKey::lpc_request(1),
                1,
                owner(1),
                10u64,
            )
            .unwrap();
        assert!(!lanes.needs_idle_lane());
        lanes.begin_dispatch(second, binding(2).reply_object).unwrap();
        lanes
            .admit_running(
                second,
                binding(2).reply_object,
                SuspensionKey::provider_wait(2),
                2,
                owner(2),
                20,
            )
            .unwrap();
        assert!(lanes.needs_idle_lane());

        lanes.allocate(binding(3)).unwrap();
        assert!(!lanes.needs_idle_lane());
    }

    #[test]
    fn provider_growth_is_not_blocked_by_another_providers_idle_lane() {
        let mut lanes = ComponentSuspensionLanes::<u64, u32>::new(3, 2);
        let provider_lane = lanes.allocate(binding(1)).unwrap();
        let _unrelated_idle = lanes.allocate(binding(2)).unwrap();
        lanes
            .begin_dispatch(provider_lane, binding(1).reply_object)
            .unwrap();
        lanes
            .admit_running(
                provider_lane,
                binding(1).reply_object,
                SuspensionKey::provider_wait(1),
                1,
                owner(1),
                10,
            )
            .unwrap();

        assert!(!lanes.needs_idle_lane());
        assert!(lanes.can_add_lane());
        lanes.allocate(binding(3)).unwrap();
        assert!(!lanes.can_add_lane());
    }

    #[test]
    fn external_callback_parking_hands_the_token_to_an_idle_lane() {
        let mut lanes = ComponentSuspensionLanes::<u64, u32>::new(2, 3);
        let first = lanes.allocate(binding(1)).unwrap();
        let second = lanes.allocate(binding(2)).unwrap();
        assert_eq!(lanes.next_idle().map(|(lane, _)| lane), Some(first));
        lanes
            .begin_dispatch(first, binding(1).reply_object)
            .unwrap();
        assert_eq!(lanes.next_idle(), None);
        assert_eq!(
            lanes.suspend_running(first, binding(1).reply_object, 0),
            Err(LaneError::InvalidIdentity)
        );
        lanes
            .suspend_running(first, binding(1).reply_object, 0xA)
            .unwrap();
        assert_eq!(lanes.external_depth(first), Ok(1));
        assert_eq!(lanes.external_top(first), Ok(Some(0xA)));
        assert_eq!(lanes.next_idle().map(|(lane, _)| lane), Some(second));
        lanes
            .begin_dispatch(second, binding(2).reply_object)
            .unwrap();
        lanes
            .finish_dispatch(second, binding(2).reply_object)
            .unwrap();
        assert_eq!(
            lanes.resume_external(first, binding(1).reply_object, 0xB),
            Err(LaneError::InvalidPhase)
        );
        lanes
            .resume_external(first, binding(1).reply_object, 0xA)
            .unwrap();
        lanes
            .suspend_running(first, binding(1).reply_object, 0xB)
            .unwrap();
        assert_eq!(lanes.external_depth(first), Ok(2));
        assert_eq!(
            lanes.resume_external(first, binding(1).reply_object, 0xA),
            Err(LaneError::InvalidPhase)
        );
        lanes
            .resume_external(first, binding(1).reply_object, 0xB)
            .unwrap();
        lanes
            .complete_external(first, binding(1).reply_object, 0xB)
            .unwrap();
        assert_eq!(lanes.phase(first), Ok(LanePhase::Suspended));
        assert_eq!(lanes.external_top(first), Ok(Some(0xA)));
        lanes
            .resume_external(first, binding(1).reply_object, 0xA)
            .unwrap();
        lanes
            .repark_external(first, binding(1).reply_object, 0xA)
            .unwrap();
        lanes
            .resume_external(first, binding(1).reply_object, 0xA)
            .unwrap();
        lanes
            .complete_external(first, binding(1).reply_object, 0xA)
            .unwrap();
        assert_eq!(lanes.phase(first), Ok(LanePhase::Idle));
    }

    #[test]
    fn independent_callback_lanes_unwind_in_either_completion_order() {
        for order in [[0, 1], [1, 0]] {
            let mut lanes = ComponentSuspensionLanes::<u64, u32>::new(2, 2);
            let handles = [lanes.allocate(binding(1)).unwrap(), lanes.allocate(binding(2)).unwrap()];
            let replies = [binding(1).reply_object, binding(2).reply_object];
            let outer = [0xA1, 0xB1];
            let inner = [0xA2, 0xB2];
            for i in 0..2 {
                lanes.begin_dispatch(handles[i], replies[i]).unwrap();
                lanes.suspend_running(handles[i], replies[i], outer[i]).unwrap();
            }
            assert_eq!(lanes.allocate(binding(3)), Err(LaneError::NoCapacity));
            assert_eq!(lanes.next_idle(), None);

            for i in 0..2 {
                lanes.resume_external(handles[i], replies[i], outer[i]).unwrap();
                lanes.suspend_running(handles[i], replies[i], inner[i]).unwrap();
            }
            for i in order {
                let peer = 1 - i;
                assert!(lanes.resume_external(handles[i], replies[peer], inner[i]).is_err());
                assert_eq!(
                    lanes.resume_external(handles[i], replies[i], inner[peer]),
                    Err(LaneError::InvalidPhase)
                );
                assert_eq!(lanes.external_top(handles[i]), Ok(Some(inner[i])));
                assert_eq!(lanes.external_depth(handles[i]), Ok(2));
                let peer_top = lanes.external_top(handles[peer]).unwrap();
                let peer_depth = lanes.external_depth(handles[peer]).unwrap();
                for token in [inner[i], outer[i]] {
                    lanes.resume_external(handles[i], replies[i], token).unwrap();
                    lanes.complete_external(handles[i], replies[i], token).unwrap();
                    assert_eq!(lanes.external_top(handles[peer]), Ok(peer_top));
                    assert_eq!(lanes.external_depth(handles[peer]), Ok(peer_depth));
                }
                assert_eq!(lanes.phase(handles[i]), Ok(LanePhase::Idle));
            }
            assert_eq!(lanes.external_depth(handles[0]), Ok(0));
            assert_eq!(lanes.external_depth(handles[1]), Ok(0));
        }
    }

    #[test]
    fn component_completion_preserves_an_outer_callback_suspension() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(1, 3);
        let lane = lanes.allocate(binding(1)).unwrap();
        let outer = SuspensionKey::provider_wait(1);

        lanes.begin_dispatch(lane, binding(1).reply_object).unwrap();
        lanes
            .admit_running(lane, binding(1).reply_object, outer, 1, owner(1), 10u64)
            .unwrap();
        lanes.select(outer, 7u32).unwrap();
        lanes
            .begin_resume(lane, binding(1).reply_object, outer)
            .unwrap();
        lanes
            .suspend_running(lane, binding(1).reply_object, 0xCA11_BACC)
            .unwrap();
        assert_eq!(lanes.suspension_count(lane), Ok(1));
        assert_eq!(lanes.external_depth(lane), Ok(1));

        lanes
            .resume_external(lane, binding(1).reply_object, 0xCA11_BACC)
            .unwrap();
        let reply = binding(1).reply_object;
        let terminal = lanes.retain_external_terminal_running(
            lane, reply, outer, owner(1), 0xBEEF, (),
        ).unwrap();
        assert_eq!(lanes.external_top(lane), Ok(Some(0xCA11_BACC)));
        for stage in [TerminalStage::Output, TerminalStage::Context,
            TerminalStage::Publication, TerminalStage::Reply] {
            let mut attempt = lanes.begin_terminal_stage(terminal, reply, stage).unwrap();
            lanes.record_terminal_stage(&mut attempt, reply, TerminalStageOutcome::Acknowledged).unwrap();
        }
        let retired = lanes.finish_terminal(terminal, reply, Ok(())).unwrap().unwrap();
        assert_eq!(retired.suspension.continuation, 10);
        assert_eq!(lanes.phase(lane), Ok(LanePhase::Suspended));
        assert_eq!(lanes.external_top(lane), Ok(Some(0xBEEF)));
        assert_eq!(lanes.next_idle(), None);

        lanes
            .resume_external(lane, binding(1).reply_object, 0xBEEF)
            .unwrap();
        lanes
            .replace_external_running(lane, binding(1).reply_object, 0xBEEF, 0xF00D)
            .unwrap();
        lanes
            .resume_external(lane, binding(1).reply_object, 0xF00D)
            .unwrap();
        lanes
            .complete_external(lane, binding(1).reply_object, 0xF00D)
            .unwrap();
        assert_eq!(lanes.external_top(lane), Ok(Some(0xCA11_BACC)));
        lanes
            .resume_external(lane, binding(1).reply_object, 0xCA11_BACC)
            .unwrap();
        lanes
            .retire_external_running(lane, binding(1).reply_object, 0xCA11_BACC)
            .unwrap();
        lanes
            .finish_dispatch(lane, binding(1).reply_object)
            .unwrap();
        assert_eq!(lanes.phase(lane), Ok(LanePhase::Idle));
    }

    #[test]
    fn callback_return_transfers_directly_to_a_provider_wait() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(1, 3);
        let lane = lanes.allocate(binding(1)).unwrap();
        let wait = SuspensionKey::provider_wait(0x77);

        lanes.begin_dispatch(lane, binding(1).reply_object).unwrap();
        lanes
            .suspend_running(lane, binding(1).reply_object, 0xCA11_BACC)
            .unwrap();
        lanes
            .resume_external(lane, binding(1).reply_object, 0xCA11_BACC)
            .unwrap();
        lanes
            .transfer_external_to_suspension_running(
                lane,
                binding(1).reply_object,
                0xCA11_BACC,
                wait,
                1,
                owner(1),
                42u64,
            )
            .unwrap();

        assert_eq!(lanes.phase(lane), Ok(LanePhase::Suspended));
        assert_eq!(lanes.external_depth(lane), Ok(0));
        assert_eq!(lanes.suspension_count(lane), Ok(1));
        assert_eq!(lanes.next_idle(), None);
        lanes.select(wait, 7u32).unwrap();
        lanes
            .begin_resume(lane, binding(1).reply_object, wait)
            .unwrap();
        let completed = lanes
            .deliver_terminal_for_test(lane, binding(1).reply_object, wait, owner(1))
            .unwrap();
        assert_eq!(completed.continuation, 42);
        assert_eq!(lanes.phase(lane), Ok(LanePhase::Idle));
    }

    #[test]
    fn wrong_reply_object_and_stale_generation_fail_closed() {
        let mut lanes = ComponentSuspensionLanes::<u64, u32>::new(1, 2);
        let first = lanes.allocate(binding(1)).unwrap();
        assert_eq!(
            lanes.begin_dispatch(first, binding(2).reply_object),
            Err(LaneError::WrongBinding)
        );
        lanes
            .begin_dispatch(first, binding(1).reply_object)
            .unwrap();
        lanes
            .finish_dispatch(first, binding(1).reply_object)
            .unwrap();
        lanes.release(first, binding(1).reply_object).unwrap();

        let second = lanes.allocate(binding(2)).unwrap();
        assert_eq!(second.index, first.index);
        assert_ne!(second.generation, first.generation);
        assert_eq!(lanes.binding(first), Err(LaneError::StaleGeneration));
    }

    #[test]
    fn duplicate_bindings_keys_and_capacity_are_rejected() {
        let mut lanes = ComponentSuspensionLanes::<u64, u32>::new(2, 2);
        let first = lanes.allocate(binding(1)).unwrap();
        let mut duplicate = binding(2);
        duplicate.reply_object = binding(1).reply_object;
        assert_eq!(lanes.allocate(duplicate), Err(LaneError::DuplicateBinding));
        let second = lanes.allocate(binding(2)).unwrap();
        assert_eq!(lanes.allocate(binding(3)), Err(LaneError::NoCapacity));

        let key = SuspensionKey::lpc_request(1);
        lanes
            .begin_dispatch(first, binding(1).reply_object)
            .unwrap();
        lanes
            .admit_running(first, binding(1).reply_object, key, 1, owner(1), 10u64)
            .unwrap();
        lanes
            .begin_dispatch(second, binding(2).reply_object)
            .unwrap();
        assert_eq!(
            lanes.admit_running(second, binding(2).reply_object, key, 2, owner(2), 20),
            Err(LaneError::Suspension(SuspensionError::DuplicateIdentity))
        );
        assert_eq!(
            lanes.admit_running(
                second,
                binding(2).reply_object,
                SuspensionKey::provider_wait(2),
                2,
                owner(1),
                20,
            ),
            Err(LaneError::Suspension(SuspensionError::DuplicateIdentity))
        );
    }

    #[test]
    fn rearm_and_scope_teardown_remain_lane_exact() {
        let mut lanes = ComponentSuspensionLanes::<_, _, ()>::new(2, 2);
        let lane = lanes.allocate(binding(1)).unwrap();
        let lpc = SuspensionKey::lpc_request(1);
        let provider = SuspensionKey::provider_wait(2);
        lanes.begin_dispatch(lane, binding(1).reply_object).unwrap();
        lanes
            .admit_running(lane, binding(1).reply_object, lpc, 1, owner(1), 10u64)
            .unwrap();
        lanes.select(lpc, 0u32).unwrap();
        lanes
            .begin_resume(lane, binding(1).reply_object, lpc)
            .unwrap();
        lanes
            .rearm_running(
                lane,
                binding(1).reply_object,
                lpc,
                provider,
                2,
                owner(1),
                11,
            )
            .unwrap();

        let scope = SuspensionScope::Thread {
            domain: 3,
            provider_generation: 7,
            client_pi: 2,
            client_generation: 11,
            client_tid: 25,
            client_badge: 5,
        };
        assert!(lanes.contains_scope(scope));
        assert_eq!(
            lanes.next_cancellable_in_scope(scope),
            Some((lane, provider))
        );
        lanes.cancel(provider, 0xC000_0120).unwrap();
        assert!(lanes.next_resumable().unwrap().suspension.cancelled);
    }

    #[test]
    fn lane_address_layout_resolves_only_owned_stack_ranges() {
        let layout = LaneAddressLayout {
            base: 0x1000_0000,
            stride: 0x40_000,
            stack_bytes: 0x20_000,
            ipc_buffer_offset: 0x20_000,
            capacity: 3,
        };
        assert!(layout.is_valid());
        assert_eq!(
            layout.ipc_buffer_for_stack_pointer(0x1000_0000),
            Some(0x1002_0000)
        );
        assert_eq!(
            layout.ipc_buffer_for_stack_pointer(0x1004_1234),
            Some(0x1006_0000)
        );
        assert_eq!(layout.ipc_buffer_for_stack_pointer(0x1002_0000), None);
        assert_eq!(layout.ipc_buffer_for_stack_pointer(0x100c_0000), None);
        assert_eq!(layout.ipc_buffer_for_stack_pointer(0x0fff_ffff), None);
        assert_eq!(
            layout.stack_bounds_for_stack_pointer(0x1004_1234),
            Some((0x1004_0000, 0x1006_0000))
        );
        assert_eq!(
            layout.stack_bounds_for_stack_pointer(0x1005_ffff),
            Some((0x1004_0000, 0x1006_0000))
        );
        assert_eq!(layout.stack_bounds_for_stack_pointer(0x1006_0000), None);
        assert_eq!(layout.stack_bounds_for_stack_pointer(0x100c_0000), None);
        assert_eq!(layout.stack_bounds_for_stack_pointer(0x0fff_ffff), None);
    }

    #[test]
    fn lane_stack_window_rejects_overflowing_final_extent() {
        let layout = LaneAddressLayout {
            base: u64::MAX - 0xfff,
            stride: 0x3000,
            stack_bytes: 0x2000,
            ipc_buffer_offset: 0x2000,
            capacity: 1,
        };
        assert_eq!(layout.stack_bounds_for_stack_pointer(layout.base), None);
    }
}
