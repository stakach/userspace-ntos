//! Pure hosted-process runtime VA layout helpers.
//!
//! The executive owns seL4 caps, page-table installation, and the concrete address map. This crate
//! owns only the checked arithmetic: assigning a process index to a scratch/mirror lane and proving
//! that those lanes do not overlap.

#![no_std]

extern crate alloc;

pub mod cancel_safe_queue;
mod hosted_irq_arena;
mod hosted_irq_bank;
mod irq_target_bank;
pub use irq_target_bank::HostedIrqTargetBank;
mod hosted_irq_service_reply;
mod interrupt_grant_selection;
pub use interrupt_grant_selection::{
    select_interrupt_grant, InterruptGrant, InterruptGrantRequest, InterruptGrantScope,
    InterruptGrantSelectionError,
};
mod hosted_irq_cr8_source;
mod hosted_irq_call_stack;
mod badge_census;
pub mod badge_ssn_census;
mod shared_receive_census;
pub mod turn_phase_clock;
mod timer_deadline_census;
mod untyped_handle;
pub use untyped_handle::reference_by_first_owner;
mod work_deadline;
pub mod work_item_workers;
mod driver_service_path;
pub use driver_service_path::{
    dll_initialize_registry_path, driver_registry_path, driver_service_of_registry_path,
};
pub use work_deadline::WorkDeadline;
mod boot_milestone_watch;
mod progress_deferral;
mod installer_progress_deferral;
mod setup_read_progress_deferral;
mod setup_read_stage_sample;
mod hosted_file_phase_diagnostic;
mod section_map_phase_sampler;
pub use section_map_phase_sampler::{
    SectionMapIdentity, SectionMapPhase, SectionMapPhaseSampler, SectionMapSample,
};
mod hosted_file_rpc_phase;
mod hosted_install_pipe_diagnostic;
mod installer_syscall_span;
mod root_service_gap;
mod start_menu_phase;
mod start_thread_call_timing;
mod usercrit_owner_probe;
pub use usercrit_owner_probe::UserCritOwnerWitness;
mod root_gap_route;
mod root_gap_file_rpc;
pub use root_gap_file_rpc::{GapFileRpcDispatch, GapFileRpcEntry, GapFileRpcGroup,
    GapFileRpcIdentity, GapFileRpcRefusal, GapFileRpcRoute, GapFileRpcSnapshot,
    GapFileRpcTickets, GapFileRpcWallMarks, RootGapFileRpcLedger};
mod setup_owner_census;
mod sampled_sc_interval;
pub use sampled_sc_interval::{sampled_sc_context_signature, sampled_sc_interval,
    SampledScInterval, SampledScObservation};
mod hosted_thread_parked_census;
pub use hosted_thread_parked_census::{
    hosted_thread_parked_census, HostedThreadParkState, HostedThreadParkedCensus,
};
mod setup_registry_write_receipt;
mod installer_fault_receipt;
mod primary_alias_activation;
mod native_block_stage_sample;
mod hosted_dma_grant;
pub use hosted_dma_grant::{
    dma_grant_after_adapter_acquire, dma_grant_after_bank_refresh, DmaGrantEvidence,
};
mod native_cache_claim_drain;
mod file_redrive;
mod mounted_completion_pass;
mod retained_system_fold_phase;
mod driver_load_receipt;
mod dxg_registration;
mod ndis6_export_policy;
pub use ndis6_export_policy::{Ndis6Argument, Ndis6Effect};
mod contiguous_ram;
mod provider_export_worker;
pub mod retained_dispatch_context;
mod ordinary_irp_lane;
pub use ordinary_irp_lane::{
    in_flight_caller_reply, nested_create_uses_ready_worker, parks_file_caller,
    queued_admission_candidates, select_ordinary_irp_lane, DispatchProgress, InFlightCallers,
    InFlightReply, OrdinaryIrpLane, OrdinaryPrimaryDisposition, QueuedIrp,
    select_control_lane, worker_claim_after_return, worker_lane_dispatches_major,
    ClaimAfterReturn, ControlLane, WorkerIrpClaim,
    select_worker_lane, WorkerDomain, WorkerLaneDecision, WorkerLanePhase, WorkerLaneRequest,
    WorkerLaneSnapshot,
};
mod driver_load_slice;
pub use driver_load_slice::{driver_load_step, DriverLoadSliceEnd, DriverLoadStep};
mod connect_submit;
pub use connect_submit::{ConnectStageEnd, ConnectSubmitNext, ConnectSubmitStage};
mod caller_marshal;
mod gop_bar_projection;
mod mmio_request;
mod hosted_driver_thread_object;
mod hosted_current_thread_kpcr;
mod hosted_event_projection;
mod hosted_lane_dereference;
mod event_terminal_receipt;
mod win32k_bulk_stage;
mod rpc_op6_trace;
mod rpc_op6_client_capture;
mod wait_owner_latency;
mod root_receive_idle_probe;
mod hosted_pool_lock;
mod registry_create;
mod device_reply_lock;

pub use win32k_bulk_stage::{
    Win32kBulkDispatchIdentity, Win32kBulkLayout, Win32kBulkLease, Win32kBulkLeaseState,
    Win32kBulkMapFailure, Win32kBulkOwner,
    Win32kBulkStageError, Win32kBulkStages,
};

pub use driver_load_receipt::{DriverLoadPhase, RetainedEffectState};
pub use installer_syscall_span::{CensusEpochGate, CloseUnmapRuntimeTotals, InstallerFaultTicket, InstallerSyscallSpans, LongestGap, OpenCloseGap, OpenCloseGapSampleBudget, PairedRuntimeSample, RuntimeSample, SpanOwner, SpanSample, SpanSnapshot, SsnTotal, TransitionPairTotal, OPEN_CLOSE_GAP_THRESHOLD_100NS};
pub use root_service_gap::{CounterDelta, HotIoCost, HotProcessCost, HotProcessDelta,
    HotProcessRank, RootGapBaselineBudget, RootGapObservation, RootRuntimeDelta,
    RootServiceGapLedger, classify_runtime_delta, exact_dispatch_generation, rank_hot_process_deltas,
    top_counter_deltas};
pub use start_menu_phase::{OPEN_START_MENU_MESSAGE, StartMenuPhase, StartMenuPositionCompletion,
    StartMenuPositionEvent, StartMenuPositionObservation, StartMenuRequest,
    StartMenuWindowIdentity, StartMenuWindowRoles, StartMenuPositionWindow,
    StartMenuGeometry, StartMenuGeometryCall, StartMenuGeometryResult,
    StartMenuGeometryReceipt, StartMenuGeometryRefusal, StartMenuGeometryTrace};
pub use start_thread_call_timing::{CallToken, HandlerState, OpenCallObservation, OpenCallPhase, ReplyKey, ReplyReceipt, ReplyToPositionGap, SettledState,
    StartCallEnvelope, StartThreadCallTiming, TimingInterval, TimingIntervalKind, TimingRefusal,
    TimingSnapshot, ConfirmedCallBySsn, ConfirmedCallDurations, ConfirmedCallSummary,
    CONFIRMED_CALL_AGGREGATE_CAPACITY};
pub use root_gap_route::{GapFileRoute, GapIoDisposition, GapIoKind, GapIoObservation,
    GapRouteEntry, GapRouteKey, GapRouteSnapshot, GapRouteStats, RootGapRouteLedger};
pub use setup_owner_census::{OwnerTableCost, SetupOwnerCensusGate, SetupOwnerIdentity,
    SetupWaitedApplication, select_unique_waited_application,
    SetupOwnerPairValidity, SetupOwnerReceipt, SetupOwnerSample, top_owner_table_delta};
pub use setup_registry_write_receipt::{
    AckedSetupWrite, BatchDurableRange, SetupValueName, SetupWriteCandidate, SetupWriteStorage,
};
pub use installer_fault_receipt::{InstallerFaultReceipt, InstallerFaultReceipts};
pub use primary_alias_activation::{
    classify_alias_registration_status, AliasRetryDisposition,
    PrimaryAliasActivation, PrimaryAliasOwner, PrimaryAliasPhase,
};
pub use contiguous_ram::{ContiguousRamCachePolicy, ContiguousRamError, ContiguousRamLayout, ContiguousRamOwner,
    ContiguousRamPrepareTable, ContiguousRamReceipt, ContiguousRamRequest,
    ContiguousRamLeaseBank, ContiguousRamLease, ContiguousRamLeaseSource,
    ContiguousRamPublishedMapping, ContiguousRamProjectedMapping};
pub use caller_marshal::{
    classify_hosted_caller_arguments, hosted_wddm_bridge_send_ioctl_marshal_policy,
    HostedCallerArgument, HostedCallerMarshalError,
};
pub use dxg_registration::{
    dxg_recommendation_settle_admitted,
    dxg_contiguous_dependent_admitted,
    dxg_scanout_dependent_admitted,
    dxg_scanout_provider_admitted,
    dxg_stop_device_admitted,
    DxgAllocationAliasKey, DxgAllocationCallbackDisposition,
    DxgAllocationCookieRetirement,
    DxgCallbackSlot, DxgCallbackSlots,
    DxgChildRelationsLayout, DxgDdiSignature, DxgEnumVidPnRequest,
    DxgIsSupportedVidPnRequest,
    DxgSetTimingsRequest,
    DxgSourceVisibilityRequest,
    DxgRecommendationRequest, DxgVidPnInterfaceLayout, DxgVidPnPathLayout,
    DxgVidPnMethodRouteKey, DxgVidPnTableKind,
    DxgContextAliasKey, DxgContextCookieRetirement,
    DxgCreateAllocationLayout, DxgCreateContextLayout, DxgCreateDeviceLayout,
    DxgDestroyAllocationLayout,
    DxgCreateProcessLayout, DxgDeviceAliasKey,
    DxgDeviceCookieRetirement,
    DxgDriverCapsLayout, DxgFixedQueryLayout, DxgNodeMetadataLayout, DxgStandardAllocationLayout,
    DxgProcessAliasKey,
    DxgNullProcessCredits, DxgProcessCookieRetirement, DxgProcessFreeRoute,
    dxg_query_restores_nested_pointer,
    dxg_query_output_regions_disjoint,
    DxgEntryAuthority, DxgInitializationData, DxgQueryAdapterInfoPrefix,
    DxgSegmentQueryLayout,
    DxgInitializationDataError, DxgPdoAliasAuthority, DxgRegistrationKey, DxgSourceDriverObject,
    DxgStartInterface, DxgStartInterfaceCallbacks, DxgStartInterfaceError,
};
pub use provider_export_worker::{HostedProviderExportCompletion, HostedProviderWorkerIdentity,
    HostedWorkerBankLayout, classify_hosted_provider_export_completion,
    hosted_provider_export_worker_phase, HostedProviderExportPumpEnd,
    HostedProviderExportWorkerPhase,
    hosted_instance_lane, hosted_lane_irql_address, hosted_resource_projection_bank, KPCR_IRQL,
    interrupt_lock_irql_matches,
    select_hosted_provider_export_worker, HostedInstanceLane, hosted_provider_export_needs_worker,
    hosted_provider_worker_admissible};
pub use gop_bar_projection::{GopBarProjection, GopLegacyVgaPortAuthority,
    GopPciBarAuthority};
pub use mmio_request::{MmioRequest, MmioRequestAuthority, MmioRequestBacking, MmioRequestError,
    MmioRequestLedger, MmioRequestOwner, MmioRequestPhase, MmioRequestReceipt,
    PoolOwnedRamSource};
pub use hosted_driver_thread_object::{HostedDriverThreadObjectKey,
    HostedDriverThreadObjectRecord};
pub use hosted_current_thread_kpcr::{
    HostedCurrentThreadKpcr, KPCR_CURRENT_THREAD, KPCR_PROCESSOR_NUMBER,
};
pub use hosted_event_projection::{HostedEventProjectionKey, HostedEventProjectionLifetime,
    HostedEventWaitDelivery};
pub use hosted_lane_dereference::{HostedDereferenceObjectKind, HostedLaneDeferredDeletions,
    HostedLaneDereference};
pub use event_terminal_receipt::EventTerminalReceiptSampler;
pub use rpc_op6_trace::{RpcOp6ExchangeTracker, RpcOp6TraceCounts};
pub use rpc_op6_client_capture::{RpcCaptureDirection, RpcCaptureEvent, RpcClientKey, RpcOp6ClientCapture, RPC_SAMPLE_CAP};
pub use wait_owner_latency::{
    WaitLatencyCounters, WaitLatencyError, WaitLatencyInterval, WaitLatencyKey,
    WaitLatencyLedger, WaitLatencyLive, WaitLatencyOwner, WaitLatencyPhase,
    WaitLatencyRole, WaitLatencySample, WaitLatencyThreadIdentity,
};
pub use root_receive_idle_probe::{RootReceiveIdleObservation, RootReceiveIdleProbe};
pub use device_reply_lock::{
    acquire_device_reply_lock, admit_dpc_over_device_reply_lock, device_reply_holder,
    release_device_reply_lock, DeviceReplyAcquire, DeviceReplyDpcAdmission, DeviceReplyRelease,
};
pub use registry_create::{
    registry_create_status, request_registry_create, REGISTRY_CREATE_AGAIN,
};
pub use hosted_pool_lock::{
    acquire_as_component, admit_root_pool_lock, release_hosted_pool_lock, request_past_pool_holder,
    try_acquire_hosted_pool_lock, LET_HOLDER_RUN, HolderHandoff, HostedPoolLockHolder, RootPoolRefusal,
    RootPoolRefusalReason, HOSTED_POOL_BUSY, HOSTED_POOL_LOCK_FREE, ROOT_POOL_HANDOFF_ROUNDS,
};

pub use hosted_irq_arena::{
    decode_hosted_irq_transport_message, HostedIrqArena, HostedIrqArenaConfig,
    HostedIrqArenaControl, HostedIrqArenaError, HostedIrqArenaLayout, HostedIrqArenaResult,
    HostedIrqContentionSnapshot,
    HostedIrqArenaToken, HostedIrqDispatchCommand, HostedIrqDispatchKind, HostedIrqDispatchPage,
    HostedIrqFaultKind, HostedIrqFaultRecord, HostedIrqGrantIdentity, HostedIrqLaneDirection,
    HostedIrqLaneIdentity, HostedIrqServiceCommand, HostedIrqServiceCursor,
    HostedIrqReadyService, HostedIrqServiceContinuation,
    HostedIrqServiceKind, HostedIrqServicePage,
    HostedIrqIrpBank, HostedIrqIrpBankError, HostedIrqIrpBankMapper,
    HostedIrqIrpBankTransfer, HostedIrqIrpPoolPin, HostedIrqRootBankMapper,
    HostedIrqIrpDispatchOwner, HostedIrqIrpSourceIdentity, HostedIrqIrpTargetDisposition,
    HostedIrqIrpTargetReply, HostedIrqProjectedBindReply,
    HostedIrqProjectedTargetGrant, HostedIrqRetainedIrp, HostedIrqRetainedIrpSlot,
    HostedIrqPendingScanCursor,
    IRP_BANK_REQUEST_OFFSET,
    HostedIrqTransaction, HostedIrqTransactionClass, HostedIrqTransportMessage,
    HOSTED_IRQ_ARENA_ARGUMENT_CAP, HOSTED_IRQ_ARENA_BYTES, HOSTED_IRQ_ARENA_DEPTH,
    HOSTED_IRQ_ARENA_MAGIC, HOSTED_IRQ_ARENA_MARSHAL_BYTES, HOSTED_IRQ_ARENA_PAGE_COUNT,
    HOSTED_IRQ_ARENA_RESULT_CAP, HOSTED_IRQ_ARENA_VERSION,
};
pub use hosted_irq_bank::HostedIrqPrivateBankLayout;
pub use hosted_irq_service_reply::advance_authenticated_irq_session_reply;
pub use hosted_irq_cr8_source::{HostedIrqCr8Source, select_hosted_irq_cr8_source};
pub use hosted_irq_call_stack::{
    validate_hosted_irq_call_pop, validate_hosted_irq_call_push, HostedIrqCallFrame,
    HostedIrqCallStackError,
};
pub use badge_census::{
    BadgeCensusSource, BADGE_CENSUS_SLOTS, DIRECT_BADGE_SLOTS, GUARD_OR_ISR_SLOT,
    HOSTED_IRQ_SLOT, OVERFLOW_SLOT, TIMER_SLOT,
};
pub use shared_receive_census::{SharedReceiveCensus, SharedReceiveOwner, SharedReceiveReturn, SharedReceiveSample};
pub use timer_deadline_census::{TimerDeadlineCensus, TimerDeadlineSample};
pub use boot_milestone_watch::{BootMilestoneWatch, MilestoneVerdict};
pub use progress_deferral::ProgressDeferralBudget;
pub use installer_progress_deferral::{InstallerOwner, InstallerProgressDeferral};
pub use setup_read_progress_deferral::SetupReadProgressDeferral;
pub use setup_read_stage_sample::SetupReadStageSampler;
pub use hosted_file_phase_diagnostic::{FilePhaseIdentity, FilePhaseCounts, HostedFilePhaseDiagnostic, LocalFilePhaseDurations, LocalFilePhaseMarks, NpfsDispatchDurations, NpfsDispatchMarks, NpfsCallbackDiagnostic, NpfsCallbackIdentity, NpfsCallbackCounts, NpfsMajor, NpfsPoolRetireDurations, NpfsPoolRetireMarks};
pub use hosted_file_rpc_phase::{HostedFileRpcCounts, HostedFileRpcDiagnostic,
    HostedFileRpcDurations, HostedFileRpcIdentity, HostedFileRpcMarks};
pub use hosted_install_pipe_diagnostic::{is_install_pipe_name, InstallChildIdentity, InstallDeviceEnumOpen, InstallPipeCounts, InstallPipeDiagnostic, InstallPipeIdentity, InstallPipeObservation, InstallPipeTerminal};
pub use native_block_stage_sample::{NativeBlockStageObservation, NativeBlockStageOwner, NativeBlockStageSample,
    NativeBlockStageSampler};
pub use native_cache_claim_drain::{drain_cached_claims, CacheClaimStep};
pub use file_redrive::redrive_files_after_call;
pub use mounted_completion_pass::service_mounted_around_io_pump;
pub use retained_system_fold_phase::RetainedSystemFoldPhase;

pub const PAGE_SIZE: u64 = 0x1000;
pub const PAGE_TABLE_SPAN: u64 = 0x20_0000;
pub const HOSTED_PROVIDER_IMPORT_THUNK_LEN: usize = 55;
pub const HOSTED_DXG_REGISTRATION_THUNK_LEN: usize = HOSTED_PROVIDER_IMPORT_THUNK_LEN + 6;
pub const HOSTED_PROVIDER_CALLBACK_THUNK_LEN: usize = 55;
pub const HOSTED_PROVIDER_IMPORT_THUNK_SLOT_LEN: u64 = 64;
pub const HOSTED_PROVIDER_EXPORT_ARG_CAP: usize = 12;
pub const NDIS_MINIPORT_CHARACTERISTICS_CALLBACK_CAP: usize = 25;
pub const NDIS_MINIPORT_CHARACTERISTICS_CALLBACK_BASE_X64: u64 = 0x08;
pub const NDIS_MINIPORT_CHARACTERISTICS_CALLBACK_STRIDE_X64: u64 = 0x08;
pub const NDIS30_MINIPORT_CHARACTERISTICS_LEN_X64: u64 = 0x70;
pub const NDIS40_MINIPORT_CHARACTERISTICS_LEN_X64: u64 = 0x88;
pub const NDIS50_MINIPORT_CHARACTERISTICS_LEN_X64: u64 = 0xb8;
pub const NDIS51_MINIPORT_CHARACTERISTICS_LEN_X64: u64 = 0xf0;
pub const NDIS_MINIPORT_INTERRUPT_LEN_X64: u64 = 0x98;
pub const NDIS_MINIPORT_TIMER_LEN_X64: u64 = 0xa0;
pub const NDIS_MINIPORT_BLOCK_MINIPORT_ADAPTER_CONTEXT_OFFSET_X64: u64 = 0x18;
pub const NDIS_MINIPORT_BLOCK_MINIPORT_NAME_OFFSET_X64: u64 = 0x20;
pub const NDIS_MINIPORT_BLOCK_ETH_DB_OFFSET_X64: u64 = 0x190;
pub const NDIS_MINIPORT_BLOCK_PACKET_INDICATE_HANDLER_OFFSET_X64: u64 = 0x1b0;
pub const NDIS_MINIPORT_BLOCK_SEND_COMPLETE_HANDLER_OFFSET_X64: u64 = 0x1b8;
pub const NDIS_MINIPORT_BLOCK_SEND_RESOURCES_HANDLER_OFFSET_X64: u64 = 0x1c0;
pub const NDIS_MINIPORT_BLOCK_RESET_COMPLETE_HANDLER_OFFSET_X64: u64 = 0x1c8;
pub const NDIS_MINIPORT_BLOCK_ETH_RX_INDICATE_HANDLER_OFFSET_X64: u64 = 0x280;
pub const NDIS_MINIPORT_BLOCK_ETH_RX_COMPLETE_HANDLER_OFFSET_X64: u64 = 0x298;
pub const NDIS_MINIPORT_BLOCK_STATUS_HANDLER_OFFSET_X64: u64 = 0x2b0;
pub const NDIS_MINIPORT_BLOCK_STATUS_COMPLETE_HANDLER_OFFSET_X64: u64 = 0x2b8;
pub const NDIS_MINIPORT_BLOCK_TD_COMPLETE_HANDLER_OFFSET_X64: u64 = 0x2c0;
pub const NDIS_MINIPORT_BLOCK_QUERY_COMPLETE_HANDLER_OFFSET_X64: u64 = 0x2c8;
pub const NDIS_MINIPORT_BLOCK_SET_COMPLETE_HANDLER_OFFSET_X64: u64 = 0x2d0;
pub const DC21X4_ADAPTER_CURRENT_INTERRUPT_MASK_OFFSET_X64: u64 = 0x0c;
pub const DC21X4_ADAPTER_FLAGS_OFFSET_X64: u64 = 0x14;
pub const DC21X4_ADAPTER_INTERRUPT_STATUS_OFFSET_X64: u64 = 0x18;
pub const DC21X4_ADAPTER_CURRENT_RBD_OFFSET_X64: u64 = 0x118;
pub const DC21X4_ADAPTER_HEAD_RBD_OFFSET_X64: u64 = 0x120;
pub const DC21X4_ADAPTER_TAIL_RBD_OFFSET_X64: u64 = 0x128;
pub const NDIS_PROTOCOL_CHARACTERISTICS_CALLBACK_CAP: usize = 19;
pub const NDIS_PROTOCOL_CHARACTERISTICS_NAME_OFFSET_X64: u64 = 0x58;
pub const NDIS30_PROTOCOL_CHARACTERISTICS_LEN_X64: u64 = 0x68;
pub const NDIS40_PROTOCOL_CHARACTERISTICS_LEN_X64: u64 = 0x90;
pub const NDIS50_PROTOCOL_CHARACTERISTICS_LEN_X64: u64 = 0xd0;

/// Exact lifetime authority for an object projected between two hosted driver domains.
///
/// Runtime instance slots and component virtual addresses are reusable. Bridge objects therefore
/// retain both domain generations and must validate this authority before resolving either side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderObjectOwner {
    pub provider_domain_id: u64,
    pub provider_domain_cookie: u64,
    pub dependent_domain_id: u64,
    pub dependent_domain_cookie: u64,
}

impl HostedProviderObjectOwner {
    pub const fn new(
        provider_domain_id: u64,
        provider_domain_cookie: u64,
        dependent_domain_id: u64,
        dependent_domain_cookie: u64,
    ) -> Option<Self> {
        if provider_domain_id == 0
            || provider_domain_cookie == 0
            || dependent_domain_id == 0
            || dependent_domain_cookie == 0
        {
            return None;
        }
        Some(Self {
            provider_domain_id,
            provider_domain_cookie,
            dependent_domain_id,
            dependent_domain_cookie,
        })
    }

    pub const fn provider_matches(self, domain_id: u64, cookie: u64) -> bool {
        self.provider_domain_id == domain_id && self.provider_domain_cookie == cookie
    }

    pub const fn dependent_matches(self, domain_id: u64, cookie: u64) -> bool {
        self.dependent_domain_id == domain_id && self.dependent_domain_cookie == cookie
    }

    pub const fn pair_matches(
        self,
        provider_domain_id: u64,
        provider_domain_cookie: u64,
        dependent_domain_id: u64,
        dependent_domain_cookie: u64,
    ) -> bool {
        self.provider_matches(provider_domain_id, provider_domain_cookie)
            && self.dependent_matches(dependent_domain_id, dependent_domain_cookie)
    }
}

/// Retry-safe progress for a bridge record that owns up to 64 independently releasable resources.
/// A failed release keeps its bit pending; successful resources are not released again on retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderReleaseProgress {
    pending: u64,
}

impl HostedProviderReleaseProgress {
    pub const fn new(pending: u64) -> Self {
        Self { pending }
    }

    pub const fn pending(self) -> u64 {
        self.pending
    }

    pub const fn is_complete(self) -> bool {
        self.pending == 0
    }

    pub fn add_pending(&mut self, mask: u64) {
        self.pending |= mask;
    }

    pub fn release_with(&mut self, mut release: impl FnMut(u32) -> bool) -> bool {
        let mut remaining = self.pending;
        while remaining != 0 {
            let bit = remaining.trailing_zeros();
            let mask = 1u64 << bit;
            if release(bit) {
                self.pending &= !mask;
            }
            remaining &= !mask;
        }
        self.is_complete()
    }
}

/// Generation-bearing ownership state for a callback object backed by one embedded work item.
///
/// A queued work item may requeue itself after the provider has dequeued it, but the same embedded
/// queue entry cannot be queued twice. The raw callback address remains owned until the provider's
/// wrapper routine has returned, which is later than the dependent callback's own return.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedOneShotCallbackState {
    next_generation: u64,
    schedule_in_flight: u64,
    queued_generation: u64,
    active_generation: u64,
    callback_observed: bool,
    indeterminate: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedOneShotCallbackToken {
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedOneShotCallbackError {
    Busy,
    GenerationExhausted,
    Indeterminate,
    InvalidToken,
    InvalidTransition,
}

impl HostedOneShotCallbackState {
    pub const fn new() -> Self {
        Self {
            next_generation: 0,
            schedule_in_flight: 0,
            queued_generation: 0,
            active_generation: 0,
            callback_observed: false,
            indeterminate: false,
        }
    }

    pub fn begin_schedule(
        &mut self,
    ) -> Result<HostedOneShotCallbackToken, HostedOneShotCallbackError> {
        if self.indeterminate {
            return Err(HostedOneShotCallbackError::Indeterminate);
        }
        if self.schedule_in_flight != 0 || self.queued_generation != 0 {
            return Err(HostedOneShotCallbackError::Busy);
        }
        let generation = self
            .next_generation
            .checked_add(1)
            .filter(|generation| *generation != 0)
            .ok_or(HostedOneShotCallbackError::GenerationExhausted)?;
        self.next_generation = generation;
        self.schedule_in_flight = generation;
        Ok(HostedOneShotCallbackToken { generation })
    }

    pub fn cancel_schedule(
        &mut self,
        token: HostedOneShotCallbackToken,
    ) -> Result<(), HostedOneShotCallbackError> {
        if self.schedule_in_flight != token.generation {
            return Err(HostedOneShotCallbackError::InvalidToken);
        }
        self.schedule_in_flight = 0;
        Ok(())
    }

    pub fn commit_schedule(
        &mut self,
        token: HostedOneShotCallbackToken,
    ) -> Result<(), HostedOneShotCallbackError> {
        if self.indeterminate {
            return Err(HostedOneShotCallbackError::Indeterminate);
        }
        if self.schedule_in_flight != token.generation || self.queued_generation != 0 {
            return Err(HostedOneShotCallbackError::InvalidToken);
        }
        self.schedule_in_flight = 0;
        self.queued_generation = token.generation;
        Ok(())
    }

    pub fn mark_schedule_indeterminate(
        &mut self,
        token: HostedOneShotCallbackToken,
    ) -> Result<(), HostedOneShotCallbackError> {
        if self.schedule_in_flight != token.generation {
            return Err(HostedOneShotCallbackError::InvalidToken);
        }
        self.indeterminate = true;
        Ok(())
    }

    pub fn begin_provider_dispatch(
        &mut self,
    ) -> Result<HostedOneShotCallbackToken, HostedOneShotCallbackError> {
        if self.indeterminate {
            return Err(HostedOneShotCallbackError::Indeterminate);
        }
        if self.active_generation != 0 {
            return Err(HostedOneShotCallbackError::Busy);
        }
        if self.queued_generation == 0 {
            return Err(HostedOneShotCallbackError::InvalidTransition);
        }
        let generation = self.queued_generation;
        self.queued_generation = 0;
        self.active_generation = generation;
        self.callback_observed = false;
        Ok(HostedOneShotCallbackToken { generation })
    }

    pub fn observe_callback(
        &mut self,
        token: HostedOneShotCallbackToken,
    ) -> Result<(), HostedOneShotCallbackError> {
        if self.active_generation != token.generation {
            return Err(HostedOneShotCallbackError::InvalidToken);
        }
        if self.callback_observed {
            return Err(HostedOneShotCallbackError::InvalidTransition);
        }
        self.callback_observed = true;
        Ok(())
    }

    /// Completes the provider wrapper dispatch and reports whether the callback owner is quiescent.
    pub fn complete_provider_dispatch(
        &mut self,
        token: HostedOneShotCallbackToken,
    ) -> Result<bool, HostedOneShotCallbackError> {
        if self.indeterminate {
            return Err(HostedOneShotCallbackError::Indeterminate);
        }
        if self.active_generation != token.generation {
            return Err(HostedOneShotCallbackError::InvalidToken);
        }
        if !self.callback_observed {
            return Err(HostedOneShotCallbackError::InvalidTransition);
        }
        self.active_generation = 0;
        self.callback_observed = false;
        Ok(self.can_retire())
    }

    pub fn mark_provider_dispatch_indeterminate(
        &mut self,
        token: HostedOneShotCallbackToken,
    ) -> Result<(), HostedOneShotCallbackError> {
        if self.active_generation != token.generation {
            return Err(HostedOneShotCallbackError::InvalidToken);
        }
        self.indeterminate = true;
        Ok(())
    }

    pub const fn can_retire(self) -> bool {
        !self.indeterminate
            && self.schedule_in_flight == 0
            && self.queued_generation == 0
            && self.active_generation == 0
    }
}

impl Default for HostedOneShotCallbackState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedThunkSlotState {
    Free,
    Reserved,
    Live,
    Retiring,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedThunkSlotToken {
    pub index: u16,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedThunkSlotKey {
    pub owner: HostedProviderObjectOwner,
    pub purpose: u8,
    pub target: u64,
    pub discriminator: u64,
}

impl HostedThunkSlotKey {
    pub const fn new(
        owner: HostedProviderObjectOwner,
        purpose: u8,
        target: u64,
        discriminator: u64,
    ) -> Option<Self> {
        if purpose == 0 || target == 0 && discriminator == 0 {
            return None;
        }
        Some(Self {
            owner,
            purpose,
            target,
            discriminator,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedThunkSlot {
    pub state: HostedThunkSlotState,
    pub generation: u64,
    pub key: Option<HostedThunkSlotKey>,
    pub leases: u32,
}

impl HostedThunkSlot {
    pub const fn free() -> Self {
        Self {
            state: HostedThunkSlotState::Free,
            generation: 0,
            key: None,
            leases: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedThunkReservation {
    Existing(HostedThunkSlotToken),
    Reserved(HostedThunkSlotToken),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedThunkLeaseRelease {
    Retained { remaining: u32 },
    RetirementRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedThunkSlotError {
    Full,
    Busy,
    InvalidToken,
    GenerationExhausted,
    LeaseExhausted,
    OwnerNotQuiesced,
}

/// Allocation state for executable thunk slots.
///
/// Aborted reservations may be reused immediately because their address was never published. Each
/// successful lookup of an existing live key acquires another lease. Releasing a non-final lease
/// leaves the slot live; releasing the final lease moves it to `Retiring`. Retiring slots may only
/// return to `Free` after their exact owner is non-dispatchable and quiesced. The generation rejects
/// stale registry tokens; the quiescence requirement protects stale raw code pointers, which cannot
/// carry that generation themselves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedThunkSlotRegistry<const N: usize> {
    slots: [HostedThunkSlot; N],
    next_generation: u64,
}

impl<const N: usize> HostedThunkSlotRegistry<N> {
    pub const fn new() -> Self {
        Self {
            slots: [HostedThunkSlot::free(); N],
            next_generation: 1,
        }
    }

    pub const fn slots(&self) -> &[HostedThunkSlot; N] {
        &self.slots
    }

    pub fn reserve(
        &mut self,
        key: HostedThunkSlotKey,
    ) -> Result<HostedThunkReservation, HostedThunkSlotError> {
        self.reserve_with_limit(key, N)
    }

    pub fn reserve_with_limit(
        &mut self,
        key: HostedThunkSlotKey,
        limit: usize,
    ) -> Result<HostedThunkReservation, HostedThunkSlotError> {
        let limit = limit.min(N);
        for (index, slot) in self.slots[..limit].iter().copied().enumerate() {
            if slot.key != Some(key) {
                continue;
            }
            if index > u16::MAX as usize {
                return Err(HostedThunkSlotError::Full);
            }
            let token = HostedThunkSlotToken {
                index: index as u16,
                generation: slot.generation,
            };
            return match slot.state {
                HostedThunkSlotState::Live => {
                    let leases = slot
                        .leases
                        .checked_add(1)
                        .ok_or(HostedThunkSlotError::LeaseExhausted)?;
                    self.slots[index].leases = leases;
                    Ok(HostedThunkReservation::Existing(token))
                }
                HostedThunkSlotState::Reserved | HostedThunkSlotState::Retiring => {
                    Err(HostedThunkSlotError::Busy)
                }
                HostedThunkSlotState::Free => Err(HostedThunkSlotError::InvalidToken),
            };
        }
        let Some(index) = self.slots[..limit]
            .iter()
            .position(|slot| slot.state == HostedThunkSlotState::Free)
        else {
            return Err(HostedThunkSlotError::Full);
        };
        if index > u16::MAX as usize {
            return Err(HostedThunkSlotError::Full);
        }
        let generation = self.next_generation;
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .filter(|next| *next != 0)
            .ok_or(HostedThunkSlotError::GenerationExhausted)?;
        self.slots[index] = HostedThunkSlot {
            state: HostedThunkSlotState::Reserved,
            generation,
            key: Some(key),
            leases: 1,
        };
        Ok(HostedThunkReservation::Reserved(HostedThunkSlotToken {
            index: index as u16,
            generation,
        }))
    }

    /// Acquire every slot before publishing any thunk. A failed acquisition
    /// leaves no new reservation or additional lease behind.
    pub fn reserve_batch_with_limit(
        &mut self,
        keys: &[HostedThunkSlotKey],
        output: &mut [Option<HostedThunkReservation>],
        limit: usize,
    ) -> Result<(), HostedThunkSlotError> {
        if keys.len() != output.len() {
            return Err(HostedThunkSlotError::InvalidToken);
        }
        output.fill(None);
        for index in 0..keys.len() {
            match self.reserve_with_limit(keys[index], limit) {
                Ok(reservation) => output[index] = Some(reservation),
                Err(error) => {
                    for previous in (0..index).rev() {
                        match output[previous].take().expect("reserved prefix") {
                            HostedThunkReservation::Existing(token) => {
                                let _ = self.release(token, keys[previous]);
                            }
                            HostedThunkReservation::Reserved(token) => {
                                let _ = self.abort(token, keys[previous]);
                            }
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub fn available_with_limit(&self, limit: usize) -> usize {
        self.slots[..limit.min(N)]
            .iter()
            .filter(|slot| slot.state == HostedThunkSlotState::Free)
            .count()
    }

    pub fn commit(
        &mut self,
        token: HostedThunkSlotToken,
        key: HostedThunkSlotKey,
    ) -> Result<(), HostedThunkSlotError> {
        let slot = self.slot_mut(token, key)?;
        if slot.state != HostedThunkSlotState::Reserved || slot.leases != 1 {
            return Err(HostedThunkSlotError::InvalidToken);
        }
        slot.state = HostedThunkSlotState::Live;
        Ok(())
    }

    pub fn abort(
        &mut self,
        token: HostedThunkSlotToken,
        key: HostedThunkSlotKey,
    ) -> Result<(), HostedThunkSlotError> {
        let slot = self.slot_mut(token, key)?;
        if slot.state != HostedThunkSlotState::Reserved || slot.leases != 1 {
            return Err(HostedThunkSlotError::InvalidToken);
        }
        slot.state = HostedThunkSlotState::Free;
        slot.key = None;
        slot.leases = 0;
        Ok(())
    }

    pub fn release(
        &mut self,
        token: HostedThunkSlotToken,
        key: HostedThunkSlotKey,
    ) -> Result<HostedThunkLeaseRelease, HostedThunkSlotError> {
        let slot = self.slot_mut(token, key)?;
        if slot.state != HostedThunkSlotState::Live || slot.leases == 0 {
            return Err(HostedThunkSlotError::InvalidToken);
        }
        if slot.leases > 1 {
            slot.leases -= 1;
            return Ok(HostedThunkLeaseRelease::Retained {
                remaining: slot.leases,
            });
        }
        slot.leases = 0;
        slot.state = HostedThunkSlotState::Retiring;
        Ok(HostedThunkLeaseRelease::RetirementRequired)
    }

    pub fn finish_retire(
        &mut self,
        token: HostedThunkSlotToken,
        key: HostedThunkSlotKey,
        owner_quiesced: bool,
    ) -> Result<(), HostedThunkSlotError> {
        if !owner_quiesced {
            return Err(HostedThunkSlotError::OwnerNotQuiesced);
        }
        let slot = self.slot_mut(token, key)?;
        if slot.state != HostedThunkSlotState::Retiring || slot.leases != 0 {
            return Err(HostedThunkSlotError::InvalidToken);
        }
        slot.state = HostedThunkSlotState::Free;
        slot.key = None;
        Ok(())
    }

    pub fn is_live(&self, token: HostedThunkSlotToken, key: HostedThunkSlotKey) -> bool {
        self.slot(token, key)
            .is_some_and(|slot| slot.state == HostedThunkSlotState::Live && slot.leases != 0)
    }

    fn slot(
        &self,
        token: HostedThunkSlotToken,
        key: HostedThunkSlotKey,
    ) -> Option<&HostedThunkSlot> {
        let slot = self.slots.get(token.index as usize)?;
        (slot.generation == token.generation && slot.key == Some(key)).then_some(slot)
    }

    fn slot_mut(
        &mut self,
        token: HostedThunkSlotToken,
        key: HostedThunkSlotKey,
    ) -> Result<&mut HostedThunkSlot, HostedThunkSlotError> {
        let Some(slot) = self.slots.get_mut(token.index as usize) else {
            return Err(HostedThunkSlotError::InvalidToken);
        };
        if slot.generation != token.generation || slot.key != Some(key) {
            return Err(HostedThunkSlotError::InvalidToken);
        }
        Ok(slot)
    }
}

impl<const N: usize> Default for HostedThunkSlotRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeRange {
    pub base: u64,
    pub len: u64,
}

impl RuntimeRange {
    pub const fn new(base: u64, len: u64) -> Self {
        Self { base, len }
    }

    pub const fn end(self) -> Option<u64> {
        self.base.checked_add(self.len)
    }

    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    pub const fn overlaps(self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let Some(self_end) = self.end() else {
            return true;
        };
        let Some(other_end) = other.end() else {
            return true;
        };
        self.base < other_end && other.base < self_end
    }

    pub const fn contains(self, other: Self) -> bool {
        if other.is_empty() {
            return true;
        }
        let Some(self_end) = self.end() else {
            return false;
        };
        let Some(other_end) = other.end() else {
            return false;
        };
        self.base <= other.base && other_end <= self_end
    }

    pub const fn is_page_table_aligned(self) -> bool {
        self.base & (PAGE_TABLE_SPAN - 1) == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessRuntimeLayout {
    pub pi: usize,
    pub scratch_base: u64,
    pub env_scratch_va: u64,
    pub stack_mirror_va: u64,
    pub heap_mirror_va: u64,
}

impl ProcessRuntimeLayout {
    pub const fn scratch_range(self, scratch_len: u64) -> RuntimeRange {
        RuntimeRange::new(self.scratch_base, scratch_len)
    }

    pub const fn stack_range(self, stack_len: u64) -> RuntimeRange {
        RuntimeRange::new(self.stack_mirror_va, stack_len)
    }

    pub const fn env_range(self, env_len: u64) -> RuntimeRange {
        RuntimeRange::new(self.env_scratch_va, env_len)
    }

    pub const fn heap_range(self, heap_len: u64) -> RuntimeRange {
        RuntimeRange::new(self.heap_mirror_va, heap_len)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeLayoutError {
    InvalidPi,
    InvalidArena,
    InvalidStride,
    InvalidOffset,
    Overflow,
    OutsideArena,
    Overlap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedDriverImagePlan {
    pub primary_offset: u64,
    pub private_dependency_offset: u64,
    pub total_image_len: u64,
    pub total_frames: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedDriverImagePlanError {
    Overflow,
    ExceedsFrameCapacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderDomainDescriptor {
    pub image_offset: u64,
    pub image_len: u64,
    pub image_frames: u64,
    pub pool_base: u64,
    pub pool_frames: u64,
    pub export_call_gate: u64,
    pub provider_domain_id: u64,
    pub provider_domain_cookie: u64,
    pub provider_publication_cookie: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderDomainBinding {
    pub image_offset: u64,
    pub image_len: u64,
    pub image_frames: u64,
    pub pool_base: u64,
    pub pool_frames: u64,
    pub export_call_gate: u64,
    pub provider_domain_id: u64,
    pub provider_domain_cookie: u64,
    pub provider_publication_cookie: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderDomainStatus {
    Absent,
    MetadataOnly,
    Callable(HostedProviderDomainBinding),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderDomainError {
    ImageOffsetUnaligned,
    EmptyImage,
    EmptyImageFrames,
    ImageFrameCapacityOverflow,
    ImageExceedsFrames,
    EmptyPoolFrames,
    EmptyProviderDomainId,
    EmptyProviderDomainCookie,
    EmptyProviderPublicationCookie,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderExportCallPlan {
    pub export_call_gate: u64,
    pub provider_domain_id: u64,
    pub provider_domain_cookie: u64,
    pub provider_publication_cookie: u64,
    pub provider_export_rva: u64,
    pub provider_export_offset: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportCallError {
    Overflow,
    ExportOutsideImage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderImportBinding {
    PrivateDependencyRequired,
    ProviderDomainCall(HostedProviderExportCallPlan),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderImportBindingError {
    Domain(HostedProviderDomainError),
    Export(HostedProviderExportCallError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderImportThunkPlan {
    pub thunk_va: u64,
    pub thunk_offset: u64,
    pub export_call_gate: u64,
    pub provider_domain_id: u64,
    pub provider_domain_cookie: u64,
    pub provider_publication_cookie: u64,
    pub provider_export_rva: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderCallbackThunkPlan {
    pub thunk_va: u64,
    pub thunk_offset: u64,
    pub callback_gate: u64,
    pub callback_cookie: u64,
    pub provider_publication_cookie: u64,
    pub target_domain_id: u64,
    pub target_domain_cookie: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderImportThunkError {
    InvalidAuthority,
    Overflow,
    ThunkOutsideTable,
    OutputTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderArgumentMarshal {
    Scalar,
    ProviderHandle,
    CallerContext,
    CallerInDriverObject,
    CallerInDxgInitializationData,
    CallerInUnicodeString,
    CallerInAnsiString,
    CallerOutUnicodeStringFromSource {
        source_arg: u8,
    },
    CallerInBuffer {
        length_arg: u8,
    },
    CallerInArray {
        count_arg: u8,
        element_size: u8,
        count_width: u8,
    },
    CallerOutBuffer {
        length_arg: u8,
    },
    CallerOutFixed {
        bytes: u16,
    },
    CallerInMiniportCharacteristics {
        length_arg: u8,
    },
    CallerInProtocolCharacteristics {
        length_arg: u8,
    },
    CallerInNdisBuffer,
    CallerInPacket,
    CallerInOutPacket,
    CallerOutNdisPacket,
    CallerOutNdisBuffer {
        virtual_address_arg: u8,
        length_arg: u8,
    },
    CallerOutNdisBufferFromPacket,
    CallerOutNdisBufferVirtualAddress,
    CallerOutNdisConfigurationParameter,
    CallerOutNetworkAddress {
        length_arg: u8,
    },
    CallerInOutNdisWorkItem,
    CallerInOutRequest,
    CallerInOutResourceList {
        length_pointer_arg: u8,
    },
    CallerOutNdisDeviceProperty {
        kind: u8,
    },
    CallerInOutMiniportInterrupt,
    CallerInOutMiniportTimer {
        allow_create: bool,
    },
    CallerInMiniportTimerFunction,
    /// The routine for the moment the system stops, called with the context in `context_arg`.
    CallerInShutdownHandler {
        context_arg: u8,
    },
    CallerInPointerArray {
        count_arg: u8,
    },
    CallerInOutPacketArray {
        count_arg: u8,
    },
    CallerOutStatus,
    CallerOutHandle,
    CallerOutU8,
    CallerOutPointer,
    CallerOutIoPortRange {
        initial_port_arg: u8,
        length_arg: u8,
    },
    CallerOutMmioMapping {
        physical_address_arg: u8,
        length_arg: u8,
    },
    CallerOutDmaCommonBuffer {
        length_arg: u8,
    },
    CallerInDmaCommonBuffer {
        length_arg: u8,
        physical_address_arg: u8,
    },
    CallerOutU32,
    CallerInOutU32,
    CallerOutPhysicalAddress,
    /// A caller buffer the provider may read and write; its length is a ULONG argument.
    CallerInOutBuffer {
        length_arg: u8,
    },
    /// A fixed-size caller cell the provider may read and write.
    CallerInOutFixed {
        bytes: u16,
    },
    /// A structure of the NDIS 6 miniport interface.
    Ndis6(Ndis6Argument),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportSideEffect {
    None,
    DxgRegistration,
    DxgInterfaceCallback,
    DxgVidPnInterfaceQuery,
    DxgVidPnMethod,
    NdisInitializeWrapper,
    NdisTerminateWrapper,
    NdisMiniportRegistration,
    NdisMiniportAttributes,
    NdisProtocolRegistration,
    NdisProtocolDeregistration,
    /// The export gives the card a DMA adapter, or takes it away.
    NdisScatterGatherDma,
    NdisMiniportInterruptDeregistration,
    NdisShutdownRegistration,
    NdisShutdownDeregistration,
    NdisPacketFree,
    /// The miniport gives back a packet that ndis lent it.
    NdisPacketReturn,
    Ndis6(Ndis6Effect),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedProviderExportResultSemantics {
    NtStatus,
    Void,
    /// A BOOLEAN in the low byte of RAX.
    Boolean,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedProviderExportMarshalPolicy {
    pub argument_count: u8,
    pub stack_qwords: u8,
    pub side_effect: HostedProviderExportSideEffect,
    pub result_semantics: HostedProviderExportResultSemantics,
    pub args: [HostedProviderArgumentMarshal; HOSTED_PROVIDER_EXPORT_ARG_CAP],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NdisMiniportCharacteristicsLayout {
    pub required_len: u64,
    pub callback_count: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NdisMiniportCharacteristicsLayoutError {
    BadVersion,
    BufferTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NdisProtocolCharacteristicsLayout {
    pub required_len: u64,
    pub callback_count: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NdisProtocolCharacteristicsLayoutError {
    BadVersion,
    BufferTooSmall,
}

impl NdisMiniportCharacteristicsLayout {
    pub const fn callback_offset(self, index: usize) -> Option<u64> {
        if index >= self.callback_count as usize {
            return None;
        }
        let Some(offset) =
            (index as u64).checked_mul(NDIS_MINIPORT_CHARACTERISTICS_CALLBACK_STRIDE_X64)
        else {
            return None;
        };
        NDIS_MINIPORT_CHARACTERISTICS_CALLBACK_BASE_X64.checked_add(offset)
    }
}

pub fn ndis_miniport_characteristics_layout(
    major: u8,
    minor: u8,
    supplied_len: u64,
) -> Result<NdisMiniportCharacteristicsLayout, NdisMiniportCharacteristicsLayoutError> {
    let layout = match major {
        0x03 => NdisMiniportCharacteristicsLayout {
            required_len: NDIS30_MINIPORT_CHARACTERISTICS_LEN_X64,
            callback_count: 13,
        },
        0x04 => NdisMiniportCharacteristicsLayout {
            required_len: NDIS40_MINIPORT_CHARACTERISTICS_LEN_X64,
            callback_count: 16,
        },
        0x05 => match minor {
            0x00 => NdisMiniportCharacteristicsLayout {
                required_len: NDIS50_MINIPORT_CHARACTERISTICS_LEN_X64,
                callback_count: 22,
            },
            0x01 => NdisMiniportCharacteristicsLayout {
                required_len: NDIS51_MINIPORT_CHARACTERISTICS_LEN_X64,
                callback_count: 25,
            },
            _ => return Err(NdisMiniportCharacteristicsLayoutError::BadVersion),
        },
        _ => return Err(NdisMiniportCharacteristicsLayoutError::BadVersion),
    };
    if supplied_len < layout.required_len {
        return Err(NdisMiniportCharacteristicsLayoutError::BufferTooSmall);
    }
    Ok(layout)
}

impl NdisProtocolCharacteristicsLayout {
    pub const fn callback_offset(self, index: usize) -> Option<u64> {
        if index >= self.callback_count as usize {
            return None;
        }
        match index {
            0..=9 => Some(0x08 + (index as u64) * 0x08),
            10..=14 => Some(0x68 + ((index as u64) - 10) * 0x08),
            15..=18 => Some(0xb0 + ((index as u64) - 15) * 0x08),
            _ => None,
        }
    }
}

pub fn ndis_protocol_characteristics_layout(
    major: u8,
    minor: u8,
    supplied_len: u64,
) -> Result<NdisProtocolCharacteristicsLayout, NdisProtocolCharacteristicsLayoutError> {
    let layout = match major {
        0x03 => NdisProtocolCharacteristicsLayout {
            required_len: NDIS30_PROTOCOL_CHARACTERISTICS_LEN_X64,
            callback_count: 10,
        },
        0x04 => NdisProtocolCharacteristicsLayout {
            required_len: NDIS40_PROTOCOL_CHARACTERISTICS_LEN_X64,
            callback_count: 15,
        },
        0x05 => match minor {
            0x00 | 0x01 => NdisProtocolCharacteristicsLayout {
                required_len: NDIS50_PROTOCOL_CHARACTERISTICS_LEN_X64,
                callback_count: NDIS_PROTOCOL_CHARACTERISTICS_CALLBACK_CAP as u8,
            },
            _ => return Err(NdisProtocolCharacteristicsLayoutError::BadVersion),
        },
        _ => return Err(NdisProtocolCharacteristicsLayoutError::BadVersion),
    };
    if supplied_len < layout.required_len {
        return Err(NdisProtocolCharacteristicsLayoutError::BufferTooSmall);
    }
    Ok(layout)
}

fn ascii_eq_ignore_case(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut index = 0usize;
    while index < ab.len() {
        if ab[index].to_ascii_lowercase() != bb[index].to_ascii_lowercase() {
            return false;
        }
        index += 1;
    }
    true
}

fn export_policy(
    args: &[HostedProviderArgumentMarshal],
) -> Option<HostedProviderExportMarshalPolicy> {
    export_policy_with_effect_and_result(
        args,
        HostedProviderExportSideEffect::None,
        HostedProviderExportResultSemantics::NtStatus,
    )
}

fn void_export_policy(
    args: &[HostedProviderArgumentMarshal],
) -> Option<HostedProviderExportMarshalPolicy> {
    export_policy_with_effect_and_result(
        args,
        HostedProviderExportSideEffect::None,
        HostedProviderExportResultSemantics::Void,
    )
}

fn export_policy_with_side_effect(
    args: &[HostedProviderArgumentMarshal],
    side_effect: HostedProviderExportSideEffect,
) -> Option<HostedProviderExportMarshalPolicy> {
    export_policy_with_effect_and_result(
        args,
        side_effect,
        HostedProviderExportResultSemantics::NtStatus,
    )
}

/// The three x64 pointers passed by displib to the resolved DxgkInitialize
/// entry. The callback table has a version-selected readable prefix.
pub fn hosted_dxg_registration_marshal_policy() -> HostedProviderExportMarshalPolicy {
    use HostedProviderArgumentMarshal::*;
    export_policy_with_side_effect(
        &[CallerInDriverObject, CallerInUnicodeString, CallerInDxgInitializationData],
        HostedProviderExportSideEffect::DxgRegistration,
    )
    .expect("three Dxg registration arguments fit the provider call frame")
}

/// The pinned DXGK_INTERFACE AcquirePostDisplayOwnership callback accepts a
/// device handle and writes one DXGK_DISPLAY_INFORMATION (32 bytes).
pub fn hosted_dxg_acquire_post_display_marshal_policy() -> HostedProviderExportMarshalPolicy {
    use HostedProviderArgumentMarshal::*;
    export_policy_with_side_effect(
        &[Scalar, CallerOutFixed { bytes: 32 }],
        HostedProviderExportSideEffect::DxgInterfaceCallback,
    )
    .expect("two Dxg interface callback arguments fit the provider call frame")
}

/// DxgkCbQueryVidPnInterface returns a provider-owned function table. The
/// executive projects its methods before the output cell is copied back.
pub fn hosted_dxg_query_vidpn_interface_marshal_policy() -> HostedProviderExportMarshalPolicy {
    use HostedProviderArgumentMarshal::*;
    export_policy_with_side_effect(
        &[Scalar, Scalar, CallerOutFixed { bytes: 8 }],
        HostedProviderExportSideEffect::DxgVidPnInterfaceQuery,
    )
    .expect("three VidPN query arguments fit the provider call frame")
}

/// Nested VIDPN_MGR entrypoints are validated and marshalled by the typed
/// executive VidPN projection. Their raw arguments must not be forwarded.
pub fn hosted_dxg_vidpn_method_marshal_policy(
    argument_count: u8,
) -> Option<HostedProviderExportMarshalPolicy> {
    if argument_count == 0 || argument_count > 4 { return None; }
    export_policy_with_side_effect(
        &[HostedProviderArgumentMarshal::Scalar; 4][..argument_count as usize],
        HostedProviderExportSideEffect::DxgVidPnMethod,
    )
}

fn export_policy_with_effect_and_result(
    args: &[HostedProviderArgumentMarshal],
    side_effect: HostedProviderExportSideEffect,
    result_semantics: HostedProviderExportResultSemantics,
) -> Option<HostedProviderExportMarshalPolicy> {
    if args.len() > HOSTED_PROVIDER_EXPORT_ARG_CAP {
        return None;
    }
    let mut all = [HostedProviderArgumentMarshal::Scalar; HOSTED_PROVIDER_EXPORT_ARG_CAP];
    let mut index = 0usize;
    while index < args.len() {
        all[index] = args[index];
        index += 1;
    }
    Some(HostedProviderExportMarshalPolicy {
        argument_count: args.len() as u8,
        stack_qwords: args.len().saturating_sub(4) as u8,
        side_effect,
        result_semantics,
        args: all,
    })
}

const HOSTED_PROVIDER_EXPORT_POLICY_DLLS: [&str; 1] = ["ndis.sys"];

pub fn hosted_provider_has_export_marshal_policies(provider_dll: &str) -> bool {
    let mut index = 0usize;
    while index < HOSTED_PROVIDER_EXPORT_POLICY_DLLS.len() {
        if ascii_eq_ignore_case(provider_dll, HOSTED_PROVIDER_EXPORT_POLICY_DLLS[index]) {
            return true;
        }
        index += 1;
    }
    false
}

pub fn hosted_provider_export_marshal_policy(
    provider_dll: &str,
    export_name: &str,
) -> Option<HostedProviderExportMarshalPolicy> {
    use HostedProviderArgumentMarshal::*;

    if !hosted_provider_has_export_marshal_policies(provider_dll) {
        return None;
    }

    match export_name {
        "NdisMInitializeScatterGatherDma" => export_policy_with_side_effect(
            &[ProviderHandle, Scalar, Scalar],
            HostedProviderExportSideEffect::NdisScatterGatherDma,
        ),
        "NdisInitializeWrapper" => export_policy_with_effect_and_result(
            &[
                CallerOutHandle,
                CallerInDriverObject,
                CallerInUnicodeString,
                Scalar,
            ],
            HostedProviderExportSideEffect::NdisInitializeWrapper,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisMRegisterMiniport" => export_policy_with_side_effect(
            &[
                ProviderHandle,
                CallerInMiniportCharacteristics { length_arg: 2 },
                Scalar,
            ],
            HostedProviderExportSideEffect::NdisMiniportRegistration,
        ),
        "NdisMSetAttributesEx" => export_policy_with_effect_and_result(
            &[ProviderHandle, CallerContext, Scalar, Scalar, Scalar],
            HostedProviderExportSideEffect::NdisMiniportAttributes,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisMRemoveMiniport" => export_policy(&[ProviderHandle]),
        "NdisMQueryAdapterResources" => void_export_policy(&[
            CallerOutStatus,
            ProviderHandle,
            CallerInOutResourceList {
                length_pointer_arg: 3,
            },
            CallerInOutU32,
        ]),
        "NdisMGetDeviceProperty" => void_export_policy(&[
            ProviderHandle,
            CallerOutNdisDeviceProperty { kind: 1 },
            CallerOutNdisDeviceProperty { kind: 2 },
            CallerOutNdisDeviceProperty { kind: 3 },
            CallerOutNdisDeviceProperty { kind: 4 },
            CallerOutNdisDeviceProperty { kind: 5 },
        ]),
        "NdisMSleep" => void_export_policy(&[Scalar]),
        "NdisGetSharedDataAlignment" => export_policy(&[]),
        "NdisOpenConfiguration" => {
            void_export_policy(&[CallerOutStatus, CallerOutHandle, ProviderHandle])
        }
        "NdisCloseConfiguration" => void_export_policy(&[ProviderHandle]),
        "NdisInitUnicodeString" => {
            void_export_policy(&[CallerOutUnicodeStringFromSource { source_arg: 1 }, Scalar])
        }
        "NdisReadConfiguration" => void_export_policy(&[
            CallerOutStatus,
            CallerOutNdisConfigurationParameter,
            ProviderHandle,
            CallerInUnicodeString,
            Scalar,
        ]),
        "NdisReadNetworkAddress" => void_export_policy(&[
            CallerOutStatus,
            CallerOutNetworkAddress { length_arg: 2 },
            Scalar,
            ProviderHandle,
        ]),
        "NdisScheduleWorkItem" => export_policy(&[CallerInOutNdisWorkItem]),
        "NdisTerminateWrapper" => export_policy_with_effect_and_result(
            &[ProviderHandle, Scalar],
            HostedProviderExportSideEffect::NdisTerminateWrapper,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisReadPciSlotInformation" => export_policy(&[
            ProviderHandle,
            Scalar,
            Scalar,
            CallerOutBuffer { length_arg: 4 },
            Scalar,
        ]),
        "NdisWritePciSlotInformation" => export_policy(&[
            ProviderHandle,
            Scalar,
            Scalar,
            CallerInBuffer { length_arg: 4 },
            Scalar,
        ]),
        "NdisMFreeSharedMemory" => void_export_policy(&[
            ProviderHandle,
            Scalar,
            Scalar,
            CallerInDmaCommonBuffer {
                length_arg: 1,
                physical_address_arg: 4,
            },
            Scalar,
        ]),
        "NdisMAllocateMapRegisters" => export_policy_with_side_effect(
            &[ProviderHandle, Scalar, Scalar, Scalar, Scalar],
            HostedProviderExportSideEffect::NdisScatterGatherDma,
        ),
        "NdisMFreeMapRegisters" => export_policy_with_effect_and_result(
            &[ProviderHandle],
            HostedProviderExportSideEffect::NdisScatterGatherDma,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisMRegisterAdapterShutdownHandler" => export_policy_with_effect_and_result(
            &[ProviderHandle, CallerContext, CallerInShutdownHandler { context_arg: 1 }],
            HostedProviderExportSideEffect::NdisShutdownRegistration,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisMDeregisterAdapterShutdownHandler" => export_policy_with_effect_and_result(
            &[ProviderHandle],
            HostedProviderExportSideEffect::NdisShutdownDeregistration,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisMDeregisterInterrupt" => export_policy_with_effect_and_result(
            &[CallerInOutMiniportInterrupt],
            HostedProviderExportSideEffect::NdisMiniportInterruptDeregistration,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisMInitializeTimer" => void_export_policy(&[
            CallerInOutMiniportTimer { allow_create: true },
            ProviderHandle,
            CallerInMiniportTimerFunction,
            CallerContext,
        ]),
        "NdisMSetTimer" | "NdisMSetPeriodicTimer" => void_export_policy(&[
            CallerInOutMiniportTimer {
                allow_create: false,
            },
            Scalar,
        ]),
        "NdisMCancelTimer" => void_export_policy(&[
            CallerInOutMiniportTimer {
                allow_create: false,
            },
            CallerOutU8,
        ]),
        "NdisMRegisterInterrupt" => export_policy(&[
            CallerInOutMiniportInterrupt,
            ProviderHandle,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
        ]),
        "NdisMDeregisterIoPortRange" => {
            void_export_policy(&[ProviderHandle, Scalar, Scalar, Scalar])
        }
        "NdisMMapIoSpace" => export_policy(&[
            CallerOutMmioMapping {
                physical_address_arg: 2,
                length_arg: 3,
            },
            ProviderHandle,
            Scalar,
            Scalar,
        ]),
        "NdisMRegisterIoPortRange" => export_policy(&[
            CallerOutIoPortRange {
                initial_port_arg: 2,
                length_arg: 3,
            },
            ProviderHandle,
            Scalar,
            Scalar,
        ]),
        "NdisMUnmapIoSpace" => void_export_policy(&[ProviderHandle, Scalar, Scalar]),
        "NdisMAllocateSharedMemory" => void_export_policy(&[
            ProviderHandle,
            Scalar,
            Scalar,
            CallerOutDmaCommonBuffer { length_arg: 1 },
            CallerOutPhysicalAddress,
        ]),
        "NDIS_BUFFER_TO_SPAN_PAGES" => export_policy(&[CallerInNdisBuffer]),
        "NdisTransferData" => void_export_policy(&[
            CallerOutStatus,
            ProviderHandle,
            Scalar,
            Scalar,
            Scalar,
            CallerInOutPacket,
            CallerOutU32,
        ]),
        "NdisSend" => void_export_policy(&[CallerOutStatus, ProviderHandle, CallerInPacket]),
        "EthFilterDprIndicateReceive" => void_export_policy(&[
            ProviderHandle,
            Scalar,
            CallerInBuffer { length_arg: 4 },
            CallerInBuffer { length_arg: 4 },
            Scalar,
            CallerInBuffer { length_arg: 6 },
            Scalar,
            Scalar,
        ]),
        "EthFilterDprIndicateReceiveComplete" => void_export_policy(&[ProviderHandle]),
        "NdisMIndicateStatus" => void_export_policy(&[
            ProviderHandle,
            Scalar,
            CallerInBuffer { length_arg: 3 },
            Scalar,
        ]),
        "NdisWriteErrorLogEntry" => void_export_policy(&[
            ProviderHandle,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
            Scalar,
        ]),
        "NdisMIndicateStatusComplete" => void_export_policy(&[ProviderHandle]),
        "NdisMQueryInformationComplete" => void_export_policy(&[ProviderHandle, Scalar]),
        "NdisMSetInformationComplete" => void_export_policy(&[ProviderHandle, Scalar]),
        "NdisMResetComplete" => void_export_policy(&[ProviderHandle, Scalar, Scalar]),
        "NdisMSendComplete" => export_policy_with_effect_and_result(
            &[ProviderHandle, CallerInOutPacket, Scalar],
            HostedProviderExportSideEffect::NdisPacketReturn,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisMSendResourcesAvailable" => void_export_policy(&[ProviderHandle]),
        "NdisMTransferDataComplete" => export_policy_with_effect_and_result(
            &[ProviderHandle, CallerInOutPacket, Scalar, Scalar],
            HostedProviderExportSideEffect::NdisPacketReturn,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisRequest" => void_export_policy(&[CallerOutStatus, ProviderHandle, CallerInOutRequest]),
        "NdisDeregisterProtocol" => export_policy_with_effect_and_result(
            &[CallerOutStatus, ProviderHandle],
            HostedProviderExportSideEffect::NdisProtocolDeregistration,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisOpenAdapter" => void_export_policy(&[
            CallerOutStatus,
            CallerOutStatus,
            CallerOutHandle,
            CallerOutU32,
            CallerInArray {
                count_arg: 5,
                element_size: 4,
                count_width: 4,
            },
            Scalar,
            ProviderHandle,
            CallerContext,
            CallerInUnicodeString,
            Scalar,
            CallerInAnsiString,
        ]),
        "NdisCloseAdapter" => void_export_policy(&[CallerOutStatus, ProviderHandle]),
        "NdisRegisterProtocol" => export_policy_with_effect_and_result(
            &[
                CallerOutStatus,
                CallerOutHandle,
                CallerInProtocolCharacteristics { length_arg: 3 },
                Scalar,
            ],
            HostedProviderExportSideEffect::NdisProtocolRegistration,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisFreePacket" => export_policy_with_effect_and_result(
            &[CallerInOutPacket],
            HostedProviderExportSideEffect::NdisPacketFree,
            HostedProviderExportResultSemantics::Void,
        ),
        "NdisAllocatePacket" => {
            void_export_policy(&[CallerOutStatus, CallerOutNdisPacket, ProviderHandle])
        }
        "NdisGetFirstBufferFromPacket" => void_export_policy(&[
            CallerInPacket,
            CallerOutNdisBufferFromPacket,
            CallerOutNdisBufferVirtualAddress,
            CallerOutU32,
            CallerOutU32,
        ]),
        "NdisAllocateBufferPool" => void_export_policy(&[CallerOutStatus, CallerOutHandle, Scalar]),
        "NdisFreeBufferPool" => void_export_policy(&[ProviderHandle]),
        "NdisAllocatePacketPool" => {
            void_export_policy(&[CallerOutStatus, CallerOutHandle, Scalar, Scalar])
        }
        "NdisAllocatePacketPoolEx" => {
            void_export_policy(&[CallerOutStatus, CallerOutHandle, Scalar, Scalar, Scalar])
        }
        "NdisFreePacketPool" => void_export_policy(&[ProviderHandle]),
        "NdisAllocateBuffer" => void_export_policy(&[
            CallerOutStatus,
            CallerOutNdisBuffer {
                virtual_address_arg: 3,
                length_arg: 4,
            },
            Scalar,
            Scalar,
            Scalar,
        ]),
        "NdisReturnPackets" => void_export_policy(&[CallerInPointerArray { count_arg: 1 }, Scalar]),
        _ => ndis6_export_policy::policy(export_name),
    }
}

pub fn hosted_provider_internal_marshal_policy(
    provider_dll: &str,
    internal_name: &str,
) -> Option<HostedProviderExportMarshalPolicy> {
    use HostedProviderArgumentMarshal::*;

    if !hosted_provider_has_export_marshal_policies(provider_dll) {
        return None;
    }

    if ascii_eq_ignore_case(provider_dll, "ndis.sys")
        && ascii_eq_ignore_case(internal_name, "MiniIndicateReceivePacket")
    {
        return void_export_policy(&[
            ProviderHandle,
            CallerInOutPacketArray { count_arg: 2 },
            Scalar,
        ]);
    }

    None
}

pub fn page_align_up(value: u64) -> Result<u64, HostedDriverImagePlanError> {
    match value.checked_add(PAGE_SIZE - 1) {
        Some(value) => Ok(value & !(PAGE_SIZE - 1)),
        None => Err(HostedDriverImagePlanError::Overflow),
    }
}

pub fn classify_hosted_provider_domain(
    descriptor: Option<HostedProviderDomainDescriptor>,
) -> Result<HostedProviderDomainStatus, HostedProviderDomainError> {
    let Some(descriptor) = descriptor else {
        return Ok(HostedProviderDomainStatus::Absent);
    };
    if descriptor.image_offset & (PAGE_SIZE - 1) != 0 {
        return Err(HostedProviderDomainError::ImageOffsetUnaligned);
    }
    if descriptor.image_len == 0 {
        return Err(HostedProviderDomainError::EmptyImage);
    }
    if descriptor.image_frames == 0 {
        return Err(HostedProviderDomainError::EmptyImageFrames);
    }
    let Some(image_frame_capacity) = descriptor.image_frames.checked_mul(PAGE_SIZE) else {
        return Err(HostedProviderDomainError::ImageFrameCapacityOverflow);
    };
    if descriptor.image_len > image_frame_capacity {
        return Err(HostedProviderDomainError::ImageExceedsFrames);
    }
    if descriptor.pool_frames == 0 {
        return Err(HostedProviderDomainError::EmptyPoolFrames);
    }
    if descriptor.export_call_gate == 0 {
        return Ok(HostedProviderDomainStatus::MetadataOnly);
    }
    if descriptor.provider_domain_id == 0 {
        return Err(HostedProviderDomainError::EmptyProviderDomainId);
    }
    if descriptor.provider_domain_cookie == 0 {
        return Err(HostedProviderDomainError::EmptyProviderDomainCookie);
    }
    if descriptor.provider_publication_cookie == 0 {
        return Err(HostedProviderDomainError::EmptyProviderPublicationCookie);
    }
    Ok(HostedProviderDomainStatus::Callable(
        HostedProviderDomainBinding {
            image_offset: descriptor.image_offset,
            image_len: descriptor.image_len,
            image_frames: descriptor.image_frames,
            pool_base: descriptor.pool_base,
            pool_frames: descriptor.pool_frames,
            export_call_gate: descriptor.export_call_gate,
            provider_domain_id: descriptor.provider_domain_id,
            provider_domain_cookie: descriptor.provider_domain_cookie,
            provider_publication_cookie: descriptor.provider_publication_cookie,
        },
    ))
}

pub fn plan_hosted_provider_export_call(
    binding: HostedProviderDomainBinding,
    provider_export_rva: u64,
) -> Result<HostedProviderExportCallPlan, HostedProviderExportCallError> {
    if provider_export_rva >= binding.image_len {
        return Err(HostedProviderExportCallError::ExportOutsideImage);
    }
    let Some(provider_export_offset) = binding.image_offset.checked_add(provider_export_rva) else {
        return Err(HostedProviderExportCallError::Overflow);
    };
    Ok(HostedProviderExportCallPlan {
        export_call_gate: binding.export_call_gate,
        provider_domain_id: binding.provider_domain_id,
        provider_domain_cookie: binding.provider_domain_cookie,
        provider_publication_cookie: binding.provider_publication_cookie,
        provider_export_rva,
        provider_export_offset,
    })
}

pub fn plan_hosted_provider_import_binding(
    descriptor: Option<HostedProviderDomainDescriptor>,
    provider_export_rva: u64,
) -> Result<HostedProviderImportBinding, HostedProviderImportBindingError> {
    match classify_hosted_provider_domain(descriptor)
        .map_err(HostedProviderImportBindingError::Domain)?
    {
        HostedProviderDomainStatus::Absent | HostedProviderDomainStatus::MetadataOnly => {
            Ok(HostedProviderImportBinding::PrivateDependencyRequired)
        }
        HostedProviderDomainStatus::Callable(binding) => {
            Ok(HostedProviderImportBinding::ProviderDomainCall(
                plan_hosted_provider_export_call(binding, provider_export_rva)
                    .map_err(HostedProviderImportBindingError::Export)?,
            ))
        }
    }
}

pub fn plan_hosted_provider_import_thunk(
    thunk_table_va: u64,
    thunk_table_len: u64,
    thunk_index: u64,
    export_plan: HostedProviderExportCallPlan,
) -> Result<HostedProviderImportThunkPlan, HostedProviderImportThunkError> {
    if export_plan.export_call_gate == 0
        || export_plan.provider_domain_id == 0
        || export_plan.provider_domain_cookie == 0
        || export_plan.provider_publication_cookie == 0
    {
        return Err(HostedProviderImportThunkError::InvalidAuthority);
    }
    let Some(thunk_offset) = thunk_index.checked_mul(HOSTED_PROVIDER_IMPORT_THUNK_SLOT_LEN) else {
        return Err(HostedProviderImportThunkError::Overflow);
    };
    let Some(thunk_end) = thunk_offset.checked_add(HOSTED_PROVIDER_IMPORT_THUNK_LEN as u64) else {
        return Err(HostedProviderImportThunkError::Overflow);
    };
    if thunk_end > thunk_table_len {
        return Err(HostedProviderImportThunkError::ThunkOutsideTable);
    }
    let Some(thunk_va) = thunk_table_va.checked_add(thunk_offset) else {
        return Err(HostedProviderImportThunkError::Overflow);
    };
    Ok(HostedProviderImportThunkPlan {
        thunk_va,
        thunk_offset,
        export_call_gate: export_plan.export_call_gate,
        provider_domain_id: export_plan.provider_domain_id,
        provider_domain_cookie: export_plan.provider_domain_cookie,
        provider_publication_cookie: export_plan.provider_publication_cookie,
        provider_export_rva: export_plan.provider_export_rva,
    })
}

pub fn encode_hosted_provider_import_thunk(
    thunk: HostedProviderImportThunkPlan,
    out: &mut [u8],
) -> Result<(), HostedProviderImportThunkError> {
    if thunk.export_call_gate == 0
        || thunk.provider_domain_id == 0
        || thunk.provider_domain_cookie == 0
        || thunk.provider_publication_cookie == 0
    {
        return Err(HostedProviderImportThunkError::InvalidAuthority);
    }
    if out.len() < HOSTED_PROVIDER_IMPORT_THUNK_LEN {
        return Err(HostedProviderImportThunkError::OutputTooSmall);
    }
    out[..HOSTED_PROVIDER_IMPORT_THUNK_LEN].copy_from_slice(&[
        0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, imm64
        0x49, 0xba, 0, 0, 0, 0, 0, 0, 0, 0, // mov r10, imm64
        0x4c, 0x8d, 0x1d, 0x04, 0, 0, 0, // lea r11, [rip + 4]
        0x41, 0xff, 0x63, 0x10, // jmp qword ptr [r11 + 0x10]
        0, 0, 0, 0, 0, 0, 0, 0, // provider domain id
        0, 0, 0, 0, 0, 0, 0, 0, // provider domain cookie
        0, 0, 0, 0, 0, 0, 0, 0, // export call gate
    ]);
    out[2..10].copy_from_slice(&thunk.provider_export_rva.to_le_bytes());
    out[12..20].copy_from_slice(&thunk.provider_publication_cookie.to_le_bytes());
    out[31..39].copy_from_slice(&thunk.provider_domain_id.to_le_bytes());
    out[39..47].copy_from_slice(&thunk.provider_domain_cookie.to_le_bytes());
    out[47..55].copy_from_slice(&thunk.export_call_gate.to_le_bytes());
    Ok(())
}

/// DxgkInitialize has three Win64 arguments. The fourth register carries a
/// construction cookie to distinguish identical provider RVAs resolved by
/// different source IRP and DeviceObject generations.
pub fn encode_hosted_dxg_registration_thunk(
    thunk: HostedProviderImportThunkPlan,
    authority_cookie: u32,
    out: &mut [u8],
) -> Result<(), HostedProviderImportThunkError> {
    if authority_cookie == 0 {
        return Err(HostedProviderImportThunkError::InvalidAuthority);
    }
    if out.len() < HOSTED_DXG_REGISTRATION_THUNK_LEN {
        return Err(HostedProviderImportThunkError::OutputTooSmall);
    }
    // Prepending six bytes shifts the RIP-relative LEA and its inline data by
    // the same amount, preserving the original four-byte displacement.
    let mut encoded = [0xcc; HOSTED_PROVIDER_IMPORT_THUNK_SLOT_LEN as usize];
    encode_hosted_provider_import_thunk(thunk, &mut encoded)?;
    out[..HOSTED_DXG_REGISTRATION_THUNK_LEN].fill(0xcc);
    out[..6].copy_from_slice(&[0x41, 0xb9, 0, 0, 0, 0]); // mov r9d, cookie
    out[2..6].copy_from_slice(&authority_cookie.to_le_bytes());
    out[6..HOSTED_DXG_REGISTRATION_THUNK_LEN]
        .copy_from_slice(&encoded[..HOSTED_PROVIDER_IMPORT_THUNK_LEN]);
    Ok(())
}

pub fn plan_hosted_provider_callback_thunk(
    thunk_table_va: u64,
    thunk_table_len: u64,
    thunk_index: u64,
    callback_gate: u64,
    callback_cookie: u64,
    provider_publication_cookie: u64,
    target_domain_id: u64,
    target_domain_cookie: u64,
) -> Result<HostedProviderCallbackThunkPlan, HostedProviderImportThunkError> {
    if callback_gate == 0
        || callback_cookie == 0
        || provider_publication_cookie == 0
        || target_domain_id == 0
        || target_domain_cookie == 0
    {
        return Err(HostedProviderImportThunkError::InvalidAuthority);
    }
    let Some(thunk_offset) = thunk_index.checked_mul(HOSTED_PROVIDER_IMPORT_THUNK_SLOT_LEN) else {
        return Err(HostedProviderImportThunkError::Overflow);
    };
    let Some(thunk_end) = thunk_offset.checked_add(HOSTED_PROVIDER_CALLBACK_THUNK_LEN as u64)
    else {
        return Err(HostedProviderImportThunkError::Overflow);
    };
    if thunk_end > thunk_table_len {
        return Err(HostedProviderImportThunkError::ThunkOutsideTable);
    }
    let Some(thunk_va) = thunk_table_va.checked_add(thunk_offset) else {
        return Err(HostedProviderImportThunkError::Overflow);
    };
    Ok(HostedProviderCallbackThunkPlan {
        thunk_va,
        thunk_offset,
        callback_gate,
        callback_cookie,
        provider_publication_cookie,
        target_domain_id,
        target_domain_cookie,
    })
}

pub fn encode_hosted_provider_callback_thunk(
    thunk: HostedProviderCallbackThunkPlan,
    out: &mut [u8],
) -> Result<(), HostedProviderImportThunkError> {
    if thunk.callback_gate == 0
        || thunk.callback_cookie == 0
        || thunk.provider_publication_cookie == 0
        || thunk.target_domain_id == 0
        || thunk.target_domain_cookie == 0
    {
        return Err(HostedProviderImportThunkError::InvalidAuthority);
    }
    if out.len() < HOSTED_PROVIDER_CALLBACK_THUNK_LEN {
        return Err(HostedProviderImportThunkError::OutputTooSmall);
    }
    out[..HOSTED_PROVIDER_CALLBACK_THUNK_LEN].copy_from_slice(&[
        0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, imm64
        0x49, 0xba, 0, 0, 0, 0, 0, 0, 0, 0, // mov r10, imm64
        0x4c, 0x8d, 0x1d, 0x04, 0, 0, 0, // lea r11, [rip + 4]
        0x41, 0xff, 0x63, 0x10, // jmp qword ptr [r11 + 0x10]
        0, 0, 0, 0, 0, 0, 0, 0, // target domain id
        0, 0, 0, 0, 0, 0, 0, 0, // target domain cookie
        0, 0, 0, 0, 0, 0, 0, 0, // callback gate
    ]);
    out[2..10].copy_from_slice(&thunk.callback_cookie.to_le_bytes());
    out[12..20].copy_from_slice(&thunk.provider_publication_cookie.to_le_bytes());
    out[31..39].copy_from_slice(&thunk.target_domain_id.to_le_bytes());
    out[39..47].copy_from_slice(&thunk.target_domain_cookie.to_le_bytes());
    out[47..55].copy_from_slice(&thunk.callback_gate.to_le_bytes());
    Ok(())
}

pub fn plan_hosted_driver_image(
    primary_image_len: u64,
    private_dependency_image_lens: &[u64],
    minimum_frames: u64,
    frame_capacity: u64,
) -> Result<HostedDriverImagePlan, HostedDriverImagePlanError> {
    let primary_offset = 0u64;
    let private_dependency_offset = primary_offset
        .checked_add(page_align_up(primary_image_len)?)
        .ok_or(HostedDriverImagePlanError::Overflow)?;
    let mut total_image_len = private_dependency_offset;
    for len in private_dependency_image_lens {
        total_image_len = total_image_len
            .checked_add(page_align_up(*len)?)
            .ok_or(HostedDriverImagePlanError::Overflow)?;
    }

    let planned_frames = page_align_up(total_image_len)? / PAGE_SIZE;
    let total_frames = if planned_frames < minimum_frames {
        minimum_frames
    } else {
        planned_frames
    };
    if total_frames > frame_capacity {
        return Err(HostedDriverImagePlanError::ExceedsFrameCapacity);
    }

    Ok(HostedDriverImagePlan {
        primary_offset,
        private_dependency_offset,
        total_image_len,
        total_frames,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicRuntimeArena {
    pub first_pi: usize,
    pub max_pi: usize,
    pub base: u64,
    pub limit: u64,
    pub stride: u64,
    pub scratch_offset: u64,
    pub stack_offset: u64,
    pub env_offset: u64,
    pub heap_offset: u64,
    pub scratch_len: u64,
    pub stack_len: u64,
    pub env_len: u64,
    pub heap_len: u64,
}

impl DynamicRuntimeArena {
    pub const fn layout_for_pi(
        self,
        pi: usize,
    ) -> Result<ProcessRuntimeLayout, RuntimeLayoutError> {
        if pi < self.first_pi || pi >= self.max_pi {
            return Err(RuntimeLayoutError::InvalidPi);
        }
        if self.base >= self.limit || self.base & (PAGE_TABLE_SPAN - 1) != 0 {
            return Err(RuntimeLayoutError::InvalidArena);
        }
        if self.stride == 0 || self.stride & (PAGE_TABLE_SPAN - 1) != 0 {
            return Err(RuntimeLayoutError::InvalidStride);
        }
        if self.scratch_offset & (PAGE_TABLE_SPAN - 1) != 0
            || self.stack_offset & (PAGE_TABLE_SPAN - 1) != 0
            || self.heap_offset & (PAGE_TABLE_SPAN - 1) != 0
        {
            return Err(RuntimeLayoutError::InvalidOffset);
        }
        let index = pi - self.first_pi;
        let Some(offset) = (index as u64).checked_mul(self.stride) else {
            return Err(RuntimeLayoutError::Overflow);
        };
        let Some(lane_base) = self.base.checked_add(offset) else {
            return Err(RuntimeLayoutError::Overflow);
        };
        let Some(lane_end) = lane_base.checked_add(self.stride) else {
            return Err(RuntimeLayoutError::Overflow);
        };
        if lane_end > self.limit {
            return Err(RuntimeLayoutError::OutsideArena);
        }
        let Some(scratch_base) = lane_base.checked_add(self.scratch_offset) else {
            return Err(RuntimeLayoutError::Overflow);
        };
        let Some(stack_mirror_va) = lane_base.checked_add(self.stack_offset) else {
            return Err(RuntimeLayoutError::Overflow);
        };
        let Some(env_scratch_va) = lane_base.checked_add(self.env_offset) else {
            return Err(RuntimeLayoutError::Overflow);
        };
        let Some(heap_mirror_va) = lane_base.checked_add(self.heap_offset) else {
            return Err(RuntimeLayoutError::Overflow);
        };
        let lane = RuntimeRange::new(lane_base, self.stride);
        let layout = ProcessRuntimeLayout {
            pi,
            scratch_base,
            env_scratch_va,
            stack_mirror_va,
            heap_mirror_va,
        };
        if !lane.contains(layout.scratch_range(self.scratch_len))
            || !lane.contains(layout.stack_range(self.stack_len))
            || !lane.contains(layout.env_range(self.env_len))
            || !lane.contains(layout.heap_range(self.heap_len))
        {
            return Err(RuntimeLayoutError::OutsideArena);
        }
        if layout
            .scratch_range(self.scratch_len)
            .overlaps(layout.stack_range(self.stack_len))
            || layout
                .scratch_range(self.scratch_len)
                .overlaps(layout.env_range(self.env_len))
            || layout
                .scratch_range(self.scratch_len)
                .overlaps(layout.heap_range(self.heap_len))
            || layout
                .stack_range(self.stack_len)
                .overlaps(layout.env_range(self.env_len))
            || layout
                .stack_range(self.stack_len)
                .overlaps(layout.heap_range(self.heap_len))
            || layout
                .env_range(self.env_len)
                .overlaps(layout.heap_range(self.heap_len))
        {
            return Err(RuntimeLayoutError::Overlap);
        }
        Ok(layout)
    }
}

pub fn validate_non_overlapping(ranges: &[RuntimeRange]) -> Result<(), RuntimeLayoutError> {
    for (i, left) in ranges.iter().enumerate() {
        if left.end().is_none() {
            return Err(RuntimeLayoutError::Overflow);
        }
        for right in &ranges[i + 1..] {
            if right.end().is_none() {
                return Err(RuntimeLayoutError::Overflow);
            }
            if left.overlaps(*right) {
                return Err(RuntimeLayoutError::Overlap);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARENA: DynamicRuntimeArena = DynamicRuntimeArena {
        first_pi: 7,
        max_pi: 16,
        base: 0x0000_0101_6000_0000,
        limit: 0x0000_0101_A800_0000,
        stride: 0x0800_0000,
        scratch_offset: 0,
        stack_offset: 0x0400_0000,
        env_offset: 0x0410_0000,
        heap_offset: 0x0420_0000,
        scratch_len: 0x0400_0000,
        stack_len: 0x4000,
        env_len: 0x9000,
        heap_len: 0x20_0000,
    };

    #[test]
    fn dynamic_runtime_arena_assigns_dense_non_overlapping_lanes() {
        let first = ARENA.layout_for_pi(7).unwrap();
        let second = ARENA.layout_for_pi(8).unwrap();
        assert_eq!(first.scratch_base, ARENA.base);
        assert_eq!(first.stack_mirror_va, ARENA.base + ARENA.stack_offset);
        assert_eq!(second.scratch_base, ARENA.base + ARENA.stride);

        let mut ranges = [RuntimeRange::new(0, 0); 4 * (ARENA.max_pi - ARENA.first_pi)];
        let mut n = 0;
        for pi in ARENA.first_pi..ARENA.max_pi {
            let layout = ARENA.layout_for_pi(pi).unwrap();
            ranges[n] = layout.scratch_range(ARENA.scratch_len);
            n += 1;
            ranges[n] = layout.stack_range(ARENA.stack_len);
            n += 1;
            ranges[n] = layout.env_range(ARENA.env_len);
            n += 1;
            ranges[n] = layout.heap_range(ARENA.heap_len);
            n += 1;
        }
        validate_non_overlapping(&ranges[..n]).unwrap();
    }

    #[test]
    fn arena_rejects_pi_outside_dynamic_range() {
        assert_eq!(ARENA.layout_for_pi(6), Err(RuntimeLayoutError::InvalidPi));
        assert_eq!(ARENA.layout_for_pi(16), Err(RuntimeLayoutError::InvalidPi));
    }

    #[test]
    fn arena_rejects_implicit_scratch_mirror_collision() {
        let colliding = DynamicRuntimeArena {
            stack_offset: 0x03e0_0000,
            ..ARENA
        };
        assert_eq!(colliding.layout_for_pi(7), Err(RuntimeLayoutError::Overlap));
    }

    #[test]
    fn validate_non_overlapping_reports_cross_lane_collision() {
        let ranges = [
            RuntimeRange::new(0x1000, 0x2000),
            RuntimeRange::new(0x2fff, 0x1000),
        ];
        assert_eq!(
            validate_non_overlapping(&ranges),
            Err(RuntimeLayoutError::Overlap)
        );
    }

    #[test]
    fn hosted_driver_image_plan_preserves_current_private_dependency_layout() {
        let plan = plan_hosted_driver_image(0x21_234, &[0x10], 64, 128).unwrap();
        assert_eq!(
            plan,
            HostedDriverImagePlan {
                primary_offset: 0,
                private_dependency_offset: 0x22_000,
                total_image_len: 0x23_000,
                total_frames: 64,
            }
        );
    }

    #[test]
    fn hosted_driver_image_plan_places_private_dependencies_after_primary() {
        let plan = plan_hosted_driver_image(0x8_400, &[0x41_000, 0x1], 0, 128).unwrap();
        assert_eq!(plan.primary_offset, 0);
        assert_eq!(plan.private_dependency_offset, 0x9_000);
        assert_eq!(plan.total_image_len, 0x4b_000);
        assert_eq!(plan.total_frames, 0x4b);
    }

    #[test]
    fn hosted_driver_image_plan_rejects_capacity_and_overflow() {
        assert_eq!(
            plan_hosted_driver_image(0x20_000, &[], 0, 0x1),
            Err(HostedDriverImagePlanError::ExceedsFrameCapacity)
        );
        assert_eq!(
            plan_hosted_driver_image(u64::MAX, &[], 0, u64::MAX),
            Err(HostedDriverImagePlanError::Overflow)
        );
    }

    #[test]
    fn ndis_provider_policy_covers_observed_e1000_imports() {
        assert!(hosted_provider_has_export_marshal_policies("NDIS.SYS"));
        assert!(hosted_provider_has_export_marshal_policies("ndis.sys"));
        assert!(!hosted_provider_has_export_marshal_policies("tcpip.sys"));

        for export in [
            "NdisMInitializeScatterGatherDma",
            "NdisInitializeWrapper",
            "NdisMRegisterMiniport",
            "NdisMSetAttributesEx",
            "NdisMQueryAdapterResources",
            "NdisMGetDeviceProperty",
            "NdisOpenConfiguration",
            "NdisCloseConfiguration",
            "NdisInitUnicodeString",
            "NdisReadConfiguration",
            "NdisReadNetworkAddress",
            "NdisScheduleWorkItem",
            "NdisTerminateWrapper",
            "NdisReadPciSlotInformation",
            "NdisMFreeSharedMemory",
            "NdisMDeregisterInterrupt",
            "NdisMRegisterInterrupt",
            "EthFilterDprIndicateReceive",
            "EthFilterDprIndicateReceiveComplete",
            "NdisMIndicateStatus",
            "NdisMIndicateStatusComplete",
            "NdisMQueryInformationComplete",
            "NdisMSetInformationComplete",
            "NdisMResetComplete",
            "NdisMSendComplete",
            "NdisMSendResourcesAvailable",
            "NdisMTransferDataComplete",
            "NdisMDeregisterIoPortRange",
            "NdisMMapIoSpace",
            "NdisMRegisterIoPortRange",
            "NdisMUnmapIoSpace",
            "NdisMAllocateSharedMemory",
        ] {
            let policy = hosted_provider_export_marshal_policy("NDIS.SYS", export)
                .unwrap_or_else(|| panic!("missing policy for {}", export));
            assert!(policy.argument_count as usize <= HOSTED_PROVIDER_EXPORT_ARG_CAP);
            assert!(policy.stack_qwords <= 8);
        }
        assert_eq!(
            hosted_provider_export_marshal_policy("ndis.sys", "NdisInitializeWrapper")
                .unwrap()
                .side_effect,
            HostedProviderExportSideEffect::NdisInitializeWrapper
        );
        assert_eq!(
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMRegisterMiniport")
                .unwrap()
                .side_effect,
            HostedProviderExportSideEffect::NdisMiniportRegistration
        );
        assert_eq!(
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMSetAttributesEx")
                .unwrap()
                .side_effect,
            HostedProviderExportSideEffect::NdisMiniportAttributes
        );
        assert_eq!(
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMInitializeScatterGatherDma")
                .unwrap()
                .side_effect,
            HostedProviderExportSideEffect::NdisScatterGatherDma
        );
    }

    #[test]
    fn ndis_provider_policy_covers_observed_tcpip_imports() {
        for export in [
            "NdisTransferData",
            "NdisSend",
            "NdisMSendComplete",
            "NdisMTransferDataComplete",
            "NdisRequest",
            "NdisDeregisterProtocol",
            "NdisOpenAdapter",
            "NdisCloseAdapter",
            "NdisRegisterProtocol",
            "NDIS_BUFFER_TO_SPAN_PAGES",
            "NdisFreePacket",
            "NdisAllocatePacket",
            "NdisGetFirstBufferFromPacket",
            "NdisAllocateBufferPool",
            "NdisFreeBufferPool",
            "NdisAllocatePacketPool",
            "NdisAllocatePacketPoolEx",
            "NdisFreePacketPool",
            "NdisAllocateBuffer",
            "NdisReturnPackets",
        ] {
            let policy = hosted_provider_export_marshal_policy("ndis.sys", export)
                .unwrap_or_else(|| panic!("missing policy for {}", export));
            assert!(policy.argument_count as usize <= HOSTED_PROVIDER_EXPORT_ARG_CAP);
            assert!(policy.stack_qwords <= 8);
        }
    }

    #[test]
    fn ndis_provider_policy_pins_wide_open_adapter_shape() {
        let policy = hosted_provider_export_marshal_policy("ndis.sys", "NdisOpenAdapter").unwrap();
        assert_eq!(policy.argument_count, 11);
        assert_eq!(policy.stack_qwords, 7);
        assert_eq!(
            policy.args[4],
            HostedProviderArgumentMarshal::CallerInArray {
                count_arg: 5,
                element_size: 4,
                count_width: 4,
            }
        );
        assert_eq!(
            policy.args[8],
            HostedProviderArgumentMarshal::CallerInUnicodeString
        );
        assert_eq!(
            policy.args[10],
            HostedProviderArgumentMarshal::CallerInAnsiString
        );
        assert!(hosted_provider_export_marshal_policy("ndis.sys", "NdisMissing").is_none());
        assert!(hosted_provider_export_marshal_policy("tcpip.sys", "NdisOpenAdapter").is_none());
    }

    #[test]
    fn ndis_configuration_policies_use_typed_copyouts() {
        let open =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisOpenConfiguration").unwrap();
        assert_eq!(open.argument_count, 3);
        assert_eq!(open.args[0], HostedProviderArgumentMarshal::CallerOutStatus);
        assert_eq!(open.args[1], HostedProviderArgumentMarshal::CallerOutHandle);
        assert_eq!(open.args[2], HostedProviderArgumentMarshal::ProviderHandle);

        let read =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisReadConfiguration").unwrap();
        assert_eq!(read.argument_count, 5);
        assert_eq!(read.args[0], HostedProviderArgumentMarshal::CallerOutStatus);
        assert_eq!(
            read.args[1],
            HostedProviderArgumentMarshal::CallerOutNdisConfigurationParameter
        );
        assert_eq!(read.args[2], HostedProviderArgumentMarshal::ProviderHandle);
        assert_eq!(
            read.args[3],
            HostedProviderArgumentMarshal::CallerInUnicodeString
        );
        assert_eq!(read.args[4], HostedProviderArgumentMarshal::Scalar);

        let network =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisReadNetworkAddress").unwrap();
        assert_eq!(network.argument_count, 4);
        assert_eq!(
            network.args[0],
            HostedProviderArgumentMarshal::CallerOutStatus
        );
        assert_eq!(
            network.args[1],
            HostedProviderArgumentMarshal::CallerOutNetworkAddress { length_arg: 2 }
        );
        assert_eq!(network.args[2], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(
            network.args[3],
            HostedProviderArgumentMarshal::ProviderHandle
        );

        let close =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisCloseConfiguration").unwrap();
        assert_eq!(close.argument_count, 1);
        assert_eq!(close.args[0], HostedProviderArgumentMarshal::ProviderHandle);

        let init =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisInitUnicodeString").unwrap();
        assert_eq!(init.argument_count, 2);
        assert_eq!(
            init.args[0],
            HostedProviderArgumentMarshal::CallerOutUnicodeStringFromSource { source_arg: 1 }
        );
        assert_eq!(init.args[1], HostedProviderArgumentMarshal::Scalar);
    }

    #[test]
    fn ndis_schedule_work_item_policy_uses_typed_shadow() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisScheduleWorkItem").unwrap();
        assert_eq!(policy.argument_count, 1);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::CallerInOutNdisWorkItem
        );
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::NtStatus
        );
    }

    #[test]
    fn ndis_read_pci_policy_copies_caller_output_buffer() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisReadPciSlotInformation")
                .unwrap();
        assert_eq!(policy.argument_count, 5);
        assert_eq!(policy.stack_qwords, 1);
        assert_eq!(
            policy.args[3],
            HostedProviderArgumentMarshal::CallerOutBuffer { length_arg: 4 }
        );

        let write =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisWritePciSlotInformation")
                .unwrap();
        assert_eq!(write.argument_count, 5);
        assert_eq!(write.stack_qwords, 1);
        assert_eq!(
            write.args[3],
            HostedProviderArgumentMarshal::CallerInBuffer { length_arg: 4 }
        );
    }

    #[test]
    fn ndis_remove_miniport_policy_maps_provider_handle() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMRemoveMiniport").unwrap();
        assert_eq!(policy.argument_count, 1);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::ProviderHandle
        );
    }

    #[test]
    fn ndis_query_adapter_resources_policy_uses_size_pointer() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMQueryAdapterResources")
                .unwrap();
        assert_eq!(policy.argument_count, 4);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::CallerOutStatus
        );
        assert_eq!(
            policy.args[2],
            HostedProviderArgumentMarshal::CallerInOutResourceList {
                length_pointer_arg: 3
            }
        );
        assert_eq!(
            policy.args[3],
            HostedProviderArgumentMarshal::CallerInOutU32
        );
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
    }

    #[test]
    fn ndis_get_device_property_uses_nullable_typed_outputs() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMGetDeviceProperty").unwrap();
        assert_eq!(policy.argument_count, 6);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::ProviderHandle
        );
        let mut index = 1usize;
        while index < 6 {
            assert_eq!(
                policy.args[index],
                HostedProviderArgumentMarshal::CallerOutNdisDeviceProperty { kind: index as u8 }
            );
            index += 1;
        }
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
    }

    #[test]
    fn ndis_port_and_mmio_mapping_policies_are_typed_resources() {
        let port =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMRegisterIoPortRange").unwrap();
        assert_eq!(port.argument_count, 4);
        assert_eq!(
            port.args[0],
            HostedProviderArgumentMarshal::CallerOutIoPortRange {
                initial_port_arg: 2,
                length_arg: 3,
            }
        );

        let mmio = hosted_provider_export_marshal_policy("ndis.sys", "NdisMMapIoSpace").unwrap();
        assert_eq!(mmio.argument_count, 4);
        assert_eq!(
            mmio.args[0],
            HostedProviderArgumentMarshal::CallerOutMmioMapping {
                physical_address_arg: 2,
                length_arg: 3,
            }
        );
    }

    #[test]
    fn ndis_shared_memory_policies_are_typed_dma_common_buffers() {
        let alloc =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMAllocateSharedMemory").unwrap();
        assert_eq!(alloc.argument_count, 5);
        assert_eq!(
            alloc.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
        assert_eq!(
            alloc.args[3],
            HostedProviderArgumentMarshal::CallerOutDmaCommonBuffer { length_arg: 1 }
        );
        assert_eq!(
            alloc.args[4],
            HostedProviderArgumentMarshal::CallerOutPhysicalAddress
        );

        let free =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMFreeSharedMemory").unwrap();
        assert_eq!(free.argument_count, 5);
        assert_eq!(
            free.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
        assert_eq!(
            free.args[3],
            HostedProviderArgumentMarshal::CallerInDmaCommonBuffer {
                length_arg: 1,
                physical_address_arg: 4,
            }
        );
    }

    #[test]
    fn ndis_packet_lifetime_policies_are_typed_shadows() {
        let alloc =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisAllocatePacket").unwrap();
        assert_eq!(alloc.argument_count, 3);
        assert_eq!(
            alloc.args[0],
            HostedProviderArgumentMarshal::CallerOutStatus
        );
        assert_eq!(
            alloc.args[1],
            HostedProviderArgumentMarshal::CallerOutNdisPacket
        );
        assert_eq!(alloc.args[2], HostedProviderArgumentMarshal::ProviderHandle);

        let free = hosted_provider_export_marshal_policy("ndis.sys", "NdisFreePacket").unwrap();
        assert_eq!(free.argument_count, 1);
        assert_eq!(
            free.args[0],
            HostedProviderArgumentMarshal::CallerInOutPacket
        );
        assert_eq!(
            free.side_effect,
            HostedProviderExportSideEffect::NdisPacketFree
        );

        let pool =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisAllocatePacketPool").unwrap();
        assert_eq!(pool.argument_count, 4);
        assert_eq!(pool.args[0], HostedProviderArgumentMarshal::CallerOutStatus);
        assert_eq!(pool.args[1], HostedProviderArgumentMarshal::CallerOutHandle);
        assert_eq!(pool.args[2], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(pool.args[3], HostedProviderArgumentMarshal::Scalar);

        let pool_ex =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisAllocatePacketPoolEx").unwrap();
        assert_eq!(pool_ex.argument_count, 5);
        assert_eq!(
            pool_ex.args[0],
            HostedProviderArgumentMarshal::CallerOutStatus
        );
        assert_eq!(
            pool_ex.args[1],
            HostedProviderArgumentMarshal::CallerOutHandle
        );
        assert_eq!(pool_ex.args[2], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(pool_ex.args[3], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(pool_ex.args[4], HostedProviderArgumentMarshal::Scalar);
    }

    #[test]
    fn ndis_buffer_lifetime_policies_are_typed_shadows() {
        let alloc =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisAllocateBuffer").unwrap();
        assert_eq!(alloc.argument_count, 5);
        assert_eq!(
            alloc.args[0],
            HostedProviderArgumentMarshal::CallerOutStatus
        );
        assert_eq!(
            alloc.args[1],
            HostedProviderArgumentMarshal::CallerOutNdisBuffer {
                virtual_address_arg: 3,
                length_arg: 4,
            }
        );
        assert_eq!(alloc.args[2], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(alloc.args[3], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(alloc.args[4], HostedProviderArgumentMarshal::Scalar);
    }

    #[test]
    fn ndis_get_first_buffer_policy_maps_typed_outputs() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisGetFirstBufferFromPacket")
                .unwrap();
        assert_eq!(policy.argument_count, 5);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::CallerInPacket
        );
        assert_eq!(
            policy.args[1],
            HostedProviderArgumentMarshal::CallerOutNdisBufferFromPacket
        );
        assert_eq!(
            policy.args[2],
            HostedProviderArgumentMarshal::CallerOutNdisBufferVirtualAddress
        );
        assert_eq!(policy.args[3], HostedProviderArgumentMarshal::CallerOutU32);
        assert_eq!(policy.args[4], HostedProviderArgumentMarshal::CallerOutU32);
    }

    #[test]
    fn ndis_return_packets_policy_maps_packet_arrays() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisReturnPackets").unwrap();
        assert_eq!(policy.argument_count, 2);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::CallerInPointerArray { count_arg: 1 }
        );
        assert_eq!(policy.args[1], HostedProviderArgumentMarshal::Scalar);
    }

    #[test]
    fn ndis_internal_packet_indicate_policy_maps_packet_arrays_with_copyback() {
        let policy =
            hosted_provider_internal_marshal_policy("ndis.sys", "MiniIndicateReceivePacket")
                .unwrap();
        assert_eq!(policy.argument_count, 3);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::ProviderHandle
        );
        assert_eq!(
            policy.args[1],
            HostedProviderArgumentMarshal::CallerInOutPacketArray { count_arg: 2 }
        );
        assert_eq!(policy.args[2], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
    }

    #[test]
    fn ndis_send_complete_policy_maps_packet_completion() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMSendComplete").unwrap();
        assert_eq!(policy.argument_count, 3);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::ProviderHandle
        );
        assert_eq!(
            policy.args[1],
            HostedProviderArgumentMarshal::CallerInOutPacket
        );
        assert_eq!(policy.args[2], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
    }

    #[test]
    fn ndis_transfer_data_complete_policy_maps_packet_completion() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMTransferDataComplete").unwrap();
        assert_eq!(policy.argument_count, 4);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::ProviderHandle
        );
        assert_eq!(
            policy.args[1],
            HostedProviderArgumentMarshal::CallerInOutPacket
        );
        assert_eq!(policy.args[2], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(policy.args[3], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(
            policy.side_effect,
            HostedProviderExportSideEffect::NdisPacketReturn
        );
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
    }

    #[test]
    fn ndis_interrupt_policies_use_typed_miniport_interrupt_storage() {
        assert_eq!(NDIS_MINIPORT_INTERRUPT_LEN_X64, 0x98);

        let register =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMRegisterInterrupt").unwrap();
        assert_eq!(register.argument_count, 7);
        assert_eq!(
            register.args[0],
            HostedProviderArgumentMarshal::CallerInOutMiniportInterrupt
        );
        assert_eq!(register.stack_qwords, 3);
        assert_eq!(
            register.result_semantics,
            HostedProviderExportResultSemantics::NtStatus
        );

        let deregister =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMDeregisterInterrupt").unwrap();
        assert_eq!(deregister.argument_count, 1);
        assert_eq!(
            deregister.args[0],
            HostedProviderArgumentMarshal::CallerInOutMiniportInterrupt
        );
        assert_eq!(
            deregister.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
        assert_eq!(
            deregister.side_effect,
            HostedProviderExportSideEffect::NdisMiniportInterruptDeregistration
        );
    }

    #[test]
    fn ndis_timer_policies_use_typed_miniport_timer_storage() {
        assert_eq!(NDIS_MINIPORT_TIMER_LEN_X64, 0xa0);

        let initialize =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMInitializeTimer").unwrap();
        assert_eq!(initialize.argument_count, 4);
        assert_eq!(
            initialize.args[0],
            HostedProviderArgumentMarshal::CallerInOutMiniportTimer { allow_create: true }
        );
        assert_eq!(
            initialize.args[1],
            HostedProviderArgumentMarshal::ProviderHandle
        );
        assert_eq!(
            initialize.args[2],
            HostedProviderArgumentMarshal::CallerInMiniportTimerFunction
        );
        assert_eq!(
            initialize.args[3],
            HostedProviderArgumentMarshal::CallerContext
        );
        assert_eq!(
            initialize.result_semantics,
            HostedProviderExportResultSemantics::Void
        );

        let set = hosted_provider_export_marshal_policy("ndis.sys", "NdisMSetTimer").unwrap();
        assert_eq!(set.argument_count, 2);
        assert_eq!(
            set.args[0],
            HostedProviderArgumentMarshal::CallerInOutMiniportTimer {
                allow_create: false
            }
        );
        assert_eq!(set.args[1], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(
            set.result_semantics,
            HostedProviderExportResultSemantics::Void
        );

        let periodic =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMSetPeriodicTimer").unwrap();
        assert_eq!(periodic.argument_count, 2);
        assert_eq!(periodic.args[0], set.args[0]);
        assert_eq!(periodic.args[1], HostedProviderArgumentMarshal::Scalar);

        let cancel = hosted_provider_export_marshal_policy("ndis.sys", "NdisMCancelTimer").unwrap();
        assert_eq!(cancel.argument_count, 2);
        assert_eq!(cancel.args[0], set.args[0]);
        assert_eq!(cancel.args[1], HostedProviderArgumentMarshal::CallerOutU8);
        assert_eq!(
            cancel.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
    }

    #[test]
    fn ndis_void_exports_do_not_treat_rax_as_status() {
        for export in [
            "NdisInitializeWrapper",
            "NdisMSetAttributesEx",
            "NdisMInitializeTimer",
            "NdisMSetTimer",
            "NdisMSetPeriodicTimer",
            "NdisMCancelTimer",
            "NdisMGetDeviceProperty",
            "NdisMSleep",
            "NdisOpenConfiguration",
            "NdisCloseConfiguration",
            "NdisInitUnicodeString",
            "NdisReadConfiguration",
            "NdisReadNetworkAddress",
            "NdisMAllocateSharedMemory",
            "NdisMFreeSharedMemory",
            "NdisMDeregisterInterrupt",
            "NdisMDeregisterIoPortRange",
            "NdisMUnmapIoSpace",
            "EthFilterDprIndicateReceive",
            "EthFilterDprIndicateReceiveComplete",
            "NdisMIndicateStatus",
            "NdisWriteErrorLogEntry",
            "NdisMIndicateStatusComplete",
            "NdisMQueryInformationComplete",
            "NdisMSetInformationComplete",
            "NdisMResetComplete",
            "NdisTerminateWrapper",
            "NdisTransferData",
            "NdisSend",
            "NdisMSendComplete",
            "NdisMSendResourcesAvailable",
            "NdisMTransferDataComplete",
            "NdisRequest",
            "NdisDeregisterProtocol",
            "NdisOpenAdapter",
            "NdisCloseAdapter",
            "NdisRegisterProtocol",
            "NdisFreePacket",
            "NdisAllocatePacket",
            "NdisGetFirstBufferFromPacket",
            "NdisAllocateBufferPool",
            "NdisFreeBufferPool",
            "NdisAllocatePacketPool",
            "NdisAllocatePacketPoolEx",
            "NdisFreePacketPool",
            "NdisAllocateBuffer",
            "NdisReturnPackets",
        ] {
            let policy = hosted_provider_export_marshal_policy("ndis.sys", export)
                .unwrap_or_else(|| panic!("missing policy for {}", export));
            assert_eq!(
                policy.result_semantics,
                HostedProviderExportResultSemantics::Void
            );
        }
    }

    #[test]
    fn ndis_registration_lifetime_policies_have_real_compensating_side_effects() {
        for (export, effect) in [
            (
                "NdisTerminateWrapper",
                HostedProviderExportSideEffect::NdisTerminateWrapper,
            ),
            (
                "NdisRegisterProtocol",
                HostedProviderExportSideEffect::NdisProtocolRegistration,
            ),
            (
                "NdisDeregisterProtocol",
                HostedProviderExportSideEffect::NdisProtocolDeregistration,
            ),
        ] {
            let policy = hosted_provider_export_marshal_policy("ndis.sys", export).unwrap();
            assert_eq!(policy.side_effect, effect);
            assert_eq!(
                policy.result_semantics,
                HostedProviderExportResultSemantics::Void
            );
        }
    }

    #[test]
    fn ndis_shared_data_alignment_policy_is_scalar_return_only() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisGetSharedDataAlignment")
                .unwrap();
        assert_eq!(policy.argument_count, 0);
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::NtStatus
        );
    }

    #[test]
    fn ndis_buffer_span_policy_treats_buffer_as_typed_mdl_header() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NDIS_BUFFER_TO_SPAN_PAGES").unwrap();
        assert_eq!(policy.argument_count, 1);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::CallerInNdisBuffer
        );
    }

    #[test]
    fn ndis_receive_indication_policies_map_real_provider_helpers() {
        let receive =
            hosted_provider_export_marshal_policy("ndis.sys", "EthFilterDprIndicateReceive")
                .unwrap();
        assert_eq!(receive.argument_count, 8);
        assert_eq!(receive.stack_qwords, 4);
        assert_eq!(
            receive.args[0],
            HostedProviderArgumentMarshal::ProviderHandle
        );
        assert_eq!(receive.args[1], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(
            receive.args[2],
            HostedProviderArgumentMarshal::CallerInBuffer { length_arg: 4 }
        );
        assert_eq!(
            receive.args[3],
            HostedProviderArgumentMarshal::CallerInBuffer { length_arg: 4 }
        );
        assert_eq!(receive.args[4], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(
            receive.args[5],
            HostedProviderArgumentMarshal::CallerInBuffer { length_arg: 6 }
        );
        assert_eq!(receive.args[6], HostedProviderArgumentMarshal::Scalar);
        assert_eq!(receive.args[7], HostedProviderArgumentMarshal::Scalar);

        let status =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisMIndicateStatus").unwrap();
        assert_eq!(status.argument_count, 4);
        assert_eq!(
            status.args[2],
            HostedProviderArgumentMarshal::CallerInBuffer { length_arg: 3 }
        );
    }

    #[test]
    fn ndis_error_log_policy_bounds_varargs() {
        let policy =
            hosted_provider_export_marshal_policy("ndis.sys", "NdisWriteErrorLogEntry").unwrap();
        assert_eq!(policy.argument_count, HOSTED_PROVIDER_EXPORT_ARG_CAP as u8);
        assert_eq!(policy.stack_qwords, 8);
        assert_eq!(
            policy.args[0],
            HostedProviderArgumentMarshal::ProviderHandle
        );
        let mut index = 1usize;
        while index < HOSTED_PROVIDER_EXPORT_ARG_CAP {
            assert_eq!(policy.args[index], HostedProviderArgumentMarshal::Scalar);
            index += 1;
        }
        assert_eq!(
            policy.result_semantics,
            HostedProviderExportResultSemantics::Void
        );
    }

    #[test]
    fn ndis_miniport_block_callback_offsets_match_reactos_nt5_x64() {
        assert_eq!(
            NDIS_MINIPORT_BLOCK_MINIPORT_ADAPTER_CONTEXT_OFFSET_X64,
            0x18
        );
        assert_eq!(NDIS_MINIPORT_BLOCK_MINIPORT_NAME_OFFSET_X64, 0x20);
        assert_eq!(NDIS_MINIPORT_BLOCK_ETH_DB_OFFSET_X64, 0x190);
        assert_eq!(
            NDIS_MINIPORT_BLOCK_PACKET_INDICATE_HANDLER_OFFSET_X64,
            0x1b0
        );
        assert_eq!(NDIS_MINIPORT_BLOCK_SEND_COMPLETE_HANDLER_OFFSET_X64, 0x1b8);
        assert_eq!(NDIS_MINIPORT_BLOCK_SEND_RESOURCES_HANDLER_OFFSET_X64, 0x1c0);
        assert_eq!(NDIS_MINIPORT_BLOCK_RESET_COMPLETE_HANDLER_OFFSET_X64, 0x1c8);
        assert_eq!(
            NDIS_MINIPORT_BLOCK_ETH_RX_INDICATE_HANDLER_OFFSET_X64,
            0x280
        );
        assert_eq!(
            NDIS_MINIPORT_BLOCK_ETH_RX_COMPLETE_HANDLER_OFFSET_X64,
            0x298
        );
        assert_eq!(NDIS_MINIPORT_BLOCK_STATUS_HANDLER_OFFSET_X64, 0x2b0);
        assert_eq!(
            NDIS_MINIPORT_BLOCK_STATUS_COMPLETE_HANDLER_OFFSET_X64,
            0x2b8
        );
        assert_eq!(NDIS_MINIPORT_BLOCK_TD_COMPLETE_HANDLER_OFFSET_X64, 0x2c0);
        assert_eq!(NDIS_MINIPORT_BLOCK_QUERY_COMPLETE_HANDLER_OFFSET_X64, 0x2c8);
        assert_eq!(NDIS_MINIPORT_BLOCK_SET_COMPLETE_HANDLER_OFFSET_X64, 0x2d0);
    }

    #[test]
    fn dc21x4_adapter_rx_ring_offsets_match_reactos_nt5_x64() {
        assert_eq!(DC21X4_ADAPTER_CURRENT_INTERRUPT_MASK_OFFSET_X64, 0x0c);
        assert_eq!(DC21X4_ADAPTER_FLAGS_OFFSET_X64, 0x14);
        assert_eq!(DC21X4_ADAPTER_INTERRUPT_STATUS_OFFSET_X64, 0x18);
        assert_eq!(DC21X4_ADAPTER_CURRENT_RBD_OFFSET_X64, 0x118);
        assert_eq!(DC21X4_ADAPTER_HEAD_RBD_OFFSET_X64, 0x120);
        assert_eq!(DC21X4_ADAPTER_TAIL_RBD_OFFSET_X64, 0x128);
    }

    #[test]
    fn ndis_miniport_characteristics_layout_follows_nt5_versions() {
        assert_eq!(
            ndis_miniport_characteristics_layout(3, 0, NDIS30_MINIPORT_CHARACTERISTICS_LEN_X64),
            Ok(NdisMiniportCharacteristicsLayout {
                required_len: NDIS30_MINIPORT_CHARACTERISTICS_LEN_X64,
                callback_count: 13,
            })
        );
        assert_eq!(
            ndis_miniport_characteristics_layout(4, 0, NDIS40_MINIPORT_CHARACTERISTICS_LEN_X64),
            Ok(NdisMiniportCharacteristicsLayout {
                required_len: NDIS40_MINIPORT_CHARACTERISTICS_LEN_X64,
                callback_count: 16,
            })
        );
        assert_eq!(
            ndis_miniport_characteristics_layout(5, 0, NDIS50_MINIPORT_CHARACTERISTICS_LEN_X64)
                .unwrap()
                .callback_count,
            22
        );
        assert_eq!(
            ndis_miniport_characteristics_layout(5, 1, NDIS51_MINIPORT_CHARACTERISTICS_LEN_X64)
                .unwrap()
                .callback_count,
            NDIS_MINIPORT_CHARACTERISTICS_CALLBACK_CAP as u8
        );
    }

    #[test]
    fn ndis_miniport_characteristics_callback_offsets_are_pointer_slots() {
        let layout =
            ndis_miniport_characteristics_layout(5, 1, NDIS51_MINIPORT_CHARACTERISTICS_LEN_X64)
                .unwrap();
        assert_eq!(layout.callback_offset(0), Some(0x08));
        assert_eq!(layout.callback_offset(15), Some(0x80));
        assert_eq!(layout.callback_offset(24), Some(0xc8));
        assert_eq!(layout.callback_offset(25), None);
    }

    #[test]
    fn ndis_miniport_characteristics_layout_rejects_bad_headers() {
        assert_eq!(
            ndis_miniport_characteristics_layout(5, 1, NDIS51_MINIPORT_CHARACTERISTICS_LEN_X64 - 1),
            Err(NdisMiniportCharacteristicsLayoutError::BufferTooSmall)
        );
        assert_eq!(
            ndis_miniport_characteristics_layout(5, 2, NDIS51_MINIPORT_CHARACTERISTICS_LEN_X64),
            Err(NdisMiniportCharacteristicsLayoutError::BadVersion)
        );
        assert_eq!(
            ndis_miniport_characteristics_layout(6, 0, NDIS51_MINIPORT_CHARACTERISTICS_LEN_X64),
            Err(NdisMiniportCharacteristicsLayoutError::BadVersion)
        );
    }

    #[test]
    fn ndis_protocol_characteristics_layout_follows_nt5_versions() {
        assert_eq!(
            ndis_protocol_characteristics_layout(3, 0, NDIS30_PROTOCOL_CHARACTERISTICS_LEN_X64),
            Ok(NdisProtocolCharacteristicsLayout {
                required_len: NDIS30_PROTOCOL_CHARACTERISTICS_LEN_X64,
                callback_count: 10,
            })
        );
        assert_eq!(
            ndis_protocol_characteristics_layout(4, 0, NDIS40_PROTOCOL_CHARACTERISTICS_LEN_X64),
            Ok(NdisProtocolCharacteristicsLayout {
                required_len: NDIS40_PROTOCOL_CHARACTERISTICS_LEN_X64,
                callback_count: 15,
            })
        );
        assert_eq!(
            ndis_protocol_characteristics_layout(5, 1, NDIS50_PROTOCOL_CHARACTERISTICS_LEN_X64)
                .unwrap()
                .callback_count,
            NDIS_PROTOCOL_CHARACTERISTICS_CALLBACK_CAP as u8
        );
    }

    #[test]
    fn ndis_protocol_characteristics_callback_offsets_match_x64_slots() {
        assert_eq!(NDIS_PROTOCOL_CHARACTERISTICS_NAME_OFFSET_X64, 0x58);

        let ndis40 =
            ndis_protocol_characteristics_layout(4, 0, NDIS40_PROTOCOL_CHARACTERISTICS_LEN_X64)
                .unwrap();
        assert_eq!(ndis40.callback_offset(0), Some(0x08));
        assert_eq!(ndis40.callback_offset(9), Some(0x50));
        assert_eq!(ndis40.callback_offset(10), Some(0x68));
        assert_eq!(ndis40.callback_offset(14), Some(0x88));
        assert_eq!(ndis40.callback_offset(15), None);

        let ndis50 =
            ndis_protocol_characteristics_layout(5, 0, NDIS50_PROTOCOL_CHARACTERISTICS_LEN_X64)
                .unwrap();
        assert_eq!(ndis50.callback_offset(15), Some(0xb0));
        assert_eq!(ndis50.callback_offset(18), Some(0xc8));
        assert_eq!(ndis50.callback_offset(19), None);
    }

    #[test]
    fn ndis_protocol_characteristics_layout_rejects_bad_headers() {
        assert_eq!(
            ndis_protocol_characteristics_layout(4, 0, NDIS40_PROTOCOL_CHARACTERISTICS_LEN_X64 - 1),
            Err(NdisProtocolCharacteristicsLayoutError::BufferTooSmall)
        );
        assert_eq!(
            ndis_protocol_characteristics_layout(5, 2, NDIS50_PROTOCOL_CHARACTERISTICS_LEN_X64),
            Err(NdisProtocolCharacteristicsLayoutError::BadVersion)
        );
        assert_eq!(
            ndis_protocol_characteristics_layout(6, 0, NDIS50_PROTOCOL_CHARACTERISTICS_LEN_X64),
            Err(NdisProtocolCharacteristicsLayoutError::BadVersion)
        );
    }

    #[test]
    fn provider_domain_classifies_absent_metadata_and_callable_domains() {
        assert_eq!(
            classify_hosted_provider_domain(None),
            Ok(HostedProviderDomainStatus::Absent)
        );

        let metadata_only = HostedProviderDomainDescriptor {
            image_offset: 0,
            image_len: 0x12_345,
            image_frames: 0x13,
            pool_base: 0x8800_0000,
            pool_frames: 4,
            export_call_gate: 0,
            provider_domain_id: 0,
            provider_domain_cookie: 0,
            provider_publication_cookie: 0,
        };
        assert_eq!(
            classify_hosted_provider_domain(Some(metadata_only)),
            Ok(HostedProviderDomainStatus::MetadataOnly)
        );

        let callable = HostedProviderDomainDescriptor {
            export_call_gate: 0xfeed,
            provider_domain_id: 0x44,
            provider_domain_cookie: 0x55,
            provider_publication_cookie: 0x55aa,
            ..metadata_only
        };
        assert_eq!(
            classify_hosted_provider_domain(Some(callable)),
            Ok(HostedProviderDomainStatus::Callable(
                HostedProviderDomainBinding {
                    image_offset: callable.image_offset,
                    image_len: callable.image_len,
                    image_frames: callable.image_frames,
                    pool_base: callable.pool_base,
                    pool_frames: callable.pool_frames,
                    export_call_gate: callable.export_call_gate,
                    provider_domain_id: callable.provider_domain_id,
                    provider_domain_cookie: callable.provider_domain_cookie,
                    provider_publication_cookie: callable.provider_publication_cookie,
                }
            ))
        );
    }

    #[test]
    fn provider_domain_rejects_invalid_metadata() {
        let valid = HostedProviderDomainDescriptor {
            image_offset: 0,
            image_len: 0x1000,
            image_frames: 1,
            pool_base: 0x8800_0000,
            pool_frames: 1,
            export_call_gate: 0,
            provider_domain_id: 0,
            provider_domain_cookie: 0,
            provider_publication_cookie: 0,
        };
        assert_eq!(
            classify_hosted_provider_domain(Some(HostedProviderDomainDescriptor {
                image_offset: 1,
                ..valid
            })),
            Err(HostedProviderDomainError::ImageOffsetUnaligned)
        );
        assert_eq!(
            classify_hosted_provider_domain(Some(HostedProviderDomainDescriptor {
                image_len: 0,
                ..valid
            })),
            Err(HostedProviderDomainError::EmptyImage)
        );
        assert_eq!(
            classify_hosted_provider_domain(Some(HostedProviderDomainDescriptor {
                image_len: 0x1001,
                ..valid
            })),
            Err(HostedProviderDomainError::ImageExceedsFrames)
        );
        assert_eq!(
            classify_hosted_provider_domain(Some(HostedProviderDomainDescriptor {
                pool_frames: 0,
                ..valid
            })),
            Err(HostedProviderDomainError::EmptyPoolFrames)
        );
        assert_eq!(
            classify_hosted_provider_domain(Some(HostedProviderDomainDescriptor {
                export_call_gate: 0xbeef,
                ..valid
            })),
            Err(HostedProviderDomainError::EmptyProviderDomainId)
        );
        assert_eq!(
            classify_hosted_provider_domain(Some(HostedProviderDomainDescriptor {
                export_call_gate: 0xbeef,
                provider_domain_id: 1,
                ..valid
            })),
            Err(HostedProviderDomainError::EmptyProviderDomainCookie)
        );
        assert_eq!(
            classify_hosted_provider_domain(Some(HostedProviderDomainDescriptor {
                export_call_gate: 0xbeef,
                provider_domain_id: 1,
                provider_domain_cookie: 2,
                ..valid
            })),
            Err(HostedProviderDomainError::EmptyProviderPublicationCookie)
        );
    }

    #[test]
    fn provider_export_call_plan_uses_gate_without_direct_client_jump() {
        let binding = HostedProviderDomainBinding {
            image_offset: 0x40_000,
            image_len: 0x20_000,
            image_frames: 0x20,
            pool_base: 0x8800_0000,
            pool_frames: 8,
            export_call_gate: 0xbeef,
            provider_domain_id: 0x101,
            provider_domain_cookie: 0x202,
            provider_publication_cookie: 0xfeed_cafe,
        };
        assert_eq!(
            plan_hosted_provider_export_call(binding, 0x1234),
            Ok(HostedProviderExportCallPlan {
                export_call_gate: 0xbeef,
                provider_domain_id: 0x101,
                provider_domain_cookie: 0x202,
                provider_publication_cookie: 0xfeed_cafe,
                provider_export_rva: 0x1234,
                provider_export_offset: 0x41_234,
            })
        );
        assert_eq!(
            plan_hosted_provider_export_call(binding, binding.image_len),
            Err(HostedProviderExportCallError::ExportOutsideImage)
        );
    }

    #[test]
    fn provider_import_binding_requires_private_dependency_without_callable_domain() {
        assert_eq!(
            plan_hosted_provider_import_binding(None, 0x1234),
            Ok(HostedProviderImportBinding::PrivateDependencyRequired)
        );

        assert_eq!(
            plan_hosted_provider_import_binding(
                Some(HostedProviderDomainDescriptor {
                    image_offset: 0,
                    image_len: 0x20_000,
                    image_frames: 0x20,
                    pool_base: 0x9000_0000,
                    pool_frames: 8,
                    export_call_gate: 0,
                    provider_domain_id: 0,
                    provider_domain_cookie: 0,
                    provider_publication_cookie: 0,
                }),
                0x1234,
            ),
            Ok(HostedProviderImportBinding::PrivateDependencyRequired)
        );
    }

    #[test]
    fn provider_import_binding_uses_callable_domain_export_plan() {
        assert_eq!(
            plan_hosted_provider_import_binding(
                Some(HostedProviderDomainDescriptor {
                    image_offset: 0x60_000,
                    image_len: 0x20_000,
                    image_frames: 0x20,
                    pool_base: 0x9000_0000,
                    pool_frames: 8,
                    export_call_gate: 0xcafe,
                    provider_domain_id: 0x303,
                    provider_domain_cookie: 0x404,
                    provider_publication_cookie: 0xabcd,
                }),
                0x2345,
            ),
            Ok(HostedProviderImportBinding::ProviderDomainCall(
                HostedProviderExportCallPlan {
                    export_call_gate: 0xcafe,
                    provider_domain_id: 0x303,
                    provider_domain_cookie: 0x404,
                    provider_publication_cookie: 0xabcd,
                    provider_export_rva: 0x2345,
                    provider_export_offset: 0x62_345,
                }
            ))
        );
    }

    #[test]
    fn provider_import_binding_reports_domain_and_export_errors() {
        assert_eq!(
            plan_hosted_provider_import_binding(
                Some(HostedProviderDomainDescriptor {
                    image_offset: 1,
                    image_len: 0x20_000,
                    image_frames: 0x20,
                    pool_base: 0x9000_0000,
                    pool_frames: 8,
                    export_call_gate: 0xcafe,
                    provider_domain_id: 0x303,
                    provider_domain_cookie: 0x404,
                    provider_publication_cookie: 0xabcd,
                }),
                0x1234,
            ),
            Err(HostedProviderImportBindingError::Domain(
                HostedProviderDomainError::ImageOffsetUnaligned
            ))
        );

        assert_eq!(
            plan_hosted_provider_import_binding(
                Some(HostedProviderDomainDescriptor {
                    image_offset: 0,
                    image_len: 0x20_000,
                    image_frames: 0x20,
                    pool_base: 0x9000_0000,
                    pool_frames: 8,
                    export_call_gate: 0xcafe,
                    provider_domain_id: 0x303,
                    provider_domain_cookie: 0x404,
                    provider_publication_cookie: 0xabcd,
                }),
                0x20_000,
            ),
            Err(HostedProviderImportBindingError::Export(
                HostedProviderExportCallError::ExportOutsideImage
            ))
        );
    }

    #[test]
    fn provider_import_thunk_planner_assigns_fixed_slots() {
        let export_plan = HostedProviderExportCallPlan {
            export_call_gate: 0x1111_2222_3333_4444,
            provider_domain_id: 0x101,
            provider_domain_cookie: 0x202,
            provider_publication_cookie: 0xaaaa_bbbb_cccc_dddd,
            provider_export_rva: 0x4567,
            provider_export_offset: 0x84_567,
        };
        assert_eq!(
            plan_hosted_provider_import_thunk(0x7000_0000, 0x100, 3, export_plan),
            Ok(HostedProviderImportThunkPlan {
                thunk_va: 0x7000_00c0,
                thunk_offset: 0xc0,
                export_call_gate: export_plan.export_call_gate,
                provider_domain_id: export_plan.provider_domain_id,
                provider_domain_cookie: export_plan.provider_domain_cookie,
                provider_publication_cookie: export_plan.provider_publication_cookie,
                provider_export_rva: export_plan.provider_export_rva,
            })
        );
    }

    #[test]
    fn provider_import_thunk_planner_rejects_table_overflow() {
        let export_plan = HostedProviderExportCallPlan {
            export_call_gate: 0x1111_2222_3333_4444,
            provider_domain_id: 0x101,
            provider_domain_cookie: 0x202,
            provider_publication_cookie: 0xaaaa_bbbb_cccc_dddd,
            provider_export_rva: 0x4567,
            provider_export_offset: 0x84_567,
        };
        assert_eq!(
            plan_hosted_provider_import_thunk(0x7000_0000, 0x40, 2, export_plan),
            Err(HostedProviderImportThunkError::ThunkOutsideTable)
        );
        assert_eq!(
            plan_hosted_provider_import_thunk(0x7000_0000, u64::MAX, u64::MAX, export_plan),
            Err(HostedProviderImportThunkError::Overflow)
        );
        assert_eq!(
            plan_hosted_provider_import_thunk(u64::MAX, 0x100, 1, export_plan),
            Err(HostedProviderImportThunkError::Overflow)
        );
        assert_eq!(
            plan_hosted_provider_import_thunk(
                0x7000_0000,
                0x100,
                0,
                HostedProviderExportCallPlan {
                    provider_domain_cookie: 0,
                    ..export_plan
                },
            ),
            Err(HostedProviderImportThunkError::InvalidAuthority)
        );
    }

    #[test]
    fn provider_import_thunk_encoder_preserves_win64_arguments_for_gate() {
        let thunk = HostedProviderImportThunkPlan {
            thunk_va: 0x7000_0040,
            thunk_offset: 0x40,
            export_call_gate: 0x1111_2222_3333_4444,
            provider_domain_id: 0x2122_2324_2526_2728,
            provider_domain_cookie: 0x3132_3334_3536_3738,
            provider_publication_cookie: 0x0102_0304_0506_0708,
            provider_export_rva: 0x5566_7788_99aa_bbcc,
        };
        let mut out = [0xcc; HOSTED_PROVIDER_IMPORT_THUNK_SLOT_LEN as usize];
        encode_hosted_provider_import_thunk(thunk, &mut out).unwrap();
        assert_eq!(
            &out[..HOSTED_PROVIDER_IMPORT_THUNK_LEN],
            &[
                0x48, 0xb8, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x49, 0xba, 0x08, 0x07,
                0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x4c, 0x8d, 0x1d, 0x04, 0x00, 0x00, 0x00, 0x41,
                0xff, 0x63, 0x10, 0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21, 0x38, 0x37, 0x36,
                0x35, 0x34, 0x33, 0x32, 0x31, 0x44, 0x44, 0x33, 0x33, 0x22, 0x22, 0x11, 0x11,
            ]
        );
        assert!(out[HOSTED_PROVIDER_IMPORT_THUNK_LEN..]
            .iter()
            .all(|byte| *byte == 0xcc));

        let mut too_small = [0u8; HOSTED_PROVIDER_IMPORT_THUNK_LEN - 1];
        assert_eq!(
            encode_hosted_provider_import_thunk(thunk, &mut too_small),
            Err(HostedProviderImportThunkError::OutputTooSmall)
        );
    }

    #[test]
    fn provider_callback_thunk_planner_assigns_fixed_slots() {
        assert_eq!(
            plan_hosted_provider_callback_thunk(
                0x7100_0000,
                0x100,
                2,
                0x1111_2222_3333_4444,
                0xfeed_cafe_dead_beef,
                0x0102_0304_0506_0708,
                0x1112_1314_1516_1718,
                0x2122_2324_2526_2728,
            ),
            Ok(HostedProviderCallbackThunkPlan {
                thunk_va: 0x7100_0080,
                thunk_offset: 0x80,
                callback_gate: 0x1111_2222_3333_4444,
                callback_cookie: 0xfeed_cafe_dead_beef,
                provider_publication_cookie: 0x0102_0304_0506_0708,
                target_domain_id: 0x1112_1314_1516_1718,
                target_domain_cookie: 0x2122_2324_2526_2728,
            })
        );
        assert_eq!(
            plan_hosted_provider_callback_thunk(0x7100_0000, 0x40, 1, 0x1, 0x2, 0x3, 0x4, 0x5,),
            Err(HostedProviderImportThunkError::ThunkOutsideTable)
        );
        assert_eq!(
            plan_hosted_provider_callback_thunk(u64::MAX, 0x100, 1, 0x1, 0x2, 0x3, 0x4, 0x5,),
            Err(HostedProviderImportThunkError::Overflow)
        );
        assert_eq!(
            plan_hosted_provider_callback_thunk(0x7100_0000, 0x100, 0, 0x1, 0x2, 0x3, 0, 0x5,),
            Err(HostedProviderImportThunkError::InvalidAuthority)
        );
    }

    #[test]
    fn provider_callback_thunk_encoder_preserves_callback_arguments() {
        let thunk = HostedProviderCallbackThunkPlan {
            thunk_va: 0x7100_0040,
            thunk_offset: 0x40,
            callback_gate: 0x1111_2222_3333_4444,
            callback_cookie: 0x0102_0304_0506_0708,
            provider_publication_cookie: 0x1112_1314_1516_1718,
            target_domain_id: 0x2122_2324_2526_2728,
            target_domain_cookie: 0x3132_3334_3536_3738,
        };
        let mut out = [0xcc; HOSTED_PROVIDER_IMPORT_THUNK_SLOT_LEN as usize];
        encode_hosted_provider_callback_thunk(thunk, &mut out).unwrap();
        assert_eq!(
            &out[..HOSTED_PROVIDER_CALLBACK_THUNK_LEN],
            &[
                0x48, 0xb8, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x49, 0xba, 0x18, 0x17,
                0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x4c, 0x8d, 0x1d, 0x04, 0x00, 0x00, 0x00, 0x41,
                0xff, 0x63, 0x10, 0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21, 0x38, 0x37, 0x36,
                0x35, 0x34, 0x33, 0x32, 0x31, 0x44, 0x44, 0x33, 0x33, 0x22, 0x22, 0x11, 0x11,
            ]
        );
        assert!(out[HOSTED_PROVIDER_CALLBACK_THUNK_LEN..]
            .iter()
            .all(|byte| *byte == 0xcc));

        let mut too_small = [0u8; HOSTED_PROVIDER_CALLBACK_THUNK_LEN - 1];
        assert_eq!(
            encode_hosted_provider_callback_thunk(thunk, &mut too_small),
            Err(HostedProviderImportThunkError::OutputTooSmall)
        );
    }

    fn thunk_slot_key(target: u64) -> HostedThunkSlotKey {
        HostedThunkSlotKey::new(
            HostedProviderObjectOwner::new(7, 11, 9, 13).unwrap(),
            1,
            target,
            0x55,
        )
        .unwrap()
    }

    #[test]
    fn dxg_entry_thunk_carries_exact_resolution_cookie_without_overrunning_slot() {
        let call = HostedProviderExportCallPlan {
            provider_domain_id: 7,
            provider_domain_cookie: 11,
            provider_publication_cookie: 13,
            provider_export_rva: 0x1234,
            provider_export_offset: 0x1234,
            export_call_gate: 0x5678,
        };
        let plan = plan_hosted_provider_import_thunk(0x8000, 64, 0, call).unwrap();
        let mut slot = [0xcc; HOSTED_PROVIDER_IMPORT_THUNK_SLOT_LEN as usize];
        encode_hosted_dxg_registration_thunk(plan, 0x1020_3040, &mut slot).unwrap();
        assert_eq!(&slot[..6], &[0x41, 0xb9, 0x40, 0x30, 0x20, 0x10]);
        assert_eq!(&slot[8..16], &0x1234u64.to_le_bytes());
        assert_eq!(&slot[18..26], &13u64.to_le_bytes());
        assert!(slot[HOSTED_DXG_REGISTRATION_THUNK_LEN..].iter().all(|byte| *byte == 0xcc));
        assert_eq!(
            encode_hosted_dxg_registration_thunk(plan, 0, &mut slot),
            Err(HostedProviderImportThunkError::InvalidAuthority)
        );
    }

    #[test]
    fn thunk_slot_reservation_is_private_and_abort_changes_generation() {
        let mut registry = HostedThunkSlotRegistry::<1>::new();
        let key = thunk_slot_key(0x1000);
        let HostedThunkReservation::Reserved(first) = registry.reserve(key).unwrap() else {
            panic!("first reservation unexpectedly reused a live thunk");
        };
        assert!(!registry.is_live(first, key));
        assert_eq!(registry.reserve(key), Err(HostedThunkSlotError::Busy));
        registry.abort(first, key).unwrap();

        let HostedThunkReservation::Reserved(second) = registry.reserve(key).unwrap() else {
            panic!("aborted thunk unexpectedly remained live");
        };
        assert_eq!(first.index, second.index);
        assert_ne!(first.generation, second.generation);
        assert_eq!(
            registry.commit(first, key),
            Err(HostedThunkSlotError::InvalidToken)
        );
        registry.commit(second, key).unwrap();
        assert!(registry.is_live(second, key));
    }

    #[test]
    fn thunk_slot_live_key_is_deduplicated() {
        let mut registry = HostedThunkSlotRegistry::<2>::new();
        let key = thunk_slot_key(0x2000);
        let HostedThunkReservation::Reserved(token) = registry.reserve(key).unwrap() else {
            panic!("first reservation unexpectedly reused a live thunk");
        };
        registry.commit(token, key).unwrap();
        assert_eq!(
            registry.reserve(key),
            Ok(HostedThunkReservation::Existing(token))
        );
        assert_eq!(registry.slots()[0].leases, 2);
        assert_eq!(registry.slots()[1].state, HostedThunkSlotState::Free);
        assert_eq!(
            registry.release(token, key),
            Ok(HostedThunkLeaseRelease::Retained { remaining: 1 })
        );
        assert!(registry.is_live(token, key));
        assert_eq!(
            registry.release(token, key),
            Ok(HostedThunkLeaseRelease::RetirementRequired)
        );
        assert!(!registry.is_live(token, key));
    }

    #[test]
    fn thunk_slot_retirement_requires_owner_quiescence_before_reuse() {
        let mut registry = HostedThunkSlotRegistry::<1>::new();
        let first_key = thunk_slot_key(0x3000);
        let HostedThunkReservation::Reserved(first) = registry.reserve(first_key).unwrap() else {
            panic!("first reservation unexpectedly reused a live thunk");
        };
        registry.commit(first, first_key).unwrap();
        assert_eq!(
            registry.release(first, first_key),
            Ok(HostedThunkLeaseRelease::RetirementRequired)
        );
        assert_eq!(
            registry.finish_retire(first, first_key, false),
            Err(HostedThunkSlotError::OwnerNotQuiesced)
        );
        assert_eq!(
            registry.reserve(thunk_slot_key(0x4000)),
            Err(HostedThunkSlotError::Full)
        );

        registry.finish_retire(first, first_key, true).unwrap();
        let HostedThunkReservation::Reserved(second) =
            registry.reserve(thunk_slot_key(0x4000)).unwrap()
        else {
            panic!("retired slot unexpectedly resolved as an existing thunk");
        };
        assert_eq!(first.index, second.index);
        assert_ne!(first.generation, second.generation);
    }

    #[test]
    fn thunk_slot_release_rejects_stale_tokens_without_mutation() {
        let mut registry = HostedThunkSlotRegistry::<1>::new();
        let key = thunk_slot_key(0x4500);
        let HostedThunkReservation::Reserved(first) = registry.reserve(key).unwrap() else {
            panic!("first reservation unexpectedly reused a live thunk");
        };
        registry.abort(first, key).unwrap();
        let HostedThunkReservation::Reserved(second) = registry.reserve(key).unwrap() else {
            panic!("second reservation unexpectedly reused a live thunk");
        };
        registry.commit(second, key).unwrap();

        assert_eq!(
            registry.release(first, key),
            Err(HostedThunkSlotError::InvalidToken)
        );
        assert_eq!(registry.slots()[0].leases, 1);
        assert!(registry.is_live(second, key));
    }

    #[test]
    fn thunk_slot_lease_overflow_does_not_mutate_the_live_slot() {
        let mut registry = HostedThunkSlotRegistry::<1>::new();
        let key = thunk_slot_key(0x4800);
        let HostedThunkReservation::Reserved(token) = registry.reserve(key).unwrap() else {
            panic!("first reservation unexpectedly reused a live thunk");
        };
        registry.commit(token, key).unwrap();
        registry.slots[0].leases = u32::MAX;

        assert_eq!(
            registry.reserve(key),
            Err(HostedThunkSlotError::LeaseExhausted)
        );
        assert_eq!(registry.slots()[0].leases, u32::MAX);
        assert!(registry.is_live(token, key));
    }

    #[test]
    fn thunk_slot_registry_reports_capacity_without_mutation() {
        let mut registry = HostedThunkSlotRegistry::<1>::new();
        let key = thunk_slot_key(0x5000);
        let HostedThunkReservation::Reserved(token) = registry.reserve(key).unwrap() else {
            panic!("first reservation unexpectedly reused a live thunk");
        };
        assert_eq!(
            registry.reserve(thunk_slot_key(0x6000)),
            Err(HostedThunkSlotError::Full)
        );
        registry.abort(token, key).unwrap();
        assert_eq!(registry.slots()[0].state, HostedThunkSlotState::Free);
    }

    #[test]
    fn thunk_slot_batch_reserves_all_callbacks_or_none_at_frame_capacity() {
        let mut registry = HostedThunkSlotRegistry::<64>::new();
        let keys = core::array::from_fn::<_, 61, _>(|i| thunk_slot_key(0x7000 + i as u64));
        let mut reservations = [None; 61];
        assert_eq!(
            registry.reserve_batch_with_limit(&keys, &mut reservations, 60),
            Err(HostedThunkSlotError::Full)
        );
        assert!(reservations.iter().all(Option::is_none));
        assert_eq!(registry.available_with_limit(60), 60);
        assert!(registry.slots().iter().all(|slot| slot.key.is_none()));

        let mut fitting = [None; 60];
        registry
            .reserve_batch_with_limit(&keys[..60], &mut fitting, 60)
            .unwrap();
        assert!(fitting.iter().all(|slot| matches!(slot, Some(HostedThunkReservation::Reserved(_)))));
        assert_eq!(registry.available_with_limit(60), 0);
    }

    #[test]
    fn thunk_slot_batch_failure_releases_existing_lease_and_new_reservations() {
        let mut registry = HostedThunkSlotRegistry::<3>::new();
        let existing_key = thunk_slot_key(0x8000);
        let HostedThunkReservation::Reserved(existing) = registry.reserve(existing_key).unwrap()
        else {
            panic!("first reservation unexpectedly reused a live thunk");
        };
        registry.commit(existing, existing_key).unwrap();
        let busy_key = thunk_slot_key(0x8002);
        let HostedThunkReservation::Reserved(busy) = registry.reserve(busy_key).unwrap() else {
            panic!("expected a private reservation");
        };
        let keys = [existing_key, thunk_slot_key(0x8001), busy_key];
        let mut reservations = [None; 3];
        assert_eq!(
            registry.reserve_batch_with_limit(&keys, &mut reservations, 3),
            Err(HostedThunkSlotError::Busy)
        );
        assert_eq!(reservations, [None; 3]);
        assert_eq!(registry.slots()[existing.index as usize].leases, 1);
        assert_eq!(registry.available_with_limit(3), 1);
        assert!(registry.is_live(existing, existing_key));
        assert_eq!(registry.slots()[busy.index as usize].state, HostedThunkSlotState::Reserved);
    }

    #[test]
    fn provider_object_owner_rejects_stale_domain_generations() {
        let owner = HostedProviderObjectOwner::new(7, 11, 9, 13).unwrap();
        assert!(owner.pair_matches(7, 11, 9, 13));
        assert!(!owner.pair_matches(7, 12, 9, 13));
        assert!(!owner.pair_matches(7, 11, 9, 14));
        assert_eq!(HostedProviderObjectOwner::new(0, 11, 9, 13), None);
        assert_eq!(HostedProviderObjectOwner::new(7, 11, 9, 0), None);
    }

    #[test]
    fn provider_release_progress_retains_only_failed_resources() {
        let mut progress = HostedProviderReleaseProgress::new(0b111);
        let mut first_seen = 0u64;
        assert!(!progress.release_with(|bit| {
            first_seen |= 1 << bit;
            bit != 1
        }));
        assert_eq!(first_seen, 0b111);
        assert_eq!(progress.pending(), 0b010);

        let mut retry_seen = 0u64;
        assert!(progress.release_with(|bit| {
            retry_seen |= 1 << bit;
            true
        }));
        assert_eq!(retry_seen, 0b010);
        assert!(progress.is_complete());
    }

    #[test]
    fn provider_release_progress_accepts_late_owned_resources() {
        let mut progress = HostedProviderReleaseProgress::new(0b001);
        assert!(progress.release_with(|bit| bit == 0));

        progress.add_pending(0b110);
        let mut seen = 0u64;
        assert!(progress.release_with(|bit| {
            seen |= 1 << bit;
            true
        }));
        assert_eq!(seen, 0b110);
    }

    #[test]
    fn provider_release_progress_is_idempotent_when_complete() {
        let mut progress = HostedProviderReleaseProgress::new(0);
        let mut calls = 0u64;
        assert!(progress.release_with(|_| {
            calls += 1;
            false
        }));
        assert_eq!(calls, 0);
        assert_eq!(progress.pending(), 0);
    }

    #[test]
    fn one_shot_callback_retires_only_after_provider_wrapper_returns() {
        let mut state = HostedOneShotCallbackState::new();
        let scheduled = state.begin_schedule().unwrap();
        state.commit_schedule(scheduled).unwrap();
        assert!(!state.can_retire());

        let active = state.begin_provider_dispatch().unwrap();
        state.observe_callback(active).unwrap();
        assert!(!state.can_retire());
        assert!(state.complete_provider_dispatch(active).unwrap());
        assert!(state.can_retire());
    }

    #[test]
    fn one_shot_callback_requeue_keeps_parent_live() {
        let mut state = HostedOneShotCallbackState::new();
        let first = state.begin_schedule().unwrap();
        state.commit_schedule(first).unwrap();
        let active = state.begin_provider_dispatch().unwrap();
        state.observe_callback(active).unwrap();

        let second = state.begin_schedule().unwrap();
        state.commit_schedule(second).unwrap();
        assert!(!state.complete_provider_dispatch(active).unwrap());

        let active = state.begin_provider_dispatch().unwrap();
        state.observe_callback(active).unwrap();
        assert!(state.complete_provider_dispatch(active).unwrap());
    }

    #[test]
    fn one_shot_callback_rejects_duplicate_queue_ownership() {
        let mut state = HostedOneShotCallbackState::new();
        let scheduled = state.begin_schedule().unwrap();
        state.commit_schedule(scheduled).unwrap();
        assert_eq!(
            state.begin_schedule(),
            Err(HostedOneShotCallbackError::Busy)
        );
    }

    #[test]
    fn one_shot_callback_requires_observed_callback_before_completion() {
        let mut state = HostedOneShotCallbackState::new();
        let scheduled = state.begin_schedule().unwrap();
        state.commit_schedule(scheduled).unwrap();
        let active = state.begin_provider_dispatch().unwrap();
        assert_eq!(
            state.complete_provider_dispatch(active),
            Err(HostedOneShotCallbackError::InvalidTransition)
        );
        state.mark_provider_dispatch_indeterminate(active).unwrap();
        assert!(!state.can_retire());
    }

    #[test]
    fn one_shot_callback_indeterminate_schedule_never_quiesces() {
        let mut state = HostedOneShotCallbackState::new();
        let scheduled = state.begin_schedule().unwrap();
        state.mark_schedule_indeterminate(scheduled).unwrap();
        assert!(!state.can_retire());
        assert_eq!(
            state.begin_schedule(),
            Err(HostedOneShotCallbackError::Indeterminate)
        );
    }

    #[test]
    fn one_shot_callback_aborted_schedule_returns_to_idle() {
        let mut state = HostedOneShotCallbackState::new();
        let scheduled = state.begin_schedule().unwrap();
        state.cancel_schedule(scheduled).unwrap();
        assert!(state.can_retire());
    }

    #[test]
    fn one_shot_callback_rejects_stale_dispatch_token() {
        let mut state = HostedOneShotCallbackState::new();
        let first = state.begin_schedule().unwrap();
        state.commit_schedule(first).unwrap();
        let first_active = state.begin_provider_dispatch().unwrap();
        state.observe_callback(first_active).unwrap();
        state.complete_provider_dispatch(first_active).unwrap();

        let second = state.begin_schedule().unwrap();
        state.commit_schedule(second).unwrap();
        let second_active = state.begin_provider_dispatch().unwrap();
        assert_eq!(
            state.observe_callback(first_active),
            Err(HostedOneShotCallbackError::InvalidToken)
        );
        state.observe_callback(second_active).unwrap();
    }
}

mod file_pump_return;
mod backend_pump_rows;
mod backend_irp_operations;
mod completion_step;
mod provider_worker_choice;
pub mod paging_transfer;
mod redrive_pass;
mod work_rows;
mod copy_receipts;
pub use copy_receipts::CopyReceipts;
pub use completion_step::{CompletionRetryWake, CompletionStep};
pub use redrive_pass::{drive_until_settled, RedrivePass};
pub use work_rows::{fill_row, free_row};
mod file_dispatch_tail;
pub use file_dispatch_tail::{FileTailBuffer, FileTailNext, FileTailStage};
pub use provider_worker_choice::{
    choose_provider_worker, ProviderWorkerChoice, ProviderWorkerUse,
};
pub use backend_pump_rows::{BackendCollect, BackendTicket, KeptBackendPumps};
pub use backend_irp_operations::{IrpOperationAdmission, IrpOperationKey, IrpOperations};
pub use file_pump_return::{scoped_resume, FilePumpCollect, FilePumpReturned, KeptFilePump, ScopedResume};
