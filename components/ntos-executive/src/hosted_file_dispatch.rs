//! Stateless File IRP execution and owned dispatch/ACK adapters.
//!
//! Owned callers release manager borrows before invocation. A backend caller whose pump stops
//! unfinished keeps it (`hosted_backend_pumps`) and collects its true result later (#420).

use super::*;
use nt_io_manager::detached_file_irp::{
    ExternalFileIrpAckInvocation, ExternalFileIrpAcknowledgement, ExternalFileIrpCancelInvocation,
    ExternalFileIrpCancelOutcome, ExternalFileIrpCancelReturn, ExternalFileIrpCompletionReturn,
    ExternalFileIrpCopyInvocation, ExternalFileIrpCopyOutcome, ExternalFileIrpCopyReturn,
    ExternalFileIrpInvocation, ExternalFileIrpOutcome, ExternalFileIrpOutputCapture,
    ExternalFileIrpPumpKey,
    ExternalFileIrpReturn,
};

/// Root's completion-storage selector copies the retained Type3InputBuffer before ACK.
pub(super) const FSD_DISPATCH_COPY_MUTABLE_INPUT: u64 = super::FSD_DISPATCH_COPY_MUTABLE_INPUT;

const SCSI_EXECUTE_REFUSAL_STAGES: [&[u8]; 3] =
    [b"prepare", b"reserve-data", b"dispatch-busy"];
static SCSI_EXECUTE_REFUSALS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static SCSI_EXECUTE_LAST_STATUS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Read-only attribution for a SCSI request rejected before provider entry.
#[derive(Clone, Copy)]
pub(super) enum ScsiAdmissionBusyStage {
    WorkerSelection,
    IngressRoute,
    TransferLease,
    ResourceState,
    ProjectionBank,
    WorkerEntry,
}

const SCSI_ADMISSION_BUSY_NAMES: [&[u8]; 6] = [
    b"worker-selection", b"ingress-route", b"transfer-lease", b"resource-state",
    b"projection-bank", b"worker-entry",
];
static SCSI_ADMISSION_BUSY: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
static SCSI_ADMISSION_BUSY_INSTANCE: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
static SCSI_ADMISSION_BUSY_IRP: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
static ROOT_IDLE_PRIMARY_WAIT_SAMPLES: AtomicU64 = AtomicU64::new(0);

/// Observe an exact retained primary provider immediately before root blocks in its idle
/// receive while AddDevice owns the root. Earlier ingress samples cannot describe this state.
pub(super) unsafe fn trace_primary_wait_before_root_idle() {
    use crate::spawn_hosts::shared_ingress::owner::runtime;

    if !crate::service_sec_image::root_add_device_exclusive_pending() {
        return;
    }
    let Some(instances) = (&*core::ptr::addr_of!(DRIVER_INSTANCES)).as_ref() else {
        return;
    };
    for instance in 0..instances.len() {
        let Some(route) = hosted_ingress_sources::primary_route(instance) else { continue; };
        let Some(kept) = hosted_backend_pumps::retained_file_route_snapshot(route) else {
            continue;
        };
        if kept.count != 1 || kept.instance != instance || kept.dispatch_instance != instance
            || kept.major != 27 || kept.pump_kind != 1 || !kept.awaiting_own_wake
            || kept.ordinary_worker || kept.executor_tcb != route.identity().executor
        {
            continue;
        }
        let parent = runtime::nested::retained_child_work_census(route);
        let wait = runtime::service_wait_census(route, parent.current_dispatch, parent.current_reply);
        let (Some(reply), Ok(current)) = (parent.current_reply, runtime::current_reply(route))
        else { continue; };
        if reply == 0 || reply != current || wait.exact_rows != 1 || wait.phase != 4
            || wait.next_call != 0 || wait.can_resume != 1 || wait.running_lane != 0
        {
            continue;
        }
        let sample = ROOT_IDLE_PRIMARY_WAIT_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
        if sample > 16 && !sample.is_power_of_two() {
            return;
        }
        print_str(b"[root-idle-primary-wait] sample/instance/irp/seq/route/reply/token=");
        print_u64(sample);
        print_str(b"/"); print_u64(instance as u64);
        print_str(b"/"); print_hex64(kept.irp_id);
        print_str(b"/"); print_u64(kept.dispatch_seq);
        print_str(b"/"); print_u64(route.badge());
        print_str(b"/"); print_hex64(reply);
        print_str(b"/"); print_u64(wait.token);
        print_str(b"\n");
        crate::win32k_glue::trace_hosted_tcb_debug_state(b"root-idle-primary-wait", kept.executor_tcb, reply);
        return;
    }
}

pub(super) fn record_scsi_admission_busy(
    request: Option<&IrpDispatchRequest>,
    stage: ScsiAdmissionBusyStage,
    instance: usize,
) -> Option<u64> {
    let request = request?;
    if request._reserved0 != nt_io_abi::IRP_DISPATCH_SCSI_SRB { return None; }
    let index = stage as usize;
    SCSI_ADMISSION_BUSY_INSTANCE[index].store(instance as u64, Ordering::Relaxed);
    SCSI_ADMISSION_BUSY_IRP[index].store(request.irp_id, Ordering::Relaxed);
    Some(SCSI_ADMISSION_BUSY[index].fetch_add(1, Ordering::Relaxed).saturating_add(1))
}

/// Bounded observation only. Readiness is a scheduling hint; this never authorizes admission.
pub(super) unsafe fn trace_scsi_ingress_busy(
    request: &IrpDispatchRequest,
    instance: usize,
    route: nt_component_suspension::peer_registry::PeerRoute,
    selected_worker: bool,
    divertible_primary_worker: bool,
    count: u64,
) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let primary = hosted_ingress_sources::primary_route(instance);
    let readiness = runtime::admission_readiness(route).ok();
    let active_dispatch = runtime::dispatch(route).ok();
    let retained_file = hosted_backend_pumps::retained_file_route_snapshot(route);
    let lane = route.identity().lane;
    print_str(b"[scsi-ingress-busy] instance/irp/count/route/lane/worker/divertible-worker/primary/primary-parked=");
    print_u64(instance as u64);
    print_str(b"/0x");
    print_hex64(request.irp_id);
    print_str(b"/");
    print_u64(count);
    print_str(b"/");
    print_u64(route.badge());
    print_str(b"/");
    print_u64(lane.index as u64);
    print_str(b":");
    print_u64(lane.generation);
    print_str(b"/");
    print_u64(u64::from(selected_worker));
    print_str(b"/");
    print_u64(u64::from(divertible_primary_worker));
    print_str(b"/");
    print_u64(primary.map_or(0, |route| route.badge()));
    print_str(b"/");
    print_u64(u64::from(primary.is_some_and(|route| runtime::primary_dispatch_parked(route))));
    print_str(b" receive/held/idle/phase/epoch/pool/receiver-excludes/current/held-reply/pool-excludes=");
    if let Some(readiness) = readiness {
        print_u64(u64::from(readiness.receive_busy));
        print_str(b"/");
        print_u64(u64::from(readiness.held_call));
        print_str(b"/");
        print_u64(u64::from(readiness.lane_idle));
        print_str(b"/");
        print_u64(match readiness.lane_phase {
            Some(nt_component_suspension::LanePhase::Running) => 1,
            Some(nt_component_suspension::LanePhase::Suspended) => 2,
            Some(nt_component_suspension::LanePhase::NestedExecution(_)) => 3,
            Some(nt_component_suspension::LanePhase::Idle) => 4,
            Some(_) => 5,
            None => 0,
        });
        print_str(b"/");
        print_u64(active_dispatch.map_or(0, |dispatch| dispatch.epoch()));
        print_str(b"/");
        print_u64(readiness.pool_len as u64);
        print_str(b":");
        print_u64(readiness.pool_capacity as u64);
        print_str(b"/");
        print_u64(u64::from(readiness.receiver_excludes_reply));
        print_str(b"/");
        print_u64(u64::from(readiness.receiver_current_reply));
        print_str(b"/");
        print_u64(u64::from(readiness.held_call_reply));
        print_str(b"/");
        print_u64(u64::from(readiness.pool_excludes_reply));
        print_str(b" owner-kind/route/admitted=");
        if let Some(owner) = readiness.retained_reply_owner {
            print_u64(match owner.kind {
                nt_component_suspension::RetainedReplyKind::External => 1,
                nt_component_suspension::RetainedReplyKind::Reserved => 2,
                nt_component_suspension::RetainedReplyKind::Stored => 3,
                nt_component_suspension::RetainedReplyKind::CheckedOut => 4,
            });
            print_str(b"/");
            print_u64(owner.route.map_or(0, |route| route.badge()));
            print_str(b"/");
            print_u64(u64::from(owner.admitted));
        } else {
            print_str(b"none");
        }
    } else {
        print_str(b"unknown");
    }
    print_str(b" kept-file=count/irp/seq/major/instance/dispatch-instance/tcb/bank/worker/pump/retryable/awaiting/yield-pending=");
    if let Some(ref kept) = retained_file {
        print_u64(kept.count);
        print_str(b"/0x");
        print_hex64(kept.irp_id);
        print_str(b"/");
        print_u64(kept.dispatch_seq);
        print_str(b"/");
        print_u64(kept.major);
        print_str(b"/");
        print_u64(kept.instance as u64);
        print_str(b"/");
        print_u64(kept.dispatch_instance as u64);
        print_str(b"/");
        print_u64(kept.executor_tcb);
        print_str(b"/0x");
        print_hex64(kept.shared_va);
        print_str(b"/");
        print_u64(u64::from(kept.ordinary_worker));
        print_str(b"/"); print_u64(kept.pump_kind);
        print_str(b"/"); print_u64(u64::from(kept.retryable));
        print_str(b"/"); print_u64(u64::from(kept.awaiting_own_wake));
        print_str(b"/"); print_u64(u64::from(kept.scheduler_yield_pending));
    } else {
        print_str(b"none");
    }
    let mut primary_tcb_probe = None;
    if let Some(primary) = primary {
        let parent = runtime::nested::retained_child_work_census(primary);
        let wait = runtime::service_wait_census(
            primary, parent.current_dispatch, parent.current_reply,
        );
        print_str(b" primary-parent=dispatch/reply/route-rows/exact-rows/phase/parent-reply/flags=");
        print_u64(parent.current_dispatch.map_or(0, |dispatch| dispatch.epoch()));
        print_str(b"/0x"); print_hex64(parent.current_reply.unwrap_or(0));
        print_str(b"/"); print_u64(parent.route_parent_count as u64);
        print_str(b"/"); print_u64(parent.exact_parent_count as u64);
        print_str(b"/"); print_u64(parent.parent_phase);
        print_str(b"/0x"); print_hex64(parent.parent_reply);
        print_str(b"/0x"); print_hex64(parent.flags);
        print_str(b" primary-wait=route-rows/exact-rows/phase/token/top/next-call/can-resume/running/flags=");
        print_u64(wait.route_rows as u64);
        print_str(b"/"); print_u64(wait.exact_rows as u64);
        print_str(b"/"); print_u64(wait.phase);
        print_str(b"/"); print_u64(wait.token);
        print_str(b"/"); print_u64(wait.external_top);
        print_str(b"/"); print_u64(wait.next_call);
        print_str(b"/"); print_u64(wait.can_resume);
        print_str(b"/"); print_u64(wait.running_lane);
        print_str(b"/0x"); print_hex64(wait.flags);
        // A parked primary needs its provider's next Call before it can resume. Sample its
        // physical worker on the first few already-bounded Busy observations only.
        if count <= 4 && primary == route && wait.exact_rows == 1 && wait.next_call == 0 {
            if let Some(kept) = retained_file.as_ref().filter(|kept| {
                kept.count == 1 && kept.instance == instance
                    && kept.dispatch_instance == instance && kept.pump_kind == 1
                    && kept.awaiting_own_wake && kept.executor_tcb == primary.identity().executor
            }) {
                if let (Some(reply), Ok(current)) =
                    (parent.current_reply, runtime::current_reply(primary))
                {
                    if reply != 0 && reply == current {
                        primary_tcb_probe = Some((kept.executor_tcb, reply));
                    }
                }
            }
        }
    }
    print_str(b"\n");
    if let Some((tcb, reply)) = primary_tcb_probe {
        crate::win32k_glue::trace_hosted_tcb_debug_state(b"scsi-primary-wait", tcb, reply);
    }
}

fn record_scsi_execute_refusal(projection: &IrpProjection, stage: usize, status: nt_status::NtStatus) {
    if !matches!(&projection.parameters, IoParameters::Scsi(_)) { return; }
    SCSI_EXECUTE_LAST_STATUS[stage].store(status.raw() as u32 as u64, Ordering::Relaxed);
    SCSI_EXECUTE_REFUSALS[stage].fetch_add(1, Ordering::Relaxed);
}

pub(super) fn print_scsi_execute_refusals() {
    for (stage, label) in SCSI_EXECUTE_REFUSAL_STAGES.iter().enumerate() {
        let count = SCSI_EXECUTE_REFUSALS[stage].load(Ordering::Relaxed);
        if count == 0 { continue; }
        print_str(b"[census] scsi-execute-refusal stage=");
        print_str(label);
        print_str(b" count=");
        print_u64(count);
        print_str(b" last-status=0x");
        print_hex64(SCSI_EXECUTE_LAST_STATUS[stage].load(Ordering::Relaxed));
        print_str(b"\n");
    }
    for (stage, label) in SCSI_ADMISSION_BUSY_NAMES.iter().enumerate() {
        let count = SCSI_ADMISSION_BUSY[stage].load(Ordering::Relaxed);
        if count == 0 { continue; }
        print_str(b"[census] scsi-admission-busy stage=");
        print_str(label);
        print_str(b" count=");
        print_u64(count);
        print_str(b" instance=");
        print_u64(SCSI_ADMISSION_BUSY_INSTANCE[stage].load(Ordering::Relaxed));
        print_str(b" irp=0x");
        print_hex64(SCSI_ADMISSION_BUSY_IRP[stage].load(Ordering::Relaxed));
        print_str(b"\n");
    }
}

#[must_use = "retain either the manager return or the original invocation and native continuation"]
pub(super) enum InvokeResult {
    Returned(ExternalFileIrpReturn),
    ChildWorkYield {
        invocation: ExternalFileIrpInvocation,
        key: ExternalFileIrpPumpKey,
        continuation: FileDispatchContinuation,
    },
    /// A malformed native epoch cannot be used as authority; both owners still survive.
    UnkeyedChildWorkYield {
        invocation: ExternalFileIrpInvocation,
        continuation: FileDispatchContinuation,
    },
}

#[must_use = "resume the exact native dispatch before finishing this File invocation"]
pub(super) struct FileDispatchContinuation {
    native: FileIrpPumpContinuation,
    instance_index: usize,
    /// The invocation's output contract, selected once at preparation.
    capture: ExternalFileIrpOutputCapture,
    /// The lane the IRP's dispatch used; its tail controls use the same one.
    mode: FilePumpMode,
    /// Which native dispatch of this invocation is running (#420).
    stage: FileStage,
}

/// A File invocation's running native dispatch: the IRP itself, with the effects owed after
/// its return, or one of the controls its METHOD_NEITHER terminal owes afterwards (#420).
enum FileStage {
    Dispatch(ExecuteTail),
    Tail(nt_hosted_runtime::FileTailStage<FileTerminal>),
}

/// The IRP's genuine non-pending return, carried through its tail controls.
#[derive(Clone, Copy)]
struct FileTerminal {
    status: nt_status::NtStatus,
    information: u64,
    file_context: Option<u64>,
}

/// What a File execution does after its native dispatch returns. A kept pump carries it
/// so the resumed return runs the same tail exactly once.
#[derive(Clone, Copy)]
pub(super) struct ExecuteTail {
    instance_index: usize,
    irp_id: u64,
    major: u8,
    scsi_data: bool,
    route_instance: usize,
    route_inst: DriverInstance,
}

impl ExecuteTail {
    /// The tail of an execution that owns no post-dispatch effect.
    fn none(instance_index: usize, irp_id: u64, major: u8, route_instance: usize,
        route_inst: DriverInstance) -> Self {
        Self { instance_index, irp_id, major, scsi_data: false, route_instance, route_inst }
    }

    fn finish(self, result: Option<HostedIrpTransportResult>) -> HostedIrpTransportResult {
        if self.scsi_data {
            match result {
                Some(HostedIrpTransportResult::NotDispatched { .. }) => {
                    if unsafe { hosted_scsi_dma_reservation::release_after_ack(self.irp_id) }
                        .is_err()
                    {
                        unsafe { hosted_scsi_dma_reservation::quarantine(self.irp_id) };
                    }
                }
                None | Some(HostedIrpTransportResult::Indeterminate { .. }) =>
                    unsafe { hosted_scsi_dma_reservation::quarantine(self.irp_id) },
                Some(HostedIrpTransportResult::Returned { .. }) => {}
            }
        }
        if result.is_none() {
            print_str(b"[hosted-file] exact dispatch unavailable instance/irp=");
            print_u64(self.instance_index as u64);
            print_str(b"/");
            print_hex_u64(self.irp_id);
            print_str(b"\n");
        }
        let result = result.unwrap_or(HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        });
        if self.major == major::IRP_MJ_CREATE
            && matches!(result, HostedIrpTransportResult::Returned {
                status: nt_status::NtStatus::SUCCESS, ..
            })
            && unsafe { hosted_instance_video_port_initialized(self.route_inst) }
        {
            if let Err(transport_status) =
                unsafe { commit_video_registry_parameters_for_instance(self.route_inst) }
            {
                // Native CREATE already published its File. A later registry failure cannot
                // undo it.
                register_instance_ready(self.route_instance, false);
                return HostedIrpTransportResult::Indeterminate { transport_status };
            }
        }
        result
    }

    /// Reserve the SCSI data DMA this dispatch moves; its settlement is then owed by `finish`.
    fn reserve_scsi_data(
        &mut self,
        request: &IrpDispatchRequest,
        projection: &IrpProjection,
    ) -> Result<(), nt_status::NtStatus> {
        let IoParameters::Scsi(parameters) = &projection.parameters else { return Ok(()) };
        if parameters.data_length == 0 { return Ok(()); }
        unsafe {
            hosted_scsi_dma_reservation::reserve_for_dispatch(
                request, parameters.route.provider_pdo, u64::from(parameters.data_length),
            )
        }?;
        self.scsi_data = true;
        Ok(())
    }
}

/// The effect a backend dispatch owes after its native return (#420). A kept backend pump
/// carries it, so a resumed return runs the same tail exactly once.
pub(super) enum BackendTail {
    /// The caller owns every post-dispatch effect.
    None,
    /// `execute`'s SCSI DMA settlement and CREATE registry commit.
    Execute(ExecuteTail),
    /// A successful completion ACK finishes the source CREATE subject it retired.
    Ack { instance_index: usize, irp_id: IrpId },
}

impl BackendTail {
    /// `None` is the exact dispatch's own "the instance is not available".
    pub(super) fn finish(
        self,
        result: Option<HostedIrpTransportResult>,
    ) -> Option<HostedIrpTransportResult> {
        match self {
            Self::None => result,
            Self::Execute(tail) => Some(tail.finish(result)),
            Self::Ack { instance_index, irp_id } => {
                let result = result.unwrap_or(HostedIrpTransportResult::NotDispatched {
                    status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
                });
                finish_source_create_ack(instance_index, irp_id, &result);
                Some(result)
            }
        }
    }

    /// The tail of a pump that genuinely returned.
    pub(super) fn finish_returned(self, result: HostedIrpTransportResult) -> HostedIrpTransportResult {
        self.finish(Some(result)).expect("a returned dispatch keeps its result")
    }
}

impl FileDispatchContinuation {
    pub(super) fn epoch(&self) -> u64 { self.native.epoch() }

    pub(super) fn child_work_ready(&self) -> bool { self.native.child_work_ready() }

    pub(super) fn retry_without_new_child(&self) -> bool {
        self.native.retry_without_new_child()
    }

    pub(super) fn pump_kind_for_census(&self) -> u64 {
        self.native.pump_kind_for_census()
    }

    pub(super) fn scheduler_yield_pending(&self) -> bool {
        self.native.scheduler_yield_pending()
    }

    pub(super) fn awaiting_own_wake(&self) -> bool { self.native.awaiting_own_wake() }

    pub(super) fn record_child_step(
        &mut self,
        step: crate::service_sec_image::NestedChildStep,
    ) -> Result<(), crate::service_sec_image::NestedChildStep> {
        self.native.record_child_step(step)
    }

    /// The caller has already run or retained one exact outer-loop child step. Reborrow the
    /// running stage's buffer from the move-only invocation only for the receive half; no stack
    /// slice survives. The return is received by that stage exactly once.
    pub(super) unsafe fn resume_after_child(
        self,
        mut invocation: ExternalFileIrpInvocation,
    ) -> Result<InvokeResult, (ExternalFileIrpInvocation, Self)> {
        let Self { native, instance_index, capture, mode, stage } = self;
        let progress = {
            let mut empty = [0u8; 0];
            let buffer: &mut [u8] = match &stage {
                FileStage::Dispatch(_) => invocation.buffers_mut().split().1,
                FileStage::Tail(tail) => match tail.buffer() {
                    nt_hosted_runtime::FileTailBuffer::MutableInput => invocation.input_mut(),
                    nt_hosted_runtime::FileTailBuffer::Empty => &mut empty,
                },
            };
            native.resume_after_child(buffer)
        };
        match progress {
            Ok(FileIrpResumeProgress::Completed(result)) => Ok(match stage {
                FileStage::Dispatch(tail) => finish_invoke_result(
                    invocation, instance_index, capture, mode, tail.finish(Some(result))),
                FileStage::Tail(tail) =>
                    tail_control_returned(invocation, instance_index, capture, mode, tail, result),
            }),
            Ok(FileIrpResumeProgress::ChildWorkYield(native)) => Ok(yielded(
                invocation, Self { native, instance_index, capture, mode, stage })),
            Err(native) => Err((invocation, Self { native, instance_index, capture, mode, stage })),
        }
    }
}

/// Admitted File IRP invocations that concluded or stopped (#427). A dispatch no lane admitted
/// concludes before anything enters, so nothing nests inside it and it is not counted.
static ADMITTED_EXITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(super) fn admitted_exits() -> u64 {
    ADMITTED_EXITS.load(core::sync::atomic::Ordering::Acquire)
}

fn admitted_exit() {
    ADMITTED_EXITS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
}

/// Key a stopped stage's continuation to its invocation.
fn yielded(
    invocation: ExternalFileIrpInvocation,
    continuation: FileDispatchContinuation,
) -> InvokeResult {
    admitted_exit();
    match ExternalFileIrpPumpKey::new(&invocation, continuation.epoch()) {
        Some(key) => InvokeResult::ChildWorkYield { invocation, key, continuation },
        None => InvokeResult::UnkeyedChildWorkYield { invocation, continuation },
    }
}

enum FileExecuteProgress {
    Returned(HostedIrpTransportResult),
    ChildWorkYield(FileDispatchContinuation),
}

/// An owned File caller's invocation: a pump that stops unfinished stays with the caller's
/// File row as a continuation, which a later root boundary resumes (#420).
pub(super) fn invoke_retaining(
    mut invocation: ExternalFileIrpInvocation,
    caller: nt_process::native_handle::NativeHandleCaller,
    capture: ExternalFileIrpOutputCapture,
) -> InvokeResult {
    let projection = invocation.projection().clone();
    let route = invocation.route();
    let Some((instance_index, _)) = instance_by_driver_id(route.driver_id().raw()) else {
        print_str(b"[hosted-file] detached invoke missing driver instance\n");
        return InvokeResult::Returned(invocation.returned(ExternalFileIrpOutcome::NotEntered {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        }));
    };
    if route.driver_id() != projection.driver_id || route.device_id() != projection.device_id {
        return InvokeResult::Returned(invocation.returned(ExternalFileIrpOutcome::NotEntered {
            status: nt_status::NtStatus::INVALID_PARAMETER,
        }));
    }
    let progress = {
        let (input, output) = invocation.buffers_mut().split();
        if let IoParameters::Scsi(parameters) = &projection.parameters {
            match nt_io_manager::scsi_srb_wire::encode_scsi_dispatch_input(
                parameters, projection.irp_id, input,
            ) {
                Ok(packet) => execute_retaining(
                    instance_index, caller, &projection, &packet, output, capture),
                Err(error) => FileExecuteProgress::Returned(
                    HostedIrpTransportResult::NotDispatched {
                        status: match error {
                            nt_io_manager::scsi_srb_wire::ScsiWireError::NoCapacity =>
                                nt_status::NtStatus::INSUFFICIENT_RESOURCES,
                            _ => nt_status::NtStatus::INVALID_PARAMETER,
                        },
                    }),
            }
        } else {
            execute_retaining(instance_index, caller, &projection, input, output, capture)
        }
    };
    match progress {
        FileExecuteProgress::Returned(result) => finish_invoke_result(
            invocation, instance_index, capture, FilePumpMode::Retained, result),
        FileExecuteProgress::ChildWorkYield(continuation) => yielded(invocation, continuation),
    }
}

/// The IRP's native dispatch returned `result`. A METHOD_NEITHER terminal then owes its copy
/// and ACK controls; each runs on the IRP's own lane and, if its pump stops, stays with this
/// File owner's continuation as its stage instead of fencing (#420).
fn finish_invoke_result(
    invocation: ExternalFileIrpInvocation,
    instance_index: usize,
    capture: ExternalFileIrpOutputCapture,
    mode: FilePumpMode,
    result: HostedIrpTransportResult,
) -> InvokeResult {
    let mutable_input = capture == ExternalFileIrpOutputCapture::MethodNeitherInput;
    if mutable_input {
        let projection = invocation.projection();
        trace_port_connect_execute(1, projection.irp_id, projection.device_id);
    }
    match result {
        // No lane could admit it yet (#427): not entered, and not a failure of the request.
        HostedIrpTransportResult::NotDispatched { status: nt_status::NtStatus::DEVICE_BUSY } =>
            conclude(invocation, capture, ExternalFileIrpOutcome::NotAdmitted),
        HostedIrpTransportResult::NotDispatched { status } =>
            conclude(invocation, capture, ExternalFileIrpOutcome::NotEntered { status }),
        HostedIrpTransportResult::Returned { status: nt_status::NtStatus::PENDING, .. } =>
            conclude(invocation, capture, ExternalFileIrpOutcome::Pending),
        HostedIrpTransportResult::Returned { status, information, file_context } => {
            let terminal = FileTerminal {
                status,
                information,
                file_context: major::is_create_major(invocation.projection().major)
                    .then_some(file_context),
            };
            follow_tail(invocation, instance_index, capture, mode,
                nt_hosted_runtime::FileTailStage::first(terminal, mutable_input))
        }
        HostedIrpTransportResult::Indeterminate { transport_status } =>
            conclude(invocation, capture, ExternalFileIrpOutcome::Indeterminate { transport_status }),
    }
}

fn follow_tail(
    invocation: ExternalFileIrpInvocation,
    instance_index: usize,
    capture: ExternalFileIrpOutputCapture,
    mode: FilePumpMode,
    next: nt_hosted_runtime::FileTailNext<FileTerminal, nt_status::NtStatus>,
) -> InvokeResult {
    match next {
        nt_hosted_runtime::FileTailNext::Issue(stage) =>
            issue_tail_control(invocation, instance_index, capture, mode, stage),
        nt_hosted_runtime::FileTailNext::Finish(FileTerminal { status, information, file_context }) =>
            conclude(invocation, capture,
                ExternalFileIrpOutcome::Returned { status, information, file_context }),
        nt_hosted_runtime::FileTailNext::Indeterminate(transport_status) =>
            conclude(invocation, capture, ExternalFileIrpOutcome::Indeterminate { transport_status }),
    }
}

fn tail_operation(stage: &nt_hosted_runtime::FileTailStage<FileTerminal>) -> u64 {
    match stage {
        nt_hosted_runtime::FileTailStage::CopyMutableInput(_) => FSD_DISPATCH_COPY_MUTABLE_INPUT,
        nt_hosted_runtime::FileTailStage::AckCompletion(_) => FSD_DISPATCH_ACK_COMPLETION,
    }
}

fn issue_tail_control(
    mut invocation: ExternalFileIrpInvocation,
    instance_index: usize,
    capture: ExternalFileIrpOutputCapture,
    mode: FilePumpMode,
    stage: nt_hosted_runtime::FileTailStage<FileTerminal>,
) -> InvokeResult {
    let irp_id = invocation.irp_id();
    let operation = tail_operation(&stage);
    let storage_instance = match control_storage(instance_index, irp_id, operation) {
        Ok(storage_instance) => storage_instance,
        Err(refused) =>
            return tail_control_returned(invocation, instance_index, capture, mode, stage, refused),
    };
    let expected = invocation.input_mut().len() as u64;
    trace_mutable_control_probe(
        if operation == FSD_DISPATCH_COPY_MUTABLE_INPUT { 10 } else { 12 },
        irp_id, instance_index, expected, None,
    );
    let progress = {
        let mut empty = [0u8; 0];
        let buffer: &mut [u8] = match stage.buffer() {
            nt_hosted_runtime::FileTailBuffer::MutableInput => invocation.input_mut(),
            nt_hosted_runtime::FileTailBuffer::Empty => &mut empty,
        };
        unsafe {
            let caller = crate::initial_system_driver_caller();
            match mode {
                FilePumpMode::Retained => dispatch_irp_for_instance_exact_retaining(
                    storage_instance, operation, 0, 0, irp_id.raw(), 0, 0, 0, 0, None, &[],
                    buffer, caller),
                FilePumpMode::ChildWork => dispatch_irp_for_instance_exact_suspend_aware(
                    storage_instance, operation, 0, 0, irp_id.raw(), 0, 0, 0, 0, None, &[],
                    buffer, Some(caller)),
            }
        }
    };
    match progress {
        HostedIrpDispatchProgress::Returned(result) => tail_control_returned(
            invocation, instance_index, capture, mode, stage,
            result.unwrap_or(HostedIrpTransportResult::NotDispatched {
                status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
            })),
        HostedIrpDispatchProgress::ChildWorkYield(native) => yielded(invocation,
            FileDispatchContinuation {
                native, instance_index, capture, mode, stage: FileStage::Tail(stage),
            }),
    }
}

/// A tail control's genuine return, received exactly once by its stage.
fn tail_control_returned(
    mut invocation: ExternalFileIrpInvocation,
    instance_index: usize,
    capture: ExternalFileIrpOutputCapture,
    mode: FilePumpMode,
    stage: nt_hosted_runtime::FileTailStage<FileTerminal>,
    result: HostedIrpTransportResult,
) -> InvokeResult {
    let irp_id = invocation.irp_id();
    let operation = tail_operation(&stage);
    let result = control_tail(instance_index, irp_id, operation).finish_returned(result);
    let expected = invocation.input_mut().len() as u64;
    let copy = operation == FSD_DISPATCH_COPY_MUTABLE_INPUT;
    trace_mutable_control_probe(if copy { 11 } else { 13 }, irp_id, instance_index,
        if copy { expected } else { 0 }, Some(&result));
    let exact = match result {
        HostedIrpTransportResult::Returned {
            status: nt_status::NtStatus::SUCCESS, information, file_context: 0,
        } => information == if copy { expected } else { 0 },
        _ => false,
    };
    let outcome = if exact {
        Ok(())
    } else {
        Err(match result {
            HostedIrpTransportResult::NotDispatched { status }
            | HostedIrpTransportResult::Indeterminate { transport_status: status }
            | HostedIrpTransportResult::Returned { status, .. } => status,
        })
    };
    follow_tail(invocation, instance_index, capture, mode, stage.returned(outcome))
}

fn conclude(
    invocation: ExternalFileIrpInvocation,
    capture: ExternalFileIrpOutputCapture,
    outcome: ExternalFileIrpOutcome,
) -> InvokeResult {
    if !matches!(outcome, ExternalFileIrpOutcome::NotAdmitted) { admitted_exit(); }
    let trace = capture == ExternalFileIrpOutputCapture::MethodNeitherInput;
    let (irp_id, device_id) = (invocation.projection().irp_id, invocation.projection().device_id);
    if trace { trace_port_connect_execute(2, irp_id, device_id); }
    let returned = invocation.returned(outcome);
    if trace { trace_port_connect_execute(3, irp_id, device_id); }
    InvokeResult::Returned(returned)
}

/// Bounded observation of an exact METHOD_NEITHER terminal's copy and ACK handoff.
fn trace_mutable_control_probe(
    stage: u64, irp: IrpId, instance_index: usize, expected: u64,
    result: Option<&HostedIrpTransportResult>,
) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    let (kind, status, information) = match result {
        None => (0, 0, 0),
        Some(HostedIrpTransportResult::NotDispatched { status }) =>
            (1, status.raw() as u32 as u64, 0),
        Some(HostedIrpTransportResult::Returned { status, information, .. }) =>
            (2, status.raw() as u32 as u64, *information),
        Some(HostedIrpTransportResult::Indeterminate { transport_status }) =>
            (3, transport_status.raw() as u32 as u64, 0),
    };
    print_str(b"[mutable-control-probe] stage/irp/instance/expected/kind/status/info=");
    print_u64(stage); print_str(b"/");
    print_hex_u64(irp.raw()); print_str(b"/");
    print_u64(instance_index as u64); print_str(b"/");
    print_u64(expected); print_str(b"/");
    print_u64(kind); print_str(b"/");
    print_hex_u64(status); print_str(b"/");
    print_u64(information); print_str(b"\n");
}

/// A port-local CONNECT may yield while its provider waits for nested root work. The original
/// invocation is returned intact; only a genuine native return may reach `finish_invoke_result`.
pub(super) fn invoke_suspend_aware(
    mut invocation: ExternalFileIrpInvocation,
    caller: nt_process::native_handle::NativeHandleCaller,
    capture: ExternalFileIrpOutputCapture,
) -> InvokeResult {
    let projection = invocation.projection().clone();
    let route = invocation.route();
    let Some((instance_index, _)) = instance_by_driver_id(route.driver_id().raw()) else {
        return InvokeResult::Returned(invocation.returned(ExternalFileIrpOutcome::NotEntered {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        }));
    };
    if route.driver_id() != projection.driver_id || route.device_id() != projection.device_id
        || capture != ExternalFileIrpOutputCapture::MethodNeitherInput
        || projection.major != major::IRP_MJ_INTERNAL_DEVICE_CONTROL
    {
        return InvokeResult::Returned(invocation.returned(ExternalFileIrpOutcome::NotEntered {
            status: nt_status::NtStatus::INVALID_PARAMETER,
        }));
    }
    trace_port_connect_execute(0, projection.irp_id, projection.device_id);
    let progress = {
        let (input, output) = invocation.buffers_mut().split();
        execute_port_connect_suspend_aware(
            instance_index, caller, &projection, input, output,
        )
    };
    match progress {
        FileExecuteProgress::Returned(result) => finish_invoke_result(
            invocation, instance_index, capture, FilePumpMode::ChildWork, result),
        FileExecuteProgress::ChildWorkYield(continuation) => yielded(invocation, continuation),
    }
}

fn trace_port_connect_execute(stage: u64, irp: nt_io_manager::IrpId, device: nt_io_manager::DeviceId) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    let rsp: u64;
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nostack, nomem, preserves_flags)); }
    print_str(b"[port-connect-execute] stage/irp/device=");
    print_u64(stage);
    print_str(b"/");
    print_hex_u64(irp.raw());
    print_str(b"/");
    print_hex_u64(device.raw());
    print_str(b" rsp=");
    print_hex_u64(rsp);
    print_str(b"\n");
}

pub(super) fn acknowledge(
    invocation: ExternalFileIrpAckInvocation,
) -> ExternalFileIrpCompletionReturn {
    let Some((instance_index, _)) = instance_by_driver_id(invocation.route().driver_id().raw())
    else {
        return invocation.acknowledged(ExternalFileIrpAcknowledgement::NotEntered {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        });
    };
    let outcome = acknowledgement_result(control(
        instance_index,
        invocation.irp_id(),
        FSD_DISPATCH_ACK_COMPLETION,
        0,
        &mut [],
    ));
    invocation.acknowledged(outcome)
}

pub(super) fn cancel(invocation: ExternalFileIrpCancelInvocation) -> ExternalFileIrpCancelReturn {
    let Some((instance_index, _)) = instance_by_driver_id(invocation.route().driver_id().raw())
    else {
        return invocation.returned(ExternalFileIrpCancelOutcome::NotEntered {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        });
    };
    let result = control(
        instance_index,
        invocation.irp_id(),
        FSD_DISPATCH_CANCEL_IRP,
        0,
        &mut [],
    );
    let outcome = match result {
        HostedIrpTransportResult::NotDispatched { status } => {
            ExternalFileIrpCancelOutcome::NotEntered { status }
        }
        HostedIrpTransportResult::Returned {
            status: nt_status::NtStatus::SUCCESS,
            information: 1,
            file_context: 0,
        } => ExternalFileIrpCancelOutcome::Accepted,
        HostedIrpTransportResult::Returned {
            status,
            information: 0,
            file_context: 0,
        } if status.is_error() => ExternalFileIrpCancelOutcome::Rejected { status },
        HostedIrpTransportResult::Indeterminate { transport_status } => {
            ExternalFileIrpCancelOutcome::Indeterminate { transport_status }
        }
        HostedIrpTransportResult::Returned { .. } => ExternalFileIrpCancelOutcome::Indeterminate {
            transport_status: nt_status::NtStatus::INVALID_PARAMETER,
        },
    };
    invocation.returned(outcome)
}

pub(super) fn copy(mut invocation: ExternalFileIrpCopyInvocation) -> ExternalFileIrpCopyReturn {
    let Some((instance_index, _)) = instance_by_driver_id(invocation.route().driver_id().raw())
    else {
        return invocation.returned(ExternalFileIrpCopyOutcome::NotEntered {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        });
    };
    let irp_id = invocation.irp_id();
    let offset = invocation.offset() as u64;
    let requested_len = invocation.requested_len();
    let result = control(
        instance_index,
        irp_id,
        if invocation.capture_kind() == ExternalFileIrpOutputCapture::MethodNeitherInput {
            FSD_DISPATCH_COPY_MUTABLE_INPUT
        } else {
            FSD_DISPATCH_COPY_COMPLETION
        },
        offset,
        invocation.staging_mut(),
    );
    let outcome = match result {
        HostedIrpTransportResult::NotDispatched { status } => {
            ExternalFileIrpCopyOutcome::NotEntered { status }
        }
        HostedIrpTransportResult::Returned {
            status: nt_status::NtStatus::SUCCESS,
            information,
            file_context: 0,
        } if information <= requested_len as u64 => ExternalFileIrpCopyOutcome::Copied {
            bytes: information as usize,
        },
        HostedIrpTransportResult::Returned {
            status,
            information: 0,
            file_context: 0,
        } if status.is_error() => ExternalFileIrpCopyOutcome::Rejected { status },
        HostedIrpTransportResult::Indeterminate { transport_status } => {
            ExternalFileIrpCopyOutcome::Indeterminate { transport_status }
        }
        HostedIrpTransportResult::Returned { .. } => ExternalFileIrpCopyOutcome::Indeterminate {
            transport_status: nt_status::NtStatus::INVALID_PARAMETER,
        },
    };
    invocation.returned(outcome)
}

pub(super) fn acknowledgement_result(
    result: HostedIrpTransportResult,
) -> ExternalFileIrpAcknowledgement {
    match result {
        HostedIrpTransportResult::NotDispatched { status } => {
            ExternalFileIrpAcknowledgement::NotEntered { status }
        }
        HostedIrpTransportResult::Returned {
            status: nt_status::NtStatus::SUCCESS,
            information: 0,
            file_context: 0,
        } => ExternalFileIrpAcknowledgement::Acknowledged,
        HostedIrpTransportResult::Returned {
            status,
            information: 0,
            file_context: 0,
        } if status.is_error() => ExternalFileIrpAcknowledgement::Rejected { status },
        HostedIrpTransportResult::Returned { .. } => {
            ExternalFileIrpAcknowledgement::Indeterminate {
                transport_status: nt_status::NtStatus::INVALID_PARAMETER,
            }
        }
        HostedIrpTransportResult::Indeterminate { transport_status } => {
            ExternalFileIrpAcknowledgement::Indeterminate { transport_status }
        }
    }
}

/// Only the completion-storage selectors are controls; the storage instance is resolved once.
fn control_storage(
    instance_index: usize,
    irp_id: IrpId,
    operation: u64,
) -> Result<usize, HostedIrpTransportResult> {
    if !matches!(
        operation,
        FSD_DISPATCH_ACK_COMPLETION
            | FSD_DISPATCH_COPY_COMPLETION
            | FSD_DISPATCH_COPY_MUTABLE_INPUT
            | FSD_DISPATCH_CANCEL_IRP
    ) || irp_id.raw() == 0
    {
        return Err(HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::INVALID_PARAMETER,
        });
    }
    Ok(hosted_completion_storage_instance(instance_index))
}

fn control_tail(instance_index: usize, irp_id: IrpId, operation: u64) -> BackendTail {
    if operation == FSD_DISPATCH_ACK_COMPLETION {
        BackendTail::Ack { instance_index, irp_id }
    } else {
        BackendTail::None
    }
}

/// A successful ACK retired the source CREATE's retained IRP; finish its subject.
fn finish_source_create_ack(instance_index: usize, irp_id: IrpId, result: &HostedIrpTransportResult) {
    if !matches!(result, HostedIrpTransportResult::Returned {
        status: nt_status::NtStatus::SUCCESS,
        information: 0,
        file_context: 0,
    }) {
        return;
    }
    if let Some(source) = instance(instance_index) {
        if let Some(identity) = hosted_source_create_security::lookup_retained_irp(source, irp_id) {
            hosted_create_subject_registration::finish(
                source,
                identity,
                hosted_create_subject_registration::SourceCreateCompletion::AcknowledgedTerminal,
            );
        }
    }
}

pub(super) fn control(
    instance_index: usize,
    irp_id: IrpId,
    operation: u64,
    offset: u64,
    output: &mut [u8],
) -> HostedIrpTransportResult {
    let storage_instance = match control_storage(instance_index, irp_id, operation) {
        Ok(storage_instance) => storage_instance,
        Err(refused) => return refused,
    };
    let mutable_probe = matches!(operation,
        FSD_DISPATCH_COPY_MUTABLE_INPUT | FSD_DISPATCH_ACK_COMPLETION);
    let probe_stage = if operation == FSD_DISPATCH_COPY_MUTABLE_INPUT { 20 } else { 22 };
    if mutable_probe {
        trace_mutable_control_probe(
            probe_stage, irp_id, instance_index, storage_instance as u64, None,
        );
    }
    let result = unsafe {
        let caller = crate::initial_system_driver_caller();
        dispatch_irp_for_instance_exact(
            storage_instance,
            operation,
            0,
            0,
            irp_id.raw(),
            0,
            offset,
            0,
            0,
            None,
            &[],
            output,
            Some(caller),
        )
    }
    .unwrap_or(HostedIrpTransportResult::NotDispatched {
        status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
    });
    if mutable_probe {
        trace_mutable_control_probe(
            probe_stage + 1, irp_id, instance_index, storage_instance as u64, Some(&result),
        );
    }
    control_tail(instance_index, irp_id, operation).finish_returned(result)
}

/// [`control`] for a caller whose row keeps a ticket (#420): an unfinished pump with no lane
/// to keep it stays kept with its ACK tail, and the row's next turn collects the true result.
pub(super) fn control_kept(
    instance_index: usize,
    irp_id: IrpId,
    operation: u64,
    offset: u64,
    output: &mut [u8],
) -> hosted_backend_pumps::BackendDispatch {
    let storage_instance = match control_storage(instance_index, irp_id, operation) {
        Ok(storage_instance) => storage_instance,
        Err(refused) => return hosted_backend_pumps::BackendDispatch::Returned(refused),
    };
    unsafe {
        hosted_backend_pumps::dispatch_exact(
            storage_instance, operation, 0, 0, irp_id.raw(), 0, offset, 0, 0, None, &[], output,
            crate::initial_system_driver_caller(),
            control_tail(instance_index, irp_id, operation),
        )
    }
    .unwrap_or(hosted_backend_pumps::BackendDispatch::Returned(
        HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        },
    ))
}

/// Issue a retained PnP ACK to its captured physical completion store. The dependent driver
/// route is deliberately not resolved again: it may now name a different provider publication.
pub(super) fn control_exact_storage(
    storage_instance: usize,
    storage_domain: HostedDomainIdentity,
    irp_id: IrpId,
    operation: u64,
    offset: u64,
    output: &mut [u8],
) -> HostedIrpTransportResult {
    if operation != FSD_DISPATCH_ACK_COMPLETION
        || irp_id.raw() == 0
        || instance(storage_instance).is_none_or(|inst| {
            !inst.ready || instance_domain_identity(inst) != Some(storage_domain)
        })
        || io_manager_mut().hosted_domain_identity(storage_domain.domain_id)
            != Some(storage_domain)
        || unsafe { hosted_provider_dispatch_route_for_instance(storage_instance) }.is_some()
    {
        return HostedIrpTransportResult::NotDispatched {
            status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
        };
    }
    unsafe {
        dispatch_irp_for_instance_exact(
            storage_instance,
            operation,
            0,
            0,
            irp_id.raw(),
            0,
            offset,
            0,
            0,
            None,
            &[],
            output,
            Some(crate::initial_system_driver_caller()),
        )
    }
    .unwrap_or(HostedIrpTransportResult::NotDispatched {
        status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
    })
}

/// Execute a File IRP for a caller whose row keeps a ticket (#420): an unfinished pump with no
/// lane to keep it stays kept with its execute tail, and the row's next turn collects the true
/// result.
pub(super) fn execute_kept(
    instance_index: usize,
    caller: nt_process::native_handle::NativeHandleCaller,
    projection: &IrpProjection,
    input: &[u8],
    output: &mut [u8],
) -> hosted_backend_pumps::BackendDispatch {
    use hosted_backend_pumps::BackendDispatch;
    let (request, route_instance, route_inst, device_object) =
        match prepare_dispatch_request(
            instance_index, projection, input.len(), output.len(),
            ExternalFileIrpOutputCapture::Information,
        ) {
            Ok(prepared) => prepared,
            Err(status) => return BackendDispatch::Returned(
                HostedIrpTransportResult::NotDispatched { status }),
        };
    let mut tail = ExecuteTail::none(instance_index, projection.irp_id.raw(), projection.major,
        route_instance, route_inst);
    if let Err(status) = tail.reserve_scsi_data(&request, projection) {
        return BackendDispatch::Returned(HostedIrpTransportResult::NotDispatched { status });
    }
    unsafe {
        hosted_backend_pumps::dispatch_exact(
            route_instance,
            projection.major as u64,
            projection.minor as u64,
            device_object,
            projection.irp_id.raw(),
            projection.file_id.map(FileId::raw).unwrap_or(0),
            projection_fsctl(projection),
            projection.user_data,
            projection.requestor_tid,
            Some(request),
            input,
            output,
            caller,
            BackendTail::Execute(tail),
        )
    }
    .expect("an execute tail always yields a result")
}

fn prepare_dispatch_request(
    instance_index: usize,
    projection: &IrpProjection,
    input_len: usize,
    output_len: usize,
    capture: ExternalFileIrpOutputCapture,
) -> Result<(IrpDispatchRequest, usize, DriverInstance, u64), nt_status::NtStatus> {
    let mut request = hosted_irp_dispatch_request(
        instance_index, projection, input_len, output_len,
    )?;
    if capture == ExternalFileIrpOutputCapture::BufferedDeviceControlCapacity {
        request._reserved0 = nt_io_abi::IRP_DISPATCH_BUFFERED_OUTPUT_CAPACITY;
        if !nt_io_abi::valid_buffered_output_capacity_dispatch(&request) {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
    }
    let Some((route_instance, route_inst, device_object)) =
        hosted_driver_device_route_by_device_id_for_irp(
            projection.device_id.raw(), Some(projection.irp_id),
        ).filter(|(index, _, _)| *index == instance_index)
    else {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    };
    Ok((request, route_instance, route_inst, device_object))
}

fn execute_port_connect_suspend_aware(
    instance_index: usize,
    caller: nt_process::native_handle::NativeHandleCaller,
    projection: &IrpProjection,
    input: &[u8],
    output: &mut [u8],
) -> FileExecuteProgress {
    let (request, route_instance, route_inst, device_object) = match prepare_dispatch_request(
        instance_index, projection, input.len(), output.len(),
        ExternalFileIrpOutputCapture::MethodNeitherInput,
    ) {
        Ok(prepared) => prepared,
        Err(status) => return FileExecuteProgress::Returned(
            HostedIrpTransportResult::NotDispatched { status },
        ),
    };
    let progress = unsafe {
        dispatch_irp_for_instance_exact_suspend_aware(
            route_instance,
            projection.major as u64,
            projection.minor as u64,
            device_object,
            projection.irp_id.raw(),
            projection.file_id.map(FileId::raw).unwrap_or(0),
            projection_fsctl(projection),
            projection.user_data,
            projection.requestor_tid,
            Some(request),
            input,
            output,
            Some(caller),
        )
    };
    match progress {
        HostedIrpDispatchProgress::Returned(result) => FileExecuteProgress::Returned(
            result.unwrap_or(HostedIrpTransportResult::NotDispatched {
                status: nt_status::NtStatus::DEVICE_NOT_CONNECTED,
            }),
        ),
        HostedIrpDispatchProgress::ChildWorkYield(native) => {
            FileExecuteProgress::ChildWorkYield(FileDispatchContinuation {
                native, instance_index,
                capture: ExternalFileIrpOutputCapture::MethodNeitherInput,
                mode: FilePumpMode::ChildWork,
                stage: FileStage::Dispatch(ExecuteTail::none(instance_index,
                    projection.irp_id.raw(), projection.major, route_instance, route_inst)),
            })
        }
    }
}

/// Owned File callers: execute the IRP. A pump that stops unfinished with no lane to keep it
/// (a root turn that may not block, a nested child step, a scheduler service) stays in its
/// File owner as a continuation instead of returning an uncertain result (#420).
fn execute_retaining(
    instance_index: usize,
    caller: nt_process::native_handle::NativeHandleCaller,
    projection: &IrpProjection,
    input: &[u8],
    output: &mut [u8],
    capture: ExternalFileIrpOutputCapture,
) -> FileExecuteProgress {
    let (request, route_instance, route_inst, device_object) =
        match prepare_dispatch_request(
            instance_index, projection, input.len(), output.len(), capture,
        ) {
            Ok(prepared) => prepared,
            Err(status) => {
                record_scsi_execute_refusal(projection, 0, status);
                return FileExecuteProgress::Returned(
                    HostedIrpTransportResult::NotDispatched { status });
            }
        };
    let mut tail = ExecuteTail::none(instance_index, projection.irp_id.raw(), projection.major,
        route_instance, route_inst);
    if let Err(status) = tail.reserve_scsi_data(&request, projection) {
        record_scsi_execute_refusal(projection, 1, status);
        return FileExecuteProgress::Returned(HostedIrpTransportResult::NotDispatched { status });
    }
    let progress = unsafe {
        dispatch_irp_for_instance_exact_retaining(
            route_instance,
            projection.major as u64,
            projection.minor as u64,
            device_object,
            projection.irp_id.raw(),
            projection.file_id.map(FileId::raw).unwrap_or(0),
            projection_fsctl(projection),
            projection.user_data,
            projection.requestor_tid,
            Some(request),
            input,
            output,
            caller,
        )
    };
    match progress {
        HostedIrpDispatchProgress::Returned(result) => {
            if let Some(HostedIrpTransportResult::NotDispatched { status }) = result.as_ref() {
                if *status == nt_status::NtStatus::DEVICE_BUSY {
                    record_scsi_execute_refusal(projection, 2, *status);
                }
            }
            FileExecuteProgress::Returned(tail.finish(result))
        }
        HostedIrpDispatchProgress::ChildWorkYield(native) =>
            FileExecuteProgress::ChildWorkYield(FileDispatchContinuation {
                native, instance_index, capture, mode: FilePumpMode::Retained,
                stage: FileStage::Dispatch(tail),
            }),
    }
}
