//! `win32k_glue` — the executive-side win32k client plumbing: RO-map win32k's
//! USER/session arenas into GUI clients, per-client cross-AS page attach (w32_*), the GDI/display
//! driver loaders, and the win32k syscall dispatch + backtrace.
//! Client-window ownership and mapping transitions live in `win32k_attach.rs`.
#![allow(clippy::all)]
use crate::*;
use alloc::vec::Vec;
use nt_component_suspension::{NestedRestoreChain, NestedRestoreResultKey};
use nt_time::CoalescedRetryWake;
pub(crate) use nt_user_host::win32k_dispatch_outcome::{
    Win32kDispatchOutcome, Win32kDispatchWithReceipt, Win32kPreEntryBusyReceipt,
    Win32kPreEntryBusyStage, Win32kProcessCreateResult,
};

#[path = "win32k_pending_dispatch.rs"]
mod pending_dispatch;
#[path = "win32k_receive.rs"]
mod receive;
#[path = "ordinary_gui_copyout_owner.rs"]
pub(crate) mod ordinary_gui_copyout_owner;
#[path = "win32k_lane_diagnostics.rs"]
mod lane_diagnostics;
pub(crate) use receive::{prepare_receive_yield, prepare_service_wait_yield,
    prepare_root_maintenance_yield,
    root_maintenance_continuation_is_current,
    resume_suspended_receive_component, receive_continuation_is_current,
    resume_suspended_service_wait_component, service_wait_continuation_is_current,
    trace_service_wait_stale,
    trace_callback_service_wait_resumed,
    trace_receive_phase, ReceiveFaultCapture, ReceivePumpCompletion, ServiceWaitPumpCompletion,
    RootMaintenancePumpCompletion, RootMaintenancePumpReturn,
    resume_suspended_root_maintenance_component, classify_root_maintenance_returned_pump,
    unclassified_root_maintenance_return,
    resume_suspended_nested_restore_receive, nested_receive_page_busy, NestedReceiveRefusal,
    resume_nested_gui_copyout_capture,
    admit_gui_reply,
    resume_nested_gui_copyout_reply,
    resume_root_maintenance_gui_copyout_reply, RootGuiReplyError,
    resume_root_maintenance_gui_copyout_capture, RootGuiCaptureError,
    NestedRestorePumpCompletion,
    settle_nested_restore_result};
pub(crate) use pending_dispatch::{
    DispatcherWait,
    shared_page_client_identity, trace_unowned_pump_pause, try_capture_exact_shared_resume_snapshot,
    select_and_restore_shared_resume_snapshot,
    select_and_restore_claimed_page_snapshot,
    select_and_restore_shared_resume_snapshot_outcome, SharedResumeSelection,
    RootMaintenanceReceivePage, RootMaintenancePagePhase, RootMaintenancePageError,
    settle_root_maintenance_pump_page,
    SuspendedPumpSnapshot,
    restore_shared_resume_snapshot_effect, SharedResumeRestoreEffect, SharedResumeSnapshot,
    take_pending_lpc_wait_dispatch, take_pending_provider_wait_dispatch,
    pending_yield_observation, fence_pending_yield, peek_pending_yield_client,
    pending_owner_epoch, advance_pending_owner_epoch,
    restore_pending_lpc_wait_dispatch, restore_pending_provider_wait_dispatch,
    LpcWaitPumpCompletion,
    GuiCopyoutResult,
    PendingLpcWaitDispatch, PendingProviderWaitDispatch, ProviderWaitPumpCompletion, ProviderWaitResume,
    PendingReceiveDispatch, ReceiveYield, take_pending_receive_dispatch,
    restore_pending_receive_dispatch,
    PendingServiceWaitDispatch, ServiceWaitYield, take_pending_service_wait_dispatch,
    DirectSourcePageRestore,
    KernelJobPublication, park_kernel_job_publication, restore_kernel_job_publication,
    restore_pending_service_wait_dispatch,
    PendingRootMaintenanceDispatch, RootMaintenanceYield, take_pending_root_maintenance_dispatch,
    pending_root_maintenance_dispatch_is_some,
    restore_pending_root_maintenance_dispatch,
    PendingNestedRestoreDispatch, NestedRestoreOrigin, ResumedOrigin, take_pending_nested_restore_dispatch,
    restore_pending_nested_restore_dispatch, pending_nested_restore_dispatch_is_some,
};
use pending_dispatch::{
    capture_dispatcher_wait, capture_initial_arg_snapshot, capture_lpc_wait_repark, capture_provider_wait_repark,
    capture_shared_resume_snapshot, park_callback_suspended_page, park_deferred_source_ioctl_page,
    reacquire_parked_callback_page,
    settle_pump_page, settle_service_wait_pump_page,
    LPC_WAIT_LAST_PUMP_SUSPENDED, LPC_WAIT_PENDING_DISPATCH, PROVIDER_WAIT_LAST_PUMP_SUSPENDED,
    PROVIDER_WAIT_PENDING_DISPATCH,
    RECEIVE_PENDING_DISPATCH,
    SERVICE_WAIT_PENDING_DISPATCH,
    ROOT_MAINTENANCE_PENDING_DISPATCH,
    NESTED_RESTORE_PENDING_DISPATCH,
};

pub(crate) const WINDOWPROC_LPARAM_OFFSET: u64 = 0x28;
const WINDOWPROC_PAYLOAD_OFFSET: u32 = 0x40;
const WND_DWUSERDATA_OFFSET: u64 = 0x110;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_NCCREATE: u32 = 0x0081;
const EXPLORER_ATL_START_WINDOW_PROC: u64 = crate::HOSTED_IMAGE_BASE + 0x13060;
const EXPLORER_ATL_WIN_MODULE_RVA: u64 = 0x446b8;
const ATL_CREATE_WND_LIST_OFFSET: u64 = 0x30;
const ATL_CREATE_WND_DATA_THIS_OFFSET: u64 = 0x00;
const ATL_CREATE_WND_DATA_TID_OFFSET: u64 = 0x08;
const ATL_CREATE_WND_DATA_NEXT_OFFSET: u64 = 0x10;

static USER_CALLBACK_DISPATCH_IDS: AtomicU64 = AtomicU64::new(0);

/// Issue the one identity carried from pre-entry staging through physical lane admission.
/// Exhaustion refuses a fresh dispatch instead of wrapping to a live identity.
pub(crate) fn next_win32k_dispatch_id() -> Option<u64> {
    USER_CALLBACK_DISPATCH_IDS
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| current.checked_add(1))
        .ok()?
        .checked_add(1)
}
static USER_CALLBACK_RENDEZVOUS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_WINLOGON_API0: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_EXPLORER_API0_REDIRECTS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_EXPLORER_FAILURES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_EXPLORER_DEAD_FAILURES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_EXPLORER_NCCREATE_FALSES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_EXPLORER_NCCREATE_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_EXPLORER_ATL_CREATE_DATA_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_TABLE_VALID: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_REAL_REDIRECTS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_REAL_RETURNS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_RESUME_IP_REJECTS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_CONTEXT_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_WM_CREATE_GATE_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_MOUSE_ROUTE_SELECTED_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_MOUSE_ROUTE_RETURN_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_REAL_RESOURCE_STARTED: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_CONTINUATION_PUSHES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_CONTINUATION_UNWINDS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_CONTINUATION_OVERFLOWS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_NESTED_DISPATCHES: AtomicU64 = AtomicU64::new(0);
// Diagnostic only: a fixed serial budget across nested entry, park, and terminal records.
static USER_CALLBACK_NESTED_FRONTIER_TRACES: AtomicU64 = AtomicU64::new(0);
static NESTED_PROVIDER_RESUME_SHAPE_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_NESTED_SSN_1298: AtomicU64 = AtomicU64::new(0);
static WIN32K_WINDOW_EXTRA_INGRESS_TRACES: AtomicU64 = AtomicU64::new(0);
static WIN32K_BUSY_INGRESS_TRACES: AtomicU64 = AtomicU64::new(0);
static SOURCE_IOCTL_PAGE_TRACES: AtomicU64 = AtomicU64::new(0);
static SOURCE_IOCTL_HANDOFF_TRACES: AtomicU64 = AtomicU64::new(0);

/// Read-only evidence. These words never authorize a page write or Reply.
#[derive(Clone, Copy)]
pub(crate) struct SourceIoctlPageObservation {
    header_dispatch: u64,
    request_kind: u64,
    request_ssn: u64,
    client_pi: u64,
    client_tid: u64,
    client_badge: u64,
    holder_kind: u64,
    holder_dispatch: u64,
    holder_lane_generation: u64,
    holder_client_generation: u64,
}

impl SourceIoctlPageObservation {
    pub(crate) fn words(self) -> [u64; 10] {
        [self.header_dispatch, self.request_kind, self.request_ssn,
            self.client_pi, self.client_tid, self.client_badge,
            self.holder_kind, self.holder_dispatch,
            self.holder_lane_generation, self.holder_client_generation]
    }

    fn has_no_holder(self) -> bool {
        self.holder_kind == 0 && self.holder_dispatch == 0
            && self.holder_lane_generation == 0 && self.holder_client_generation == 0
    }

    pub(crate) fn is_active_user_page(self) -> bool {
        self.request_kind == win32k_subsystem::WIN32K_REQUEST_USER_ORIGIN
            && self.request_ssn != 0 && self.client_tid != 0 && self.client_badge != 0
            && self.holder_kind == 2 && self.header_dispatch != 0
            && self.header_dispatch == self.holder_dispatch
            && self.holder_lane_generation != 0 && self.holder_client_generation != 0
    }

    /// Preserve stable page and owner shape, excluding the per-dispatch receipt ids.
    pub(crate) fn steady_shape(self) -> [u8; 64] {
        let fields = [
            self.request_kind, self.request_ssn, self.client_pi, self.client_tid,
            self.client_badge, self.holder_kind, self.holder_lane_generation,
            self.holder_client_generation,
        ];
        let mut shape = [0; 64];
        for (bytes, value) in shape.chunks_exact_mut(8).zip(fields) {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
        shape
    }
}

pub(crate) unsafe fn source_ioctl_page_observation() -> SourceIoctlPageObservation {
    use nt_user_callback::SharedPageCurrentHolder as Holder;
    let (holder_kind, holder_dispatch, holder_lane_generation, holder_client_generation) =
        match crate::win32k_shared_page_authority::current_holder() {
            Holder::None => (0, 0, 0, 0),
            Holder::Reserved(owner) =>
                (1, owner.dispatch_id, 0, owner.client.generation),
            Holder::Active(owner) => (2, owner.dispatch.dispatch_id,
                owner.dispatch.lane.generation, owner.client.generation),
            Holder::Restoring(owner) => (3, owner.dispatch.dispatch_id,
                owner.dispatch.lane.generation, owner.client.generation),
            Holder::Uncertain(owner) => (4, owner.dispatch.dispatch_id,
                owner.dispatch.lane.generation, owner.client.generation),
            Holder::UncertainReservation(owner) =>
                (5, owner.dispatch_id, 0, owner.client.generation),
        };
    let sh = win32k_subsystem::WIN32K_SHARED_VADDR;
    let frame = (sh + win32k_subsystem::SH_USER_CALLBACK)
        as *const nt_user_callback::CallbackFrame;
    let header = core::ptr::read_volatile(core::ptr::addr_of!((*frame).header));
    SourceIoctlPageObservation {
        header_dispatch: header.dispatch_id,
        request_kind: core::ptr::read_volatile((sh + win32k_subsystem::SH_REQ_KIND) as *const u64),
        request_ssn: core::ptr::read_volatile((sh + win32k_subsystem::SH_REQ_SSN) as *const u64),
        client_pi: header.client_pi as u64,
        client_tid: header.client_tid,
        client_badge: header.client_badge,
        holder_kind, holder_dispatch, holder_lane_generation, holder_client_generation,
    }
}

fn source_ioctl_handoff_sample() -> Option<u64> {
    let sample = SOURCE_IOCTL_HANDOFF_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    (sample <= 2048 || sample.is_power_of_two()).then_some(sample)
}

unsafe fn trace_source_ioctl_handoff(
    stage: &[u8], dispatch_id: u64, packet: u64, length: u64,
    prior_dispatch: u64, parent_selected: bool, parent_restored: bool,
    completed: bool,
    before: SourceIoctlPageObservation, after: SourceIoctlPageObservation,
) {
    let Some(sample) = source_ioctl_handoff_sample() else { return; };
    // Only ordinary completed handoffs without displaced page authority are repeatable
    // diagnostics. Keep the original sample budget, rare receipts and representative powers.
    let source_terminal = win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL;
    if crate::serial_records::is_root_executor()
        && stage == b"return" && dispatch_id != 0 && packet != 0 && length != 0
        && prior_dispatch == 0 && !parent_selected && !parent_restored && completed
        && before.has_no_holder() && after.has_no_holder()
        && before.header_dispatch != 0 && before.header_dispatch != dispatch_id
        && ((before.request_kind == win32k_subsystem::WIN32K_REQUEST_USER_ORIGIN
                && before.request_ssn != 0 && before.client_tid != 0 && before.client_badge != 0)
            || (before.request_kind == source_terminal && before.request_ssn == 0
                && before.client_tid == 0 && before.client_badge == 0))
        && after.header_dispatch == dispatch_id && after.request_kind == source_terminal
        && after.request_ssn == 0 && after.client_tid == 0 && after.client_badge == 0
        && !crate::steady_trace::admit(crate::steady_trace::Stream::SourceIoctlHandoff, &[
            &length.to_le_bytes(), &before.steady_shape(), &after.steady_shape(),
        ])
        && !sample.is_power_of_two()
    {
        return;
    }
    print_str(b"[source-ioctl-handoff] stage/sample/child-dispatch/packet/length/prior/parent-selected/parent-restored/completed=");
    print_str(stage);
    for value in [sample, dispatch_id, packet, length, prior_dispatch,
        u64::from(parent_selected), u64::from(parent_restored),
        u64::from(completed)] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b" before-id/kind/ssn/pi/tid/badge/holder-kind/id/lane-gen/client-gen=");
    for value in before.words() { print_str(b"/"); print_hex_u64(value); }
    print_str(b" after-id/kind/ssn/pi/tid/badge/holder-kind/id/lane-gen/client-gen=");
    for value in after.words() { print_str(b"/"); print_hex_u64(value); }
    print_str(b"\n");
}

/// #615: observe the physical source-terminal child and its page authority separately from
/// packet preparation. The child is named by its exact dispatch/client/lane identity; the
/// prior dispatch id is only a diagnostic hint. This never grants a restore or changes a Reply.
unsafe fn trace_source_ioctl_page(
    stage: &[u8], dispatch: nt_user_callback::DispatchContext,
    client: Win32kClientContext, prior_dispatch: u64, packet_hint: u64, completed: bool,
    page_yielded: bool, restored: bool,
) {
    let sample = SOURCE_IOCTL_PAGE_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    let restore_refusal = stage == b"displaced-parent" && completed && !restored;
    if !restore_refusal && sample > 96 && !sample.is_power_of_two() { return; }
    let page = source_ioctl_page_observation();
    print_str(b"[source-ioctl-page] stage/sample/dispatch/ssn/lane/lane-gen/pi/pid/pgen/tid/badge/prior/packet-hint/completed/yielded/local-restore/page-id/page-kind/holder-kind/holder-id=");
    print_str(stage);
    for value in [sample, dispatch.dispatch_id, dispatch.ssn,
        dispatch.lane.index as u64, dispatch.lane.generation, client.pi as u64,
        client.pid, client.generation, client.tid, client.badge, prior_dispatch, packet_hint,
        u64::from(completed), u64::from(page_yielded), u64::from(restored),
        page.header_dispatch, page.request_kind, page.holder_kind, page.holder_dispatch] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b"\n");
}
static USER_CALLBACK_NESTED_SSN_126B: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_SEQUENCE_COMPLETIONS: AtomicU64 = AtomicU64::new(0);
/// Bitmask of client `pi`s whose callback-running thread has DIED (crash-park / critical
/// termination). A dead client can never reach `NtCallbackReturn`, so every further callback win32k
/// requests for it must fail closed instead of being redirected into a thread that will never run.
static USER_CALLBACK_DEAD_CLIENTS: AtomicU64 = AtomicU64::new(0);
/// Callback continuation frames unwound because their client died mid-callback (the durable proof
/// the dead-client unwind ran; see [`unwind_dead_client_user_callbacks`]).
static USER_CALLBACK_DEAD_CLIENT_UNWINDS: AtomicU64 = AtomicU64::new(0);
/// Of those, the frames that had already been REDIRECTED into the client (a real reverse transition
/// that will never be answered by an `NtCallbackReturn`). A dead-client unwind is deliberately NOT a
/// `real-return` — it is a failure completion — so this counter is what keeps the redirect ledger
/// exact: `real-returns + dead-client-unwind-redirects == real-redirects` (every real redirect is
/// either returned by the client or torn down because the client died).
static USER_CALLBACK_DEAD_CLIENT_UNWIND_REDIRECTS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_LAST_PUMP_SUSPENDED: AtomicU64 = AtomicU64::new(0);
// Only a real outermost NtCallbackReturn may yield its win32k receive half. The normal
// completion consumer takes this channel before another callback can be admitted.
static mut USER_CALLBACK_YIELDED_CHANNEL: Option<crate::spawn_hosts::PumpChannel> = None;
#[allow(dead_code)] // The routing cutover consumes the full retained resource description.
struct Win32kPhysicalLane {
    handle: Option<nt_component_suspension::LaneHandle>,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    worker_ordinal: Option<u64>,
    primary: Option<crate::spawn_hosts::SpawnedComponent>,
    tcb: u64,
    stack_base: u64,
    stack_frames: u64,
    ipc_buffer_va: u64,
    kpcr_frame: Option<u64>,
    stack_publication: Option<nt_provider_wait::ProviderStackReadyReceipt>,
    startup_restore: Option<Win32kStartupRestore>,
    startup_retirement: Option<nt_component_suspension::peer_registry::PeerRoute>,
    startup_retirement_attempting: bool,
    startup_retirement_wait_parent: Option<u64>,
    stack_alias: Win32kStackAlias,
    // Allocation receipt only; canonical state owns live transport and mechanism retirement.
    worker: Option<crate::spawn_hosts::SpawnedComponentWorker>,
}

enum Win32kStartupRestorePayload {
    Chain { key: NestedRestoreResultKey, chain: NestedRestoreChain<bool> },
    Quarantined(bool),
}

struct Win32kStartupRestore {
    ticket: crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
    payload: Win32kStartupRestorePayload,
    retryable: bool,
    attempting: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Win32kBootstrapPending {
    index: usize,
    tcb: u64,
    route: nt_component_suspension::peer_registry::PeerRoute,
    ticket: crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
}

pub(crate) enum Win32kBootstrapStartup {
    Ready,
    Pending(Win32kBootstrapPending),
    Failed,
}

const WIN32K_STACK_ALIAS_BASE: u64 = nt_executive_layout::root::WIN32K_STACK_ALIASES.base;
const WIN32K_STACK_ALIAS_END: u64 = nt_executive_layout::root::WIN32K_STACK_ALIASES.end();
const WIN32K_STACK_ALIAS_STRIDE: u64 = 0x20_000;
const _: () = assert!(
    crate::PE_SCRATCH_VADDR + crate::PE_SCRATCH_BYTES <= WIN32K_STACK_ALIAS_BASE
);
const _: () = assert!(
    WIN32K_STACK_ALIAS_BASE
        + (win32k_subsystem::WIN32K_LANE_CAPACITY as u64 + 1) * WIN32K_STACK_ALIAS_STRIDE
        <= WIN32K_STACK_ALIAS_END
);
const _: () = assert!(WIN32K_STACK_ALIAS_END <= crate::driver_launch::FSD_EXEC_BASE);
const _: () = assert!(win32k_subsystem::WIN32K_LANE_STACK_FRAMES * 0x1000 == WIN32K_STACK_ALIAS_STRIDE);

enum Win32kStackAlias {
    Unmapped,
    // Copies remain owned by the physical lane, including on uncertain partial maps.
    Retained { caps: Vec<u64>, complete: bool },
}

static mut WIN32K_PHYSICAL_LANES: Option<Vec<Win32kPhysicalLane>> = None;
static mut WIN32K_PENDING_PRIMARY: Option<crate::spawn_hosts::SpawnedComponent> = None;
// A refused initial pump keeps its exact returned owner and Reply on this physical lane.
// A later dispatch cannot enter that lane while the slot remains occupied.
static mut WIN32K_RETAINED_INITIAL_PUMPS:
    [Option<crate::win32k_pump_owner::SourcePumpRetained>;
        win32k_subsystem::WIN32K_LANE_CAPACITY + 1] =
    [const { None }; win32k_subsystem::WIN32K_LANE_CAPACITY + 1];

#[derive(Clone, Copy)]
struct CallbackResumeClaim {
    ordinal: usize,
    key: nt_user_host::callback_resume_owner::CallbackResumeKey,
    frame: nt_user_callback::ActiveCallbackFrame,
}

/// A pure row refusal after physical pump return still needs a reserved place for the offered
/// result. This companion slot has the same stable physical ordinal and is checked before entry.
struct CallbackResumeOffered {
    key: nt_user_host::callback_resume_owner::CallbackResumeKey,
    frame: nt_user_callback::ActiveCallbackFrame,
    channel: crate::spawn_hosts::PumpChannel,
    pump: crate::spawn_hosts::PumpResult,
    current_reply_cap: u64,
    provider_reply_cap: u64,
    outer_reply_cap: Option<u64>,
}

static mut CALLBACK_RESUME_REFUSALS:
    nt_user_host::callback_resume_owner::CallbackResumeBank<
        nt_user_callback::ActiveCallbackFrame,
        crate::spawn_hosts::PumpChannel,
        crate::spawn_hosts::PumpResult,
        { win32k_subsystem::WIN32K_LANE_CAPACITY + 1 },
    > = nt_user_host::callback_resume_owner::CallbackResumeBank::new();
static mut CALLBACK_RESUME_OFFERED:
    [Option<CallbackResumeOffered>; win32k_subsystem::WIN32K_LANE_CAPACITY + 1] =
    [const { None }; win32k_subsystem::WIN32K_LANE_CAPACITY + 1];
static WIN32K_LANE_STARTUP_ACTIVE: AtomicU64 = AtomicU64::new(0);
const WIN32K_STARTUP_RESTORE_RETRY_100NS: u64 = 1_600_000;
static WIN32K_STARTUP_RESTORE_WAKE: CoalescedRetryWake = CoalescedRetryWake::new();
/// The first failures contain the useful frontier; cap serial output across repeat syscalls.
static WIN32K_LANE_FAILURE_DUMPS: AtomicU64 = AtomicU64::new(0);
const WIN32K_LANE_FAILURE_DUMP_LIMIT: u64 = 3;

struct Win32kLaneStartupGuard;

impl Drop for Win32kLaneStartupGuard {
    fn drop(&mut self) {
        WIN32K_LANE_STARTUP_ACTIVE.store(0, Ordering::Release);
    }
}
static USER_CALLBACK_CANCEL_CHAINED: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_REAL_WM_PAINT_RETURNS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_LAST_REAL_WM_PAINT_HWND: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_OWNER_MISMATCHES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_CLIENT_LOOKUP_FAILURES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_INVALID_REQUEST_TRACES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_DISPATCHER: AtomicU64 = AtomicU64::new(0);
static WIN32K_MESSAGE_STAGE_LEASES: AtomicU64 = AtomicU64::new(0);
static WIN32K_PAINT_STAGE_LEASES: AtomicU64 = AtomicU64::new(0);
const _: () = assert!(
    nt_user_callback::CLIENT_TOKEN_USER_SID_MAX == win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX
);

unsafe fn win32k_physical_lanes_mut() -> &'static mut Vec<Win32kPhysicalLane> {
    let slot = &mut *core::ptr::addr_of_mut!(WIN32K_PHYSICAL_LANES);
    if slot.is_none() {
        *slot = Some(Vec::new());
    }
    slot.as_mut().unwrap()
}

pub(crate) unsafe fn register_primary_win32k_physical_lane(
    component: crate::spawn_hosts::SpawnedComponent,
    reply_cap: u64,
) -> Option<nt_component_suspension::peer_registry::PeerRoute> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    // Called once by bootstrap. Preserve the allocation even if domain lookup or row reservation
    // fails before shared ingress has a peer owner.
    let pending = &mut *core::ptr::addr_of_mut!(WIN32K_PENDING_PRIMARY);
    assert!(pending.is_none(), "primary win32k allocation already retained");
    *pending = Some(component);
    let component = pending.as_ref().unwrap();
    let source = runtime::PhysicalSource {
        domain: runtime::PhysicalDomain::Provider {
            catalog: (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity()?,
            domain: crate::current_win32k_provider_domain()?,
        },
        kind: runtime::PhysicalSourceKind::Primary,
        pml4: component.pml4,
        tcb: component.tcb,
    };
    let cnode = component.cnode;
    let lanes = win32k_physical_lanes_mut();
    if !lanes.is_empty() || lanes.try_reserve(1).is_err() {
        return None;
    }
    lanes.push(Win32kPhysicalLane {
        handle: None,
        route: None,
        worker_ordinal: None,
        primary: pending.take(),
        tcb: source.tcb,
        stack_base: win32k_subsystem::WIN32K_STACK_VADDR,
        stack_frames: 32,
        ipc_buffer_va: crate::IPCBUF_VADDR,
        kpcr_frame: None,
        worker: None,
        stack_publication: None,
        startup_restore: None,
        startup_retirement: None,
        startup_retirement_attempting: false,
        startup_retirement_wait_parent: None,
        stack_alias: Win32kStackAlias::Unmapped,
    });
    runtime::prepare(source.tcb).ok()?;
    let route = runtime::register(source, reply_cap, cnode, verify_win32k_worker_source).ok()?;
    let primary = &mut win32k_physical_lanes_mut()[0];
    primary.handle = Some(route.identity().lane);
    primary.route = Some(route);
    Some(route)
}

pub(crate) unsafe fn win32k_physical_lane_binding(
    handle: nt_component_suspension::LaneHandle,
) -> Option<nt_component_suspension::LaneBinding> {
    let tcb = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
        .as_ref()?
        .iter()
        .find(|lane| lane.handle == Some(handle))
        .map(|lane| lane.tcb)?;
    let binding = crate::service_sec_image::component_execution_lane_binding(handle)?;
    (binding.executor_id == tcb).then_some(binding)
}

/// Give the one physical lane whose stack contains `stack_pointer` a single dispatch. The value
/// is component-written, so it is only a key into root's own lane registry.
pub(crate) unsafe fn hand_off_to_lane_stack(
    stack_pointer: u64,
) -> nt_hosted_runtime::HolderHandoff {
    use nt_hosted_runtime::HolderHandoff;
    let lanes = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_deref().unwrap_or_default();
    let mut holders = lanes.iter().filter(|lane| {
        stack_pointer.checked_sub(lane.stack_base)
            .is_some_and(|offset| offset < lane.stack_frames * 0x1000)
    }).map(|lane| lane.tcb);
    let (Some(tcb), None) = (holders.next(), holders.next()) else {
        return HolderHandoff::Unregistered;
    };
    if crate::driver_launch::handoff_exact_component_once(tcb) {
        HolderHandoff::Dispatched
    } else {
        HolderHandoff::NotRunnable
    }
}

pub(crate) unsafe fn win32k_physical_lane_for_channel(
    tcb: u64,
    endpoint: u64,
    reply_object: u64,
) -> Option<nt_component_suspension::LaneHandle> {
    (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
        .as_ref()?
        .iter()
        .filter_map(|lane| lane.handle)
        .find(|handle| {
            win32k_physical_lane_binding(*handle).is_some_and(|binding| {
                binding.executor_id == tcb
                    && binding.receive_endpoint == endpoint
                    && binding.reply_object == reply_object
            })
        })
}

/// Locate the provider wait page through the authenticated physical lane, never through a
/// process, dispatch number, or the last writer of the shared request bank.
pub(crate) unsafe fn provider_wait_page_for_lane(
    handle: nt_component_suspension::LaneHandle,
) -> Option<*mut nt_provider_wait::ProviderWaitSharedPage> {
    let binding = win32k_physical_lane_binding(handle)?;
    let row = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()?
        .iter().find(|row| row.handle == Some(handle)
            && row.tcb == binding.executor_id)?;
    let route = row.route?;
    if route.identity().lane != handle || route.identity().executor != row.tcb {
        return None;
    }
    let physical = crate::spawn_hosts::shared_ingress::owner::runtime::physical_source(route)
        .ok()?;
    let retained_pml4 = row.primary.as_ref().map(|component| component.pml4)
        .or_else(|| row.worker.as_ref().map(|worker| worker.pml4))?;
    if physical.tcb != row.tcb || physical.pml4 != retained_pml4 {
        return None;
    }
    let ordinal = row.worker_ordinal.unwrap_or(0) as usize;
    win32k_subsystem::WIN32K_PROVIDER_WAIT_LAYOUT.address(ordinal)
        .map(|address| address as *mut nt_provider_wait::ProviderWaitSharedPage)
}

pub(crate) unsafe fn provider_wait_page_for_channel(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Option<*mut nt_provider_wait::ProviderWaitSharedPage> {
    let route = channel.ingress_route?;
    let handle = win32k_physical_lane_for_channel(
        channel.tcb, channel.fault_ep, channel.reply_cap,
    )?;
    if route.identity().lane != handle || route.identity().executor != channel.tcb
        || shared_win32k_lane_route(handle) != Some(route)
    {
        return None;
    }
    let physical = crate::spawn_hosts::shared_ingress::owner::runtime::physical_source(route).ok()?;
    (physical.pml4 == channel.pml4).then(|| provider_wait_page_for_lane(handle)).flatten()
}

pub(crate) unsafe fn win32k_physical_stack_route_for_channel(
    tcb: u64,
    endpoint: u64,
    reply_object: u64,
) -> Option<(
    nt_component_suspension::peer_registry::PeerRoute,
    nt_component_suspension::LaneDispatchIdentity,
    u64,
    u64,
)> {
    let handle = win32k_physical_lane_for_channel(tcb, endpoint, reply_object)?;
    let lane = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
        .as_ref()?
        .iter()
        .find(|lane| lane.handle == Some(handle) && lane.tcb == tcb)?;
    let route = lane.route?;
    let dispatch = crate::spawn_hosts::shared_ingress::owner::runtime::dispatch(route).ok()?;
    let length = lane.stack_frames.checked_mul(0x1000)?;
    let last = lane.stack_base.checked_add(length)?.checked_sub(8)?;
    win32k_stack_alias_for_route(route, last, 8)?;
    Some((route, dispatch, lane.stack_base, length))
}

/// Execution quiescence only; callers must separately retire published pointers and mappings.
pub(crate) unsafe fn win32k_physical_lanes_quiescent() -> bool {
    (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
        .as_ref()
        .is_some_and(|lanes| !lanes.is_empty() && lanes.iter().all(|lane| {
            lane.handle.is_some_and(|handle| {
                crate::service_sec_image::component_execution_lane_is_idle(handle)
            })
        }))
}

#[allow(dead_code)]
pub(crate) unsafe fn win32k_physical_lane_count() -> usize {
    (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
        .as_ref()
        .map(Vec::len)
        .unwrap_or(0)
}

/// Translate a stack target only through its retained physical peer. The returned VA is valid
/// while the lane remains retained; callers must still pin the active stack range across async IO.
pub(crate) unsafe fn win32k_stack_alias_for_route(
    route: nt_component_suspension::peer_registry::PeerRoute,
    address: u64,
    bytes: u64,
) -> Option<u64> {
    if WIN32K_RETIRED.load(Ordering::Acquire) != 0 || bytes == 0 {
        return None;
    }
    let physical = crate::spawn_hosts::shared_ingress::owner::runtime::physical_source(route).ok()?;
    if physical.pml4 != WIN32K_HOST_PML4.load(Ordering::Acquire)
        || physical.tcb != route.identity().executor
    {
        return None;
    }
    let lanes = win32k_physical_lanes_mut();
    let lane = lanes.iter_mut().find(|lane| {
        lane.route == Some(route)
            && lane.handle == Some(route.identity().lane)
            && lane.tcb == route.identity().executor
            && lane.startup_restore.is_none()
    })?;
    if lane.stack_frames != win32k_subsystem::WIN32K_LANE_STACK_FRAMES
        || (lane.primary.is_none() && lane.stack_publication.is_none())
    {
        return None;
    }
    let stack_end = lane.stack_base.checked_add(lane.stack_frames.checked_mul(0x1000)?)?;
    let target_end = address.checked_add(bytes)?;
    if address < lane.stack_base || target_end > stack_end {
        return None;
    }
    let slot = lane.worker_ordinal.unwrap_or(0);
    if slot > win32k_subsystem::WIN32K_LANE_CAPACITY as u64
        || (slot == 0) != lane.primary.is_some()
    {
        return None;
    }
    let source_base = match slot {
        0 => lane.primary.as_ref()?.stack_frame_base,
        _ => lane.worker.as_ref()?.stack_frame_base,
    };
    if source_base == 0 {
        return None;
    }
    let alias_base = WIN32K_STACK_ALIAS_BASE.checked_add(slot * WIN32K_STACK_ALIAS_STRIDE)?;
    let alias = alias_base.checked_add(address - lane.stack_base)?;
    if alias.checked_add(bytes)? > WIN32K_STACK_ALIAS_END {
        return None;
    }
    if let Win32kStackAlias::Retained { complete, .. } = &lane.stack_alias {
        return complete.then_some(alias);
    }

    let mut caps = Vec::new();
    if caps.try_reserve_exact(lane.stack_frames as usize).is_err() {
        return None;
    }
    lane.stack_alias = Win32kStackAlias::Retained {
        caps,
        complete: false,
    };
    let Win32kStackAlias::Retained { caps, complete } = &mut lane.stack_alias else {
        unreachable!();
    };
    let mut mapped = 0;
    for frame in 0..lane.stack_frames {
        let page = alias_base + frame * 0x1000;
        if !crate::ensure_executive_paging(page) {
            break;
        }
        let (cap, copy_error) = copy_cap_r(source_base + frame);
        if copy_error != 0 {
            break;
        }
        caps.push(cap);
        if page_map_r(cap, page, RW_NX, CAP_INIT_THREAD_VSPACE) != 0 {
            break;
        }
        mapped += 1;
    }
    if mapped == lane.stack_frames {
        *complete = true;
        return Some(alias);
    }
    WIN32K_RETIRED.store(1, Ordering::Release);
    let _ = crate::spawn_hosts::shared_ingress::owner::runtime::quarantine(route);
    None
}

unsafe fn win32k_lane_channel(
    handle: nt_component_suspension::LaneHandle,
    client: Win32kClientContext,
    initial: crate::spawn_hosts::InitialAction,
    attach_client: bool,
    usermode_callback: bool,
    provider_wait: bool,
) -> Option<crate::spawn_hosts::PumpChannel> {
    if !win32k_client_context_is_admitted(client) {
        return None;
    }
    let binding = win32k_physical_lane_binding(handle)?;
    Some(crate::spawn_hosts::PumpChannel {
        ingress_route: Some(shared_win32k_lane_route(handle)?),
        fault_ep: binding.receive_endpoint,
        physical_domain: None,
        pml4: WIN32K_HOST_PML4.load(Ordering::Relaxed),
        code_va: win32k_subsystem::WIN32K_CODE_VA,
        image_frames: win32k_subsystem::WIN32K_IMAGE_FRAMES,
        exec_code_va: win32k_subsystem::WIN32K_CODE_VA,
        root_image_rights: 3,
        root_image_map_owner: crate::WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Relaxed) as u16,
        shared_va: win32k_subsystem::WIN32K_SHARED_VADDR,
        dispatch_label: win32k_subsystem::W32_DISPATCH_LABEL,
        demand_cap: 8192,
        trace_faults: false,
        initial,
        tcb: binding.executor_id,
        reply_cap: binding.reply_object,
        child_work_capable: false,
        client_pi: client.pi as u64,
        client_generation: client.generation,
        logical_caller: client.logical_caller,
        kernel_caller: None,
        caps: crate::spawn_hosts::HostCaps {
            dispatch_server: true,
            kind: crate::spawn_hosts::ReqKind::Syscall,
            client_attach: attach_client,
            usermode_callback,
            provider_wait,
            kernel_irq_yield: false,
            hosted_receive_yield: false,
            nested_service_wait_yield: false,
            parked_dispatch_yield: false,
            nested_acknowledged_wait_yield: false,
            entry_file_wait: None,
            wide_arg_marshal: true,
            assert_skip: true,
            sparse_vspace: true,
            io_port_faults: false,
        },
    })
}

/// Create and park one idle physical lane in win32k's existing VSpace.
///
/// Startup retains the ready Call on shared ingress. The initial Free Reply stays canonical until
/// ordinary dispatch admission atomically adopts that Call and recycles the displaced Reply.
pub(crate) unsafe fn initialize_win32k_physical_lane(pml4: u64) -> bool {
    if WIN32K_RETIRED.load(Ordering::Acquire) != 0 || win32k_startup_restore_is_retained() {
        return false;
    }
    if WIN32K_LANE_STARTUP_ACTIVE
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return false;
    }
    let _startup = Win32kLaneStartupGuard;
    let worker_index = {
        let lanes = win32k_physical_lanes_mut();
        if lanes.is_empty() {
            return false;
        }
        let index = lanes.iter().filter(|lane| lane.worker.is_some()).count();
        if index >= win32k_subsystem::WIN32K_LANE_CAPACITY || lanes.try_reserve(1).is_err() {
            return false;
        }
        index
    };
    let Some(offset) = (worker_index as u64).checked_mul(win32k_subsystem::WIN32K_LANE_STRIDE)
    else {
        return false;
    };
    let Some(stack_base) = win32k_subsystem::WIN32K_LANE_ARENA_VADDR.checked_add(offset) else {
        return false;
    };
    let Some(ipc_buffer_va) = stack_base.checked_add(win32k_subsystem::WIN32K_LANE_IPCBUF_OFFSET)
    else {
        return false;
    };
    let Some(kpcr_va) = win32k_subsystem::WIN32K_PHYSICAL_KPCR_LAYOUT.address(worker_index + 1)
    else {
        return false;
    };
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let Some(provider) = crate::current_win32k_provider_domain() else {
        return false;
    };
    let Ok(shared_endpoint) = runtime::prepare(WIN32K_TCB.load(Ordering::Acquire)) else {
        return false;
    };
    let worker = crate::spawn_hosts::spawn_shared_component_worker_suspended(
        &crate::spawn_hosts::SharedVspaceWorkerDescriptor {
            entry: win32k_subsystem::win32k_dispatch_lane_entry,
            entry_arg: worker_index as u64 + 1,
            pml4,
            stack_base,
            stack_frames: win32k_subsystem::WIN32K_LANE_STACK_FRAMES,
            ipc_buffer_va,
            prio: 100,
            gs_base: Some(kpcr_va),
            ensure_paging: ensure_w32_client_paging,
        },
        shared_endpoint,
    );
    let mut channel = crate::spawn_hosts::PumpChannel {
        ingress_route: None,
        fault_ep: worker.endpoint,
        physical_domain: None,
        pml4,
        code_va: win32k_subsystem::WIN32K_CODE_VA,
        image_frames: win32k_subsystem::WIN32K_IMAGE_FRAMES,
        exec_code_va: win32k_subsystem::WIN32K_CODE_VA,
        root_image_rights: 3,
        root_image_map_owner: crate::WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Relaxed) as u16,
        shared_va: win32k_subsystem::WIN32K_SHARED_VADDR,
        dispatch_label: win32k_subsystem::W32_DISPATCH_LABEL,
        demand_cap: 256,
        trace_faults: true,
        initial: crate::spawn_hosts::InitialAction::RecvFirst,
        tcb: worker.tcb,
        reply_cap: worker.reply_cap,
        child_work_capable: false,
        client_pi: 0,
        client_generation: 0,
        logical_caller: None,
        kernel_caller: None,
        caps: crate::spawn_hosts::HostCaps {
            dispatch_server: true,
            kind: crate::spawn_hosts::ReqKind::Syscall,
            sparse_vspace: true,
            ..crate::spawn_hosts::HostCaps::default()
        },
    };
    let tcb = worker.tcb;
    let reply_cap = worker.reply_cap;
    // Retain the new page in the physical row before any paging or map effect can fail.
    let kpcr_frame = alloc_frame();
    // Retain every allocated arena and capability before any worker can run or fail startup.
    let physical_index = {
        let lanes = win32k_physical_lanes_mut();
        let index = lanes.len();
        lanes.push(Win32kPhysicalLane {
            handle: None,
            route: None,
            worker_ordinal: Some(worker_index as u64 + 1),
            primary: None,
            tcb,
            stack_base,
            stack_frames: win32k_subsystem::WIN32K_LANE_STACK_FRAMES,
            ipc_buffer_va,
            kpcr_frame: Some(kpcr_frame),
            worker: Some(worker),
            stack_publication: None,
            startup_restore: None,
            startup_retirement: None,
            startup_retirement_attempting: false,
            startup_retirement_wait_parent: None,
            stack_alias: Win32kStackAlias::Unmapped,
        });
        index
    };
    // The worker is still suspended. Map its own KPCR before it can execute native win32k code;
    // each physical lane's GS resolves to a distinct current-thread projection.
    if !ensure_w32_client_paging(kpcr_va, pml4)
        || page_map_r(kpcr_frame, kpcr_va, RW_NX, pml4) != 0
    {
        retain_failed_shared_win32k_lane(tcb, None, b"kpcr-map");
        return false;
    }
    let cnode = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
        .as_ref().unwrap()[physical_index].worker.as_ref().unwrap().cnode;
    let source = runtime::PhysicalSource {
        domain: runtime::PhysicalDomain::Provider {
            catalog: (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity()
                .expect("registered provider has a catalog identity"),
            domain: provider,
        },
        kind: runtime::PhysicalSourceKind::DispatchWorker { ordinal: worker_index as u64 + 1 },
        pml4,
        tcb,
    };
    let route = match runtime::register(source, reply_cap, cnode, verify_win32k_worker_source) {
        Ok(route) => route,
        Err(_) => {
            retain_failed_shared_win32k_lane(tcb, None, b"registration");
            return false;
        }
    };
    channel.ingress_route = Some(route);
    {
        let physical = &mut win32k_physical_lanes_mut()[physical_index];
        physical.handle = Some(route.identity().lane);
        physical.route = Some(route);
    }
    let parent_executor = {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        lanes.running().and_then(|lane| lanes.binding(lane).ok())
            .map(|binding| binding.executor_id)
    };
    let mut parent = match runtime::nested::park_current() {
        Ok(parent) => parent,
        Err(_) => {
            retain_failed_shared_win32k_lane(tcb, Some(route), b"parent-hold");
            let lane = &mut win32k_physical_lanes_mut()[physical_index];
            lane.startup_retirement = Some(route);
            lane.startup_retirement_wait_parent = parent_executor;
            WIN32K_STARTUP_RESTORE_WAKE.publish(
                crate::monotonic_time_100ns().saturating_add(WIN32K_STARTUP_RESTORE_RETRY_100NS),
            );
            return false;
        }
    };
    let started = {
        let worker = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
            .as_ref().unwrap()[physical_index].worker.as_ref().unwrap();
        runtime::start_worker(route, worker)
    };
    if started.is_err() {
        retain_failed_shared_win32k_lane(tcb, Some(route), b"startup");
        win32k_physical_lanes_mut()[physical_index].startup_retirement = Some(route);
        return settle_win32k_startup_parent(physical_index, &mut parent, false);
    }
    // Keep the receipt locally owned through receive; publish it before any further native effect.
    // A mutable catalog borrow cannot cross the runtime's physical-source verifier.
    let mut publication = None;
    let ready = runtime::ready_worker(
        route,
        &channel,
        crate::spawn_hosts::shared_ingress::owner::WorkerReadyExpectation {
            label: win32k_subsystem::W32_DISPATCH_LABEL,
            lane_id: win32k_subsystem::WIN32K_PRIMARY_STACK_LANE_ID + worker_index as u64 + 1,
            stack_base,
            stack_bytes: win32k_subsystem::WIN32K_LANE_STACK_FRAMES * 0x1000,
            slot_capacity: win32k_subsystem::WIN32K_LANE_CAPACITY + 1,
        },
        &mut publication,
    );
    win32k_physical_lanes_mut()[physical_index].stack_publication = publication;
    if ready.is_err() || WIN32K_RETIRED.load(Ordering::Acquire) != 0 {
        retain_failed_shared_win32k_lane(tcb, Some(route), b"readiness");
        win32k_physical_lanes_mut()[physical_index].startup_retirement = Some(route);
        return settle_win32k_startup_parent(physical_index, &mut parent, false);
    }
    if !settle_win32k_startup_parent(physical_index, &mut parent, true) {
        return false;
    }
    trace_ready_win32k_physical_lane(physical_index);
    true
}

unsafe fn trace_ready_win32k_physical_lane(index: usize) {
    let lane = &(&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref().unwrap()[index];
    print_str(b"[win32k-lane] shared physical lane=");
    print_u64(lane.worker_ordinal.unwrap_or(0));
    print_str(b" tcb=0x");
    print_hex(lane.tcb as u32);
    print_str(b" endpoint=0x");
    print_hex(lane.worker.as_ref().map_or(0, |worker| worker.endpoint) as u32);
    print_str(b" ready=1\n");
}

/// The startup outcome belongs to the physical lane until its exact parent is restored.
/// A refused restore cannot make a worker admissible or permit source retirement.
unsafe fn settle_win32k_startup_parent(
    index: usize,
    parent: &mut Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle>,
    ready: bool,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    if let Some(handle) = parent.as_ref() {
        let ticket = handle.ticket();
        let key = runtime::nested::result_key(handle);
        if runtime::nested::restore_or_retain(parent).is_err() {
            // The startup row keeps the exact ticket; take ownership from the handle.
            let _owned = runtime::nested::claim_refused(parent);
            retain_win32k_startup_restore(index, ticket, key, ready);
            return false;
        }
    } else if runtime::nested::restore_or_retain(parent).is_err() {
        return false;
    }
    if !ready {
        let _ = try_retire_failed_win32k_startup(index);
    }
    ready
}

/// The quarantined source and exact route remain owned by the physical row until native
/// retirement acknowledges. A refused drain is retried from the outer service boundary.
unsafe fn try_retire_failed_win32k_startup(index: usize) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let (route, wait_parent) = {
        let lane = &mut win32k_physical_lanes_mut()[index];
        if lane.startup_restore.is_some() || lane.startup_retirement_attempting {
            return false;
        }
        let Some(route) = lane.startup_retirement else { return false; };
        (route, lane.startup_retirement_wait_parent)
    };
    if let Some(executor) = wait_parent {
        if runtime::nested::has_retained_parent_for_executor(executor) {
            return false;
        }
    }
    win32k_physical_lanes_mut()[index].startup_retirement_attempting = true;
    let retired = runtime::retire(route).is_ok();
    {
        let lane = &mut win32k_physical_lanes_mut()[index];
        lane.startup_retirement_attempting = false;
        if retired {
            lane.startup_retirement = None;
            lane.startup_retirement_wait_parent = None;
        }
    }
    if !retired {
        WIN32K_STARTUP_RESTORE_WAKE.publish(
            crate::monotonic_time_100ns().saturating_add(WIN32K_STARTUP_RESTORE_RETRY_100NS),
        );
    }
    retired
}

unsafe fn retain_win32k_startup_restore(
    index: usize,
    ticket: crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket,
    key: Option<NestedRestoreResultKey>,
    ready: bool,
) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let retryable = runtime::nested::pending_ticket(ticket);
    let payload = match key.and_then(|key| {
        let mut chain = NestedRestoreChain::retain(key, None, ready).ok()?;
        chain.begin_inner(key).ok()?;
        if retryable {
            chain.refuse_inner_no_effects(key).ok()?;
        } else {
            chain.quarantine_inner(key).ok()?;
        }
        Some(Win32kStartupRestorePayload::Chain { key, chain })
    }) {
        Some(payload) => payload,
        None => Win32kStartupRestorePayload::Quarantined(ready),
    };
    let retryable = retryable && matches!(&payload, Win32kStartupRestorePayload::Chain { .. });
    win32k_physical_lanes_mut()[index].startup_restore = Some(Win32kStartupRestore {
        ticket, payload, retryable, attempting: false,
    });
    if !retryable {
        let (tcb, route) = {
            let lane = &win32k_physical_lanes_mut()[index];
            (lane.tcb, lane.route)
        };
        retain_failed_shared_win32k_lane(tcb, route, b"parent-restore-uncertain");
    } else {
        WIN32K_STARTUP_RESTORE_WAKE.publish(
            crate::monotonic_time_100ns().saturating_add(WIN32K_STARTUP_RESTORE_RETRY_100NS),
        );
    }
}

unsafe fn win32k_startup_restore_is_retained() -> bool {
    (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref().is_some_and(|lanes| {
        lanes.iter().any(|lane| lane.startup_restore.is_some()
            || lane.startup_retirement.is_some())
    })
}

/// The bootstrap completion retains this exact physical worker while a parent restore is pending.
pub(crate) unsafe fn initialize_win32k_bootstrap_lane(pml4: u64) -> Win32kBootstrapStartup {
    if initialize_win32k_physical_lane(pml4) {
        return Win32kBootstrapStartup::Ready;
    }
    let pending = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()
        .and_then(|lanes| lanes.iter().enumerate().find_map(|(index, lane)| {
            let restore = lane.startup_restore.as_ref()?;
            if !restore.retryable || WIN32K_RETIRED.load(Ordering::Acquire) != 0 {
                return None;
            }
            Some(Win32kBootstrapPending {
                index, tcb: lane.tcb, route: lane.route?, ticket: restore.ticket,
            })
        }));
    pending.map_or(Win32kBootstrapStartup::Failed, Win32kBootstrapStartup::Pending)
}

pub(crate) unsafe fn resume_win32k_bootstrap_lane(
    pending: Win32kBootstrapPending,
) -> Win32kBootstrapStartup {
    if WIN32K_RETIRED.load(Ordering::Acquire) != 0 {
        return Win32kBootstrapStartup::Failed;
    }
    let Some(lane) = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()
        .and_then(|lanes| lanes.get(pending.index)) else {
        return Win32kBootstrapStartup::Failed;
    };
    if lane.tcb != pending.tcb || lane.route != Some(pending.route)
        || lane.startup_retirement.is_some()
    {
        return Win32kBootstrapStartup::Failed;
    }
    match &lane.startup_restore {
        Some(restore) if restore.ticket == pending.ticket && restore.retryable => {
            Win32kBootstrapStartup::Pending(pending)
        }
        Some(_) => Win32kBootstrapStartup::Failed,
        None => Win32kBootstrapStartup::Ready,
    }
}

unsafe fn win32k_startup_restore_is_retryable() -> bool {
    (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref().is_some_and(|lanes| {
        lanes.iter().any(|lane| lane.startup_restore.as_ref()
            .is_some_and(|restore| restore.retryable && !restore.attempting)
            || (lane.startup_restore.is_none() && lane.startup_retirement.is_some()
                && !lane.startup_retirement_attempting))
    })
}

pub(crate) unsafe fn win32k_startup_restore_next_deadline() -> Option<u64> {
    WIN32K_STARTUP_RESTORE_WAKE.next_deadline(win32k_startup_restore_is_retryable())
}

pub(crate) unsafe fn win32k_startup_restore_wake_due(now_100ns: u64) -> u64 {
    u64::from(WIN32K_STARTUP_RESTORE_WAKE.wake_due(
        now_100ns, win32k_startup_restore_is_retryable(),
    ))
}

/// Called only at the outer service boundary; startup itself is never replayed.
pub(crate) unsafe fn drain_win32k_startup_restores() -> usize {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let Some((attempt, now)) = WIN32K_STARTUP_RESTORE_WAKE.begin_redrive_with_clock(
        win32k_startup_restore_is_retryable(),
        crate::monotonic_time_100ns,
    ) else { return 0; };
    let _ = attempt.retry_at(now.saturating_add(WIN32K_STARTUP_RESTORE_RETRY_100NS));
    if let Some(index) = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()
        .and_then(|lanes| lanes.iter().position(|lane| {
            lane.startup_restore.is_none() && lane.startup_retirement.is_some()
                && !lane.startup_retirement_attempting
        }))
    {
        return usize::from(try_retire_failed_win32k_startup(index));
    }
    let candidate = {
        let Some(lanes) = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref() else {
            return 0;
        };
        lanes.iter().enumerate().find_map(|(index, lane)| {
            let pending = lane.startup_restore.as_ref()?;
            if !pending.retryable || pending.attempting { return None; }
            let Win32kStartupRestorePayload::Chain { key, .. } = &pending.payload else {
                return None;
            };
            Some((index, pending.ticket, *key))
        })
    };
    let Some((index, ticket, key)) = candidate else { return 0; };
    if !runtime::nested::ticket_matches_channel(ticket, key.scope().route(), key.parent_reply()) {
        // The retained result can no longer authenticate the physical parent. Repeating the
        // same ticket cannot fix a changed route or Reply and must not spin on the timer.
        win32k_physical_lanes_mut()[index].startup_restore.as_mut().unwrap().retryable = false;
        let (tcb, route) = {
            let lane = &win32k_physical_lanes_mut()[index];
            (lane.tcb, lane.route)
        };
        retain_failed_shared_win32k_lane(tcb, route, b"parent-identity-mismatch");
        return 0;
    }
    let begin_ok = {
        let pending = win32k_physical_lanes_mut()[index].startup_restore.as_mut().unwrap();
        let Win32kStartupRestorePayload::Chain { key, chain } = &mut pending.payload else {
            return 0;
        };
        if chain.begin_inner(*key).is_err() {
            pending.retryable = false;
            false
        } else {
            pending.attempting = true;
            true
        }
    };
    if !begin_ok {
        let (tcb, route) = {
            let lane = &win32k_physical_lanes_mut()[index];
            (lane.tcb, lane.route)
        };
        retain_failed_shared_win32k_lane(tcb, route, b"parent-result-uncertain");
        return 0;
    }
    let restored = runtime::nested::restore_pending_ticket(ticket);
    let still_pending = restored.is_err() && runtime::nested::pending_ticket(ticket);
    enum RestoreOutcome { Retry, Quarantined(&'static [u8]), Settled(bool) }
    let outcome = {
        let lane = &mut win32k_physical_lanes_mut()[index];
        let pending = lane.startup_restore.as_mut().unwrap();
        pending.attempting = false;
        let outcome = match &mut pending.payload {
            Win32kStartupRestorePayload::Chain { chain, .. } if restored.is_err() => {
                if still_pending && chain.refuse_inner_no_effects(key).is_ok() {
                    RestoreOutcome::Retry
                } else {
                    let _ = chain.quarantine_inner(key);
                    pending.retryable = false;
                    RestoreOutcome::Quarantined(b"parent-restore-uncertain")
                }
            }
            Win32kStartupRestorePayload::Chain { chain, .. } => {
                if chain.acknowledge_inner(key).is_err() {
                    pending.retryable = false;
                    RestoreOutcome::Quarantined(b"parent-result-uncertain")
                } else if let Ok(ready) = chain.take(key, None) {
                    RestoreOutcome::Settled(ready)
                } else {
                    pending.retryable = false;
                    RestoreOutcome::Quarantined(b"parent-result-uncertain")
                }
            }
            Win32kStartupRestorePayload::Quarantined(_) => {
                pending.retryable = false;
                RestoreOutcome::Quarantined(b"parent-result-uncertain")
            }
        };
        if matches!(&outcome, RestoreOutcome::Settled(_)) {
            lane.startup_restore = None;
        }
        outcome
    };
    match outcome {
        RestoreOutcome::Retry => 0,
        RestoreOutcome::Quarantined(stage) => {
            let (tcb, route) = {
                let lane = &win32k_physical_lanes_mut()[index];
                (lane.tcb, lane.route)
            };
            retain_failed_shared_win32k_lane(tcb, route, stage);
            0
        }
        RestoreOutcome::Settled(true) => {
            trace_ready_win32k_physical_lane(index);
            1
        }
        RestoreOutcome::Settled(false) => {
            let _ = try_retire_failed_win32k_startup(index);
            1
        }
    }
}

pub(crate) unsafe fn verify_win32k_worker_source(
    source: crate::spawn_hosts::shared_ingress::owner::runtime::PhysicalSource,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime::{PhysicalDomain, PhysicalSourceKind};
    let PhysicalDomain::Provider { catalog, domain } = source.domain else { return false; };
    if (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() != Some(catalog)
        || !crate::win32k_provider_domain_is_current(domain)
    {
        return false;
    }
    (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref().is_some_and(|lanes| {
        lanes.iter().any(|lane| {
            if lane.tcb != source.tcb { return false; }
            match source.kind {
                PhysicalSourceKind::Primary => lane.primary.as_ref().is_some_and(|primary| {
                    primary.tcb == source.tcb && primary.pml4 == source.pml4
                        && primary.cnode != 0 && primary.raw_cnode != 0
                        && primary.sched_context != 0 && primary.ipc_buffer_frame != 0
                        && primary.stack_frame_count == lane.stack_frames
                        && lane.worker_ordinal.is_none() && lane.worker.is_none()
                }),
                PhysicalSourceKind::DispatchWorker { ordinal } => ordinal != 0
                    && lane.worker_ordinal == Some(ordinal)
                    && lane.worker.as_ref().is_some_and(|worker| {
                    worker.tcb == source.tcb && worker.pml4 == source.pml4
                        && worker.cnode != 0 && worker.raw_cnode != 0
                        && worker.reply_cap != 0 && worker.sched_context != 0
                        && worker.stack_base == lane.stack_base
                        && worker.stack_frame_count == lane.stack_frames
                        && worker.ipc_buffer_va == lane.ipc_buffer_va
                        && worker.endpoint != 0
                    }),
                _ => false,
            }
        })
    })
}

unsafe fn retain_failed_shared_win32k_lane(
    tcb: u64,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
    stage: &[u8],
) {
    WIN32K_RETIRED.store(1, Ordering::Release);
    let quarantined = route.map(|route| {
        crate::spawn_hosts::shared_ingress::owner::runtime::quarantine(route).is_ok()
    });
    print_str(b"[win32k-lane] retained shared startup tcb=0x");
    crate::print_hex_u64(tcb);
    print_str(b" stage=");
    print_str(stage);
    print_str(match quarantined {
        Some(true) => b" quarantine=acknowledged",
        Some(false) => b" quarantine=retained-refusal",
        None => b" quarantine=unregistered-stopped",
    });
    print_str(b" provider-retired=1\n");
}

/// Whether win32k can admit a source terminal chosen as generic nested work. An idle lane is not
/// enough: a returned pump that still owns the shared page refuses every fresh dispatch (#628).
pub(crate) unsafe fn nested_source_terminal_dispatch_ready() -> bool {
    !crate::service_sec_image::component_fresh_dispatch_fenced_after_park()
        && source_terminal_dispatch_ready()
}

/// Readiness only: do not admit a lane or allocate worker resources during pump selection.
pub(crate) unsafe fn source_terminal_dispatch_ready() -> bool {
    if WIN32K_RETIRED.load(Ordering::Acquire) != 0 || win32k_startup_restore_is_retained() {
        return false;
    }
    let Some(lanes) = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref() else {
        return false;
    };
    if lanes.iter().any(|row| {
        if row.startup_restore.is_some() { return false; }
        let (Some(handle), Some(route)) = (row.handle, row.route) else { return false; };
        crate::service_sec_image::component_execution_lane_is_idle(handle)
            && win32k_physical_lane_binding(handle).is_some()
            && matches!(crate::spawn_hosts::shared_ingress::owner::runtime::ready_for_admission(route), Ok(true))
    }) {
        return true;
    }
    !lanes.is_empty()
        && WIN32K_HOST_PML4.load(Ordering::Acquire) != 0
        && WIN32K_LANE_STARTUP_ACTIVE.load(Ordering::Acquire) == 0
        && !win32k_startup_restore_is_retained()
        && lanes.iter().filter(|lane| lane.worker.is_some()).count()
            < win32k_subsystem::WIN32K_LANE_CAPACITY
        && crate::service_sec_image::component_execution_lane_can_grow()
}

unsafe fn acquire_or_provision_win32k_execution_lane(
    ssn: u64,
) -> Option<nt_component_suspension::LaneHandle> {
    if WIN32K_RETIRED.load(Ordering::Acquire) != 0 {
        dump_win32k_lane_admission_failure(ssn, b"provider-retired");
        return None;
    }
    if win32k_startup_restore_is_retained() {
        dump_win32k_lane_admission_failure(ssn, b"startup-parent-restore");
        return None;
    }
    if let Some(lane) = acquire_idle_win32k_execution_lane() {
        return Some(lane);
    }
    if !crate::service_sec_image::component_execution_lane_can_grow() {
        dump_win32k_lane_admission_failure(ssn, b"canonical-lane-capacity");
        return None;
    }
    let pml4 = WIN32K_HOST_PML4.load(Ordering::Acquire);
    if pml4 == 0 {
        dump_win32k_lane_admission_failure(ssn, b"host-pml4-absent");
        return None;
    }
    if !initialize_win32k_physical_lane(pml4) {
        let rows = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref();
        let reason: &[u8] = if WIN32K_RETIRED.load(Ordering::Acquire) != 0 {
            b"provider-retired"
        } else if WIN32K_LANE_STARTUP_ACTIVE.load(Ordering::Acquire) != 0 {
            b"startup-active"
        } else if rows.is_none_or(Vec::is_empty) {
            b"primary-lane-absent"
        } else if rows.is_some_and(|lanes| lanes.iter().filter(|row| row.worker.is_some()).count()
            >= win32k_subsystem::WIN32K_LANE_CAPACITY) {
            b"physical-worker-capacity"
        } else {
            b"physical-provision-failed"
        };
        dump_win32k_lane_admission_failure(ssn, reason);
        return None;
    }
    let acquired = acquire_idle_win32k_execution_lane();
    if acquired.is_none() {
        dump_win32k_lane_admission_failure(ssn, b"new-lane-not-admissible");
    }
    acquired
}

/// Read only: the shared owner resolves the exact physical source before reporting route readiness.
/// Neither this dump nor its failed queries admit, retire, or replay a lane.
unsafe fn dump_win32k_lane_admission_failure(ssn: u64, reason: &[u8]) {
    if WIN32K_LANE_FAILURE_DUMPS.fetch_add(1, Ordering::Relaxed)
        >= WIN32K_LANE_FAILURE_DUMP_LIMIT
    {
        return;
    }
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let mut counts = lane_diagnostics::LaneCounts::default();
    let rows = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref();
    let worker_count = rows.map_or(0, |lanes| lanes.iter().filter(|row| row.worker.is_some()).count());
    print_str(b"[win32k-lane] admission-failure ssn=");
    crate::print_hex_u64(ssn);
    print_str(b" reason=");
    print_str(reason);
    print_str(b" workers=");
    print_u64(worker_count as u64);
    print_str(b"/");
    print_u64(win32k_subsystem::WIN32K_LANE_CAPACITY as u64);
    print_str(b" startup-active=");
    print_u64(WIN32K_LANE_STARTUP_ACTIVE.load(Ordering::Acquire));
    print_str(b" canonical-can-grow=");
    print_u64(crate::service_sec_image::component_execution_lane_can_grow() as u64);
    print_str(b" host-pml4=");
    crate::print_hex_u64(WIN32K_HOST_PML4.load(Ordering::Acquire));
    if let Some(route) = rows.and_then(|rows| rows.iter().find_map(|row| row.route)) {
        if let Ok(state) = runtime::admission_readiness(route) {
            print_str(b" receive-busy=");
            print_u64(state.receive_busy as u64);
            print_str(b" pool=");
            print_u64(state.pool_len as u64);
            print_str(b"/");
            print_u64(state.pool_capacity as u64);
        }
    }
    print_str(b"\n");
    if let Some(rows) = rows {
        // Primary plus the configured worker capacity. A retained over-capacity row is reported
        // in the aggregate below without allowing unbounded serial output.
        for (index, row) in rows.iter().enumerate() {
            let phase = row.handle.and_then(|handle| crate::service_sec_image::component_execution_lane_phase(handle));
            counts.observe(phase);
            if index >= win32k_subsystem::WIN32K_LANE_CAPACITY + 1 {
                continue;
            }
            print_str(b"[win32k-lane] row=");
            print_u64(index as u64);
            print_str(b" phase=");
            print_str(lane_diagnostics::phase_name(phase));
            print_str(b" tcb=");
            crate::print_hex_u64(row.tcb);
            if let Some(handle) = row.handle {
                print_str(b" lane=");
                print_u64(handle.index as u64);
                print_str(b" generation=");
                print_u64(handle.generation);
                print_str(b" binding=");
                print_u64(win32k_physical_lane_binding(handle).is_some() as u64);
                if let Some(binding) = win32k_physical_lane_binding(handle) {
                    print_str(b" reply=");
                    crate::print_hex_u64(binding.reply_object);
                }
                if let Some(dispatch) = crate::service_sec_image::component_execution_dispatch_identity(handle) {
                    print_str(b" dispatch-epoch=");
                    print_u64(dispatch.epoch());
                } else {
                    print_str(b" dispatch-epoch=none");
                }
            } else {
                print_str(b" lane=none dispatch-epoch=none");
            }
            if let Some(route) = row.route {
                let owner = route.identity();
                if let Ok(state) = runtime::admission_readiness(route) {
                    print_str(b" held-call=");
                    print_u64(state.held_call as u64);
                    print_str(b" receiver-reply-alias=");
                    print_u64(state.receiver_excludes_reply as u64);
                    print_str(b" current-reply-alias=");
                    print_u64(state.receiver_current_reply as u64);
                    print_str(b" held-reply-alias=");
                    print_u64(state.held_call_reply as u64);
                    if let Some(held) = state.retained_reply_owner {
                        print_str(b" retained-reply-kind=");
                        print_str(match held.kind {
                            nt_component_suspension::RetainedReplyKind::External => b"external",
                            nt_component_suspension::RetainedReplyKind::Reserved => b"reserved",
                            nt_component_suspension::RetainedReplyKind::Stored => b"stored",
                            nt_component_suspension::RetainedReplyKind::CheckedOut => b"checked-out",
                        });
                        print_str(b" retained-reply-admitted=");
                        print_u64(held.admitted as u64);
                        if let Some(owner_route) = held.route {
                            print_str(b" retained-reply-lane=");
                            print_u64(owner_route.identity().lane.index as u64);
                        }
                    }
                    print_str(b" pool-reply-alias=");
                    print_u64(state.pool_excludes_reply as u64);
                }
                print_str(b" owner-domain=");
                print_u64(owner.domain);
                print_str(b" owner-generation=");
                print_u64(owner.domain_generation);
                print_str(b" owner-executor=");
                crate::print_hex_u64(owner.executor);
                print_str(b" route-ready=");
                print_str(match runtime::ready_for_admission(route) {
                    Ok(true) => b"yes",
                    Ok(false) => b"no",
                    Err(_) => b"error",
                });
            } else {
                print_str(b" route=none");
            }
            print_str(b"\n");
        }
    }
    print_str(b"[win32k-lane] totals idle=");
    print_u64(counts.idle as u64);
    print_str(b" running=");
    print_u64(counts.running as u64);
    print_str(b" suspended=");
    print_u64(counts.suspended as u64);
    print_str(b" terminal=");
    print_u64(counts.terminal as u64);
    print_str(b" other=");
    print_u64(counts.other as u64);
    print_str(b" rows=");
    print_u64(rows.map_or(0, Vec::len) as u64);
    print_str(b"\n");
}

unsafe fn acquire_idle_win32k_execution_lane() -> Option<nt_component_suspension::LaneHandle> {
    let lanes = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()?;
    for row in lanes {
        if row.startup_restore.is_some() { continue; }
        let (Some(handle), Some(route)) = (row.handle, row.route) else {
            continue;
        };
        if !crate::service_sec_image::component_execution_lane_is_idle(handle)
            || win32k_physical_lane_binding(handle).is_none()
        {
            continue;
        }
        if !matches!(
            crate::spawn_hosts::shared_ingress::owner::runtime::ready_for_admission(route),
            Ok(true)
        ) {
            continue;
        }
        match crate::spawn_hosts::shared_ingress::owner::runtime::admit(route) {
            Ok(dispatch) if dispatch.lane() == handle => return Some(handle),
            Ok(_) => return None,
            Err(_) => continue,
        }
    }
    None
}

unsafe fn shared_win32k_lane_route(
    handle: nt_component_suspension::LaneHandle,
) -> Option<nt_component_suspension::peer_registry::PeerRoute> {
    (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()?
        .iter().find(|row| row.handle == Some(handle))?.route
}

unsafe fn finish_win32k_lane_return(
    lane: nt_component_suspension::LaneHandle,
    reply: u64,
    outer_callback: Option<u64>,
) -> bool {
    if let Some(route) = shared_win32k_lane_route(lane) {
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let Some(dispatch) = crate::service_sec_image::component_execution_dispatch_identity(lane)
        else { return false; };
        if let Some(token) = outer_callback {
            runtime::continue_after_subcall(route, dispatch, reply, win32k_subsystem::W32_DISPATCH_LABEL).is_ok()
                && crate::service_sec_image::repark_external_component_execution_lane(lane, token)
        } else {
            let completed = runtime::complete(route, dispatch, reply, win32k_subsystem::W32_DISPATCH_LABEL).is_ok();
            if completed {
                crate::driver_launch::win32k_device_properties::retire_completed_transfers();
            }
            completed
        }
    } else {
        false
    }
}

unsafe fn finish_win32k_callback_return(
    lane: nt_component_suspension::LaneHandle,
    token: u64,
    reply: u64,
) -> bool {
    let Some(route) = shared_win32k_lane_route(lane) else {
        return false;
    };
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let Some(dispatch) = crate::service_sec_image::component_execution_dispatch_identity(lane)
    else { return false; };
    match crate::service_sec_image::retire_external_component_execution_lane(lane, token) {
        Ok(true) => {
            let completed = runtime::complete(route, dispatch, reply, win32k_subsystem::W32_DISPATCH_LABEL).is_ok();
            if completed {
                crate::driver_launch::win32k_device_properties::retire_completed_transfers();
            }
            completed
        }
        Ok(false) => runtime::continue_after_subcall(route, dispatch, reply, win32k_subsystem::W32_DISPATCH_LABEL).is_ok()
            && crate::service_sec_image::complete_external_component_execution_lane(lane, token),
        Err(()) => false,
    }
}
#[path = "win32k_client_cap_bank.rs"]
mod client_cap_bank;
pub(crate) use client_cap_bank::ThreadProviderAliasCleanup;

pub(crate) fn provider_client_page_is_unowned(pi: usize, page: u64) -> bool {
    client_cap_bank::page_is_unowned(pi, page)
}
static WIN32K_CLIENT_CAP_BANK_FAILS: AtomicU64 = AtomicU64::new(0);
static mut USER_CALLBACK_CONTINUATIONS: nt_user_callback::ContinuationStack =
    nt_user_callback::ContinuationStack::new();
static mut USER_CALLBACK_ACTIVE: nt_user_callback::ActiveCallbackStack =
    nt_user_callback::ActiveCallbackStack::new();

type Win32kDispatchClients = nt_user_host::provider_dispatch_clients::ProviderDispatchClients<crate::spawn_hosts::UserCallbackClient>;
use nt_user_host::provider_dispatch_clients::DispatchClientIdentity;

// Every logical provider command owns a row, independently of whether it permits user callbacks.
// Callback/wait continuations retain the same row until their exact dispatch retirement.
static mut WIN32K_DISPATCH_CLIENT_REGISTRY: Win32kDispatchClients = Win32kDispatchClients::new();

unsafe fn win32k_dispatch_client_registry_mut() -> &'static mut Win32kDispatchClients {
    &mut *core::ptr::addr_of_mut!(WIN32K_DISPATCH_CLIENT_REGISTRY)
}

static mut USER_CALLBACK_SAS_SEQUENCE: nt_user_callback::SasWmCreateNestedSequence =
    nt_user_callback::SasWmCreateNestedSequence::new();
static USER_CALLBACK_SAS_SEQUENCE_ACTIVE: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_SAS_SEQUENCE_CALLBACK_ID: AtomicU64 = AtomicU64::new(0);
static WIN32K_STATIC_IMPORT_DEPENDENCIES: AtomicU64 = AtomicU64::new(0);
static WIN32K_STATIC_IMPORTS_LOADED: AtomicU64 = AtomicU64::new(0);
static WIN32K_STATIC_IMPORT_IAT_PATCHES: AtomicU64 = AtomicU64::new(0);
static WIN32K_STATIC_IMPORT_FAILURES: AtomicU64 = AtomicU64::new(0);

const WIN32K_STATIC_IMPORT_BASE_VA: u64 = 0x0000_0100_0870_0000;
const WIN32K_STATIC_IMPORT_LIMIT_VA: u64 = 0x0000_0100_0890_0000;
const WIN32K_STATIC_IMPORT_ALIGN: u64 = 0x0010_0000;

#[derive(Clone, Copy)]
pub(crate) struct CompletedWin32kDispatch {
    pub dispatch_context: Option<nt_user_callback::DispatchContext>,
    /// The original provider-entry client, retained across callback and wait paths.
    pub arg_client: Option<nt_user_callback::SharedPageClientIdentity>,
    pub dispatch_return: Option<nt_user_callback::DispatchReturn>,
    pub batch_records: u64,
    pub logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pub ssn: u64,
    pub args: [u64; 4],
    pub caller_sp: u64,
    pub status: u64,
    pub provider_output_len: u32,
    pub paint_output: Option<nt_user_callback::PaintOutputClaim>,
    pub arg_snapshot_len: u32,
    pub arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
}

pub(crate) const COMPLETED_ARG_SNAPSHOT_BYTES: usize =
    nt_user_callback::DISPATCH_ARG_SNAPSHOT_BYTES;
pub(crate) const COMPLETED_MSG_SNAPSHOT_BYTES: usize = 48;

impl CompletedWin32kDispatch {
    pub(crate) const fn new(ssn: u64, args: [u64; 4], caller_sp: u64, status: u64) -> Self {
        Self {
            dispatch_context: None,
            arg_client: None,
            logical_caller: None,
            dispatch_return: None,
            batch_records: 0,
            ssn,
            args,
            caller_sp,
            status,
            provider_output_len: 0,
            paint_output: None,
            arg_snapshot_len: 0,
            arg_snapshot: [0; COMPLETED_ARG_SNAPSHOT_BYTES],
        }
    }

    pub(crate) fn arg_lease(self) -> Option<nt_user_callback::SharedPageLeaseIdentity> {
        Some(nt_user_callback::SharedPageLeaseIdentity {
            dispatch: self.dispatch_context?,
            client: self.arg_client?,
        })
    }

    pub(crate) unsafe fn capture_arg_snapshot_from(&mut self, source: u64, len: u64) -> bool {
        if len == 0 || len as usize > COMPLETED_ARG_SNAPSHOT_BYTES {
            self.arg_snapshot_len = 0;
            return false;
        }
        core::ptr::copy_nonoverlapping(
            source as *const u8,
            self.arg_snapshot.as_mut_ptr(),
            len as usize,
        );
        self.arg_snapshot_len = len as u32;
        true
    }

    pub(crate) fn set_arg_snapshot(&mut self, snapshot: &[u8]) -> bool {
        if snapshot.is_empty() || snapshot.len() > COMPLETED_ARG_SNAPSHOT_BYTES {
            self.arg_snapshot_len = 0;
            return false;
        }
        self.arg_snapshot_len = snapshot.len() as u32;
        self.arg_snapshot[..snapshot.len()].copy_from_slice(snapshot);
        self.arg_snapshot[snapshot.len()..].fill(0);
        true
    }
}

pub(crate) fn acquire_win32k_paint_stage() -> Option<nt_user_callback::DispatchOutputStage> {
    let mut leases = WIN32K_PAINT_STAGE_LEASES.load(Ordering::Acquire);
    loop {
        let free = (!leases).trailing_zeros() as u64;
        if free >= win32k_subsystem::WIN32K_PAINT_STAGE_SLOTS {
            return None;
        }
        let bit = 1u64 << free;
        match WIN32K_PAINT_STAGE_LEASES.compare_exchange_weak(
            leases,
            leases | bit,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                let stage = nt_user_callback::DispatchOutputStage {
                    provider_pointer: win32k_subsystem::WIN32K_PAINT_STAGE_BASE
                        + free * win32k_subsystem::WIN32K_PAINT_STAGE_SLOT_BYTES,
                    capacity: win32k_subsystem::WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET as u32,
                };
                unsafe {
                    core::ptr::write_bytes(stage.provider_pointer as *mut u8, 0, stage.capacity as usize);
                    core::ptr::write_volatile(
                        (stage.provider_pointer
                            + win32k_subsystem::WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET)
                            as *mut u64,
                        u64::MAX,
                    );
                }
                return Some(stage);
            }
            Err(current) => leases = current,
        }
    }
}

pub(crate) fn release_win32k_paint_stage(stage: nt_user_callback::DispatchOutputStage) -> bool {
    let Some(offset) = stage.provider_pointer.checked_sub(win32k_subsystem::WIN32K_PAINT_STAGE_BASE) else {
        return false;
    };
    if stage.capacity != win32k_subsystem::WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET as u32
        || offset % win32k_subsystem::WIN32K_PAINT_STAGE_SLOT_BYTES != 0
    {
        return false;
    }
    let index = offset / win32k_subsystem::WIN32K_PAINT_STAGE_SLOT_BYTES;
    if index >= win32k_subsystem::WIN32K_PAINT_STAGE_SLOTS {
        return false;
    }
    let bit = 1u64 << index;
    WIN32K_PAINT_STAGE_LEASES.fetch_and(!bit, Ordering::AcqRel) & bit != 0
}

/// The provider may diagnose a paint output only while the exact slot acquired
/// by the caller remains leased. This read does not grant authority to publish
/// an output; the completed dispatch and probe witness are checked separately.
pub(crate) fn win32k_paint_stage_is_leased(pointer: u64) -> bool {
    let Some(offset) = pointer.checked_sub(win32k_subsystem::WIN32K_PAINT_STAGE_BASE) else {
        return false;
    };
    if offset % win32k_subsystem::WIN32K_PAINT_STAGE_SLOT_BYTES != 0 {
        return false;
    }
    let index = offset / win32k_subsystem::WIN32K_PAINT_STAGE_SLOT_BYTES;
    index < win32k_subsystem::WIN32K_PAINT_STAGE_SLOTS
        && WIN32K_PAINT_STAGE_LEASES.load(Ordering::Acquire) & (1u64 << index) != 0
}

pub(crate) unsafe fn published_win32k_paint_output_length(
    stage: nt_user_callback::DispatchOutputStage,
) -> Option<u32> {
    if stage.capacity != win32k_subsystem::WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET as u32 {
        return None;
    }
    let len = core::ptr::read_volatile(
        (stage.provider_pointer + win32k_subsystem::WIN32K_PAINT_STAGE_OUTPUT_LENGTH_OFFSET)
            as *const u64,
    );
    matches!(len, 0 | 16 | 72).then_some(len as u32)
}

pub(crate) fn acquire_win32k_message_stage() -> Option<nt_user_callback::DispatchOutputStage> {
    let mut leases = WIN32K_MESSAGE_STAGE_LEASES.load(Ordering::Acquire);
    loop {
        let free = (!leases).trailing_zeros() as u64;
        if free >= win32k_subsystem::WIN32K_MESSAGE_STAGE_SLOTS {
            return None;
        }
        let bit = 1u64 << free;
        match WIN32K_MESSAGE_STAGE_LEASES.compare_exchange_weak(
            leases,
            leases | bit,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                let stage = nt_user_callback::DispatchOutputStage {
                    provider_pointer: win32k_subsystem::WIN32K_MESSAGE_STAGE_BASE
                        + free * win32k_subsystem::WIN32K_MESSAGE_STAGE_SLOT_BYTES,
                    capacity: nt_user_callback::DISPATCH_MESSAGE_OUTPUT_BYTES,
                };
                unsafe {
                    core::ptr::write_volatile(
                        (stage.provider_pointer
                            + win32k_subsystem::WIN32K_MESSAGE_STAGE_OUTPUT_LENGTH_OFFSET)
                            as *mut u64,
                        u64::MAX,
                    );
                }
                return Some(stage);
            }
            Err(current) => leases = current,
        }
    }
}

pub(crate) fn release_win32k_message_stage(stage: nt_user_callback::DispatchOutputStage) -> bool {
    let Some(offset) = stage
        .provider_pointer
        .checked_sub(win32k_subsystem::WIN32K_MESSAGE_STAGE_BASE)
    else {
        return false;
    };
    if stage.capacity != nt_user_callback::DISPATCH_MESSAGE_OUTPUT_BYTES
        || offset % win32k_subsystem::WIN32K_MESSAGE_STAGE_SLOT_BYTES != 0
    {
        return false;
    }
    let index = offset / win32k_subsystem::WIN32K_MESSAGE_STAGE_SLOT_BYTES;
    if index >= win32k_subsystem::WIN32K_MESSAGE_STAGE_SLOTS {
        return false;
    }
    let bit = 1u64 << index;
    WIN32K_MESSAGE_STAGE_LEASES.fetch_and(!bit, Ordering::AcqRel) & bit != 0
}

pub(crate) unsafe fn published_win32k_output_length(
    stage: nt_user_callback::DispatchOutputStage,
) -> Option<u32> {
    let len = core::ptr::read_volatile(
        (stage.provider_pointer + win32k_subsystem::WIN32K_MESSAGE_STAGE_OUTPUT_LENGTH_OFFSET)
            as *const u64,
    );
    (len <= u64::from(stage.capacity)).then_some(len as u32)
}

unsafe fn release_dispatch_output_stage(context: nt_user_callback::DispatchContext) {
    // ProcessConnect uses an ARG capture lease, not a message-stage lease. Its
    // slot retires only after the caller's USERCONNECT copyout settles.
    if context.ssn == win32k_subsystem::SSN_NT_USER_INITIALIZE {
        return;
    }
    if let Some(stage) = context.output_stage {
        if context.paint_output.is_some() {
            let _ = release_win32k_paint_stage(stage);
        } else {
            let _ = release_win32k_message_stage(stage);
        }
    }
}


unsafe fn capture_paint_dispatch_output(
    context: nt_user_callback::DispatchContext,
    completed: &mut CompletedWin32kDispatch,
) {
    completed.paint_output = context.paint_output;
    let Some(stage) = context.output_stage else {
        completed.provider_output_len = u32::MAX;
        return;
    };
    completed.provider_output_len = match published_win32k_paint_output_length(stage) {
        Some(len) => {
            if len != 0 && !completed.capture_arg_snapshot_from(stage.provider_pointer, len as u64) {
                u32::MAX
            } else {
                len
            }
        }
        None => u32::MAX,
    };
    let _ = release_win32k_paint_stage(stage);
}

#[derive(Clone, Copy)]
/// The callback's parent has already been installed in the live TCB. The enclosing component
/// continuation retains the bound reply and exact callback transfer; this marker carries no
/// second register image that could overwrite edits made while that continuation is parked.
pub(crate) struct StagedUserCallbackContext {
    client_tcb: u64,
}

impl StagedUserCallbackContext {
    /// Caller must hold the exact authenticated target and an ACK for its installed callback
    /// image. Restart independently validates that target against the retained physical Reply.
    pub(crate) const unsafe fn installed(client_tcb: u64) -> Self {
        Self { client_tcb }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CompletedUserCallback {
    /// The exact callback page is parked, but another dispatch still holds the singleton.
    /// The caller retains its callback frame and original NtCallbackReturn Reply for retry.
    PageBusy,
    /// The callback page or its physical restore could not be authenticated. No callback
    /// result or Reply may be published from this attempt.
    PageFenced,
    Completed {
        outer_dispatch: Option<CompletedWin32kDispatch>,
        callback_context: StagedUserCallbackContext,
    },
    ProviderWaitSuspended {
        pending: PendingProviderWaitDispatch,
        callback_token: u64,
        callback_context: StagedUserCallbackContext,
    },
    LpcWaitSuspended {
        pending: PendingLpcWaitDispatch,
        callback_token: u64,
        callback_context: StagedUserCallbackContext,
    },
    ReceiveSuspended {
        pending: PendingReceiveDispatch,
        callback_token: u64,
        callback_context: StagedUserCallbackContext,
    },
    ServiceWaitSuspended {
        pending: PendingServiceWaitDispatch,
        callback_token: u64,
        callback_context: StagedUserCallbackContext,
    },
    /// The call's lane was lent to a nested provider and could not be taken back yet.
    NestedRestoreSuspended {
        pending: PendingNestedRestoreDispatch,
        callback_token: u64,
        callback_context: StagedUserCallbackContext,
    },
    /// The physical provider Call and popped callback frame are retained by the lane-local
    /// callback resume owner. This marker is not authority to release either Reply.
    CaptureRefused {
        lane: nt_component_suspension::LaneHandle,
        callback_token: u64,
        provider_reply_cap: u64,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum UserCallbackReturnReadiness {
    Missing,
    Ready,
    Deferred,
    Fenced,
}

/// The win32k dispatch currently being serviced. The dispatch a SUSPENDED callback belongs to is
/// carried by that callback's own frame ([`nt_user_callback::ActiveCallbackFrame::dispatch_context`])
/// — it used to live in a glue-side array indexed in lockstep with the callback stack, which is only
/// sound while frames are removed strictly top-first (they are not: the stack interleaves the
/// chains of several client threads).
type UserCallbackDispatchContext = nt_user_callback::DispatchContext;

static mut USER_CALLBACK_CURRENT_DISPATCH: UserCallbackDispatchContext =
    UserCallbackDispatchContext::EMPTY;

#[derive(Clone, Copy, Debug)]
pub(crate) struct DispatchObservationSnapshot {
    pub dispatch_id: u64,
    pub ssn: u64,
    pub args: [u64; 4],
    pub logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
}

pub(crate) unsafe fn dispatch_observation_snapshot(
    lane: nt_component_suspension::LaneHandle,
) -> Option<DispatchObservationSnapshot> {
    let dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    if dispatch.lane != lane || dispatch.dispatch_id == 0 { return None; }
    let registry = &*core::ptr::addr_of!(WIN32K_DISPATCH_CLIENT_REGISTRY);
    let client = registry.dispatch(dispatch.dispatch_id)?;
    Some(DispatchObservationSnapshot {
        dispatch_id: dispatch.dispatch_id,
        ssn: dispatch.ssn,
        args: dispatch.args,
        logical_caller: client.logical_caller,
    })
}

/// Bind a registry request to the logical client registered for this exact running GUI job.
/// A live thread plus a live physical channel alone does not establish their association.
pub(crate) unsafe fn registry_logical_caller_is_current(
    channel: &crate::spawn_hosts::PumpChannel,
) -> bool {
    let Some(caller) = channel.logical_caller else { return false; };
    let Some(lane) = win32k_physical_lane_for_channel(channel.tcb, channel.fault_ep, channel.reply_cap) else { return false; };
    let dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    if dispatch.lane != lane || dispatch.dispatch_id == 0
        || !crate::service_sec_image::component_execution_lane_is_running(lane)
    { return false; }
    (&*core::ptr::addr_of!(WIN32K_DISPATCH_CLIENT_REGISTRY)).dispatch(dispatch.dispatch_id).is_some_and(|client|
        client.logical_caller == Some(caller) && client.tcb == caller.tcb() && client.generation == channel.client_generation)
}

/// Authenticate an inline poll from the active physical pump and retained logical requestor.
/// Shared callback/wait headers supply claims, never the expected dispatch identity.
pub(crate) unsafe fn current_provider_poll_owner(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Option<nt_provider_wait::ProviderWaitOwner> {
    if channel.kernel_caller.is_some()
        || channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || !channel.caps.provider_wait
        || channel.shared_va != win32k_subsystem::WIN32K_SHARED_VADDR
        || channel.dispatch_label != win32k_subsystem::W32_DISPATCH_LABEL
    {
        return None;
    }
    let caller = channel.logical_caller?;
    let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        caller.process().generation
    else {
        return None;
    };
    let pi = u32::try_from(caller.pi()).ok()?;
    if u64::from(pi) != channel.client_pi
        || generation != channel.client_generation
        || !crate::service_sec_image::validate_provider_logical_caller(caller)
    {
        return None;
    }
    let lane = win32k_physical_lane_for_channel(
        channel.tcb,
        channel.fault_ep,
        channel.reply_cap,
    )?;
    let dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    if dispatch.lane != lane
        || dispatch.dispatch_id == 0
        || !crate::service_sec_image::component_execution_lane_is_running(lane)
        || crate::service_sec_image::component_execution_dispatch_identity(lane).is_none()
    {
        return None;
    }
    let provider = crate::current_win32k_provider_domain()?;
    let owner = nt_provider_wait::ProviderWaitOwner {
        provider_domain: provider.domain,
        provider_generation: provider.generation,
        dispatch_id: dispatch.dispatch_id,
        caller: nt_provider_wait::SuspensionCaller::Hosted(
            nt_provider_wait::SuspensionHostedClient {
                client_pi: pi,
                client_generation: generation,
                client_tid: u64::from(caller.thread().thread_id()),
                client_badge: caller.badge(),
            },
        ),
    };
    owner.is_valid().then_some(owner)
}

/// Times the bridge invariant was re-asserted, and times it had actually been CLOBBERED (a foreign
/// writer had replaced the bridged `PWND`) — the durable proof this is a live correctness fix.
static USER_CALLBACK_WINDOW_REASSERTS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_WINDOW_REPAIRS: AtomicU64 = AtomicU64::new(0);
const SYSTEM_TOKEN_AUTHENTICATION_ID: u64 = nt_security::se_exports::SYSTEM_AUTHENTICATION_LUID_LOW
    as u64
    | ((nt_security::se_exports::SYSTEM_AUTHENTICATION_LUID_HIGH as u32 as u64) << 32);

fn local_system_sid_native() -> ([u8; win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX], u32) {
    let mut sid = [0u8; win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX];
    let len = nt_security::Sid::local_system()
        .write_native(&mut sid)
        .unwrap_or(0);
    (sid, len as u32)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum UserCallbackDisposition {
    ReplyImmediately,
    SuspendComponent,
}

#[derive(Clone, Copy)]
pub(crate) struct Win32kClientContext {
    pub pi: u32,
    pub generation: u64,
    pub logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pub pid: u64,
    pub badge: u64,
    pub tid: u64,
    pub tcb: u64,
    pub eprocess: u64,
    pub ethread: u64,
    pub role: Option<HostedThreadRole>,
    pub process_role: Option<nt_exe_image::HostedProcessRole>,
    pub top_badge: u64,
    pub teb: u64,
    pub peb_mirror: u64,
    pub scratch_base: u64,
    pub token_authentication_id: u64,
    pub token_user_sid: [u8; win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX],
    pub token_user_sid_len: u32,
}

impl Win32kClientContext {
    fn callback_client(self) -> crate::spawn_hosts::UserCallbackClient {
        crate::spawn_hosts::UserCallbackClient {
            pi: self.pi,
            generation: self.generation,
            logical_caller: self.logical_caller,
            pid: self.pid,
            badge: self.badge,
            tid: self.tid,
            tcb: self.tcb,
            teb: self.teb,
            eprocess: self.eprocess,
            ethread: self.ethread,
            role: self.role,
            process_role: self.process_role,
            top_badge: self.top_badge,
            peb_mirror: self.peb_mirror,
            scratch_base: self.scratch_base,
            token_authentication_id: self.token_authentication_id,
            token_user_sid: self.token_user_sid,
            token_user_sid_len: self.token_user_sid_len,
        }
    }
}

fn win32k_client_context_from_callback_client(
    client: crate::spawn_hosts::UserCallbackClient,
) -> Win32kClientContext {
    Win32kClientContext {
        pi: client.pi,
        generation: client.generation,
        logical_caller: client.logical_caller,
        pid: client.pid,
        badge: client.badge,
        tid: client.tid,
        tcb: client.tcb,
        eprocess: client.eprocess,
        ethread: client.ethread,
        role: client.role,
        process_role: client.process_role,
        top_badge: client.top_badge,
        teb: client.teb,
        peb_mirror: client.peb_mirror,
        scratch_base: client.scratch_base,
        token_authentication_id: client.token_authentication_id,
        token_user_sid: client.token_user_sid,
        token_user_sid_len: client.token_user_sid_len,
    }
}

pub(crate) unsafe fn win32k_client_context_is_admitted(client: Win32kClientContext) -> bool {
    let Some(caller) = client.logical_caller else {
        return client.tid == 0 && client.tcb == 0;
    };
    if caller.pi() != client.pi as usize
        || u64::from(caller.process().pid) != client.pid
        || u64::from(caller.thread().thread_id()) != client.tid
        || caller.badge() != client.badge
        || caller.tcb() != client.tcb
    {
        return false;
    }
    if let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        caller.process().generation
    {
        if generation != client.generation {
            return false;
        }
    }
    crate::service_sec_image::validate_provider_logical_caller(caller)
}

fn authenticated_client_window_owner(
    client: Win32kClientContext,
) -> Option<nt_user_host::client_alias_window::WindowOwner> {
    use nt_user_host::process_identity::ProcessGeneration;
    let caller = client.logical_caller?;
    let process = caller.process();
    let ProcessGeneration::Hosted(generation) = process.generation else {
        return None;
    };
    if caller.pi() != client.pi as usize
        || u64::from(process.pid) != client.pid
        || generation != client.generation
    {
        return None;
    }
    let owner = nt_user_host::client_alias_window::WindowOwner {
        pi: client.pi as usize,
        process,
        vspace: WIN32K_HOST_PML4.load(Ordering::Acquire),
    };
    owner.is_valid().then_some(owner)
}

pub(crate) unsafe fn select_win32k_client_window(client: Win32kClientContext) -> bool {
    select_win32k_client_window_effect(client).is_applied()
}

/// Preserve the transition outcome until a caller has decided how to retain an uncertain window.
pub(crate) unsafe fn select_win32k_client_window_effect(
    client: Win32kClientContext,
) -> nt_user_host::client_alias_window::WindowSelectionEffect {
    use nt_user_host::client_alias_window::WindowSelectionEffect;
    let Some(owner) = authenticated_client_window_owner(client) else {
        return WindowSelectionEffect::RefusedNoEffect;
    };
    match client.logical_caller {
        Some(caller) => process_attach_root::select_effective_client_effect(caller, owner),
        None => w32_client_attach_effect(owner),
    }
}

unsafe fn grant_win32k_client_ps_bodies(
    client: Win32kClientContext,
) -> Result<nt_user_callback::SharedPageReservationEffect,
    (u32, nt_user_callback::SharedPageReservationEffect)> {
    use nt_user_callback::SharedPageReservationEffect;
    let mut effect = SharedPageReservationEffect::NoEffect;
    let Some(caller) = client.logical_caller else {
        return if client.tid == 0 && client.tcb == 0 {
            Ok(effect)
        } else {
            Err((nt_process::STATUS_INVALID_PARAMETER, effect))
        };
    };
    let catalog = (&*core::ptr::addr_of!(PROVIDER_WAIT_DOMAINS))
        .identity()
        .ok_or((nt_process::STATUS_INVALID_PARAMETER, effect))?;
    let domain = crate::current_win32k_provider_domain()
        .ok_or((nt_process::STATUS_INVALID_PARAMETER, effect))?;
    let provider = crate::ps_object_provider::ProviderRoot::new(
        catalog,
        domain,
        WIN32K_HOST_PML4.load(Ordering::Acquire),
    ).map_err(|status| (status, effect))?;
    let result = crate::service_sec_image::with_provider_process_manager(|pm| {
        let lifetime = caller.thread();
        if pm.thread_lifetime(lifetime.thread_id()) != Some(lifetime)
            || pm.process_kernel_object(lifetime.process_id()) != Some(client.eprocess)
            || pm.thread_kernel_object(lifetime.thread_id()) != Some(client.ethread)
        {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        use crate::ps_object_backing::PublishedBody;
        for body in [PublishedBody::Process, PublishedBody::Thread] {
            // map_alias may retain a partial alias or newly built paging tables on failure.
            effect = SharedPageReservationEffect::Uncertain;
            crate::ps_object_backing::grant_published_body(
                pm,
                lifetime,
                body,
                provider,
                crate::executor::local().scratch_base.load(Ordering::Relaxed),
            )?;
            effect = SharedPageReservationEffect::Applied;
        }
        Ok(())
    });
    result.map(|()| effect).map_err(|status| (status, effect))
}

fn win32k_dispatch_client_identity(
    dispatch_id: u64,
    client_pi: u32,
    client_tid: u64,
    client_badge: u64,
) -> DispatchClientIdentity {
    DispatchClientIdentity { dispatch: dispatch_id, process_slot: client_pi, thread: client_tid, badge: client_badge }
}

fn user_callback_client_can_register(client: crate::spawn_hosts::UserCallbackClient) -> bool {
    client.pi != 0 && client.tid != 0 && client.badge != 0 && client.tcb > 1
}

unsafe fn register_win32k_dispatch_client(
    dispatch_id: u64,
    client: crate::spawn_hosts::UserCallbackClient,
) -> bool {
    if dispatch_id == 0 || !user_callback_client_can_register(client) {
        return false;
    }
    let registry = win32k_dispatch_client_registry_mut();
    registry.register(win32k_dispatch_client_identity(dispatch_id, client.pi, client.tid, client.badge), client)
}

unsafe fn unregister_win32k_dispatch_client(
    dispatch_id: u64,
    client_pi: u32,
    client_tid: u64,
    client_badge: u64,
) {
    let registry = win32k_dispatch_client_registry_mut();
    registry.retire(win32k_dispatch_client_identity(dispatch_id, client_pi, client_tid, client_badge));
}

unsafe fn user_callback_client_for_request(
    request: &nt_user_callback::CallbackHeader,
) -> Option<crate::spawn_hosts::UserCallbackClient> {
    (&*core::ptr::addr_of!(WIN32K_DISPATCH_CLIENT_REGISTRY)).resolve(win32k_dispatch_client_identity(request.dispatch_id, request.client_pi, request.client_tid, request.client_badge))
}

unsafe fn clear_user_callback_client_registry() {
    win32k_dispatch_client_registry_mut().clear();
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Win32kPublishedContext {
    pub pid: u64,
    pub tid: u64,
    pub eprocess: u64,
    pub ethread: u64,
    pub w32process: u64,
    pub w32thread: u64,
}

#[derive(Clone, Copy)]
struct SuspendedPublishedContext {
    pi: u32,
    pid: u64,
    tid: u64,
    published: Win32kPublishedContext,
}

static mut SUSPENDED_PUBLISHED_CONTEXTS: Option<Vec<SuspendedPublishedContext>> = None;
static USER_CALLBACK_SUSPENDED_CONTEXT_CAPTURES: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_SUSPENDED_CONTEXT_DROPS: AtomicU64 = AtomicU64::new(0);

unsafe fn suspended_published_contexts_mut() -> &'static mut Vec<SuspendedPublishedContext> {
    let slot = &mut *core::ptr::addr_of_mut!(SUSPENDED_PUBLISHED_CONTEXTS);
    if slot.is_none() {
        *slot = Some(Vec::new());
    }
    slot.as_mut().unwrap()
}

fn published_context_has_data(context: Win32kPublishedContext) -> bool {
    context.pid != 0
        || context.tid != 0
        || context.eprocess != 0
        || context.ethread != 0
        || context.w32process != 0
        || context.w32thread != 0
}

fn published_context_matches_client(
    context: Win32kPublishedContext,
    client: crate::spawn_hosts::UserCallbackClient,
) -> bool {
    published_context_matches_ids(context, client.pid, client.tid)
}

fn published_context_matches_ids(
    context: Win32kPublishedContext,
    expected_pid: u64,
    expected_tid: u64,
) -> bool {
    (expected_pid == 0 || (context.pid != 0 && context.pid == expected_pid))
        && (expected_tid == 0 || (context.tid != 0 && context.tid == expected_tid))
}

unsafe fn capture_suspended_published_win32k_context(
    client: crate::spawn_hosts::UserCallbackClient,
) {
    let published = published_win32k_context();
    if !published_context_has_data(published) {
        return;
    }
    if !published_context_matches_client(published, client) {
        let n = USER_CALLBACK_SUSPENDED_CONTEXT_DROPS.fetch_add(1, Ordering::Relaxed);
        if n < 32 {
            print_str(b"[win32k-context] suspended publication mismatch client-pid=");
            print_u64(client.pid);
            print_str(b" actual-pid=");
            print_u64(published.pid);
            print_str(b" client-tid=");
            print_u64(client.tid);
            print_str(b" actual-tid=");
            print_u64(published.tid);
            print_str(b" -> retained for owner\n");
        }
        return;
    }
    clear_published_win32k_context();

    let contexts = suspended_published_contexts_mut();
    let mut i = 0usize;
    while i < contexts.len() {
        let slot = contexts[i];
        if slot.pi == client.pi
            && slot.pid == client.pid
            && (slot.tid == client.tid || slot.tid == 0 || client.tid == 0)
        {
            contexts[i] = SuspendedPublishedContext {
                pi: client.pi,
                pid: client.pid,
                tid: client.tid,
                published,
            };
            USER_CALLBACK_SUSPENDED_CONTEXT_CAPTURES.fetch_add(1, Ordering::Relaxed);
            return;
        }
        i += 1;
    }

    contexts.push(SuspendedPublishedContext {
        pi: client.pi,
        pid: client.pid,
        tid: client.tid,
        published,
    });
    USER_CALLBACK_SUSPENDED_CONTEXT_CAPTURES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) unsafe fn take_suspended_published_win32k_context(
    pi: u32,
    pid: u64,
    tid: u64,
) -> Option<Win32kPublishedContext> {
    let contexts = suspended_published_contexts_mut();
    let mut i = 0usize;
    while i < contexts.len() {
        let slot = contexts[i];
        if slot.pi == pi
            && (pid == 0 || slot.pid == pid)
            && (tid == 0 || slot.tid == tid)
            && (pid == 0 || slot.published.pid == 0 || slot.published.pid == pid)
            && (tid == 0 || slot.published.tid == 0 || slot.published.tid == tid)
        {
            let published = slot.published;
            contexts.remove(i);
            return Some(published);
        }
        i += 1;
    }
    None
}

pub(crate) unsafe fn published_win32k_context() -> Win32kPublishedContext {
    let sh = win32k_subsystem::WIN32K_SHARED_VADDR;
    Win32kPublishedContext {
        pid: core::ptr::read_volatile((sh + win32k_subsystem::SH_CTX_PROCESS_ID) as *const u64),
        tid: core::ptr::read_volatile((sh + win32k_subsystem::SH_CTX_THREAD_ID) as *const u64),
        eprocess: core::ptr::read_volatile((sh + win32k_subsystem::SH_CTX_EPROCESS) as *const u64),
        ethread: core::ptr::read_volatile((sh + win32k_subsystem::SH_CTX_ETHREAD) as *const u64),
        w32process: core::ptr::read_volatile(
            (sh + win32k_subsystem::SH_CTX_W32PROCESS) as *const u64,
        ),
        w32thread: core::ptr::read_volatile(
            (sh + win32k_subsystem::SH_CTX_W32THREAD) as *const u64,
        ),
    }
}

pub(crate) unsafe fn clear_published_win32k_context() {
    let sh = win32k_subsystem::WIN32K_SHARED_VADDR;
    for offset in [
        win32k_subsystem::SH_CTX_PROCESS_ID,
        win32k_subsystem::SH_CTX_THREAD_ID,
        win32k_subsystem::SH_CTX_EPROCESS,
        win32k_subsystem::SH_CTX_ETHREAD,
        win32k_subsystem::SH_CTX_W32PROCESS,
        win32k_subsystem::SH_CTX_W32THREAD,
    ] {
        core::ptr::write_volatile((sh + offset) as *mut u64, 0);
    }
}

pub(crate) unsafe fn take_matching_published_win32k_context(
    expected_pid: u64,
    expected_tid: u64,
) -> Option<Win32kPublishedContext> {
    let context = published_win32k_context();
    if !published_context_has_data(context) {
        return None;
    }
    if !published_context_matches_ids(context, expected_pid, expected_tid) {
        return None;
    }
    clear_published_win32k_context();
    Some(context)
}

const CALLBACK_ROLE_NONE: u32 = 0;
const CALLBACK_ROLE_MAIN: u32 = 1;
const CALLBACK_ROLE_TP_WORKER_BASE: u32 = 0x1000;
const CALLBACK_ROLE_SLOT_MASK: u32 = 0x0fff;

fn callback_runtime_role_code(role: Option<HostedThreadRole>) -> u32 {
    match role {
        Some(HostedThreadRole::Main) => CALLBACK_ROLE_MAIN,
        Some(HostedThreadRole::TpWorker { slot }) if slot <= CALLBACK_ROLE_SLOT_MASK as usize => {
            CALLBACK_ROLE_TP_WORKER_BASE | slot as u32
        }
        _ => CALLBACK_ROLE_NONE,
    }
}

fn callback_runtime_role_from_code(code: u32) -> Option<HostedThreadRole> {
    match code {
        CALLBACK_ROLE_MAIN => Some(HostedThreadRole::Main),
        code if code & !CALLBACK_ROLE_SLOT_MASK == CALLBACK_ROLE_TP_WORKER_BASE => {
            Some(HostedThreadRole::TpWorker {
                slot: (code & CALLBACK_ROLE_SLOT_MASK) as usize,
            })
        }
        _ => None,
    }
}

fn callback_process_role_code(role: Option<nt_exe_image::HostedProcessRole>) -> u32 {
    match role {
        Some(nt_exe_image::HostedProcessRole::NativeSession) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_NATIVE_SESSION as u32
        }
        Some(nt_exe_image::HostedProcessRole::Win32Subsystem) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_WIN32_SUBSYSTEM as u32
        }
        Some(nt_exe_image::HostedProcessRole::InteractiveLogon) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_INTERACTIVE_LOGON as u32
        }
        Some(nt_exe_image::HostedProcessRole::ServiceControlManager) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_SERVICE_CONTROL_MANAGER as u32
        }
        Some(nt_exe_image::HostedProcessRole::LocalSecurityAuthority) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_LOCAL_SECURITY_AUTHORITY as u32
        }
        Some(nt_exe_image::HostedProcessRole::NonInteractiveService) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_NONINTERACTIVE_SERVICE as u32
        }
        Some(nt_exe_image::HostedProcessRole::InteractiveShellBootstrap) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_INTERACTIVE_SHELL_BOOTSTRAP as u32
        }
        Some(nt_exe_image::HostedProcessRole::InteractiveShell) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_INTERACTIVE_SHELL as u32
        }
        Some(nt_exe_image::HostedProcessRole::NativeApplication) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_NATIVE_APPLICATION as u32
        }
        Some(nt_exe_image::HostedProcessRole::Application) => {
            win32k_subsystem::HOSTED_PROCESS_ROLE_APPLICATION as u32
        }
        None => win32k_subsystem::HOSTED_PROCESS_ROLE_NONE as u32,
    }
}

fn callback_process_role_from_code(code: u32) -> Option<nt_exe_image::HostedProcessRole> {
    match code as u64 {
        win32k_subsystem::HOSTED_PROCESS_ROLE_NATIVE_SESSION => {
            Some(nt_exe_image::HostedProcessRole::NativeSession)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_WIN32_SUBSYSTEM => {
            Some(nt_exe_image::HostedProcessRole::Win32Subsystem)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_INTERACTIVE_LOGON => {
            Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_SERVICE_CONTROL_MANAGER => {
            Some(nt_exe_image::HostedProcessRole::ServiceControlManager)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_LOCAL_SECURITY_AUTHORITY => {
            Some(nt_exe_image::HostedProcessRole::LocalSecurityAuthority)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_NONINTERACTIVE_SERVICE => {
            Some(nt_exe_image::HostedProcessRole::NonInteractiveService)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_INTERACTIVE_SHELL_BOOTSTRAP => {
            Some(nt_exe_image::HostedProcessRole::InteractiveShellBootstrap)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_INTERACTIVE_SHELL => {
            Some(nt_exe_image::HostedProcessRole::InteractiveShell)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_NATIVE_APPLICATION => {
            Some(nt_exe_image::HostedProcessRole::NativeApplication)
        }
        win32k_subsystem::HOSTED_PROCESS_ROLE_APPLICATION => {
            Some(nt_exe_image::HostedProcessRole::Application)
        }
        _ => None,
    }
}

pub(crate) fn user_callback_proofs() -> (u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) {
    (
        USER_CALLBACK_RENDEZVOUS.load(Ordering::Relaxed),
        USER_CALLBACK_WINLOGON_API0.load(Ordering::Relaxed),
        USER_CALLBACK_TABLE_VALID.load(Ordering::Relaxed),
        USER_CALLBACK_REAL_REDIRECTS.load(Ordering::Relaxed),
        USER_CALLBACK_REAL_RETURNS.load(Ordering::Relaxed),
        USER_CALLBACK_CONTINUATION_PUSHES.load(Ordering::Relaxed),
        USER_CALLBACK_CONTINUATION_UNWINDS.load(Ordering::Relaxed),
        USER_CALLBACK_NESTED_DISPATCHES.load(Ordering::Relaxed),
        USER_CALLBACK_NESTED_SSN_1298.load(Ordering::Relaxed),
        USER_CALLBACK_NESTED_SSN_126B.load(Ordering::Relaxed),
        USER_CALLBACK_SEQUENCE_COMPLETIONS.load(Ordering::Relaxed),
    )
}

pub(crate) fn explorer_user_callback_proofs() -> (u64, u64, u64, u64) {
    (
        USER_CALLBACK_EXPLORER_API0_REDIRECTS.load(Ordering::Relaxed),
        USER_CALLBACK_EXPLORER_FAILURES.load(Ordering::Relaxed),
        USER_CALLBACK_EXPLORER_DEAD_FAILURES.load(Ordering::Relaxed),
        USER_CALLBACK_EXPLORER_NCCREATE_FALSES.load(Ordering::Relaxed),
    )
}

/// Frames unwound by [`unwind_dead_client_user_callbacks`] over the whole boot.
pub(crate) fn dead_client_callback_unwinds() -> u64 {
    USER_CALLBACK_DEAD_CLIENT_UNWINDS.load(Ordering::Relaxed)
}

/// Of the unwound frames, those that had already been REDIRECTED — i.e. real redirects that will
/// never produce a `real-return`. See [`USER_CALLBACK_DEAD_CLIENT_UNWIND_REDIRECTS`].
pub(crate) fn dead_client_callback_unwind_redirects() -> u64 {
    USER_CALLBACK_DEAD_CLIENT_UNWIND_REDIRECTS.load(Ordering::Relaxed)
}

pub(crate) fn user_callback_continuation_overflows() -> u64 {
    USER_CALLBACK_CONTINUATION_OVERFLOWS.load(Ordering::Relaxed)
}

/// `(active callback depth, continuation-stack depth)`. Both ZERO = win32k holds no suspended
/// callback/dispatch continuation, i.e. it is idle in its normal dispatch receive loop.
pub(crate) fn user_callback_stack_depths() -> (usize, usize) {
    unsafe {
        (
            (*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).len(),
            (*core::ptr::addr_of!(USER_CALLBACK_CONTINUATIONS)).len(),
        )
    }
}

/// Periodic, read-only owner census. Copy the pure snapshot before printing so diagnostics hold
/// no borrow of either mutable callback stack across the serial writer.
pub(crate) fn print_callback_owner_census() {
    let owner = unsafe {
        nt_user_callback::oldest_active_callback_owner(
            &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE),
            &*core::ptr::addr_of!(USER_CALLBACK_CONTINUATIONS),
        )
    };
    let Some(owner) = owner else { return };
    print_str(b"[user-callback-owner] dispatch=");
    print_u64(owner.correlation.dispatch_id);
    print_str(b" callback=");
    print_u64(owner.correlation.callback_id as u64);
    print_str(b" api=");
    print_u64(owner.api_index as u64);
    print_str(b" pi/tid/badge=");
    print_u64(owner.correlation.client_pi as u64);
    print_str(b"/");
    print_u64(owner.correlation.client_tid);
    print_str(b"/");
    print_u64(owner.correlation.client_badge);
    print_str(b" tcb=0x");
    print_hex_u64(owner.client_tcb);
    print_str(b" token=");
    print_u64(owner.external_token);
    print_str(b" lane=");
    print_u64(owner.lane.index as u64);
    print_str(b"/");
    print_u64(owner.lane.generation);
    print_str(b" redirected=");
    print_u64(owner.redirected as u64);
    print_str(b" client-depth=");
    print_u64(owner.client_continuation_depth as u64);
    if let Some(frame) = owner.client_continuation {
        print_str(b" top-kind=");
        print_str(match frame.kind {
            nt_user_callback::ContinuationKind::Win32kDispatch => b"dispatch",
            nt_user_callback::ContinuationKind::UserCallback => b"callback",
        });
        print_str(b" top-state=");
        print_str(match frame.state {
            nt_user_callback::ContinuationState::Running => b"running",
            nt_user_callback::ContinuationState::Suspended => b"suspended",
        });
        print_str(b" top-dispatch=");
        print_u64(frame.dispatch_id);
        print_str(b" top-callback=");
        print_u64(frame.callback_id as u64);
    } else {
        print_str(b" top=none");
    }
    print_str(b"\n");
}

/// Match the copied callback owner to an exact active syscall before sampling
/// physical TCB state. A different callback cannot justify a stall diagnosis.
pub(crate) unsafe fn active_callback_client_tcb(
    client_pi: u64, lane_index: u64, lane_generation: u64,
) -> Option<u64> {
    let owner = nt_user_callback::oldest_active_callback_owner(
        &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE),
        &*core::ptr::addr_of!(USER_CALLBACK_CONTINUATIONS),
    );
    let Some(owner) = owner else { return None; };
    if owner.correlation.client_pi as u64 != client_pi
        || owner.lane.index as u64 != lane_index
        || owner.lane.generation != lane_generation
        || owner.client_tcb == 0
    {
        return None;
    }
    Some(owner.client_tcb)
}

/// One bounded observation after the exact syscall owner has stopped receiving provider work.
/// Copy each frame before serial output; neither callback nor wait ownership changes here.
pub(crate) unsafe fn trace_stale_callback_chain(
    client_pi: u64, lane_index: u64, lane_generation: u64,
) {
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    let continuations = &*core::ptr::addr_of!(USER_CALLBACK_CONTINUATIONS);
    let current = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    print_str(b"[pump-stale-callback-chain] current-dispatch/ssn/lane/gen/active-depth/continuation-depth=");
    print_u64(current.dispatch_id);
    print_str(b"/"); print_u64(current.ssn);
    print_str(b"/"); print_u64(current.lane.index as u64);
    print_str(b"/"); print_u64(current.lane.generation);
    print_str(b"/"); print_u64(active.len() as u64);
    print_str(b"/"); print_u64(continuations.len() as u64);
    print_str(b"\n");
    let mut traced_client = None;
    for index in 0..active.len() {
        let Some(frame) = active.frame(index) else { continue; };
        let request = *frame.request();
        let dispatch = *frame.dispatch_context();
        if u64::from(request.client_pi) != client_pi
            || dispatch.lane.index as u64 != lane_index
            || dispatch.lane.generation != lane_generation
        {
            continue;
        }
        let client = nt_user_callback::ClientThreadIdentity::new(
            request.client_pi, request.client_tid, request.client_badge,
        );
        if traced_client.is_none() { traced_client = Some(client); }
        let top = continuations.top_for(&client).copied();
        let token = frame.external_token();
        let redirected = frame.is_redirected();
        let continuation_depth = continuations.len_for(&client);
        print_str(b"[pump-stale-callback-frame] index/dispatch/callback/api/tid/badge/token/redirected/frame-ssn/continuation-depth/top-dispatch/top-callback/top-state=");
        print_u64(index as u64);
        print_str(b"/"); print_u64(request.dispatch_id);
        print_str(b"/"); print_u64(request.callback_id as u64);
        print_str(b"/"); print_u64(request.api_index as u64);
        print_str(b"/"); print_u64(request.client_tid);
        print_str(b"/"); print_u64(request.client_badge);
        print_str(b"/"); print_u64(token);
        print_str(b"/"); print_u64(redirected as u64);
        print_str(b"/"); print_u64(dispatch.ssn);
        print_str(b"/"); print_u64(continuation_depth as u64);
        print_str(b"/"); print_u64(top.map_or(0, |row| row.dispatch_id));
        print_str(b"/"); print_u64(top.map_or(0, |row| row.callback_id as u64));
        print_str(b"/"); print_u64(top.map_or(0, |row| row.state as u64));
        print_str(b"\n");
    }
    if let Some(client) = traced_client {
        for (index, frame) in continuations.frames_for(&client).enumerate() {
            let frame = *frame;
            print_str(b"[pump-stale-continuation] index/kind/state/dispatch/callback=");
            print_u64(index as u64);
            print_str(b"/"); print_u64(frame.kind as u64);
            print_str(b"/"); print_u64(frame.state as u64);
            print_str(b"/"); print_u64(frame.dispatch_id);
            print_str(b"/"); print_u64(frame.callback_id as u64);
            print_str(b"\n");
        }
    }
    let provider = (&*core::ptr::addr_of!(PROVIDER_WAIT_PENDING_DISPATCH))
        .as_ref().map(|pending| (
            pending.dispatch.dispatch_id, pending.request.header.wait_id,
            pending.request.header.client_pi, pending.request.header.client_tid,
            pending.nested_user_callback,
        ));
    let lpc = (&*core::ptr::addr_of!(LPC_WAIT_PENDING_DISPATCH)).is_some();
    let receive = (&*core::ptr::addr_of!(RECEIVE_PENDING_DISPATCH)).is_some();
    let service = (&*core::ptr::addr_of!(SERVICE_WAIT_PENDING_DISPATCH)).is_some();
    print_str(b"[pump-stale-pending-dispatch] provider/lpc/receive/service=");
    print_u64(provider.is_some() as u64);
    print_str(b"/"); print_u64(lpc as u64);
    print_str(b"/"); print_u64(receive as u64);
    print_str(b"/"); print_u64(service as u64);
    if let Some((dispatch_id, wait_id, pi, tid, nested)) = provider {
        print_str(b" provider-dispatch/wait-id/pi/tid/nested=");
        print_u64(dispatch_id);
        print_str(b"/"); print_u64(wait_id);
        print_str(b"/"); print_u64(pi as u64);
        print_str(b"/"); print_u64(tid);
        print_str(b"/"); print_u64(nested as u64);
    }
    print_str(b"\n");
}

unsafe fn callback_frame_can_resume(frame: &nt_user_callback::ActiveCallbackFrame) -> bool {
    crate::component_external_resume_ready(
        frame.dispatch_context().lane,
        frame.external_token(),
    )
}

unsafe fn callback_client_can_enter_nested(client: Win32kClientContext) -> bool {
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    active.top_for(&identity).is_none_or(|frame| {
        frame.is_redirected() && callback_frame_can_resume(frame)
    })
}

pub(crate) unsafe fn user_callback_return_readiness(
    client_pi: u32,
    client_badge: u64,
    client_tid: u64,
) -> UserCallbackReturnReadiness {
    let identity = nt_user_callback::ClientThreadIdentity::new(client_pi, client_tid, client_badge);
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    let Some(frame) = active.top_for(&identity) else {
        return UserCallbackReturnReadiness::Missing;
    };
    if !frame.is_redirected() {
        return UserCallbackReturnReadiness::Missing;
    }
    let correlation = nt_user_callback::CallbackCorrelation::from_request(frame.request());
    match active.is_lane_top(correlation) {
        Ok(true) if callback_frame_can_resume(frame) => {
            let Some(client) = callback_client_from_frame(*frame.request(), *frame) else {
                return UserCallbackReturnReadiness::Fenced;
            };
            if frame.shared_publication().is_none() {
                return UserCallbackReturnReadiness::Fenced;
            }
            let page_identity = nt_user_callback::SharedPageLeaseIdentity {
                dispatch: *frame.dispatch_context(),
                client: shared_page_client_identity(win32k_client_context_from_callback_client(client)),
            };
            match crate::win32k_shared_page_authority::reacquire_readiness(page_identity) {
                Ok(nt_user_callback::SharedPageReacquireReadiness::Ready) => {
                    UserCallbackReturnReadiness::Ready
                }
                Ok(nt_user_callback::SharedPageReacquireReadiness::Busy(_)) => {
                    UserCallbackReturnReadiness::Deferred
                }
                Err(_) => UserCallbackReturnReadiness::Fenced,
            }
        }
        Ok(true) | Ok(false) => UserCallbackReturnReadiness::Deferred,
        Err(_) => UserCallbackReturnReadiness::Missing,
    }
}

/// `(re-asserts, repairs)` of the callback-window bridge invariant — see
/// [`reassert_top_client_callback_window`]. `repairs > 0` means a foreign writer really had clobbered
/// the client's `CLIENTINFO.CallbackWnd`.
pub(crate) fn client_callback_window_bridge_proofs() -> (u64, u64) {
    (
        USER_CALLBACK_WINDOW_REASSERTS.load(Ordering::Relaxed),
        USER_CALLBACK_WINDOW_REPAIRS.load(Ordering::Relaxed),
    )
}

/// Does this client currently own ANY outstanding user-mode callback frame?
///
/// A thread that faults OUTSIDE a callback strands nothing: win32k is not suspended in
/// `KeUserModeCallback` on its behalf, so there is nothing to unwind — and latching the whole `pi`
/// as a dead callback client would be actively wrong, because a hosted process' OTHER threads are
/// still live callback clients. Park sites use this to tell the two cases apart.
pub(crate) unsafe fn client_has_active_callback_frames(client_pi: u32) -> bool {
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    (0..active.len()).any(|index| {
        active
            .frame(index)
            .is_some_and(|frame| frame.request().client_pi == client_pi)
    })
}

/// Has this client's callback thread died? (Latched by [`unwind_dead_client_user_callbacks`].)
fn user_callback_client_dead(client_pi: u32) -> bool {
    client_pi < 64 && USER_CALLBACK_DEAD_CLIENTS.load(Ordering::Relaxed) & (1u64 << client_pi) != 0
}

/// Is this incoming win32k dispatch NESTED inside a user-mode callback of the SAME client thread?
///
/// ★ THE NESTING QUESTION IS PER-CLIENT-THREAD. In NT a `KeUserModeCallback` runs on the very
/// thread that entered win32k, so only a syscall from THAT thread is nested inside it. A hosted
/// process is multi-threaded (winlogon runs its main thread plus real RPC/logon workers), and a
/// win32k call arriving from a DIFFERENT thread while another thread sits redirected in a callback
/// is a *concurrent root* dispatch, not a nested one. This used to compare the incoming identity
/// against the callback stack's GLOBAL top and reject a mismatch as
/// `ContinuationError::Client` — measured on the post-logon path as winlogon's main thread
/// (`badge 4/tid 6`) issuing `NtGdiGetTextMetricsW` while worker `badge 13/tid 21` was redirected in
/// `WM_WINDOWPOSCHANGING`, walled `0xC000000D`, and killed winlogon as a dead callback client. The
/// lookup is now scoped to the incoming thread's own chain: "no callback frame for THIS thread"
/// means root dispatch, not error. Cross-thread misrouting is still impossible — the parent is
/// selected BY identity, so a nested dispatch can only ever be pushed onto its own thread's chain.
pub(crate) unsafe fn begin_nested_user_callback_dispatch(
    client: Win32kClientContext,
    dispatch_id: u64,
    ssn: u64,
) -> Result<bool, nt_user_callback::ContinuationError> {
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    let Some(parent) = active.top_for(&identity) else {
        return Ok(false);
    };
    if !parent.is_redirected() || !callback_frame_can_resume(parent) {
        return Err(nt_user_callback::ContinuationError::State);
    }
    let stack = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_CONTINUATIONS);
    stack.push_dispatch(identity, dispatch_id)?;
    if USER_CALLBACK_SAS_SEQUENCE_ACTIVE.load(Ordering::Relaxed) != 0 {
        let mut sequence = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_SAS_SEQUENCE));
        if sequence.accept(ssn).is_ok() {
            core::ptr::write(
                core::ptr::addr_of_mut!(USER_CALLBACK_SAS_SEQUENCE),
                sequence,
            );
        }
    }
    USER_CALLBACK_CONTINUATION_PUSHES.fetch_add(1, Ordering::Relaxed);
    let nested_ordinal = USER_CALLBACK_NESTED_DISPATCHES.fetch_add(1, Ordering::Relaxed) + 1;
    USER_CALLBACK_NESTED_SSN_1298.fetch_add(
        (ssn == nt_user_callback::NTUSER_SET_WINDOW_LONG_PTR_SSN) as u64,
        Ordering::Relaxed,
    );
    USER_CALLBACK_NESTED_SSN_126B.fetch_add(
        (ssn == nt_user_callback::NTUSER_REGISTER_HOT_KEY_SSN) as u64,
        Ordering::Relaxed,
    );
    if trace_ordinal_sample(nested_ordinal, 128) {
        print_str(b"[user-callback] nested win32k dispatch ssn=0x");
        print_hex(ssn as u32);
        print_str(b" pushed above api0 callback\n");
    }
    Ok(true)
}

/// Observe the physical shared-page cells without treating them as lease authority. The
/// singleton lease authority is not yet wired into this path, so these are only a snapshot.
unsafe fn trace_nested_callback_frontier(
    phase: &[u8], dispatch_id: u64, ssn: u64, client: Win32kClientContext,
    completed: bool, callback_wait: bool, provider_wait: bool, lpc_wait: bool,
) {
    if !bounded_trace_sample(&USER_CALLBACK_NESTED_FRONTIER_TRACES, 128) {
        return;
    }
    let sh = win32k_subsystem::WIN32K_SHARED_VADDR;
    let header = (sh + win32k_subsystem::SH_USER_CALLBACK)
        as *const nt_user_callback::CallbackFrame;
    let callback = core::ptr::read_volatile(core::ptr::addr_of!((*header).header));
    print_str(b"[nested-win32k-frontier] phase="); print_str(phase);
    print_str(b" dispatch/ssn/pi/tid/badge=");
    print_u64(dispatch_id); print_str(b"/"); print_hex_u64(ssn);
    print_str(b"/"); print_u64(client.pi as u64);
    print_str(b"/"); print_u64(client.tid);
    print_str(b"/"); print_u64(client.badge);
    print_str(b" completed/callback/provider/lpc=");
    print_u64(completed as u64); print_str(b"/");
    print_u64(callback_wait as u64); print_str(b"/");
    print_u64(provider_wait as u64); print_str(b"/");
    print_u64(lpc_wait as u64);
    print_str(b" shared-ssn/pi/tid/gen=");
    print_hex_u64(core::ptr::read_volatile((sh + win32k_subsystem::SH_REQ_SSN) as *const u64));
    print_str(b"/"); print_u64(core::ptr::read_volatile((sh + win32k_subsystem::SH_REQ_CLIENT_PI) as *const u64));
    print_str(b"/"); print_u64(core::ptr::read_volatile((sh + win32k_subsystem::SH_REQ_THREAD_ID) as *const u64));
    print_str(b"/"); print_u64(core::ptr::read_volatile((sh + win32k_subsystem::SH_REQ_GENERATION) as *const u64));
    print_str(b" callback-dispatch/pi/tid/badge=");
    print_u64(callback.dispatch_id); print_str(b"/");
    print_u64(callback.client_pi as u64); print_str(b"/");
    print_u64(callback.client_tid); print_str(b"/");
    print_u64(callback.client_badge);
    print_str(b"\n");
}

unsafe fn active_callback_lane_and_token(
    client: Win32kClientContext,
) -> Option<(nt_component_suspension::LaneHandle, u64)> {
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let frame = (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).top_for(&identity)?;
    if !frame.is_redirected() {
        return None;
    }
    let lane = frame.dispatch_context().lane;
    let token = frame.external_token();
    (lane.is_valid() && token != 0).then_some((lane, token))
}

/// An in-callback nested syscall can lend its existing external token to a real wait. This
/// observes the redirected callback frame; it does not assert that NtCallbackReturn completed or
/// manufacture a staged TCB return context.
pub(crate) unsafe fn in_callback_nested_wait_token_is_current(
    client: Win32kClientContext,
    lane: nt_component_suspension::LaneHandle,
    token: u64,
) -> bool {
    if token == 0 || !lane.is_valid() { return false; }
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).top_for(&identity)
        .is_some_and(|frame| frame.is_redirected()
            && frame.dispatch_context().lane == lane
            && frame.external_token() == token
            && frame.client_tcb() == client.tcb)
}

pub(crate) unsafe fn pending_callback_token_on_lane(
    client: Win32kClientContext,
    lane: nt_component_suspension::LaneHandle,
) -> Option<u64> {
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let frame = (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).top_for(&identity)?;
    let token = frame.external_token();
    (frame.dispatch_context().lane == lane && token != 0).then_some(token)
}

pub(crate) unsafe fn complete_nested_user_callback_dispatch(
    client: Win32kClientContext,
    dispatch_id: u64,
) -> bool {
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let stack = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_CONTINUATIONS);
    if stack.complete_dispatch(identity, dispatch_id).is_err() {
        return false;
    }
    USER_CALLBACK_CONTINUATION_UNWINDS.fetch_add(1, Ordering::Relaxed);
    // The client is about to resume inside its callback thunk with this syscall's result — win32k may
    // have rewritten CLIENTINFO.CallbackWnd during the nested dispatch, so restate the bridge.
    reassert_top_client_callback_window(&identity);
    true
}

unsafe fn complete_wait_resumed_user_callback_dispatch(
    client: Win32kClientContext,
    dispatch_id: u64,
    nested_user_callback: bool,
) -> bool {
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let stack = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_CONTINUATIONS);
    let Some(top) = stack.top_for(&identity).copied() else {
        return !nested_user_callback;
    };
    if top.kind != nt_user_callback::ContinuationKind::Win32kDispatch
        || top.state != nt_user_callback::ContinuationState::Running
        || top.dispatch_id != dispatch_id
    {
        return false;
    }
    if stack.complete_dispatch(identity, dispatch_id).is_err() {
        return false;
    }
    USER_CALLBACK_CONTINUATION_UNWINDS.fetch_add(1, Ordering::Relaxed);
    reassert_top_client_callback_window(&identity);
    true
}

unsafe fn write_callback_failure_reply(request: nt_user_callback::CallbackHeader, status: i32) {
    let frame = (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_USER_CALLBACK)
        as *mut nt_user_callback::CallbackFrame;
    let mut reply = request;
    reply.state = nt_user_callback::CallbackState::Reply as u32;
    reply.output_length = 0;
    reply.status = status;
    core::ptr::write_volatile(core::ptr::addr_of_mut!((*frame).header), reply);
}

unsafe fn begin_controlled_continuation(
    request: nt_user_callback::CallbackHeader,
    callback_client: crate::spawn_hosts::UserCallbackClient,
) -> bool {
    let correlation = nt_user_callback::CallbackCorrelation::from_request(&request);
    let client = nt_user_callback::ClientThreadIdentity::new(
        request.client_pi,
        request.client_tid,
        request.client_badge,
    );
    let stack = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_CONTINUATIONS);
    let active = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE);
    if active.len() >= nt_user_callback::MAX_ACTIVE_CALLBACK_DEPTH {
        return false;
    }
    if callback_client.tcb <= 1 {
        return false;
    }
    // The lane's external token stack holds this token beside service-wait tokens, and its
    // admission compares them: every lane external token comes from the one issuer.
    let Ok(external_token) =
        crate::spawn_hosts::shared_ingress::owner::runtime::next_service_wait_token()
    else {
        return false;
    };
    let mut token_user_sid = [0u8; nt_user_callback::CLIENT_TOKEN_USER_SID_MAX];
    token_user_sid.copy_from_slice(&callback_client.token_user_sid);
    let active_client = nt_user_callback::ActiveCallbackClient::new(
        callback_client.tcb,
        callback_runtime_role_code(callback_client.role),
        callback_process_role_code(callback_client.process_role),
        callback_client.top_badge,
    )
    .with_process_identity(
        callback_client.pid,
        callback_client.teb,
        callback_client.peb_mirror,
        callback_client.scratch_base,
        callback_client.eprocess,
        callback_client.ethread,
    )
    .with_token(
        callback_client.token_authentication_id,
        token_user_sid,
        callback_client.token_user_sid_len,
    );
    // "Root" is per client thread: this thread holds no continuation yet, so the win32k dispatch
    // this callback was raised inside has to be recorded first. Another thread's chain being live
    // is irrelevant.
    let root = stack.is_empty_for(&client);
    if root {
        if let Err(error) = stack.push_dispatch(client, request.dispatch_id) {
            trace_callback_continuation_rejection(b"root-dispatch", error, request, stack);
            abort_controlled_user_callbacks();
            return false;
        }
    }
    if let Err(error) = stack.push_callback(correlation) {
        trace_callback_continuation_rejection(b"callback", error, request, stack);
        abort_controlled_user_callbacks();
        return false;
    }
    if active
        .push_with_active_client_metadata_and_token(request, active_client, external_token)
        .is_err()
    {
        print_str(b"[user-callback-continuation] reject active-frame dispatch=");
        print_u64(request.dispatch_id);
        print_str(b" callback=");
        print_u64(request.callback_id as u64);
        print_str(b" active-depth=");
        print_u64(active.len() as u64);
        print_str(b"\n");
        abort_controlled_user_callbacks();
        return false;
    }
    USER_CALLBACK_CONTINUATION_PUSHES.fetch_add(if root { 2 } else { 1 }, Ordering::Relaxed);
    true
}

unsafe fn trace_callback_continuation_rejection(
    phase: &[u8],
    error: nt_user_callback::ContinuationError,
    request: nt_user_callback::CallbackHeader,
    stack: &nt_user_callback::ContinuationStack,
) {
    let client = nt_user_callback::ClientThreadIdentity::new(
        request.client_pi,
        request.client_tid,
        request.client_badge,
    );
    print_str(b"[user-callback-continuation] reject phase=");
    print_str(phase);
    print_str(b" error=");
    print_str(match error {
        nt_user_callback::ContinuationError::Overflow => b"overflow",
        nt_user_callback::ContinuationError::Underflow => b"underflow",
        nt_user_callback::ContinuationError::Sequence => b"sequence",
        nt_user_callback::ContinuationError::Kind => b"kind",
        nt_user_callback::ContinuationError::State => b"state",
        nt_user_callback::ContinuationError::Client => b"client",
        nt_user_callback::ContinuationError::Correlation => b"correlation",
    });
    print_str(b" request-dispatch=");
    print_u64(request.dispatch_id);
    print_str(b" callback=");
    print_u64(request.callback_id as u64);
    print_str(b" depth=");
    print_u64(stack.len_for(&client) as u64);
    if let Some(top) = stack.top_for(&client) {
        print_str(b" top-kind=");
        print_u64(match top.kind {
            nt_user_callback::ContinuationKind::Win32kDispatch => 1,
            nt_user_callback::ContinuationKind::UserCallback => 2,
        });
        print_str(b" top-state=");
        print_u64(match top.state {
            nt_user_callback::ContinuationState::Running => 1,
            nt_user_callback::ContinuationState::Suspended => 2,
        });
        print_str(b" top-dispatch=");
        print_u64(top.dispatch_id);
        print_str(b" top-callback=");
        print_u64(top.callback_id as u64);
    }
    print_str(b"\n");
}

unsafe fn unwind_controlled_callback(request: nt_user_callback::CallbackHeader) -> bool {
    let correlation = nt_user_callback::CallbackCorrelation::from_request(&request);
    let stack = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_CONTINUATIONS);
    if stack.return_callback(correlation).is_err() {
        return false;
    }
    USER_CALLBACK_CONTINUATION_UNWINDS.fetch_add(1, Ordering::Relaxed);
    true
}

unsafe fn unwind_controlled_dispatch(request: nt_user_callback::CallbackHeader) -> bool {
    let client = nt_user_callback::ClientThreadIdentity::new(
        request.client_pi,
        request.client_tid,
        request.client_badge,
    );
    let stack = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_CONTINUATIONS);
    if stack
        .complete_dispatch(client, request.dispatch_id)
        .is_err()
    {
        return false;
    }
    USER_CALLBACK_CONTINUATION_UNWINDS.fetch_add(1, Ordering::Relaxed);
    true
}

pub(crate) fn take_user_callback_pump_suspended() -> bool {
    USER_CALLBACK_LAST_PUMP_SUSPENDED.swap(0, Ordering::AcqRel) != 0
}

pub(crate) fn real_wm_paint_callback_returns() -> u64 {
    USER_CALLBACK_REAL_WM_PAINT_RETURNS.load(Ordering::Relaxed)
}

pub(crate) fn real_resource_callback_started() -> bool {
    USER_CALLBACK_REAL_RESOURCE_STARTED.load(Ordering::Relaxed) != 0
}

pub(crate) fn last_real_wm_paint_hwnd() -> u64 {
    USER_CALLBACK_LAST_REAL_WM_PAINT_HWND.load(Ordering::Relaxed)
}

/// Attach the win32k dispatch this callback suspended to the callback's OWN frame, so it travels
/// with the frame however the interleaved stack is later unwound.
unsafe fn remember_active_dispatch(request: &nt_user_callback::CallbackHeader) -> bool {
    let context = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let correlation = nt_user_callback::CallbackCorrelation::from_request(request);
    let active = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE);
    if active.record_dispatch_context(correlation, context).is_err() {
        return false;
    }
    let Some(client) = user_callback_client_for_request(request) else {
        return false;
    };
    let publication = capture_shared_resume_snapshot(
        context, win32k_client_context_from_callback_client(client),
    ).callback_publication();
    active.record_shared_publication(correlation, publication).is_ok()
}

/// The callback may yield Receive before win32k fills USERCONNECT. The resumed pump owns the
/// original dispatch lane; capture its output only after that pump reports successful completion.
unsafe fn capture_resumed_userconnect_snapshot(
    completed: &mut CompletedWin32kDispatch,
    retained_len: u32,
    retained: &[u8; COMPLETED_ARG_SNAPSHOT_BYTES],
) -> bool {
    if completed.ssn == win32k_subsystem::SSN_NT_USER_INITIALIZE {
        if completed.status != 0 {
            return true;
        }
        let (Some(context), Some(client)) = (completed.dispatch_context, completed.arg_client)
        else {
            return false;
        };
        let Some(output) = crate::win32k_arg_capture::capture_userconnect_output(
            context, client, completed.dispatch_return, completed.status,
        ) else {
            return false;
        };
        return completed.set_arg_snapshot(&output);
    }
    if retained_len != 0 {
        let len = retained_len as usize;
        return len <= retained.len() && completed.set_arg_snapshot(&retained[..len]);
    }
    true
}

/// If the dispatch currently parked behind this callback has materialized arguments in the shared
/// dispatch page, bind them to the callback frame before a nested win32k dispatch can reuse that
/// page.
unsafe fn remember_active_dispatch_arg_snapshot(
    request: &nt_user_callback::CallbackHeader,
) -> bool {
    let context = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let len = match context.ssn {
        nt_user_callback::NTUSER_DISPATCH_MESSAGE_SSN => {
            u64::from(nt_user_callback::DISPATCH_MESSAGE_OUTPUT_BYTES)
        }
        _ => return true,
    }
    .min(win32k_subsystem::WIN32K_ARG_GENERAL_BYTES);
    if len == 0 || len as usize > nt_user_callback::DISPATCH_ARG_SNAPSHOT_BYTES {
        return false;
    }
    let snapshot = core::slice::from_raw_parts(
        win32k_subsystem::WIN32K_ARG_VADDR as *const u8,
        len as usize,
    );
    (&mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE))
        .record_arg_snapshot(
            nt_user_callback::CallbackCorrelation::from_request(request),
            snapshot,
        )
        .is_ok()
}

fn main_gui_callback_teb_alias(client: crate::spawn_hosts::UserCallbackClient) -> Option<u64> {
    crate::service_sec_image::callback_client_runtime(client).map(|(alias, _)| alias)
}

fn callback_client_owner_pi(client: crate::spawn_hosts::UserCallbackClient) -> Option<usize> {
    let pi = client.pi as usize;
    if pi >= MAX_PI {
        return None;
    }
    if let Some((pi, _)) = tp_worker_identity_from_badge(client.badge) {
        return (pi == client.pi as usize).then_some(pi);
    }
    if client.top_badge != 0 && client.badge == client.top_badge {
        return Some(pi);
    }
    (client.role == Some(HostedThreadRole::Main)).then_some(pi)
}

fn callback_client_has_process_role(
    client: crate::spawn_hosts::UserCallbackClient,
    role: nt_exe_image::HostedProcessRole,
) -> bool {
    client.process_role == Some(role)
}

fn callback_client_is_winlogon(client: crate::spawn_hosts::UserCallbackClient) -> bool {
    callback_client_has_process_role(client, nt_exe_image::HostedProcessRole::InteractiveLogon)
}

fn callback_client_is_explorer(client: crate::spawn_hosts::UserCallbackClient) -> bool {
    callback_client_has_process_role(client, nt_exe_image::HostedProcessRole::InteractiveShell)
}

fn callback_context_trace_enabled(client: Win32kClientContext) -> bool {
    matches!(
        client.process_role,
        Some(
            nt_exe_image::HostedProcessRole::InteractiveLogon
                | nt_exe_image::HostedProcessRole::InteractiveShell
        )
    )
}

unsafe fn trace_user_callback_context(
    phase: &[u8],
    client: Win32kClientContext,
    api_index: u32,
    redirect_context: &[u64; 20],
    completion_context: &[u64; 20],
    output_context: &[u64; 20],
    resume_ip: u64,
    callout_rsp: u64,
) {
    if !callback_context_trace_enabled(client) {
        return;
    }
    let n = USER_CALLBACK_CONTEXT_TRACES.fetch_add(1, Ordering::Relaxed);
    if n >= 96 {
        return;
    }
    print_str(b"[user-callback-ctx] #");
    print_u64(n);
    print_str(b" phase=");
    print_str(phase);
    print_str(b" api=");
    print_u64(api_index as u64);
    print_str(b" pi=");
    print_u64(client.pi as u64);
    print_str(b" tid=");
    print_u64(client.tid);
    print_str(b" from-rip=0x");
    print_crash_hex64(redirect_context[nt_user_callback::USER_CONTEXT_RIP]);
    print_str(b" from-rsp=0x");
    print_crash_hex64(redirect_context[nt_user_callback::USER_CONTEXT_RSP]);
    print_str(b" saved-rip=0x");
    print_crash_hex64(completion_context[nt_user_callback::USER_CONTEXT_RIP]);
    print_str(b" saved-rsp=0x");
    print_crash_hex64(completion_context[nt_user_callback::USER_CONTEXT_RSP]);
    print_str(b" out-rip=0x");
    print_crash_hex64(output_context[nt_user_callback::USER_CONTEXT_RIP]);
    print_str(b" out-rsp=0x");
    print_crash_hex64(output_context[nt_user_callback::USER_CONTEXT_RSP]);
    print_str(b" resume-ip=0x");
    print_crash_hex64(resume_ip);
    print_str(b" callout-rsp=0x");
    print_crash_hex64(callout_rsp);
    print_str(b"\n");
    if n < 32 && client.process_role == Some(nt_exe_image::HostedProcessRole::InteractiveLogon) {
        trace_user_callback_stack_words(
            n,
            phase,
            client,
            api_index,
            b"out",
            output_context[nt_user_callback::USER_CONTEXT_RSP],
        );
        let saved_rsp = completion_context[nt_user_callback::USER_CONTEXT_RSP];
        if saved_rsp != output_context[nt_user_callback::USER_CONTEXT_RSP] {
            trace_user_callback_stack_words(n, phase, client, api_index, b"saved", saved_rsp);
        }
        if callout_rsp != 0
            && callout_rsp != output_context[nt_user_callback::USER_CONTEXT_RSP]
            && callout_rsp != saved_rsp
        {
            trace_user_callback_stack_words(n, phase, client, api_index, b"callout", callout_rsp);
        }
    }
}

unsafe fn trace_user_callback_stack_words(
    trace_id: u64,
    phase: &[u8],
    client: Win32kClientContext,
    api_index: u32,
    label: &[u8],
    base: u64,
) {
    if base < 0x10000 {
        print_str(b"[user-callback-stack] #");
        print_u64(trace_id);
        print_str(b" phase=");
        print_str(phase);
        print_str(b" api=");
        print_u64(api_index as u64);
        print_str(b" ");
        print_str(label);
        print_str(b" base=0x");
        print_crash_hex64(base);
        print_str(b" skipped-low\n");
        return;
    }
    print_str(b"[user-callback-stack] #");
    print_u64(trace_id);
    print_str(b" phase=");
    print_str(phase);
    print_str(b" api=");
    print_u64(api_index as u64);
    print_str(b" ");
    print_str(label);
    print_str(b" base=0x");
    print_crash_hex64(base);
    for i in 0..8u64 {
        let Some(va) = base.checked_add(i * 8) else {
            break;
        };
        print_str(b" +");
        print_u64(i * 8);
        print_str(b"=");
        let Some(process) = callback_process_identity(client.callback_client()) else {
            print_str(b"invalid-owner");
            continue;
        };
        let mut bytes = [0u8; 8];
        match crate::img_spawn::client_copyin_process_mapped_for(
            client.pi as u64,
            process,
            va,
            &mut bytes,
            client.scratch_base,
        ) {
            true => {
                print_str(b"0x");
                print_crash_hex64(u64::from_le_bytes(bytes));
            }
            false => print_str(b"miss"),
        }
    }
    print_str(b"\n");
}

fn client_callback_teb_alias(client: crate::spawn_hosts::UserCallbackClient) -> Option<u64> {
    main_gui_callback_teb_alias(client)
}

fn client_callback_supported_for_api(
    client: crate::spawn_hosts::UserCallbackClient,
    api_index: u32,
) -> bool {
    let Some((_, converted)) = crate::service_sec_image::callback_client_runtime(client) else {
        return false;
    };
    api_index == nt_user_callback::USER32_CALLBACK_CLIENTTHREADSTARTUP || converted
}

unsafe fn bind_client_callback_window(
    request: nt_user_callback::CallbackHeader,
    teb_alias: u64,
    hwnd: u64,
    message: u32,
) -> bool {
    const CALLBACK_WND_OFFSET: u64 = 0x840;
    const WND_ACTCTX_OFFSET: u64 = 0x120;
    let cache = teb_alias + CALLBACK_WND_OFFSET;
    let saved = [
        core::ptr::read_volatile(cache as *const u64),
        core::ptr::read_volatile((cache + 8) as *const u64),
        core::ptr::read_volatile((cache + 16) as *const u64),
    ];
    let correlation = nt_user_callback::CallbackCorrelation::from_request(&request);
    let state = nt_user_callback::ClientCallbackWindowState::new(teb_alias, saved);
    if (&mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE))
        .record_callback_window(correlation, state)
        .is_err()
    {
        return false;
    }

    let server_pwnd = crate::winlogon_pwnd_for_hwnd(hwnd);
    let client_pwnd = win32k_subsystem::win32k_heap_server_to_client(server_pwnd).unwrap_or(0);
    let activation_context = if server_pwnd != 0 {
        core::ptr::read_volatile((server_pwnd + WND_ACTCTX_OFFSET) as *const u64)
    } else {
        0
    };
    core::ptr::write_volatile(cache as *mut u64, hwnd);
    core::ptr::write_volatile((cache + 8) as *mut u64, client_pwnd);
    core::ptr::write_volatile((cache + 16) as *mut u64, activation_context);
    // Remember exactly what the bridge published for THIS frame, so the invariant can be re-asserted
    // every time control comes back to the client (see `reassert_top_client_callback_window`).
    let _ = (&mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE))
        .record_bridged_window(correlation, [hwnd, client_pwnd, activation_context]);
    if message == 0x0081 {
        let identity = nt_user_callback::ClientThreadIdentity::new(
            request.client_pi,
            request.client_tid,
            request.client_badge,
        );
        let client_is_explorer = (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE))
            .top_for(&identity)
            .is_some_and(|frame| {
                callback_process_role_from_code(frame.client_process_role())
                    == Some(nt_exe_image::HostedProcessRole::InteractiveShell)
            });
        print_str(b"[callback-wnd] WM_NCCREATE hwnd=0x");
        print_hex(hwnd as u32);
        print_str(b" server-pwnd=0x");
        print_hex((server_pwnd >> 32) as u32);
        print_hex(server_pwnd as u32);
        print_str(b" client-pwnd=0x");
        print_hex((client_pwnd >> 32) as u32);
        print_hex(client_pwnd as u32);
        if server_pwnd != 0 {
            print_str(b" state=0x");
            print_hex(core::ptr::read_volatile((server_pwnd + 0x28) as *const u32));
            print_str(b" fnid=0x");
            print_hex(core::ptr::read_volatile((server_pwnd + 0x40) as *const u32));
        }
        if client_is_explorer {
            let n = USER_CALLBACK_EXPLORER_NCCREATE_TRACES.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                let frame = (win32k_subsystem::WIN32K_SHARED_VADDR
                    + win32k_subsystem::SH_USER_CALLBACK)
                    as *mut nt_user_callback::CallbackFrame;
                let wndproc = if request.input_length >= 8 {
                    callback_payload_u64(frame, 0)
                } else {
                    0
                };
                let teb_tid = core::ptr::read_volatile((teb_alias + 0x48) as *const u64);
                print_str(b" explorer-tid=");
                print_u64(request.client_tid);
                print_str(b" teb-tid=");
                print_u64(teb_tid);
                print_str(b" teb=0x");
                print_hex((teb_alias >> 32) as u32);
                print_hex(teb_alias as u32);
                print_str(b" wndproc=0x");
                print_hex((wndproc >> 32) as u32);
                print_hex(wndproc as u32);
            }
        }
        print_str(b"\n");
    }
    true
}

unsafe fn restore_client_callback_window(frame: nt_user_callback::ActiveCallbackFrame) {
    let Some(state) = frame.callback_window() else {
        return;
    };
    const CALLBACK_WND_OFFSET: u64 = 0x840;
    let cache = state.teb_alias() + CALLBACK_WND_OFFSET;
    for (offset, value) in state.saved().iter().copied().enumerate() {
        core::ptr::write_volatile((cache + offset as u64 * 8) as *mut u64, value);
    }
}

/// ★ CALLBACK-WINDOW BRIDGE INVARIANT: while a redirected callback frame is on top, the client's
/// `CLIENTINFO.CallbackWnd` (TEB+0x840) MUST hold the executive-bridged triple for that frame —
/// because `user32!ValidateHwnd`'s fast path returns `CallbackWnd.pWnd` verbatim whenever the queried
/// `HWND` matches `CallbackWnd.hWnd`, and every window field access (`GetClientRect`, …) then
/// dereferences it.
///
/// The bridge exists because win32k's OWN `IntSetTebWndCallback` writes
/// `DesktopHeapAddressToUser(pwnd)` there, and in our split-VSpace topology that translation cannot
/// produce a valid client pointer: the executive publishes the correct
/// session-view client address of the pwnd instead. But win32k keeps writing that
/// field on its own schedule — its `IntSetTebWndCallback`/`IntRestoreTebWndCallback` pair straddles
/// every callback (and `co_IntCallWindowProc` skips the restore entirely when the callback returns an
/// error, `callback.c:404`). So the executive's one-shot write at redirect time is NOT sufficient:
/// any nested dispatch or inner callback can leave win32k's untranslated pointer in place, and the
/// client then dereferences it and dies. Re-assert the invariant at every point where control returns
/// to the client while a callback is still in flight.
///
/// Idempotent, allocation-free, and a no-op when nothing clobbered the field. Scoped to ONE client
/// thread: the `CallbackWnd` cache lives in that thread's TEB, so the frame to restate is the top of
/// that thread's own chain, never whichever frame happens to be innermost across all threads.
pub(crate) unsafe fn reassert_top_client_callback_window(
    identity: &nt_user_callback::ClientThreadIdentity,
) {
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    let Some(frame) = active.top_for(identity) else {
        return;
    };
    if !frame.is_redirected() {
        return;
    }
    let Some(state) = frame.callback_window() else {
        return;
    };
    let bridged = *frame.bridged_window();
    if bridged[0] == 0 {
        return; // nothing was bridged for this frame (no window binding)
    }
    const CALLBACK_WND_OFFSET: u64 = 0x840;
    let cache = state.teb_alias() + CALLBACK_WND_OFFSET;
    USER_CALLBACK_WINDOW_REASSERTS.fetch_add(1, Ordering::Relaxed);
    let mut repaired = false;
    for (offset, value) in bridged.iter().copied().enumerate() {
        let slot = (cache + offset as u64 * 8) as *mut u64;
        if core::ptr::read_volatile(slot) != value {
            repaired = true;
            core::ptr::write_volatile(slot, value);
        }
    }
    if repaired {
        USER_CALLBACK_WINDOW_REPAIRS.fetch_add(1, Ordering::Relaxed);
    }
}

unsafe fn restore_all_client_callback_windows() {
    let active = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE);
    while let Some(frame) = active.discard_top() {
        // The aborted continuation cannot reacquire this parked page. Retire the
        // exact dispatch while its popped frame still carries that identity.
        crate::win32k_shared_page_authority::retire_parked(frame.dispatch_context().dispatch_id);
        release_dispatch_output_stage(*frame.dispatch_context());
        restore_client_callback_window(frame);
    }
}

unsafe fn abort_controlled_user_callbacks() {
    if crate::component_execution_is_busy() || crate::component_has_retained_terminal() {
        print_str(b"[user-callback] global abort refused: execution or terminal owner retained\n");
        return;
    }
    restore_all_client_callback_windows();
    *core::ptr::addr_of_mut!(USER_CALLBACK_CONTINUATIONS) =
        nt_user_callback::ContinuationStack::new();
    clear_user_callback_client_registry();
    USER_CALLBACK_SAS_SEQUENCE_ACTIVE.store(0, Ordering::Relaxed);
    USER_CALLBACK_SAS_SEQUENCE_CALLBACK_ID.store(0, Ordering::Relaxed);
}

fn sas_sequence_matches(request: &nt_user_callback::CallbackHeader) -> bool {
    let dispatch_id = USER_CALLBACK_SAS_SEQUENCE_ACTIVE.load(Ordering::Relaxed);
    dispatch_id != 0
        && request.dispatch_id == dispatch_id
        && request.callback_id as u64
            == USER_CALLBACK_SAS_SEQUENCE_CALLBACK_ID.load(Ordering::Relaxed)
}

unsafe fn callback_payload_u64(frame: *mut nt_user_callback::CallbackFrame, offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = core::ptr::read_volatile(core::ptr::addr_of!((*frame).payload[offset + index]));
    }
    u64::from_le_bytes(bytes)
}

unsafe fn callback_payload_u32(frame: *mut nt_user_callback::CallbackFrame, offset: usize) -> u32 {
    callback_payload_u64(frame, offset) as u32
}

unsafe fn client_copyin_process_u64(
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    scratch_base: u64,
    va: u64,
) -> Option<u64> {
    let mut bytes = [0u8; 8];
    crate::img_spawn::client_copyin_process_mapped_for(pi, process, va, &mut bytes, scratch_base)
        .then_some(u64::from_le_bytes(bytes))
}

unsafe fn client_copyin_process_u32(
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    scratch_base: u64,
    va: u64,
) -> Option<u32> {
    let mut bytes = [0u8; 4];
    crate::img_spawn::client_copyin_process_mapped_for(pi, process, va, &mut bytes, scratch_base)
        .then_some(u32::from_le_bytes(bytes))
}

unsafe fn explorer_atl_create_data_for_tid(
    client: crate::spawn_hosts::UserCallbackClient,
) -> Option<(u64, u64)> {
    let pi = callback_client_owner_pi(client)?;
    let process = nt_memory_manager::ProcessIdentity {
        pid: u32::try_from(client.pid).ok()?,
        generation: nt_memory_manager::ProcessGeneration::Hosted(client.generation),
    };
    if !process.is_valid() {
        return None;
    }
    let list_head_va =
        crate::HOSTED_IMAGE_BASE + EXPLORER_ATL_WIN_MODULE_RVA + ATL_CREATE_WND_LIST_OFFSET;
    let mut entry = client_copyin_process_u64(pi as u64, process, client.scratch_base, list_head_va)?;

    for _ in 0..8 {
        if entry == 0 {
            break;
        }
        let entry_tid = client_copyin_process_u32(
            pi as u64,
            process,
            client.scratch_base,
            entry + ATL_CREATE_WND_DATA_TID_OFFSET,
        )
        .unwrap_or(u32::MAX);
        let p_this = client_copyin_process_u64(
            pi as u64,
            process,
            client.scratch_base,
            entry + ATL_CREATE_WND_DATA_THIS_OFFSET,
        )
        .unwrap_or(0);
        if p_this != 0 && entry_tid as u64 == client.tid {
            return Some((entry, p_this));
        }
        entry = client_copyin_process_u64(
            pi as u64,
            process,
            client.scratch_base,
            entry + ATL_CREATE_WND_DATA_NEXT_OFFSET,
        )
        .unwrap_or(0);
    }
    None
}

unsafe fn remember_explorer_atl_pthis(
    client: crate::spawn_hosts::UserCallbackClient,
    request: &nt_user_callback::CallbackHeader,
    frame: *mut nt_user_callback::CallbackFrame,
    message: u32,
    hwnd: u64,
) {
    if !callback_client_is_explorer(client)
        || request.api_index != nt_user_callback::USER32_CALLBACK_WINDOWPROC
        || !matches!(message, WM_GETMINMAXINFO | WM_NCCREATE)
        || hwnd == 0
        || (request.input_length as usize) < 8
    {
        return;
    }

    if callback_payload_u64(frame, 0) != EXPLORER_ATL_START_WINDOW_PROC {
        return;
    }
    let Some((entry, p_this)) = explorer_atl_create_data_for_tid(client) else {
        return;
    };
    if p_this != 0 {
        let n = USER_CALLBACK_EXPLORER_ATL_CREATE_DATA_TRACES.fetch_add(1, Ordering::Relaxed);
        if n < 16 {
            print_str(b"[atl-create] explorer tid=");
            print_u64(client.tid);
            print_str(b" hwnd=0x");
            print_hex(hwnd as u32);
            print_str(b" msg=0x");
            print_hex(message);
            print_str(b" entry=0x");
            print_hex((entry >> 32) as u32);
            print_hex(entry as u32);
            print_str(b" pThis=0x");
            print_hex((p_this >> 32) as u32);
            print_hex(p_this as u32);
            print_str(b"\n");
        }
    }
}

unsafe fn callback_payload_result_u64(
    frame: *mut nt_user_callback::CallbackFrame,
    length: u32,
) -> u64 {
    let mut bytes = [0u8; 8];
    let limit = (length as usize).min(bytes.len());
    for index in 0..limit {
        bytes[index] = core::ptr::read_volatile(core::ptr::addr_of!((*frame).payload[index]));
    }
    u64::from_le_bytes(bytes)
}

unsafe fn copy_callback_result_to_shared(
    client: crate::spawn_hosts::UserCallbackClient,
    result_pointer: u64,
    result_length: u64,
) -> bool {
    if result_length == 0 {
        return true;
    }
    let frame = (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_USER_CALLBACK)
        as *mut nt_user_callback::CallbackFrame;
    let output = core::slice::from_raw_parts_mut(
        core::ptr::addr_of_mut!((*frame).payload) as *mut u8,
        result_length as usize,
    );
    let Some(process) = callback_process_identity(client) else {
        return false;
    };
    crate::img_spawn::client_copyin_process_mapped_for(
        client.pi as u64,
        process,
        result_pointer,
        output,
        client.scratch_base,
    )
}

fn callback_process_identity(
    client: crate::spawn_hosts::UserCallbackClient,
) -> Option<nt_memory_manager::ProcessIdentity> {
    let pid = u32::try_from(client.pid).ok()?;
    let identity = nt_memory_manager::ProcessIdentity {
        pid,
        generation: nt_memory_manager::ProcessGeneration::Hosted(client.generation),
    };
    identity.is_valid().then_some(identity)
}

unsafe fn callback_payload_write_u64(
    frame: *mut nt_user_callback::CallbackFrame,
    offset: usize,
    value: u64,
) {
    for (index, byte) in value.to_le_bytes().iter().enumerate() {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*frame).payload[offset + index]),
            *byte,
        );
    }
}

unsafe fn publish_callback_reply(
    request: nt_user_callback::CallbackHeader,
    client: crate::spawn_hosts::UserCallbackClient,
    result_pointer: u64,
    result_length: u64,
    callback_status: u64,
) -> bool {
    if !copy_callback_result_to_shared(client, result_pointer, result_length) {
        return false;
    }
    let frame = (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_USER_CALLBACK)
        as *mut nt_user_callback::CallbackFrame;
    if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
        && request.payload_reference_offset != nt_user_callback::NO_PAYLOAD_REFERENCE
    {
        callback_payload_write_u64(frame, WINDOWPROC_LPARAM_OFFSET as usize, 0);
    }
    let mut reply = request;
    reply.state = nt_user_callback::CallbackState::Reply as u32;
    reply.output_length = result_length as u32;
    reply.status = callback_status as i32;
    core::ptr::write_volatile(core::ptr::addr_of_mut!((*frame).header), reply);
    let reply = core::ptr::read_volatile(core::ptr::addr_of!((*frame).header));
    nt_user_callback::validate_reply(&request, &reply).is_ok()
}

fn user_callback_validation_error_name(error: nt_user_callback::ValidationError) -> &'static [u8] {
    match error {
        nt_user_callback::ValidationError::Magic => b"magic",
        nt_user_callback::ValidationError::Version => b"version",
        nt_user_callback::ValidationError::Kind => b"kind",
        nt_user_callback::ValidationError::State => b"state",
        nt_user_callback::ValidationError::Length => b"length",
        nt_user_callback::ValidationError::OutputLength => b"output-length",
        nt_user_callback::ValidationError::Sequence => b"sequence",
        nt_user_callback::ValidationError::Correlation => b"correlation",
    }
}

unsafe fn trace_invalid_user_callback_request(
    request: &nt_user_callback::CallbackHeader,
    error: nt_user_callback::ValidationError,
) {
    let n = USER_CALLBACK_INVALID_REQUEST_TRACES.fetch_add(1, Ordering::Relaxed);
    if n >= 16 {
        return;
    }
    print_str(b"[user-callback] invalid component request reason=");
    print_str(user_callback_validation_error_name(error));
    print_str(b" magic=0x");
    print_hex(request.magic);
    print_str(b" state=");
    print_u64(request.state as u64);
    print_str(b" api=");
    print_u64(request.api_index as u64);
    print_str(b" in=0x");
    print_hex(request.input_length);
    print_str(b" out-cap=0x");
    print_hex(request.output_capacity);
    print_str(b" out-len=0x");
    print_hex(request.output_length);
    print_str(b" status=0x");
    print_hex(request.status as u32);
    print_str(b" pi=");
    print_u64(request.client_pi as u64);
    print_str(b" tid=");
    print_u64(request.client_tid);
    print_str(b" badge=");
    print_u64(request.client_badge);
    print_str(b" cb=");
    print_u64(request.callback_id as u64);
    print_str(b" dispatch=");
    print_u64(request.dispatch_id);
    print_str(b" ref=0x");
    print_hex(request.payload_reference_offset);
    print_str(b"\n");
}

pub(crate) unsafe fn service_user_callback(
    lane: nt_component_suspension::LaneHandle,
) -> Option<UserCallbackDisposition> {
    const WPCA_MSG: usize = 0x18;
    const WPCA_RESULT: usize = 0x38;

    if core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH)).lane != lane {
        return None;
    }

    let frame = (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_USER_CALLBACK)
        as *mut nt_user_callback::CallbackFrame;
    let request = core::ptr::read_volatile(core::ptr::addr_of!((*frame).header));
    if let Err(error) = nt_user_callback::validate_request(&request) {
        trace_invalid_user_callback_request(&request, error);
        return None;
    }
    let Some(client) = user_callback_client_for_request(&request) else {
        let n = USER_CALLBACK_CLIENT_LOOKUP_FAILURES.fetch_add(1, Ordering::Relaxed);
        if n < 32 {
            print_str(b"[user-callback] unregistered component request pi=");
            print_u64(request.client_pi as u64);
            print_str(b" badge=");
            print_u64(request.client_badge);
            print_str(b" tid=");
            print_u64(request.client_tid);
            print_str(b" dispatch=");
            print_u64(request.dispatch_id);
            print_str(b"\n");
        }
        return None;
    };
    USER_CALLBACK_RENDEZVOUS.fetch_add(1, Ordering::Relaxed);

    let contract = nt_user_callback::UserCallbackContract::for_api(request.api_index);
    let contract_valid = contract.is_some_and(|contract| {
        let base_shape_valid = contract.accepts_request(
            request.input_length,
            request.output_capacity,
            request.payload_reference_offset,
        );
        if !base_shape_valid {
            return false;
        }
        if matches!(contract, nt_user_callback::UserCallbackContract::WindowProc) {
            let payload = core::slice::from_raw_parts(
                core::ptr::addr_of!((*frame).payload) as *const u8,
                request.input_length as usize,
            );
            nt_user_callback::windowproc_lparam_span(payload).is_ok_and(|span| {
                request.payload_reference_offset == span.as_ref().map_or(
                    nt_user_callback::NO_PAYLOAD_REFERENCE,
                    |span| span.start as u32,
                )
            })
        } else if matches!(contract, nt_user_callback::UserCallbackContract::Lpk) {
            contract.accepts_lpk_layout(
                request.input_length,
                callback_payload_u64(frame, 0),
                callback_payload_u32(frame, 0x2c),
            )
        } else {
            true
        }
    });

    let winlogon_api0_ordinal = if request.api_index == 0 && callback_client_is_winlogon(client) {
        USER_CALLBACK_WINLOGON_API0.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        0
    };
    let window_message =
        if request.api_index == 0 && request.input_length as usize >= WPCA_RESULT + 8 {
            callback_payload_u32(frame, WPCA_MSG)
        } else {
            u32::MAX
        };
    let callback_trace = matches!(
        window_message,
        0x0001 | 0x0002 | 0x0010 | 0x0081 | 0x0082 | 0x0110 | 0x0111
    ) || trace_ordinal_sample(u64::from(request.callback_id), 128);
    let window_hwnd = if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
        && request.input_length as usize >= 0x40
    {
        callback_payload_u64(frame, 0x10)
    } else {
        0
    };
    let window_owner_pi = if window_hwnd != 0 {
        win32k_subsystem::win32k_window_owner_pi(window_hwnd)
    } else {
        None
    };
    let owner_mismatch = window_owner_pi.is_some_and(|owner| owner != client.pi);
    if owner_mismatch {
        let n = USER_CALLBACK_OWNER_MISMATCHES.fetch_add(1, Ordering::Relaxed);
        if n < 32 {
            print_str(b"[user-callback] api0 owner mismatch hwnd=0x");
            print_hex((window_hwnd >> 32) as u32);
            print_hex(window_hwnd as u32);
            print_str(b" current-pi=");
            print_u64(client.pi as u64);
            print_str(b" owner-pi=");
            print_u64(window_owner_pi.unwrap_or(u32::MAX) as u64);
            print_str(b" msg=0x");
            print_hex(window_message);
            let dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
            print_str(b" active-dispatch/lane/ssn=");
            print_u64(dispatch.dispatch_id);
            print_str(b"/");
            print_u64(dispatch.lane.index as u64);
            print_str(b"/");
            print_hex_u64(dispatch.ssn);
            print_str(b" callback-lane=");
            print_u64(lane.index as u64);
            print_str(b" -> fail closed\n");
        }
    }
    remember_explorer_atl_pthis(client, &request, frame, window_message, window_hwnd);
    let sas_session_before = core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_SESSION) as *const u64,
    );
    let mut suspend_component = false;
    // A client whose callback thread has DIED can never reach `NtCallbackReturn`, so redirecting it
    // would park win32k forever. Fail such callbacks closed — this is what lets the dead-client
    // unwind (`unwind_dead_client_user_callbacks`) always converge: win32k may legitimately issue
    // further callbacks (cleanup/`WM_DESTROY`-ish paths) as it unwinds, and each one now returns an
    // error immediately instead of suspending the component again.
    let client_dead = user_callback_client_dead(client.pi);
    if client_callback_supported_for_api(client, request.api_index)
        && client.tcb > 1
        && contract_valid
        && !client_dead
        && !owner_mismatch
        && (request.api_index != nt_user_callback::USER32_CALLBACK_CLIENTTHREADSTARTUP
            || crate::service_sec_image::prepare_callback_gdi_projection(client))
    {
        let callback_table = if client.peb_mirror == 0 {
            0
        } else {
            core::ptr::read_volatile((client.peb_mirror + 0x58) as *const u64)
        };
        let dispatcher_rva =
            crate::img_spawn::OUR_KI_USER_CALLBACK_DISPATCHER_RVA.load(Ordering::Relaxed);
        let dispatcher = if dispatcher_rva == 0 {
            0
        } else {
            crate::NTDLL_BASE + dispatcher_rva
        };
        let valid = callback_table != 0 && callback_table & 7 == 0;
        if winlogon_api0_ordinal == 1 {
            USER_CALLBACK_TABLE_VALID.fetch_add(valid as u64, Ordering::Relaxed);
            print_str(b"[user-callback] first winlogon api=0 pi=2 badge=");
            print_u64(client.badge);
            print_str(b" tid=");
            print_u64(client.tid);
            print_str(b" PEB+0x58 table=0x");
            print_hex((callback_table >> 32) as u32);
            print_hex(callback_table as u32);
            print_str(if valid {
                b" (nonzero, aligned)"
            } else {
                b" (INVALID)"
            });
            print_str(b" Rust-ntdll!KiUserCallbackDispatcher=0x");
            print_hex((dispatcher >> 32) as u32);
            print_hex(dispatcher as u32);
            print_str(b" RVA=0x");
            print_hex(dispatcher_rva as u32);
            print_str(b"\n");
        }
        let first_sas_create = request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
            && window_message == 0x0001
            && sas_session_before == 0
            && request.payload_reference_offset == WINDOWPROC_PAYLOAD_OFFSET
            && request.input_length >= 0x40 + 0x50;
        let requires_window_binding = contract.unwrap().requires_window_binding();
        let callback_teb_alias = client_callback_teb_alias(client);
        if (!requires_window_binding || callback_teb_alias.is_some())
            && valid
            && dispatcher != 0
            && begin_controlled_continuation(request, client)
        {
            if !remember_active_dispatch(&request)
                || !remember_active_dispatch_arg_snapshot(&request)
            {
                abort_controlled_user_callbacks();
                return None;
            }
            // win32k's IntSetTebWndCallback executes in the isolated driver component. Bridge its
            // per-callback HWND/PWND cache into the client TEB that user32 actually reads, preserving
            // the same nested save/restore semantics as the native kernel path.
            if requires_window_binding
                && !bind_client_callback_window(
                    request,
                    callback_teb_alias.unwrap(),
                    window_hwnd,
                    window_message,
                )
            {
                // The dispatch context travels with the frame `abort_…` is about to discard.
                abort_controlled_user_callbacks();
                return None;
            }
            USER_CALLBACK_DISPATCHER.store(dispatcher, Ordering::Relaxed);
            if matches!(
                request.api_index,
                nt_user_callback::USER32_CALLBACK_LOADDEFAULTCURSORS
                    | nt_user_callback::USER32_CALLBACK_SETWNDICONS
                    | nt_user_callback::USER32_CALLBACK_SETOBM
                    | nt_user_callback::USER32_CALLBACK_LPK
            ) {
                USER_CALLBACK_REAL_RESOURCE_STARTED.store(1, Ordering::Relaxed);
            }
            if first_sas_create {
                let sas_hwnd = callback_payload_u64(frame, 0x10);
                let sas_session = callback_payload_u64(frame, WINDOWPROC_PAYLOAD_OFFSET as usize);
                if sas_hwnd != 0 && sas_session != 0 {
                    let sas_pwnd = crate::winlogon_pwnd_for_hwnd(sas_hwnd);
                    if sas_pwnd != 0 {
                        core::ptr::write_volatile(
                            (sas_pwnd + WND_DWUSERDATA_OFFSET) as *mut u64,
                            sas_session,
                        );
                    }
                    core::ptr::write_volatile(
                        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_HWND)
                            as *mut u64,
                        sas_hwnd,
                    );
                    core::ptr::write_volatile(
                        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_SESSION)
                            as *mut u64,
                        sas_session,
                    );
                    print_str(b"[user-callback] latched real SAS WM_CREATE hwnd=0x");
                    print_hex(sas_hwnd as u32);
                    print_str(b" session=0x");
                    print_hex((sas_session >> 32) as u32);
                    print_hex(sas_session as u32);
                    print_str(b" pwnd=0x");
                    print_hex((sas_pwnd >> 32) as u32);
                    print_hex(sas_pwnd as u32);
                    print_str(b" dwUserData=");
                    print_u64((sas_pwnd != 0) as u64);
                    print_str(b"\n");
                }
                core::ptr::write(
                    core::ptr::addr_of_mut!(USER_CALLBACK_SAS_SEQUENCE),
                    nt_user_callback::SasWmCreateNestedSequence::new(),
                );
                USER_CALLBACK_SAS_SEQUENCE_CALLBACK_ID
                    .store(request.callback_id as u64, Ordering::Relaxed);
                USER_CALLBACK_SAS_SEQUENCE_ACTIVE.store(request.dispatch_id, Ordering::Relaxed);
            }
            suspend_component = true;
            if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
                && window_message == 0x0001
                && USER_CALLBACK_WM_CREATE_GATE_TRACES.fetch_add(1, Ordering::Relaxed) < 16
            {
                print_str(b"[user-callback] selected WM_CREATE dispatch/callback=");
                print_u64(request.dispatch_id);
                print_str(b"/");
                print_u64(request.callback_id as u64);
                print_str(b" hwnd=0x");
                print_hex_u64(window_hwnd);
                print_str(b" len/ref/session=");
                print_u64(request.input_length as u64);
                print_str(b"/");
                print_u64(request.payload_reference_offset as u64);
                print_str(b"/");
                print_hex_u64(sas_session_before);
                print_str(b" gates=session-zero/ref/length/first=");
                print_u64((sas_session_before == 0) as u64);
                print_str(b"/");
                print_u64((request.payload_reference_offset == WINDOWPROC_PAYLOAD_OFFSET) as u64);
                print_str(b"/");
                print_u64((request.input_length >= 0x40 + 0x50) as u64);
                print_str(b"/");
                print_u64(first_sas_create as u64);
                print_str(b"\n");
            }
            // A class read does not identify the GUI recipient. Observe only callbacks selected
            // after the exact registered client and window binding gates, without altering input.
            if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
                && matches!(window_message, 0x0021 | 0x0201 | 0x0202 | 0x00a1 | 0x00a2)
                && USER_CALLBACK_MOUSE_ROUTE_SELECTED_TRACES.fetch_add(1, Ordering::Relaxed) < 64
            {
                print_str(b"[user-callback-mouse-route] phase=selected dispatch/callback/pi/pid/pgen/tid/badge/hwnd/owner-known/owner-pi/msg/wparam/lparam=");
                print_u64(request.dispatch_id);
                print_str(b"/"); print_u64(request.callback_id as u64);
                print_str(b"/"); print_u64(client.pi as u64);
                print_str(b"/"); print_u64(client.pid);
                print_str(b"/"); print_u64(client.generation);
                print_str(b"/"); print_u64(client.tid);
                print_str(b"/"); print_hex_u64(client.badge);
                print_str(b"/"); print_hex_u64(window_hwnd);
                print_str(b"/"); print_u64(u64::from(window_owner_pi.is_some()));
                print_str(b"/"); print_u64(window_owner_pi.unwrap_or(0) as u64);
                print_str(b"/"); print_hex(window_message);
                print_str(b"/"); print_hex_u64(callback_payload_u64(frame, 0x20));
                print_str(b"/"); print_hex_u64(callback_payload_u64(frame, 0x28));
                print_str(b"\n");
            }
            if callback_trace {
                if crate::steady_trace::admit(crate::steady_trace::Stream::UserCallback, &[
                    b"selected", &request.api_index.to_le_bytes(), &window_message.to_le_bytes(),
                ]) {
                    print_str(b"[user-callback] selected real callback api=");
                    print_u64(request.api_index as u64);
                    if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC {
                        print_str(b" msg=0x");
                        print_hex(window_message);
                    }
                    print_str(b" depth=");
                    print_u64((&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).len() as u64);
                    print_str(b"\n");
                }
            }
            if callback_client_is_explorer(client)
                && request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
            {
                USER_CALLBACK_EXPLORER_API0_REDIRECTS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    if suspend_component {
        // #419: the dispatch yields its page here, at the callback rendezvous. The exact page
        // is parked before the root lifts the client context out of it below.
        park_callback_suspended_page(
            core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH)),
            win32k_client_context_from_callback_client(client),
        );
        capture_suspended_published_win32k_context(client);
        if callback_trace {
            if crate::steady_trace::admit(crate::steady_trace::Stream::UserCallback, &[b"parked"]) {
                print_str(
                    b"[user-callback] B component continuation parked in callback receive loop\n",
                );
            }
        }
        Some(UserCallbackDisposition::SuspendComponent)
    } else {
        const STATUS_UNSUCCESSFUL: i32 = 0xc000_0001u32 as i32;
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xc000_0004u32 as i32;
        const STATUS_NOT_SUPPORTED: i32 = 0xc000_00bbu32 as i32;
        const STATUS_THREAD_IS_TERMINATING: i32 = 0xc000_004bu32 as i32;
        let status = if client_dead {
            STATUS_THREAD_IS_TERMINATING
        } else if owner_mismatch {
            STATUS_UNSUCCESSFUL
        } else if contract.is_none()
            || !client_callback_supported_for_api(client, request.api_index)
        {
            STATUS_NOT_SUPPORTED
        } else if !contract_valid {
            STATUS_INFO_LENGTH_MISMATCH
        } else {
            STATUS_UNSUCCESSFUL
        };
        print_str(b"[user-callback] callback not redirected api=");
        print_u64(request.api_index as u64);
        print_str(b" status=0x");
        print_hex(status as u32);
        print_str(b"\n");
        if callback_client_is_explorer(client) && !client_dead {
            USER_CALLBACK_EXPLORER_FAILURES.fetch_add(1, Ordering::Relaxed);
        } else if callback_client_is_explorer(client) {
            USER_CALLBACK_EXPLORER_DEAD_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        write_callback_failure_reply(request, status);
        Some(UserCallbackDisposition::ReplyImmediately)
    }
}

pub(crate) unsafe fn tcb_write_regs20(tcb: u64, registers: &[u64; 20], resume: bool) -> u64 {
    if resume && !crate::spawn_hosts::shared_ingress::owner::runtime::hosted_can_resume(tcb) {
        return u64::MAX;
    }
    for (index, register) in registers.iter().enumerate().skip(2) {
        set_reply_mr(index + 2, *register);
    }
    let reply_info: u64;
    core::arch::asm!(
        "syscall",
        inout("rdx") SYS_CALL as u64 => _,
        inout("rdi") tcb => _,
        inout("rsi") (LBL_TCB_WRITE_REGISTERS << 12) | 22 => reply_info,
        inout("r10") resume as u64 => _,
        inout("r8") 20u64 => _,
        inout("r9") registers[0] => _,
        inout("r15") registers[1] => _,
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    reply_info >> 12
}

pub(crate) unsafe fn complete_staged_user_callback_context(
    context: StagedUserCallbackContext,
    result: u64,
) -> bool {
    let mut registers = [0; 20];
    registers[nt_user_callback::USER_CONTEXT_RAX] = result;
    let update = nt_thread_start::amd64_context::LegacyContextRestore {
        registers,
        register_mask: 1 << nt_user_callback::USER_CONTEXT_RAX,
        floating_point: None,
        debug: None,
    };
    // The parent is already canonical. Neither its controls nor other registers are recaptured
    // or replayed; the private operation preserves every unselected group atomically.
    crate::thread_context::write(context.client_tcb, &update, false).is_ok()
}

/// Consume the exact bound Call without the ordinary IPC return-register fanout. The staged
/// parent (or chained dispatcher) remains canonical; no saved register image is replayed here.
pub(crate) unsafe fn restart_staged_user_callback_context(
    context: StagedUserCallbackContext,
    reply: u64,
) -> bool {
    let update = nt_thread_start::amd64_context::LegacyContextRestore {
        registers: [0; 20],
        register_mask: 0,
        floating_point: None,
        debug: None,
    };
    let restart = crate::spawn_hosts::shared_ingress::owner::runtime::restart_hosted(
        reply, context.client_tcb, &update,
    );
    matches!(restart, Ok(Ok(())))
}

pub(crate) unsafe fn tcb_unset_breakpoint(tcb: u64, bp_num: u64) -> u64 {
    let reply_info: u64;
    core::arch::asm!(
        "syscall",
        inout("rdx") SYS_CALL as u64 => _,
        inout("rdi") tcb => _,
        inout("rsi") (LBL_TCB_UNSET_BREAKPOINT << 12) | 1 => reply_info,
        inout("r10") bp_num => _,
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("r8") _,
        lateout("r9") _,
        lateout("r15") _,
        lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    reply_info >> 12
}

/// Repoint a thread blocked on a fault without resuming it. The subsequent fault reply remains the
/// authority that clears `pending_fault` and makes the thread runnable.
pub(crate) unsafe fn rewind_fault_ip(tcb: u64, rip: u64) -> bool {
    let mut registers = [0u64; 20];
    tcb_read_regs20(tcb, &mut registers);
    registers[nt_user_callback::USER_CONTEXT_RIP] = rip;
    tcb_write_regs20(tcb, &registers, false) == 0
}

fn callback_context_tcb(client: Win32kClientContext) -> Option<u64> {
    (client.tcb > 1).then_some(client.tcb)
}

fn callback_resume_ip_executable(client: Win32kClientContext, ip: u64) -> bool {
    if ip == 0 {
        return false;
    }
    let Some(info) =
        (unsafe { crate::process_committed_mapping_basic_information(client.pi as u64, ip) })
    else {
        return false;
    };
    let access = nt_address_space::FaultAccess::Execute;
    match info.type_ {
        nt_address_space::MEM_IMAGE => {
            nt_address_space::image_view_fault_access_status(info.protect, access).is_ok()
        }
        nt_address_space::MEM_MAPPED | nt_address_space::MEM_PRIVATE => {
            nt_address_space::mapped_view_fault_access_status(info.protect, access).is_ok()
        }
        _ => false,
    }
}

unsafe fn validate_callback_resume_ip(
    client: Win32kClientContext,
    saved: &[u64; 20],
    phase: &[u8],
) -> Option<u64> {
    let resolved = nt_user_callback::canonical_callback_resume_ip(saved, |ip| {
        callback_resume_ip_executable(client, ip)
    });
    match resolved {
        Some(ip) => Some(ip),
        None => {
            let n = USER_CALLBACK_RESUME_IP_REJECTS.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                print_str(b"[user-callback] rejected ");
                print_str(phase);
                print_str(b" canonical resume-ip=0x");
                print_crash_hex64(saved[nt_user_callback::USER_CONTEXT_RIP]);
                print_str(b"\n");
            }
            None
        }
    }
}

pub(crate) unsafe fn validate_active_callback_syscall_resume(
    client: Win32kClientContext,
) -> bool {
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    if active.top_for(&identity).is_none() {
        return true;
    }
    let Some(tcb) = callback_context_tcb(client) else {
        return false;
    };
    let Ok(saved) = crate::thread_context::LegacyThreadContext::read(tcb) else {
        return false;
    };
    validate_callback_resume_ip(client, &saved.registers, b"nested-syscall").is_some()
}

/// Immutable identity copied while the provider still owns the execution token. This describes
/// one retained transfer; the terminal coordinator, not this copy, owns permission to enter it.
#[derive(Clone, Copy)]
pub(crate) struct CallbackTransferBinding {
    request: nt_user_callback::CallbackHeader,
    external_token: u64,
    client: Win32kClientContext,
    lane: nt_component_suspension::LaneHandle,
    dispatcher: u64,
}

impl CallbackTransferBinding {
    pub(crate) const fn request(self) -> nt_user_callback::CallbackHeader {
        self.request
    }

    pub(crate) const fn external_token(self) -> u64 {
        self.external_token
    }

    pub(crate) const fn client(self) -> Win32kClientContext {
        self.client
    }
}

pub(crate) unsafe fn validate_callback_transfer_binding(
    binding: CallbackTransferBinding,
) -> Result<(), u32> {
    const INVALID: u32 = 0xC000_000D;
    let client = binding.client;
    if !win32k_client_context_is_admitted(client) || client.tcb <= 1 {
        return Err(INVALID);
    }
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let correlation = nt_user_callback::CallbackCorrelation::from_request(&binding.request);
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    let frame = active.top_for(&identity).ok_or(INVALID)?;
    if frame.is_redirected()
        || *frame.request() != binding.request
        || frame.external_token() != binding.external_token
        || binding.external_token == 0
        || frame.dispatch_context().lane != binding.lane
        || frame.dispatch_context().dispatch_id != binding.request.dispatch_id
        || frame.client_tcb() != client.tcb
        || frame.client_pid() != client.pid
        || frame.client_teb() != client.teb
        || frame.client_eprocess() != client.eprocess
        || frame.client_ethread() != client.ethread
        || frame.client_scratch_base() != client.scratch_base
        || active.is_lane_top(correlation) != Ok(true)
    {
        return Err(INVALID);
    }
    Ok(())
}

/// Capture the pending callback by exact client and physical lane before shared request memory can
/// be reused. The caller reserved `input` before resuming the provider; this operation allocates
/// nothing and performs no IPC.
pub(crate) unsafe fn capture_callback_transfer(
    client: Win32kClientContext,
    lane: nt_component_suspension::LaneHandle,
    dispatch_id: u64,
    input: &mut [u8],
) -> Result<CallbackTransferBinding, u32> {
    const INVALID: u32 = 0xC000_000D;
    if !lane.is_valid() || dispatch_id == 0 {
        return Err(INVALID);
    }
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let (request, external_token) = {
        let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
        let frame = active.top_for(&identity).ok_or(INVALID)?;
        (*frame.request(), frame.external_token())
    };
    nt_user_callback::validate_request(&request).map_err(|_| INVALID)?;
    if request.dispatch_id != dispatch_id || request.callback_id == 0 {
        return Err(INVALID);
    }
    let dispatcher = USER_CALLBACK_DISPATCHER.load(Ordering::Relaxed);
    if dispatcher == 0 {
        return Err(INVALID);
    }
    let binding = CallbackTransferBinding { request, external_token, client, lane, dispatcher };
    validate_callback_transfer_binding(binding)?;
    let shared = (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_USER_CALLBACK)
        as *const nt_user_callback::CallbackFrame;
    if core::ptr::read_volatile(core::ptr::addr_of!((*shared).header)) != request {
        return Err(INVALID);
    }
    let length = request.input_length as usize;
    if length > input.len() || length > nt_user_callback::CALLBACK_PAYLOAD_MAX {
        return Err(INVALID);
    }
    for (index, byte) in input[..length].iter_mut().enumerate() {
        *byte = core::ptr::read_volatile(core::ptr::addr_of!((*shared).payload[index]));
    }
    Ok(binding)
}

pub(crate) unsafe fn validate_callback_transfer_parent(
    binding: CallbackTransferBinding,
    parent: &[u64; 20],
) -> Result<u64, u32> {
    const INVALID: u32 = 0xC000_000D;
    validate_callback_transfer_binding(binding)?;
    validate_callback_resume_ip(binding.client, parent, b"retained-transfer").ok_or(INVALID)?;
    let dispatcher = binding.dispatcher;
    if dispatcher == 0 || !callback_resume_ip_executable(binding.client, dispatcher) {
        return Err(INVALID);
    }
    Ok(dispatcher)
}

/// Publish only after the separate private context installation has acknowledged success. No
/// active-stack borrow is retained across installation, and a rejection never cancels the frame.
pub(crate) unsafe fn publish_callback_transfer(
    binding: CallbackTransferBinding,
    parent: [u64; 20],
) -> Result<(), u32> {
    validate_callback_transfer_binding(binding)?;
    let correlation = nt_user_callback::CallbackCorrelation::from_request(&binding.request);
    (&mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE))
        .record_redirect(correlation, parent)
        .map_err(|_| 0xC000_000Du32)?;
    USER_CALLBACK_REAL_REDIRECTS.fetch_add(1, Ordering::Relaxed);
    if crate::steady_trace::admit(crate::steady_trace::Stream::UserCallback, &[b"published", &binding.request.api_index.to_le_bytes()]) {
        print_str(b"[user-callback] retained client redirect published api=");
        print_u64(binding.request.api_index as u64);
        print_str(b" callback=");
        print_u64(binding.request.callback_id as u64);
        print_str(b"\n");
    }
    Ok(())
}

pub(crate) unsafe fn begin_controlled_user_callback_redirect(
    client: Win32kClientContext,
) -> bool {
    let Some(tcb) = callback_context_tcb(client) else {
        return false;
    };
    let Ok(saved) = crate::thread_context::LegacyThreadContext::read(tcb) else {
        return false;
    };
    redirect_pending_user_callback(client, &saved.registers, b"root-redirect")
}

unsafe fn redirect_pending_user_callback(
    client: Win32kClientContext,
    saved: &[u64; 20],
    phase: &[u8],
) -> bool {
    let Some(resume_ip) = validate_callback_resume_ip(client, saved, phase) else {
        return false;
    };
    let saved_rsp = saved[nt_user_callback::USER_CONTEXT_RSP];
    let saved_flags = saved[nt_user_callback::USER_CONTEXT_RFLAGS];
    let identity = nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge);
    let active = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE);
    // The frame to redirect is the innermost one of THIS client thread — another thread's frame may
    // sit above it in the interleaved stack.
    let Some(active_frame) = active.top_for(&identity).copied() else {
        return false;
    };
    let request = *active_frame.request();
    if active_frame.is_redirected() {
        return false;
    }
    let Some(tcb) = callback_context_tcb(client) else {
        return false;
    };
    let dispatcher = USER_CALLBACK_DISPATCHER.load(Ordering::Relaxed);
    if dispatcher == 0 {
        return false;
    }

    let Ok(layout) = nt_user_callback::UserCallbackStackLayout::below(
        saved_rsp,
        request.input_length as usize,
    ) else {
        return false;
    };
    if request.input_length != 0 {
        let shared = (win32k_subsystem::WIN32K_SHARED_VADDR
            + win32k_subsystem::SH_USER_CALLBACK
            + core::mem::size_of::<nt_user_callback::CallbackHeader>() as u64)
            as *const u8;
        let input = core::slice::from_raw_parts(shared, request.input_length as usize);
        if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC {
            let Ok(span) = nt_user_callback::windowproc_lparam_span(input) else {
                return false;
            };
            if request.payload_reference_offset != span.as_ref().map_or(
                nt_user_callback::NO_PAYLOAD_REFERENCE,
                |span| span.start as u32,
            ) {
                return false;
            }
        }
        if !crate::img_spawn::client_write_mapped(
            client.pi as u64,
            layout.input_pointer,
            input,
            client.scratch_base,
        ) {
            return false;
        }
    }
    if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
        && request.payload_reference_offset != nt_user_callback::NO_PAYLOAD_REFERENCE
    {
        let Ok(reference) = nt_user_callback::client_payload_reference(
            layout.input_pointer,
            request.input_length as usize,
            request.payload_reference_offset,
        ) else {
            return false;
        };
        if !crate::img_spawn::client_write_mapped(
            client.pi as u64,
            layout.input_pointer + WINDOWPROC_LPARAM_OFFSET,
            &reference.to_le_bytes(),
            client.scratch_base,
        ) {
            return false;
        }
    }
    let frame = nt_user_callback::UserCalloutFrame::callback(
        layout.input_pointer,
        request.input_length,
        request.api_index,
        resume_ip,
        saved_rsp,
        saved_flags as u32,
    );
    let frame_bytes = core::slice::from_raw_parts(
        core::ptr::addr_of!(frame) as *const u8,
        core::mem::size_of::<nt_user_callback::UserCalloutFrame>(),
    );
    if !crate::img_spawn::client_write_mapped(
        client.pi as u64,
        layout.frame_pointer,
        frame_bytes,
        client.scratch_base,
    ) {
        return false;
    }

    let redirected = nt_user_callback::callback_redirect_context(
        saved,
        dispatcher,
        layout.frame_pointer,
    );
    trace_user_callback_context(
        phase,
        client,
        request.api_index,
        saved,
        saved,
        &redirected,
        resume_ip,
        saved_rsp,
    );
    let update = nt_thread_start::amd64_context::LegacyContextRestore {
        registers: redirected,
        register_mask: sel4_rt::legacy_context::REGISTER_MASK,
        floating_point: None,
        debug: None,
    };
    if let Err(error) = crate::thread_context::write(tcb, &update, false) {
        print_str(b"[user-callback] client redirect TCB_WriteRegisters failed error=");
        print_u64(error);
        print_str(b"\n");
        return false;
    }
    if active
        .record_redirect(
            nt_user_callback::CallbackCorrelation::from_request(&request),
            *saved,
        )
        .is_err()
    {
        return false;
    }
    USER_CALLBACK_REAL_REDIRECTS.fetch_add(1, Ordering::Relaxed);
    if crate::steady_trace::admit(crate::steady_trace::Stream::UserCallback, &[b"redirect", &request.api_index.to_le_bytes()]) {
        print_str(b"[user-callback] A client redirected to real apfnDispatch[");
        print_u64(request.api_index as u64);
        print_str(b"] payload=0x");
        print_hex(request.input_length);
        print_str(b" bytes\n");
    }
    true
}

/// ★ RISK R2 (`docs/transport-migration.md`) — a WALLED win32k is DEAD, and the transport now says
/// so. On a wall the component is left blocked in a fault `Call` with `R_win32k` STILL BOUND to it;
/// a later `reply_on(R, request)` would be delivered as a FAULT reply (`apply_fault_reply` returns
/// `restart = true` unconditionally for VMFault/CapFault), resuming win32k at the faulting
/// instruction carrying a request it never asked for. The pump has already requested terminal
/// `TCBSuspend`, which cancels the exact fault IPC/Reply binding on success; this
/// is the win32k analogue of `dispatch_irp`'s `register_instance_ready(inst, false)` — retire the
/// component so no later request can resume it. Higher-level callback/transport owners stay retained
/// for retirement independently of the canceled kernel Reply binding. Zero walls occur on a green boot, so
/// this is defensive; if it ever fires, the boot says so loudly and every later win32k call fails
/// cleanly instead of corrupting.
pub(crate) static WIN32K_RETIRED: AtomicU64 = AtomicU64::new(0);

/// Terminal system failure cannot resume other lanes in the same damaged provider VSpace.
/// Keep every reply/callback owner retained; no release or foreign callback is safe here.
pub(crate) unsafe fn retire_bugchecked_vspace(vspace: u64, reporting_tcb: u64) {
    if vspace == 0
        || (vspace != crate::WIN32K_HOST_PML4.load(Ordering::Acquire)
            && reporting_tcb != crate::WIN32K_TCB.load(Ordering::Acquire))
    {
        return;
    }
    crate::provider_park::tear_down_vspace(vspace);
    WIN32K_RETIRED.store(1, Ordering::Release);
    let mut index = 0;
    loop {
        let physical = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES))
            .as_ref()
            .and_then(|lanes| lanes.get(index))
            .map(|lane| (lane.tcb, lane.route));
        let Some((tcb, route)) = physical else {
            break;
        };
        index += 1;
        if tcb == reporting_tcb {
            continue;
        }
        // Shared retirement records the stop attempt before invoking the kernel. An uncertain
        // stop must retain its aliases and must not become a second raw Suspend invocation.
        let error = match route {
            Some(route) => crate::spawn_hosts::shared_ingress::owner::runtime::quarantine(route)
                .map(|()| 0).unwrap_or(u64::MAX),
            None => crate::tcb_suspend_r(tcb),
        };
        print_str(b"[provider-bugcheck] sibling-tcb=0x");
        crate::print_hex_u64(tcb);
        print_str(b" suspend=");
        print_u64(error);
        print_str(b"\n");
    }
}

unsafe fn retire_win32k_on_wall(pr: &crate::spawn_hosts::PumpResult) {
    if pr.completed || pr.callback_suspended || pr.provider_wait_suspended() || pr.lpc_wait_suspended
        || pr.receive_yield().is_some()
        || pr.service_wait_yield.is_some()
        || pr.maintenance_yield.is_some() || pr.nested_restore_yield.is_some()
        || pr.nested_restore_quarantined.is_some()
        || pr.gui_copyout_pending.is_some() || pr.gui_copyout_reply.is_some()
    {
        return;
    }
    if WIN32K_RETIRED.swap(1, Ordering::Relaxed) == 0 {
        print_str(b"[w32disp] win32k WALLED (label=");
        print_u64(pr.wall_label);
        print_str(b") -> component RETIRED; terminal cancellation requested, transport owners retained\n");
    }
}

fn callback_client_from_frame(
    request: nt_user_callback::CallbackHeader,
    frame: nt_user_callback::ActiveCallbackFrame,
) -> Option<crate::spawn_hosts::UserCallbackClient> {
    let client = unsafe { user_callback_client_for_request(&request) }?;
    if frame.request() != &request
        || frame.dispatch_context().dispatch_id != request.dispatch_id
        || client.pid != frame.client_pid()
        || client.tcb != frame.client_tcb()
        || client.teb != frame.client_teb()
        || client.eprocess != frame.client_eprocess()
        || client.ethread != frame.client_ethread()
        || client.role != callback_runtime_role_from_code(frame.client_runtime_role())
        || client.process_role != callback_process_role_from_code(frame.client_process_role())
        || client.top_badge != frame.client_top_badge()
        || client.peb_mirror != frame.client_peb_mirror()
        || client.scratch_base != frame.client_scratch_base()
        || client.token_authentication_id != frame.client_token_authentication_id()
        || client.token_user_sid.as_slice() != frame.client_token_user_sid()
        || client.token_user_sid_len != frame.client_token_user_sid_len()
    {
        return None;
    }
    if !unsafe {
        win32k_client_context_is_admitted(win32k_client_context_from_callback_client(client))
    } {
        return None;
    }
    Some(client)
}

/// Read the batch a returned callback left in its TEB before the provider consumes it.
/// The flush itself is the resumed continuation's work, on its own lane.
unsafe fn observe_returned_user_callback_gdi_batch(
    client: crate::spawn_hosts::UserCallbackClient, dispatch: u64,
) {
    let Some(teb_alias) = client_callback_teb_alias(client) else {
        return;
    };
    crate::observe_gdi_batch_before_dispatch(
        win32k_client_context_from_callback_client(client),
        None,
        teb_alias,
        dispatch,
        0,
        "callback-return",
    );
}

static CALLBACK_RETURN_SERVICE_WAIT_TRACES: AtomicU64 = AtomicU64::new(0);

/// Bounded evidence that a callback-return resume left its own service Call at the root.
unsafe fn trace_callback_return_service_wait(
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    yielded: ServiceWaitYield,
    completed_token: u64,
    enclosing_callback: bool,
) {
    let sample = CALLBACK_RETURN_SERVICE_WAIT_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 32 && !sample.is_power_of_two() { return; }
    print_str(b"[callback-return-service-wait] stage=yielded sample/dispatch/ssn/pi/tid/lane/service-token/completed-callback-token/enclosing-callback/depth=");
    for value in [sample, dispatch.dispatch_id, dispatch.ssn, client.pi as u64, client.tid,
        u64::from(dispatch.lane.index), yielded.token, completed_token,
        u64::from(enclosing_callback),
        (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).len() as u64] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}

/// The dispatch a confined pump is executing and how deep its client's callbacks are.
pub(crate) unsafe fn confined_pump_dispatch_trace() -> [u64; 3] {
    let dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    [dispatch.dispatch_id, dispatch.ssn,
        (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).len() as u64]
}

/// A refused resume stops its lane for good, so its pause must be visible (#1295).
#[cold]
#[inline(never)]
fn trace_callback_resume_refusal(
    lane: nt_component_suspension::LaneHandle,
    dispatch_id: u64,
    callback_token: u64,
    pause: nt_user_host::pump_pause::PumpPause,
) {
    print_str(b"[callback-resume-refused] lane/generation/dispatch/token/pause=");
    for value in [u64::from(lane.index), lane.generation, dispatch_id, callback_token,
        pause as u64] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}

unsafe fn resume_suspended_user_callback_component(
    request: nt_user_callback::CallbackHeader,
    client: crate::spawn_hosts::UserCallbackClient,
    callback_token: u64,
    origin: nt_user_host::component_pump::CallbackResumeOrigin,
    claim: CallbackResumeClaim,
) -> crate::spawn_hosts::PumpResult {
    if client.pi != request.client_pi
        || client.tid != request.client_tid
        || client.badge != request.client_badge
        || !win32k_client_context_is_admitted(win32k_client_context_from_callback_client(client))
    {
        return crate::spawn_hosts::PumpResult::refused(
            0xC000_000Du32 as i32, 0,
        );
    }
    let dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let lane = dispatch.lane;
    if dispatch.dispatch_id != request.dispatch_id || !lane.is_valid() || callback_token == 0 {
        return crate::spawn_hosts::PumpResult::refused(
            0xC000_000Du32 as i32, 0,
        );
    }
    let Some(mut channel) = win32k_lane_channel(
        lane,
        win32k_client_context_from_callback_client(client),
        crate::spawn_hosts::InitialAction::ReplyRequest,
        true,
        true,
        true,
    ) else {
        panic!("callback execution lane is absent from the physical catalog");
    };
    // A returned callback is an ordinary resumed provider: it keeps the yield authority of
    // its nesting, like a provider- or LPC-wait resume. An unwind is granted none.
    let yield_caps = nt_user_host::component_pump::callback_resume_yield_caps(
        origin, channel.logical_caller.is_some(),
    );
    channel.caps.hosted_receive_yield = yield_caps.hosted_receive;
    channel.caps.nested_service_wait_yield = yield_caps.nested_service_wait;
    if !crate::service_sec_image::component_external_resume_ready(lane, callback_token)
        || !select_win32k_client_window(win32k_client_context_from_callback_client(client))
    {
        return crate::spawn_hosts::PumpResult::refused(0xC000_000Du32 as i32, 0);
    }
    let sh = win32k_subsystem::WIN32K_SHARED_VADDR;
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_PROCESS_ID) as *mut u64,
        client.pid,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_CLIENT_PI) as *mut u64,
        client.pi as u64,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_CLIENT_TEB) as *mut u64,
        client.teb,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_THREAD_ID) as *mut u64,
        client.tid,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_EPROCESS) as *mut u64,
        client.eprocess,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_ETHREAD) as *mut u64,
        client.ethread,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_PROCESS_ROLE) as *mut u64,
        callback_process_role_code(client.process_role) as u64,
    );
    if !crate::service_sec_image::resume_external_component_execution_lane(lane, callback_token) {
        return crate::spawn_hosts::PumpResult::refused(
            0xC000_000Du32 as i32, 0,
        );
    }
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_CALLBACK_RETURNED) as *mut u64,
        nt_user_host::component_pump::callback_resume_flush_word(
            origin, request.dispatch_id, request.callback_id,
        ),
    );
    let mut pr = crate::spawn_hosts::component_pump_resume_user_callback(&channel);
    settle_pump_page(dispatch, win32k_client_context_from_callback_client(client), &pr,
        b"callback-resume");
    if pr.provider_wait_capture_refusal.is_some() {
        let _ = retain_callback_resume_refusal(claim, channel, pr);
        return pr;
    }
    pr.dispatch_return = capture_win32k_dispatch_return(
        pr.dispatch_return_receipt, request.dispatch_id, dispatch.ssn, pr.result, pr.completed,
    );
    retire_win32k_on_wall(&pr);
    use nt_user_host::pump_pause::PumpPause;
    let pause = pr.pause();
    // The native NtCallbackReturn continuation must be attached before this callback token is
    // removed. Its service-loop consumer performs one atomic token-to-wait transfer.
    let kept = nt_user_host::component_pump::callback_resume_keeps_pause(origin, pause);
    // These owners also keep the channel; a provider or LPC wait makes its own again.
    if kept && matches!(pause, PumpPause::Receive | PumpPause::ServiceWait
        | PumpPause::NestedRestore | PumpPause::NestedRestoreQuarantined)
    {
        assert!((*core::ptr::addr_of!(USER_CALLBACK_YIELDED_CHANNEL)).is_none());
        core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_YIELDED_CHANNEL), Some(channel));
    }
    let transition_ok = match pause {
        PumpPause::Callback => pending_callback_token_on_lane(
            win32k_client_context_from_callback_client(client), lane,
        ).is_some_and(|next_token| {
            crate::service_sec_image::replace_external_component_execution_lane(
                lane, callback_token, next_token,
            )
        }),
        PumpPause::Completed => finish_win32k_callback_return(lane, callback_token, pr.reply_cap),
        _ => kept,
    };
    if !transition_ok {
        trace_callback_resume_refusal(lane, request.dispatch_id, callback_token, pause);
        let _ = retain_callback_resume_refusal(claim, channel, pr);
        return pr;
    }
    pr
}

/// The argument bank is separate from the dispatch-owned shared page snapshot.
/// Restore only these bounded bytes after the exact page has been restored.
unsafe fn restore_wait_argument_snapshot(
    arg_snapshot: &[u8; COMPLETED_ARG_SNAPSHOT_BYTES],
    arg_snapshot_len: u32,
) -> bool {
    let arg_snapshot_len = arg_snapshot_len as usize;
    if arg_snapshot_len > arg_snapshot.len() {
        return false;
    }
    if arg_snapshot_len != 0 {
        core::ptr::copy_nonoverlapping(
            arg_snapshot.as_ptr(),
            win32k_subsystem::WIN32K_ARG_VADDR as *mut u8,
            arg_snapshot_len,
        );
    }
    true
}

#[inline(never)]
pub(crate) unsafe fn resume_suspended_provider_wait_component(
    handler: *mut ExecNtHandler,
    pending: PendingProviderWaitDispatch,
    wait_id: u64,
    status: i32,
) -> ProviderWaitResume {
    if !win32k_client_context_is_admitted(pending.client) {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    }
    let Some(request) = pending.request.validate().ok() else {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    };
    let Some(client) = request.owner.hosted_client() else {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    };
    if request.wait_id != wait_id
        || client.client_pi != pending.client.pi
        || client.client_generation != pending.client.generation
        || client.client_tid != pending.client.tid
        || client.client_badge != pending.client.badge
        || request.owner.dispatch_id != pending.dispatch.dispatch_id
    {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    }

    let Some(mut channel) = win32k_lane_channel(
        pending.dispatch.lane,
        pending.client,
        crate::spawn_hosts::InitialAction::ReplyRequest,
        true,
        true,
        true,
    ) else {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    };
    let yield_caps = nt_user_host::component_pump::resume_yield_caps(
        pending.nested_user_callback, channel.logical_caller.is_some(),
    );
    channel.caps.hosted_receive_yield = yield_caps.hosted_receive;
    channel.caps.nested_service_wait_yield = yield_caps.nested_service_wait;
    let Some(shared_resume) = pending.shared_resume else {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    };
    // The singleton page may now belong to a different dispatch. Restore the exact
    // retained header and payload before a resumed pump can yield another Receive.
    if !select_and_restore_shared_resume_snapshot(
        shared_resume, pending.dispatch, pending.client,
    ).1 {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    }
    if !restore_wait_argument_snapshot(&pending.arg_snapshot, pending.arg_snapshot_len) {
        return ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32).into();
    }
    use crate::spawn_hosts::shared_ingress::owner::runtime::nested;
    let source_ioctl = nested::park_resuming_source_ioctl(pending.dispatch, pending.client);
    if !matches!(source_ioctl, nested::SourceIoctlPark::NoChild) {
        // #419: no pump runs for this dispatch now, so no pump settlement parks the page it
        // just restored. Park it here, before a child (or this parent's own settled restore)
        // takes the page.
        park_deferred_source_ioctl_page(pending.dispatch, pending.client);
    }
    match source_ioctl {
        nested::SourceIoctlPark::NoChild => {}
        nested::SourceIoctlPark::RequeuedNoEffect => {
            return ProviderWaitPumpCompletion::NestedSourceDeferred.into();
        }
        nested::SourceIoctlPark::Parked(handle) => {
            if matches!(nested::redrive_selected_source_ioctl_terminal(&handle, handler), Ok(true)) {
                let mut handle = Some(handle);
                trace_source_ioctl_page(b"resume-parent-attempt", pending.dispatch,
                    pending.client, 0, 0, true, false, false);
                let restored = nested::restore_settled_source_ioctl_parent(&mut handle).is_ok();
                trace_source_ioctl_page(b"resume-parent-restore", pending.dispatch,
                    pending.client, 0, 0, true, false, restored);
            }
            return ProviderWaitPumpCompletion::NestedSourceDeferred.into();
        }
        nested::SourceIoctlPark::RefusedNoEffect(source) => {
            if let Err((_, source)) = nested::requeue_no_effect_source_ioctl(source) {
                nested::quarantine_refused_source_ioctl(source);
            }
            return ProviderWaitPumpCompletion::NestedSourceDeferred.into();
        }
        nested::SourceIoctlPark::Retained => {
            return ProviderWaitPumpCompletion::NestedSourceDeferred.into();
        }
    }
    let Some(page) = provider_wait_page_for_lane(pending.dispatch.lane) else {
        return ProviderWaitPumpCompletion::RetainedFailure(
            pending, 0xC000_000Du32 as i32,
        ).into();
    };
    core::ptr::write_volatile(
        core::ptr::addr_of_mut!((*page).result),
        nt_provider_wait::ProviderWaitResult::completed(wait_id, status),
    );

    let client = pending.client;
    let previous_dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        pending.dispatch,
    );
    let mut pump = crate::spawn_hosts::component_pump_resume_provider_wait(&channel);
    use nt_user_host::pump_pause::ResumePumpPause;
    let pause = pump.pause().resumed();
    // #671: a GUI copyout keeps its exact page until the GUI copyout owner has captured it,
    // as the initial dispatch does; the owner then parks the page. A nested frame keeps its
    // callback context through the owner's resumed origin.
    let gui_owned = pause == ResumePumpPause::GuiCopyoutPending;
    if !gui_owned {
        settle_pump_page(pending.dispatch, pending.client, &pump, b"provider-wait-resume");
    }
    if pause == ResumePumpPause::CaptureRefused {
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch,
        );
        return ProviderWaitPumpCompletion::CaptureRefused(pending, pump, channel).into();
    }
    if gui_owned {
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch,
        );
        return ProviderWaitResume::GuiCopyoutPending(pump, channel);
    }
    pump.dispatch_return = capture_win32k_dispatch_return(
        pump.dispatch_return_receipt, pending.dispatch.dispatch_id, pending.dispatch.ssn,
        pump.result, pump.completed,
    );
    if pump.nested_restore_yield.is_some()
        || pump.nested_restore_quarantined.is_some()
        || pump.nested_child_work.is_some()
    {
        print_str(b"[provider-wait-nested-handoff] dispatch/wait/status/completed/restore/quarantined/child=");
        for value in [pending.dispatch.dispatch_id, wait_id, pump.status as u32 as u64,
            u64::from(pump.completed), u64::from(pump.nested_restore_yield.is_some()),
            u64::from(pump.nested_restore_quarantined.is_some()),
            u64::from(pump.nested_child_work.is_some())] {
            print_str(b"/"); print_hex_u64(value);
        }
        print_str(b"\n");
    }
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        previous_dispatch,
    );
    retire_win32k_on_wall(&pump);
    if pending.nested_user_callback {
        trace_nested_callback_frontier(
            if pump.completed { b"resume-terminal".as_slice() } else { b"resume-park".as_slice() },
            pending.dispatch.dispatch_id, pending.dispatch.ssn, client, pump.completed,
            pump.callback_suspended, pump.provider_wait_suspended(), pump.lpc_wait_suspended,
        );
    }
    let trace_handoff = pending.nested_user_callback
        && NESTED_PROVIDER_RESUME_SHAPE_TRACES.fetch_add(1, Ordering::Relaxed) < 4096;
    if trace_handoff {
        print_str(b"[nested-provider-resume-shape] old-wait/dispatch/receive/service/provider-request/service-deferred/lpc/callback/complete/wall-label=");
        print_u64(wait_id); print_str(b"/");
        print_u64(pending.dispatch.dispatch_id); print_str(b"/");
        print_u64(pump.receive_yield().is_some() as u64); print_str(b"/");
        print_u64(pump.service_wait_yield.is_some() as u64); print_str(b"/");
        print_u64(pump.provider_wait_request().map_or(0, |request| request.header.wait_id)); print_str(b"/");
        print_u64((pump.provider_wait_suspended() && pump.provider_wait_request().is_none()) as u64);
        print_str(b"/"); print_u64(pump.lpc_wait_suspended as u64);
        print_str(b"/"); print_u64(pump.callback_suspended as u64);
        print_str(b"/"); print_u64(pump.completed as u64);
        print_str(b"/"); print_u64(pump.wall_label); print_str(b"\n");
    }

    let completion = match pause {
        ResumePumpPause::Receive => {
            let yielded = pump.receive_yield().expect("classified Receive");
            ProviderWaitPumpCompletion::ReceiveReparked(PendingReceiveDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, dispatch: pending.dispatch, client: pending.client,
                    shared_resume: yielded.shared_resume, callback_token: None,
                    arg_snapshot_len: pending.arg_snapshot_len, arg_snapshot: pending.arg_snapshot,
                },
            })
        }
        ResumePumpPause::ServiceWait => {
            let yielded = pump.service_wait_yield.expect("classified service wait");
            ProviderWaitPumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
                direct_page_restore: DirectSourcePageRestore::None,
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, dispatch: pending.dispatch, client: pending.client,
                    shared_resume: capture_shared_resume_snapshot(pending.dispatch, pending.client),
                    callback_token: None,
                    arg_snapshot_len: pending.arg_snapshot_len, arg_snapshot: pending.arg_snapshot,
                },
            })
        }
        // A deferred service without its labelled request has no exact owner to repark.
        ResumePumpPause::ServiceDeferred => {
            ProviderWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32)
        }
        ResumePumpPause::ProviderWait => {
            let request = pump.provider_wait_request().expect("classified provider wait");
            if trace_handoff {
                print_str(b"[nested-provider-snapshot] stage=begin old-wait/new-wait/dispatch=");
                print_u64(wait_id); print_str(b"/"); print_u64(request.header.wait_id);
                print_str(b"/"); print_u64(pending.dispatch.dispatch_id); print_str(b"\n");
            }
            let next = capture_provider_wait_repark(pending, request);
            if trace_handoff {
                print_str(b"[nested-provider-snapshot] stage=end old-wait/new-wait/dispatch/exact-page=");
                print_u64(wait_id); print_str(b"/"); print_u64(next.request.header.wait_id);
                print_str(b"/"); print_u64(next.dispatch.dispatch_id);
                print_str(b"/"); print_u64(next.shared_resume.is_some() as u64);
                print_str(b"\n");
            }
            ProviderWaitPumpCompletion::Reparked(next)
        }
        ResumePumpPause::LpcWait => capture_lpc_wait_repark(
            pending.dispatch,
            pending.client,
            pending.nested_user_callback,
            pending.arg_snapshot_len,
            pending.arg_snapshot,
        )
        .map(ProviderWaitPumpCompletion::LpcReparked)
        .unwrap_or(ProviderWaitPumpCompletion::Failed(0xC000_0001u32 as i32)),
        ResumePumpPause::Callback => ProviderWaitPumpCompletion::UserCallbackSuspended,
        ResumePumpPause::Completed => complete_resumed_dispatch(pending.dispatch, client,
            pending.nested_user_callback, pending.arg_snapshot_len, pending.arg_snapshot, pump),
        // The raw pump and its Reply go to the nested restore owner (#1243).
        retained @ (ResumePumpPause::NestedRestore
            | ResumePumpPause::NestedChildReady | ResumePumpPause::NestedChildQuarantined
            | ResumePumpPause::NestedRestoreQuarantined) => {
            return ProviderWaitResume::PauseRetained(retained, pump, channel);
        }
        // The pump hit a wall: whether its Reply was delivered is unknown, so the raw
        // pump and Reply stay retained for good. This is the wall's owner.
        // Returned above, before the dispatch return was captured.
        ResumePumpPause::CaptureRefused | ResumePumpPause::GuiCopyoutPending =>
            unreachable!("an early resumed pause reached the classified match"),
        wall @ ResumePumpPause::Wall => {
            return ProviderWaitResume::PauseRetained(wall, pump, channel);
        }
    };
    completion.into()
}

unsafe fn complete_resumed_dispatch(
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    nested_user_callback: bool,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
    pump: crate::spawn_hosts::PumpResult,
) -> ProviderWaitPumpCompletion {
    if !complete_wait_resumed_user_callback_dispatch(
        client,
        dispatch.dispatch_id,
        nested_user_callback,
    ) {
        return ProviderWaitPumpCompletion::Failed(0xC000_0001u32 as i32);
    }
    unregister_win32k_dispatch_client(
        dispatch.dispatch_id,
        client.pi,
        client.tid,
        client.badge,
    );

    let mut completed = CompletedWin32kDispatch::new(
        dispatch.ssn,
        dispatch.args,
        dispatch.caller_sp,
        pump.result,
    );
    completed.dispatch_context = Some(dispatch);
    completed.arg_client = Some(shared_page_client_identity(client));
    completed.logical_caller = client.logical_caller;
    completed.dispatch_return = pump.dispatch_return;
    completed.batch_records = completed_gdi_batch_records(pump.dispatch_return, pump.result, pump.completed);
    crate::service_sec_image::win32k_staged_output::capture_completed(dispatch.dispatch_id);
    if dispatch.paint_output.is_some() {
        capture_paint_dispatch_output(dispatch, &mut completed);
    } else if matches!(
        dispatch.ssn,
        nt_user_callback::NTUSER_GET_MESSAGE_SSN | nt_user_callback::NTUSER_PEEK_MESSAGE_SSN
    ) {
        if let Some(stage) = dispatch.output_stage {
            match published_win32k_output_length(stage) {
                Some(len) => {
                    completed.provider_output_len = len;
                    if len != 0 {
                        let _ = completed
                            .capture_arg_snapshot_from(stage.provider_pointer, u64::from(len));
                    }
                }
                None => completed.provider_output_len = u32::MAX,
            }
            let _ = release_win32k_message_stage(stage);
        } else {
            completed.provider_output_len = u32::MAX;
        }
    } else {
        let _ = capture_resumed_userconnect_snapshot(
            &mut completed, arg_snapshot_len, &arg_snapshot,
        );
        release_dispatch_output_stage(dispatch);
    }
    ProviderWaitPumpCompletion::Completed(completed)
}

/// Classify a genuine ordinary GUI copyout receive-half return using the same typed wait and
/// terminal owners as provider resumes. The caller retains the returned pump until one of those
/// owners accepts it; a pause with no wait owner stays in its GUI row, raw (#671).
pub(crate) unsafe fn classify_ordinary_gui_copyout_result(
    snapshot: SuspendedPumpSnapshot,
    mut pump: crate::spawn_hosts::PumpResult,
    service_wait: bool,
    nested_user_callback: bool,
) -> GuiCopyoutResult {
    use nt_user_host::pump_pause::PumpPause;
    let dispatch = snapshot.dispatch;
    let client = snapshot.client;
    pump.dispatch_return = capture_win32k_dispatch_return(
        pump.dispatch_return_receipt, dispatch.dispatch_id, dispatch.ssn,
        pump.result, pump.completed,
    );
    if service_wait {
        settle_service_wait_pump_page(dispatch, client, &pump, b"resumed-service-gui-copyout");
    } else {
        settle_pump_page(dispatch, client, &pump, b"ordinary-gui-copyout");
    }
    retire_win32k_on_wall(&pump);
    let completion = match pump.pause() {
        PumpPause::Receive => {
            let yielded = pump.receive_yield().expect("classified Receive");
            ProviderWaitPumpCompletion::ReceiveReparked(PendingReceiveDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, shared_resume: yielded.shared_resume, ..snapshot
                },
            })
        }
        PumpPause::ServiceWait => {
            let yielded = pump.service_wait_yield.expect("classified service wait");
            ProviderWaitPumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
                direct_page_restore: DirectSourcePageRestore::None,
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, shared_resume: capture_shared_resume_snapshot(dispatch, client),
                    ..snapshot
                },
            })
        }
        PumpPause::ProviderWait => {
            let request = pump.provider_wait_request().expect("classified provider wait");
            ProviderWaitPumpCompletion::Reparked(PendingProviderWaitDispatch {
                request, dispatch, client,
                shared_resume: try_capture_exact_shared_resume_snapshot(dispatch, client),
                nested_user_callback,
                arg_snapshot_len: snapshot.arg_snapshot_len,
                arg_snapshot: snapshot.arg_snapshot,
            })
        }
        PumpPause::LpcWait => match win32k_subsystem::capture_lpc_wait_request() {
            Some(request) => ProviderWaitPumpCompletion::LpcReparked(PendingLpcWaitDispatch {
                request, dispatch, client,
                shared_resume: try_capture_exact_shared_resume_snapshot(dispatch, client),
                nested_user_callback,
                arg_snapshot_len: snapshot.arg_snapshot_len,
                arg_snapshot: snapshot.arg_snapshot,
            }),
            None => ProviderWaitPumpCompletion::Failed(
                nt_process::STATUS_INVALID_PARAMETER as i32,
            ),
        },
        PumpPause::Callback => ProviderWaitPumpCompletion::UserCallbackSuspended,
        PumpPause::Completed => complete_resumed_dispatch(
            dispatch, client, nested_user_callback, snapshot.arg_snapshot_len,
            snapshot.arg_snapshot, pump,
        ),
        // No wait owner exists here for these: the nested kinds (#628),
        // a deferred service or refused capture with no request to repark, and a wall whose
        // Reply delivery is unknown. A further GUI copyout is continued by the owner before
        // classification, and a Win32k channel never yields to the scheduler.
        retained @ (PumpPause::CaptureRefused
            | PumpPause::RootMaintenance | PumpPause::NestedRestore
            | PumpPause::NestedChildReady | PumpPause::NestedChildQuarantined
            | PumpPause::NestedRestoreQuarantined | PumpPause::Scheduler
            | PumpPause::ServiceDeferred | PumpPause::GuiCopyoutReply
            | PumpPause::GuiCopyoutPending | PumpPause::Wall) => {
            trace_gui_copyout_result_pause(retained, dispatch, service_wait, nested_user_callback);
            return GuiCopyoutResult::PauseRetained(retained);
        }
    };
    GuiCopyoutResult::Pump(completion)
}

static GUI_COPYOUT_RESULT_PAUSE_TRACES: AtomicU64 = AtomicU64::new(0);

/// #671: KVM receipt naming the pause a GUI copyout's returned pump retained; bounded.
fn trace_gui_copyout_result_pause(
    pause: nt_user_host::pump_pause::PumpPause, dispatch: UserCallbackDispatchContext,
    service_wait: bool, nested_user_callback: bool,
) {
    if GUI_COPYOUT_RESULT_PAUSE_TRACES.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    print_str(b"[gui-copyout-result-pause] kind=");
    print_str(pause.name().as_bytes());
    print_str(b" lane="); print_u64(u64::from(dispatch.lane.index));
    print_str(b"/"); print_u64(dispatch.lane.generation);
    print_str(b" dispatch="); print_u64(dispatch.dispatch_id);
    print_str(b" service-wait="); print_u64(service_wait as u64);
    print_str(b" nested="); print_u64(nested_user_callback as u64);
    print_str(b"\n");
}

/// #671: a resumed frame's ordinary GUI copyout. As the initial dispatch does, the owner
/// captures the exact active page before it is parked; a refused retain still parks it.
pub(crate) unsafe fn retain_resumed_gui_copyout(
    ticket: ordinary_gui_copyout_owner::Ticket,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    callback_token: Option<u64>,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
    origin: ResumedOrigin,
) -> bool {
    let retained = ordinary_gui_copyout_owner::retain_resumed(
        ticket, pump, channel, dispatch, client, callback_token, arg_snapshot_len, arg_snapshot,
        origin,
    );
    settle_pump_page(dispatch, client, &pump, b"resumed-gui-copyout");
    retained
}

pub(crate) unsafe fn settle_ordinary_gui_nested_repark_page(
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    pump: &crate::spawn_hosts::PumpResult,
) {
    settle_pump_page(dispatch, client, pump, b"ordinary-gui-nested-repark");
}

#[inline(never)]
pub(crate) unsafe fn resume_suspended_lpc_wait_component(
    pending: PendingLpcWaitDispatch,
    message_id: u32,
    status: i32,
    reply: &[u8],
) -> LpcWaitPumpCompletion {
    if !win32k_client_context_is_admitted(pending.client) {
        return LpcWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32);
    }
    if !pending.request.validate()
        || pending.request.port_handle == 0
        || pending.request.client_process != pending.client.pid
        || pending.request.client_thread != pending.client.tid
        || pending.dispatch.dispatch_id == 0
        || reply.len() > nt_lpc_abi::PORT_MESSAGE_MAX_LEN
        || (status == 0
            && (reply.len() < nt_lpc_abi::PORT_MESSAGE_HEADER_LEN
                || nt_lpc_abi::port_message_total_length(reply[..4].try_into().unwrap())
                    != Some(reply.len())
                || u16::from_le_bytes(reply[4..6].try_into().unwrap())
                    != nt_lpc_abi::msg_type::LPC_REPLY))
    {
        return LpcWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32);
    }

    let Some(mut channel) = win32k_lane_channel(
        pending.dispatch.lane,
        pending.client,
        crate::spawn_hosts::InitialAction::ReplyRequest,
        true,
        true,
        true,
    ) else {
        return LpcWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32);
    };
    let yield_caps = nt_user_host::component_pump::resume_yield_caps(
        pending.nested_user_callback, channel.logical_caller.is_some(),
    );
    channel.caps.hosted_receive_yield = yield_caps.hosted_receive;
    channel.caps.nested_service_wait_yield = yield_caps.nested_service_wait;
    let Some(shared_resume) = pending.shared_resume else {
        return LpcWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32);
    };
    if !select_and_restore_shared_resume_snapshot(
        shared_resume, pending.dispatch, pending.client,
    ).1 {
        return LpcWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32);
    }
    if !restore_wait_argument_snapshot(&pending.arg_snapshot, pending.arg_snapshot_len) {
        return LpcWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32);
    }
    let lpc = win32k_subsystem::WIN32K_LPC_VADDR;
    core::ptr::write_volatile(
        (lpc + win32k_subsystem::LPC_WAIT_MESSAGE_ID) as *mut u32,
        message_id,
    );
    core::ptr::write_volatile((lpc + win32k_subsystem::LPC_SERVICE_MESSAGE) as *mut u8, 0);
    if !reply.is_empty() {
        core::ptr::copy_nonoverlapping(
            reply.as_ptr(),
            (lpc + win32k_subsystem::LPC_SERVICE_MESSAGE) as *mut u8,
            reply.len(),
        );
    }
    core::ptr::write_volatile(
        (lpc + win32k_subsystem::LPC_SERVICE_MESSAGE_LEN) as *mut u32,
        reply.len() as u32,
    );
    core::ptr::write_volatile(
        (lpc + win32k_subsystem::LPC_SERVICE_STATUS) as *mut i32,
        status,
    );
    // The generation is the commit marker. Publish it only after the complete bounded result is
    // visible so the component cannot accept stale metadata or a partially copied LPC reply.
    core::sync::atomic::compiler_fence(Ordering::Release);
    core::ptr::write_volatile(
        (lpc + win32k_subsystem::LPC_WAIT_RESULT_GENERATION) as *mut u64,
        pending.request.generation,
    );

    let client = pending.client;
    let previous_dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        pending.dispatch,
    );
    let mut pump = crate::spawn_hosts::component_pump_resume_lpc_wait(&channel);
    use nt_user_host::pump_pause::ResumePumpPause;
    let pause = pump.pause().resumed();
    // #671: a GUI copyout keeps its exact page until the GUI copyout owner has captured it,
    // as the initial dispatch does; the owner then parks the page. A nested frame keeps its
    // callback context through the owner's resumed origin.
    let gui_owned = pause == ResumePumpPause::GuiCopyoutPending;
    if !gui_owned {
        settle_pump_page(pending.dispatch, pending.client, &pump, b"lpc-wait-resume");
    }
    if pause == ResumePumpPause::CaptureRefused {
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch,
        );
        return LpcWaitPumpCompletion::CaptureRefused(pending, pump, channel);
    }
    if gui_owned {
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch,
        );
        return LpcWaitPumpCompletion::GuiCopyoutPending(pump, channel);
    }
    pump.dispatch_return = capture_win32k_dispatch_return(
        pump.dispatch_return_receipt, pending.dispatch.dispatch_id, pending.dispatch.ssn,
        pump.result, pump.completed,
    );
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        previous_dispatch,
    );
    retire_win32k_on_wall(&pump);
    if pending.nested_user_callback {
        trace_nested_callback_frontier(
            if pump.completed { b"resume-terminal".as_slice() } else { b"resume-park".as_slice() },
            pending.dispatch.dispatch_id, pending.dispatch.ssn, client, pump.completed,
            pump.callback_suspended, pump.provider_wait_suspended(), pump.lpc_wait_suspended,
        );
    }

    match pause {
        ResumePumpPause::Receive => {
            let yielded = pump.receive_yield().expect("classified Receive");
            return LpcWaitPumpCompletion::ReceiveReparked(PendingReceiveDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, dispatch: pending.dispatch, client: pending.client,
                    shared_resume: yielded.shared_resume, callback_token: None,
                    arg_snapshot_len: pending.arg_snapshot_len, arg_snapshot: pending.arg_snapshot,
                },
            });
        }
        ResumePumpPause::ServiceWait => {
            let yielded = pump.service_wait_yield.expect("classified service wait");
            return LpcWaitPumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
                direct_page_restore: DirectSourcePageRestore::None,
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, dispatch: pending.dispatch, client: pending.client,
                    shared_resume: capture_shared_resume_snapshot(pending.dispatch, pending.client),
                    callback_token: None,
                    arg_snapshot_len: pending.arg_snapshot_len, arg_snapshot: pending.arg_snapshot,
                },
            });
        }
        // A deferred service without its labelled request has no exact owner to repark.
        ResumePumpPause::ServiceDeferred => {
            return LpcWaitPumpCompletion::RetainedFailure(pending, 0xC000_000Du32 as i32);
        }
        ResumePumpPause::ProviderWait => {
            let request = pump.provider_wait_request().expect("classified provider wait");
            return LpcWaitPumpCompletion::ProviderReparked(PendingProviderWaitDispatch {
                request,
                dispatch: pending.dispatch,
                client: pending.client,
                shared_resume: try_capture_exact_shared_resume_snapshot(pending.dispatch, pending.client),
                nested_user_callback: pending.nested_user_callback,
                arg_snapshot_len: pending.arg_snapshot_len,
                arg_snapshot: pending.arg_snapshot,
            });
        }
        ResumePumpPause::LpcWait => {
            return capture_lpc_wait_repark(
                pending.dispatch,
                pending.client,
                pending.nested_user_callback,
                pending.arg_snapshot_len,
                pending.arg_snapshot,
            )
            .map(LpcWaitPumpCompletion::Reparked)
            .unwrap_or(LpcWaitPumpCompletion::Failed(0xC000_0001u32 as i32));
        }
        ResumePumpPause::Callback => return LpcWaitPumpCompletion::UserCallbackSuspended,
        ResumePumpPause::Completed => {}
        // The raw pump and its Reply go to the nested restore owner (#1243).
        retained @ (ResumePumpPause::NestedRestore
            | ResumePumpPause::NestedChildReady | ResumePumpPause::NestedChildQuarantined
            | ResumePumpPause::NestedRestoreQuarantined) => {
            return LpcWaitPumpCompletion::PauseRetained(retained, pump, channel);
        }
        // The pump hit a wall: whether its Reply was delivered is unknown, so the raw
        // pump and Reply stay retained for good. This is the wall's owner.
        // Returned above, before the dispatch return was captured.
        ResumePumpPause::CaptureRefused | ResumePumpPause::GuiCopyoutPending =>
            unreachable!("an early resumed pause reached the classified match"),
        wall @ ResumePumpPause::Wall => {
            return LpcWaitPumpCompletion::PauseRetained(wall, pump, channel);
        }
    }
    if !complete_wait_resumed_user_callback_dispatch(
        client,
        pending.dispatch.dispatch_id,
        pending.nested_user_callback,
    ) {
        return LpcWaitPumpCompletion::Failed(0xC000_0001u32 as i32);
    }
    unregister_win32k_dispatch_client(
        pending.dispatch.dispatch_id,
        client.pi,
        client.tid,
        client.badge,
    );

    let mut completed = CompletedWin32kDispatch::new(
        pending.dispatch.ssn,
        pending.dispatch.args,
        pending.dispatch.caller_sp,
        pump.result,
    );
    completed.dispatch_context = Some(pending.dispatch);
    completed.arg_client = Some(shared_page_client_identity(client));
    completed.logical_caller = client.logical_caller;
    completed.dispatch_return = pump.dispatch_return;
    completed.batch_records = completed_gdi_batch_records(pump.dispatch_return, pump.result, pump.completed);
    crate::service_sec_image::win32k_staged_output::capture_completed(pending.dispatch.dispatch_id);
    if pending.dispatch.paint_output.is_some() {
        capture_paint_dispatch_output(pending.dispatch, &mut completed);
    } else if matches!(
        pending.dispatch.ssn,
        nt_user_callback::NTUSER_GET_MESSAGE_SSN | nt_user_callback::NTUSER_PEEK_MESSAGE_SSN
    ) {
        if let Some(stage) = pending.dispatch.output_stage {
            match published_win32k_output_length(stage) {
                Some(len) => {
                    completed.provider_output_len = len;
                    if len != 0 {
                        let _ = completed
                            .capture_arg_snapshot_from(stage.provider_pointer, u64::from(len));
                    }
                }
                None => completed.provider_output_len = u32::MAX,
            }
            let _ = release_win32k_message_stage(stage);
        } else {
            completed.provider_output_len = u32::MAX;
        }
    } else {
        let _ = capture_resumed_userconnect_snapshot(
            &mut completed, pending.arg_snapshot_len, &pending.arg_snapshot,
        );
        release_dispatch_output_stage(pending.dispatch);
    }
    LpcWaitPumpCompletion::Completed(completed)
}

/// Cancel an immediately parked callback only after its lane publishes external resume ownership.
/// Retained terminal handoffs require their own acknowledged cancellation path, not this legacy
/// global-top adapter.
pub(crate) unsafe fn cancel_suspended_user_callback() -> (i32, bool) {
    const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
    let mut cancelled_count = 0u64;
    let mut last_status = STATUS_UNSUCCESSFUL;
    while cancelled_count < nt_user_callback::MAX_CONTINUATION_DEPTH as u64 {
        let (request, dispatch_context, client, callback_token, claim) = {
            let active_frame = {
                let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
                active.top().copied()
            };
            let Some(active_frame) = active_frame else {
                if cancelled_count != 0 {
                    abort_controlled_user_callbacks();
                }
                return (last_status, false);
            };
            if !callback_frame_can_resume(&active_frame) {
                return (STATUS_UNSUCCESSFUL, false);
            }
            if active_frame.is_redirected() {
                if cancelled_count != 0 {
                    abort_controlled_user_callbacks();
                }
                return (STATUS_UNSUCCESSFUL, false);
            }
            let request = *active_frame.request();
            let Some(client) = callback_client_from_frame(request, active_frame) else {
                return (STATUS_UNSUCCESSFUL, false);
            };
            let correlation = nt_user_callback::CallbackCorrelation::from_request(&request);
            let dispatch_context = *active_frame.dispatch_context();
            // The failure reply is a header write: take the page back before claiming the resume.
            if !reacquire_parked_callback_page(
                dispatch_context, win32k_client_context_from_callback_client(client),
                b"callback-cancel",
            ) {
                return (STATUS_UNSUCCESSFUL, false);
            }
            let Some(claim) = reserve_callback_resume(active_frame) else {
                // Nothing was written: the callback stays suspended with its page parked.
                park_callback_suspended_page(
                    dispatch_context, win32k_client_context_from_callback_client(client));
                return (STATUS_UNSUCCESSFUL, false);
            };
            write_callback_failure_reply(request, STATUS_UNSUCCESSFUL);
            let unwind_ok = unwind_controlled_callback(request);
            let cancelled = {
                let active = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE);
                active.cancel_pending(correlation)
            };
            let Ok(cancelled_frame) = cancelled else {
                abort_controlled_user_callbacks();
                return (STATUS_UNSUCCESSFUL, false);
            };
            if !transfer_popped_callback_resume(claim, cancelled_frame) {
                abort_controlled_user_callbacks();
                return (STATUS_UNSUCCESSFUL, false);
            }
            restore_client_callback_window(cancelled_frame);
            if !unwind_ok {
                abort_controlled_user_callbacks();
                return (STATUS_UNSUCCESSFUL, false);
            }
            (request, dispatch_context, client, cancelled_frame.external_token(), claim)
        };

        cancelled_count += 1;
        let previous_dispatch =
            core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
            dispatch_context,
        );
        let result = resume_suspended_user_callback_component(
            request, client, callback_token,
            nt_user_host::component_pump::CallbackResumeOrigin::Unwind, claim,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
            previous_dispatch,
        );
        if callback_resume_refusal_retained(claim) || result.provider_wait_capture_refusal.is_some() {
            return (STATUS_UNSUCCESSFUL, false);
        }
        if !finish_callback_resume(claim) { return (STATUS_UNSUCCESSFUL, false); }
        last_status = result.status;

        if result.callback_suspended {
            let n = USER_CALLBACK_CANCEL_CHAINED.fetch_add(1, Ordering::Relaxed);
            if n < 16 {
                print_str(b"[user-callback] cancel propagated to chained callback api=");
                let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
                let api = active
                    .top()
                    .map(|frame| frame.request().api_index as u64)
                    .unwrap_or(u64::MAX);
                print_u64(api);
                print_str(b" cancelled=");
                print_u64(cancelled_count);
                print_str(b"\n");
            }
            continue;
        }

        let stack_ok = result.completed && unwind_controlled_dispatch(request);
        if !result.callback_suspended {
            release_dispatch_output_stage(dispatch_context);
        }
        if !stack_ok {
            abort_controlled_user_callbacks();
        }
        return (result.status, stack_ok);
    }

    print_str(b"[user-callback] cancel chain exceeded bounded continuation depth\n");
    abort_controlled_user_callbacks();
    (last_status, false)
}

unsafe fn print_crash_hex64(value: u64) {
    print_hex((value >> 32) as u32);
    print_hex(value as u32);
}

/// Crash-site diagnostic for a GUI client that faulted around the user-callback path. It prints the
/// faulting GPRs and callback metadata that lives in executive-owned memory. Do not chase arbitrary
/// client stack or TEB pointers from here: this runs in the executive/rootserver context and cannot
/// service hosted-client page faults.
pub(crate) unsafe fn dump_client_callback_crash_state(client_pi: usize, tcb: u64) {
    let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
    let active_frame = active.top_for_pi(client_pi as u32);
    if tcb == 0 && active_frame.is_none() && client_pi != 2 {
        return;
    }
    if tcb != 0 {
        let mut regs = [0u64; 20];
        tcb_read_regs20(tcb, &mut regs);
        print_str(b"[cb-crash] regs rip=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RIP]);
        print_str(b" rsp=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RSP]);
        print_str(b" rax=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RAX]);
        print_str(b" rbx=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RBX]);
        print_str(b" rcx=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RCX]);
        print_str(b" rdx=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RDX]);
        print_str(b" rsi=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RSI]);
        print_str(b" rdi=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RDI]);
        print_str(b" rbp=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RBP]);
        print_str(b" r8=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R8]);
        print_str(b" r9=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R9]);
        print_str(b" r10=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R10]);
        print_str(b" r11=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R11]);
        print_str(b" r12=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R12]);
        print_str(b" r13=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R13]);
        print_str(b" r14=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R14]);
        print_str(b" r15=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_R15]);
        print_str(b"\n");
        print_str(b"[cb-crash] stack omitted: client rsp=0x");
        print_crash_hex64(regs[nt_user_callback::USER_CONTEXT_RSP]);
        print_str(b"\n");
    }
    if let Some(frame) = active_frame {
        let request = frame.request();
        print_str(b"[cb-crash] active callback api=");
        print_u64(request.api_index as u64);
        print_str(b" hwnd=0x");
        let hwnd = if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
            && request.input_length as usize >= WINDOWPROC_PAYLOAD_OFFSET as usize
        {
            let callback_frame = (win32k_subsystem::WIN32K_SHARED_VADDR
                + win32k_subsystem::SH_USER_CALLBACK)
                as *mut nt_user_callback::CallbackFrame;
            callback_payload_u64(callback_frame, 0x10)
        } else {
            0
        };
        print_hex(hwnd as u32);
        print_str(b" depth=");
        print_u64(active.len() as u64);
        print_str(b" redirected=");
        print_u64(frame.is_redirected() as u64);
        print_str(b"\n");
    } else {
        print_str(b"[cb-crash] active callback none depth=0\n");
    }
}

/// ★ DEAD-CLIENT CALLBACK UNWIND — the executive-side answer to "the client died mid-callback".
///
/// A user-mode callback is an ADVERSARIAL re-entrancy point (`docs/user-callback-dispatch.md` §1.7):
/// while win32k's dispatch is suspended inside `KeUserModeCallback`, the *client* thread owns
/// execution — and it can die there (an unrecoverable user fault → crash-park, a critical
/// termination). Its `NtCallbackReturn` will never arrive, so the withheld
/// `W32_USER_CALLBACK_RESUME_LABEL` would never be sent: win32k's single TCB stays blocked in its
/// callback receive loop with a NON-EMPTY continuation stack, the executive's shared loop blocks in
/// `recv` forever, and the boot WEDGES — no quiesce, no gate, no measurement. Fault isolation
/// requires the opposite: one process dying must not strand a service.
///
/// Real NT has exactly this obligation and answers it the same way — the callback's kernel
/// continuation is unwound and `KeUserModeCallback` returns an ERROR `NTSTATUS`. That is a *faithful*
/// signal, not a shortcut: win32k already revalidates its objects (`PWND`, DCs, …) after every
/// callback return precisely because the user leg is untrusted, so an error return takes the same
/// paths a hostile `WndProc` would.
///
/// So, for every outstanding `UserCallbackFrame` of the dead client, INNERMOST FIRST:
/// 1. publish a FAILURE reply in the shared callback frame (`STATUS_THREAD_IS_TERMINATING`);
/// 2. unwind that callback continuation and pop the active frame (restoring the client TEB's
///    per-callback window cache exactly as a real return would);
/// 3. resume win32k's parked continuation and pump it until it re-parks at its normal dispatch
///    receive loop, then unwind the win32k dispatch continuation underneath it. win32k may have to
///    wait first; that wait gets the owner of every other wait, without a Reply, and the next
///    pass over this client continues with the frame outside it.
///
/// The dead `pi` is latched in `USER_CALLBACK_DEAD_CLIENTS` FIRST, so any FURTHER callback win32k
/// requests while unwinding fails closed through the existing non-redirect path in
/// [`service_user_callback`] rather than redirecting a thread that can never run again — that is what
/// makes the pump always converge on `completed`.
///
/// General (any client pi, any depth, nested frames unwound in order), bounded (each iteration pops
/// exactly one of at most `MAX_ACTIVE_CALLBACK_DEPTH` frames), allocation-free, and reset-safe: any
/// correlation failure requests legacy cleanup. Retained terminal ownership or executing lanes
/// exclude that global cleanup; they require acknowledged, exact-owner recovery instead.
///
/// Returns the number of callback frames unwound (0 when the client held none — the common case, so
/// this is a cheap no-op at every crash-park site).
pub(crate) unsafe fn unwind_dead_client_user_callbacks(client_pi: u32) -> u64 {
    const STATUS_THREAD_IS_TERMINATING: i32 = 0xc000_004bu32 as i32;
    if client_pi < 64 {
        USER_CALLBACK_DEAD_CLIENTS.fetch_or(1u64 << client_pi, Ordering::Relaxed);
    }
    let mut unwound = 0u64;
    loop {
        // The INNERMOST frame of the dead process, across all of its threads. Frames of OTHER
        // processes are LIVE and are stepped over, not torn down: the stack interleaves several
        // client threads' chains, so "not mine" no longer means "stop". Because every thread of this
        // process shares `client_pi`, the innermost matching frame is always the top of its own
        // thread's chain, which is what keeps each teardown innermost-first.
        let frame = {
            let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
            active.top_for_pi(client_pi).copied()
        };
        let Some(frame) = frame else {
            break;
        };
        if !callback_frame_can_resume(&frame) {
            print_str(b"[user-callback] dead-client unwind deferred: callback lane still owned\n");
            break;
        }
        let request = *frame.request();
        let Some(client) = callback_client_from_frame(request, frame) else {
            print_str(b"[user-callback] dead-client retained caller unavailable; frame retained\n");
            return unwound;
        };
        let correlation = nt_user_callback::CallbackCorrelation::from_request(&request);
        let dispatch_context = *frame.dispatch_context();
        // win32k may have to wait before it is done; that wait needs an owner's row.
        let Some(wait_record) = crate::service_sec_image::reserve_wait_record() else {
            return unwound;
        };
        // (1) Fail the withheld KeUserModeCallback: a header write, so take the page back first.
        if !reacquire_parked_callback_page(
            dispatch_context, win32k_client_context_from_callback_client(client),
            b"callback-dead-client",
        ) {
            print_str(b"[user-callback] dead-client page held by another dispatch; frame retained\n");
            return unwound;
        }
        let Some(claim) = reserve_callback_resume(frame) else {
            print_str(b"[user-callback] dead-client resume owner busy; frame retained\n");
            park_callback_suspended_page(
                dispatch_context, win32k_client_context_from_callback_client(client));
            return unwound;
        };
        write_callback_failure_reply(request, STATUS_THREAD_IS_TERMINATING);
        // (2) Unwind the callback continuation + pop the active frame (same order as a real return).
        if !unwind_controlled_callback(request) {
            print_str(b"[user-callback] dead-client callback continuation rejected -> reset\n");
            abort_controlled_user_callbacks();
            break;
        }
        let was_redirected = frame.is_redirected();
        let popped = {
            let active = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE);
            if was_redirected {
                active.pop(correlation)
            } else {
                active.cancel_pending(correlation)
            }
        };
        let Ok(popped) = popped else {
            print_str(b"[user-callback] dead-client active frame rejected -> reset\n");
            abort_controlled_user_callbacks();
            break;
        };
        if !transfer_popped_callback_resume(claim, popped) {
            print_str(b"[user-callback] dead-client popped frame retained for recovery\n");
            return unwound;
        }
        restore_client_callback_window(popped);
        // (3) Resume win32k with the failure and let it unwind its own dispatch.
        let previous_dispatch =
            core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
            dispatch_context,
        );
        let component = resume_suspended_user_callback_component(
            request, client, popped.external_token(),
            nt_user_host::component_pump::CallbackResumeOrigin::Unwind, claim,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
            previous_dispatch,
        );
        unwound += 1;
        if callback_resume_refusal_retained(claim) || component.provider_wait_capture_refusal.is_some() {
            return unwound;
        }
        if !finish_callback_resume(claim) { return unwound; }
        let arg_snapshot_len = popped.arg_snapshot_len();
        let mut arg_snapshot = [0u8; COMPLETED_ARG_SNAPSHOT_BYTES];
        if let (Some(kept), Some(source)) = (
            arg_snapshot.get_mut(..arg_snapshot_len as usize),
            popped.arg_snapshot().get(..arg_snapshot_len as usize),
        ) { kept.copy_from_slice(source); }
        let context = win32k_client_context_from_callback_client(client);
        let nested = (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).top_for(
            &nt_user_callback::ClientThreadIdentity::new(client.pi, client.tid, client.badge),
        ).is_some();
        let wait = capture_dispatcher_wait(
            &component, dispatch_context, context, nested, arg_snapshot_len, arg_snapshot,
        );
        let waits = matches!(wait, Ok(Some(_)));
        if !component.callback_suspended && !waits {
            release_dispatch_output_stage(dispatch_context);
        }
        USER_CALLBACK_DEAD_CLIENT_UNWINDS.fetch_add(1, Ordering::Relaxed);
        // A REDIRECTED frame consumed a `real-redirect` that can never become a `real-return`; record
        // it so the redirect ledger stays exact (see the counter's doc comment).
        USER_CALLBACK_DEAD_CLIENT_UNWIND_REDIRECTS
            .fetch_add(was_redirected as u64, Ordering::Relaxed);
        print_str(b"[user-callback] dead client pi=");
        print_u64(client_pi as u64);
        print_str(b" -> failed callback api=");
        print_u64(request.api_index as u64);
        print_str(b"; win32k resumed completed=");
        print_u64(component.completed as u64);
        print_str(b" status=0x");
        print_hex(component.status as u32);
        print_str(b" depth=");
        print_u64((&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).len() as u64);
        print_str(b"\n");
        if let Ok(Some(wait)) = wait {
            // win32k is not back in its receive loop yet. The frames around this one are
            // unwound by the termination pass that follows the end of the wait.
            crate::service_sec_image::retain_dead_client_wait(
                wait, popped.external_token(), wait_record);
            return unwound;
        }
        if !component.completed
            || component.callback_suspended
            || !unwind_controlled_dispatch(request)
        {
            print_str(b"[user-callback] dead-client win32k dispatch failed to unwind -> reset\n");
            abort_controlled_user_callbacks();
            break;
        }
    }
    if unwound != 0 {
        let stack = &*core::ptr::addr_of!(USER_CALLBACK_CONTINUATIONS);
        print_str(b"[user-callback] dead-client unwind complete: frames=");
        print_u64(unwound);
        print_str(b" continuation-depth=");
        print_u64(stack.len() as u64);
        // What is left belongs to other clients, or to a frame of this one that is not free yet.
        print_str(b"\n");
    }
    unwound
}

/// Retire callback-transport state after the exact process generation has completed provider and
/// VM rundown. The service loop is serialized, so clearing the per-pi death latch here occurs
/// before that pi can be admitted for a replacement generation.
pub(crate) unsafe fn retire_dead_user_callback_client(client_pi: u32, pid: u64) -> bool {
    if client_pi == 0 || client_pi >= 64 || pid == 0 || client_has_active_callback_frames(client_pi)
    {
        return false;
    }
    let registry = win32k_dispatch_client_registry_mut();
    registry.retain(|client| client.pi != client_pi || client.pid != pid);
    let suspended = suspended_published_contexts_mut();
    suspended.retain(|record| record.pi != client_pi || record.pid != pid);
    USER_CALLBACK_DEAD_CLIENTS.fetch_and(!(1u64 << client_pi), Ordering::Relaxed);
    true
}

unsafe fn stage_returned_user_callback_context(
    frame: nt_user_callback::ActiveCallbackFrame,
    client: Win32kClientContext,
    api_index: u32,
    result: u64,
    return_rsp: u64,
    phase: &[u8],
) -> Option<StagedUserCallbackContext> {
    let tcb = (frame.client_tcb() > 1).then_some(frame.client_tcb())?;
    // The live TCB is the child NtCallbackReturn invocation. Its parent continuation belongs to
    // this exact completed frame and must not be recaptured from the child.
    let outer_resume_ip = validate_callback_resume_ip(
        client,
        frame.saved_user_context(),
        phase,
    )?;
    let completed = nt_user_callback::completed_outer_context(
        frame.saved_user_context(),
        result,
    );
    let mut return_context = [0u64; 20];
    tcb_read_regs20(tcb, &mut return_context);
    trace_user_callback_context(
        phase,
        client,
        api_index,
        &return_context,
        frame.saved_user_context(),
        &completed,
        outer_resume_ip,
        return_rsp,
    );
    let update = nt_thread_start::amd64_context::LegacyContextRestore {
        registers: completed,
        register_mask: sel4_rt::legacy_context::REGISTER_MASK,
        floating_point: None,
        debug: None,
    };
    // Publish the staged marker only after exact acknowledgment of the parent installation.
    // The caller can now park a provider/LPC wait without retaining a stale completion image.
    crate::thread_context::write(tcb, &update, false).ok()?;
    Some(StagedUserCallbackContext { client_tcb: tcb })
}

unsafe fn record_completed_user_callback(
    completed_client: spawn_hosts::UserCallbackClient,
    request: nt_user_callback::CallbackHeader,
    callback_status: u64,
) {
    if let Some(caller) = completed_client.logical_caller {
        service_sec_image::service_observe_desktop_callback_return(
            caller,
            request.api_index,
            callback_status,
        );
    }
}

pub(crate) unsafe fn complete_controlled_user_callback(
    client_pi: u32,
    client_badge: u64,
    client_tid: u64,
    result_pointer: u64,
    result_length: u64,
    callback_status: u64,
    _return_resume_ip: u64,
    return_rsp: u64,
    _return_flags: u64,
) -> Option<CompletedUserCallback> {
    // `NtCallbackReturn` returns the callback that is innermost ON THE CALLING THREAD — the caller's
    // own identity selects the frame, never the interleaved stack's global top.
    let identity = nt_user_callback::ClientThreadIdentity::new(client_pi, client_tid, client_badge);
    let (active_frame, correlation) = {
        let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
        let active_frame = active.top_for(&identity).copied()?;
        let correlation = nt_user_callback::CallbackCorrelation::from_request(active_frame.request());
        if !active_frame.is_redirected()
            || active.is_lane_top(correlation) != Ok(true)
            || !callback_frame_can_resume(&active_frame)
        {
            return None;
        }
        (active_frame, correlation)
    };
    let client_process_role = callback_process_role_from_code(active_frame.client_process_role());
    let client_is_winlogon =
        client_process_role == Some(nt_exe_image::HostedProcessRole::InteractiveLogon);
    let client_is_explorer =
        client_process_role == Some(nt_exe_image::HostedProcessRole::InteractiveShell);
    let request = *active_frame.request();
    let frame = (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_USER_CALLBACK)
        as *mut nt_user_callback::CallbackFrame;
    let completed_client = callback_client_from_frame(request, active_frame)?;
    let contract = nt_user_callback::UserCallbackContract::for_api(request.api_index);
    if result_length > request.output_capacity as u64
        || (result_length != 0 && result_pointer == 0)
        || !contract.is_some_and(|contract| {
            contract.accepts_result(
                request.input_length,
                result_length as u32,
                callback_status as u32 as i32,
            )
        })
    {
        abort_controlled_user_callbacks();
        return None;
    }
    // The callback's saved publication must be restored before any access to the singleton
    // callback payload. A lane-ready callback can still be blocked by another active dispatch.
    let Some(saved_publication) = active_frame.shared_publication() else {
        return Some(CompletedUserCallback::PageFenced);
    };
    let completed_context = win32k_client_context_from_callback_client(completed_client);
    let page_identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: *active_frame.dispatch_context(),
        client: shared_page_client_identity(completed_context),
    };
    match crate::win32k_shared_page_authority::reacquire_readiness(page_identity) {
        Ok(nt_user_callback::SharedPageReacquireReadiness::Busy(_)) => {
            return Some(CompletedUserCallback::PageBusy);
        }
        Ok(nt_user_callback::SharedPageReacquireReadiness::Ready) => {}
        Err(_) => return Some(CompletedUserCallback::PageFenced),
    }
    match select_and_restore_shared_resume_snapshot_outcome(
        SharedResumeSnapshot::from_callback_publication(request, saved_publication),
        *active_frame.dispatch_context(), completed_context,
    ) {
        SharedResumeSelection::Applied => {}
        SharedResumeSelection::RefusedNoEffect => {
            return Some(match crate::win32k_shared_page_authority::reacquire_readiness(page_identity) {
                Ok(nt_user_callback::SharedPageReacquireReadiness::Busy(_)) => {
                    CompletedUserCallback::PageBusy
                }
                _ => CompletedUserCallback::PageFenced,
            });
        }
        SharedResumeSelection::Indeterminate { .. } => {
            return Some(CompletedUserCallback::PageFenced);
        }
    }
    if result_length != 0 {
        if !copy_callback_result_to_shared(
            completed_client,
            result_pointer,
            result_length,
        ) {
            abort_controlled_user_callbacks();
            return None;
        }
    }
    let request_window_message = if request.api_index
        == nt_user_callback::USER32_CALLBACK_WINDOWPROC
        && result_length as usize >= 0x40
    {
        callback_payload_u32(frame, 0x18)
    } else {
        u32::MAX
    };
    let request_window = if request_window_message != u32::MAX {
        callback_payload_u64(frame, 0x10)
    } else {
        0
    };
    let callback_trace = matches!(
        request_window_message,
        0x0001 | 0x0002 | 0x0010 | 0x0081 | 0x0082 | 0x0110 | 0x0111
    ) || trace_ordinal_sample(u64::from(request.callback_id), 128);
    if result_length != 0 {
        if (client_is_winlogon || client_is_explorer) && request_window_message == 0x0081 {
            let expected = nt_user_callback::UserCallbackStackLayout::below(
                active_frame.saved_user_context()[nt_user_callback::USER_CONTEXT_RSP],
                request.input_length as usize,
            )
            .ok()
            .map(|layout| layout.input_pointer)
            .unwrap_or(0);
            let mut returned_result = [0u8; 8];
            let returned_read = result_length >= 0x40
                && callback_process_identity(completed_client).is_some_and(|process| {
                    crate::img_spawn::client_copyin_process_mapped_for(
                        client_pi as u64,
                        process,
                        result_pointer + 0x38,
                        &mut returned_result,
                        active_frame.client_scratch_base(),
                    )
                });
            let mut expected_result = [0u8; 8];
            let expected_read = expected != 0
                && request.input_length >= 0x40
                && callback_process_identity(completed_client).is_some_and(|process| {
                    crate::img_spawn::client_copyin_process_mapped_for(
                        client_pi as u64,
                        process,
                        expected + 0x38,
                        &mut expected_result,
                        active_frame.client_scratch_base(),
                    )
                });
            print_str(b"[callback-result] WM_NCCREATE pointer=0x");
            print_hex((result_pointer >> 32) as u32);
            print_hex(result_pointer as u32);
            print_str(b" pi=");
            print_u64(client_pi as u64);
            print_str(b" tid=");
            print_u64(request.client_tid);
            print_str(b" expected=0x");
            print_hex((expected >> 32) as u32);
            print_hex(expected as u32);
            print_str(b" length=0x");
            print_hex(result_length as u32);
            print_str(b" returned-read=");
            print_u64(returned_read as u64);
            print_str(b" returned-result=0x");
            print_hex(u64::from_le_bytes(returned_result) as u32);
            print_str(b" expected-read=");
            print_u64(expected_read as u64);
            print_str(b" expected-result=0x");
            print_hex(u64::from_le_bytes(expected_result) as u32);
            print_str(b"\n");
        }
        if request.api_index != nt_user_callback::USER32_CALLBACK_WINDOWPROC {
            let result0 = callback_payload_result_u64(frame, result_length as u32);
            print_str(b"[user-callback] real callback returned api=");
            print_u64(request.api_index as u64);
            print_str(b" status=0x");
            print_hex(callback_status as u32);
            print_str(b" result-length=0x");
            print_hex(result_length as u32);
            print_str(b" result0=0x");
            print_hex((result0 >> 32) as u32);
            print_hex(result0 as u32);
            print_str(b"\n");
        }
        if client_is_explorer
            && request_window_message == 0x0081
            && result_length >= 0x40
            && callback_payload_u64(frame, 0x38) == 0
        {
            let n = USER_CALLBACK_EXPLORER_NCCREATE_FALSES.fetch_add(1, Ordering::Relaxed);
            if n < 4 {
                print_str(b"[user-callback] explorer WM_NCCREATE returned FALSE hwnd=0x");
                print_hex(request_window as u32);
                print_str(b" result-pointer=0x");
                print_hex((result_pointer >> 32) as u32);
                print_hex(result_pointer as u32);
                print_str(b" length=0x");
                print_hex(result_length as u32);
                print_str(b"\n");
            }
        }
    }
    if client_is_winlogon
        && WINLOGON_DIALOG_MODAL_READY.load(Ordering::Relaxed) != 0
        && request_window_message != u32::MAX
        && callback_trace
    {
        print_str(b"[user-callback] IDD real api0 proc=0x");
        let proc = callback_payload_u64(frame, 0);
        print_hex((proc >> 32) as u32);
        print_hex(proc as u32);
        print_str(b" hwnd=0x");
        print_hex(request_window as u32);
        print_str(b" msg=0x");
        print_hex(request_window_message);
        print_str(b" result=0x");
        let result = if result_length >= 0x40 {
            callback_payload_u64(frame, 0x38)
        } else {
            0
        };
        print_hex((result >> 32) as u32);
        print_hex(result as u32);
        print_str(b" status=0x");
        print_hex(callback_status as u32);
        print_str(b"\n");
    }
    // `KeUserModeCallback` flushes the caller's deferred GDI batch after `KiCallUserMode`
    // returns, on the returning thread. The provider does that as its continuation resumes
    // (`flush_returned_callback_gdi_batch`), so a wait the flush issues is a wait of this
    // dispatch on its own lane. The root only reads the batch here, before it is consumed.
    observe_returned_user_callback_gdi_batch(completed_client, request.dispatch_id);
    reassert_top_client_callback_window(&identity);
    // Keep the active frame and its parked continuation if the retained caller cannot resume.
    let frame_still_current = {
        let active = &*core::ptr::addr_of!(USER_CALLBACK_ACTIVE);
        active.top_for(&identity).copied() == Some(active_frame)
            && active.is_lane_top(correlation) == Ok(true)
            && callback_frame_can_resume(&active_frame)
    };
    if !frame_still_current {
        return None;
    }
    let claim = reserve_callback_resume(active_frame)?;
    // win32k reuses the same shared callback page for every nested dispatch. Publish the reply
    // last so the parked `KeUserModeCallback` continuation consumes the result for THIS
    // callback, not the last nested dispatch's header.
    if !publish_callback_reply(
        request,
        completed_client,
        result_pointer,
        result_length,
        callback_status,
    ) {
        abort_controlled_user_callbacks();
        return None;
    }
    if !unwind_controlled_callback(request) {
        print_str(b"[user-callback] NtCallbackReturn continuation correlation rejected\n");
        abort_controlled_user_callbacks();
        return None;
    }
    // A selected WM_MOUSEACTIVATE can consume the button (MA_*ANDEAT). Record its actual
    // callback result only after exact output copy, reply publication and continuation unwind.
    if request.api_index == nt_user_callback::USER32_CALLBACK_WINDOWPROC
        && matches!(request_window_message, 0x0021 | 0x0201 | 0x0202 | 0x00a1 | 0x00a2)
        && result_length >= 0x40
        && USER_CALLBACK_MOUSE_ROUTE_RETURN_TRACES.fetch_add(1, Ordering::Relaxed) < 64
    {
        print_str(b"[user-callback-mouse-route] phase=returned dispatch/callback/pi/pid/pgen/tid/hwnd/msg/result/status=");
        print_u64(request.dispatch_id);
        print_str(b"/"); print_u64(request.callback_id as u64);
        print_str(b"/"); print_u64(completed_client.pi as u64);
        print_str(b"/"); print_u64(completed_client.pid);
        print_str(b"/"); print_u64(completed_client.generation);
        print_str(b"/"); print_u64(completed_client.tid);
        print_str(b"/"); print_hex_u64(request_window);
        print_str(b"/"); print_hex(request_window_message);
        print_str(b"/"); print_hex_u64(callback_payload_u64(frame, 0x38));
        print_str(b"/"); print_hex(callback_status as u32);
        print_str(b"\n");
    }
    if sas_sequence_matches(&request) {
        let sequence = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_SAS_SEQUENCE));
        if sequence.can_complete() {
            USER_CALLBACK_SEQUENCE_COMPLETIONS.fetch_add(1, Ordering::Relaxed);
        }
        USER_CALLBACK_SAS_SEQUENCE_ACTIVE.store(0, Ordering::Relaxed);
        USER_CALLBACK_SAS_SEQUENCE_CALLBACK_ID.store(0, Ordering::Relaxed);
    }
    if callback_trace {
        if crate::steady_trace::admit(crate::steady_trace::Stream::UserCallback, &[b"completed"]) {
            print_str(
                b"[user-callback] A real callback completed through NtCallbackReturn; resuming B component\n",
            );
        }
    }
    let completed_logical_caller = completed_client.logical_caller;
    let completed_frame = {
        let active = &mut *core::ptr::addr_of_mut!(USER_CALLBACK_ACTIVE);
        active.pop(correlation)
    };
    let Ok(completed_frame) = completed_frame else {
        abort_controlled_user_callbacks();
        return None;
    };
    if !transfer_popped_callback_resume(claim, completed_frame) {
        return None;
    }
    restore_client_callback_window(completed_frame);
    let dispatch_context = *completed_frame.dispatch_context();
    if dispatch_context.dispatch_id != request.dispatch_id {
        release_dispatch_output_stage(dispatch_context);
        abort_controlled_user_callbacks();
        return None;
    }
    if callback_status as u32 == 0
        && request_window_message == nt_user_callback::WM_PAINT
        && request_window != 0
    {
        USER_CALLBACK_REAL_WM_PAINT_RETURNS.fetch_add(1, Ordering::Relaxed);
        USER_CALLBACK_LAST_REAL_WM_PAINT_HWND.store(request_window, Ordering::Relaxed);
    }
    let previous_dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        dispatch_context,
    );
    let completed_context = win32k_client_context_from_callback_client(completed_client);
    let enclosing_callback = (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE))
        .top_for(&identity)
        .is_some();
    let component = resume_suspended_user_callback_component(
        request, completed_client, completed_frame.external_token(),
        nt_user_host::component_pump::CallbackResumeOrigin::Return { enclosing_callback }, claim,
    );
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        previous_dispatch,
    );
    if callback_resume_refusal_retained(claim) || component.provider_wait_capture_refusal.is_some() {
        return Some(CompletedUserCallback::CaptureRefused {
            lane: claim.key.lane,
            callback_token: claim.key.callback_token,
            provider_reply_cap: component.reply_cap,
        });
    }
    if !finish_callback_resume(claim) { return None; }
    if component.callback_suspended {
        let chained_client = completed_context;
        if callback_context_tcb(chained_client).is_none() {
            abort_controlled_user_callbacks();
            print_str(b"[user-callback] chained callback missing client TCB\n");
            return None;
        }
        // A sibling callback inherits the same retained parent, never the current child's TCB.
        let saved_outer = completed_frame.saved_user_context();
        if !redirect_pending_user_callback(
            chained_client,
            saved_outer,
            b"chained-redirect",
        ) {
            abort_controlled_user_callbacks();
            print_str(b"[user-callback] chained callback redirect failed\n");
            return None;
        }
        record_completed_user_callback(completed_client, request, callback_status);
        USER_CALLBACK_REAL_RETURNS.fetch_add(1, Ordering::Relaxed);
        if callback_trace {
            if crate::steady_trace::admit(crate::steady_trace::Stream::UserCallback, &[b"yielded"]) {
                print_str(b"[user-callback] B yielded another callback; reused outer trap context\n");
            }
        }
        return Some(CompletedUserCallback::Completed {
            outer_dispatch: None,
            callback_context: StagedUserCallbackContext {
                client_tcb: callback_context_tcb(chained_client)?,
            },
        });
    }
    let nested_user_callback = (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE))
        .top_for(&identity).is_some();
    let arg_snapshot_len = completed_frame.arg_snapshot_len();
    let mut arg_snapshot = [0u8; COMPLETED_ARG_SNAPSHOT_BYTES];
    if arg_snapshot_len as usize > arg_snapshot.len() {
        release_dispatch_output_stage(dispatch_context);
        abort_controlled_user_callbacks();
        return None;
    }
    if arg_snapshot_len != 0 {
        arg_snapshot[..arg_snapshot_len as usize]
            .copy_from_slice(&completed_frame.arg_snapshot()[..arg_snapshot_len as usize]);
    }
    if let Some(yielded) = component.receive_yield() {
        assert!(
            nt_user_host::component_pump::callback_return_yield_is_owned(
                nt_user_host::component_pump::CallbackReturnYield::Receive, nested_user_callback,
            ),
            "nested callback cannot yield Receive ownership",
        );
        let Some(channel) = core::ptr::replace(
            core::ptr::addr_of_mut!(USER_CALLBACK_YIELDED_CHANNEL), None,
        ) else {
            panic!("Receive yield lost its callback pump channel");
        };
        let callback_token = completed_frame.external_token();
        let pending = PendingReceiveDispatch {
            yielded,
            snapshot: SuspendedPumpSnapshot {
                pump: component, channel, dispatch: dispatch_context,
                client: completed_context, callback_token: Some(callback_token),
                shared_resume: yielded.shared_resume, arg_snapshot_len, arg_snapshot,
            },
        };
        let Some(callback_context) = stage_returned_user_callback_context(
            completed_frame, completed_context, request.api_index, component.result,
            return_rsp, b"receive-outer",
        ) else {
            release_dispatch_output_stage(dispatch_context);
            abort_controlled_user_callbacks();
            return None;
        };
        record_completed_user_callback(completed_client, request, callback_status);
        USER_CALLBACK_REAL_RETURNS.fetch_add(1, Ordering::Relaxed);
        return Some(CompletedUserCallback::ReceiveSuspended {
            pending, callback_token, callback_context,
        });
    }
    if let Some(yielded) = component.service_wait_yield {
        // Owned at any depth: only this completed callback's token is transferred into the
        // service wait. An enclosing callback keeps its own token, Reply and publication.
        debug_assert!(nt_user_host::component_pump::callback_return_yield_is_owned(
            nt_user_host::component_pump::CallbackReturnYield::ServiceWait, nested_user_callback,
        ));
        trace_callback_return_service_wait(
            dispatch_context, completed_context, yielded, completed_frame.external_token(),
            nested_user_callback,
        );
        let Some(channel) = core::ptr::replace(
            core::ptr::addr_of_mut!(USER_CALLBACK_YIELDED_CHANNEL), None,
        ) else {
            panic!("service-wait yield lost its callback pump channel");
        };
        let callback_token = completed_frame.external_token();
        let pending = PendingServiceWaitDispatch {
            direct_page_restore: DirectSourcePageRestore::None,
            yielded,
            snapshot: SuspendedPumpSnapshot {
                pump: component, channel, dispatch: dispatch_context,
                client: completed_context, callback_token: Some(callback_token),
                shared_resume: capture_shared_resume_snapshot(dispatch_context, completed_context),
                arg_snapshot_len, arg_snapshot,
            },
        };
        let Some(callback_context) = stage_returned_user_callback_context(
            completed_frame, completed_context, request.api_index, component.result,
            return_rsp, b"service-wait-outer",
        ) else {
            release_dispatch_output_stage(dispatch_context);
            abort_controlled_user_callbacks();
            return None;
        };
        record_completed_user_callback(completed_client, request, callback_status);
        USER_CALLBACK_REAL_RETURNS.fetch_add(1, Ordering::Relaxed);
        return Some(CompletedUserCallback::ServiceWaitSuspended {
            pending, callback_token, callback_context,
        });
    }
    if component.nested_restore_yield.is_some() || component.nested_restore_quarantined.is_some() {
        // Owned at any depth, like a service wait: the nested restore owner takes only this
        // completed callback's token (#1295).
        let Some(channel) = core::ptr::replace(
            core::ptr::addr_of_mut!(USER_CALLBACK_YIELDED_CHANNEL), None,
        ) else {
            panic!("nested restore pause lost its callback pump channel");
        };
        let callback_token = completed_frame.external_token();
        let pending = PendingNestedRestoreDispatch {
            snapshot: SuspendedPumpSnapshot {
                pump: component, channel, dispatch: dispatch_context,
                client: completed_context, callback_token: Some(callback_token),
                shared_resume: capture_shared_resume_snapshot(dispatch_context, completed_context),
                arg_snapshot_len, arg_snapshot,
            },
            origin: NestedRestoreOrigin {
                nested_user_callback, service_wait: false, outer_callback: None,
                registered_client: true,
                owner: hosted_call_owner(dispatch_context.dispatch_id, completed_context),
            },
        };
        let Some(callback_context) = stage_returned_user_callback_context(
            completed_frame, completed_context, request.api_index, component.result,
            return_rsp, b"nested-restore-outer",
        ) else {
            release_dispatch_output_stage(dispatch_context);
            abort_controlled_user_callbacks();
            return None;
        };
        record_completed_user_callback(completed_client, request, callback_status);
        USER_CALLBACK_REAL_RETURNS.fetch_add(1, Ordering::Relaxed);
        return Some(CompletedUserCallback::NestedRestoreSuspended {
            pending, callback_token, callback_context,
        });
    }
    let Ok(wait) = capture_dispatcher_wait(
        &component, dispatch_context, completed_context, nested_user_callback,
        arg_snapshot_len, arg_snapshot,
    ) else {
        release_dispatch_output_stage(dispatch_context);
        abort_controlled_user_callbacks();
        return None;
    };
    if let Some(wait) = wait {
        let phase: &[u8] = match wait {
            DispatcherWait::Provider(_) => b"provider-wait-outer",
            DispatcherWait::Lpc(_) => b"lpc-wait-outer",
        };
        let Some(callback_context) = stage_returned_user_callback_context(
            completed_frame, completed_context, request.api_index, component.result,
            return_rsp, phase,
        ) else {
            release_dispatch_output_stage(dispatch_context);
            abort_controlled_user_callbacks();
            return None;
        };
        record_completed_user_callback(completed_client, request, callback_status);
        USER_CALLBACK_REAL_RETURNS.fetch_add(1, Ordering::Relaxed);
        let callback_token = completed_frame.external_token();
        return Some(match wait {
            DispatcherWait::Provider(pending) => {
                print_str(b"[user-callback] B transferred callback return to provider wait\n");
                CompletedUserCallback::ProviderWaitSuspended {
                    pending, callback_token, callback_context,
                }
            }
            DispatcherWait::Lpc(pending) => {
                print_str(b"[user-callback] B transferred callback return to LPC wait\n");
                CompletedUserCallback::LpcWaitSuspended {
                    pending, callback_token, callback_context,
                }
            }
        });
    }
    if !component.completed {
        release_dispatch_output_stage(dispatch_context);
        abort_controlled_user_callbacks();
        print_str(b"[user-callback] B component continuation failed to complete\n");
        return None;
    }
    if !unwind_controlled_dispatch(request) {
        release_dispatch_output_stage(dispatch_context);
        abort_controlled_user_callbacks();
        print_str(b"[user-callback] dispatch continuation failed to unwind\n");
        return None;
    }
    unregister_win32k_dispatch_client(
        request.dispatch_id,
        request.client_pi,
        request.client_tid,
        request.client_badge,
    );
    // The client is about to resume in the ENCLOSING callback (or in its original syscall). This inner
    // callback's teardown — our own `restore_client_callback_window` above plus win32k's
    // `IntRestoreTebWndCallback` — can have left win32k's untranslated PWND in CLIENTINFO.CallbackWnd,
    // so restate the enclosing frame's bridged triple before the client runs again.
    reassert_top_client_callback_window(&identity);
    let Some(callback_context) = stage_returned_user_callback_context(
        completed_frame,
        completed_context,
        request.api_index,
        component.result,
        return_rsp,
        b"completed-outer",
    ) else {
        abort_controlled_user_callbacks();
        print_str(b"[user-callback] completed callback missing executable outer resume=0x");
        print_crash_hex64(completed_frame.outer_resume_ip());
        print_str(b"\n");
        release_dispatch_output_stage(dispatch_context);
        return None;
    };
    record_completed_user_callback(completed_client, request, callback_status);
    USER_CALLBACK_REAL_RETURNS.fetch_add(1, Ordering::Relaxed);
    let depth = (&*core::ptr::addr_of!(USER_CALLBACK_ACTIVE)).len() as u64;
    if callback_trace
        && crate::steady_trace::admit(crate::steady_trace::Stream::UserCallback, &[b"restored", &depth.to_le_bytes()])
    {
        print_str(b"[user-callback] B completed; restored A with result in RAX depth=");
        print_u64(depth);
        print_str(b"\n");
    }
    let mut outer_dispatch = CompletedWin32kDispatch::new(
        dispatch_context.ssn,
        dispatch_context.args,
        dispatch_context.caller_sp,
        component.result,
    );
    outer_dispatch.dispatch_context = Some(dispatch_context);
    outer_dispatch.arg_client = Some(shared_page_client_identity(completed_context));
    outer_dispatch.logical_caller = completed_logical_caller;
    outer_dispatch.dispatch_return = component.dispatch_return;
    outer_dispatch.batch_records = completed_gdi_batch_records(
        component.dispatch_return, component.result, component.completed,
    );
    crate::service_sec_image::win32k_staged_output::capture_completed(dispatch_context.dispatch_id);
    if dispatch_context.paint_output.is_some() {
        capture_paint_dispatch_output(dispatch_context, &mut outer_dispatch);
    } else if matches!(
        dispatch_context.ssn,
        nt_user_callback::NTUSER_GET_MESSAGE_SSN | nt_user_callback::NTUSER_PEEK_MESSAGE_SSN
    ) {
        // The provider publishes output validity only after the real outer handler returns. Bind
        // those bytes from this dispatch's retained lease before releasing it; nested callbacks use
        // different leases and therefore cannot overwrite the parked MSG.
        if let Some(stage) = dispatch_context.output_stage {
            match published_win32k_output_length(stage) {
                Some(len) => {
                    outer_dispatch.provider_output_len = len;
                    if len != 0 {
                        let _ = outer_dispatch
                            .capture_arg_snapshot_from(stage.provider_pointer, u64::from(len));
                    }
                }
                None => outer_dispatch.provider_output_len = u32::MAX,
            }
            let _ = release_win32k_message_stage(stage);
        } else {
            outer_dispatch.provider_output_len = u32::MAX;
        }
    } else if dispatch_context.ssn == nt_user_callback::NTUSER_DISPATCH_MESSAGE_SSN {
        let frame_snapshot_len = completed_frame.arg_snapshot_len() as usize;
        if frame_snapshot_len != 0 {
            let snapshot = &completed_frame.arg_snapshot()[..frame_snapshot_len];
            let _ = outer_dispatch.set_arg_snapshot(snapshot);
        }
    } else if dispatch_context.ssn == win32k_subsystem::SSN_NT_USER_INITIALIZE
        && component.result == 0
    {
        let _ = capture_resumed_userconnect_snapshot(
            &mut outer_dispatch,
            completed_frame.arg_snapshot_len(),
            completed_frame.arg_snapshot(),
        );
    } else {
        release_dispatch_output_stage(dispatch_context);
    }
    Some(CompletedUserCallback::Completed {
        outer_dispatch: Some(outer_dispatch),
        callback_context,
    })
}

unsafe fn win32k_client_cap_bank_map_page_table(
    handler: &mut ExecNtHandler,
    pml4: u64,
    pi: usize,
    vaddr: u64,
    label: &[u8],
    index: u64,
) -> bool {
    if let Err(status) = ensure_process_user_page_table(handler, pi, vaddr, pml4) {
        WIN32K_CLIENT_CAP_BANK_FAILS.fetch_add(1, Ordering::Relaxed);
        print_str(b"[win32k-svc] failed to map ");
        print_str(label);
        print_str(b" page table for pi=");
        print_u64(pi as u64);
        print_str(b" index=0x");
        print_hex(index as u32);
        print_str(b" status=0x");
        print_hex(status);
        print_str(b"\n");
        return false;
    }
    true
}

pub(crate) fn win32k_client_cap_bank_stats() -> (u64, u64, u64, u64, u64) {
    let (live, entries, processes, segments, failures) = client_cap_bank::stats();
    (live, entries, processes, segments,
        failures.saturating_add(WIN32K_CLIENT_CAP_BANK_FAILS.load(Ordering::Relaxed)))
}

pub(crate) fn win32k_client_cap_bank_is_empty(pi: usize) -> bool {
    client_cap_bank::is_empty(pi)
}

pub(crate) unsafe fn map_provider_section_client_page(
    request: nt_user_host::provider_alias_bank::ProviderAliasRequest,
) -> Result<nt_user_host::provider_alias_bank::ProviderAliasHandle,
    nt_user_host::provider_alias_bank::BankError> {
    client_cap_bank::map_with_handle(request)
}

pub(crate) fn provider_section_client_page_handle(
    request: nt_user_host::provider_alias_bank::ProviderAliasRequest,
) -> Option<nt_user_host::provider_alias_bank::ProviderAliasHandle> {
    client_cap_bank::handle_for_exact_request(request)
}

pub(crate) unsafe fn unmap_provider_section_client_page(
    request: nt_user_host::provider_alias_bank::ProviderAliasRequest,
    handle: nt_user_host::provider_alias_bank::ProviderAliasHandle,
) -> Result<(), nt_user_host::provider_alias_bank::BankError> {
    client_cap_bank::release_page_exact(request, handle)
}

pub(crate) fn provider_alias_owns_root_cap(cap: u64) -> bool {
    client_cap_bank::owns_root_cap(cap)
}

pub(crate) unsafe fn release_win32k_client_cap_bank(candidate: nt_user_host::ProcessDeletionCandidate) -> bool {
    if client_cap_bank::release(candidate).is_err() {
        return false;
    }
    let pi = candidate.pi;
    if pi < 64 {
        let bit = !(1u64 << pi);
        GDI_SHARED_TABLE_MAPPED.fetch_and(bit, Ordering::Relaxed);
        crate::win32k_session_views::forget_client(pi);
        (&mut *core::ptr::addr_of_mut!(SESSION_VIEW_CLIENTS))[pi] = None;
    }
    true
}

/// The process each client's session-view aliases were made for. A release must name the exact
/// alias request, so the identity is fixed when the client is admitted.
static mut SESSION_VIEW_CLIENTS: [Option<(nt_user_host::process_identity::ProcessIdentity, u64)>; 64] =
    [None; 64];
static SESSION_VIEW_CLIENTS_ANNOUNCED: AtomicU64 = AtomicU64::new(0);

/// Project win32k's session views (the global USER heap, where gpsi, gHandleTable and the handle
/// entries live, and every desktop heap) read-only into GUI client `pi` at
/// [`win32k_subsystem::CSRSS_W32_SHARED_VA`]. Every committed page is aliased before this
/// returns the server-to-client delta; later commits are pushed to the client as they happen.
pub(crate) unsafe fn map_win32k_user_heap_into_client(
    handler: &mut ExecNtHandler,
    pml4: u64,
    pi: usize,
) -> Option<u64> {
    if pi >= 64 || pml4 == 0 || handler.process_vspaces.get(pi).copied() != Some(pml4) {
        return None;
    }
    let process = session_view_client_target(handler, pi)?;
    let clients = &mut *core::ptr::addr_of_mut!(SESSION_VIEW_CLIENTS);
    match clients[pi] {
        Some(admitted) if admitted != (process, pml4) => return None,
        Some(_) => {}
        None => {
            client_cap_bank::admit_process(pi, process).ok()?;
            clients[pi] = Some((process, pml4));
        }
    }
    let delta = crate::win32k_session_views::map_into_client(handler, pi)?;
    let bit = 1u64 << pi;
    if SESSION_VIEW_CLIENTS_ANNOUNCED.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        print_str(b"[win32k-svc] RO-mapped win32k session views into pi 0x");
        print_hex(pi as u32);
        print_str(b" @0x");
        print_hex(win32k_subsystem::CSRSS_W32_SHARED_VA as u32);
        print_str(b" (delta=0x");
        print_hex((delta >> 32) as u32);
        print_hex(delta as u32);
        print_str(b") committed-pages=");
        print_u64(crate::win32k_session_views::committed_pages());
        print_str(b"\n");
    }
    Some(delta)
}

/// The live process identity of client `pi`, when its VSpace is the one recorded for it.
unsafe fn session_view_client_target(
    handler: &mut ExecNtHandler,
    pi: usize,
) -> Option<nt_user_host::process_identity::ProcessIdentity> {
    let process = handler.capture_process_identity(pi)?;
    let generation = match process.generation {
        nt_user_host::process_identity::ProcessGeneration::Hosted(generation)
        | nt_user_host::process_identity::ProcessGeneration::Temporary(generation) => generation,
    };
    let pml4 = handler.process_vspaces.get(pi).copied()?;
    if pml4 == 0 || handler.process_vspace_caps.get(pi).flatten()
        .is_none_or(|owner| owner.pml4 != pml4 || owner.generation != generation)
    {
        return None;
    }
    Some(process)
}

fn session_view_alias_request(
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
    pml4: u64,
    page: nt_memory_manager::session_view_band::CommittedPage,
) -> nt_user_host::provider_alias_bank::ProviderAliasRequest {
    nt_user_host::provider_alias_bank::ProviderAliasRequest {
        pi,
        process,
        page: page.address - crate::win32k_session_views::CLIENT_DELTA,
        pml4,
        source_frame: page.frame,
        rights: 2 | PAGE_EXECUTE_NEVER,
    }
}

/// Alias one committed session-view page read-only in admitted client `pi`.
pub(crate) unsafe fn map_session_view_page_into_client(
    handler: &mut ExecNtHandler,
    pi: usize,
    page: nt_memory_manager::session_view_band::CommittedPage,
) -> bool {
    let Some(Some((process, pml4))) = (&*core::ptr::addr_of!(SESSION_VIEW_CLIENTS)).get(pi).copied()
    else {
        return false;
    };
    if session_view_client_target(handler, pi) != Some(process)
        || handler.process_vspaces.get(pi).copied() != Some(pml4)
    {
        return false;
    }
    let request = session_view_alias_request(pi, process, pml4, page);
    if hosted_thread_memory_access(pi as u64, request.page, 0x1000).is_err()
        || !win32k_client_cap_bank_map_page_table(
            handler, pml4, pi, request.page & !0x1f_ffff, b"win32k session view",
            (request.page - win32k_subsystem::CSRSS_W32_SHARED_VA) >> 21,
        )
    {
        return false;
    }
    if client_cap_bank::map_with_handle(request).is_err() {
        WIN32K_CLIENT_CAP_BANK_FAILS.fetch_add(1, Ordering::Relaxed);
        print_str(b"[win32k-svc] failed to alias session view page for pi=");
        print_u64(pi as u64);
        print_str(b" page=0x");
        print_hex_u64(request.page);
        print_str(b"\n");
        return false;
    }
    true
}

/// Remove client `pi`'s alias of a session-view page whose Section is being deleted.
pub(crate) unsafe fn release_session_view_page_from_client(
    pi: usize,
    page: nt_memory_manager::session_view_band::CommittedPage,
) -> bool {
    let Some(Some((process, pml4))) = (&*core::ptr::addr_of!(SESSION_VIEW_CLIENTS)).get(pi).copied()
    else {
        return false;
    };
    let request = session_view_alias_request(pi, process, pml4, page);
    client_cap_bank::handle_for_exact_request(request)
        .is_some_and(|handle| client_cap_bank::release_page_exact(request, handle).is_ok())
}

/// Resolve the real `GDI_MapHandleTable` result from the target PEB and verify that it names a
/// generation-exact canonical Section alias. The Section broker owns its page caps and lifetime;
/// this bridge only publishes its coherent server base for GDI handle validation.
pub(crate) unsafe fn map_gdi_shared_handle_table_into_client(
    handler: &mut ExecNtHandler,
    pml4: u64,
    pi: usize,
) -> u64 {
    if handler.process_vspaces.get(pi).copied() != Some(pml4) || pml4 == 0 {
        return 0;
    }
    let Some(pid) = handler.pm_pid_for_pi(pi) else { return 0; };
    let Ok(process) = handler.pm.query_process_basic(pid, u64::MAX) else { return 0; };
    let Some(field) = process.peb_base_address.checked_add(0xf8) else { return 0; };
    let mut bytes = [0u8; 8];
    if handler.process_memory_read_status(pi, field, &mut bytes).is_err() {
        return 0;
    }
    let client_base = u64::from_le_bytes(bytes);
    let Some((server_base, size)) =
        crate::provider_mm_section_objects::server_view_for_client_alias(handler, pi, client_base)
    else { return 0; };
    if size < win32k_subsystem::GDI_HANDLE_COUNT * win32k_subsystem::GDI_TABLE_ENTRY_SIZE {
        return 0;
    }
    core::ptr::write_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_GDI_TABLE_BASE) as *mut u64,
        server_base,
    );
    core::ptr::write_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_GDI_TABLE_SIZE) as *mut u64,
        size,
    );
    if pi < 64
        && GDI_SHARED_TABLE_MAPPED.fetch_or(1u64 << pi, Ordering::Relaxed) & (1u64 << pi) == 0
    {
        print_str(b"[win32k-svc] GDI handle table uses canonical Section alias in pi 0x");
        print_hex(pi as u32);
        print_str(b" bytes=0x");
        print_hex(size as u32);
        print_str(b" client-table=0x");
        print_hex((client_base >> 32) as u32);
        print_hex(client_base as u32);
        print_str(b"\n");
    }
    client_base
}

// --- win32k cross-AS client-memory sharing (the authentic "win32k shares the caller's user AS") ---
// win32k-side paging structures provisioned for the shared client window, and pages already mapped,
// keyed by a level-tagged aligned index. Hosted client VAs can overlap win32k's high PML4 slot, so
// the sparse pager treats `DeleteFirst` while mapping a paging structure as "that level already
// exists" and only records levels whose map was observed to succeed or already be present.
static mut W32_CLIENT_SEEN: Option<Vec<u64>> = None;
const SEL4_FAILED_LOOKUP: u64 = 6;
const SEL4_DELETE_FIRST: u64 = 8;
static W32_PAGING_REPAIR_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static W32_PAGING_REPAIR_SUCCESSES: AtomicU64 = AtomicU64::new(0);

unsafe fn w32_client_seen_mut() -> &'static mut Vec<u64> {
    let slot = &mut *core::ptr::addr_of_mut!(W32_CLIENT_SEEN);
    if slot.is_none() {
        *slot = Some(Vec::new());
    }
    slot.as_mut().unwrap()
}

pub(crate) unsafe fn w32_seen(key: u64) -> bool {
    (&*core::ptr::addr_of!(W32_CLIENT_SEEN))
        .as_ref()
        .is_some_and(|entries| entries.iter().any(|entry| *entry == key))
}

pub(crate) unsafe fn w32_mark(key: u64) {
    let entries = w32_client_seen_mut();
    if entries.iter().any(|entry| *entry == key) {
        return;
    }
    if entries.try_reserve(1).is_err() {
        print_str(b"[w32paging] seen-set allocation failed key=0x");
        print_hex((key >> 32) as u32);
        print_hex(key as u32);
        print_str(b"\n");
        return;
    }
    entries.push(key);
}

unsafe fn w32_forget(key: u64) -> bool {
    let entries = w32_client_seen_mut();
    let mut i = 0usize;
    let mut removed = false;
    while i < entries.len() {
        if entries[i] == key {
            entries.swap_remove(i);
            removed = true;
        } else {
            i += 1;
        }
    }
    removed
}

unsafe fn w32_client_paging_keys(page: u64) -> (u64, u64, u64) {
    (
        (1u64 << 60) | (page >> 39),
        (2u64 << 60) | (page >> 30),
        (3u64 << 60) | (page >> 21),
    )
}

unsafe fn w32_forget_client_paging(page: u64) {
    let (pdpt, pd, pt) = w32_client_paging_keys(page);
    let removed = (w32_forget(pt) as u64) + (w32_forget(pd) as u64) + (w32_forget(pdpt) as u64);
    if W32_PAGING_REPAIR_ATTEMPTS.fetch_add(1, Ordering::Relaxed) < 16 {
        print_str(b"[w32paging] stale hierarchy suspected page=0x");
        print_hex((page >> 32) as u32);
        print_hex(page as u32);
        print_str(b" forgot=");
        print_u64(removed);
        print_str(b"\n");
    }
}

unsafe fn ensure_w32_paging_level(
    key: u64,
    object_type: u64,
    map_label: u64,
    page: u64,
    w_pml4: u64,
    level: &[u8],
) -> bool {
    if w32_seen(key) {
        return true;
    }
    let slot = alloc_slot();
    let retype = untyped_retype_r(CAP_INIT_UNTYPED, object_type, PAGING_BITS, 1, slot);
    if retype != 0 {
        print_str(b"[w32paging] retype ");
        print_str(level);
        print_str(b" failed page=0x");
        print_hex((page >> 32) as u32);
        print_hex(page as u32);
        print_str(b" error=");
        print_u64(retype);
        print_str(b"\n");
        let _ = cnode_delete_recycle_r(slot);
        return false;
    }
    let map = paging_struct_map_r(slot, map_label, page, w_pml4);
    if map == 0 {
        w32_mark(key);
        return true;
    }
    let _ = cnode_delete_recycle_r(slot);
    if map == SEL4_DELETE_FIRST {
        w32_mark(key);
        return true;
    }
    print_str(b"[w32paging] map ");
    print_str(level);
    print_str(b" failed page=0x");
    print_hex((page >> 32) as u32);
    print_hex(page as u32);
    print_str(b" error=");
    print_u64(map);
    print_str(b"\n");
    false
}
/// Ensure win32k's VSpace has a PDPT/PD/PT chain covering `page` (each created once, tracked in
/// W32_CLIENT_SEEN). Used both for FOREIGN client pages (PML4[0/1], fresh hierarchy) AND for
/// win32k-OWN demand-mapped regions (the demand-mapped pool at 0x0A00, whose 2 MiB PTs don't exist
/// yet). Returns false when a required paging-structure map really failed.
pub(crate) unsafe fn ensure_w32_client_paging(page: u64, w_pml4: u64) -> bool {
    let (k_pdpt, k_pd, k_pt) = w32_client_paging_keys(page);
    if !ensure_w32_paging_level(
        k_pdpt,
        OBJ_X86_PDPT,
        LBL_X86_PDPT_MAP,
        page,
        w_pml4,
        b"pdpt",
    ) {
        return false;
    }
    if !ensure_w32_paging_level(
        k_pd,
        OBJ_X86_PAGE_DIRECTORY,
        LBL_X86_PAGE_DIRECTORY_MAP,
        page,
        w_pml4,
        b"pd",
    ) {
        return false;
    }
    ensure_w32_paging_level(
        k_pt,
        OBJ_X86_PAGE_TABLE,
        LBL_X86_PAGE_TABLE_MAP,
        page,
        w_pml4,
        b"pt",
    )
}

#[path = "win32k_attach.rs"]
mod client_attach;
pub(crate) fn client_attachment_switches() -> u64 {
    client_attach::ATTACH_SWITCHES.load(Ordering::Relaxed)
}
pub(crate) use client_attach::*;
#[path = "win32k_process_attach_root.rs"]
mod process_attach_root;
pub(crate) use process_attach_root::service_process_attach;
pub(crate) use process_attach_root::retire_thread_attach;
pub(crate) use process_attach_root::retire_kernel_attach;
pub(crate) use process_attach_root::current_query_process;
pub(crate) use process_attach_root::select_effective_kernel;


/// Checked system-image loading owns its mappings and opaque module allocation independently.
#[path = "win32k_image_loader.rs"]
pub(crate) mod image_loader;
#[cfg(feature = "source-irp-integration")]
#[path = "source_irp_integration.rs"]
pub(crate) mod source_irp_integration;
unsafe fn driver_image_frame_count(src_va: u64) -> Option<u64> {
    let e = core::ptr::read_unaligned((src_va + 0x3c) as *const u32) as u64;
    let nt = src_va.checked_add(e)?;
    if core::ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
        return None;
    }
    let file_hdr = nt + 4;
    let opt = file_hdr + 20;
    let size_of_image = core::ptr::read_unaligned((opt + 56) as *const u32) as u64;
    if size_of_image == 0 {
        return None;
    }
    let frames = size_of_image.checked_add(0x0fff)? / 0x1000;
    if frames == 0 {
        return None;
    }
    Some(frames)
}

fn reserve_win32k_static_import_va(next_va: &mut u64, frames: u64) -> Option<u64> {
    let bytes = frames.checked_mul(0x1000)?;
    let aligned = next_va
        .checked_add(WIN32K_STATIC_IMPORT_ALIGN - 1)
        .map(|v| v & !(WIN32K_STATIC_IMPORT_ALIGN - 1))?;
    let end = aligned.checked_add(bytes)?;
    if end > WIN32K_STATIC_IMPORT_LIMIT_VA {
        return None;
    }
    *next_va = end;
    Some(aligned)
}


pub(crate) fn win32k_static_import_loader_proofs() -> (u64, u64, u64, u64) {
    (
        WIN32K_STATIC_IMPORT_DEPENDENCIES.load(Ordering::Relaxed),
        WIN32K_STATIC_IMPORTS_LOADED.load(Ordering::Relaxed),
        WIN32K_STATIC_IMPORT_IAT_PATCHES.load(Ordering::Relaxed),
        WIN32K_STATIC_IMPORT_FAILURES.load(Ordering::Relaxed),
    )
}

/// Host win32k's non-native static import DLLs into win32k's VSpace and patch win32k's IAT against
/// their real export tables. The dependency names come from win32k's own PE import descriptors;
/// native imports stay bound to the ntoskrnl/hal trampoline registry.
pub(crate) unsafe fn load_win32k_static_import_drivers(host_pml4: u64) {
    WIN32K_STATIC_IMPORT_DEPENDENCIES.store(0, Ordering::Relaxed);
    WIN32K_STATIC_IMPORTS_LOADED.store(0, Ordering::Relaxed);
    WIN32K_STATIC_IMPORT_IAT_PATCHES.store(0, Ordering::Relaxed);
    WIN32K_STATIC_IMPORT_FAILURES.store(0, Ordering::Relaxed);

    let Some(fs) = exec_fs() else {
        print_str(b"[win32k-svc] static win32k imports unavailable - executive FS not mounted\n");
        WIN32K_STATIC_IMPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
        return;
    };

    let mut dep_index = 0usize;
    let mut next_static_import_va = WIN32K_STATIC_IMPORT_BASE_VA;
    loop {
        let mut dll_leaf = [0u8; 32];
        let Some(dll_len) =
            win32k_subsystem::win32k_static_import_dependency(dep_index, &mut dll_leaf)
        else {
            break;
        };
        let dll = &dll_leaf[..dll_len];
        WIN32K_STATIC_IMPORT_DEPENDENCIES.fetch_add(1, Ordering::Relaxed);

        let mut path = [0u8; 64];
        let Some(path_len) = system32_driver_path(dll, &mut path) else {
            print_str(b"[win32k-svc] static win32k import leaf rejected: ");
            print_str(dll);
            print_str(b"\n");
            WIN32K_STATIC_IMPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
            dep_index += 1;
            continue;
        };
        print_str(b"[win32k-svc] loading static win32k import ");
        print_str(dll);
        print_str(b" from ");
        print_str(&path[..path_len]);
        print_str(b"\n");
        let Some((src, file_size)) = load_file_to_pool(&fs, &path[..path_len]) else {
            print_str(b"[win32k-svc] static win32k import not found: ");
            print_str(&path[..path_len]);
            print_str(b"\n");
            WIN32K_STATIC_IMPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
            dep_index += 1;
            continue;
        };
        let Some(image_frames) = driver_image_frame_count(src) else {
            print_str(b"[win32k-svc] static win32k import PE rejected: ");
            print_str(&path[..path_len]);
            print_str(b"\n");
            WIN32K_STATIC_IMPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
            dep_index += 1;
            continue;
        };
        let Some(image_va) =
            reserve_win32k_static_import_va(&mut next_static_import_va, image_frames)
        else {
            print_str(b"[win32k-svc] static win32k import allocation failed: ");
            print_str(dll);
            print_str(b" frames=");
            print_u64(image_frames);
            print_str(b"\n");
            WIN32K_STATIC_IMPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
            dep_index += 1;
            continue;
        };
        match image_loader::load_one_driver_result(src, file_size, core::str::from_utf8(dll).unwrap_or(""), image_va, image_frames, host_pml4) {
            Ok((entry, _expdir, len)) => {
                let _ = register_system_module(&path[..path_len], image_va, len);
                let patched = win32k_subsystem::patch_win32k_static_import(dll, image_va);
                print_str(b"[win32k-svc] hosted static win32k import ");
                print_str(dll);
                print_str(b": file_size=");
                print_u64(file_size as u64);
                print_str(b" entry_rva=0x");
                print_hex(entry);
                print_str(b" len=0x");
                print_hex(len);
                print_str(b" base=0x");
                print_hex((image_va >> 32) as u32);
                print_hex(image_va as u32);
                print_str(b" frames=");
                print_u64(image_frames);
                print_str(b" iat-patched=");
                print_u64(patched as u64);
                print_str(b"\n");
                if patched == 0 {
                    WIN32K_STATIC_IMPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
                } else {
                    WIN32K_STATIC_IMPORTS_LOADED.fetch_add(1, Ordering::Relaxed);
                    WIN32K_STATIC_IMPORT_IAT_PATCHES.fetch_add(patched as u64, Ordering::Relaxed);
                }
            }
            Err(failure) => {
                print_str(b"[win32k-svc] static win32k import load failed: ");
                print_str(dll);
                print_str(b" status=0x");
                print_hex(failure.ntstatus() as u32);
                print_str(b"\n");
                WIN32K_STATIC_IMPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
            }
        }
        dep_index += 1;
    }
}

fn system32_driver_leaf_is_safe(driver_leaf: &[u8]) -> bool {
    !driver_leaf.is_empty()
        && driver_leaf.iter().copied().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.'
        })
        && !driver_leaf.windows(2).any(|w| w == b"..")
}


fn system32_driver_path(driver_leaf: &[u8], out: &mut [u8]) -> Option<usize> {
    if !system32_driver_leaf_is_safe(driver_leaf) {
        return None;
    }
    let prefix = crate::installed_layout::SYSTEM32_PREFIX;
    let len = prefix.len().checked_add(driver_leaf.len())?;
    if len > out.len() {
        return None;
    }
    out[..prefix.len()].copy_from_slice(prefix);
    out[prefix.len()..prefix.len() + driver_leaf.len()].copy_from_slice(driver_leaf);
    Some(len)
}


fn executive_win32k_client() -> Win32kClientContext {
    let pi = W32_CLIENT_PI.load(Ordering::Relaxed) as u32;
    let (system_sid, system_sid_len) = local_system_sid_native();
    Win32kClientContext {
        pi,
        generation: 0,
        logical_caller: None,
        pid: 0,
        badge: 0,
        tid: 0,
        tcb: 0,
        eprocess: 0,
        ethread: 0,
        role: None,
        process_role: None,
        top_badge: 0,
        // Executive commands have no hosted caller TEB; retain the selected provider context.
        teb: 0,
        peb_mirror: 0,
        scratch_base: crate::EXECUTIVE_WIN32K_SCRATCH_BASE,
        token_authentication_id: SYSTEM_TOKEN_AUTHENTICATION_ID,
        token_user_sid: system_sid,
        token_user_sid_len: system_sid_len,
    }
}

/// Dispatch one win32k SSN (>= 0x1000) into the parked win32k component and run its fault-service
/// loop until the handler completes. The typed outcome preserves the result and completion bit.
pub(crate) unsafe fn win32k_dispatch(ssn: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> Win32kDispatchOutcome {
    win32k_dispatch_wide_with_completion_args_and_kind(
        ssn,
        a0,
        a1,
        a2,
        a3,
        0,
        &[],
        [a0, a1, a2, a3],
        None,
        None,
        executive_win32k_client(),
        win32k_subsystem::WIN32K_REQUEST_SSDT,
        false,
    )
}

/// The Win32 job REMOVE_PROCESS callout is a distinct provider effect before Ps
/// PROCESS_EXIT. Preserve its own exact pre-publication refusal instead of reducing an
/// incomplete dispatch to STATUS_DEVICE_NOT_READY and replaying the job callout.
pub(crate) unsafe fn win32k_dispatch_job_remove_observed(
    job: u64, callout: u64, w32process: u64,
) -> Win32kDispatchEvidence {
    let client = executive_win32k_client();
    let provisional_for = |dispatch_id| nt_user_callback::SharedPageProvisionalIdentity {
        dispatch_id,
        client: shared_page_client_identity(client),
        request_ssn: win32k_subsystem::SSN_WIN32_JOB_CALLOUT,
        request_kind: win32k_subsystem::WIN32K_REQUEST_SSDT,
    };
    let Some(dispatch_id) = next_win32k_dispatch_id() else {
        return Win32kDispatchEvidence {
            observed: Win32kDispatchWithReceipt {
                outcome: (0xC000_009Au64, false).into(),
                dispatch_return: None, pre_entry_busy: None,
            },
            provisional: provisional_for(0), provider_entered: false,
            dispatch_context_present: false,
        };
    };
    let mut entered = false;
    let mut context = None;
    let mut pre_entry_busy = None;
    let outcome = win32k_dispatch_wide_observed_inner(
        dispatch_id, win32k_subsystem::SSN_WIN32_JOB_CALLOUT,
        job, callout, w32process, 0, 0, &[], [job, callout, w32process, 0],
        None, None, client, win32k_subsystem::WIN32K_REQUEST_SSDT, false,
        Some(&mut entered), None, None, None, Some(&mut context),
        Some(&mut pre_entry_busy), DispatchMode::Standard,
    );
    Win32kDispatchEvidence {
        observed: Win32kDispatchWithReceipt {
            outcome, dispatch_return: None, pre_entry_busy,
        },
        provisional: provisional_for(dispatch_id), provider_entered: entered,
        dispatch_context_present: context.is_some(),
    }
}

pub(crate) type SourcePnpTerminalDispatch =
    nt_io_manager::source_terminal::SourceTerminalDispatch<crate::win32k_pump_owner::SourcePumpRetained>;

enum DispatchMode<'a> {
    Standard,
    Source(&'a mut Option<crate::win32k_pump_owner::SourcePumpRetained>),
}

struct SourceReturnClaim<'a> {
    ticket: crate::win32k_pump_owner::PumpTicket,
    context: crate::win32k_pump_owner::PumpContext,
    out: &'a mut Option<crate::win32k_pump_owner::SourcePumpRetained>,
}

pub(crate) unsafe fn dispatch_source_pnp_terminal(
    packet_va: u64,
    len: u64,
) -> SourcePnpTerminalDispatch {
    dispatch_source_terminal(
        packet_va, len,
        win32k_subsystem::WIN32K_REQUEST_SOURCE_PNP_TERMINAL,
    )
}

pub(crate) unsafe fn dispatch_source_fsd_terminal(
    packet_va: u64,
    len: u64,
) -> SourcePnpTerminalDispatch {
    dispatch_source_terminal(
        packet_va, len, win32k_subsystem::WIN32K_REQUEST_SOURCE_FSD_TERMINAL,
    )
}

pub(crate) type SourceIoctlTerminalDispatch = SourcePnpTerminalDispatch;

pub(crate) unsafe fn dispatch_source_ioctl_terminal(
    packet_va: u64,
    len: u64,
) -> SourceIoctlTerminalDispatch {
    dispatch_source_terminal(
        packet_va, len, win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL,
    )
}

unsafe fn dispatch_source_terminal(
    packet_va: u64,
    len: u64,
    request_kind: u64,
) -> SourcePnpTerminalDispatch {
    let Some(dispatch_id) = next_win32k_dispatch_id() else {
        return SourcePnpTerminalDispatch::NotEntered(0xC000_009Au32 as i32);
    };
    let selected_ioctl = request_kind == win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL;
    if selected_ioctl && !crate::spawn_hosts::shared_ingress::owner::runtime::nested::register_selected_source_ioctl_dispatch(
        dispatch_id, packet_va, len,
    ) {
        return SourcePnpTerminalDispatch::NotEntered(0xC000_000Du32 as i32);
    }
    let mut entered = false;
    let mut retained = None;
    let Win32kDispatchOutcome::Known { value: result, completed } = win32k_dispatch_wide_observed_inner(
        dispatch_id, 0, packet_va, len, 0, 0, 0, &[], [packet_va, len, 0, 0],
        None, None, executive_win32k_client(), request_kind,
        false, Some(&mut entered), None, None, None, None, None, DispatchMode::Source(&mut retained),
    );
    if let Some(owner) = retained { return SourcePnpTerminalDispatch::Retained(owner); }
    if selected_ioctl {
        crate::spawn_hosts::shared_ingress::owner::runtime::nested::finish_selected_source_ioctl_dispatch(
            dispatch_id,
        );
    }
    let status = result as u32 as i32;
    if completed {
        SourcePnpTerminalDispatch::Returned(status)
    } else if entered {
        SourcePnpTerminalDispatch::Indeterminate(status)
    } else {
        SourcePnpTerminalDispatch::NotEntered(status)
    }
}

unsafe fn quarantine_source_terminal_route(channel: &crate::spawn_hosts::PumpChannel) {
    if let Some(route) = channel.ingress_route {
        let _ = crate::spawn_hosts::shared_ingress::owner::runtime::quarantine(route);
    }
}

unsafe fn physical_win32k_lane_ordinal(
    lane: nt_component_suspension::LaneHandle,
) -> Option<usize> {
    let physical = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()?
        .iter().find(|physical| physical.handle == Some(lane))?;
    let ordinal = usize::try_from(physical.worker_ordinal.unwrap_or(0)).ok()?;
    if ordinal >= win32k_subsystem::WIN32K_LANE_CAPACITY + 1 { return None; }
    Some(ordinal)
}

unsafe fn retained_initial_pump_slot(
    lane: nt_component_suspension::LaneHandle,
) -> Option<*mut Option<crate::win32k_pump_owner::SourcePumpRetained>> {
    let ordinal = physical_win32k_lane_ordinal(lane)?;
    Some(core::ptr::addr_of_mut!(WIN32K_RETAINED_INITIAL_PUMPS)
        .cast::<Option<crate::win32k_pump_owner::SourcePumpRetained>>()
        .add(ordinal))
}

unsafe fn reserve_callback_resume(
    frame: nt_user_callback::ActiveCallbackFrame,
) -> Option<CallbackResumeClaim> {
    let lane = frame.dispatch_context().lane;
    let ordinal = physical_win32k_lane_ordinal(lane)?;
    let callback_token = frame.external_token();
    let key = nt_user_host::callback_resume_owner::CallbackResumeKey {
        lane, dispatch_id: frame.dispatch_context().dispatch_id, callback_token,
    };
    let offered = core::ptr::addr_of!(CALLBACK_RESUME_OFFERED)
        .cast::<Option<CallbackResumeOffered>>().add(ordinal);
    if (*offered).is_some() { return None; }
    (&mut *core::ptr::addr_of_mut!(CALLBACK_RESUME_REFUSALS))
        .reserve(ordinal, key, frame).ok()?;
    Some(CallbackResumeClaim { ordinal, key, frame })
}

unsafe fn transfer_popped_callback_resume(
    claim: CallbackResumeClaim,
    frame: nt_user_callback::ActiveCallbackFrame,
) -> bool {
    (&mut *core::ptr::addr_of_mut!(CALLBACK_RESUME_REFUSALS))
        .accept_pop(claim.ordinal, claim.key, frame).is_ok()
}

unsafe fn retain_callback_resume_refusal(
    claim: CallbackResumeClaim,
    channel: crate::spawn_hosts::PumpChannel,
    pump: crate::spawn_hosts::PumpResult,
) -> bool {
    let current_reply_cap = channel.ingress_route.and_then(|route|
        crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(route).ok()
    ).unwrap_or(0);
    let retained = (&mut *core::ptr::addr_of_mut!(CALLBACK_RESUME_REFUSALS))
        .retain_refusal(claim.ordinal, claim.key, channel, pump, pump.reply_cap).is_ok();
    let mut offered_retained = false;
    if !retained {
        let slot = core::ptr::addr_of_mut!(CALLBACK_RESUME_OFFERED)
            .cast::<Option<CallbackResumeOffered>>().add(claim.ordinal);
        if (*slot).is_none() {
            *slot = Some(CallbackResumeOffered {
                key: claim.key, frame: claim.frame, channel, pump,
                current_reply_cap, provider_reply_cap: pump.reply_cap,
                outer_reply_cap: None,
            });
            offered_retained = true;
        }
    }
    quarantine_source_terminal_route(&channel);
    retained || offered_retained
}

unsafe fn callback_resume_refusal_retained(claim: CallbackResumeClaim) -> bool {
    use nt_user_host::callback_resume_owner::CallbackResumePhase;
    let bank_retained = (&*core::ptr::addr_of!(CALLBACK_RESUME_REFUSALS))
        .get(claim.ordinal).is_some_and(|row|
            row.key() == claim.key && row.phase() == CallbackResumePhase::Refused
                && row.channel().is_some() && row.pump().is_some());
    bank_retained || (*core::ptr::addr_of!(CALLBACK_RESUME_OFFERED)
        .cast::<Option<CallbackResumeOffered>>().add(claim.ordinal))
        .as_ref().is_some_and(|offered| offered.key == claim.key
            && offered.frame == claim.frame
            && offered.provider_reply_cap == offered.pump.reply_cap
            && offered.channel.tcb != 0)
}

/// The service loop owns this distinct NtCallbackReturn Reply until the exact refused
/// callback row accepts it. A duplicate or foreign attachment leaves both Replies retained.
pub(crate) unsafe fn retain_callback_outer_reply(
    lane: nt_component_suspension::LaneHandle,
    callback_token: u64,
    outer_reply_cap: u64,
) -> bool {
    if outer_reply_cap == 0 { return false; }
    let Some(ordinal) = physical_win32k_lane_ordinal(lane) else { return false; };
    let offered = core::ptr::addr_of_mut!(CALLBACK_RESUME_OFFERED)
        .cast::<Option<CallbackResumeOffered>>().add(ordinal);
    if let Some(offered) = (*offered).as_mut() {
        if offered.key.lane != lane || offered.key.callback_token != callback_token
            || offered.outer_reply_cap.is_some()
        { return false; }
        offered.outer_reply_cap = Some(outer_reply_cap);
        return true;
    }
    let bank = &mut *core::ptr::addr_of_mut!(CALLBACK_RESUME_REFUSALS);
    let Some(row) = bank.get(ordinal) else { return false; };
    let key = row.key();
    if key.lane != lane || key.callback_token != callback_token { return false; }
    bank.attach_outer_reply(ordinal, key, outer_reply_cap).is_ok()
}

unsafe fn finish_callback_resume(claim: CallbackResumeClaim) -> bool {
    if (*core::ptr::addr_of!(CALLBACK_RESUME_OFFERED)
        .cast::<Option<CallbackResumeOffered>>().add(claim.ordinal)).is_some()
    { return false; }
    (&mut *core::ptr::addr_of_mut!(CALLBACK_RESUME_REFUSALS))
        .release_normal(claim.ordinal, claim.key).is_ok()
}

unsafe fn retain_initial_pump_failure(
    slot: *mut Option<crate::win32k_pump_owner::SourcePumpRetained>,
    retained: crate::win32k_pump_owner::SourcePumpRetained,
    channel: &crate::spawn_hosts::PumpChannel,
    displaced_parent: Option<crate::nested_restore_owner::NestedRestoreOwnerTicket>,
) {
    // The caller checked this physical slot before starting the pump. A refusal fences the
    // lane and leaves the ticket here as an addressable handle to its returned owner row.
    *slot = Some(retained);
    quarantine_source_terminal_route(channel);
    if let Some(parent) = displaced_parent {
        let _ = crate::nested_restore_owner::quarantine_displaced_child(parent);
    }
}

unsafe fn transfer_initial_standard_pump(
    ticket: crate::win32k_pump_owner::PumpTicket,
    context: crate::win32k_pump_owner::PumpContext,
    displaced_parent: Option<crate::nested_restore_owner::NestedRestoreOwnerTicket>,
    pump: crate::spawn_hosts::PumpResult,
) -> Result<crate::spawn_hosts::PumpResult, crate::win32k_pump_owner::SourcePumpRetained> {
    use crate::win32k_pump_owner::{self, ReturnDisposition, SourcePumpRetained};
    match win32k_pump_owner::record_return(ticket, pump) {
        Ok(ReturnDisposition::Quarantined(_)) => Err(SourcePumpRetained::Ticket(ticket)),
        Err((_, offered)) => {
            let current_reply = context.channel.ingress_route.and_then(|route|
                crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(route).ok()
            ).unwrap_or(0);
            Err(SourcePumpRetained::Offered {
                context, displaced_parent, pump: offered, current_reply,
            })
        }
        Ok(ReturnDisposition::Returned) => {
            let Some(owner) = win32k_pump_owner::take_returned(ticket) else {
                let _ = win32k_pump_owner::quarantine_capture(ticket);
                return Err(SourcePumpRetained::Ticket(ticket));
            };
            let owned_context = owner.continuation().context();
            let owned_reply = owner.replies().map(|replies| replies.current);
            if owned_context.channel.tcb != context.channel.tcb
                || owned_context.channel.fault_ep != context.channel.fault_ep
                || owned_context.channel.reply_cap != context.channel.reply_cap
                || owned_reply == Some(0)
                || owner.pump().map(|pump| pump.reply_cap) != owned_reply
            {
                let offered = owner.pump().copied();
                let current_reply = owned_reply.unwrap_or(0);
                return match win32k_pump_owner::restore(ticket, owner) {
                    Ok(()) => {
                        let _ = win32k_pump_owner::quarantine_capture(ticket);
                        Err(SourcePumpRetained::Ticket(ticket))
                    }
                    Err(_) => Err(SourcePumpRetained::Offered {
                        context, displaced_parent,
                        pump: offered.unwrap_or(pump), current_reply,
                    }),
                };
            }
            let (continuation, returned, reply) = match owner.into_returned(ticket.key()) {
                Ok(returned) => returned,
                Err((_, owner)) => {
                    let Some(offered) = owner.pump().copied() else {
                        let _ = win32k_pump_owner::restore(ticket, owner);
                        return Err(SourcePumpRetained::Ticket(ticket));
                    };
                    let current_reply = owner.replies().map(|replies| replies.current).unwrap_or(0);
                    return match win32k_pump_owner::restore(ticket, owner) {
                        Ok(()) => Err(SourcePumpRetained::Ticket(ticket)),
                        Err(_) => Err(SourcePumpRetained::Offered {
                            context, displaced_parent, pump: offered, current_reply,
                        }),
                    };
                }
            };
            if continuation.context().channel.reply_cap != context.channel.reply_cap
                || returned.reply_cap != reply
            {
                return Err(SourcePumpRetained::Offered {
                    context, displaced_parent, pump: returned, current_reply: reply,
                });
            }
            if win32k_pump_owner::finish_taken(ticket).is_err() {
                return Err(SourcePumpRetained::Offered {
                    context, displaced_parent, pump: returned, current_reply: reply,
                });
            }
            Ok(returned)
        }
    }
}

/// Like [`win32k_dispatch`] but carries the win64 stack-argument source for win32k SSNs. Real client
/// syscalls pass `caller_sp`, and the win32k component reads exactly the provider-required tail
/// from the attached client stack. Executive-originated calls pass explicit `stack_args`, which are
/// staged in `SH_REQ_A4..` and rejected by the component if they do not satisfy the provider arity.
pub(crate) unsafe fn win32k_dispatch_wide(
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    caller_sp: u64,
    stack_args: &[u64],
    client: Win32kClientContext,
) -> Win32kDispatchOutcome {
    win32k_dispatch_wide_with_completion_args(
        ssn,
        a0,
        a1,
        a2,
        a3,
        caller_sp,
        stack_args,
        [a0, a1, a2, a3],
        None,
        None,
        client,
    )
}

pub(crate) unsafe fn win32k_dispatch_wide_with_completion_args(
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    caller_sp: u64,
    stack_args: &[u64],
    completion_args: [u64; 4],
    output_stage: Option<nt_user_callback::DispatchOutputStage>,
    paint_output: Option<nt_user_callback::PaintOutputClaim>,
    client: Win32kClientContext,
) -> Win32kDispatchOutcome {
    win32k_dispatch_wide_with_completion_args_and_kind(
        ssn,
        a0,
        a1,
        a2,
        a3,
        caller_sp,
        stack_args,
        completion_args,
        output_stage,
        paint_output,
        client,
        win32k_subsystem::WIN32K_REQUEST_SSDT,
        true,
    )
}

pub(crate) unsafe fn win32k_dispatch_wide_with_return_receipt(
    dispatch_id: u64,
    ssn: u64, a0: u64, a1: u64, a2: u64, a3: u64,
    caller_sp: u64, stack_args: &[u64], completion_args: [u64; 4],
    output_stage: Option<nt_user_callback::DispatchOutputStage>,
    paint_output: Option<nt_user_callback::PaintOutputClaim>,
    client: Win32kClientContext,
    entered: &mut bool,
    dispatch_context: &mut Option<nt_user_callback::DispatchContext>,
) -> Win32kDispatchWithReceipt {
    let mut dispatch_return = None;
    let mut pre_entry_busy = None;
    let outcome = win32k_dispatch_wide_observed_inner(
        dispatch_id, ssn, a0, a1, a2, a3, caller_sp, stack_args, completion_args, output_stage,
        paint_output, client, win32k_subsystem::WIN32K_REQUEST_SSDT, true,
        Some(entered), None, Some(&mut dispatch_return), None, Some(dispatch_context),
        Some(&mut pre_entry_busy), DispatchMode::Standard,
    );
    Win32kDispatchWithReceipt { outcome, dispatch_return, pre_entry_busy }
}

fn capture_win32k_dispatch_return(
    receipt: Option<nt_user_callback::DispatchReturnReceipt>,
    dispatch_id: u64, ssn: u64, result: u64, completed: bool,
) -> Option<nt_user_callback::DispatchReturn> {
    let outcome = receipt
        .ok_or(nt_user_callback::DispatchReturnError::Incomplete)
        .and_then(|receipt| receipt.authenticate(dispatch_id, ssn, result, completed));
    let trace_counter = match ssn {
        0x1008 | win32k_subsystem::SSN_NT_USER_INITIALIZE_REAL => {
            static WIN32K_RETURN_REFUSALS: AtomicU64 = AtomicU64::new(0);
            Some(&WIN32K_RETURN_REFUSALS)
        }
        win32k_subsystem::SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT => {
            static DPI_RETURN_REFUSALS: AtomicU64 = AtomicU64::new(0);
            Some(&DPI_RETURN_REFUSALS)
        }
        win32k_subsystem::SSN_NT_GDI_GET_TEXT_EXTENT_EX_W if completed => {
            static TEXT_EXTENT_RETURN_REFUSALS: AtomicU64 = AtomicU64::new(0);
            Some(&TEXT_EXTENT_RETURN_REFUSALS)
        }
        _ => None,
    };
    if let Some(counter) = trace_counter.filter(|_| outcome.is_err()) {
        let ordinal = counter.fetch_add(1, Ordering::Relaxed);
        if ordinal < 32 {
            use core::fmt::Write;
            let mut record = nt_printf::record::RecordBuffer::<320>::new();
            let _ = writeln!(record,
                "[win32k-return-refusal] dispatch={} ssn=0x{:x} result=0x{:x} completed={} receipt={:?} error={:?}",
                dispatch_id, ssn, result, completed, receipt.map(|receipt| receipt.words()),
                outcome.as_ref().err(),
            );
            sel4_rt::print_record(record.bytes());
        }
    }
    outcome.ok()
}

/// The provider writes this packed `GdiBatchFlushReceipt` immediately before the same physical
/// dispatch completes. The authenticated return receipt supplies its exact dispatch id, SSN,
/// and result.
pub(crate) unsafe fn completed_gdi_batch_records(
    returned: Option<nt_user_callback::DispatchReturn>,
    result: u64,
    completed: bool,
) -> u64 {
    if !completed || returned.and_then(|receipt| receipt.handler_value()) != Some(result) {
        return 0;
    }
    core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_REQ_BATCH_RECORDS)
            as *const u64,
    )
}

#[derive(Clone, Copy)]
pub(crate) struct Win32kDispatchEvidence {
    pub(crate) observed: Win32kDispatchWithReceipt,
    pub(crate) provisional: nt_user_callback::SharedPageProvisionalIdentity,
    pub(crate) provider_entered: bool,
    pub(crate) dispatch_context_present: bool,
}

/// Both exits use the complete pre-entry observation. The physical dispatch and request
/// identity are captured at this boundary, before the caller decides whether another entry
/// can ever be attempted.
pub(crate) unsafe fn win32k_dispatch_ps_provider_command_observed(
    command: u64,
    expected_provider_state: u64,
    flags: u64,
    client: Win32kClientContext,
) -> Win32kDispatchEvidence {
    let provisional_for = |dispatch_id| nt_user_callback::SharedPageProvisionalIdentity {
        dispatch_id,
        client: shared_page_client_identity(client),
        request_ssn: 0,
        request_kind: win32k_subsystem::WIN32K_REQUEST_PS_RETIREMENT,
    };
    let unattempted = |outcome| Win32kDispatchEvidence {
        observed: Win32kDispatchWithReceipt {
            outcome, dispatch_return: None, pre_entry_busy: None,
        },
        provisional: provisional_for(0),
        provider_entered: false,
        dispatch_context_present: false,
    };
    if matches!(
        command,
        win32k_subsystem::PS_WIN32_PROVIDER_THREAD_EXIT
            | win32k_subsystem::PS_WIN32_PROVIDER_PROCESS_EXIT
    ) {
        use crate::service_sec_image::kernel_provider_activation::{
            capture_ps_retirement_job, retain_ps_callout, run_kernel_job, settle_ps_callout,
            KernelJobResult, KernelJobRun, PsCalloutState,
        };
        let _durable = crate::allocator::enter_durable();
        // A retried retirement finds the callout it already issued. Only that callout's real
        // return completes it; a parked one is never issued a second time.
        if let Some(logical) = client.logical_caller {
            match settle_ps_callout(command, logical) {
                PsCalloutState::Absent => {}
                PsCalloutState::Pending => {
                    return unattempted((u64::from(nt_process::STATUS_PENDING), false).into());
                }
                PsCalloutState::Returned(status) =>
                    return unattempted((u64::from(status), true).into()),
            }
        }
        let result = KernelJobResult::new();
        let native = crate::initial_system_driver_caller();
        let mut entered = false;
        // #614: classify an exit Busy without treating a numeric status as entry proof.
        let job_phase = core::cell::Cell::new(0u64);
        let mut execute = |mut channel: crate::spawn_hosts::PumpChannel, lane, publication| {
            // The client fields describe the attached Ps target. The retained kernel
            // activation, not that terminating client's Reply, owns execution and waits.
            channel.logical_caller = None;
            channel.caps.provider_wait = true;
            job_phase.set(1); // Attempting exact Ps retirement job capture.
            let caller = capture_ps_retirement_job(
                &channel, lane, native, &result, client,
            )?;
            job_phase.set(2); // Capture completed; the runner may now enter provider work.
            let run = run_kernel_job(caller, &result, publication)?;
            job_phase.set(3); // Runner returned an outcome, possibly incomplete.
            if let (KernelJobRun::Parked, Some(logical)) = (&run, client.logical_caller) {
                // The job left root parked in a provider wait. Its retirement comes back
                // for this exact result slot once runtime readiness has resumed it.
                retain_ps_callout(caller, command, logical, result.share());
            }
            Ok(run.outcome())
        };
        let Some(dispatch_id) = next_win32k_dispatch_id() else {
            return unattempted((0xC000_009Au64, false).into());
        };
        let mut pre_entry_busy = None;
        let mut dispatch_context = None;
        let outcome = win32k_dispatch_wide_observed_inner(
            dispatch_id, 0, command, expected_provider_state, flags, 0, 0, &[],
            [command, expected_provider_state, flags, 0], None, None,
            client, win32k_subsystem::WIN32K_REQUEST_PS_RETIREMENT, true,
            Some(&mut entered), Some(&mut execute), None, None,
            Some(&mut dispatch_context),
            Some(&mut pre_entry_busy), DispatchMode::Standard,
        );
        if matches!(outcome, Win32kDispatchOutcome::Known { value, completed: false }
                if value == u64::from(nt_process::STATUS_DEVICE_BUSY))
        {
            static BUSY_TRACES: AtomicU64 = AtomicU64::new(0);
            let sample = BUSY_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
            if sample <= 16 || sample.is_power_of_two() {
                // 1/2 = pre-entry publication/reservation; 3 = capture refused;
                // 4 = runner refused; 5 = incomplete runner outcome; 0 = unclassified.
                let stage = match pre_entry_busy.map(|receipt| receipt.stage) {
                    Some(Win32kPreEntryBusyStage::FreshPublication) => 1,
                    Some(Win32kPreEntryBusyStage::PageReservation) => 2,
                    None => match job_phase.get() { 1 => 3, 2 => 4, 3 => 5, _ => 0 },
                };
                // 0 = no provider request entered; 2 = entry cannot be inferred here.
                let effect = if stage == 1 || stage == 2 || stage == 3 { 0 } else { 2 };
                let (holder_kind, holder_dispatch) = match
                    crate::win32k_shared_page_authority::current_holder()
                {
                    nt_user_callback::SharedPageCurrentHolder::None => (0, 0),
                    nt_user_callback::SharedPageCurrentHolder::Reserved(id) => (1, id.dispatch_id),
                    nt_user_callback::SharedPageCurrentHolder::Active(id) => (2, id.dispatch.dispatch_id),
                    nt_user_callback::SharedPageCurrentHolder::Restoring(id) => (3, id.dispatch.dispatch_id),
                    nt_user_callback::SharedPageCurrentHolder::Uncertain(id) => (4, id.dispatch.dispatch_id),
                    nt_user_callback::SharedPageCurrentHolder::UncertainReservation(id) =>
                        (5, id.dispatch_id),
                };
                print_str(b"[ps-win32-exit-busy-614] command/stage/provider-entry/pi/pid/gen/tid/badge/dispatch/receipt/dispatch-entered/job-phase/holder-after-kind/holder-after-dispatch=");
                for value in [command, stage, effect, u64::from(client.pi), client.pid, client.generation,
                    client.tid, client.badge, dispatch_id,
                    pre_entry_busy.map_or(0, |receipt| receipt.identity.dispatch_id),
                    u64::from(entered), job_phase.get(), holder_kind, holder_dispatch]
                {
                    print_str(b"/"); print_hex_u64(value);
                }
                print_str(b"\n");
            }
        }
        return Win32kDispatchEvidence {
            observed: Win32kDispatchWithReceipt {
                outcome, dispatch_return: None, pre_entry_busy,
            },
            provisional: provisional_for(dispatch_id),
            provider_entered: entered,
            dispatch_context_present: dispatch_context.is_some(),
        };
    }
    unattempted(win32k_dispatch_wide_with_completion_args_and_kind(
        0,
        command,
        expected_provider_state,
        flags,
        0,
        0,
        &[],
        [command, expected_provider_state, flags, 0],
        None,
        None,
        client,
        win32k_subsystem::WIN32K_REQUEST_PS_PROVIDER,
        true,
    ))
}

/// Process creation enters the real registered win32k callout before the initial user thread
/// starts. A missing completion after physical entry retains the caller's initial-thread owner;
/// it cannot safely issue the callout again against possibly published W32PROCESS/Section views.
pub(crate) unsafe fn win32k_create_process_before_loader(
    client: Win32kClientContext,
) -> Win32kProcessCreateResult {
    let command = win32k_subsystem::PS_WIN32_PROVIDER_PROCESS_CREATE;
    let Some(dispatch_id) = next_win32k_dispatch_id() else {
        return Win32kProcessCreateResult::NotEntered(0xC000_009A);
    };
    let mut entered = false;
    let mut suspended = false;
    let outcome = win32k_dispatch_wide_observed_inner(
        dispatch_id, 0, command, 0, 0, 0, 0, &[], [command, 0, 0, 0], None, None,
        client, win32k_subsystem::WIN32K_REQUEST_PS_PROVIDER, true, Some(&mut entered),
        None, None, Some(&mut suspended), None, None, DispatchMode::Standard,
    );
    match outcome.process_create(entered, suspended) {
        Win32kProcessCreateResult::NotEntered(nt_process::STATUS_DEVICE_BUSY) =>
            Win32kProcessCreateResult::BusyNoEffect,
        other => other,
    }
}

pub(crate) use nt_user_host::provider_finalization::ProviderFinalizationResult as PsProviderFinalization;

/// Complete provider-owned process backing after Ps has withdrawn it from ordinary lookup.
/// The client VSpace is already gone at this boundary, and this command is forbidden from attaching
/// or faulting client pages; it can touch only provider-owned context and pool state.
pub(crate) unsafe fn win32k_finalize_ps_provider_process_objects(
    client: Win32kClientContext,
) -> PsProviderFinalization {
    let command = win32k_subsystem::PS_WIN32_PROVIDER_FINALIZE_PROCESS_OBJECTS;
    let mut entered = false;
    let Win32kDispatchOutcome::Known { value: status, completed } = win32k_dispatch_wide_observed(
        0,
        command,
        0,
        0,
        0,
        0,
        &[],
        [command, 0, 0, 0],
        None,
        None,
        client,
        win32k_subsystem::WIN32K_REQUEST_PS_PROVIDER,
        false,
        Some(&mut entered),
    );
    if completed {
        PsProviderFinalization::Returned(status as u32)
    } else if entered {
        PsProviderFinalization::Indeterminate(status as u32)
    } else {
        PsProviderFinalization::NotEntered(status as u32)
    }
}

unsafe fn win32k_dispatch_wide_with_completion_args_and_kind(
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    caller_sp: u64,
    stack_args: &[u64],
    completion_args: [u64; 4],
    output_stage: Option<nt_user_callback::DispatchOutputStage>,
    paint_output: Option<nt_user_callback::PaintOutputClaim>,
    client: Win32kClientContext,
    request_kind: u64,
    attach_client: bool,
) -> Win32kDispatchOutcome {
    win32k_dispatch_wide_observed(
        ssn, a0, a1, a2, a3, caller_sp, stack_args, completion_args,
        output_stage, paint_output, client, request_kind, attach_client, None,
    )
}

unsafe fn win32k_dispatch_wide_observed(
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    caller_sp: u64,
    stack_args: &[u64],
    completion_args: [u64; 4],
    output_stage: Option<nt_user_callback::DispatchOutputStage>,
    paint_output: Option<nt_user_callback::PaintOutputClaim>,
    client: Win32kClientContext,
    request_kind: u64,
    attach_client: bool,
    entered: Option<&mut bool>,
) -> Win32kDispatchOutcome {
    let Some(dispatch_id) = next_win32k_dispatch_id() else {
        return (0xC000_009Au64, false).into();
    };
    win32k_dispatch_wide_observed_inner(
        dispatch_id, ssn, a0, a1, a2, a3, caller_sp, stack_args, completion_args, output_stage,
        paint_output, client, request_kind, attach_client, entered, None, None, None, None, None, DispatchMode::Standard,
    )
}

/// Executive native work uses a real canonical requestor and a distinct owned completion
/// destination. Ordinary hosted/SSDT dispatches remain on their existing return path.
unsafe fn win32k_dispatch_kernel_job_observed(
    request_kind: u64,
    arguments: [u64; 4],
    entered: &mut bool,
) -> Win32kDispatchOutcome {
    use crate::service_sec_image::kernel_provider_activation::{
        capture_kernel_job, run_kernel_job, KernelJobResult,
    };
    let _durable = crate::allocator::enter_durable();
    let result = KernelJobResult::new();
    let native = crate::initial_system_driver_caller();
    let mut client = executive_win32k_client();
    client.pi = 0;
    let mut execute = |mut channel: crate::spawn_hosts::PumpChannel, lane, publication| {
        channel.client_pi = 0;
        channel.client_generation = 0;
        channel.caps.provider_wait = true;
        let caller = capture_kernel_job(&channel, lane, native, &result)?;
        run_kernel_job(caller, &result, publication).map(|run| run.outcome())
    };
    let Some(dispatch_id) = next_win32k_dispatch_id() else {
        return (0xC000_009Au64, false).into();
    };
    win32k_dispatch_wide_observed_inner(
        dispatch_id, 0, arguments[0], arguments[1], arguments[2], arguments[3], 0, &[],
        [0; 4], None, None, client, request_kind, false, Some(entered),
        Some(&mut execute), None, None, None, None, DispatchMode::Standard,
    )
}

/// Publish one fresh dispatch to the singleton win32k request and callback page. The caller
/// must retain any displaced parent and acquire the physical lane before this first write.
unsafe fn publish_initial_win32k_request(
    dispatch: UserCallbackDispatchContext,
    request_kind: u64,
    client: Win32kClientContext,
    arguments: [u64; 4],
    stack_args: &[u64],
    nested_user_callback: bool,
    dispatch_context_out: Option<&mut Option<nt_user_callback::DispatchContext>>,
) -> UserCallbackDispatchContext {
    let UserCallbackDispatchContext {
        lane: _, dispatch_id, ssn, args: _, caller_sp, output_stage: _, paint_output: _,
    } = dispatch;
    let sh = win32k_subsystem::WIN32K_SHARED_VADDR;
    clear_published_win32k_context();
    if let Some(out) = dispatch_context_out {
        *out = Some(dispatch);
    }
    let callback_frame =
        (sh + win32k_subsystem::SH_USER_CALLBACK) as *mut nt_user_callback::CallbackFrame;
    let previous_dispatch = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        dispatch,
    );
    core::ptr::write_volatile(
        core::ptr::addr_of_mut!((*callback_frame).header),
        nt_user_callback::CallbackHeader::idle(dispatch_id, client.pi, client.tid, client.badge),
    );
    core::ptr::write_volatile((sh + win32k_subsystem::SH_REQ_SSN) as *mut u64, ssn);
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_KIND) as *mut u64,
        request_kind | if client.logical_caller.is_some()
            && request_kind == win32k_subsystem::WIN32K_REQUEST_SSDT {
            win32k_subsystem::WIN32K_REQUEST_USER_ORIGIN
        } else if client.logical_caller.is_some()
            && request_kind == win32k_subsystem::WIN32K_REQUEST_PS_PROVIDER {
            win32k_subsystem::WIN32K_REQUEST_HOSTED_PS_OWNER
        } else { 0 },
    );
    core::ptr::write_volatile((sh + win32k_subsystem::SH_REQ_A0) as *mut u64, arguments[0]);
    core::ptr::write_volatile((sh + win32k_subsystem::SH_REQ_A1) as *mut u64, arguments[1]);
    core::ptr::write_volatile((sh + win32k_subsystem::SH_REQ_A2) as *mut u64, arguments[2]);
    core::ptr::write_volatile((sh + win32k_subsystem::SH_REQ_A3) as *mut u64, arguments[3]);
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_PROCESS_ID) as *mut u64,
        client.pid,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_NESTED_CALLBACK) as *mut u64,
        nested_user_callback as u64,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_CLIENT_PI) as *mut u64,
        client.pi as u64,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_GENERATION) as *mut u64,
        client.generation,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_CLIENT_TEB) as *mut u64,
        client.teb,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_THREAD_ID) as *mut u64,
        client.tid,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_EPROCESS) as *mut u64,
        client.eprocess,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_ETHREAD) as *mut u64,
        client.ethread,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_PROCESS_ROLE) as *mut u64,
        callback_process_role_code(client.process_role) as u64,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_TOKEN_AUTH) as *mut u64,
        client.token_authentication_id,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_TOKEN_USER_SID_LEN) as *mut u64,
        client.token_user_sid_len as u64,
    );
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_TOKEN_USER_SID_PTR) as *mut u64,
        win32k_subsystem::WIN32K_TOKEN_USER_SID_VADDR,
    );
    let mut sid_i = 0usize;
    while sid_i < win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX {
        let byte = if sid_i < client.token_user_sid_len as usize {
            client.token_user_sid[sid_i]
        } else {
            0
        };
        core::ptr::write_volatile(
            (win32k_subsystem::WIN32K_TOKEN_USER_SID_VADDR + sid_i as u64) as *mut u8,
            byte,
        );
        sid_i += 1;
    }
    let caller_stack_source = caller_sp != 0 && stack_args.is_empty();
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_CALLER_SP) as *mut u64,
        if caller_stack_source { caller_sp } else { 0 },
    );
    // Stage explicit STACK-ARG TAIL values only for executive-originated calls. Clear all slots first
    // so a provider-derived wide arity can never observe stale tail args from a previous dispatch.
    let mut clear = 0u64;
    while clear < win32k_subsystem::WIN32K_STACK_TAIL_ARGS as u64 {
        core::ptr::write_volatile(
            (sh + win32k_subsystem::SH_REQ_A4 + clear * 8) as *mut u64,
            0,
        );
        clear += 1;
    }
    let staged_tail = stack_args
        .len()
        .min(win32k_subsystem::WIN32K_STACK_TAIL_ARGS);
    let staged_total = if staged_tail == 0 {
        0
    } else {
        4 + staged_tail as u64
    };
    core::ptr::write_volatile(
        (sh + win32k_subsystem::SH_REQ_NARGS) as *mut u64,
        staged_total,
    );
    let mut i = 0usize;
    while i < staged_tail {
        let v = stack_args[i];
        core::ptr::write_volatile(
            (sh + win32k_subsystem::SH_REQ_A4 + i as u64 * 8) as *mut u64,
            v,
        );
        i += 1;
    }
    core::ptr::write_volatile((sh + win32k_subsystem::SH_REQ_STATUS) as *mut i32, 0);
    core::ptr::write_volatile((sh + win32k_subsystem::SH_REQ_BATCH_RECORDS) as *mut u64, 0);
    for index in 0..4 {
        core::ptr::write_volatile((sh + win32k_subsystem::SH_DISPATCH_RETURN + index * 8) as *mut u64, 0);
    }
    previous_dispatch
}

// #703: each retained initial pause publishes its pending record from its own frame, so the
// records never share the wide dispatch's frame. The arm captures the argument snapshot with
// the canonical policy and hands both fields over unchanged.

#[inline(never)]
unsafe fn publish_initial_receive(
    pr: &crate::spawn_hosts::PumpResult,
    ch: &crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
) {
    let yielded = pr.receive_yield().expect("classified Receive");
    assert!((*core::ptr::addr_of!(RECEIVE_PENDING_DISPATCH)).is_none());
    core::ptr::write(core::ptr::addr_of_mut!(RECEIVE_PENDING_DISPATCH), Some(PendingReceiveDispatch {
        yielded,
        snapshot: SuspendedPumpSnapshot {
            pump: *pr, channel: *ch, dispatch,
            shared_resume: yielded.shared_resume,
            client, callback_token: None, arg_snapshot_len, arg_snapshot,
        },
    }));
    advance_pending_owner_epoch();
}

#[inline(never)]
unsafe fn publish_initial_service_wait(
    pr: &crate::spawn_hosts::PumpResult,
    ch: &crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    callback_token: Option<u64>,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
) {
    let yielded = pr.service_wait_yield.expect("classified service wait");
    assert!((*core::ptr::addr_of!(SERVICE_WAIT_PENDING_DISPATCH)).is_none());
    core::ptr::write(core::ptr::addr_of_mut!(SERVICE_WAIT_PENDING_DISPATCH),
        Some(PendingServiceWaitDispatch {
            direct_page_restore: DirectSourcePageRestore::None,
            yielded,
            snapshot: SuspendedPumpSnapshot {
                pump: *pr, channel: *ch, dispatch,
                shared_resume: capture_shared_resume_snapshot(dispatch, client),
                client, callback_token, arg_snapshot_len, arg_snapshot,
            },
        }));
    advance_pending_owner_epoch();
}

#[inline(never)]
unsafe fn publish_initial_root_maintenance(
    pr: &crate::spawn_hosts::PumpResult,
    ch: &crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
) {
    let yielded = pr.maintenance_yield.expect("classified root maintenance");
    assert!((*core::ptr::addr_of!(ROOT_MAINTENANCE_PENDING_DISPATCH)).is_none());
    core::ptr::write(core::ptr::addr_of_mut!(ROOT_MAINTENANCE_PENDING_DISPATCH),
        Some(PendingRootMaintenanceDispatch {
            yielded,
            snapshot: SuspendedPumpSnapshot {
                pump: *pr, channel: *ch, dispatch,
                shared_resume: capture_shared_resume_snapshot(dispatch, client),
                client, callback_token: None, arg_snapshot_len, arg_snapshot,
            },
        }));
}

/// The exact owner of one hosted client's win32k call, whatever later keeps its pump.
unsafe fn hosted_call_owner(
    dispatch_id: u64,
    client: Win32kClientContext,
) -> Option<nt_component_suspension::SuspensionOwner> {
    let provider = crate::current_win32k_provider_domain()?;
    let owner = nt_component_suspension::SuspensionOwner {
        provider_domain: provider.domain,
        provider_generation: provider.generation,
        dispatch_id,
        caller: nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: client.pi,
                client_generation: client.generation,
                client_tid: client.tid,
                client_badge: client.badge,
            },
        ),
    };
    owner.is_valid().then_some(owner)
}

#[inline(never)]
unsafe fn publish_initial_nested_restore(
    pr: &crate::spawn_hosts::PumpResult,
    ch: &crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    origin: NestedRestoreOrigin,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
) {
    assert!((*core::ptr::addr_of!(NESTED_RESTORE_PENDING_DISPATCH)).is_none(),
        "one root dispatch may publish only one retained nested restore");
    core::ptr::write(core::ptr::addr_of_mut!(NESTED_RESTORE_PENDING_DISPATCH),
        Some(PendingNestedRestoreDispatch {
            snapshot: SuspendedPumpSnapshot {
                pump: *pr, channel: *ch, dispatch,
                shared_resume: capture_shared_resume_snapshot(dispatch, client),
                client, callback_token: origin.outer_callback.map(|(_, token)| token),
                arg_snapshot_len, arg_snapshot,
            },
            origin,
        }));
}

#[allow(clippy::too_many_arguments)]
unsafe fn win32k_dispatch_wide_observed_inner(
    dispatch_id: u64,
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    caller_sp: u64,
    stack_args: &[u64],
    completion_args: [u64; 4],
    output_stage: Option<nt_user_callback::DispatchOutputStage>,
    paint_output: Option<nt_user_callback::PaintOutputClaim>,
    client: Win32kClientContext,
    request_kind: u64,
    attach_client: bool,
    entered: Option<&mut bool>,
    kernel_job: Option<&mut dyn FnMut(
        crate::spawn_hosts::PumpChannel, nt_component_suspension::LaneHandle,
        KernelJobPublication,
    ) -> Result<(u64, bool), u32>>,
    dispatch_return_out: Option<&mut Option<nt_user_callback::DispatchReturn>>,
    mut suspended_out: Option<&mut bool>,
    dispatch_context_out: Option<&mut Option<nt_user_callback::DispatchContext>>,
    mut pre_entry_busy_out: Option<&mut Option<Win32kPreEntryBusyReceipt>>,
    mut mode: DispatchMode<'_>,
) -> Win32kDispatchOutcome {
    let source_kind = matches!(request_kind,
        win32k_subsystem::WIN32K_REQUEST_SOURCE_PNP_TERMINAL
        | win32k_subsystem::WIN32K_REQUEST_SOURCE_FSD_TERMINAL
        | win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL);
    if source_kind != matches!(&mode, DispatchMode::Source(_)) {
        return (nt_process::STATUS_INVALID_PARAMETER as u64, false).into();
    }
    let provisional = nt_user_callback::SharedPageProvisionalIdentity {
        dispatch_id, client: shared_page_client_identity(client), request_ssn: ssn, request_kind,
    };
    // Reject before attachment or shared request writes, not only at later lane acquisition.
    if ssn == nt_user_callback::NTUSER_SET_WINDOW_LONG_PTR_SSN
        && nt_kernel_exec::service_arg::ulong(a1) < 64
        && WIN32K_WINDOW_EXTRA_INGRESS_TRACES.fetch_add(1, Ordering::Relaxed) < 256
    {
        print_str(b"[win32k-window-extra] ingress pi/tid/hwnd/index/value=");
        for value in [client.pi as u64, client.tid, a0, a1, a2] {
            print_str(b"/");
            print_hex((value >> 32) as u32);
            print_hex(value as u32);
        }
        print_str(b"\n");
    }
    let shared_busy = crate::service_sec_image::component_fresh_dispatch_busy();
    let busy_count = shared_busy.then(||
        WIN32K_BUSY_INGRESS_TRACES.fetch_add(1, Ordering::Relaxed) + 1
    );
    if busy_count.is_some_and(|count| count <= 8 || count.is_power_of_two()) {
        print_str(b"[win32k-busy-ingress] count/pi/tid/ssn/kind/a0/a1/active=");
        for value in [busy_count.unwrap(), client.pi as u64, client.tid, ssn,
            request_kind, a0, a1,
            core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH)).dispatch_id] {
            print_str(b"/");
            print_hex_u64(value);
        }
        print_str(b"\n");
    }
    if shared_busy {
        // This shared publication has another retained owner. No provider effect was entered.
        if let Some(out) = pre_entry_busy_out.as_deref_mut() {
            *out = Some(Win32kPreEntryBusyReceipt {
                identity: provisional, stage: Win32kPreEntryBusyStage::FreshPublication,
            });
        }
        return (nt_process::STATUS_DEVICE_BUSY as u64, false).into();
    }
    if crate::spawn_hosts::shared_ingress::owner::runtime::nested::source_ioctl_child_blocks_fresh_dispatch(
            request_kind, a0, a1,
        )
        || !win32k_client_context_is_admitted(client)
        || !callback_client_can_enter_nested(client) {
        return (0xC000_000Du64, false).into();
    }
    if WIN32K_RETIRED.load(Ordering::Relaxed) != 0 {
        return (0xC000_0001u64, false).into();
    }
    let active_parent = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let source_before_page = if request_kind ==
        win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL {
        Some(source_ioctl_page_observation())
    } else { None };
    let displaced_parent = match crate::nested_restore_owner::capture_displaced_shared_resume(
        active_parent,
    ) {
        None if active_parent.dispatch_id == 0 => None,
        None => return (nt_process::STATUS_INVALID_PARAMETER as u64, false).into(),
        Some(Ok(ticket)) => Some(ticket),
        Some(Err(())) => return (nt_process::STATUS_INVALID_PARAMETER as u64, false).into(),
    };
    // #419: hold the singleton page before any client selection, grant or request write. Root
    // ingress may already have reserved it for this dispatch; otherwise reserve it here. A
    // busy page refuses with no effect; a later local refusal drops the reservation unused.
    let page_reservation = provisional;
    let (page_reservation, _funnel_page_reservation) =
        match crate::win32k_shared_page_authority::root_reservation(dispatch_id) {
            Some(root) => (root, None),
            None => match crate::win32k_shared_page_authority::reserve(page_reservation) {
                Ok(held) => (page_reservation, Some(held)),
                Err(_) if crate::win32k_shared_page_authority::ENFORCING => {
                    let parent_restored = displaced_parent.is_none_or(|ticket|
                        crate::nested_restore_owner::abort_displaced_shared_resume(ticket));
                    if parent_restored {
                        if let Some(out) = pre_entry_busy_out.as_deref_mut() {
                            *out = Some(Win32kPreEntryBusyReceipt {
                                identity: provisional, stage: Win32kPreEntryBusyStage::PageReservation,
                            });
                        }
                    }
                    return (nt_process::STATUS_DEVICE_BUSY as u64, false).into();
                }
                Err(_) => (page_reservation, None),
            },
        };
    // ── REQUEST FILL (caller-owned, exactly as the FSD `dispatch_irp` fills the IRP before the pump).
    // Attach win32k's client window to the CURRENT dispatch client (KeStackAttachProcess). If this is
    // a different client than last time, the previous client's leaf pages are Unmapped so the new
    // client's identical VAs re-fault to THIS client's frames (per-client cross-AS client memory).
    let client_pi = client.pi as u64;
    // TAIL WATCH tag 4/5 — sample EVERY hosted process' TEB tail immediately before and after every
    // win32k dispatch (this is the single funnel all dispatch sites go through, nested ones too).
    if attach_client {
        for watch_pi in 1..5usize {
            crate::teb_tail_watch(watch_pi, 4, ssn, client_pi);
        }
    }
    if attach_client && !select_win32k_client_window(client) {
        if let Some(ticket) = displaced_parent {
            let _ = crate::nested_restore_owner::abort_displaced_shared_resume(ticket);
        }
        return (0xC000_0001u64, false).into();
    }
    if grant_win32k_client_ps_bodies(client).is_err() {
        if let Some(ticket) = displaced_parent {
            let _ = crate::nested_restore_owner::abort_displaced_shared_resume(ticket);
        }
        return (nt_process::STATUS_INVALID_PARAMETER as u64, false).into();
    }
    let callback_client = client.callback_client();
    let registered_client = client.logical_caller.is_some()
        && user_callback_client_can_register(callback_client);
    let callback_capable = request_kind == win32k_subsystem::WIN32K_REQUEST_SSDT
        && registered_client;
    if registered_client && !register_win32k_dispatch_client(dispatch_id, callback_client)
    {
        print_str(b"[user-callback] callback client registry full for dispatch\n");
        if let Some(ticket) = displaced_parent {
            let _ = crate::nested_restore_owner::abort_displaced_shared_resume(ticket);
        }
        return (0xC000_009Au64, false).into();
    }
    let nested_user_callback = match begin_nested_user_callback_dispatch(client, dispatch_id, ssn) {
        Ok(nested) => nested,
        Err(error) => {
            if error == nt_user_callback::ContinuationError::Overflow {
                USER_CALLBACK_CONTINUATION_OVERFLOWS.fetch_add(1, Ordering::Relaxed);
            }
            print_str(b"[user-callback] rejected nested win32k dispatch: ");
            print_str(match error {
                nt_user_callback::ContinuationError::Overflow => b"continuation stack overflow\n",
                nt_user_callback::ContinuationError::Underflow => b"continuation stack underflow\n",
                nt_user_callback::ContinuationError::Sequence => b"invalid sequence\n",
                nt_user_callback::ContinuationError::Kind => b"invalid continuation kind\n",
                nt_user_callback::ContinuationError::State => b"invalid continuation state\n",
                nt_user_callback::ContinuationError::Client => b"client identity mismatch\n",
                nt_user_callback::ContinuationError::Correlation => {
                    b"dispatch correlation mismatch\n"
                }
            });
            if registered_client {
                unregister_win32k_dispatch_client(
                    dispatch_id,
                    client.pi,
                    client.tid,
                    client.badge,
                );
            }
            if let Some(ticket) = displaced_parent {
                let _ = crate::nested_restore_owner::abort_displaced_shared_resume(ticket);
            }
            return (0xC000_000Du64, false).into();
        }
    };
    if nested_user_callback {
        trace_nested_callback_frontier(
            b"entry", dispatch_id, ssn, client, false, false, false, false,
        );
    }
    let outer_callback = nested_user_callback
        .then(|| active_callback_lane_and_token(client))
        .flatten();
    let lane = if let Some((lane, token)) = outer_callback {
        crate::service_sec_image::resume_external_component_execution_lane(lane, token)
            .then_some(lane)
    } else if nested_user_callback {
        None
    } else {
        acquire_or_provision_win32k_execution_lane(ssn)
    };
    let Some(lane) = lane else {
        if nested_user_callback {
            let _ = complete_nested_user_callback_dispatch(client, dispatch_id);
        }
        if registered_client {
            unregister_win32k_dispatch_client(
                dispatch_id,
                client.pi,
                client.tid,
                client.badge,
            );
        }
        if let Some(ticket) = displaced_parent {
            let _ = crate::nested_restore_owner::abort_displaced_shared_resume(ticket);
        }
        return (0xC000_009Au64, false).into();
    };
    crate::service_sec_image::trace_cursor_lookup_lane(
        "lane-acquired", client, ssn, dispatch_id, lane,
    );
    let dispatch = UserCallbackDispatchContext {
        lane, dispatch_id, ssn, args: completion_args, caller_sp,
        output_stage, paint_output,
    };
    if let Some(ticket) = displaced_parent {
        if !crate::nested_restore_owner::begin_displacing_child(ticket, dispatch, client) {
            let _ = crate::nested_restore_owner::abort_displaced_shared_resume(ticket);
            if registered_client {
                unregister_win32k_dispatch_client(dispatch_id, client.pi, client.tid, client.badge);
            }
            return (nt_process::STATUS_INVALID_PARAMETER as u64, false).into();
        }
    }
    // #419: the page's writer from here until this dispatch parks or completes.
    let exact_page = nt_user_callback::SharedPageLeaseIdentity {
        dispatch, client: shared_page_client_identity(client),
    };
    if !crate::win32k_shared_page_authority::promote_page(
        page_reservation, exact_page, b"funnel-publish",
    ) {
        if let Some(ticket) = displaced_parent {
            let _ = crate::nested_restore_owner::abort_displaced_shared_resume(ticket);
            if registered_client {
                unregister_win32k_dispatch_client(dispatch_id, client.pi, client.tid, client.badge);
            }
        } else if registered_client {
            unregister_win32k_dispatch_client(dispatch_id, client.pi, client.tid, client.badge);
        }
        return (nt_process::STATUS_INVALID_PARAMETER as u64, false).into();
    }
    if let Err(error) = crate::win32k_arg_capture::enter(page_reservation, exact_page) {
        // An ARG slot may not be exposed to the provider under an unmatched lane.
        // The page and all such slots remain owned for diagnosis; no request was
        // published, so the caller is never told that its syscall completed.
        print_str(b"[win32k-arg-capture] exact entry refused dispatch/error=");
        print_u64(dispatch_id);
        print_str(b"/");
        print_u64(error as u64);
        print_str(b"\n");
        return (nt_process::STATUS_INVALID_PARAMETER as u64, false).into();
    }
    let previous_dispatch = publish_initial_win32k_request(
        dispatch, request_kind, client, [a0, a1, a2, a3], stack_args,
        nested_user_callback, dispatch_context_out,
    );
    if request_kind == win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL {
        trace_source_ioctl_page(b"published", dispatch, client,
            previous_dispatch.dispatch_id, a0, false, false, false);
    }
    crate::service_sec_image::trace_cursor_lookup_lane(
        "published", client, ssn, dispatch_id, lane,
    );
    // ── FAULT LOOP (shared): drive win32k's dispatch through the unified `component_pump`, all win32k
    // capability gates TRUE. Fix (A) [DONE via a plain Send, distinguished by label] + Fix (B) [nested
    // faults answered through the per-caller REPLY_W32 cap so REPLY_MAIN's binding to the outer csrss
    // caller survives] + (f) demand-fault client-frame sharing + (g) int-0x2c assert-skip + the
    // 8192-page demand cap all live in the pump behind these flags — no logic deleted, only relocated.
    let Some(mut ch) = win32k_lane_channel(
        lane,
        client,
        crate::spawn_hosts::InitialAction::ReplyRequest,
        attach_client,
        callback_capable,
        request_kind == win32k_subsystem::WIN32K_REQUEST_SSDT
            || (request_kind == win32k_subsystem::WIN32K_REQUEST_PS_PROVIDER
                && client.logical_caller.is_some()),
    ) else {
        panic!("selected win32k lane is absent from the physical catalog");
    };
    if let Some(entered) = entered {
        *entered = true;
    }
    if let Some(execute) = kernel_job {
        // The job may lend this publication to its own inline source terminal and take it
        // back before continuing; every return leaves the displaced publication current.
        let result = execute(ch, lane, KernelJobPublication {
            dispatch, client, previous: previous_dispatch,
        });
        core::ptr::write(
            core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch,
        );
        // The job settled its own hold on the shared page where its run ended (`run_kernel_job`).
        let job_settled = result.as_ref().is_ok_and(|(_, completed)| *completed);
        if let Some(ticket) = displaced_parent {
            let terminal = job_settled;
            if !crate::nested_restore_owner::finish_displacing_child(
                ticket, dispatch, client, terminal, None,
            ) {
                crate::nested_restore_owner::retain_quarantined_child_job_result(
                    ticket, result, dispatch, client,
                );
                return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
            }
        }
        // Canonical kernel completion already retired this exact physical dispatch. Hosted
        // finish_win32k_lane_return must not repeat it. Failed/unknown work stays owned.
        return result.unwrap_or_else(|status| (u64::from(status), false)).into();
    }
    ch.caps.hosted_receive_yield = request_kind == win32k_subsystem::WIN32K_REQUEST_SSDT
        && !nested_user_callback && outer_callback.is_none();
    ch.caps.nested_service_wait_yield = request_kind == win32k_subsystem::WIN32K_REQUEST_SSDT
        && nested_user_callback && outer_callback.is_some();
    let nested_restore_owner = hosted_call_owner(dispatch_id, client);
    let standard_slot = if matches!(&mode, DispatchMode::Standard) {
        let Some(slot) = retained_initial_pump_slot(lane) else {
            quarantine_source_terminal_route(&ch);
            core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
            return (nt_process::STATUS_INVALID_HANDLE as u64, false).into();
        };
        if (*slot).is_some() {
            quarantine_source_terminal_route(&ch);
            core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
            return (nt_process::STATUS_INVALID_HANDLE as u64, false).into();
        }
        Some(slot)
    } else { None };
    let mut standard_claim = None;
    let mut source_claim = match &mut mode {
        DispatchMode::Standard => {
            let Some(slot) = standard_slot else {
                quarantine_source_terminal_route(&ch);
                core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                return (nt_process::STATUS_INVALID_HANDLE as u64, false).into();
            };
            let context = crate::win32k_pump_owner::PumpContext { channel: ch, dispatch, client };
            match crate::win32k_pump_owner::begin_pump(context, displaced_parent) {
                Ok(ticket) => standard_claim = Some((ticket, context, slot)),
                Err(_) => {
                    retain_initial_pump_failure(
                        slot,
                        crate::win32k_pump_owner::SourcePumpRetained::PreEntry {
                            context, displaced_parent,
                        },
                        &ch, displaced_parent,
                    );
                    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                    return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
                }
            }
            None
        }
        DispatchMode::Source(out) => {
            let context = crate::win32k_pump_owner::PumpContext { channel: ch, dispatch, client };
            match crate::win32k_pump_owner::begin_pump(context, displaced_parent) {
                Ok(ticket) => Some(SourceReturnClaim { ticket, context, out: &mut **out }),
                Err(_) => {
                    quarantine_source_terminal_route(&ch);
                    **out = Some(crate::win32k_pump_owner::SourcePumpRetained::PreEntry {
                        context, displaced_parent,
                    });
                    if let Some(parent) = displaced_parent {
                        let _ = crate::nested_restore_owner::quarantine_displaced_child(parent);
                    }
                    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                    return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
                }
            }
        }
    };
    let gui_reservation = if let Some((ticket, context, slot)) = standard_claim.as_ref() {
        match ordinary_gui_copyout_owner::reserve() {
            Some(reservation) => Some(reservation),
            None => {
                let _ = crate::win32k_pump_owner::quarantine_capture(*ticket);
                retain_initial_pump_failure(
                    *slot, crate::win32k_pump_owner::SourcePumpRetained::Ticket(*ticket),
                    &context.channel, displaced_parent,
                );
                core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                return (nt_process::STATUS_INSUFFICIENT_RESOURCES as u64, false).into();
            }
        }
    } else { None };
    // A source result has no owner for a pause: only its completion is certain (#1306).
    let unpaused = source_claim.is_some().then(||
        crate::spawn_hosts::shared_ingress::owner::runtime::UnpausedLane::enter(lane));
    let mut pr = crate::spawn_hosts::component_pump(&ch);
    drop(unpaused);
    if let Some((ticket, context, slot)) = standard_claim {
        pr = match transfer_initial_standard_pump(ticket, context, displaced_parent, pr) {
            Ok(returned) => returned,
            Err(retained) => {
                retain_initial_pump_failure(
                    slot, retained, &ch, displaced_parent,
                );
                core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
            }
        };
    }
    if let Some(reservation) = gui_reservation {
        if pr.gui_copyout_pending.is_some() || pr.gui_copyout_reply.is_some() {
            let (arg_snapshot_len, arg_snapshot) = capture_initial_arg_snapshot(ssn, completion_args);
            if !ordinary_gui_copyout_owner::retain_ordinary_gui_copyout(
                reservation, pr, ch, dispatch, client, outer_callback.map(|(_, token)| token),
                arg_snapshot_len, arg_snapshot,
            ) {
                let _ = ordinary_gui_copyout_owner::cancel(reservation);
                if let Some((_, context, slot)) = standard_claim {
                    let current_reply = ch.ingress_route.and_then(|route|
                        crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(route).ok()
                    ).unwrap_or(0);
                    retain_initial_pump_failure(
                        slot,
                        crate::win32k_pump_owner::SourcePumpRetained::Offered {
                            context, displaced_parent, pump: pr, current_reply,
                        }, &ch, displaced_parent,
                    );
                }
                core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
            }
        } else {
            let _ = ordinary_gui_copyout_owner::cancel(reservation);
        }
    }
    if let Some(claim) = source_claim.as_mut() {
        let recorded = crate::win32k_pump_owner::record_return(claim.ticket, pr);
        match recorded {
            Ok(crate::win32k_pump_owner::ReturnDisposition::Returned) => {}
            Ok(crate::win32k_pump_owner::ReturnDisposition::Quarantined(_)) => {
                quarantine_source_terminal_route(&ch);
                *claim.out = Some(crate::win32k_pump_owner::SourcePumpRetained::Ticket(claim.ticket));
                if let Some(parent) = displaced_parent {
                    let _ = crate::nested_restore_owner::quarantine_displaced_child(parent);
                }
                core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
            }
            Err((_error, offered)) => {
                let current_reply = ch.ingress_route.and_then(|route|
                    crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(route).ok()
                ).unwrap_or(0);
                quarantine_source_terminal_route(&ch);
                *claim.out = Some(crate::win32k_pump_owner::SourcePumpRetained::Offered {
                    context: claim.context, displaced_parent, pump: offered, current_reply,
                });
                if let Some(parent) = displaced_parent {
                    let _ = crate::nested_restore_owner::quarantine_displaced_child(parent);
                }
                core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
                return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
            }
        }
        if crate::win32k_pump_owner::classify_source_terminal(claim.ticket).is_err() {
            quarantine_source_terminal_route(&ch);
            *claim.out = Some(crate::win32k_pump_owner::SourcePumpRetained::Ticket(claim.ticket));
            if let Some(parent) = displaced_parent {
                let _ = crate::nested_restore_owner::quarantine_displaced_child(parent);
            }
            core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous_dispatch);
            return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
        }
    }
    if request_kind == win32k_subsystem::WIN32K_REQUEST_PS_PROVIDER && client.pi >= 12 {
        print_str(b"[ps-callout-pump] pi/lane/complete/callback/provider/lpc/receive/service/wall=");
        print_u64(client.pi as u64);
        print_str(b"/");
        print_u64(lane.index as u64);
        print_str(b"/");
        print_u64(pr.completed as u64);
        print_str(b"/");
        print_u64(pr.callback_suspended as u64);
        print_str(b"/");
        print_u64(pr.provider_wait_suspended() as u64);
        print_str(b"/");
        print_u64(pr.lpc_wait_suspended as u64);
        print_str(b"/");
        print_u64(pr.receive_yield().is_some() as u64);
        print_str(b"/");
        print_u64(pr.service_wait_yield.is_some() as u64);
        print_str(b"/");
        print_u64(pr.wall_label);
        print_str(b"\n");
    }
    if ssn == 0x103d {
        let cursor_yield_flags = u16::from(pr.completed)
            | (u16::from(pr.callback_suspended) << 1)
            | (u16::from(pr.provider_wait_suspended()) << 2)
            | (u16::from(pr.lpc_wait_suspended) << 3)
            | (u16::from(pr.receive_yield().is_some()) << 4)
            | (u16::from(pr.service_wait_yield.is_some()) << 6)
            | (u16::from(pr.maintenance_yield.is_some()) << 7)
            | (u16::from(pr.nested_restore_yield.is_some()) << 8)
            | (u16::from(pr.nested_restore_quarantined.is_some()) << 9);
        crate::service_sec_image::trace_cursor_lookup_pump(
            client, ssn, dispatch_id, lane, cursor_yield_flags,
        );
    }
    pr.dispatch_return = capture_win32k_dispatch_return(
        pr.dispatch_return_receipt, dispatch_id, ssn, pr.result, pr.completed,
    );
    if let Some(output) = dispatch_return_out { *output = pr.dispatch_return; }
    if attach_client {
        for watch_pi in 1..5usize {
            crate::teb_tail_watch(watch_pi, 5, ssn, client_pi);
        }
    }
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        previous_dispatch,
    );
    retire_win32k_on_wall(&pr);
    use nt_user_host::pump_pause::PumpPause;
    let pause = pr.pause();
    // The pending owners below retain the pump of these pauses. Callback, provider-wait and
    // LPC-wait records retain a lane and request instead.
    let pause_publishes_pump = matches!(pause,
        PumpPause::Receive | PumpPause::ServiceWait
            | PumpPause::RootMaintenance | PumpPause::NestedRestore
            | PumpPause::NestedRestoreQuarantined
            | PumpPause::GuiCopyoutPending | PumpPause::GuiCopyoutReply);
    let lane_transition_ok = match pause {
        PumpPause::Callback => pending_callback_token_on_lane(client, lane).is_some_and(|token| {
            crate::service_sec_image::suspend_component_execution_lane_for_callback(lane, token)
        }),
        PumpPause::ProviderWait | PumpPause::ServiceDeferred | PumpPause::LpcWait
            | PumpPause::Receive | PumpPause::ServiceWait
            | PumpPause::RootMaintenance | PumpPause::NestedRestore
            | PumpPause::NestedRestoreQuarantined
            | PumpPause::GuiCopyoutPending | PumpPause::GuiCopyoutReply => true,
        PumpPause::Completed => if let Some((outer_lane, token)) = outer_callback {
            outer_lane == lane
                && finish_win32k_lane_return(lane, pr.reply_cap, Some(token))
        } else {
            finish_win32k_lane_return(lane, pr.reply_cap, None)
        },
        PumpPause::CaptureRefused | PumpPause::NestedChildReady
            | PumpPause::NestedChildQuarantined | PumpPause::Scheduler | PumpPause::Wall => false,
    };
    if !lane_transition_ok {
        if let Some(claim) = source_claim.as_mut() {
            let _ = crate::win32k_pump_owner::quarantine_capture(claim.ticket);
            quarantine_source_terminal_route(&ch);
            *claim.out = Some(crate::win32k_pump_owner::SourcePumpRetained::Ticket(claim.ticket));
            if let Some(parent) = displaced_parent {
                let _ = crate::nested_restore_owner::quarantine_displaced_child(parent);
            }
            return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
        }
        panic!("win32k dispatch violated execution-lane ownership");
    }
    USER_CALLBACK_LAST_PUMP_SUSPENDED.store(pr.callback_suspended as u64, Ordering::Release);
    match pause {
        PumpPause::Receive => {
            assert!(!nested_user_callback && outer_callback.is_none(), "Receive owns only an initial hosted dispatch");
            let (arg_snapshot_len, arg_snapshot) = capture_initial_arg_snapshot(ssn, completion_args);
            publish_initial_receive(&pr, &ch, dispatch, client, arg_snapshot_len, arg_snapshot);
        }
        PumpPause::ServiceWait => {
            assert!(!nested_user_callback || outer_callback.is_some(),
                "nested service-wait yield retains its exact callback token");
            let (arg_snapshot_len, arg_snapshot) = capture_initial_arg_snapshot(ssn, completion_args);
            publish_initial_service_wait(&pr, &ch, dispatch, client,
                outer_callback.map(|(_, token)| token), arg_snapshot_len, arg_snapshot);
        }
        PumpPause::RootMaintenance => {
            assert!(!nested_user_callback && outer_callback.is_none(),
                "root maintenance owns only an initial hosted dispatch");
            let (arg_snapshot_len, arg_snapshot) = capture_initial_arg_snapshot(ssn, completion_args);
            publish_initial_root_maintenance(&pr, &ch, dispatch, client, arg_snapshot_len, arg_snapshot);
        }
        PumpPause::NestedRestore | PumpPause::NestedRestoreQuarantined => {
            let (arg_snapshot_len, arg_snapshot) = capture_initial_arg_snapshot(ssn, completion_args);
            publish_initial_nested_restore(&pr, &ch, dispatch, client, NestedRestoreOrigin {
                nested_user_callback, service_wait: false, outer_callback, registered_client,
                owner: nested_restore_owner,
            }, arg_snapshot_len, arg_snapshot);
        }
        PumpPause::Callback => {
            capture_suspended_published_win32k_context(callback_client);
        }
        PumpPause::ProviderWait => {
            let request = pr.provider_wait_request().expect("classified provider wait");
            let (arg_snapshot_len, arg_snapshot) = capture_initial_arg_snapshot(ssn, completion_args);
            core::ptr::write(
                core::ptr::addr_of_mut!(PROVIDER_WAIT_PENDING_DISPATCH),
                Some(PendingProviderWaitDispatch {
                    request,
                    dispatch: UserCallbackDispatchContext {
                        lane,
                        dispatch_id,
                        ssn,
                        args: completion_args,
                        caller_sp,
                        output_stage,
                        paint_output,
                    },
                    client,
                    shared_resume: try_capture_exact_shared_resume_snapshot(dispatch, client),
                    nested_user_callback,
                    arg_snapshot_len,
                    arg_snapshot,
                }),
            );
            PROVIDER_WAIT_LAST_PUMP_SUSPENDED.store(1, Ordering::Release);
            advance_pending_owner_epoch();
        }
        PumpPause::LpcWait => {
            let Some(request) = win32k_subsystem::capture_lpc_wait_request() else {
                if let Some(ticket) = displaced_parent {
                    let _ = crate::nested_restore_owner::finish_displacing_child(
                        ticket, dispatch, client, false, None,
                    );
                }
                return (0xC000_000Du32 as u64, false).into();
            };
            let (arg_snapshot_len, arg_snapshot) = capture_initial_arg_snapshot(ssn, completion_args);
            core::ptr::write(
                core::ptr::addr_of_mut!(LPC_WAIT_PENDING_DISPATCH),
                Some(PendingLpcWaitDispatch {
                    request,
                    dispatch: UserCallbackDispatchContext {
                        lane,
                        dispatch_id,
                        ssn,
                        args: completion_args,
                        caller_sp,
                        output_stage,
                        paint_output,
                    },
                    client,
                    shared_resume: try_capture_exact_shared_resume_snapshot(dispatch, client),
                    nested_user_callback,
                    arg_snapshot_len,
                    arg_snapshot,
                }),
            );
            LPC_WAIT_LAST_PUMP_SUSPENDED.store(1, Ordering::Release);
            advance_pending_owner_epoch();
        }
        // GUI copyout owners are published by the copyout path itself; the rest publish nothing.
        PumpPause::Completed | PumpPause::CaptureRefused | PumpPause::ServiceDeferred
            | PumpPause::NestedChildReady | PumpPause::NestedChildQuarantined
            | PumpPause::Scheduler | PumpPause::GuiCopyoutReply | PumpPause::GuiCopyoutPending
            | PumpPause::Wall => {}
    }
    if let Some(suspended) = suspended_out.as_deref_mut() {
        // Report only this invocation's authenticated pump outcome. Pending dispatch slots and
        // callback flags belong to the caller's handoff path and must remain untouched here.
        *suspended = pr.page_yielded();
    }
    // #419: a yielding dispatch parks its exact page; a returned one leaves the page free.
    settle_pump_page(dispatch, client, &pr, b"funnel");
    if request_kind == win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL {
        trace_source_ioctl_page(b"pump-settled", dispatch, client,
            previous_dispatch.dispatch_id, a0, pr.completed, pr.page_yielded(), false);
    }
    let mut source_parent_restored = false;
    if let Some(ticket) = displaced_parent {
        let child_suspended = pr.page_yielded();
        // These paths published a full PumpResult into a pending owner above. Callback,
        // provider-wait and LPC-wait records retain a lane/request but no returned pump.
        let child_has_durable_pump = pause_publishes_pump || source_claim.is_some();
        let terminal = pr.completed && lane_transition_ok && !child_suspended;
        let yielded = child_suspended.then(||
            try_capture_exact_shared_resume_snapshot(dispatch, client)
        ).flatten();
        let parent_restored = crate::nested_restore_owner::finish_displacing_child(
            ticket, dispatch, client, terminal, yielded,
        );
        source_parent_restored = parent_restored;
        if request_kind == win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL {
            trace_source_ioctl_page(b"displaced-parent", dispatch, client,
                previous_dispatch.dispatch_id, a0, pr.completed, child_suspended, parent_restored);
        }
        if !parent_restored {
            if let Some(claim) = source_claim.as_mut() {
                let _ = crate::win32k_pump_owner::quarantine_capture(claim.ticket);
                quarantine_source_terminal_route(&ch);
                *claim.out = Some(crate::win32k_pump_owner::SourcePumpRetained::Ticket(claim.ticket));
                return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
            }
            if !child_has_durable_pump {
                crate::nested_restore_owner::retain_quarantined_child_pump(
                    ticket, pr, ch, dispatch, client,
                );
            }
            if let Some(suspended) = suspended_out.as_deref_mut() { *suspended = false; }
            return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
        }
    }
    if nested_user_callback {
        if pr.callback_suspended || pr.provider_wait_suspended() || pr.lpc_wait_suspended
            || pr.service_wait_yield.is_some()
            || pr.gui_copyout_pending.is_some() || pr.gui_copyout_reply.is_some()
            || pr.nested_restore_yield.is_some() || pr.nested_restore_quarantined.is_some()
        {
            trace_nested_callback_frontier(
                b"park", dispatch_id, ssn, client, pr.completed,
                pr.callback_suspended, pr.provider_wait_suspended(), pr.lpc_wait_suspended,
            );
            return (pr.result, false).into();
        }
        trace_nested_callback_frontier(
            if pr.completed { b"terminal".as_slice() } else { b"incomplete".as_slice() },
            dispatch_id, ssn, client, pr.completed, false, false, false,
        );
        if !pr.completed || !complete_nested_user_callback_dispatch(client, dispatch_id) {
            if let Some(claim) = source_claim.as_mut() {
                let _ = crate::win32k_pump_owner::quarantine_capture(claim.ticket);
                quarantine_source_terminal_route(&ch);
                *claim.out = Some(crate::win32k_pump_owner::SourcePumpRetained::Ticket(claim.ticket));
                return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
            }
            print_str(b"[user-callback] nested win32k dispatch failed to unwind\n");
            if registered_client {
                unregister_win32k_dispatch_client(
                    dispatch_id,
                    client.pi,
                    client.tid,
                    client.badge,
                );
            }
            return (pr.result, false).into();
        }
    }
    if registered_client
        && !pr.callback_suspended
        && !pr.provider_wait_suspended()
        && !pr.lpc_wait_suspended
        && pr.receive_yield().is_none()
        && pr.service_wait_yield.is_none()
        && pr.gui_copyout_pending.is_none() && pr.gui_copyout_reply.is_none()
        && pr.maintenance_yield.is_none()
        && pr.nested_restore_yield.is_none()
        && pr.nested_restore_quarantined.is_none()
    {
        unregister_win32k_dispatch_client(
            dispatch_id,
            client.pi,
            client.tid,
            client.badge,
        );
    }
    if let Some(claim) = source_claim.as_mut() {
        if !crate::win32k_pump_owner::acknowledge_terminal(claim.ticket) {
            let _ = crate::win32k_pump_owner::quarantine_capture(claim.ticket);
            quarantine_source_terminal_route(&ch);
            *claim.out = Some(crate::win32k_pump_owner::SourcePumpRetained::Ticket(claim.ticket));
            return (nt_process::STATUS_UNSUCCESSFUL as u64, false).into();
        }
    }
    if request_kind == win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL {
        trace_source_ioctl_page(b"return", dispatch, client,
            previous_dispatch.dispatch_id, a0, pr.completed, pr.page_yielded(),
            displaced_parent.is_some());
        if let Some(before) = source_before_page {
            trace_source_ioctl_handoff(
                b"return", dispatch_id, a0, a1, active_parent.dispatch_id,
                displaced_parent.is_some(), source_parent_restored, pr.completed,
                before, source_ioctl_page_observation(),
            );
        }
    }
    (pr.result, pr.completed).into()
}

/// `seL4_TCB_ReadRegisters` (label 2, legacy length-0 form) → the target's `(rip, rsp, rax)`.
pub(crate) unsafe fn tcb_read_rsp(tcb: u64) -> u64 {
    let rsp: u64;
    core::arch::asm!(
        "syscall",
        inout("rdx") SYS_CALL as u64 => _,
        inout("rdi") tcb => _,
        inout("rsi") 2u64 << 12 => _, // TCBReadRegisters, length 0
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("r10") _,             // MR0 = rip
        lateout("r8") rsp,            // MR1 = rsp
        lateout("r9") _,              // MR2 = rax
        lateout("r15") _,
        lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    rsp
}

/// `seL4_TCB_ReadRegisters` (label 2, legacy length-0 form) → the target's saved RIP (MR0).
/// Used to sample a PARKED thread's instruction pointer for spin-diagnosis (BATCH 10).
pub(crate) unsafe fn tcb_read_rip(tcb: u64) -> u64 {
    let rip: u64;
    core::arch::asm!(
        "syscall",
        inout("rdx") SYS_CALL as u64 => _,
        inout("rdi") tcb => _,
        inout("rsi") 2u64 << 12 => _, // TCBReadRegisters, length 0
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("r10") rip,           // MR0 = rip
        lateout("r8") _,              // MR1 = rsp
        lateout("r9") _,              // MR2 = rax
        lateout("r15") _,
        lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    rip
}

/// `seL4_TCB_ReadRegisters` (length=20) → the target's full GPR set in `seL4_UserContext` order:
/// `[rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..r15, fs_base, gs_base]`. The first 4
/// words come back in r10/r8/r9/r15; words 4..20 spill into the invoker's IPC buffer (readable via
/// `get_recv_mr`). Valid rcx/r11 only for #exception-captured threads (`use_iretq_resume`), which an
/// int3-stopped hosted thread is. Used to recover the EXCEPTION_RECORD ptr (RCX) at RtlRaiseException.
pub(crate) unsafe fn tcb_read_regs20(tcb: u64, out: &mut [u64; 20]) {
    let _ = tcb_read_regs20_checked(tcb, out);
}

/// Read the exact 20-word saved user context only after the seL4 reply confirms success.
/// Callers requiring unwind authority must use this result, not the compatibility wrapper above.
pub(crate) unsafe fn tcb_read_regs20_checked(tcb: u64, out: &mut [u64; 20]) -> bool {
    let (r0, r1, r2, r3): (u64, u64, u64, u64);
    let reply_info: u64;
    core::arch::asm!(
        "syscall",
        inout("rdx") SYS_CALL as u64 => _,
        inout("rdi") tcb => _,
        inout("rsi") (2u64 << 12) | 20 => reply_info, // TCBReadRegisters, msginfo.length=20
        inout("r10") 0u64 => r0,   // MR0 in / word 0 (rip) out
        inout("r8") 20u64 => r1,   // MR1 = count(20) in / word 1 (rsp) out
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("r9") r2,          // word 2 (rflags)
        lateout("r15") r3,         // word 3 (rax)
        lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    if !nt_unwind::user_frame_source::UserTrapRegisters::exact_sel4_reply(reply_info) {
        return false;
    }
    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    // Words 4..20 were spilled into the executive's IPC buffer at MR slot i.
    for (i, slot) in out.iter_mut().enumerate().take(20).skip(4) {
        *slot = crate::get_recv_mr(i);
    }
    true
}

pub(crate) const TCB_DEBUG_STATE_WORDS: usize = 34;
pub(crate) const TCB_DEBUG_NONE: u64 = u64::MAX;
pub(crate) const TCB_DBG_STATE: usize = 0;
pub(crate) const TCB_DBG_SCHEDULABLE: usize = 1;
pub(crate) const TCB_DBG_ENQUEUED: usize = 2;
pub(crate) const TCB_DBG_PRIORITY: usize = 3;
pub(crate) const TCB_DBG_SC: usize = 4;
pub(crate) const TCB_DBG_ACTIVE_SC: usize = 5;
pub(crate) const TCB_DBG_PENDING_REPLY: usize = 6;
pub(crate) const TCB_DBG_REPLY_TO: usize = 7;
pub(crate) const TCB_DBG_BOUND_NOTIFICATION: usize = 8;
pub(crate) const TCB_DBG_BLOCKED_IS_CALL: usize = 9;
pub(crate) const TCB_DBG_BLOCKED_CAN_GRANT: usize = 10;
pub(crate) const TCB_DBG_DONATED_SC: usize = 11;
pub(crate) const TCB_DBG_PENDING_FAULT: usize = 12;
pub(crate) const TCB_DBG_HOSTED_SYSCALLS: usize = 13;
pub(crate) const TCB_DBG_REPLY_BOUND_TCB: usize = 14;
pub(crate) const TCB_DBG_CURRENT_TCB: usize = 15;
pub(crate) const TCB_DBG_TARGET_TCB: usize = 16;
pub(crate) const TCB_DBG_CSPACE_INDEX: usize = 17;
pub(crate) const TCB_DBG_FAULT_CAP_KIND: usize = 18;
pub(crate) const TCB_DBG_FAULT_CAP_DETAIL: usize = 19;
pub(crate) const TCB_DBG_FAULT_EP_STATE: usize = 20;
pub(crate) const TCB_DBG_FAULT_EP_HEAD: usize = 21;
pub(crate) const TCB_DBG_FAULT_EP_TAIL: usize = 22;
pub(crate) const TCB_DBG_COMPOSITE_REPLY_HANDOFF: usize = 23;
pub(crate) const TCB_DBG_AFFINITY: usize = 24;
pub(crate) const TCB_DBG_DOMAIN: usize = 25;
pub(crate) const TCB_DBG_CURRENT_DOMAIN: usize = 26;
pub(crate) const TCB_DBG_QUEUE_TOP_PRIORITY: usize = 27;
pub(crate) const TCB_DBG_DIRECT_HANDOFF: usize = 28;
pub(crate) const TCB_DBG_CALL_REPLY_KIND: usize = 29;
pub(crate) const TCB_DBG_CALL_REPLY_INDEX: usize = 30;
pub(crate) const TCB_DBG_CALL_RECEIVER_TCB: usize = 31;
pub(crate) const TCB_DBG_CALL_RECEIVER_CSPACE: usize = 32;
pub(crate) const TCB_DBG_CALL_RECEIVER_STATE: usize = 33;

fn print_tcb_debug_opt(value: u64) {
    if value == TCB_DEBUG_NONE {
        print_str(b"none");
    } else {
        print_u64(value);
    }
}

fn print_tcb_debug_state_body(state: &[u64; TCB_DEBUG_STATE_WORDS]) {
    print_str(b" state=");
    print_u64(state[TCB_DBG_STATE]);
    print_str(b" sched=");
    print_u64(state[TCB_DBG_SCHEDULABLE]);
    print_str(b" enq=");
    print_u64(state[TCB_DBG_ENQUEUED]);
    print_str(b" prio=");
    print_u64(state[TCB_DBG_PRIORITY]);
    print_str(b" sc=");
    print_tcb_debug_opt(state[TCB_DBG_SC]);
    print_str(b" active_sc=");
    print_tcb_debug_opt(state[TCB_DBG_ACTIVE_SC]);
    print_str(b" pend_reply=");
    print_tcb_debug_opt(state[TCB_DBG_PENDING_REPLY]);
    print_str(b" reply_to=");
    print_tcb_debug_opt(state[TCB_DBG_REPLY_TO]);
    print_str(b" call_reply_kind/index/receiver/cspace/state=");
    print_u64(state[TCB_DBG_CALL_REPLY_KIND]);
    print_str(b"/");
    print_tcb_debug_opt(state[TCB_DBG_CALL_REPLY_INDEX]);
    print_str(b"/");
    print_tcb_debug_opt(state[TCB_DBG_CALL_RECEIVER_TCB]);
    print_str(b"/");
    print_tcb_debug_opt(state[TCB_DBG_CALL_RECEIVER_CSPACE]);
    print_str(b"/");
    print_tcb_debug_opt(state[TCB_DBG_CALL_RECEIVER_STATE]);
    print_str(b" ntfn=");
    print_tcb_debug_opt(state[TCB_DBG_BOUND_NOTIFICATION]);
    print_str(b" call=");
    print_u64(state[TCB_DBG_BLOCKED_IS_CALL]);
    print_str(b" grant=");
    print_u64(state[TCB_DBG_BLOCKED_CAN_GRANT]);
    print_str(b" donated=");
    print_tcb_debug_opt(state[TCB_DBG_DONATED_SC]);
    print_str(b" fault=");
    print_u64(state[TCB_DBG_PENDING_FAULT]);
    print_str(b" hosted=");
    print_u64(state[TCB_DBG_HOSTED_SYSCALLS]);
    print_str(b" reply_bound=");
    print_tcb_debug_opt(state[TCB_DBG_REPLY_BOUND_TCB]);
    print_str(b" current=");
    print_tcb_debug_opt(state[TCB_DBG_CURRENT_TCB]);
    print_str(b" target=");
    print_tcb_debug_opt(state[TCB_DBG_TARGET_TCB]);
    print_str(b" comp-handoff=");
    print_tcb_debug_opt(state[TCB_DBG_COMPOSITE_REPLY_HANDOFF]);
    print_str(b" aff=");
    print_u64(state[TCB_DBG_AFFINITY]);
    print_str(b" dom=");
    print_u64(state[TCB_DBG_DOMAIN]);
    print_str(b" cur-dom=");
    print_u64(state[TCB_DBG_CURRENT_DOMAIN]);
    print_str(b" qtop=");
    print_tcb_debug_opt(state[TCB_DBG_QUEUE_TOP_PRIORITY]);
    print_str(b" direct=");
    print_tcb_debug_opt(state[TCB_DBG_DIRECT_HANDOFF]);
    print_str(b" cspace=");
    print_tcb_debug_opt(state[TCB_DBG_CSPACE_INDEX]);
    print_str(b" fault-ep=");
    print_u64(state[TCB_DBG_FAULT_EP_STATE]);
    print_str(b"/");
    print_tcb_debug_opt(state[TCB_DBG_FAULT_EP_HEAD]);
    print_str(b"/");
    print_tcb_debug_opt(state[TCB_DBG_FAULT_EP_TAIL]);
}

pub(crate) unsafe fn trace_hosted_tcb_debug_state(
    label: &[u8], tcb: u64, reply_cap: u64,
) -> Option<[u64; TCB_DEBUG_STATE_WORDS]> {
    if tcb == 0 {
        return None;
    }
    let mut state = [0u64; TCB_DEBUG_STATE_WORDS];
    tcb_read_debug_state(tcb, reply_cap, &mut state);
    print_str(b"[");
    print_str(label);
    print_str(b"-tcb] tcb=0x");
    print_hex(tcb as u32);
    print_str(b" reply_cap=0x");
    print_hex(reply_cap as u32);
    print_tcb_debug_state_body(&state);
    print_str(b"\n");
    Some(state)
}

pub(crate) unsafe fn trace_win32k_tcb_debug_state() {
    let Some(route) = (&*core::ptr::addr_of!(WIN32K_PHYSICAL_LANES)).as_ref()
        .and_then(|lanes| lanes.iter().find(|lane| lane.primary.is_some()))
        .and_then(|lane| lane.route) else { return; };
    let Ok(reply) = crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(route)
        else { return; };
    let tcb = route.identity().executor;
    let mut state = [0u64; TCB_DEBUG_STATE_WORDS];
    tcb_read_debug_state(tcb, reply, &mut state);
    print_str(b"[w32disp] tcb");
    print_tcb_debug_state_body(&state);
    print_str(b"\n");
}

/// rust-micro extension: `TCB::ReadDebugState(reply_cap)` returns compact scheduler/IPC state for
/// a target TCB and, when `reply_cap != 0`, the TCB currently bound to that reply object.
///
/// The reply spills words 4.. into the root IPC buffer, which still holds the message being
/// serviced (a hosted syscall's R8/R9/R10/RSP words). This read is observation only, so the
/// enclosing message is restored once the state has been copied out.
pub(crate) unsafe fn tcb_read_debug_state(
    tcb: u64,
    reply_cap: u64,
    out: &mut [u64; TCB_DEBUG_STATE_WORDS],
) {
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    let (r0, r1, r2, r3): (u64, u64, u64, u64);
    core::arch::asm!(
        "syscall",
        inout("rdx") SYS_CALL as u64 => _,
        inout("rdi") tcb => _,
        inout("rsi") LBL_TCB_READ_DEBUG_STATE << 12 => _,
        inout("r10") reply_cap => r0,
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("r8") r1,
        lateout("r9") r2,
        lateout("r15") r3,
        lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    for (i, slot) in out
        .iter_mut()
        .enumerate()
        .take(TCB_DEBUG_STATE_WORDS)
        .skip(4)
    {
        *slot = crate::get_recv_mr(i);
    }
}

/// Print the win32k call chain (return-address RVAs, deepest first) at a `win32k_dispatch` wall.
/// Mirrors win32k's ACTIVE stack (fault-time RSP .. stack_top) into the executive's own VSpace and
/// scans it for return addresses in win32k's image — same technique as the DriverEntry-path backtrace.
pub(crate) unsafe fn win32k_dispatch_backtrace() {
    let ss = WIN32K_STACK_SLOT.load(Ordering::Relaxed);
    let sf = WIN32K_STACK_FRAMES.load(Ordering::Relaxed);
    let tcb = WIN32K_TCB.load(Ordering::Relaxed);
    if ss == 0 || sf == 0 || tcb == 0 {
        return;
    }
    let mirror = 0x0000_0100_0732_0000u64;
    if WIN32K_DISP_BT_PT.load(Ordering::Relaxed) == 0 {
        let spt = alloc_slot();
        let _ = untyped_retype(CAP_INIT_UNTYPED, OBJ_X86_PAGE_TABLE, PAGING_BITS, 1, spt);
        let _ = paging_struct_map(spt, LBL_X86_PAGE_TABLE_MAP, mirror, CAP_INIT_THREAD_VSPACE);
        for i in 0..sf {
            let _ = page_map(
                copy_cap(ss + i),
                mirror + i * 0x1000,
                RW_NX,
                CAP_INIT_THREAD_VSPACE,
            );
        }
        WIN32K_DISP_BT_PT.store(1, Ordering::Relaxed);
    }
    let mut registers = [0u64; 20];
    tcb_read_regs20(tcb, &mut registers);
    let rip = registers[nt_user_callback::USER_CONTEXT_RIP];
    let rsp = registers[nt_user_callback::USER_CONTEXT_RSP];
    let sbase = win32k_subsystem::WIN32K_STACK_VADDR;
    let stack_top = sbase + sf * 0x1000;
    let start = if rsp >= sbase && rsp < stack_top {
        rsp
    } else {
        sbase
    };
    let code_va = win32k_subsystem::WIN32K_CODE_VA;
    let lo = code_va;
    let hi = code_va + win32k_subsystem::WIN32K_IMAGE_FRAMES * 0x1000;
    print_str(b"[w32disp] backtrace rip=0x");
    print_hex((rip >> 32) as u32);
    print_hex(rip as u32);
    if rip >= lo && rip < hi {
        print_str(b" rva=0x");
        print_hex(rip.wrapping_sub(code_va) as u32);
    }
    print_str(b" rsp=0x");
    print_hex((rsp >> 32) as u32);
    print_hex(rsp as u32);
    print_str(b" rax=0x");
    print_hex((registers[3] >> 32) as u32);
    print_hex(registers[3] as u32);
    print_str(b" rcx=0x");
    print_hex((registers[5] >> 32) as u32);
    print_hex(registers[5] as u32);
    print_str(b" rdx=0x");
    print_hex((registers[6] >> 32) as u32);
    print_hex(registers[6] as u32);
    print_str(b" rsi=0x");
    print_hex((registers[nt_user_callback::USER_CONTEXT_RSI] >> 32) as u32);
    print_hex(registers[nt_user_callback::USER_CONTEXT_RSI] as u32);
    print_str(b" rdi=0x");
    print_hex((registers[nt_user_callback::USER_CONTEXT_RDI] >> 32) as u32);
    print_hex(registers[nt_user_callback::USER_CONTEXT_RDI] as u32);
    print_str(b" r10=0x");
    print_hex((registers[nt_user_callback::USER_CONTEXT_R10] >> 32) as u32);
    print_hex(registers[nt_user_callback::USER_CONTEXT_R10] as u32);
    print_str(b" r8=0x");
    print_hex((registers[nt_user_callback::USER_CONTEXT_R8] >> 32) as u32);
    print_hex(registers[nt_user_callback::USER_CONTEXT_R8] as u32);
    print_str(b" r9=0x");
    print_hex((registers[nt_user_callback::USER_CONTEXT_R9] >> 32) as u32);
    print_hex(registers[nt_user_callback::USER_CONTEXT_R9] as u32);
    print_str(b" r15=0x");
    print_hex((registers[nt_user_callback::USER_CONTEXT_R15] >> 32) as u32);
    print_hex(registers[nt_user_callback::USER_CONTEXT_R15] as u32);
    print_str(b"\n");
    trace_win32k_tcb_debug_state();
    // RAW stack window from fault rsp: each qword annotated with its win32k RVA if it lands in the
    // image (a return address). Keep the scan bounded; this path only runs after the component has
    // already walled, and the first few caller RVAs are the useful signal.
    if start >= sbase && start < stack_top {
        let scan_len = (stack_top - start).min(0x500);
        let mut off = 0u64;
        let mut printed = 0u32;
        while off < scan_len && printed < 24 {
            let va = start + off;
            let v = core::ptr::read_volatile((mirror + (va - sbase)) as *const u64);
            if v >= lo && v < hi {
                print_str(b"  [rsp+0x");
                print_hex(off as u32);
                print_str(b"] rva=0x");
                print_hex(v.wrapping_sub(code_va) as u32);
                print_str(b"\n");
                printed += 1;
            } else if v >= crate::IMAGE_BASE
                && v < crate::IMAGE_BASE
                    + crate::IMAGE_FRAMES_COUNT.load(Ordering::Relaxed) * 0x1000
            {
                print_str(b"  [rsp+0x");
                print_hex(off as u32);
                print_str(b"] exec-rva=0x");
                print_hex(v.wrapping_sub(crate::IMAGE_BASE) as u32);
                print_str(b"\n");
                printed += 1;
            }
            off += 8;
        }
    }
}
