//! `service_sec_image` — the per-process SEC_IMAGE demand-fault service loop.
//! Extracted verbatim from `main.rs` (pure reorg; no logic change).
#![allow(clippy::all)]
use crate::exec_handler::HostedCreatePublication;
use crate::fault_stack_diagnostics::read_fault_stack_word;
use crate::*;
use nt_user_host::hosted_return_target::HostedReturnTarget;
use crate::win32k_arg_capture::CaptureScope;

#[path = "child_main_publication.rs"]
pub(crate) mod child_main_publication;

#[path = "native_basic_set_handoff.rs"]
mod native_basic_set_handoff;

#[path = "win32k_staged_output.rs"]
pub(crate) mod win32k_staged_output;
#[path = "class_output_receipts.rs"]
mod class_output_receipts;
use class_output_receipts::{class_output_receipt, ClassOutputReceiptStage};
#[path = "executor/loop_state.rs"]
mod loop_state;
#[path = "executor/parked_turns.rs"]
pub(crate) mod parked_turns;
pub(crate) use parked_turns::{
    parked_turn_snapshot, require_root, start_device_admission,
    StartAdmissionDrive,
};
use parked_turns::{
    ensure_queued_callback_root_turn, queued_callback_notification_owner,
    prepare_parked_add_device_receive,
    prepare_parked_queued_callback_receive, prepare_parked_retained_receive,
    prepare_parked_file_entry_receive,
    queued_callback_turn_can_park, queued_callback_turn_wait,
    note_queued_callback_turn_admission, release_root_add_device_turn,
    settle_parked_queued_callback_turn, take_deferred_start_wake, ParkedTurns,
    QueuedCallbackSelector,
};
use loop_state::{Diag, Images, Ingress, LoopExit, LoopState, Message, Parks, Procs, Turn};
#[path = "executor/receive_arm.rs"]
mod receive_arm;
use receive_arm::{arm_root_receive, ReceiveArm};
#[path = "executor/receive.rs"]
mod loop_receive;
#[path = "executor/flow.rs"]
mod loop_flow;
#[path = "executor/syscall.rs"]
mod loop_syscall;
use loop_syscall::{Syscall, SyscallOutcome};
use loop_flow::QueuedCallbackPark;
#[path = "executor/syscall_tail.rs"]
mod loop_syscall_tail;
#[path = "executor/admission.rs"]
mod loop_admission;
use loop_admission::Event;
#[path = "executor/syscall_nt.rs"]
mod loop_syscall_nt;
#[path = "executor/syscall_win32k.rs"]
mod loop_syscall_win32k;
#[path = "executor/native_call.rs"]
mod loop_native_call;
#[path = "executor/vm_fault.rs"]
mod loop_vm_fault;
#[path = "executor/exceptions.rs"]
mod loop_exceptions;
#[path = "executor/process_termination.rs"]
mod loop_process_termination;
#[path = "executor/user_exception.rs"]
mod loop_user_exception;
#[path = "executor/maintenance.rs"]
mod loop_maintenance;
#[path = "executor/body.rs"]
mod loop_body;
#[path = "diag/post_loop.rs"]
mod post_loop;
use core::ops::ControlFlow;
#[path = "hosted_quiesce.rs"]
mod hosted_quiesce;
use hosted_quiesce::dump_all_hosted_thread_quiesce;

#[path = "component_continuation.rs"]
mod component_continuation;
#[path = "component_direct_source_page.rs"]
pub(crate) mod direct_source_page;
pub(crate) use component_continuation::HostedContinuationDestination;
use component_continuation::{HostedNativeContinuation,
    PendingComponentDispatch, PendingNestedTerminalDispatch,
    PendingOrdinaryGuiTerminalDispatch};
pub(crate) use component_continuation::{ComponentNativeContinuation, ComponentSuspensionCompletion};
#[path = "root_maintenance_owner.rs"]
pub(crate) mod root_maintenance_owner;
#[path = "nested_restore_owner.rs"]
pub(crate) mod nested_restore_owner;

#[path = "bootstrap_wait_selftest.rs"]
pub(crate) mod bootstrap_wait_selftest;

#[path = "provider_wait_selection.rs"]
mod wait_selection;
#[path = "component_terminal.rs"]
mod component_terminal;
#[path = "component_resume.rs"]
pub(crate) mod component_resume;
#[path = "component_return.rs"]
mod component_return;
#[path = "component_callback_transfer.rs"]
mod component_callback_transfer;
pub(crate) use component_callback_transfer::CallbackTransfer as GuiCallbackTransfer;
#[path = "kernel_provider_activation.rs"]
pub(crate) mod kernel_provider_activation;
#[path = "synchronous_file_retry.rs"]
mod synchronous_file_retry;
#[path = "synchronous_file_wait.rs"]
mod synchronous_file_wait;
#[path = "synchronous_file_cancellation.rs"]
pub(crate) mod synchronous_file_cancellation;
#[path = "synchronous_file_apc.rs"]
mod synchronous_file_apc;
#[path = "pending_file_busy.rs"]
mod pending_file_busy;
#[path = "pending_file_delivery.rs"]
mod pending_file_delivery;
#[path = "file_dispatch_handoff.rs"]
mod file_dispatch_handoff;
#[path = "pending_device_control_trace.rs"]
mod pending_device_control_trace;
#[path = "mounted_create_owner_trace.rs"]
pub(crate) mod mounted_create_owner_trace;
#[path = "mounted_read_owner_trace.rs"]
pub(crate) mod mounted_read_owner_trace;
#[path = "pending_pipe_read_trace.rs"]
pub(crate) mod pending_pipe_read_trace;
#[path = "mounted_read_lifetime_trace.rs"]
pub(crate) mod mounted_read_lifetime_trace;
#[path = "mounted_installer_file_trace.rs"]
pub(crate) mod mounted_installer_file_trace;
#[path = "native_process_time_census.rs"]
pub(crate) mod native_process_time_census;
#[path = "installer_child_span_census.rs"]
pub(crate) mod installer_child_span_census;
#[path = "start_menu_latency_trace.rs"]
pub(crate) mod start_menu_latency_trace;
#[path = "root_service_gap_census.rs"]
pub(crate) mod root_service_gap_census;
#[path = "inline_file_retirement.rs"]
pub(crate) mod inline_file_retirement;
#[path = "hosted_gui_client_info.rs"]
mod hosted_gui_client_info;
#[path = "provider_file_objects.rs"]
mod provider_file_objects;
pub(crate) use provider_file_objects::service_win32k_file_object_request;
pub(crate) use provider_file_objects::{
    device_name_wake_due as win32k_file_object_device_name_wake_due,
    device_name_next_deadline as win32k_file_object_device_name_next_deadline,
    device_name_has_outstanding as win32k_file_object_device_name_has_outstanding,
    redrive_device_name as redrive_win32k_file_object_device_name,
};
#[path = "process_information_native.rs"]
mod process_information_native;
pub(crate) use process_information_native::{
    ProcessQuerySubmit, service_win32k_process_query_request,
    redrive as redrive_win32k_process_query,
    next_deadline as win32k_process_query_next_deadline,
    wake_due as win32k_process_query_wake_due,
    has_outstanding as win32k_process_query_has_outstanding,
};

pub(crate) static FILE_IO_DELIVERY_RETRY_PENDING: AtomicBool = AtomicBool::new(false);

/// Completion copies taken by File delivery paths that repeat every step before their ACK
/// (#420). Root-only; an IRP's receipts are released when its delivery ACK settles.
static mut FILE_DELIVERY_COPY_RECEIPTS: nt_hosted_runtime::CopyReceipts =
    nt_hosted_runtime::CopyReceipts::new();

/// Copy a completed IRP's output for a repeating delivery path: each exact copy reaches the
/// backend once, so a retry behind a still-running ACK never waits on its own IRP.
unsafe fn copy_file_delivery_output_once(irp_id: u64, offset: u64, output: &mut [u8])
    -> Result<usize, u32>
{
    (&mut *core::ptr::addr_of_mut!(FILE_DELIVERY_COPY_RECEIPTS)).copy(
        irp_id, offset, output,
        |output| crate::completion_retry::retried(
            driver_launch::copy_completed_irp_output_exact(irp_id, offset, output)),
        nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw() as u32,
    )
}

/// The delivery ACK of a completed IRP. A still-running ACK is retried by the next delivery
/// pass; a settled one releases the IRP's copy receipts.
unsafe fn acknowledge_file_delivery_irp(irp_id: u64) -> Result<(), u32> {
    let result = crate::completion_retry::retried(driver_launch::acknowledge_completed_irp(irp_id));
    if result.is_ok() {
        (&mut *core::ptr::addr_of_mut!(FILE_DELIVERY_COPY_RECEIPTS)).release(irp_id);
    }
    result
}
static UNLEASED_COMPLETION_EVENT_TRACES: AtomicU64 = AtomicU64::new(0);

/// A completed request named an Event index it holds no lease on. Admission always leases, so
/// this is a producer that skipped it; the Event is left unsignalled rather than guessed at.
fn trace_unleased_completion_event(pending: &nt_io_manager::PendingFileIo) {
    if UNLEASED_COMPLETION_EVENT_TRACES.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    print_str(b"[file-io] completion Event not signalled: no lease irp/major/tid/index=");
    for (index, value) in [
        pending.irp_id, u64::from(pending.major), pending.tid, pending.event_obj_idx,
    ].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(value);
    }
    print_str(b"\n");
}
const PRIMARY_ALIAS_RETRY_DELAY_100NS: u64 = 10_000_000;
static PRIMARY_ALIAS_RETRY_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);
static PRIMARY_ALIAS_RETRY_WAKE_PENDING: AtomicBool = AtomicBool::new(false);

pub(crate) fn primary_alias_retry_deadline() -> Option<u64> {
    let deadline = PRIMARY_ALIAS_RETRY_DEADLINE.load(Ordering::Acquire);
    (deadline != u64::MAX).then_some(deadline)
}

/// The timer owner only records demand. The service loop owns the exact TCB and
/// process generation and is the only place that may retry the native effect.
pub(crate) fn primary_alias_retry_wake_due(now: u64) -> u64 {
    let Some(deadline) = primary_alias_retry_deadline() else { return 0 };
    if now < deadline { return 0; }
    if PRIMARY_ALIAS_RETRY_DEADLINE.compare_exchange(
        deadline, u64::MAX, Ordering::AcqRel, Ordering::Acquire,
    ).is_err() { return 0; }
    PRIMARY_ALIAS_RETRY_WAKE_PENDING.store(true, Ordering::Release);
    1
}

#[cfg(not(feature = "mup-provider-kernel-only"))]
unsafe fn attempt_primary_alias_activation(
    handler: &mut ExecNtHandler,
    activation: &mut nt_hosted_runtime::PrimaryAliasActivation,
) {
    let owner = activation.owner();
    if !activation.ready(owner) { return; }
    if handler.hosted_process_generation(owner.process_index) != Some(owner.process_generation) {
        activation.fail_uncertain(owner);
        print_str(b"[debug-filter] primary owner changed before alias installation\n");
        return;
    }
    match hosted_debug_filter_process::install_hosted_user_alias(handler, owner.process_index) {
        Ok(()) => {
            let resume_error = handler.start_configured_initial_thread(owner.process_index, owner.tcb);
            if resume_error == nt_user_callback::STATUS_PENDING as u32
                && crate::exec_handler::initial_thread_creation::configured_retry_no_effect(
                    handler, owner.process_index, owner.tcb,
                ) {
                // A pre-entry Win32k shared-page refusal retained the exact configured plan.
                // The existing timer wakes this same owner after other page work can settle.
                let deadline = activation.fail_definitive(
                    owner, monotonic_time_100ns(), PRIMARY_ALIAS_RETRY_DELAY_100NS,
                ).expect("configured initial retry owns exact alias activation");
                PRIMARY_ALIAS_RETRY_DEADLINE.store(deadline, Ordering::Release);
                let _ = rearm_registered_delay_timer();
                return;
            }
            if resume_error != 0 {
                // Initial-thread creation can have entered native effects. Do not
                // replay it from a timer merely because it returned an error.
                activation.fail_uncertain(owner);
                print_str(b"[thread-life] primary resume after alias installation failed pi=");
                print_u64(owner.process_index as u64);
                print_str(b" error=");
                print_u64(u64::from(resume_error));
                print_str(b"\n");
                return;
            }
            activation.start(owner);
            if let Some(tid) = handler.pm_main_tid_for_pi(owner.process_index) {
                handler.observe_desktop_thread_activation(u64::from(tid));
            }
        }
        Err(error) if error.retained_uncertain => {
            activation.fail_uncertain(owner);
            print_str(b"[debug-filter] primary alias retained uncertain pi=");
            print_u64(owner.process_index as u64);
            print_str(b" status=0x");
            print_hex(error.status);
            print_str(b"\n");
        }
        Err(error) => {
            let now = monotonic_time_100ns();
            let deadline = activation.fail_definitive(
                owner, now, PRIMARY_ALIAS_RETRY_DELAY_100NS,
            ).expect("ready exact primary alias owner");
            PRIMARY_ALIAS_RETRY_DEADLINE.store(deadline, Ordering::Release);
            let rearm = rearm_registered_delay_timer();
            print_str(b"[debug-filter] primary alias retry pi=");
            print_u64(owner.process_index as u64);
            print_str(b" status=0x");
            print_hex(error.status);
            print_str(b" timer=");
            print_u64(rearm.owner_available() as u64);
            print_str(b"\n");
        }
    }
}

#[cfg(not(feature = "mup-provider-kernel-only"))]
unsafe fn service_primary_alias_retry(
    handler: &mut ExecNtHandler,
    activation: &mut nt_hosted_runtime::PrimaryAliasActivation,
) {
    if !PRIMARY_ALIAS_RETRY_WAKE_PENDING.swap(false, Ordering::AcqRel) { return; }
    let owner = activation.owner();
    if !activation.wake_due(owner, monotonic_time_100ns()) { return; }
    attempt_primary_alias_activation(handler, activation);
}
static FILE_IO_COMPLETION_TRACE: AtomicU64 = AtomicU64::new(0);
static PIPE_TRANSCEIVE_COMPLETION_TRACE: AtomicU64 = AtomicU64::new(0);
static mut FILE_IO_COPY_WORK: [u8; 4096] = [0; 4096];
static CALLBACK_MESSAGE_COMPLETION_TRACE: AtomicU64 = AtomicU64::new(0);
static WINLOGON_MESSAGE_TRACE: AtomicU64 = AtomicU64::new(0);
static CSRSS_RESUME_REPLIES: AtomicU64 = AtomicU64::new(0);
static CSRSS_POST_RESUME_TCB: AtomicU64 = AtomicU64::new(0);

/// Bounded boot diagnostic: sample the CSRSS main thread after its SB worker resume reply.
pub(crate) fn trace_csrss_post_resume_census(census: u64) {
    if census > 5 {
        return;
    }
    let tcb = CSRSS_POST_RESUME_TCB.load(Ordering::Relaxed);
    if tcb == 0 {
        return;
    }
    let mut regs = [0u64; 20];
    let valid = unsafe { crate::win32k_glue::tcb_read_regs20_checked(tcb, &mut regs) };
    print_str(b"[csrss-post-resume] census=");
    print_u64(census);
    print_str(b" tcb=0x");
    print_hex_u64(tcb);
    print_str(b" registers-valid=");
    print_u64(valid as u64);
    if valid {
        print_str(b" rip=0x");
        print_hex_u64(regs[0]);
        print_str(b" rsp=0x");
        print_hex_u64(regs[1]);
        print_str(b" rax=0x");
        print_hex_u64(regs[3]);
    }
    print_str(b"\n");
    unsafe { crate::win32k_glue::trace_hosted_tcb_debug_state(b"csrss-post-resume", tcb, 0) };
}

pub(crate) fn synchronous_file_retry_stats() -> (nt_io_manager::SynchronousFileRetryStats, u64, u64, u64) {
    let stats = unsafe { (&*core::ptr::addr_of!(SYNCHRONOUS_FILE_WAITERS)).retry_stats() };
    let (delivered, retired, failures) = synchronous_file_retry::counters();
    (stats, delivered, retired, failures)
}

pub(crate) const SEC_IMAGE_FAULT_CAP: u64 = 15000;
const SEC_IMAGE_PREFETCH_STEADY_PAGES: u64 = 16;
const SEC_IMAGE_PREFETCH_SOFT_PAGES: u64 = 8;
const SEC_IMAGE_PREFETCH_LOW_PAGES: u64 = 1;
const SEC_IMAGE_PREFETCH_SOFT_UNTYPED_MARGIN_BYTES: u64 = 64 * 1024 * 1024;
const SEC_IMAGE_PREFETCH_LOW_UNTYPED_MARGIN_BYTES: u64 = 32 * 1024 * 1024;
const SEC_IMAGE_PREFETCH_CRITICAL_UNTYPED_MARGIN_BYTES: u64 = 8 * 1024 * 1024;
const SEC_IMAGE_PREFETCH_SOFT_SLOT_HEADROOM: u64 = 96 * 1024;
const SEC_IMAGE_PREFETCH_LOW_SLOT_HEADROOM: u64 = 64 * 1024;
const SEC_IMAGE_PREFETCH_CRITICAL_SLOT_HEADROOM: u64 = 16 * 1024;
static SEC_IMAGE_PREFETCH_THROTTLE_LOGGED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_PRIVATE_PREFETCH_SKIPS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_CLEAN_WRITECOPY_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PRIVATE_LOADER_STATE: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PRIVATE_IAT: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PRIVATE_RELOC: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PRIVATE_COOKIE: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PRIVATE_TLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PREDICATE_ERRORS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PREDICATE_IMPORT_ERRORS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PREDICATE_RELOC_ERRORS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PREDICATE_LOAD_CONFIG_ERRORS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEC_IMAGE_WRITECOPY_PREDICATE_TLS_ERRORS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct SecImageForwardPolicy {
    pages: u64,
    private_neighbours: bool,
}
static GUI_CLIENTINFO_SEED_TRACE: AtomicU64 = AtomicU64::new(0);
static INTERACTIVE_SHELL_CREATE_WINDOW_ATTEMPT_MASK: AtomicU64 = AtomicU64::new(0);
static SHELL_LAUNCH_QUIESCE_DUMPED: AtomicU64 = AtomicU64::new(0);
static LSA_READINESS_QUIESCE_DUMPED: AtomicU64 = AtomicU64::new(0);
static SERVICES_START_QUIESCE_DUMPED: AtomicU64 = AtomicU64::new(0);
static HOT_HOSTED_QUIESCE_DUMPED: AtomicU64 = AtomicU64::new(0);
static PRE_USER_SHELL_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);
static SHELL_CHROME_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);
static HOSTED_IPC_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);
static GUI_MESSAGE_DIAG_N: AtomicU64 = AtomicU64::new(0);
static EXPLORER_FLUSH_ICACHE_TRACE: AtomicU64 = AtomicU64::new(0);
static EXPLORER_CALLBACK_SSN_TRACE: AtomicU64 = AtomicU64::new(0);
static INTERACTIVE_SYSCALL_CONTEXT_TRACE: AtomicU64 = AtomicU64::new(0);
static UNKNOWN_SYSCALL_TCB_RESTAGE_TRACE: AtomicU64 = AtomicU64::new(0);
static SERVICES_NQIP_TRACE: AtomicU64 = AtomicU64::new(0);
static LSASS_LISTENER_SSN_TRACE: AtomicU64 = AtomicU64::new(0);
static LSASS_LISTENER2_SSN_TRACE: AtomicU64 = AtomicU64::new(0);
static LSASS_LISTENER3_NATIVE_SSN_TRACE: AtomicU64 = AtomicU64::new(0);
static THREAD_TERM_ROOT_TCB_TRACE: AtomicU64 = AtomicU64::new(0);
static GENERIC_TP_WORKER_FAULT_TRACE: AtomicU64 = AtomicU64::new(0);
static GENERIC_SECTION_FAULT_TRACE: AtomicU64 = AtomicU64::new(0);
static PRIVATE_GUARD_PAGE_TRACE: AtomicU64 = AtomicU64::new(0);
static STACK_GROWTH_REPLY_TRACE: AtomicU64 = AtomicU64::new(0);
static GENERIC_SECTION_DIRTY_MARKS: AtomicU64 = AtomicU64::new(0);
static GENERIC_SECTION_WRITEBACKS: AtomicU64 = AtomicU64::new(0);
static GENERIC_SECTION_WRITEBACK_BYTES: AtomicU64 = AtomicU64::new(0);
static GENERIC_SECTION_WRITEBACK_FAILS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_DEFERRED_RETURNS_PARKED: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_DEFERRED_RETURNS_WOKEN: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_DEFERRED_RETURNS_FULL: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_DEFERRED_RETURNS_TRACE: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);
static INITIAL_REPLY_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);
static WIN32K_CONTEXT_IMPORT_TRACE: AtomicU64 = AtomicU64::new(0);
static LPC_RECEIVE_WAIT_PARKED: AtomicU64 = AtomicU64::new(0);
static LPC_RECEIVE_WAIT_WOKEN: AtomicU64 = AtomicU64::new(0);
static LPC_RECEIVE_WAIT_REDRIVES: AtomicU64 = AtomicU64::new(0);
static LPC_RECEIVE_WAIT_FAILURES: AtomicU64 = AtomicU64::new(0);
static LPC_CONNECT_WAIT_PARKED: AtomicU64 = AtomicU64::new(0);
static LPC_CONNECT_WAIT_WOKEN: AtomicU64 = AtomicU64::new(0);
static LPC_CONNECT_WAIT_FAILURES: AtomicU64 = AtomicU64::new(0);
static LPC_REQUEST_WAIT_PARKED: AtomicU64 = AtomicU64::new(0);
static LPC_REQUEST_WAIT_WOKEN: AtomicU64 = AtomicU64::new(0);
static LPC_REQUEST_WAIT_REDRIVES: AtomicU64 = AtomicU64::new(0);
static LPC_REQUEST_WAIT_FAILURES: AtomicU64 = AtomicU64::new(0);
static USERCONNECT_COPY_FAILURES: AtomicU64 = AtomicU64::new(0);
static WIN32K_MSG_COPY_FAILURES: AtomicU64 = AtomicU64::new(0);
static BUILD_HWND_LIST_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static GET_ICON_INFO_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static CREATE_BITMAP_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static CREATE_DIB_SECTION_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static CREATE_DIBITMAP_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static TEXT_EXTENT_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static CHAR_WIDTH_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static OPEN_DCW_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static LOAD_KEYBOARD_LAYOUT_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static MESSAGE_CALL_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static SET_WINDOW_POS_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static DEFER_WINDOW_POS_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static GET_ATOM_NAME_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static SESSION_ATOM_NAME_SERVE_TRACE: AtomicU64 = AtomicU64::new(0);
static SESSION_BUILTIN_CLASS_SERVE_TRACE: AtomicU64 = AtomicU64::new(0);
static DEF_SET_TEXT_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static SET_CURSOR_ICON_DATA_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static STRETCH_DIBITS_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static FIND_CURSOR_ICON_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static CURSOR_LOOKUP_OWNER_TRACE: AtomicU64 = AtomicU64::new(0);
static WINLOGON_BITBLT_OWNER_TRACE: AtomicU64 = AtomicU64::new(0);
static WINLOGON_MESSAGE_CALL_OWNER_TRACE: AtomicU64 = AtomicU64::new(0);
static WINLOGON_WINDOW_STATION_OWNER_TRACE: AtomicU64 = AtomicU64::new(0);
static USERINIT_GUI_OWNER_TRACE: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_TRACE: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_TCB: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_ID: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_DISPATCH: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_LANE_INDEX: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_LANE_GENERATION: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_EVENT_ID: AtomicU64 = AtomicU64::new(0);
static WINLOGON_GUI_WAIT_EVENT_GENERATION: AtomicU64 = AtomicU64::new(0);

fn traced_gui_call(
    client: win32k_glue::Win32kClientContext,
    ssn: u64,
) -> Option<(&'static str, &'static AtomicU64, u64)> {
    if ssn == 0x103d {
        Some(("cursor-lookup", &CURSOR_LOOKUP_OWNER_TRACE, 4096))
    } else if ssn == 0x1008
        && client.process_role == Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
        && client.role == Some(HostedThreadRole::WinlogonWorker { slot: 1 })
    {
        Some(("winlogon-bitblt", &WINLOGON_BITBLT_OWNER_TRACE, 2048))
    } else if ssn == NTUSER_MESSAGE_CALL_SSN
        && client.process_role == Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
        && client.role == Some(HostedThreadRole::Main)
    {
        Some(("winlogon-message-call", &WINLOGON_MESSAGE_CALL_OWNER_TRACE, 4096))
    } else if ssn == 0x1286
        && client.process_role == Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
        && client.role == Some(HostedThreadRole::Main)
    {
        Some(("winlogon-window-station-user", &WINLOGON_WINDOW_STATION_OWNER_TRACE, 1024))
    } else if client.process_role
        == Some(nt_exe_image::HostedProcessRole::InteractiveShellBootstrap)
        && client.role == Some(HostedThreadRole::Main)
    {
        Some(("userinit-gui", &USERINIT_GUI_OWNER_TRACE, 128))
    } else {
        None
    }
}
static CURSOR_LOOKUP_LAST_INCOMPLETE_DISPATCH: AtomicU64 = AtomicU64::new(0);
static CURSOR_LOOKUP_LAST_INCOMPLETE_LANE_INDEX: AtomicU64 = AtomicU64::new(0);
static CURSOR_LOOKUP_LAST_INCOMPLETE_LANE_GENERATION: AtomicU64 = AtomicU64::new(0);

pub(crate) fn cursor_lookup_last_incomplete() -> Option<(u64, nt_component_suspension::LaneHandle)> {
    let dispatch = CURSOR_LOOKUP_LAST_INCOMPLETE_DISPATCH.load(Ordering::Relaxed);
    (dispatch != 0).then_some((dispatch, nt_component_suspension::LaneHandle {
        index: CURSOR_LOOKUP_LAST_INCOMPLETE_LANE_INDEX.load(Ordering::Relaxed) as u32,
        generation: CURSOR_LOOKUP_LAST_INCOMPLETE_LANE_GENERATION.load(Ordering::Relaxed),
    }))
}

/// Log copied pump flags before its completion moves into an exact pending owner.
/// This may run at an isolated provider boundary, so it never reads CALLS.
pub(crate) fn trace_cursor_lookup_pump(
    client: win32k_glue::Win32kClientContext,
    ssn: u64,
    dispatch_id: u64,
    lane: nt_component_suspension::LaneHandle,
    flags: u16,
) {
    let Some((label, budget, limit)) = traced_gui_call(client, ssn) else { return; };
    if budget.fetch_add(1, Ordering::Relaxed) >= limit { return; }
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(record,
        "[{}-pump] pi/pid/gen/tid/tcb={}/{}/{}/{}/{} dispatch={} lane={:?} flags=0x{:03x} bits=complete/callback/provider/lpc/receive/root/service/maintenance/nested/quarantine",
        label, client.pi, client.pid, client.generation, client.tid, client.tcb,
        dispatch_id, lane, flags);
    sel4_rt::print_record(record.bytes());
}

/// Bounded root-side trace of one original Call across GUI staging and provider entry.
/// Neither the copied key nor the numeric Reply authorizes a settlement.
pub(crate) unsafe fn trace_cursor_lookup_owner(
    stage: &str,
    client: win32k_glue::Win32kClientContext,
    ssn: u64,
    dispatch_id: u64,
    lane: Option<nt_component_suspension::LaneHandle>,
    entered: bool,
    not_completed: bool,
    callback_suspended: bool,
) {
    let Some((label, budget, limit)) = traced_gui_call(client, ssn) else { return; };
    if ssn == 0x103d && stage == "provider-return" && not_completed {
        if let Some(lane) = lane {
            CURSOR_LOOKUP_LAST_INCOMPLETE_LANE_INDEX.store(u64::from(lane.index), Ordering::Relaxed);
            CURSOR_LOOKUP_LAST_INCOMPLETE_LANE_GENERATION.store(lane.generation, Ordering::Relaxed);
        }
        CURSOR_LOOKUP_LAST_INCOMPLETE_DISPATCH.store(dispatch_id, Ordering::Relaxed);
    }
    if budget.fetch_add(1, Ordering::Relaxed) >= limit {
        return;
    }
    use core::fmt::Write;
    let key = crate::spawn_hosts::shared_ingress::owner::runtime::observed_win32k_call_for_client(
        client, ssn,
    );
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    let _ = writeln!(record,
        "[{}-owner] stage={} pi/pid/gen/tid/badge/tcb={}/{}/{}/{}/{}/{} original-tcb/seq/reply={:?} dispatch={} lane={:?} entered={} not-completed={} callback-suspended={} ssn=0x{:x}",
        label, stage, client.pi, client.pid, client.generation, client.tid, client.badge, client.tcb,
        key, dispatch_id, lane, u8::from(entered), u8::from(not_completed),
        u8::from(callback_suspended), ssn);
    sel4_rt::print_record(record.bytes());
}

/// The provider entry boundary may be nested: log copied dispatch metadata only.
/// CALLS is root owned and must never be scanned from the isolated provider pump.
pub(crate) fn trace_cursor_lookup_lane(
    stage: &str,
    client: win32k_glue::Win32kClientContext,
    ssn: u64,
    dispatch_id: u64,
    lane: nt_component_suspension::LaneHandle,
) {
    let Some((label, budget, limit)) = traced_gui_call(client, ssn) else { return; };
    if budget.fetch_add(1, Ordering::Relaxed) >= limit { return; }
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    let _ = writeln!(record,
        "[{}-owner] stage={} pi/pid/gen/tid/badge/tcb={}/{}/{}/{}/{}/{} dispatch={} lane={:?} original-key=root-only ssn=0x{:x}",
        label, stage, client.pi, client.pid, client.generation, client.tid, client.badge, client.tcb,
        dispatch_id, lane, ssn);
    sel4_rt::print_record(record.bytes());
}
static SESSION_CURSOR_SERVE_TRACE: AtomicU64 = AtomicU64::new(0);
static EXT_TEXT_OUT_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static PAINTSTRUCT_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static USER_RECT_MARSHAL_TRACE: AtomicU64 = AtomicU64::new(0);
static NTUSER_CALL_ONE_PARAM_TRACE: AtomicU64 = AtomicU64::new(0);
static mut SERVICE_SSN_RING_WORK: [u16; 32] = [0; 32];
static mut SERVICE_SSN_RING_BADGE_WORK: [u8; 32] = [0; 32];
static mut SERVICE_WL_RING_WORK: [u16; 48] = [0; 48];
static mut SERVICE_PROCS_WORK: alloc::vec::Vec<ProcExec> = alloc::vec::Vec::new();
#[path = "component_receive_vspace.rs"]
pub(crate) mod receive_vspace;
static SERVICE_PROCS_ALLOCATION_FAILURES: AtomicU64 = AtomicU64::new(0);
static mut SERVICE_EXE_IMAGES_WORK: nt_exe_image::ImageTable<HOSTED_PROCESS_IMAGE_CAP> =
    nt_exe_image::ImageTable::new();
static mut SERVICE_EXE_IMAGE_CATALOG_WORK: nt_exe_image::OwnedHostedImageCatalog<
    HOSTED_PROCESS_IMAGE_CAP,
> = nt_exe_image::OwnedHostedImageCatalog::new();
static mut SERVICE_HOSTED_LOADED_IMAGES_WORK: HostedLoadedImageTable =
    HostedLoadedImageTable::new();
static mut SERVICE_GENERIC_SECTIONS_WORK: GenericSectionTable = GenericSectionTable::new();
static SERVICE_GENERIC_SECTIONS_INITIALIZED: AtomicBool = AtomicBool::new(false);
static BOOTSTRAP_SECTION_OWNER_ACTIVE: AtomicBool = AtomicBool::new(false);
static SERVICE_DELAY_DRAIN_HANDLER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn section_create_handler_available() -> bool {
    SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) != 0
}

#[derive(Clone, Copy)]
struct ComponentCallbackTransfer {
    token: u64,
    context: win32k_glue::StagedUserCallbackContext,
}

/// A running callback's nested syscall transfers only its active external token. The staged
/// context belongs to a *completed* NtCallbackReturn and is never inferred from that token.
#[derive(Clone, Copy)]
enum NestedWaitTransfer {
    None,
    CallbackReturn(ComponentCallbackTransfer),
    InCallback { lane: nt_component_suspension::LaneHandle, token: u64 },
}

impl NestedWaitTransfer {
    fn from_completed(transfer: Option<ComponentCallbackTransfer>) -> Self {
        transfer.map(Self::CallbackReturn).unwrap_or(Self::None)
    }

    fn token(self) -> Option<u64> {
        match self {
            Self::None => None,
            Self::CallbackReturn(transfer) => Some(transfer.token),
            Self::InCallback { token, .. } => Some(token),
        }
    }

    fn context(self) -> Option<win32k_glue::StagedUserCallbackContext> {
        match self {
            Self::CallbackReturn(transfer) => Some(transfer.context),
            Self::None | Self::InCallback { .. } => None,
        }
    }

    unsafe fn admits(self, client: win32k_glue::Win32kClientContext,
        lane: nt_component_suspension::LaneHandle) -> bool
    {
        match self {
            Self::None => true,
            Self::CallbackReturn(transfer) => transfer.token != 0,
            Self::InCallback { lane: captured, token } => captured == lane
                && win32k_glue::in_callback_nested_wait_token_is_current(
                    client, captured, token,
                )
                && (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
                    .external_top(lane).ok().flatten() == Some(token),
        }
    }
}

use crate::retained_admissions::RetainedWaitAdmission;
#[path = "service_callback_wait_retention.rs"]
mod callback_wait_retention;
use callback_wait_retention::{admit_callback_wait, RetainedCallbackWait};

const COMPONENT_SUSPENSION_MAX_DEPTH: usize = 64;
const COMPONENT_EXECUTION_LANE_CAPACITY: usize = 256;
static mut PROVIDER_WAIT_ARBITER: nt_provider_wait::ProviderDispatcherWaitArbiter<
    crate::exec_handler::ProviderDispatcherLease,
> = nt_provider_wait::ProviderDispatcherWaitArbiter::new();
pub(crate) type ComponentLanes = nt_component_suspension::ComponentSuspensionLanes<
    ComponentNativeContinuation,
    ComponentSuspensionCompletion,
    component_terminal::NativeTerminal,
>;
pub(crate) static mut COMPONENT_SUSPENSIONS: ComponentLanes = nt_component_suspension::ComponentSuspensionLanes::new(
    COMPONENT_EXECUTION_LANE_CAPACITY,
    COMPONENT_SUSPENSION_MAX_DEPTH,
);

/// Copy the exact lane's retained frames before writing a one-time stall trace. These numeric
/// observations cannot select, complete, or recycle any continuation or physical Reply.
pub(crate) unsafe fn trace_stale_suspension_frames(lane_index: u64, lane_generation: u64) {
    const CAP: usize = 16;
    let mut rows = [[0u64; 19]; CAP];
    let mut mutant_objects: [Option<(nt_provider_wait::ProviderDomainIdentity, nt_provider_wait::ProviderWaitObject)>; CAP] = [None; CAP];
    let mut count = 0usize;
    let mut overflow = 0u64;
    {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        let arbiter = &*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER);
        for (lane, frame) in lanes.frames() {
            if lane.index as u64 != lane_index || lane.generation != lane_generation {
                continue;
            }
            if count == CAP { overflow += 1; continue; }
            let client = frame.owner.hosted_client();
            let phase = match &frame.phase {
                nt_component_suspension::SuspensionPhase::Waiting => 1,
                nt_component_suspension::SuspensionPhase::Selected { .. } => 2,
                nt_component_suspension::SuspensionPhase::Resuming { .. } => 3,
                nt_component_suspension::SuspensionPhase::ResumingChildParked { .. } => 9,
                nt_component_suspension::SuspensionPhase::ResumingChildQuarantined { .. } => 10,
                nt_component_suspension::SuspensionPhase::Cancelled { .. } => 4,
                nt_component_suspension::SuspensionPhase::MaintenanceWaiting { .. } => 5,
                nt_component_suspension::SuspensionPhase::MaintenanceReady { .. } => 6,
                nt_component_suspension::SuspensionPhase::MaintenanceResuming { .. } => 7,
                nt_component_suspension::SuspensionPhase::NestedTerminal => 8,
                nt_component_suspension::SuspensionPhase::ResumeRefused { .. } => 11,
            };
            let no_wait_details = [0u64; 7];
            let (pending_kind, wait_id, pending_dispatch, pending_ssn, admitted, wait_details) =
                match frame.continuation.hosted().map(|hosted| &hosted.pending) {
                    Some(component_continuation::PendingComponentDispatch::Provider(pending)) => {
                        let first = (pending.request.header.object_count != 0)
                            .then(|| pending.request.objects.first()).flatten();
                        if let Some(object) = first.filter(|object| object.object_type == nt_provider_wait::ProviderWaitObjectType::Mutant as u32) {
                            mutant_objects[count] = Some((nt_provider_wait::ProviderDomainIdentity {
                                domain: pending.request.header.provider_domain,
                                generation: pending.request.header.provider_generation,
                            }, *object));
                        }
                        (1, pending.request.header.wait_id, pending.dispatch.dispatch_id,
                            pending.dispatch.ssn, arbiter.contains(pending.request.header.wait_id) as u64,
                            [pending.request.header.wait_type as u64,
                                pending.request.header.timeout_kind as u64,
                                pending.request.header.timeout_100ns as u64,
                                pending.request.header.object_count as u64,
                                first.map_or(0, |object| object.object_type as u64),
                                first.map_or(0, |object| object.object_id),
                                first.map_or(0, |object| object.object_generation)])
                    },
                    Some(component_continuation::PendingComponentDispatch::Lpc(pending)) =>
                        (2, 0, pending.dispatch.dispatch_id, pending.dispatch.ssn, 0, no_wait_details),
                    Some(component_continuation::PendingComponentDispatch::Receive(pending)) =>
                        (3, 0, pending.snapshot.dispatch.dispatch_id, pending.snapshot.dispatch.ssn, 0, no_wait_details),
                    Some(component_continuation::PendingComponentDispatch::ServiceWait(pending)) =>
                        (4, 0, pending.snapshot.dispatch.dispatch_id, pending.snapshot.dispatch.ssn, 0, no_wait_details),
                    Some(component_continuation::PendingComponentDispatch::RootMaintenance(pending)) =>
                        (5, 0, pending.snapshot.dispatch.dispatch_id, pending.snapshot.dispatch.ssn, 0, no_wait_details),
                    Some(component_continuation::PendingComponentDispatch::NestedRestore(_)) =>
                        (6, 0, 0, 0, 0, no_wait_details),
                    Some(component_continuation::PendingComponentDispatch::GuiCopyout(_)) =>
                        (8, 0, 0, 0, 0, no_wait_details),
                    None => (7, 0, 0, 0, 0, no_wait_details),
                };
            rows[count][..12].copy_from_slice(&[
                frame.key.kind as u64, frame.key.id, frame.admission_sequence, phase,
                frame.owner.dispatch_id, client.map_or(0, |row| row.client_pi as u64),
                client.map_or(0, |row| row.client_tid), pending_kind, wait_id,
                pending_dispatch, pending_ssn, admitted,
            ]);
            rows[count][12..].copy_from_slice(&wait_details);
            count += 1;
        }
    }
    for (index, row) in rows[..count].iter().enumerate() {
        print_str(b"[pump-stale-suspension] kind/id/admission/phase/owner-dispatch/pi/tid/pending-kind/wait-id/pending-dispatch/ssn/arbiter/wait-type/timeout-kind/timeout-raw-100ns/object-count/first-type/first-id/first-generation=");
        print_u64(row[0]);
        for value in &row[1..] { print_str(b"/"); print_u64(*value); }
        print_str(b"\n");
        if let Some((provider, object)) = mutant_objects[index] {
            print_str(b"[pump-stale-mutant] provider-domain/generation/object-id/generation/flags/wait-id=");
            print_u64(provider.domain); print_str(b"/"); print_u64(provider.generation);
            print_str(b"/"); print_u64(object.object_id);
            print_str(b"/"); print_u64(object.object_generation);
            print_str(b"/"); print_u64(object.flags as u64);
            print_str(b"/"); print_u64(row[8]);
            if let Some(snapshot) = crate::provider_dispatcher_backend::snapshot_sync_for_stale_trace(provider, object) {
                print_str(b" canonical-generation/local-id/body/signal-state/wait-leases/storage-offset=");
                print_u64(snapshot.canonical.map_or(0, |canonical| canonical.object_generation));
                print_str(b"/"); print_u64(snapshot.id.raw());
                print_str(b"/"); print_hex_u64(snapshot.body);
                print_str(b"/");
                if snapshot.signal_state < 0 { print_str(b"-"); }
                print_u64(snapshot.signal_state.unsigned_abs() as u64);
                print_str(b"/"); print_u64(snapshot.wait_leases as u64);
                print_str(b"/"); print_u64(snapshot.storage.offset);
                match snapshot.storage.backing {
                    nt_provider_wait::ProviderEventBacking::Static { instance_generation } => {
                        print_str(b" storage=static/"); print_u64(instance_generation);
                    }
                    nt_provider_wait::ProviderEventBacking::Allocation { arena_id, arena_generation, allocation_id, allocation_generation } => {
                        print_str(b" storage=allocation/"); print_u64(arena_id);
                        print_str(b"/"); print_u64(arena_generation);
                        print_str(b"/"); print_u64(allocation_id);
                        print_str(b"/"); print_u64(allocation_generation);
                    }
                    nt_provider_wait::ProviderEventBacking::Stack { lane_id, lane_generation, dispatch_id, activation_generation } => {
                        print_str(b" storage=stack/"); print_u64(lane_id);
                        print_str(b"/"); print_u64(lane_generation);
                        print_str(b"/"); print_u64(dispatch_id);
                        print_str(b"/"); print_u64(activation_generation);
                    }
                }
                match snapshot.mutant_owner {
                    Some(nt_component_suspension::SuspensionCaller::Hosted(holder)) => {
                        print_str(b" holder=hosted/"); print_u64(holder.client_pi as u64);
                        print_str(b"/"); print_u64(holder.client_generation);
                        print_str(b"/"); print_u64(holder.client_tid);
                        print_str(b"/"); print_u64(holder.client_badge);
                    }
                    Some(nt_component_suspension::SuspensionCaller::Kernel { lane }) => {
                        print_str(b" holder=kernel/"); print_u64(lane.index as u64);
                        print_str(b"/"); print_u64(lane.generation);
                    }
                    None => print_str(b" holder=none"),
                }
            } else {
                print_str(b" snapshot=absent");
            }
            print_str(b"\n");
        }
    }
    if overflow != 0 {
        print_str(b"[pump-stale-suspension] overflow=");
        print_u64(overflow);
        print_str(b"\n");
    }
}

// Advances only after the independent outer worker has returned. A parked native syscall
// captures this epoch; timer notification alone cannot authorize its resume.
static ROOT_MAINTENANCE_PASS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn root_maintenance_pass() -> u64 {
    ROOT_MAINTENANCE_PASS.load(Ordering::Acquire)
}

/// Identify a startup completion's protocol shape without changing its retained owner.
pub(crate) unsafe fn component_execution_lane_is_starting(
    lane: nt_component_suspension::LaneHandle,
) -> bool {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    lanes.running() == Some(lane)
        && lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Starting)
}

pub(crate) unsafe fn component_execution_lane_binding(
    lane: nt_component_suspension::LaneHandle,
) -> Option<nt_component_suspension::LaneBinding> {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .binding(lane)
        .ok()
}

/// Current transport snapshot only. Admission still requires the retained activation, physical
/// provider lifetime and phase-specific owner; a copied caller cannot authorize execution.
pub(crate) unsafe fn kernel_provider_current_binding(
    caller: nt_user_host::provider_kernel_activation::KernelProviderCaller,
) -> Result<nt_component_suspension::LaneBinding, u32> {
    caller.current_binding(&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
}

fn component_execution_lane_reply(
    lanes: &nt_component_suspension::ComponentSuspensionLanes<
        ComponentNativeContinuation,
        ComponentSuspensionCompletion,
        component_terminal::NativeTerminal,
    >,
    lane: nt_component_suspension::LaneHandle,
) -> Option<u64> {
    lanes.binding(lane).ok().map(|binding| binding.reply_object)
}

pub(crate) unsafe fn component_execution_dispatch_identity(
    lane: nt_component_suspension::LaneHandle,
) -> Option<nt_component_suspension::LaneDispatchIdentity> {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .active_dispatch_identity(lane)
        .ok()
        .flatten()
}

pub(crate) unsafe fn component_execution_lane_is_idle(
    lane: nt_component_suspension::LaneHandle,
) -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).phase(lane)
        == Ok(nt_component_suspension::LanePhase::Idle)
}

/// Read-only canonical phase for physical-lane admission diagnostics.
pub(crate) unsafe fn component_execution_lane_phase(
    lane: nt_component_suspension::LaneHandle,
) -> Option<nt_component_suspension::LanePhase> {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).phase(lane).ok()
}

pub(crate) unsafe fn component_execution_lane_is_running(
    lane: nt_component_suspension::LaneHandle,
) -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).phase(lane)
        == Ok(nt_component_suspension::LanePhase::Running)
}

pub(crate) unsafe fn component_execution_lane_can_grow() -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).can_add_lane()
}

pub(crate) unsafe fn component_execution_is_busy() -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).execution_busy()
}

/// A fresh win32k dispatch may not start now: a lane's returning pump is unsettled, or a
/// dispatch holds the singleton shared page (#419).
pub(crate) unsafe fn component_shared_publication_is_busy() -> bool {
    component_fresh_dispatch_busy() || crate::win32k_shared_page_authority::is_held()
}

/// The suspension-model half of the busy fence. The win32k funnel checks only this: it takes
/// the page itself, and a nested child legitimately starts while its parent holds the page.
pub(crate) unsafe fn component_fresh_dispatch_busy() -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).fresh_dispatch_busy()
}

/// Whether win32k would still refuse a fresh dispatch once the running lane has parked.
pub(crate) unsafe fn component_fresh_dispatch_fenced_after_park() -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).fresh_dispatch_fenced_after_park()
}

pub(crate) unsafe fn component_has_retained_terminal() -> bool {
    (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .terminal_identities()
        .next()
        .is_some()
}

pub(crate) unsafe fn resume_external_component_execution_lane(
    lane: nt_component_suspension::LaneHandle,
    token: u64,
) -> bool {
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let Some(reply_object) = component_execution_lane_reply(lanes, lane) else {
        return false;
    };
    lanes.resume_external(lane, reply_object, token).is_ok()
}

pub(crate) unsafe fn component_external_resume_ready(
    lane: nt_component_suspension::LaneHandle,
    token: u64,
) -> bool {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let Some(reply_object) = component_execution_lane_reply(lanes, lane) else {
        return false;
    };
    lanes.can_resume_external(lane, reply_object, token) == Ok(true)
}

pub(crate) unsafe fn suspend_component_execution_lane_for_callback(
    lane: nt_component_suspension::LaneHandle,
    token: u64,
) -> bool {
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let Some(reply_object) = component_execution_lane_reply(lanes, lane) else {
        return false;
    };
    lanes.suspend_running(lane, reply_object, token).is_ok()
}

pub(crate) unsafe fn repark_external_component_execution_lane(
    lane: nt_component_suspension::LaneHandle,
    token: u64,
) -> bool {
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let Some(reply_object) = component_execution_lane_reply(lanes, lane) else {
        return false;
    };
    lanes.repark_external(lane, reply_object, token).is_ok()
}

pub(crate) unsafe fn complete_external_component_execution_lane(
    lane: nt_component_suspension::LaneHandle,
    token: u64,
) -> bool {
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let Some(reply_object) = component_execution_lane_reply(lanes, lane) else {
        return false;
    };
    let completed = lanes.complete_external(lane, reply_object, token).is_ok();
    if completed {
        crate::driver_launch::win32k_device_properties::retire_completed_transfers();
    }
    completed
}

/// Retire only a final callback token, preserving the dispatch for shared transport completion.
/// False leaves nested ownership unchanged so the caller can adopt the returned Call before
/// completing the token through the ordinary suspension-preserving transition.
pub(crate) unsafe fn retire_external_component_execution_lane(
    lane: nt_component_suspension::LaneHandle,
    token: u64,
) -> Result<bool, ()> {
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let reply = component_execution_lane_reply(lanes, lane).ok_or(())?;
    if lanes.phase(lane) != Ok(nt_component_suspension::LanePhase::Running)
        || lanes.running() != Some(lane)
        || lanes.external_top(lane) != Ok(Some(token))
    {
        return Err(());
    }
    if lanes.external_depth(lane).map_err(|_| ())? != 1
        || lanes.suspension_count(lane).map_err(|_| ())? != 0
    {
        return Ok(false);
    }
    lanes.retire_external_running(lane, reply, token).map_err(|_| ())?;
    Ok(true)
}

pub(crate) unsafe fn replace_external_component_execution_lane(
    lane: nt_component_suspension::LaneHandle,
    completed_token: u64,
    next_token: u64,
) -> bool {
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let Some(reply_object) = component_execution_lane_reply(lanes, lane) else {
        return false;
    };
    lanes
        .replace_external_running(lane, reply_object, completed_token, next_token)
        .is_ok()
}

static PROVIDER_WAIT_DISPATCH_ADMISSIONS: AtomicU64 = AtomicU64::new(0);
static COMPONENT_WAIT_DISPATCH_ADMISSIONS: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_PARKED_ADMISSIONS: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_RESUMES: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_SUCCESSFUL_RESUMES: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_REARMS: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_DISPATCH_COMPLETIONS: AtomicU64 = AtomicU64::new(0);
static COMPONENT_WAIT_DISPATCH_COMPLETIONS: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_CANCELLATIONS: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_NATIVE_REPLIES_ABANDONED: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_DISPATCHER_LEASES_ACQUIRED: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_DISPATCHER_LEASES_RELEASED: AtomicU64 = AtomicU64::new(0);
static PROVIDER_WAIT_ADMISSION_TRACE_N: AtomicU64 = AtomicU64::new(0);
static SERVICE_DELAY_NESTED_DRAINS: AtomicU64 = AtomicU64::new(0);
static SERVICE_CRASH_PARKED_MASK: AtomicU64 = AtomicU64::new(0);
static WATCHDOG_RUNNABLE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub(crate) struct ProviderWaitRuntimeStats {
    pub dispatch_admissions: u64,
    pub component_dispatch_admissions: u64,
    pub parked_admissions: u64,
    pub resumes: u64,
    pub successful_resumes: u64,
    pub rearms: u64,
    pub dispatch_completions: u64,
    pub component_dispatch_completions: u64,
    pub cancellations: u64,
    pub native_replies_abandoned: u64,
    pub dispatcher_leases_acquired: u64,
    pub dispatcher_leases_released: u64,
    pub active_continuations: usize,
    pub active_component_continuations: usize,
    pub active_waiters: usize,
    pub active_dispatcher_leases: usize,
    pub terminal: component_terminal::Stats,
}

pub(crate) fn provider_wait_record_dispatcher_lease_acquired() {
    PROVIDER_WAIT_DISPATCHER_LEASES_ACQUIRED.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn provider_wait_record_dispatcher_lease_released() {
    PROVIDER_WAIT_DISPATCHER_LEASES_RELEASED.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn provider_wait_runtime_stats() -> ProviderWaitRuntimeStats {
    unsafe {
        ProviderWaitRuntimeStats {
            dispatch_admissions: PROVIDER_WAIT_DISPATCH_ADMISSIONS.load(Ordering::Relaxed),
            component_dispatch_admissions: COMPONENT_WAIT_DISPATCH_ADMISSIONS
                .load(Ordering::Relaxed),
            parked_admissions: PROVIDER_WAIT_PARKED_ADMISSIONS.load(Ordering::Relaxed),
            resumes: PROVIDER_WAIT_RESUMES.load(Ordering::Relaxed),
            successful_resumes: PROVIDER_WAIT_SUCCESSFUL_RESUMES.load(Ordering::Relaxed),
            rearms: PROVIDER_WAIT_REARMS.load(Ordering::Relaxed),
            dispatch_completions: PROVIDER_WAIT_DISPATCH_COMPLETIONS.load(Ordering::Relaxed),
            component_dispatch_completions: COMPONENT_WAIT_DISPATCH_COMPLETIONS
                .load(Ordering::Relaxed),
            cancellations: PROVIDER_WAIT_CANCELLATIONS.load(Ordering::Relaxed),
            native_replies_abandoned: PROVIDER_WAIT_NATIVE_REPLIES_ABANDONED
                .load(Ordering::Relaxed),
            dispatcher_leases_acquired: PROVIDER_WAIT_DISPATCHER_LEASES_ACQUIRED.load(Ordering::Relaxed),
            dispatcher_leases_released: PROVIDER_WAIT_DISPATCHER_LEASES_RELEASED.load(Ordering::Relaxed),
            active_continuations: (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
                .frames()
                .filter(|(_, frame)| {
                    match frame.continuation {
                        ComponentNativeContinuation::Hosted(hosted) => {
                            matches!(hosted.pending, PendingComponentDispatch::Provider(_))
                        }
                        ComponentNativeContinuation::Kernel(_) => true,
                    }
                })
                .count(),
            active_component_continuations: (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
                .total_suspensions(),
            active_waiters: (&*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER)).len(),
            active_dispatcher_leases: (&*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER)).lease_count(),
            terminal: component_terminal::stats(),
        }
    }
}

fn trace_stack_growth_reply(
    pi: usize,
    old_badge: u64,
    new_badge: u64,
    msginfo: u64,
    mr0: u64,
    mr1: u64,
    mr2: u64,
    mr3: u64,
) {
    if STACK_GROWTH_REPLY_TRACE.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[stack-growth-reply] pi=");
    print_u64(pi as u64);
    print_str(b" old-badge=");
    print_u64(old_badge);
    print_str(b" new-badge=");
    print_u64(new_badge);
    print_str(b" mi=0x");
    print_hex((msginfo >> 32) as u32);
    print_hex(msginfo as u32);
    print_str(b" m0=0x");
    print_hex((mr0 >> 32) as u32);
    print_hex(mr0 as u32);
    print_str(b" m1=0x");
    print_hex((mr1 >> 32) as u32);
    print_hex(mr1 as u32);
    print_str(b" m2=0x");
    print_hex((mr2 >> 32) as u32);
    print_hex(mr2 as u32);
    print_str(b" m3=0x");
    print_hex((mr3 >> 32) as u32);
    print_hex(mr3 as u32);
    print_str(b"\n");
}

static mut SERVICE_DLL_PE_STORE_WORK: DllPeStore = DllPeStore::new();

const WIN32K_MSG_BYTES: usize = 48;
const WIN32K_BUILD_HWND_LIST_STAGE_BYTES: usize = 0x1000;
const WIN32K_BUILD_HWND_LIST_COUNT_OFFSET: u64 = 0x0ff0;
const WIN32K_BUILD_HWND_LIST_MAX_HANDLES: u32 = (WIN32K_BUILD_HWND_LIST_COUNT_OFFSET / 8) as u32;
const WIN32K_CREATE_BITMAP_STAGE_BYTES: usize = 0x4000;
const WIN32K_TEXT_EXTENT_STAGE_BYTES: usize = 0x4000;
const WIN32K_CHAR_WIDTH_STAGE_BYTES: usize = 0x4000;
const WIN32K_PAINTSTRUCT_STAGE_BYTES: usize = 72;
const WIN32K_RECT_STAGE_BYTES: usize = 16;
const NTGDI_BIT_BLT_SSN: u64 = 0x1008;
const NTUSER_INVALIDATE_RECT_SSN: u64 = 0x1004;
const NTUSER_REDRAW_WINDOW_SSN: u64 = 0x1012;
const NTUSER_BEGIN_PAINT_SSN: u64 = 0x1016;
const NTUSER_END_PAINT_SSN: u64 = 0x1018;
const NTUSER_MESSAGE_CALL_SSN: u64 = 0x1007;
const NTUSER_SET_WINDOW_POS_SSN: u64 = 0x1023;
const NTUSER_DEFER_WINDOW_POS_SSN: u64 = 0x1052;
const NTUSER_GET_UPDATE_RECT_SSN: u64 = 0x1053;
const NTUSER_VALIDATE_RECT_SSN: u64 = 0x10d1;
const NTGDI_STRETCH_BLT_SSN: u64 = 0x1030;
const NTGDI_LINE_TO_SSN: u64 = 0x1040;
const NTGDI_PAT_BLT_SSN: u64 = 0x1059;
const NTGDI_POLY_PAT_BLT_SSN: u64 = 0x106f;
const NTGDI_ALPHA_BLEND_SSN: u64 = 0x107d;
const NTGDI_STRETCH_DIBITS_INTERNAL_SSN: u64 = 0x1082;
const NTUSER_FILL_WINDOW_SSN: u64 = 0x108a;
const NTGDI_RECTANGLE_SSN: u64 = 0x1091;
const NTGDI_GET_TEXT_METRICS_W_SSN: u64 = nt_kernel_exec::gdi_text_metrics::GET_TEXT_METRICS_W_SSN;
const NTGDI_GET_TEXT_EXTENT_SSN: u64 = 0x1095;
const FNID_DEFWINDOWPROC: u64 = 0x029e;
const FNID_SENDMESSAGE: u64 = 0x02b1;
const ETO_PDY: u64 = 0x02000;
const WM_QUIT: u32 = 0x0012;
const STRETCH_DIBITS_FAIL_MISSING_SP: u64 = 1;
const STRETCH_DIBITS_FAIL_STACK_TAIL: u64 = 2;
const STRETCH_DIBITS_FAIL_LAYOUT: u64 = 3;
const STRETCH_DIBITS_FAIL_BITS_OVERFLOW: u64 = 4;
const STRETCH_DIBITS_FAIL_BMI_OVERFLOW: u64 = 5;
const STRETCH_DIBITS_FAIL_BITS_COPY: u64 = 6;
const STRETCH_DIBITS_FAIL_BMI_COPY: u64 = 7;
const CREATE_DIBITMAP_FAIL_MISSING_SP: u64 = 1;
const CREATE_DIBITMAP_FAIL_STACK_TAIL: u64 = 2;
const CREATE_DIBITMAP_FAIL_LAYOUT: u64 = 3;
const CREATE_DIBITMAP_FAIL_BITS_OVERFLOW: u64 = 4;
const CREATE_DIBITMAP_FAIL_BMI_OVERFLOW: u64 = 5;
const CREATE_DIBITMAP_FAIL_BITS_COPY: u64 = 6;
const CREATE_DIBITMAP_FAIL_BMI_COPY: u64 = 7;
const CREATE_DIBITMAP_FAIL_STAGE_RESOURCE: u64 = 8;
const CREATE_DIB_SECTION_FAIL_MISSING_SP: u64 = 1;
const CREATE_DIB_SECTION_FAIL_STACK_TAIL: u64 = 2;
const CREATE_DIB_SECTION_FAIL_LAYOUT: u64 = 3;
const CREATE_DIB_SECTION_FAIL_BMI_COPY: u64 = 4;
const CREATE_DIB_SECTION_FAIL_BMI_SIZE: u64 = 5;
const GET_ICON_INFO_FAIL_MISSING_SP: u64 = 1;
const GET_ICON_INFO_FAIL_STACK_TAIL: u64 = 2;
const GET_ICON_INFO_FAIL_DESC_COPY: u64 = 3;
const CBM_INIT: u64 = 0x04;
const CURSORDATA_BYTES: usize = 0x88;
const CURSORDATA_FLAGS_OFF: usize = 0x14;
const CURSORDATA_CPCUR_OFF: usize = 0x5c;
const CURSORDATA_CICUR_OFF: usize = 0x60;
const CURSORDATA_ASPCUR_OFF: usize = 0x68;
const CURSORDATA_AICUR_OFF: usize = 0x70;
const CURSORDATA_AJIFRATE_OFF: usize = 0x78;
const CURSORF_ACON: u32 = 0x0008;
const CURSORDATA_ACON_LIMIT: u32 = 1000;
const DEFERRED_CALLBACK_RETURN_N: usize = nt_user_callback::MAX_CONTINUATION_DEPTH;
static mut LPC_RECEIVE_WAITS: nt_lpc_continuation::ReceiveWaitTable<LpcReceiveContinuation> =
    nt_lpc_continuation::ReceiveWaitTable::new();
static mut LPC_CONNECT_WAITS: nt_lpc_continuation::ConnectWaitTable<LpcConnectContinuation, PendingLpcConnectCompletion> =
    nt_lpc_continuation::ConnectWaitTable::with_completion_storage(16);
static mut LPC_REQUEST_WAITS: nt_lpc_continuation::RequestWaitTable<LpcRequestContinuation> =
    nt_lpc_continuation::RequestWaitTable::new();
static mut LPC_COMPONENT_WAITS: nt_lpc_continuation::BrokerRequestWaitTable<
    nt_component_suspension::SuspensionKey,
> = nt_lpc_continuation::BrokerRequestWaitTable::new();

#[derive(Clone, Copy)]
struct SyscallReplyContext {
    regs: [u64; 18],
}

#[derive(Clone, Copy)]
struct AuthoritativeUnknownSyscallContext {
    tcb: u64,
    user: [u64; 20],
    msg_r8: u64,
    msg_r9: u64,
    msg_r10: u64,
    msg_sp: u64,
    msg_flags: u64,
}

impl SyscallReplyContext {
    /// The ingress-owned x64 register arguments (R10, RDX, R8, R9). Handlers take these
    /// rather than rereading the root IPC buffer, which later kernel queries can overwrite.
    fn register_args(&self) -> [u64; 4] {
        [self.regs[9], self.regs[3], self.regs[7], self.regs[8]]
    }

    unsafe fn capture(m0: u64, m1: u64, m2: u64, m3: u64) -> Self {
        let mut regs = [0u64; 18];
        regs[0] = m0;
        regs[1] = m1;
        regs[2] = m2;
        regs[3] = m3;
        let mut i = 4;
        while i < regs.len() {
            regs[i] = get_recv_mr(i);
            i += 1;
        }
        Self { regs }
    }

    fn from_unknown_syscall_user_context(user: &[u64; 20], next_ip: u64) -> Self {
        let mut regs = [0u64; 18];
        regs[0] = user[nt_user_callback::USER_CONTEXT_RAX];
        regs[1] = user[nt_user_callback::USER_CONTEXT_RBX];
        // seL4 reports UnknownSyscall slot 2 as the syscall return address
        // saved by SYSCALL. `TCBReadRegisters` reports the fault IP instead.
        // The reply path skips RCX, but preserving the wire shape keeps the
        // executive's register view coherent while the syscall is serviced.
        regs[2] = next_ip;
        regs[3] = user[nt_user_callback::USER_CONTEXT_RDX];
        regs[4] = user[nt_user_callback::USER_CONTEXT_RSI];
        regs[5] = user[nt_user_callback::USER_CONTEXT_RDI];
        regs[6] = user[nt_user_callback::USER_CONTEXT_RBP];
        regs[7] = user[nt_user_callback::USER_CONTEXT_R8];
        regs[8] = user[nt_user_callback::USER_CONTEXT_R9];
        regs[9] = user[nt_user_callback::USER_CONTEXT_R10];
        regs[10] = user[nt_user_callback::USER_CONTEXT_R11];
        regs[11] = user[nt_user_callback::USER_CONTEXT_R12];
        regs[12] = user[nt_user_callback::USER_CONTEXT_R13];
        regs[13] = user[nt_user_callback::USER_CONTEXT_R14];
        regs[14] = user[nt_user_callback::USER_CONTEXT_R15];
        regs[15] = user[nt_user_callback::USER_CONTEXT_RIP];
        regs[16] = user[nt_user_callback::USER_CONTEXT_RSP];
        regs[17] = user[nt_user_callback::USER_CONTEXT_RFLAGS];
        Self { regs }
    }

    unsafe fn restage_unknown_syscall_recv_from_user_context(
        user: &[u64; 20],
        next_ip: u64,
    ) -> Self {
        let context = Self::from_unknown_syscall_user_context(user, next_ip);
        let mut i = 4;
        while i < context.regs.len() {
            set_recv_mr(i, context.regs[i]);
            i += 1;
        }
        context
    }

}

unsafe fn capture_authoritative_unknown_syscall_context(
    nt_handler: &ExecNtHandler,
    badge: u64,
    next_ip: u64,
) -> Option<(AuthoritativeUnknownSyscallContext, SyscallReplyContext)> {
    let tcb = nt_handler.hosted_thread_tcb_for_badge(badge)?;
    let msg_r8 = get_recv_mr(7);
    let msg_r9 = get_recv_mr(8);
    let msg_r10 = get_recv_mr(9);
    let msg_sp = get_recv_mr(16);
    let msg_flags = get_recv_mr(17);
    let mut user = [0u64; 20];
    crate::win32k_glue::tcb_read_regs20(tcb, &mut user);
    let context =
        SyscallReplyContext::restage_unknown_syscall_recv_from_user_context(&user, next_ip);
    Some((
        AuthoritativeUnknownSyscallContext {
            tcb,
            user,
            msg_r8,
            msg_r9,
            msg_r10,
            msg_sp,
            msg_flags,
        },
        context,
    ))
}

fn trace_unknown_syscall_tcb_restage(
    ssn: u64,
    badge: u64,
    pi: usize,
    ctx: &AuthoritativeUnknownSyscallContext,
) {
    let user_r8 = ctx.user[nt_user_callback::USER_CONTEXT_R8];
    let user_r9 = ctx.user[nt_user_callback::USER_CONTEXT_R9];
    let user_r10 = ctx.user[nt_user_callback::USER_CONTEXT_R10];
    let user_sp = ctx.user[nt_user_callback::USER_CONTEXT_RSP];
    let user_flags = ctx.user[nt_user_callback::USER_CONTEXT_RFLAGS];
    let changed = ctx.msg_r8 != user_r8
        || ctx.msg_r9 != user_r9
        || ctx.msg_r10 != user_r10
        || ctx.msg_sp != user_sp
        || ctx.msg_flags != user_flags;
    let n = UNKNOWN_SYSCALL_TCB_RESTAGE_TRACE.fetch_add(1, Ordering::Relaxed);
    if !(n < 24 || ssn == 0x1286 || (changed && n < 128)) {
        return;
    }
    print_str(b"[unknown-syscall-tcb] #");
    print_u64(n);
    print_str(b" ssn=0x");
    print_hex_u64(ssn);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" pi=");
    print_u64(pi as u64);
    print_str(b" tcb=0x");
    print_hex_u64(ctx.tcb);
    print_str(b" msg-sp=0x");
    print_hex_u64(ctx.msg_sp);
    print_str(b" tcb-sp=0x");
    print_hex_u64(user_sp);
    print_str(b" msg-r8=0x");
    print_hex_u64(ctx.msg_r8);
    print_str(b" tcb-r8=0x");
    print_hex_u64(user_r8);
    print_str(b" msg-r9=0x");
    print_hex_u64(ctx.msg_r9);
    print_str(b" tcb-r9=0x");
    print_hex_u64(user_r9);
    print_str(b" msg-r10=0x");
    print_hex_u64(ctx.msg_r10);
    print_str(b" tcb-r10=0x");
    print_hex_u64(user_r10);
    print_str(b" msg-flags=0x");
    print_hex_u64(ctx.msg_flags);
    print_str(b" tcb-flags=0x");
    print_hex_u64(user_flags);
    print_str(b"\n");
}

#[derive(Clone, Copy)]
struct DeferredCallbackReturn {
    used: bool,
    processing: bool,
    quarantined: bool,
    pi: u32,
    badge: u64,
    tid: u64,
    result_pointer: u64,
    result_length: u64,
    callback_status: u64,
    reply: nt_syscall_abi::ParkedSyscallReply,
    reply_cap: u64,
    quarantined_context: Option<win32k_glue::StagedUserCallbackContext>,
    quarantined_wait: Option<RetainedCallbackWait>,
}

impl DeferredCallbackReturn {
    const EMPTY: Self = Self {
        used: false,
        processing: false,
        quarantined: false,
        pi: 0,
        badge: 0,
        tid: 0,
        result_pointer: 0,
        result_length: 0,
        callback_status: 0,
        reply: nt_syscall_abi::ParkedSyscallReply::native_call(),
        reply_cap: 0,
        quarantined_context: None,
        quarantined_wait: None,
    };
}

static mut DEFERRED_CALLBACK_RETURNS: [DeferredCallbackReturn; DEFERRED_CALLBACK_RETURN_N] =
    [DeferredCallbackReturn::EMPTY; DEFERRED_CALLBACK_RETURN_N];

unsafe fn reset_deferred_user_callback_returns() {
    let table = &mut *core::ptr::addr_of_mut!(DEFERRED_CALLBACK_RETURNS);
    for index in 0..DEFERRED_CALLBACK_RETURN_N {
        table[index] = DeferredCallbackReturn::EMPTY;
    }
}

unsafe fn reset_lpc_receive_waits() -> bool {
    (&mut *core::ptr::addr_of_mut!(LPC_RECEIVE_WAITS))
        .reset()
        .is_ok()
}

unsafe fn reset_lpc_connect_waits() -> bool {
    (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS))
        .reset()
        .is_ok()
}

unsafe fn reset_lpc_request_waits() -> bool {
    (&mut *core::ptr::addr_of_mut!(LPC_REQUEST_WAITS))
        .reset()
        .is_ok()
}

unsafe fn reset_lpc_component_waits() -> bool {
    (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS))
        .reset()
        .is_ok()
}

pub(crate) unsafe fn lpc_request_wait_reserve() -> Result<nt_lpc_continuation::Reservation, u32> {
    (&mut *core::ptr::addr_of_mut!(LPC_REQUEST_WAITS))
        .reserve()
        .map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)
}

pub(crate) unsafe fn lpc_request_wait_cancel_reservation(
    reservation: nt_lpc_continuation::Reservation,
) {
    let _ = (&mut *core::ptr::addr_of_mut!(LPC_REQUEST_WAITS)).cancel(reservation);
}

pub(crate) unsafe fn lpc_connect_wait_reserve() -> Result<nt_lpc_continuation::Reservation, u32> {
    let _durable = crate::allocator::enter_durable();
    (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS))
        .reserve()
        .map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)
}

pub(crate) unsafe fn lpc_connect_wait_cancel_reservation(
    reservation: nt_lpc_continuation::Reservation,
) {
    let _ = (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS)).cancel(reservation);
}

pub(crate) unsafe fn lpc_connect_wait_is_pending(connection_id: u64) -> bool {
    (&*core::ptr::addr_of!(LPC_CONNECT_WAITS))
        .find_connection(connection_id)
        .is_some()
}

unsafe fn lpc_thread_has_wait(tid: u64, badge: u64) -> bool {
    let receives = &*core::ptr::addr_of!(LPC_RECEIVE_WAITS);
    let connects = &*core::ptr::addr_of!(LPC_CONNECT_WAITS);
    let requests = &*core::ptr::addr_of!(LPC_REQUEST_WAITS);
    (0..receives.slot_count()).any(|slot| {
        receives
            .get(slot)
            .is_some_and(|wait| wait.continuation.tid == tid || wait.continuation.badge == badge)
    }) || (0..connects.slot_count()).any(|slot| {
        connects
            .get(slot)
            .is_some_and(|wait| wait.continuation.tid == tid || wait.continuation.badge == badge)
    }) || (0..requests.slot_count()).any(|slot| {
        requests
            .get(slot)
            .is_some_and(|wait| wait.continuation.tid == tid || wait.continuation.badge == badge)
    })
}

pub(crate) unsafe fn lpc_receive_wait_reserve() -> Result<nt_lpc_continuation::Reservation, u32> {
    (&mut *core::ptr::addr_of_mut!(LPC_RECEIVE_WAITS))
        .reserve()
        .map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)
}

pub(crate) unsafe fn lpc_receive_wait_cancel_reservation(
    reservation: nt_lpc_continuation::Reservation,
) {
    let _ = (&mut *core::ptr::addr_of_mut!(LPC_RECEIVE_WAITS)).cancel(reservation);
}

unsafe fn lpc_receive_wait_park(
    pending: PendingLpcReceivePark,
    pi: u32,
    process: nt_user_host::process_identity::ProcessIdentity,
    badge: u64,
    tid: u64,
) -> bool {
    if tid == 0 {
        return false;
    }
    let table = &mut *core::ptr::addr_of_mut!(LPC_RECEIVE_WAITS);
    if lpc_thread_has_wait(tid, badge) {
        return false;
    }
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return false;
    };
    if stolen == 0 {
        return false;
    }
    let continuation = LpcReceiveContinuation {
        deadline: pending.deadline,
        pi,
        process,
        badge,
        tid,
        memory: pending.memory,
        reply_cap: stolen,
    };
    if table
        .publish(
            pending.reservation,
            nt_lpc_continuation::PendingReceive {
                request: pending.request,
                continuation,
            },
        )
        .is_err()
    {
        return false;
    }
    reply_park.commit();
    LPC_RECEIVE_WAIT_PARKED.fetch_add(1, Ordering::Relaxed);
    if lpc_client()
        .and_then(|client| client.query_handle(pending.request.port_handle).ok())
        .is_some_and(|port| lpc_name_is(&port.name, b"\\LsaAuthenticationPort"))
    {
        LSA_SERVER_PARKS.fetch_add(1, Ordering::Relaxed);
    }
    print_str(b"[lpc-recv] pi=");
    print_u64(pi as u64);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" port=0x");
    print_hex_u64(pending.request.port_handle);
    print_str(b" msg=0x");
    print_hex_u64(pending.request.receive_message);
    if pending.request.port_context != 0 {
        print_str(b" ctx=0x");
        print_hex_u64(pending.request.port_context);
    }
    print_str(
        if matches!(
            pending.request.operation,
            nt_lpc_continuation::ReceiveOperation::Listen
        ) {
            b" listen=1"
        } else {
            b" listen=0"
        },
    );
    print_str(b" -> PARK LPC receiver\n");
    true
}

unsafe fn lpc_connect_wait_park(
    pending: PendingLpcConnectPark,
    pi: u32,
    process: nt_user_host::process_identity::ProcessIdentity,
    badge: u64,
    tid: u64,
) -> bool {
    if tid == 0 || lpc_thread_has_wait(tid, badge) {
        return false;
    }
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return false;
    };
    if stolen == 0 {
        return false;
    }
    let continuation = LpcConnectContinuation {
        pi,
        process,
        badge,
        tid,
        memory: pending.memory,
        name: pending.name,
        name_len: pending.name_len,
        reply_cap: stolen,
    };
    if (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS))
        .publish(
            pending.reservation,
            nt_lpc_continuation::PendingConnect {
                request: pending.request,
                continuation,
            },
        )
        .is_err()
    {
        return false;
    }
    reply_park.commit();
    LPC_CONNECT_WAIT_PARKED.fetch_add(1, Ordering::Relaxed);
    print_str(b"[lpc-connect-wait] pi=");
    print_u64(pi as u64);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" conn=");
    print_u64(pending.request.connection_id);
    print_str(b" -> PARK connector\n");
    true
}

unsafe fn lpc_request_wait_park(
    pending: PendingLpcRequestPark,
    pi: u32,
    process: nt_user_host::process_identity::ProcessIdentity,
    badge: u64,
    tid: u64,
) -> bool {
    if tid == 0 || lpc_thread_has_wait(tid, badge) {
        return false;
    }
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return false;
    };
    if stolen == 0 {
        return false;
    }
    let continuation = LpcRequestContinuation {
        pi,
        process,
        badge,
        tid,
        memory: pending.memory,
        completion: pending.completion,
        reply_cap: stolen,
    };
    if (&mut *core::ptr::addr_of_mut!(LPC_REQUEST_WAITS))
        .publish(
            pending.reservation,
            nt_lpc_continuation::PendingRequestWait {
                request: pending.request,
                continuation,
            },
        )
        .is_err()
    {
        return false;
    }
    reply_park.commit();
    LPC_REQUEST_WAIT_PARKED.fetch_add(1, Ordering::Relaxed);
    print_str(b"[lpc-request-wait] pi=");
    print_u64(pi as u64);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" port=0x");
    print_hex_u64(pending.request.port_handle);
    print_str(b" msgid=");
    print_u64(pending.request.message_id as u64);
    print_str(b" -> PARK requester\n");
    true
}

/// Transfer the current Call to its semantic continuation. Shared ingress already owns its
/// next receive Reply; only a private root channel needs a replacement pool object.
pub(crate) unsafe fn steal_main_reply() -> Option<u64> {
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    if stolen == 0 {
        return None;
    }
    let reply_park = root_reply_park::RootReplyPark::prepare()?;
    reply_park.commit();
    Some(stolen)
}

fn provider_wait_status_for_error<E>(error: nt_provider_wait::ProviderDispatcherWaitError<E>) -> i32 {
    match error {
        nt_provider_wait::ProviderDispatcherWaitError::NoCapacity => 0xC000_009Au32 as i32,
        _ => 0xC000_000Du32 as i32,
    }
}

fn provider_wait_error_detail(
    error: nt_provider_wait::ProviderDispatcherWaitError<u32>,
) -> u64 {
    match error {
        nt_provider_wait::ProviderDispatcherWaitError::InvalidRequest(error) => {
            0x100 | error as u64
        }
        nt_provider_wait::ProviderDispatcherWaitError::OwnerMismatch => 2,
        nt_provider_wait::ProviderDispatcherWaitError::UnsupportedObjectType => 3,
        nt_provider_wait::ProviderDispatcherWaitError::InvalidAdmissionSequence => 4,
        nt_provider_wait::ProviderDispatcherWaitError::DuplicateWait => 5,
        nt_provider_wait::ProviderDispatcherWaitError::NoCapacity => 6,
        nt_provider_wait::ProviderDispatcherWaitError::NotPoll => 7,
        nt_provider_wait::ProviderDispatcherWaitError::Backend(status) => {
            0x1_0000_0000 | u64::from(status)
        }
    }
}

fn trace_provider_wait_admission(stage: &[u8], wait_id: u64, status: i32, detail: u64) {
    let n = PROVIDER_WAIT_ADMISSION_TRACE_N.fetch_add(1, Ordering::Relaxed);
    if n >= 64 {
        return;
    }
    print_str(b"[provider-wait-admit] #");
    print_u64(n + 1);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" wait=");
    print_u64(wait_id);
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b" detail=0x");
    print_hex((detail >> 32) as u32);
    print_hex(detail as u32);
    print_str(b"\n");
}

fn winlogon_main_gui_wait(pending: &win32k_glue::PendingProviderWaitDispatch) -> bool {
    matches!(pending.dispatch.ssn, NTUSER_MESSAGE_CALL_SSN | 0x1286)
        && pending.client.process_role == Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
        && pending.client.role == Some(HostedThreadRole::Main)
}

pub(crate) fn trace_winlogon_gui_wait(
    stage: &str,
    pending: &win32k_glue::PendingProviderWaitDispatch,
) {
    if !winlogon_main_gui_wait(pending)
        || WINLOGON_GUI_WAIT_TRACE.fetch_add(1, Ordering::Relaxed) >= 128
    {
        return;
    }
    use core::fmt::Write;
    let request = &pending.request;
    let mut record = nt_printf::record::RecordBuffer::<768>::new();
    let _ = write!(record,
        "[winlogon-gui-wait] stage={} ssn={:#x} pi/gen/tid/tcb={}/{}/{}/{} dispatch={} lane={:?} wait={} type={} timeout-kind={} timeout-100ns={} count={}",
        stage, pending.dispatch.ssn, pending.client.pi, pending.client.generation, pending.client.tid,
        pending.client.tcb, pending.dispatch.dispatch_id, pending.dispatch.lane,
        request.header.wait_id, request.header.wait_type,
        request.header.timeout_kind, request.header.timeout_100ns,
        request.header.object_count);
    for object in request.objects.iter().take((request.header.object_count as usize).min(8)) {
        let _ = write!(record, " object={}/{}/{}", object.object_type,
            object.object_id, object.object_generation);
    }
    let _ = writeln!(record);
    sel4_rt::print_record(record.bytes());
}

pub(crate) fn record_winlogon_gui_wait_parked(
    handler: &ExecNtHandler,
    pending: &win32k_glue::PendingProviderWaitDispatch,
) {
    if !winlogon_main_gui_wait(pending) { return; }
    let event = (pending.request.header.object_count == 1)
        .then_some(pending.request.objects[0])
        .filter(|object| object.object_type == nt_provider_wait::ProviderWaitObjectType::Event as u32);
    WINLOGON_GUI_WAIT_ID.store(pending.request.header.wait_id, Ordering::Relaxed);
    WINLOGON_GUI_WAIT_DISPATCH.store(pending.dispatch.dispatch_id, Ordering::Relaxed);
    WINLOGON_GUI_WAIT_LANE_INDEX.store(u64::from(pending.dispatch.lane.index), Ordering::Relaxed);
    WINLOGON_GUI_WAIT_LANE_GENERATION.store(pending.dispatch.lane.generation, Ordering::Relaxed);
    WINLOGON_GUI_WAIT_EVENT_ID.store(event.map_or(0, |object| object.object_id), Ordering::Relaxed);
    WINLOGON_GUI_WAIT_EVENT_GENERATION.store(
        event.map_or(0, |object| object.object_generation), Ordering::Relaxed);
    WINLOGON_GUI_WAIT_TCB.store(pending.client.tcb, Ordering::Release);
    if let Some(event) = event {
        trace_provider_wait_event(handler, "winlogon-parked", pending.request.header.wait_id,
            event.object_id, event.object_generation);
    }
}

/// Read the exact canonical Event behind a retained provider wait without selecting it.
fn trace_provider_wait_event(
    handler: &ExecNtHandler, stage: &str, wait_id: u64, object_id: u64, generation: u64,
) {
    let Some(id) = nt_kernel_exec::EventObjectId::from_wire_parts(object_id, generation) else {
        return;
    };
    let snapshot = match handler.event_objects.snapshot(id) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            use core::fmt::Write;
            let mut record = nt_printf::record::RecordBuffer::<256>::new();
            let _ = writeln!(record,
                "[provider-wait-event] stage={} wait={} object={}/{} snapshot-error={:?}",
                stage, wait_id, object_id, generation, error);
            sel4_rt::print_record(record.bytes());
            return;
        }
    };
    let state = handler.events.query_with_sequence(snapshot.native_identity);
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    let _ = writeln!(record,
        "[provider-wait-event] stage={} wait={} object={}/{} owner={:?} native={} local={:?} body={:?} leases={}/{}/{} backing={:?}",
        stage, wait_id, object_id, generation, snapshot.owner, snapshot.native_identity,
        snapshot.provider_local_identity, snapshot.provider_body,
        snapshot.native_wait_leases, snapshot.gui_wait_leases, snapshot.provider_wait_leases,
        state);
    sel4_rt::print_record(record.bytes());
}

pub(crate) fn clear_winlogon_gui_wait_state(
    pending: &win32k_glue::PendingProviderWaitDispatch,
) {
    if winlogon_main_gui_wait(pending) {
        WINLOGON_GUI_WAIT_TCB.store(0, Ordering::Release);
    }
}

pub(crate) unsafe fn trace_winlogon_gui_wait_state(tcb: u64) {
    if WINLOGON_GUI_WAIT_TCB.load(Ordering::Acquire) != tcb { return; }
    let wait_id = WINLOGON_GUI_WAIT_ID.load(Ordering::Relaxed);
    let dispatch = WINLOGON_GUI_WAIT_DISPATCH.load(Ordering::Relaxed);
    let lane = nt_component_suspension::LaneHandle {
        index: WINLOGON_GUI_WAIT_LANE_INDEX.load(Ordering::Relaxed) as u32,
        generation: WINLOGON_GUI_WAIT_LANE_GENERATION.load(Ordering::Relaxed),
    };
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let arbiter = &*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER);
    let top_wait = lanes.top(lane).ok().flatten().and_then(|frame|
        (frame.key.kind == nt_component_suspension::SuspensionKind::ProviderWait)
            .then_some(frame.key.id));
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    let _ = writeln!(record,
        "[winlogon-gui-wait-state] tcb={} dispatch={} lane={:?} recorded-wait={} recorded-retained={} top-wait={:?} top-retained={} phase={:?} active={:?} top={:?} external-depth={:?}",
        tcb, dispatch, lane, wait_id, u8::from(arbiter.contains(wait_id)),
        top_wait, u8::from(top_wait.is_some_and(|id| arbiter.contains(id))),
        lanes.phase(lane), lanes.active_dispatch_identity(lane),
        lanes.top(lane).map(|top| top.map(|frame| (frame.key, frame.owner.dispatch_id))),
        lanes.external_depth(lane));
    sel4_rt::print_record(record.bytes());
    if top_wait == Some(wait_id) {
        let object_id = WINLOGON_GUI_WAIT_EVENT_ID.load(Ordering::Relaxed);
        let generation = WINLOGON_GUI_WAIT_EVENT_GENERATION.load(Ordering::Relaxed);
        if object_id != 0 && generation != 0 {
            let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
            if !handler.is_null() {
                trace_provider_wait_event(&*handler, "winlogon-stationary", wait_id, object_id,
                    generation);
            }
        }
    }
}

/// Observe a foreign initial-thread callout only through its retained exact source binding.
pub(crate) unsafe fn trace_initial_thread_wait_state(
    source: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
) {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if handler.is_null() || (&*handler).capture_process_identity(source.pi) != Some(source.process) {
        return;
    }
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let arbiter = &*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER);
    for (lane, frame) in lanes.frames() {
        let ComponentNativeContinuation::Hosted(continuation) = &frame.continuation else { continue; };
        let HostedContinuationDestination::InitialThread(origin) = continuation.destination else {
            continue;
        };
        if origin.source() != source { continue; }
        let PendingComponentDispatch::Provider(pending) = continuation.pending else { continue; };
        let target = origin.target();
        let wait_id = pending.request.header.wait_id;
        let reply = continuation.return_target.delivery().map(|reply| reply.reply_cap())
            .or_else(|| continuation.return_target.retirement().map(|view| view.reply_cap));
        use core::fmt::Write;
        let mut record = nt_printf::record::RecordBuffer::<768>::new();
        let _ = writeln!(record,
            "[initial-thread-wait-state] source={}/{}/{} target={}/{}/{} target-live={} reply={:?} dispatch={} lane={:?} wait={} key-match={} owner-match={} arbiter={} waiting={} lane-phase={:?} objects={}",
            source.pi, source.tid, source.tcb, target.pi, target.tid, target.tcb,
            u8::from((&*handler).capture_process_identity(target.pi) == Some(target.process)),
            reply, pending.dispatch.dispatch_id, lane, wait_id,
            u8::from(frame.key == provider_wait_key(wait_id)),
            u8::from(Some(frame.owner) == provider_wait_expected_owner(pending)
                && pending.dispatch.lane == lane),
            u8::from(arbiter.contains(wait_id)),
            u8::from(matches!(&frame.phase, nt_component_suspension::SuspensionPhase::Waiting)),
            lanes.phase(lane), pending.request.header.object_count);
        sel4_rt::print_record(record.bytes());
        if pending.request.header.object_count == 1 {
            let event = pending.request.objects[0];
            if event.object_type == nt_provider_wait::ProviderWaitObjectType::Event as u32 {
                trace_provider_wait_event(&*handler, "initial-stationary", wait_id,
                    event.object_id, event.object_generation);
            }
        }
    }
}

/// Sample only the live shell-bootstrap main thread's exact hosted GUI owner.
/// An absent frame means the provider may still be executing; it is not a completed call.
pub(crate) unsafe fn trace_userinit_gui_continuation_state(
    source: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    lifetime: nt_process::ThreadLifetime,
) {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if handler.is_null()
        || (&*handler).capture_process_identity(source.pi) != Some(source.process)
        || (&*handler).hosted_main_thread_sample_owner(source.pi) != Some((source, lifetime))
    {
        return;
    }
    let generation = match source.process.generation {
        nt_types::ProcessGeneration::Hosted(generation)
        | nt_types::ProcessGeneration::Temporary(generation) => generation,
    };
    let expected = nt_component_suspension::SuspensionHostedClient {
        client_pi: source.pi as u32,
        client_generation: generation,
        client_tid: source.tid,
        client_badge: source.badge,
    };
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let mut matches = 0usize;
    for (lane, frame) in lanes.frames() {
        if frame.owner.hosted_client() != Some(expected) { continue; }
        matches += 1;
        if matches > 4 { continue; }
        let ComponentNativeContinuation::Hosted(continuation) = &frame.continuation else {
            sel4_rt::print_record(b"[userinit-gui-continuation] hosted-owner/nonhosted-frame\n");
            continue;
        };
        let client = continuation.pending.client();
        let client_matches = client.pi == expected.client_pi
            && client.generation == expected.client_generation
            && client.pid == u64::from(source.process.pid)
            && client.tid == expected.client_tid
            && client.badge == expected.client_badge
            && client.tcb == source.tcb;
        let kind = match continuation.pending {
            PendingComponentDispatch::Provider(_) => "provider",
            PendingComponentDispatch::Lpc(_) => "lpc",
            PendingComponentDispatch::Receive(_) => "receive",
            PendingComponentDispatch::ServiceWait(_) => "service-wait",
            PendingComponentDispatch::RootMaintenance(_) => "root-maintenance",
            PendingComponentDispatch::NestedRestore(_) => "nested-restore",
            PendingComponentDispatch::GuiCopyout(_) => "gui-copyout",
        };
        let reply = continuation.return_target.delivery().map(|view| view.reply_cap())
            .or_else(|| continuation.return_target.retirement().map(|view| view.reply_cap));
        use core::fmt::Write;
        let mut record = nt_printf::record::RecordBuffer::<768>::new();
        let _ = writeln!(record,
            "[userinit-gui-continuation] source={}/{}/{}/{} lane={:?} kind={} client-match={} destination={:?} reply={:?} owner={:?} key={:?} waiting={} lane-phase={:?} active={:?}",
            source.pi, generation, source.tid, source.tcb, lane, kind,
            u8::from(client_matches), continuation.destination, reply, frame.owner, frame.key,
            u8::from(matches!(&frame.phase, nt_component_suspension::SuspensionPhase::Waiting)),
            lanes.phase(lane), lanes.active_dispatch_identity(lane));
        sel4_rt::print_record(record.bytes());
    }
    if matches == 0 {
        sel4_rt::print_record(b"[userinit-gui-continuation] exact-frames=0\n");
    } else if matches > 4 {
        use core::fmt::Write;
        let mut record = nt_printf::record::RecordBuffer::<96>::new();
        let _ = writeln!(record, "[userinit-gui-continuation] exact-frames={} printed=4", matches);
        sel4_rt::print_record(record.bytes());
    }
}

fn provider_wait_expected_owner(
    pending: win32k_glue::PendingProviderWaitDispatch,
) -> Option<nt_provider_wait::ProviderWaitOwner> {
    let identity = crate::current_win32k_provider_domain()?;
    let owner = nt_provider_wait::ProviderWaitOwner {
        provider_domain: identity.domain,
        provider_generation: identity.generation,
        caller: nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: pending.client.pi,
                client_generation: pending.client.generation,
                client_tid: pending.client.tid,
                client_badge: pending.client.badge,
            },
        ),
        dispatch_id: pending.dispatch.dispatch_id,
    };
    owner.is_valid().then_some(owner)
}

/// Complete an explicit zero-time poll on the current pump's bound Reply. No logical lane
/// suspension, continuation allocation, waiter registration or nested dispatch is allowed here.
pub(crate) unsafe fn service_provider_wait_poll(
    channel: &spawn_hosts::PumpChannel,
    envelope: nt_user_host::provider_kernel_activation::KernelProviderServiceEnvelope,
) -> bool {
    let Some(page) = win32k_glue::provider_wait_page_for_channel(channel) else {
        return false;
    };
    let request = core::ptr::read_volatile(core::ptr::addr_of!((*page).request));
    if request.header.timeout_kind != nt_provider_wait::ProviderWaitTimeoutKind::Poll as u32
    {
        return false;
    }
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    let status = if channel.kernel_caller.is_some() {
        // Polls keep their distinct synchronous authority; blocking requests are captured below
        // the pump by the kernel activation's retained wait owner.
        kernel_provider_activation::service_event_poll(channel, envelope, &request)
    } else {
        match win32k_glue::current_provider_poll_owner(channel) {
            Some(owner) if !handler.is_null()
                && request.validate().is_ok_and(|validated| validated.owner == owner) => {
                let _durable = allocator::enter_durable();
                // Select older waiters before a new poll can consume a just-expired synchronization
                // timer. Selection only records completions; it cannot resume another provider lane.
                let _ = provider_timer_wake_due(&mut *handler, nt_time_snapshot());
                match (&*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER)).poll(
                    &mut *handler, &request, owner,
                ) {
                    Ok(status) => status,
                    Err(error) => provider_wait_status_for_error(error),
                }
            }
            _ => 0xC000_000Du32 as i32,
        }
    };
    core::ptr::write_volatile(
        core::ptr::addr_of_mut!((*page).result),
        nt_provider_wait::ProviderWaitResult::completed(request.header.wait_id, status),
    );
    trace_provider_wait_admission(
        if channel.kernel_caller.is_some() { b"poll-kernel" } else { b"poll-inline" },
        request.header.wait_id,
        status,
        request.header.object_count as u64,
    );
    true
}

fn lpc_wait_expected_owner(
    pending: win32k_glue::PendingLpcWaitDispatch,
) -> Option<nt_provider_wait::ProviderWaitOwner> {
    if pending.request.client_process != pending.client.pid
        || pending.request.client_thread != pending.client.tid
    {
        return None;
    }
    let identity = crate::current_win32k_provider_domain()?;
    let owner = nt_provider_wait::ProviderWaitOwner {
        provider_domain: identity.domain,
        provider_generation: identity.generation,
        caller: nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: pending.client.pi,
                client_generation: pending.client.generation,
                client_tid: pending.client.tid,
                client_badge: pending.client.badge,
            },
        ),
        dispatch_id: pending.dispatch.dispatch_id,
    };
    owner.is_valid().then_some(owner)
}

fn component_expected_owner(
    pending: PendingComponentDispatch,
) -> Option<nt_provider_wait::ProviderWaitOwner> {
    match pending {
        PendingComponentDispatch::Provider(pending) => provider_wait_expected_owner(pending),
        PendingComponentDispatch::Lpc(pending) => lpc_wait_expected_owner(pending),
        PendingComponentDispatch::Receive(pending) => Some(pending.yielded.owner),
        PendingComponentDispatch::ServiceWait(pending) => service_wait_expected_owner(pending),
        PendingComponentDispatch::RootMaintenance(pending) => Some(pending.yielded.owner),
        PendingComponentDispatch::NestedRestore(pending) => Some(pending.ticket.key().owner()),
        PendingComponentDispatch::GuiCopyout(pending) => {
            let identity = crate::current_win32k_provider_domain()?;
            let owner = nt_provider_wait::ProviderWaitOwner {
                provider_domain: identity.domain,
                provider_generation: identity.generation,
                caller: nt_component_suspension::SuspensionCaller::Hosted(
                    nt_component_suspension::SuspensionHostedClient {
                        client_pi: pending.client.pi,
                        client_generation: pending.client.generation,
                        client_tid: pending.client.tid,
                        client_badge: pending.client.badge,
                    },
                ),
                dispatch_id: unsafe { win32k_glue::ordinary_gui_copyout_owner::pending(pending.ticket)? }
                    .dispatch.dispatch_id,
            };
            owner.is_valid().then_some(owner)
        }
    }
}

fn service_wait_expected_owner(
    pending: win32k_glue::PendingServiceWaitDispatch,
) -> Option<nt_provider_wait::ProviderWaitOwner> {
    let identity = crate::current_win32k_provider_domain()?;
    let owner = nt_provider_wait::ProviderWaitOwner {
        provider_domain: identity.domain,
        provider_generation: identity.generation,
        caller: nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: pending.snapshot.client.pi,
                client_generation: pending.snapshot.client.generation,
                client_tid: pending.snapshot.client.tid,
                client_badge: pending.snapshot.client.badge,
            },
        ),
        dispatch_id: pending.snapshot.dispatch.dispatch_id,
    };
    owner.is_valid().then_some(owner)
}

fn provider_wait_key(wait_id: u64) -> nt_component_suspension::SuspensionKey {
    nt_component_suspension::SuspensionKey::provider_wait(wait_id)
}

fn component_suspension_key(
    pending: PendingComponentDispatch,
) -> nt_component_suspension::SuspensionKey {
    match pending {
        PendingComponentDispatch::Provider(pending) => {
            provider_wait_key(pending.request.header.wait_id)
        }
        PendingComponentDispatch::Lpc(pending) => {
            nt_component_suspension::SuspensionKey::lpc_request(pending.request.generation)
        }
        PendingComponentDispatch::Receive(pending) => {
            nt_component_suspension::SuspensionKey::receive(pending.yielded.child.admission_sequence())
        }
        PendingComponentDispatch::ServiceWait(pending) => {
            nt_component_suspension::SuspensionKey::service_wait(pending.yielded.token)
        }
        PendingComponentDispatch::RootMaintenance(pending) => {
            nt_component_suspension::SuspensionKey::root_maintenance(pending.yielded.dispatch.epoch())
        }
        PendingComponentDispatch::NestedRestore(pending) => {
            nt_component_suspension::SuspensionKey::nested_restore(
                pending.ticket.key().scope().sequence(),
            )
        }
        PendingComponentDispatch::GuiCopyout(pending) => {
            nt_component_suspension::SuspensionKey::gui_copyout(pending.ticket.generation())
        }
    }
}

unsafe fn lpc_wait_begin_after_stack_admission(
    nt_handler: &mut ExecNtHandler,
    pending: win32k_glue::PendingLpcWaitDispatch,
    key: nt_component_suspension::SuspensionKey,
    reservation: nt_lpc_continuation::Reservation,
) -> bool {
    let begin = lpc_client().map(|client| {
        client.begin_retained_request_wait_reply(
            pending.request.port_handle,
            pending.request.message(),
            pending.request.client_process,
            pending.request.client_thread,
        )
    });
    match begin {
        Some(Ok(nt_lpc_client::BeginRequestWaitReply::Pending { message_id })) => {
            let identity = nt_lpc_continuation::BrokerRequestIdentity {
                port_handle: pending.request.port_handle,
                client_process: pending.request.client_process,
                client_thread: pending.request.client_thread,
                message_id,
            };
            if (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS))
                .publish(
                    reservation,
                    nt_lpc_continuation::PendingBrokerRequest {
                        identity,
                        continuation: key,
                    },
                )
                .is_ok()
            {
                // This broker mutation happened inside a component dispatch rather than an Nt*
                // syscall. Publish the same progress signal so the common drain wakes a parked LPC
                // server receiver before the executive blocks again.
                nt_handler.lpc_endpoint_progress = true;
                let alpc_reply_committed =
                    crate::native_alpc_send_receive_work::redrive_after_lpc_publish(nt_handler);
                nt_handler.lpc_reply_published |= alpc_reply_committed;
                return true;
            }
            if let Some(client) = lpc_client() {
                let _ = client.cancel_request(
                    identity.port_handle,
                    identity.client_process,
                    identity.client_thread,
                    identity.message_id,
                );
            }
            let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS)).cancel(
                key,
                ComponentSuspensionCompletion::provider(0xC000_009Au32 as i32),
            );
        }
        Some(Ok(nt_lpc_client::BeginRequestWaitReply::Completed { message_id, reply })) => {
            let _ = release_lpc_reservation(reservation, b"begin-completed");
            let completion = ComponentSuspensionCompletion::lpc(0, message_id, &reply)
                .unwrap_or_else(|| ComponentSuspensionCompletion::provider(0xC000_000Du32 as i32));
            let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS)).select(key, completion);
        }
        Some(Err(status)) => {
            let _ = release_lpc_reservation(reservation, b"begin-refused");
            let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .select(key, ComponentSuspensionCompletion::provider(status.raw()));
        }
        None => {
            let _ = release_lpc_reservation(reservation, b"begin-unavailable");
            let _ = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS)).select(
                key,
                ComponentSuspensionCompletion::provider(0xC000_0001u32 as i32),
            );
        }
    }
    false
}

unsafe fn lpc_component_wait_take(
    key: nt_component_suspension::SuspensionKey,
) -> Option<nt_lpc_continuation::PendingBrokerRequest<nt_component_suspension::SuspensionKey>> {
    let mut generation = 0;
    while let Some((slot, current_generation, wait)) = (&*core::ptr::addr_of!(LPC_COMPONENT_WAITS))
        .next_occupied_after(generation)
        .map(|(slot, generation, wait)| (slot, generation, *wait))
    {
        generation = current_generation;
        if wait.continuation == key {
            return (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS)).take(slot);
        }
    }
    None
}

unsafe fn lpc_component_wait_select_ready() -> u64 {
    let mut selected = 0;
    let mut generation = 0;
    while let Some((slot, current_generation, wait)) = (&*core::ptr::addr_of!(LPC_COMPONENT_WAITS))
        .next_occupied_after(generation)
        .map(|(slot, generation, wait)| (slot, generation, *wait))
    {
        generation = current_generation;
        let completion = match lpc_client().map(|client| {
            client.receive_reply(
                wait.identity.port_handle,
                wait.identity.client_process,
                wait.identity.client_thread,
                wait.identity.message_id,
            )
        }) {
            Some(Ok(Some(reply))) => {
                ComponentSuspensionCompletion::lpc(0, wait.identity.message_id, &reply)
            }
            Some(Ok(None)) => continue,
            Some(Err(status)) => Some(ComponentSuspensionCompletion::provider(status.raw())),
            None => Some(ComponentSuspensionCompletion::provider(
                0xC000_0001u32 as i32,
            )),
        };
        let Some(completion) = completion else {
            panic!("LPC broker returned a reply larger than the ABI limit");
        };
        let completed = (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS))
            .take(slot)
            .expect("selected LPC readiness entry disappeared");
        if (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .select(completed.continuation, completion)
            .is_err()
        {
            panic!("LPC readiness selected an unowned component continuation");
        }
        selected += 1;
    }
    selected
}

unsafe fn lpc_component_reply_commit_drain(
    nt_handler: &mut ExecNtHandler,
) -> u64 {
    let selected = lpc_component_wait_select_ready();
    if selected != 0 {
        let _ = component_resume::drain_hosted_ready(core::ptr::from_mut(nt_handler));
    }
    selected
}

enum ComponentPumpCompletion {
    Completed(win32k_glue::CompletedWin32kDispatch),
    Reparked(PendingComponentDispatch),
    CaptureRefused(PendingComponentDispatch, spawn_hosts::PumpResult, spawn_hosts::PumpChannel),
    /// A legitimate pause with no owner yet (#628): its raw pump and Reply stay in
    /// terminal quarantine, never reduced to a status.
    PauseRetained(PendingComponentDispatch, spawn_hosts::PumpResult, spawn_hosts::PumpChannel,
        nt_user_host::pump_pause::ResumePumpPause),
    /// #671: an ordinary GUI copyout whose page is still active, for the reserved owner row.
    GuiCopyoutPending(win32k_glue::ordinary_gui_copyout_owner::Ticket, PendingComponentDispatch,
        spawn_hosts::PumpResult, spawn_hosts::PumpChannel),
    UserCallbackSuspended,
    FailedRetained(PendingComponentDispatch, i32),
    Failed(i32),
    /// A continuation's resume authority was refused before the provider was re-entered.
    ResumeRefused(i32),
}

enum ComponentSuspensionRuntimeOutcome {
    Parked,
    Terminal,
    Rearmed,
}

pub(crate) fn provider_wait_oldest_event_consumer_sequence<B>(
    backend: &B,
    id: nt_kernel_exec::EventObjectId,
) -> Option<u64>
where
    B: nt_provider_wait::ProviderDispatcherWaitBackend<Lease = crate::exec_handler::ProviderDispatcherLease>,
{
    let object = nt_provider_wait::ProviderWaitObject::new(
        nt_provider_wait::ProviderWaitObjectType::Event,
        id.0.slot().checked_add(1)?,
        u64::from(id.0.generation().0),
    );
    unsafe {
        (&*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER))
            .oldest_event_consumer_sequence(backend, object)
    }
}

pub(crate) unsafe fn provider_wait_select_event_consumer<B>(
    backend: &mut B,
    id: nt_kernel_exec::EventObjectId,
    expected_sequence: u64,
) -> bool
where
    B: nt_provider_wait::ProviderDispatcherWaitBackend<Lease = crate::exec_handler::ProviderDispatcherLease>,
{
    let object = nt_provider_wait::ProviderWaitObject::new(
        nt_provider_wait::ProviderWaitObjectType::Event,
        id.0.slot() + 1,
        u64::from(id.0.generation().0),
    );
    (&mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER))
        .pop_event_ready_with(backend, object, expected_sequence, |completion| {
            wait_selection::publish(completion)
        })
        .expect("provider Event selection lost its exact owned continuation")
        .is_some()
}

pub(crate) unsafe fn provider_wait_select_ready<B>(backend: &mut B) -> u64
where
    B: nt_provider_wait::ProviderDispatcherWaitBackend<Lease = crate::exec_handler::ProviderDispatcherLease>,
{
    let mut selected = 0;
    while (&mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER))
        .pop_ready_with(backend, |completion| wait_selection::publish(completion))
        .expect("provider readiness lost its exact owned continuation")
        .is_some()
    {
        selected += 1;
    }
    selected
}

pub(crate) fn provider_wait_next_deadline(now: nt_delay_execution::TimeSnapshot) -> Option<u64> {
    unsafe { (&*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER)).next_deadline(now) }
}

pub(crate) unsafe fn provider_wait_scan_timed<B: nt_user_host::provider_dispatcher_backend::ProviderEventBacking>(
    objects: &mut nt_user_host::provider_dispatcher_backend::ProviderDispatcherObjects<'_, B>,
    now: nt_delay_execution::TimeSnapshot,
) -> Result<
    nt_user_host::provider_dispatcher_backend::ProviderTimedScan,
    nt_user_host::provider_wait_selection::ProviderWaitSelectionError<u32>,
> {
    objects.scan_timed(
        &mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER),
        now,
        |completion| wait_selection::publish(completion),
    ).map_err(|(_, error)| error)
}

pub(crate) unsafe fn provider_wait_select_due<B>(
    backend: &mut B,
    now: nt_delay_execution::TimeSnapshot,
) -> u64
where
    B: nt_provider_wait::ProviderDispatcherWaitBackend<Lease = crate::exec_handler::ProviderDispatcherLease>,
{
    let mut selected = 0;
    while (&mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER))
        .pop_due_with(backend, now, |completion| wait_selection::publish(completion))
        .expect("provider timeout lost its exact owned continuation")
        .is_some()
    {
        selected += 1;
    }
    selected
}

pub(crate) unsafe fn provider_timer_wake_due(
    nt_handler: &mut ExecNtHandler,
    now: nt_delay_execution::TimeSnapshot,
) -> u64 {
    let mut objects = nt_handler.dispatcher_objects(None);
    let expired = objects.expire_timers(now);
    if expired == 0 {
        return 0;
    }
    expired.saturating_add(provider_wait_select_ready(&mut objects))
}

unsafe fn provider_wait_admit_retained(
    nt_handler: &mut ExecNtHandler,
    pending: win32k_glue::PendingProviderWaitDispatch,
    reply_cap: u64,
    callback_transfer: Option<ComponentCallbackTransfer>,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    provider_wait_admit_with_transfer(
        nt_handler, pending, reply_cap,
        NestedWaitTransfer::from_completed(callback_transfer), destination,
    )
}

unsafe fn provider_wait_admit_with_transfer(
    nt_handler: &mut ExecNtHandler,
    pending: win32k_glue::PendingProviderWaitDispatch,
    reply_cap: u64,
    transfer: NestedWaitTransfer,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    let lane = pending.dispatch.lane;
    if !transfer.admits(pending.client, lane) {
        return RetainedWaitAdmission::RefusedNoEffect;
    }
    let initial_target = matches!(destination, HostedContinuationDestination::InitialThread(_));
    if initial_target {
        print_str(b"[initial-provider-wait] stage=request pi/tid/wait/type/timeout-kind/timeout/count=");
        print_u64(pending.client.pi as u64);
        print_str(b"/"); print_u64(pending.client.tid);
        print_str(b"/"); print_u64(pending.request.header.wait_id);
        print_str(b"/"); print_u64(pending.request.header.wait_type as u64);
        print_str(b"/"); print_u64(pending.request.header.timeout_kind as u64);
        print_str(b"/"); print_hex_u64(pending.request.header.timeout_100ns as u64);
        print_str(b"/"); print_u64(pending.request.header.object_count as u64);
        print_str(b"\n");
        for object in pending.request.objects.iter()
            .take(pending.request.header.object_count as usize)
        {
            print_str(b"[initial-provider-wait] object type/id/generation=");
            print_u64(object.object_type as u64);
            print_str(b"/"); print_u64(object.object_id);
            print_str(b"/"); print_u64(object.object_generation);
            print_str(b"\n");
        }
    }
    let Ok(return_target) = HostedReturnTarget::new(
        reply_cap, transfer.context(),
    ) else {
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let Some(owner) = provider_wait_expected_owner(pending) else {
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let wait_id = pending.request.header.wait_id;
    clear_winlogon_gui_wait_state(&pending);
    trace_winlogon_gui_wait("request", &pending);
    let sequence = next_dispatcher_wait_sequence();
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::Provider(pending),
        return_target,
        destination,
    });
    let Ok(binding) = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).binding(lane) else {
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let admitted = if let Some(token) = transfer.token() {
        lanes.transfer_external_to_suspension_running(
            lane,
            binding.reply_object,
            token,
            provider_wait_key(wait_id),
            sequence,
            owner,
            continuation,
        )
    } else {
        lanes.admit_running(
            lane,
            binding.reply_object,
            provider_wait_key(wait_id),
            sequence,
            owner,
            continuation,
        )
    };
    if admitted.is_err() {
        return RetainedWaitAdmission::RefusedNoEffect;
    }
    PROVIDER_WAIT_DISPATCH_ADMISSIONS.fetch_add(1, Ordering::Relaxed);
    COMPONENT_WAIT_DISPATCH_ADMISSIONS.fetch_add(1, Ordering::Relaxed);
    match (&mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER)).admit(
        nt_handler,
        &pending.request,
        owner,
        sequence,
        nt_time_snapshot(),
    ) {
        Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::Parked { .. }) => {
            trace_winlogon_gui_wait("parked", &pending);
            record_winlogon_gui_wait_parked(nt_handler, &pending);
            if initial_target {
                print_str(b"[initial-provider-wait] stage=parked\n");
                if pending.request.header.object_count == 1 {
                    let event = pending.request.objects[0];
                    if event.object_type == nt_provider_wait::ProviderWaitObjectType::Event as u32 {
                        trace_provider_wait_event(nt_handler, "initial-parked", wait_id,
                            event.object_id, event.object_generation);
                    }
                }
            }
            PROVIDER_WAIT_PARKED_ADMISSIONS.fetch_add(1, Ordering::Relaxed);
            trace_provider_wait_admission(
                b"park",
                wait_id,
                0x0000_0103,
                pending.request.header.object_count as u64,
            );
        }
        Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::Satisfied { wait_id, status }) => {
            trace_winlogon_gui_wait("satisfied", &pending);
            if initial_target { print_str(b"[initial-provider-wait] stage=satisfied\n"); }
            trace_provider_wait_admission(
                b"ready",
                wait_id,
                status,
                pending.request.header.object_count as u64,
            );
            if (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .select(
                    provider_wait_key(wait_id),
                    ComponentSuspensionCompletion::provider(status),
                )
                .is_err()
            {
                panic!("provider wait immediate completion lost its continuation");
            }
        }
        Ok(nt_provider_wait::ProviderDispatcherWaitAdmission::TimedOut { wait_id }) => {
            trace_winlogon_gui_wait("timed-out", &pending);
            if initial_target { print_str(b"[initial-provider-wait] stage=timeout\n"); }
            trace_provider_wait_admission(
                b"timeout",
                wait_id,
                nt_provider_wait::STATUS_TIMEOUT,
                pending.request.header.object_count as u64,
            );
            if (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .select(
                    provider_wait_key(wait_id),
                    ComponentSuspensionCompletion::provider(nt_provider_wait::STATUS_TIMEOUT),
                )
                .is_err()
            {
                panic!("provider wait poll completion lost its continuation");
            }
        }
        Err(error) => {
            trace_winlogon_gui_wait("rejected", &pending);
            if initial_target { print_str(b"[initial-provider-wait] stage=rejected\n"); }
            let status = provider_wait_status_for_error(error);
            trace_provider_wait_admission(
                b"reject",
                wait_id,
                status,
                provider_wait_error_detail(error),
            );
            if (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .cancel(
                    provider_wait_key(wait_id),
                    ComponentSuspensionCompletion::provider(status),
                )
                .is_err()
            {
                panic!("provider wait rejection lost its continuation");
            }
        }
    }
    RetainedWaitAdmission::Accepted
}

unsafe fn provider_wait_admit_current(
    nt_handler: &mut ExecNtHandler,
    pending: win32k_glue::PendingProviderWaitDispatch,
    callback_transfer: Option<ComponentCallbackTransfer>,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    let active_reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    if active_reply == 0 {
        return RetainedWaitAdmission::RefusedNoEffect;
    }
    let admitted = provider_wait_admit_retained(
        nt_handler,
        pending,
        active_reply,
        callback_transfer,
        destination,
    );
    if admitted != RetainedWaitAdmission::Accepted {
        return admitted;
    }
    reply_park.commit();
    RetainedWaitAdmission::Accepted
}

unsafe fn receive_admit_retained(
    pending: win32k_glue::PendingReceiveDispatch,
    reply_cap: u64,
    callback_transfer: Option<ComponentCallbackTransfer>,
    destination: HostedContinuationDestination,
) -> bool {
    receive_admit_with_transfer(
        pending, reply_cap, NestedWaitTransfer::from_completed(callback_transfer), destination,
    ) == RetainedWaitAdmission::Accepted
}

unsafe fn receive_admit_with_transfer(
    pending: win32k_glue::PendingReceiveDispatch,
    reply_cap: u64,
    transfer: NestedWaitTransfer,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    if pending.yielded.replaces.is_some()
        || pending.snapshot.callback_token != transfer.token()
        || !transfer.admits(pending.snapshot.client, pending.snapshot.dispatch.lane)
    { return RetainedWaitAdmission::RefusedNoEffect; }
    let Ok(return_target) = HostedReturnTarget::new(
        reply_cap, transfer.context(),
    ) else { return RetainedWaitAdmission::RefusedNoEffect; };
    let key = nt_component_suspension::SuspensionKey::receive(pending.yielded.child.admission_sequence());
    let sequence = next_dispatcher_wait_sequence();
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::Receive(pending), return_target, destination,
    });
    let admitted = crate::spawn_hosts::shared_ingress::owner::runtime::with_bound_receive_scope(
        pending.yielded.parent, |scope| {
            let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
            let admitted = if let Some(token) = transfer.token() {
                lanes.transfer_callback_to_receive_owned(
                    scope, token, key, sequence, pending.yielded.owner,
                    pending.yielded.child, continuation,
                )
            } else {
                lanes.admit_receive_owned(
                    scope, key, sequence, pending.yielded.owner,
                    pending.yielded.child, continuation,
                )
            };
            admitted
                .map_err(|_| crate::spawn_hosts::shared_ingress::owner::runtime::Error::Protocol)
        },
    );
    if admitted.is_ok() { RetainedWaitAdmission::Accepted }
    else { RetainedWaitAdmission::RefusedNoEffect }
}

unsafe fn receive_admit_current(
    pending: win32k_glue::PendingReceiveDispatch,
    destination: HostedContinuationDestination,
) -> bool {
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else { return false; };
    if pending.snapshot.callback_token.is_some()
        || !receive_admit_retained(pending, REPLY_MAIN_SLOT.load(Ordering::Relaxed), None, destination)
    {
        return false;
    }
    reply_park.commit();
    true
}

unsafe fn service_wait_admit_with_transfer(
    pending: win32k_glue::PendingServiceWaitDispatch,
    reply_cap: u64,
    transfer: NestedWaitTransfer,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    let lane = pending.snapshot.dispatch.lane;
    let origin_valid = match transfer {
        NestedWaitTransfer::InCallback { lane: captured, token } => captured == lane
            && win32k_glue::in_callback_nested_wait_token_is_current(
                pending.snapshot.client, captured, token,
            ),
        _ => transfer.admits(pending.snapshot.client, lane),
    };
    if pending.snapshot.callback_token != transfer.token() {
        trace_win32k_handoff_refusal(b"service-wait-callback-token");
        return RetainedWaitAdmission::RefusedNoEffect;
    }
    if !origin_valid {
        trace_win32k_handoff_refusal(b"service-wait-callback-origin");
        return RetainedWaitAdmission::RefusedNoEffect;
    }
    let Ok(return_target) = HostedReturnTarget::new(
        reply_cap, transfer.context(),
    ) else {
        trace_win32k_handoff_refusal(b"service-wait-return-target");
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let Some(owner) = service_wait_expected_owner(pending) else {
        trace_win32k_handoff_refusal(b"service-wait-expected-owner");
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let yielded = pending.yielded;
    let key = nt_component_suspension::SuspensionKey::service_wait(yielded.token);
    let sequence = next_dispatcher_wait_sequence();
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::ServiceWait(pending), return_target, destination,
    });
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    // 1: inside an active callback, 2: a callback return's wait, 3: no callback.
    let (transfer_kind, transfer_callback_token) = match transfer {
        NestedWaitTransfer::InCallback { token, .. } => (1, token),
        NestedWaitTransfer::CallbackReturn(completed) => (2, completed.token),
        NestedWaitTransfer::None => (3, 0),
    };
    let admitted = match transfer {
        NestedWaitTransfer::InCallback { token, .. } =>
            lanes.admit_in_callback_service_wait_external_owned(
                yielded.route.identity().lane, yielded.reply, yielded.dispatch,
                token, yielded.token, key, sequence, owner, continuation,
            ),
        NestedWaitTransfer::CallbackReturn(completed) =>
            lanes.transfer_callback_to_service_wait_external_owned(
                yielded.route.identity().lane, yielded.reply, yielded.dispatch,
                completed.token, yielded.token, key, sequence, owner, continuation,
            ),
        NestedWaitTransfer::None => lanes.admit_service_wait_external_owned(
            yielded.route.identity().lane, yielded.reply, yielded.dispatch,
            yielded.token, key, sequence, owner, continuation,
        ),
    };
    match admitted {
        Ok(()) => RetainedWaitAdmission::Accepted,
        Err((error, _)) => {
            trace_win32k_handoff_refusal(b"service-wait-lane-admission");
            trace_service_wait_lane_refusal(
                lanes, yielded.route.identity().lane, error, transfer_kind,
                transfer_callback_token, yielded.token, yielded.dispatch,
            );
            RetainedWaitAdmission::RefusedNoEffect
        }
    }
}

/// Boot 44734360490: an in-callback service wait of explorer's nested 0x11d9 was refused at lane
/// admission and the root exited (win32k-dispatch-retained). Name the lane error, the transfer
/// and the lane's external token stack, so the refused invariant is visible. Read-only.
unsafe fn trace_service_wait_lane_refusal(
    lanes: &ComponentLanes,
    lane: nt_component_suspension::LaneHandle,
    error: nt_component_suspension::LaneError,
    transfer_kind: u64,
    callback_token: u64,
    service_token: u64,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) {
    use nt_component_suspension::LaneError as E;
    let error_code = match error {
        E::InvalidIdentity => 1, E::DuplicateBinding => 2, E::NoCapacity => 3, E::NotFound => 4,
        E::StaleGeneration => 5, E::WrongBinding => 6, E::Busy => 7, E::InvalidPhase => 8,
        E::Suspension(_) => 9,
    };
    print_str(b"[service-wait-lane-refusal] lane/gen/error/transfer/callback-token/service-token/dispatch-epoch=");
    for value in [u64::from(lane.index), u64::from(lane.generation), error_code, transfer_kind,
        callback_token, service_token, dispatch.epoch()] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b" tokens=");
    match lanes.external_tokens(lane) {
        Ok(tokens) => for token in tokens.iter().rev().take(6) {
            print_str(b"/");
            print_hex_u64(*token);
        },
        Err(_) => print_str(b"unavailable"),
    }
    print_str(b"\n");
}

unsafe fn service_wait_admit_current(
    pending: win32k_glue::PendingServiceWaitDispatch,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    let root_reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let reply_park = if pending.snapshot.callback_token.is_some() {
        root_reply_park::RootReplyPark::prepare_exact_hosted(root_reply)
    } else {
        root_reply_park::RootReplyPark::prepare()
    };
    let Some(reply_park) = reply_park else {
        trace_win32k_handoff_refusal(b"service-wait-root-park-prepare");
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let transfer = match pending.snapshot.callback_token {
        Some(token) => NestedWaitTransfer::InCallback {
            lane: pending.snapshot.dispatch.lane, token,
        },
        None => NestedWaitTransfer::None,
    };
    let admitted = service_wait_admit_with_transfer(
        pending, root_reply, transfer, destination,
    );
    if admitted != RetainedWaitAdmission::Accepted { return admitted; }
    if reply_park.try_commit().is_err() {
        trace_win32k_handoff_refusal(b"service-wait-root-park-commit");
        RetainedWaitAdmission::Indeterminate
    }
    else { RetainedWaitAdmission::Accepted }
}

/// The one release contract for an unpublished LPC wait reservation. Only `NoEffect` proves
/// the slot stayed unpublished; an indeterminate release is named and left to its owner.
pub(crate) unsafe fn release_lpc_reservation(
    reservation: nt_lpc_continuation::Reservation,
    site: &[u8],
) -> nt_lpc_continuation::ReservationRelease {
    let release = (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS))
        .release_unpublished(reservation);
    if release == nt_lpc_continuation::ReservationRelease::Indeterminate {
        static TRACED: AtomicU64 = AtomicU64::new(0);
        if TRACED.fetch_add(1, Ordering::Relaxed) < 16 {
            print_str(b"[lpc-wait-reservation] indeterminate release site=");
            print_str(site);
            print_str(b"\n");
        }
    }
    release
}

unsafe fn lpc_wait_admit_retained(
    nt_handler: &mut ExecNtHandler,
    pending: win32k_glue::PendingLpcWaitDispatch,
    reply_cap: u64,
    callback_transfer: Option<ComponentCallbackTransfer>,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    lpc_wait_admit_with_transfer(
        nt_handler, pending, reply_cap,
        NestedWaitTransfer::from_completed(callback_transfer), destination,
    )
}

unsafe fn lpc_wait_admit_with_transfer(
    nt_handler: &mut ExecNtHandler,
    pending: win32k_glue::PendingLpcWaitDispatch,
    reply_cap: u64,
    transfer: NestedWaitTransfer,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    let lane = pending.dispatch.lane;
    if !transfer.admits(pending.client, lane) {
        return RetainedWaitAdmission::RefusedNoEffect;
    }
    let Ok(reservation) = (&mut *core::ptr::addr_of_mut!(LPC_COMPONENT_WAITS)).reserve() else {
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let cancel = || match release_lpc_reservation(reservation, b"admission") {
        nt_lpc_continuation::ReservationRelease::NoEffect => RetainedWaitAdmission::RefusedNoEffect,
        // A changed reservation may already belong to another effect owner. The caller
        // must retain and quarantine its original result, not reinsert it for replay.
        nt_lpc_continuation::ReservationRelease::Indeterminate => RetainedWaitAdmission::Indeterminate,
    };
    let Ok(return_target) = HostedReturnTarget::new(
        reply_cap, transfer.context(),
    ) else {
        return cancel();
    };
    let Some(owner) = lpc_wait_expected_owner(pending) else {
        return cancel();
    };
    let key = nt_component_suspension::SuspensionKey::lpc_request(pending.request.generation);
    let sequence = next_dispatcher_wait_sequence();
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::Lpc(pending),
        return_target,
        destination,
    });
    let Ok(binding) = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).binding(lane) else {
        return cancel();
    };
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let admitted = if let Some(token) = transfer.token() {
        lanes.transfer_external_to_suspension_running(
            lane,
            binding.reply_object,
            token,
            key,
            sequence,
            owner,
            continuation,
        )
    } else {
        lanes.admit_running(
            lane,
            binding.reply_object,
            key,
            sequence,
            owner,
            continuation,
        )
    };
    if admitted.is_err() {
        return cancel();
    }
    COMPONENT_WAIT_DISPATCH_ADMISSIONS.fetch_add(1, Ordering::Relaxed);
    let _ = lpc_wait_begin_after_stack_admission(nt_handler, pending, key, reservation);
    RetainedWaitAdmission::Accepted
}

unsafe fn lpc_wait_admit_current(
    nt_handler: &mut ExecNtHandler,
    pending: win32k_glue::PendingLpcWaitDispatch,
    callback_transfer: Option<ComponentCallbackTransfer>,
    destination: HostedContinuationDestination,
) -> RetainedWaitAdmission {
    let active_reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    if active_reply == 0 {
        return RetainedWaitAdmission::RefusedNoEffect;
    }
    let admitted = lpc_wait_admit_retained(
        nt_handler,
        pending,
        active_reply,
        callback_transfer,
        destination,
    );
    if admitted != RetainedWaitAdmission::Accepted {
        return admitted;
    }
    if reply_park.try_commit().is_err() { RetainedWaitAdmission::Indeterminate }
    else { RetainedWaitAdmission::Accepted }
}

struct PendingWin32kHandoff {
    callback_suspended: bool,
    admitted_dispatch_id: u64,
    parked: bool,
    /// This exact handoff admitted a provider wait, rather than an LPC/callback/fenced park.
    provider_wait_admitted: bool,
    maintenance_ticket: Option<root_maintenance_owner::RootMaintenanceTicket>,
    retained_failure: bool,
    /// A handoff invariant was violated for the dispatch being handed off. It has neither a
    /// result nor an admitted continuation; its caller's Reply must be fenced, not answered.
    fenced: bool,
}

fn trace_win32k_handoff_refusal(stage: &[u8]) {
    print_str(b"[win32k-handoff-refusal] stage=");
    print_str(stage);
    print_str(b"\n");
}

const WIN32K_HANDOFF_FENCE_CAP: usize = 16;
static WIN32K_HANDOFF_FENCE_RECEIPTS: AtomicU64 = AtomicU64::new(0);
static mut WIN32K_HANDOFF_FENCED_REPLIES:
    nt_user_host::fenced_reply::FencedReplyTable<WIN32K_HANDOFF_FENCE_CAP> =
    nt_user_host::fenced_reply::FencedReplyTable::new();

/// A bounded receipt for one fenced yield record or dispatch: which invariant, which record
/// kind, the dispatch that published it and the dispatch whose handoff found it.
fn trace_win32k_handoff_fence(
    invariant: &[u8],
    kind: &[u8],
    owner_dispatch: u64,
    current_dispatch: Option<u64>,
    owner: Option<win32k_glue::Win32kClientContext>,
) {
    if WIN32K_HANDOFF_FENCE_RECEIPTS.fetch_add(1, Ordering::Relaxed)
        >= WIN32K_HANDOFF_FENCE_CAP as u64
    {
        return;
    }
    print_str(b"[win32k-handoff-fence] invariant=");
    print_str(invariant);
    print_str(b" kind=");
    print_str(kind);
    print_str(b" owner-dispatch=");
    print_u64(owner_dispatch);
    print_str(b" current-dispatch=");
    match current_dispatch {
        Some(dispatch) => print_u64(dispatch),
        None => print_str(b"unnamed"),
    }
    print_str(b" owner-pi/tid=");
    print_u64(owner.map_or(0, |client| u64::from(client.pi)));
    print_str(b"/");
    print_u64(owner.map_or(0, |client| client.tid));
    print_str(b"\n");
}

/// Fence the caller of a dispatch whose handoff violated an invariant. Its Reply leaves the
/// root slot and is recorded under the caller's exact identity, so it is never answered with a
/// result the dispatch did not produce and never reused for another receive. `false` means the
/// Reply is still in the slot.
pub(crate) unsafe fn fence_win32k_handoff_caller(
    reason: &[u8],
    caller: nt_user_host::fenced_reply::FencedCaller,
    ssn: u64,
) -> bool {
    use nt_user_host::fenced_reply::FenceRefusal;
    let fenced = &mut *core::ptr::addr_of_mut!(WIN32K_HANDOFF_FENCED_REPLIES);
    let reservation = match fenced.reserve(caller) {
        Ok(reservation) => reservation,
        Err(FenceRefusal::Capacity) => {
            trace_win32k_handoff_refusal(b"fence-capacity");
            return false;
        }
        Err(FenceRefusal::CallerAlreadyFenced) => {
            trace_win32k_handoff_refusal(b"fence-caller-already-fenced");
            return false;
        }
    };
    let Some(reply) = steal_main_reply() else {
        trace_win32k_handoff_refusal(b"fence-reply-rotation");
        return false;
    };
    // The reservation names a free slot and the stolen Reply is nonzero. The Reply has left
    // root's slot, so a refusal here could neither return it nor answer it.
    let slot = fenced.commit(reservation, reply)
        .expect("fenced Reply lost its reserved slot");
    print_str(b"[win32k-handoff-fence] caller fenced reason=");
    print_str(reason);
    print_str(b" pi/tid=");
    print_u64(caller.pi as u64);
    print_str(b"/");
    print_u64(caller.tid);
    print_str(b" pid=");
    print_u64(u64::from(caller.process.pid));
    print_str(match caller.process.generation {
        nt_user_host::process_identity::ProcessGeneration::Hosted(_) => b" gen=h:",
        nt_user_host::process_identity::ProcessGeneration::Temporary(_) => b" gen=t:",
    });
    print_u64(match caller.process.generation {
        nt_user_host::process_identity::ProcessGeneration::Hosted(value)
        | nt_user_host::process_identity::ProcessGeneration::Temporary(value) => value,
    });
    print_str(b" tcb=0x");
    print_hex_u64(caller.tcb);
    print_str(b" ssn=0x");
    print_hex_u64(ssn);
    print_str(b" reply=0x");
    print_hex_u64(reply);
    print_str(b" slot=");
    print_u64(slot as u64);
    print_str(b"\n");
    true
}

/// The physical nested parent already owns its Reply. Retain the independent root Call before
/// rotating the root Reply; no ordinary syscall result can be delivered from this handoff.
unsafe fn admit_pending_nested_restore_dispatch(
    destination: HostedContinuationDestination,
) -> Result<u64, ()> {
    let root_reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    if root_reply == 0 {
        trace_win32k_handoff_refusal(b"nested-restore-root-reply");
        return Err(());
    }
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        trace_win32k_handoff_refusal(b"nested-restore-reply-park-prepare");
        return Err(());
    };
    let Some(reservation) = nested_restore_owner::reserve_capacity() else {
        trace_win32k_handoff_refusal(b"nested-restore-capacity");
        return Err(());
    };
    let Some(pending) = win32k_glue::take_pending_nested_restore_dispatch() else {
        trace_win32k_handoff_refusal(b"nested-restore-pending-absent");
        return Err(());
    };
    trace_cursor_lookup_owner("handoff-kind:nested-restore", pending.snapshot.client,
        pending.snapshot.dispatch.ssn, pending.snapshot.dispatch.dispatch_id,
        Some(pending.snapshot.dispatch.lane), true, true, false);
    let dispatch_id = pending.snapshot.dispatch.dispatch_id;
    let ticket = match nested_restore_owner::retain(
        reservation, pending, root_reply, destination, false,
    ) {
        Ok(ticket) => ticket,
        Err(pending) => {
            let _ = win32k_glue::restore_pending_nested_restore_dispatch(pending);
            trace_win32k_handoff_refusal(b"nested-restore-retain");
            return Err(());
        }
    };
    if nested_restore_owner::park_root(ticket, reply_park).is_err()
        && !nested_restore_owner::retry_unparked_root(ticket)
    {
        // The retained frame still owns the original root Reply and physical parent. A refusal
        // cannot become a synthetic provider result or let the root receive reuse this Reply.
        trace_win32k_handoff_refusal(b"nested-restore-park-root");
        return Err(());
    }
    Ok(dispatch_id)
}

/// One authoritative transfer from a returned native pump to the retained execution owner.
/// Direct Win32k syscalls and early Ps process-create callouts use the same wait ordering.
/// Transfer an already parked initial-thread Reply when its later Win32k entry genuinely
/// suspends. A no-effect admission refusal restores the copied pending snapshot for redrive;
/// an uncertain transfer keeps the exact Reply fenced with its initial owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetainedInitialCalloutHandoff {
    Accepted,
    RetryNoEffect,
    /// No dispatch of this callout's target thread is pending yet. Redrive after the pending
    /// owner epoch moves past the observed value; another thread's dispatch never blocks it.
    AwaitOwnDispatch(u64),
    Retained,
}

static INITIAL_GUI_TRACES: AtomicU64 = AtomicU64::new(0);

/// #671: bounded receipt for each initial-thread GUI copyout handoff outcome.
fn trace_initial_gui(stage: &'static [u8], detail: u64) {
    if INITIAL_GUI_TRACES.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    print_str(b"[initial-gui-handoff] stage="); print_str(stage);
    print_str(b" detail="); print_hex_u64(detail);
    print_str(b"\n");
}

/// A retained initial syscall can run inside an active redirected callback. Its wait inherits
/// that exact lane token; it must not invent the staged context of a completed NtCallbackReturn.
fn retained_initial_callback_transfer(
    lane: nt_component_suspension::LaneHandle,
    token: Option<u64>,
) -> Option<NestedWaitTransfer> {
    use nt_user_host::process_create_callout::InitialCallbackTransfer;
    match nt_user_host::process_create_callout::initial_callback_transfer(lane, token)? {
        InitialCallbackTransfer::Root => Some(NestedWaitTransfer::None),
        InitialCallbackTransfer::InCallback { lane, token } =>
            Some(NestedWaitTransfer::InCallback { lane, token }),
    }
}

/// A pending wait slot belongs to this suspended initial callout only when its client is the
/// exact target thread. Another thread's wait stays in its slot for its own owner.
unsafe fn initial_owns_pending(
    origin: nt_user_host::process_create_callout::InitialThreadReplyOrigin<HostedThreadRole>,
    kind: nt_user_host::yield_handoff::YieldKind,
) -> bool {
    win32k_glue::peek_pending_yield_client(kind).is_some_and(|client|
        nt_user_host::process_create_callout::initial_target_caller(origin, client.logical_caller))
}

pub(crate) unsafe fn admit_retained_initial_win32k_dispatch(
    handler: &mut ExecNtHandler,
    origin: nt_user_host::process_create_callout::InitialThreadReplyOrigin<HostedThreadRole>,
    reply_cap: u64,
) -> RetainedInitialCalloutHandoff {
    use RetainedInitialCalloutHandoff::*;
    use nt_user_host::yield_handoff::YieldKind;
    if reply_cap == 0 { return Retained; }
    if win32k_glue::pending_nested_restore_dispatch_is_some()
        || win32k_glue::pending_root_maintenance_dispatch_is_some()
    { return RetryNoEffect; }
    let destination = HostedContinuationDestination::InitialThread(origin);
    // Observe the epoch before selection: an owner published after this read redrives again.
    let owner_epoch = win32k_glue::pending_owner_epoch();
    if let Some((ticket, row)) =
        win32k_glue::ordinary_gui_copyout_owner::next_unparked_for(origin)
    {
        use nt_user_host::process_create_callout::InitialGuiRow;
        let generation = ticket.generation();
        if row == InitialGuiRow::OwnInCallback {
            trace_initial_gui(b"initial-gui-callback-token", generation);
            return Retained;
        }
        let Some(pending) = win32k_glue::ordinary_gui_copyout_owner::pending(ticket) else {
            trace_initial_gui(b"initial-gui-owner-absent", generation);
            return Retained;
        };
        if pending.pump.reply_cap == 0
            || !win32k_glue::win32k_client_context_is_admitted(pending.client)
        {
            trace_initial_gui(b"initial-gui-reply", generation);
            return Retained;
        }
        if !(win32k_glue::ordinary_gui_copyout_owner::attach_root(
            ticket, reply_cap, destination,
        ) && win32k_glue::ordinary_gui_copyout_owner::mark_root_parked(ticket, reply_cap)) {
            trace_initial_gui(b"initial-gui-attach", generation);
            return Retained;
        }
        trace_initial_gui(b"accepted", generation);
        return Accepted;
    }
    if let Some(pending) = initial_owns_pending(origin, YieldKind::Receive)
        .then(|| win32k_glue::take_pending_receive_dispatch()).flatten()
    {
        let Some(transfer) = retained_initial_callback_transfer(
            pending.snapshot.dispatch.lane, pending.snapshot.callback_token,
        ) else {
            return if win32k_glue::restore_pending_receive_dispatch(pending) {
                RetryNoEffect
            } else { Retained };
        };
        return match receive_admit_with_transfer(
            pending, reply_cap, transfer, destination,
        ) {
            RetainedWaitAdmission::Accepted => Accepted,
            RetainedWaitAdmission::RefusedNoEffect => {
                if win32k_glue::restore_pending_receive_dispatch(pending) { RetryNoEffect }
                else { Retained }
            }
            RetainedWaitAdmission::Indeterminate => Retained,
        };
    }
    if let Some(pending) = initial_owns_pending(origin, YieldKind::ServiceWait)
        .then(|| win32k_glue::take_pending_service_wait_dispatch()).flatten()
    {
        let Some(transfer) = retained_initial_callback_transfer(
            pending.snapshot.dispatch.lane, pending.snapshot.callback_token,
        ) else {
            return if win32k_glue::restore_pending_service_wait_dispatch(pending) {
                RetryNoEffect
            } else { Retained };
        };
        return match service_wait_admit_with_transfer(
            pending, reply_cap, transfer, destination,
        ) {
            RetainedWaitAdmission::Accepted => Accepted,
            RetainedWaitAdmission::RefusedNoEffect => {
                if win32k_glue::restore_pending_service_wait_dispatch(pending) { RetryNoEffect }
                else { Retained }
            }
            RetainedWaitAdmission::Indeterminate => Retained,
        };
    }
    if let Some(pending) = initial_owns_pending(origin, YieldKind::ProviderWait)
        .then(|| win32k_glue::take_pending_provider_wait_dispatch()).flatten()
    {
        let token = if pending.nested_user_callback {
            let Some(token) = win32k_glue::pending_callback_token_on_lane(
                pending.client, pending.dispatch.lane,
            ) else {
                return if win32k_glue::restore_pending_provider_wait_dispatch(pending) {
                    RetryNoEffect
                } else { Retained };
            };
            Some(token)
        } else { None };
        let Some(transfer) = retained_initial_callback_transfer(pending.dispatch.lane, token)
        else {
            return if win32k_glue::restore_pending_provider_wait_dispatch(pending) {
                RetryNoEffect
            } else { Retained };
        };
        return match provider_wait_admit_with_transfer(
            handler, pending, reply_cap, transfer, destination,
        ) {
            RetainedWaitAdmission::Accepted => Accepted,
            RetainedWaitAdmission::RefusedNoEffect => {
                if win32k_glue::restore_pending_provider_wait_dispatch(pending) { RetryNoEffect }
                else { Retained }
            }
            RetainedWaitAdmission::Indeterminate => Retained,
        };
    }
    if let Some(pending) = initial_owns_pending(origin, YieldKind::LpcWait)
        .then(|| win32k_glue::take_pending_lpc_wait_dispatch()).flatten()
    {
        let token = if pending.nested_user_callback {
            let Some(token) = win32k_glue::pending_callback_token_on_lane(
                pending.client, pending.dispatch.lane,
            ) else {
                return if win32k_glue::restore_pending_lpc_wait_dispatch(pending) {
                    RetryNoEffect
                } else { Retained };
            };
            Some(token)
        } else { None };
        let Some(transfer) = retained_initial_callback_transfer(pending.dispatch.lane, token)
        else {
            return if win32k_glue::restore_pending_lpc_wait_dispatch(pending) {
                RetryNoEffect
            } else { Retained };
        };
        return match lpc_wait_admit_with_transfer(
            handler, pending, reply_cap, transfer, destination,
        ) {
            RetainedWaitAdmission::Accepted => Accepted,
            RetainedWaitAdmission::RefusedNoEffect => {
                if win32k_glue::restore_pending_lpc_wait_dispatch(pending) { RetryNoEffect }
                else { Retained }
            }
            RetainedWaitAdmission::Indeterminate => Retained,
        };
    }
    trace_initial_gui(b"await-own-dispatch", owner_epoch);
    AwaitOwnDispatch(owner_epoch)
}

/// A returned physical reply effect is never replayed when its receipt is uncertain.
pub(crate) unsafe fn reply_retained_initial_creation(reply_cap: u64, status: u32) -> bool {
    if !reply_parked_syscall(reply_cap, u64::from(status)) { return false; }
    release_reply_pool_cap(reply_cap);
    true
}

/// Settle one ordinary GUI copyout without waking the original syscall on pool contention.
/// The GUI owner retains the root Reply until a real terminal or later wait accepts it.
#[inline(never)]
unsafe fn run_ordinary_gui_copyout(
    ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
    handler: *mut ExecNtHandler,
) -> bool {
    let Some((root_reply, destination)) =
        win32k_glue::ordinary_gui_copyout_owner::return_target(ticket) else { return false; };
    if !ordinary_gui_copyout_is_running(ticket) {
        return false;
    }
    // Reserve callback storage before the physical receive half can yield one. A pool Busy
    // retry drops this unused reservation; a real callback captures into it immediately.
    let mut callback_reservation = if win32k_glue::ordinary_gui_copyout_owner::needs_callback_reservation(ticket) {
        match GuiCallbackTransfer::reserve() {
            Ok(reservation) => Some(reservation),
            Err(_) => return false,
        }
    } else { None };
    match win32k_glue::ordinary_gui_copyout_owner::resume_capture_and_reply(ticket) {
        Ok(None) => return false,
        Err(_status) => {
            win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
            return false;
        }
        Ok(Some(_)) => {}
    }
    let Some(snapshot) = win32k_glue::ordinary_gui_copyout_owner::pending(ticket) else {
        return false;
    };
    if snapshot.pump.callback_suspended
        && win32k_glue::ordinary_gui_copyout_owner::callback_token(ticket).is_none()
    {
        if !win32k_glue::ordinary_gui_copyout_owner::begin_callback_capture(ticket) {
            win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
            return false;
        }
        let Some(mut transfer) = callback_reservation.take() else {
            win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
            return false;
        };
        let token = match transfer.capture(
            snapshot.client, snapshot.dispatch.lane, snapshot.dispatch.dispatch_id,
        ) {
            Ok(token) => token,
            Err(_) => {
                win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
                return false;
            }
        };
        if win32k_glue::ordinary_gui_copyout_owner::store_callback(ticket, token, transfer).is_err() {
            win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
            return false;
        }
    }
    let Some(route) = snapshot.channel.ingress_route else {
        win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
        return false;
    };
    let Some(domain) = crate::current_win32k_provider_domain() else { return false; };
    let owner = nt_component_suspension::SuspensionOwner {
        provider_domain: domain.domain,
        provider_generation: domain.generation,
        dispatch_id: snapshot.dispatch.dispatch_id,
        caller: nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: snapshot.client.pi,
                client_generation: snapshot.client.generation,
                client_tid: snapshot.client.tid,
                client_badge: snapshot.client.badge,
            },
        ),
    };
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let Some(dispatch) = lanes.active_dispatch_identity(snapshot.dispatch.lane).ok().flatten()
    else { return false; };
    if !owner.is_valid()
        || crate::spawn_hosts::shared_ingress::owner::runtime::channel_route(&snapshot.channel)
            .ok().flatten() != Some(route)
        || crate::spawn_hosts::shared_ingress::owner::runtime::dispatch(route).ok() != Some(dispatch)
        || lanes.binding(snapshot.dispatch.lane).ok()
            .is_none_or(|binding| binding.reply_object != snapshot.pump.reply_cap)
    {
        win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
        return false;
    }
    let gui = GuiCopyoutOwner { ticket, root_reply, destination, route, dispatch, owner };
    if snapshot.pump.nested_restore_yield.is_some()
        || snapshot.pump.nested_restore_quarantined.is_some()
    {
        return transfer_gui_nested_restore(gui, &snapshot);
    }
    let Some(classified) = win32k_glue::ordinary_gui_copyout_owner::classify_once(ticket)
    else { return false; };
    admit_gui_classified(&mut *handler, gui, &snapshot, &classified)
}


/// The exact owner identity one ordinary GUI copyout settles after its Reply was captured.
#[derive(Clone, Copy)]
struct GuiCopyoutOwner {
    ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
    root_reply: u64,
    destination: HostedContinuationDestination,
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    owner: nt_component_suspension::SuspensionOwner,
}

/// The copyout's lane is the running lane, at its admitted dispatch and Reply.
#[inline(never)]
unsafe fn ordinary_gui_copyout_is_running(
    ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
) -> bool {
    let Some(snapshot) = win32k_glue::ordinary_gui_copyout_owner::pending(ticket) else {
        return false;
    };
    // The row's exact lane dispatch, not the Win32k dispatch id: they are different counters.
    let Some(lane_dispatch) = win32k_glue::ordinary_gui_copyout_owner::lane_dispatch(ticket) else {
        return false;
    };
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    lanes.running() == Some(snapshot.dispatch.lane)
        && lanes.is_dispatch_identity_active(lane_dispatch)
        && lanes.binding(snapshot.dispatch.lane).ok()
            .is_some_and(|binding| binding.reply_object == snapshot.pump.reply_cap)
}

static GUI_COPYOUT_NESTED_ADMIT_TRACES: AtomicU64 = AtomicU64::new(0);

/// #671: KVM receipt for a GUI copyout admitted to the root inside a user callback.
unsafe fn trace_gui_copyout_nested_admit(pending: &win32k_glue::SuspendedPumpSnapshot) {
    let Some(token) = pending.callback_token else { return; };
    if GUI_COPYOUT_NESTED_ADMIT_TRACES.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    print_str(b"[gui-copyout-nested-admit] lane=");
    print_u64(u64::from(pending.dispatch.lane.index)); print_str(b"/");
    print_u64(pending.dispatch.lane.generation);
    print_str(b" token="); print_hex_u64(token);
    print_str(b" dispatch="); print_u64(pending.dispatch.dispatch_id);
    print_str(b"\n");
}

/// #671: the exact outer user callback a GUI copyout row's dispatch runs inside, as the wait
/// transfer its Root admission and service repark must prove current.
fn gui_callback_transfer(snapshot: &win32k_glue::SuspendedPumpSnapshot) -> NestedWaitTransfer {
    match snapshot.callback_token {
        Some(token) => NestedWaitTransfer::InCallback { lane: snapshot.dispatch.lane, token },
        None => NestedWaitTransfer::None,
    }
}

/// A nested restore yielded inside the copyout: transfer its exact page to the nested owner.
#[inline(never)]
unsafe fn transfer_gui_nested_restore(
    gui: GuiCopyoutOwner,
    snapshot: &win32k_glue::SuspendedPumpSnapshot,
) -> bool {
    let GuiCopyoutOwner { ticket, root_reply, destination, owner, .. } = gui;
    let Some(shared_resume) = win32k_glue::try_capture_exact_shared_resume_snapshot(
        snapshot.dispatch, snapshot.client,
    ) else {
        win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
        return false;
    };
    let Some(reservation) = nested_restore_owner::reserve_capacity() else { return false; };
    let mut nested_snapshot = *snapshot;
    nested_snapshot.shared_resume = shared_resume;
    let pending = win32k_glue::PendingNestedRestoreDispatch {
        snapshot: nested_snapshot,
        origin: win32k_glue::NestedRestoreOrigin {
            nested_user_callback: snapshot.callback_token.is_some(),
            outer_callback: snapshot.callback_token.map(|token| (snapshot.dispatch.lane, token)),
            registered_client: true,
            owner: Some(owner),
        },
    };
    let Ok(_nested) = nested_restore_owner::retain(
        reservation, pending, root_reply, destination, true,
    ) else { return false; };
    win32k_glue::settle_ordinary_gui_nested_repark_page(
        snapshot.dispatch, snapshot.client, &snapshot.pump,
    );
    return win32k_glue::ordinary_gui_copyout_owner::retire_transferred_wait(ticket);
}

/// Admit the classified copyout result to its next wait owner or terminal.
#[inline(never)]
unsafe fn admit_gui_classified(
    handler: &mut ExecNtHandler,
    gui: GuiCopyoutOwner,
    snapshot: &win32k_glue::SuspendedPumpSnapshot,
    classified: &win32k_glue::GuiCopyoutResult,
) -> bool {
    use nt_user_host::pump_pause::PumpPause;
    use win32k_glue::{GuiCopyoutResult, ProviderWaitPumpCompletion};
    let completion = match *classified {
        GuiCopyoutResult::Pump(completion) => completion,
        // #671: no wait owner exists for these. The exact row keeps the raw pump and Reply.
        GuiCopyoutResult::PauseRetained(
            PumpPause::CaptureRefused | PumpPause::RootMaintenance
            | PumpPause::NestedRestore | PumpPause::NestedChildReady
            | PumpPause::NestedChildQuarantined | PumpPause::NestedRestoreQuarantined
            | PumpPause::Scheduler | PumpPause::ServiceDeferred | PumpPause::GuiCopyoutReply
            | PumpPause::GuiCopyoutPending | PumpPause::Wall,
        ) => {
            win32k_glue::ordinary_gui_copyout_owner::quarantine(gui.ticket);
            return false;
        }
        GuiCopyoutResult::PauseRetained(
            PumpPause::Completed | PumpPause::Receive | PumpPause::ServiceWait
            | PumpPause::Callback | PumpPause::ProviderWait | PumpPause::LpcWait,
        ) => unreachable!("an owned pause was classified as retained"),
    };
    let admitted = match completion {
        ProviderWaitPumpCompletion::Reparked(next)
            if provider_wait_expected_owner(next) == Some(gui.owner) =>
                provider_wait_admit_with_transfer(
                    handler, next, gui.root_reply, NestedWaitTransfer::None, gui.destination,
                ),
        ProviderWaitPumpCompletion::LpcReparked(next)
            if lpc_wait_expected_owner(next) == Some(gui.owner) =>
                lpc_wait_admit_with_transfer(
                    handler, next, gui.root_reply, NestedWaitTransfer::None, gui.destination,
                ),
        ProviderWaitPumpCompletion::ReceiveReparked(next)
            if next.yielded.owner == gui.owner && snapshot.callback_token.is_none() =>
                receive_admit_with_transfer(
                    next, gui.root_reply, NestedWaitTransfer::None, gui.destination,
                ),
        ProviderWaitPumpCompletion::ServiceReparked(next)
            if service_wait_expected_owner(next) == Some(gui.owner) =>
                service_wait_admit_with_transfer(
                    next, gui.root_reply, gui_callback_transfer(snapshot), gui.destination,
                ),
        ProviderWaitPumpCompletion::Completed(completed) =>
            return retain_gui_completed_terminal(gui, snapshot, completed),
        ProviderWaitPumpCompletion::UserCallbackSuspended =>
            return retain_gui_callback_terminal(gui, snapshot),
        // Uncertain native shapes, and waits for another owner, remain in the exact row;
        // none can be represented as a successful GUI Reply or fabricated provider completion.
        ProviderWaitPumpCompletion::Reparked(_) | ProviderWaitPumpCompletion::LpcReparked(_)
        | ProviderWaitPumpCompletion::ReceiveReparked(_)
        | ProviderWaitPumpCompletion::ServiceReparked(_)
        | ProviderWaitPumpCompletion::NestedSourceDeferred
        | ProviderWaitPumpCompletion::CaptureRefused(..)
        | ProviderWaitPumpCompletion::RetainedFailure(..)
        | ProviderWaitPumpCompletion::Failed(_) => {
            win32k_glue::ordinary_gui_copyout_owner::quarantine(gui.ticket);
            return false;
        }
    };
    match admitted {
        RetainedWaitAdmission::Accepted =>
            win32k_glue::ordinary_gui_copyout_owner::retire_transferred_wait(gui.ticket),
        RetainedWaitAdmission::RefusedNoEffect => false,
        RetainedWaitAdmission::Indeterminate => {
            win32k_glue::ordinary_gui_copyout_owner::quarantine(gui.ticket);
            false
        }
    }
}

#[inline(never)]
unsafe fn retain_gui_completed_terminal(
    gui: GuiCopyoutOwner,
    snapshot: &win32k_glue::SuspendedPumpSnapshot,
    completed: win32k_glue::CompletedWin32kDispatch,
) -> bool {
    let GuiCopyoutOwner { ticket, root_reply, destination, route, dispatch, owner } = gui;
    let Ok(return_target) = HostedReturnTarget::new(root_reply, None) else {
        return false;
    };
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::GuiCopyout(
            PendingOrdinaryGuiTerminalDispatch { ticket, client: snapshot.client },
        ),
        return_target, destination,
    });
    let reply = snapshot.pump.reply_cap;
    let terminal = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .retain_gui_copyout_terminal_owned(
            route, dispatch, reply, owner, ticket.generation(), snapshot.callback_token,
            next_dispatcher_wait_sequence(), continuation,
            component_terminal::NativeTerminal::completed(completed),
        );
    match terminal {
        Ok(identity) => {
            if !win32k_glue::ordinary_gui_copyout_owner::mark_terminal(ticket, identity) {
                win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
                return false;
            }
            true
        }
        Err(_) => false,
    }
}

#[inline(never)]
unsafe fn retain_gui_callback_terminal(
    gui: GuiCopyoutOwner,
    snapshot: &win32k_glue::SuspendedPumpSnapshot,
) -> bool {
    let GuiCopyoutOwner { ticket, root_reply, destination, route, dispatch, owner } = gui;
    let Some(token) = win32k_glue::ordinary_gui_copyout_owner::callback_token(ticket)
    else { return false; };
    let Some(transfer) = win32k_glue::ordinary_gui_copyout_owner::take_callback(ticket)
    else { return false; };
    let Ok(return_target) = HostedReturnTarget::new(root_reply, None) else {
        let _ = win32k_glue::ordinary_gui_copyout_owner::restore_callback(ticket, transfer);
        return false;
    };
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::GuiCopyout(
            PendingOrdinaryGuiTerminalDispatch { ticket, client: snapshot.client },
        ),
        return_target, destination,
    });
    let terminal = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .retain_gui_copyout_callback_terminal_owned(
            route, dispatch, snapshot.pump.reply_cap, owner, ticket.generation(), snapshot.callback_token,
            token, next_dispatcher_wait_sequence(), continuation,
            component_terminal::NativeTerminal::nested_callback(transfer),
        );
    match terminal {
        Ok(identity) => {
            if !win32k_glue::ordinary_gui_copyout_owner::mark_terminal(ticket, identity) {
                win32k_glue::ordinary_gui_copyout_owner::quarantine(ticket);
                return false;
            }
            true
        }
        Err((_error, _continuation, mut payload)) => {
            if let Some(transfer) = payload.take_callback() {
                let _ = win32k_glue::ordinary_gui_copyout_owner::restore_callback(ticket, transfer);
            }
            false
        }
    }
}

unsafe fn admit_pending_win32k_dispatch(
    handler: &mut ExecNtHandler,
    destination: HostedContinuationDestination,
    current_dispatch: Option<u64>,
) -> PendingWin32kHandoff {
    let callback_suspended = win32k_glue::take_user_callback_pump_suspended();
    let mut admitted_dispatch_id = 0;
    let mut parked = false;
    let mut provider_wait_admitted = false;
    let maintenance_ticket = None;
    let mut retained_failure = false;
    if win32k_glue::pending_nested_restore_dispatch_is_some() {
        if callback_suspended {
            trace_win32k_handoff_refusal(b"nested-restore-callback-suspended");
            return PendingWin32kHandoff {
                callback_suspended, admitted_dispatch_id, parked, provider_wait_admitted,
                maintenance_ticket, retained_failure: true, fenced: false,
            };
        }
        match admit_pending_nested_restore_dispatch(destination) {
            Ok(dispatch_id) => {
                admitted_dispatch_id = dispatch_id;
                parked = true;
            }
            Err(()) => retained_failure = true,
        }
        return PendingWin32kHandoff {
            callback_suspended, admitted_dispatch_id, parked, provider_wait_admitted,
            maintenance_ticket, retained_failure, fenced: false,
        };
    }
    if let Some(ticket) = win32k_glue::ordinary_gui_copyout_owner::next_unparked() {
        let Some(pending) = win32k_glue::ordinary_gui_copyout_owner::pending(ticket) else {
            trace_win32k_handoff_refusal(b"ordinary-gui-owner-absent");
            return PendingWin32kHandoff {
                callback_suspended, admitted_dispatch_id, parked, provider_wait_admitted,
                maintenance_ticket, retained_failure: true, fenced: false,
            };
        };
        admitted_dispatch_id = pending.dispatch.dispatch_id;
        if destination != HostedContinuationDestination::Win32k || callback_suspended
            || current_dispatch != Some(admitted_dispatch_id)
            // Inside a callback, only that callback's exact live token may carry the row.
            || !gui_callback_transfer(&pending).admits(pending.client, pending.dispatch.lane)
            || pending.pump.reply_cap == 0
            || !win32k_glue::win32k_client_context_is_admitted(pending.client)
        {
            trace_win32k_handoff_refusal(b"ordinary-gui-origin");
            return PendingWin32kHandoff {
                callback_suspended: false, admitted_dispatch_id, parked, provider_wait_admitted,
                maintenance_ticket, retained_failure: true, fenced: false,
            };
        }
        let root_reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
        // As a service wait inside a callback: park the exact hosted Reply, publishing no
        // pool replacement for the callback's still-live ingress.
        let reply_park = if pending.callback_token.is_some() {
            root_reply_park::RootReplyPark::prepare_exact_hosted(root_reply)
        } else {
            root_reply_park::RootReplyPark::prepare()
        };
        let Some(reply_park) = reply_park else {
            trace_win32k_handoff_refusal(b"ordinary-gui-root-prepare");
            return PendingWin32kHandoff {
                callback_suspended: false, admitted_dispatch_id, parked, provider_wait_admitted,
                maintenance_ticket, retained_failure: true, fenced: false,
            };
        };
        if !win32k_glue::ordinary_gui_copyout_owner::attach_root(ticket, root_reply, destination)
            || reply_park.try_commit().is_err()
            || !win32k_glue::ordinary_gui_copyout_owner::mark_root_parked(ticket, root_reply)
        {
            trace_win32k_handoff_refusal(b"ordinary-gui-root-park");
            return PendingWin32kHandoff {
                callback_suspended: false, admitted_dispatch_id, parked, provider_wait_admitted,
                maintenance_ticket, retained_failure: true, fenced: false,
            };
        }
        trace_gui_copyout_nested_admit(&pending);
        return PendingWin32kHandoff {
            callback_suspended: false, admitted_dispatch_id, parked: true,
            provider_wait_admitted, maintenance_ticket, retained_failure, fenced: false,
        };
    }
    if win32k_glue::pending_root_maintenance_dispatch_is_some() {
        return admit_pending_root_maintenance_dispatch(callback_suspended, destination);
    }
    // One native yield carries one suspension, and it belongs to the dispatch that just ran.
    // Every pending record is admitted here or fenced; none outlives the handoff that saw it.
    use nt_user_host::yield_handoff::YieldKind;
    let plan = nt_user_host::yield_handoff::plan(
        win32k_glue::pending_yield_observation(current_dispatch, callback_suspended),
    );
    for fenced in plan.fenced() {
        let client = win32k_glue::fence_pending_yield(fenced.record.kind);
        trace_win32k_handoff_fence(
            fenced.violation.name().as_bytes(), fenced.record.kind.name().as_bytes(),
            fenced.record.dispatch_id, current_dispatch, client,
        );
    }
    if plan.current_fenced {
        return PendingWin32kHandoff {
            callback_suspended: false, admitted_dispatch_id, parked, provider_wait_admitted,
            maintenance_ticket, retained_failure, fenced: true,
        };
    }
    let mut refused_admission = None;
    match plan.admit {
        Some(YieldKind::Receive) => {
            if let Some(pending) = win32k_glue::take_pending_receive_dispatch() {
                trace_cursor_lookup_owner("handoff-kind:receive", pending.snapshot.client,
                    pending.snapshot.dispatch.ssn, pending.snapshot.dispatch.dispatch_id,
                    Some(pending.snapshot.dispatch.lane), true, true, false);
                admitted_dispatch_id = pending.snapshot.dispatch.dispatch_id;
                parked = receive_admit_current(pending, destination);
                if !parked { refused_admission = Some(pending.snapshot.client); }
            }
        }
        Some(YieldKind::ServiceWait) => {
            if let Some(pending) = win32k_glue::take_pending_service_wait_dispatch() {
                trace_cursor_lookup_owner("handoff-kind:service-wait", pending.snapshot.client,
                    pending.snapshot.dispatch.ssn, pending.snapshot.dispatch.dispatch_id,
                    Some(pending.snapshot.dispatch.lane), true, true, false);
                admitted_dispatch_id = pending.snapshot.dispatch.dispatch_id;
                match service_wait_admit_current(pending, destination) {
                    RetainedWaitAdmission::Accepted => parked = true,
                    RetainedWaitAdmission::RefusedNoEffect => {
                        let restored = win32k_glue::restore_pending_service_wait_dispatch(pending);
                        trace_win32k_handoff_refusal(if restored {
                            b"service-wait-refused-restored"
                        } else { b"service-wait-refused-restore-failed" });
                        retained_failure = true;
                    }
                    RetainedWaitAdmission::Indeterminate => {
                        trace_win32k_handoff_refusal(b"service-wait-indeterminate");
                        retained_failure = true;
                    }
                }
            }
        }
        Some(YieldKind::ProviderWait) => {
            if let Some(pending) = win32k_glue::take_pending_provider_wait_dispatch() {
                trace_cursor_lookup_owner("handoff-kind:provider-wait", pending.client,
                    pending.dispatch.ssn, pending.dispatch.dispatch_id,
                    Some(pending.dispatch.lane), true, true, false);
                admitted_dispatch_id = pending.dispatch.dispatch_id;
                parked = provider_wait_admit_current(handler, pending, None, destination)
                    == RetainedWaitAdmission::Accepted;
                provider_wait_admitted = parked;
                if !parked { refused_admission = Some(pending.client); }
            }
        }
        Some(YieldKind::LpcWait) => {
            if let Some(pending) = win32k_glue::take_pending_lpc_wait_dispatch() {
                trace_cursor_lookup_owner("handoff-kind:lpc-wait", pending.client,
                    pending.dispatch.ssn, pending.dispatch.dispatch_id,
                    Some(pending.dispatch.lane), true, true, false);
                admitted_dispatch_id = pending.dispatch.dispatch_id;
                parked = lpc_wait_admit_current(handler, pending, None, destination)
                    == RetainedWaitAdmission::Accepted;
                if !parked { refused_admission = Some(pending.client); }
            }
        }
        None => {}
    }
    if let (Some(kind), Some(client)) = (plan.admit, refused_admission) {
        // The record has left the pending set and its continuation was not reserved. The
        // dispatch keeps the lane and Reply it yielded with; it is not answered or replayed.
        trace_win32k_handoff_fence(
            b"yield-admission", kind.name().as_bytes(), admitted_dispatch_id,
            current_dispatch, Some(client),
        );
        return PendingWin32kHandoff {
            callback_suspended: false, admitted_dispatch_id: 0, parked: false, provider_wait_admitted,
            maintenance_ticket, retained_failure, fenced: true,
        };
    }
    PendingWin32kHandoff {
        callback_suspended: plan.callback, admitted_dispatch_id, parked, provider_wait_admitted,
        maintenance_ticket, retained_failure, fenced: false,
    }
}

// The retained maintenance snapshot and continuation transfer have independent scratch
// lifetimes. Keep them out of the ordinary dispatcher frame and out of each other's frame.
#[inline(never)]
unsafe fn admit_pending_root_maintenance_dispatch(
    callback_suspended: bool,
    destination: HostedContinuationDestination,
) -> PendingWin32kHandoff {
    let mut handoff = PendingWin32kHandoff {
        callback_suspended, admitted_dispatch_id: 0, parked: false, provider_wait_admitted: false,
        maintenance_ticket: None, retained_failure: true, fenced: false,
    };
    // Initial-thread callouts cannot transfer this ordinary hosted syscall checkpoint.
    // Leave the pending snapshot in its global cell on every pre-effect refusal.
    if destination != HostedContinuationDestination::Win32k || callback_suspended {
        return handoff;
    }
    let root_reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    if root_reply == 0 {
        return handoff;
    }
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return handoff;
    };
    let Some(reservation) = root_maintenance_owner::reserve_capacity() else {
        return handoff;
    };
    let Some(pending) = win32k_glue::take_pending_root_maintenance_dispatch() else {
        root_maintenance_owner::cancel_reservation(reservation);
        return handoff;
    };
    trace_cursor_lookup_owner("handoff-kind:maintenance", pending.snapshot.client,
        pending.snapshot.dispatch.ssn, pending.snapshot.dispatch.dispatch_id,
        Some(pending.snapshot.dispatch.lane), true, true, false);
    // The reservation makes this memory-only transfer allocation free. A defensive refusal
    // returns the snapshot to its pending cell before any physical effect can enter.
    let ticket = match root_maintenance_owner::retain(reservation, pending, root_reply) {
        Ok(ticket) => ticket,
        Err(pending) => {
            let _ = win32k_glue::restore_pending_root_maintenance_dispatch(pending);
            root_maintenance_owner::cancel_reservation(reservation);
            return handoff;
        }
    };
    handoff.maintenance_ticket = Some(ticket);
    handoff.admitted_dispatch_id = pending.snapshot.dispatch.dispatch_id;
    let yielded = pending.yielded;
    let lane = yielded.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let exact = root_reply != 0
        && pending.snapshot.callback_token.is_none()
        && pending.snapshot.pump.reply_cap == yielded.reply
        && pending.snapshot.dispatch.lane == lane
        && pending.snapshot.dispatch.dispatch_id == yielded.owner.dispatch_id
        && yielded.route.identity().lane == lane
        && lanes.is_dispatch_identity_active(yielded.dispatch)
        && lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Running)
        && lanes.binding(lane).is_ok_and(|binding| {
            binding.reply_object == yielded.reply
                && binding.executor_id == pending.snapshot.channel.tcb
                && binding.receive_endpoint == pending.snapshot.channel.fault_ep
        })
        && crate::spawn_hosts::shared_ingress::owner::runtime::dispatch(yielded.route)
            .is_ok_and(|dispatch| dispatch == yielded.dispatch)
        && crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(yielded.route)
            .is_ok_and(|reply| reply == yielded.reply)
        && crate::spawn_hosts::shared_ingress::owner::runtime::channel_route(&pending.snapshot.channel)
            .is_ok_and(|route| route == Some(yielded.route))
        && win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
        && crate::current_win32k_provider_domain().is_some_and(|provider| {
            provider.domain == yielded.owner.provider_domain
                && provider.generation == yielded.owner.provider_generation
        });
    if !exact {
        return handoff;
    }
    let Ok(return_target) = HostedReturnTarget::new(root_reply, None) else {
        return handoff;
    };
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::RootMaintenance(pending),
        return_target,
        destination,
    });
    if !root_maintenance_owner::store_continuation(ticket, continuation) {
        return handoff;
    }
    if finish_root_maintenance_admission(ticket, yielded, reply_park) {
        handoff.parked = true;
        handoff.retained_failure = false;
    }
    handoff
}

// Only the exact stored continuation crosses the physical acquire/admit/park boundary.
#[inline(never)]
unsafe fn finish_root_maintenance_admission(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    yielded: win32k_glue::RootMaintenanceYield,
    reply_park: root_reply_park::RootReplyPark,
) -> bool {
    let lane = yielded.dispatch.lane();
    let acquired = root_maintenance_owner::with_physical(ticket, |physical| physical.acquire())
        .is_some_and(|result| result.is_ok());
    if !acquired {
        return false;
    }
    let key = nt_component_suspension::SuspensionKey::root_maintenance(yielded.dispatch.epoch());
    let sequence = next_dispatcher_wait_sequence();
    let Some(continuation) = root_maintenance_owner::take_continuation(ticket) else {
        return false;
    };
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    if let Err((_, continuation)) = lanes.admit_root_maintenance_owned(
        lane, yielded.reply, yielded.dispatch, key, sequence, yielded.owner,
        yielded.captured_pass, continuation,
    ) {
        let _ = root_maintenance_owner::restore_continuation(ticket, continuation);
        return false;
    }
    if !root_maintenance_owner::mark_admitted(ticket, key) {
        return false;
    }
    if reply_park.try_commit().is_err() {
        return false;
    }
    true
}

unsafe fn component_suspension_cancel_scope(
    nt_handler: &mut ExecNtHandler,
    scope: nt_component_suspension::SuspensionScope,
) -> bool {
    if !scope.is_valid() {
        return false;
    }
    if !(&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).contains_scope(scope) {
        return true;
    }
    if !component_return::prepare_abandoned_replies(scope) {
        return false;
    }
    while let Some((lane, wait_key)) =
        (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).next_cancellable_in_scope(scope)
    {
        let phase = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .frame(lane, wait_key)
            .ok()
            .flatten()
            .expect("provider wait cancellation target disappeared")
            .phase
            .clone();
        let external_cancelled = match wait_key.kind {
            nt_component_suspension::SuspensionKind::Receive
            | nt_component_suspension::SuspensionKind::ServiceWait
            | nt_component_suspension::SuspensionKind::RootMaintenance
            | nt_component_suspension::SuspensionKind::NestedRestore
            | nt_component_suspension::SuspensionKind::GuiCopyout => return false,
            nt_component_suspension::SuspensionKind::ProviderWait => {
                (&mut *core::ptr::addr_of_mut!(PROVIDER_WAIT_ARBITER))
                    .cancel(nt_handler, wait_key.id, 0xC000_0120u32 as i32)
                    .is_some()
            }
            nt_component_suspension::SuspensionKind::LpcRequest => {
                if let Some(wait) = lpc_component_wait_take(wait_key) {
                    lpc_client().is_some_and(|client| {
                        client
                            .cancel_request(
                                wait.identity.port_handle,
                                wait.identity.client_process,
                                wait.identity.client_thread,
                                wait.identity.message_id,
                            )
                            .is_ok()
                    })
                } else {
                    false
                }
            }
        };
        if matches!(phase, nt_component_suspension::SuspensionPhase::Waiting) && !external_cancelled
        {
            panic!("waiting component continuation has no readiness owner");
        }
        (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .cancel(
                wait_key,
                ComponentSuspensionCompletion::provider(0xC000_0120u32 as i32),
            )
            .expect("component teardown could not cancel its exact continuation");
        PROVIDER_WAIT_CANCELLATIONS.fetch_add(1, Ordering::Relaxed);
    }

    if nt_handler.loop_ctx.is_none() {
        return false;
    }
    let _ = component_resume::drain_hosted_ready(core::ptr::from_mut(nt_handler));
    !(&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).contains_scope(scope)
}

pub(crate) unsafe fn provider_wait_cancel_client_thread(
    nt_handler: &mut ExecNtHandler,
    tid: u64,
) -> bool {
    if (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).total_suspensions() == 0 {
        return true;
    }
    let source = (&*nt_handler.thread_runtime.table).entries.iter()
        .filter_map(|slot| slot.owner())
        .find(|runtime| runtime.binding().tid == tid)
        .map(|runtime| runtime.binding());
    let Some(source) = source else { return false; };
    if !component_return::prepare_abandoned_initial_source_replies(
        component_return::InitialSourceScope::Thread(source),
    ) { return false; }
    let Some(provider) = crate::current_win32k_provider_domain() else {
        return false;
    };
    let Some(pi) = nt_handler.hosted_thread_pi_for_tid(tid) else {
        return false;
    };
    let Some(client_generation) = nt_handler.hosted_process_generation(pi) else {
        return false;
    };
    let Some(client_badge) = nt_handler.hosted_thread_badge_for_tid(tid) else {
        return false;
    };
    component_suspension_cancel_scope(
        nt_handler,
        nt_component_suspension::SuspensionScope::Thread {
            domain: provider.domain,
            provider_generation: provider.generation,
            client_pi: pi as u32,
            client_generation,
            client_tid: tid,
            client_badge,
        },
    )
}

pub(crate) unsafe fn provider_wait_cancel_client_process(
    nt_handler: &mut ExecNtHandler,
    process_index: u8,
) -> bool {
    if (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).total_suspensions() == 0 {
        return true;
    }
    let Some(process) = nt_handler.capture_process_identity(process_index as usize) else {
        return false;
    };
    if !component_return::prepare_abandoned_initial_source_replies(
        component_return::InitialSourceScope::Process {
            pi: process_index as usize, process,
        },
    ) { return false; }
    let Some(provider) = crate::current_win32k_provider_domain() else {
        return false;
    };
    let Some(client_generation) = nt_handler.hosted_process_generation(process_index as usize)
    else {
        return false;
    };
    component_suspension_cancel_scope(
        nt_handler,
        nt_component_suspension::SuspensionScope::Process {
            domain: provider.domain,
            provider_generation: provider.generation,
            client_pi: process_index as u32,
            client_generation,
        },
    )
}

/// Pure final-VM admission query. Retained continuations block retirement across all provider
/// domains and phases, even after their user reply has been abandoned. PI-only legacy owners also
/// fence stale generations: process-slot reuse must not make those records refer to a new VM.
pub(crate) unsafe fn client_has_vm_continuations(pi: u32) -> bool {
    if (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).frames()
        .any(|(_, frame)| {
            frame.owner.hosted_client().is_some_and(|client| client.client_pi == pi)
        })
        || (&*core::ptr::addr_of!(DEFERRED_CALLBACK_RETURNS)).iter()
            .any(|entry| entry.used && entry.pi == pi)
        || callback_wait_retention::has_wait_for_pi(pi)
        || (&*core::ptr::addr_of!(SYNCHRONOUS_FILE_WAITERS)).has_waiter_for_pi(pi)
    {
        return true;
    }
    let receives = &*core::ptr::addr_of!(LPC_RECEIVE_WAITS);
    let connects = &*core::ptr::addr_of!(LPC_CONNECT_WAITS);
    let requests = &*core::ptr::addr_of!(LPC_REQUEST_WAITS);
    receives.occupied_slots().any(|slot| receives.get(slot)
        .is_some_and(|wait| wait.continuation.pi == pi))
        || connects.occupied_slots().any(|slot| connects.get(slot)
            .is_some_and(|wait| wait.continuation.pi == pi))
        || requests.occupied_slots().any(|slot| requests.get(slot)
            .is_some_and(|wait| wait.continuation.pi == pi))
}

/// A process layout cannot retire while a Receive or Request wait still owns its exact Reply.
/// Indeterminate send/cancel phases remain visible in the same occupied rows.
pub(crate) unsafe fn lpc_wait_dependents_quiescent_exact(
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
) -> bool {
    let receives = &*core::ptr::addr_of!(LPC_RECEIVE_WAITS);
    let requests = &*core::ptr::addr_of!(LPC_REQUEST_WAITS);
    !receives.occupied_slots().any(|slot| receives.get(slot).is_some_and(|wait| {
        wait.continuation.pi as usize == pi && wait.continuation.process == process
    })) && !requests.occupied_slots().any(|slot| requests.get(slot).is_some_and(|wait| {
        wait.continuation.pi as usize == pi && wait.continuation.process == process
    }))
}

fn component_suspension_owns_hosted_dispatch(dispatch_id: u64) -> bool {
    unsafe {
        (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .frames()
            .any(|(_, frame)| {
                frame.owner.hosted_client().is_some() && frame.owner.dispatch_id == dispatch_id
            })
    }
}

fn trace_deferred_user_callback_return_refusal(reason: &[u8]) {
    let n = USER_CALLBACK_DEFERRED_RETURNS_FULL.fetch_add(1, Ordering::Relaxed);
    if n < 16 {
        let (active_depth, continuation_depth) = win32k_glue::user_callback_stack_depths();
        print_str(b"[user-callback] deferred NtCallbackReturn refused: ");
        print_str(reason);
        print_str(b" active-depth=");
        print_u64(active_depth as u64);
        print_str(b" continuation-depth=");
        print_u64(continuation_depth as u64);
        let (reply_used, reply_live, reply_records, reply_cap, _, _, _, _) =
            wait_reply_pool_stats();
        print_str(b" reply-pool=");
        print_u64(reply_used);
        print_str(b"/");
        print_u64(reply_live);
        print_str(b"/");
        print_u64(reply_records);
        print_str(b"/");
        print_u64(reply_cap);
        print_str(b" active-reply=0x");
        print_hex_u64(REPLY_MAIN_SLOT.load(Ordering::Relaxed));
        print_str(b"\n");
    }
}

unsafe fn defer_user_callback_return(
    pi: u32,
    badge: u64,
    tid: u64,
    result_pointer: u64,
    result_length: u64,
    callback_status: u64,
    reply: nt_syscall_abi::ParkedSyscallReply,
) -> bool {
    let table = &mut *core::ptr::addr_of_mut!(DEFERRED_CALLBACK_RETURNS);
    let Some(slot) = (0..DEFERRED_CALLBACK_RETURN_N).find(|&index| !table[index].used) else {
        trace_deferred_user_callback_return_refusal(b"table-full");
        return false;
    };
    let Some(reply_cap) = steal_main_reply() else {
        trace_deferred_user_callback_return_refusal(b"reply-pool-empty");
        return false;
    };
    table[slot] = DeferredCallbackReturn {
        used: true,
        processing: false,
        quarantined: false,
        pi,
        badge,
        tid,
        result_pointer,
        result_length,
        callback_status,
        reply,
        reply_cap,
        quarantined_context: None,
        quarantined_wait: None,
    };
    let count = USER_CALLBACK_DEFERRED_RETURNS_PARKED.fetch_add(1, Ordering::Relaxed) + 1;
    let n = USER_CALLBACK_DEFERRED_RETURNS_TRACE.fetch_add(1, Ordering::Relaxed);
    if n < 32 {
        let (active_depth, continuation_depth) = win32k_glue::user_callback_stack_depths();
        print_str(b"[user-callback] deferred out-of-order NtCallbackReturn #");
        print_u64(count);
        print_str(b" pi=");
        print_u64(pi as u64);
        print_str(b" badge=");
        print_u64(badge);
        print_str(b" tid=");
        print_u64(tid);
        print_str(b" result=0x");
        print_hex_u64(result_pointer);
        print_str(b" len=0x");
        print_hex_u64(result_length);
        print_str(b" status=0x");
        print_hex(callback_status as u32);
        print_str(b" depth=");
        print_u64(active_depth as u64);
        print_str(b"/");
        print_u64(continuation_depth as u64);
        print_str(b"\n");
    }
    true
}

unsafe fn take_ready_deferred_user_callback_return() -> Option<(usize, DeferredCallbackReturn)> {
    let table = &mut *core::ptr::addr_of_mut!(DEFERRED_CALLBACK_RETURNS);
    for index in 0..DEFERRED_CALLBACK_RETURN_N {
        let item = table[index];
        if item.used && !item.processing && !item.quarantined {
            match win32k_glue::user_callback_return_readiness(item.pi, item.badge, item.tid) {
                win32k_glue::UserCallbackReturnReadiness::Ready => {
                    table[index].processing = true;
                    return Some((index, item));
                }
                win32k_glue::UserCallbackReturnReadiness::Fenced => {
                    // Keep the bound Reply, result source and frame for diagnosis. An
                    // invalid/uncertain page cannot be polled as an ordinary Busy owner.
                    table[index].quarantined = true;
                }
                win32k_glue::UserCallbackReturnReadiness::Deferred
                | win32k_glue::UserCallbackReturnReadiness::Missing => {}
            }
        }
    }
    None
}

/// An entered or uncertain callback retains its exact bound Reply in the vacated table slot.
/// Quarantined rows are never selected again, so no native effect can be replayed.
unsafe fn quarantine_deferred_user_callback_return(
    slot: usize,
    mut deferred: DeferredCallbackReturn,
    context: Option<win32k_glue::StagedUserCallbackContext>,
    wait: Option<RetainedCallbackWait>,
) {
    let table = &mut *core::ptr::addr_of_mut!(DEFERRED_CALLBACK_RETURNS);
    deferred.processing = false;
    deferred.quarantined = true;
    deferred.quarantined_context = context;
    deferred.quarantined_wait = wait;
    table[slot] = deferred;
}

/// Admission owns the wait only on `Ok`. A capacity refusal returns its complete pending
/// dispatch and exact Reply, which remain in this deferred row as terminal evidence.
unsafe fn admit_or_quarantine_deferred_callback_wait(
    handler: &mut ExecNtHandler,
    slot: usize,
    deferred: DeferredCallbackReturn,
    wait: RetainedCallbackWait,
) -> bool {
    match admit_callback_wait(handler, wait) {
        Ok(_) => {
            let _ = component_resume::drain_hosted_ready(core::ptr::from_mut(handler));
            true
        }
        Err(unrecorded) => {
            quarantine_deferred_user_callback_return(
                slot, deferred, Some(unrecorded.transfer.context), Some(unrecorded),
            );
            false
        }
    }
}

unsafe fn retire_deferred_user_callback_return(slot: usize) {
    let table = &mut *core::ptr::addr_of_mut!(DEFERRED_CALLBACK_RETURNS);
    table[slot] = DeferredCallbackReturn::EMPTY;
}


fn live_gui_caller_role(
    nt_handler: &ExecNtHandler,
    caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pi: usize,
) -> Option<nt_exe_image::HostedProcessRole> {
    let caller = caller?;
    if caller.pi() != pi
        || nt_handler.capture_process_identity(pi) != Some(caller.process())
        || !nt_handler.validate_provider_logical_caller(caller)
    {
        return None;
    }
    nt_handler.live_execution_role(pi)
}

/// Observe only a complete MSG after the caller's output copy has succeeded.
pub(crate) fn observe_copied_left_button_message(
    ssn: u64, result: u64, length: u32, bytes: &[u8],
    pi: usize, tid: u64, badge: u64, dispatch_id: u64, stage: &[u8],
) {
    if crate::executor::local().gui_mouse_message_traces.load(Ordering::Relaxed) >= 128 {
        return;
    }
    let Some(mouse) = nt_user_callback::published_left_button_message(ssn, result, length, bytes)
    else { return; };
    let sequence = crate::executor::local().gui_mouse_message_traces.fetch_add(1, Ordering::Relaxed);
    if sequence >= 128 { return; }
    let stage = core::str::from_utf8(stage).unwrap_or("unknown");
    crate::serial_records::print_exact_line(format_args!(
        "[gui-left-button-message] sequence={} pi/tid/badge/dispatch/ssn/hwnd/message/wparam/lparam/time/pt={pi}/{tid}/0x{badge:016x}/{dispatch_id}/0x{ssn:016x}/0x{:016x}/0x{:08x}/0x{:016x}/0x{:016x}/{}/0x{:08x}/0x{:08x} stage={stage}",
        sequence + 1, mouse.hwnd, mouse.message, mouse.wparam, mouse.lparam,
        mouse.time, mouse.x as u32, mouse.y as u32,
    ));
}

unsafe fn process_completed_user_callback_outer_dispatch(
    nt_handler: &mut ExecNtHandler,
    completion_pi: usize,
    completion_pml4: u64,
    completion_badge: u64,
    completion_tid: u64,
    mut dispatch: win32k_glue::CompletedWin32kDispatch,
    completion_filled_pages: &mut [u64; 512],
    completion_faults: usize,
    completion_scratch_base: u64,
) -> nt_user_callback::CompletedEffect {
    use nt_user_callback::CompletedEffect;
    let mut copied_char_output = None;
    let mut copied_char_unit = None;
    let mut copied_keyboard_output = None;
    let winlogon_completion = live_gui_caller_role(
        nt_handler, dispatch.logical_caller, completion_pi,
    ) == Some(nt_exe_image::HostedProcessRole::InteractiveLogon);
    if let Some(context) = dispatch.dispatch_context {
        let requester_generation = nt_handler.hosted_process_generation(completion_pi).unwrap_or(0);
        if !win32k_bulk_mapping::complete_dispatch(
            context, completion_pi as u32, requester_generation,
            dispatch.dispatch_return, dispatch.status,
        ) {
            if win32k_staged_output::trace_retained_output_failure(dispatch.ssn)
                && win32k_staged_output::allow_retained_output_failure_trace(
                    dispatch.ssn, win32k_staged_output::FailureTraceSite::BulkMap)
            {
                print_str(if dispatch.ssn == win32k_subsystem::SSN_NT_USER_INITIALIZE_REAL {
                    &b"[ntuser-real-output] stage=bulk-map-refused dispatch="[..]
                } else {
                    &b"[win32k-output-refusal] stage=bulk-map-refused dispatch="[..]
                });
                print_u64(context.dispatch_id);
                print_str(b"\n");
            }
            return CompletedEffect::Uncertain;
        }
    }
    if let Some(claim) = dispatch.paint_output {
        if !copy_completed_paint_output(
            nt_handler,
            completion_pi,
            dispatch.ssn,
            claim,
            dispatch.provider_output_len,
            &dispatch.arg_snapshot,
            completion_scratch_base,
        ) {
            return CompletedEffect::Uncertain;
        }
    }
    if matches!(
        dispatch.ssn,
        nt_user_callback::NTUSER_GET_MESSAGE_SSN | nt_user_callback::NTUSER_PEEK_MESSAGE_SSN
    ) {
        let output_len = dispatch.provider_output_len as usize;
        if !nt_user_callback::message_dispatch_output_length_matches_result(
            dispatch.ssn,
            dispatch.status,
            dispatch.provider_output_len,
        ) {
            return CompletedEffect::Uncertain;
        }
        if output_len == 0 {
            if dispatch.arg_snapshot_len != 0 {
                return CompletedEffect::Uncertain;
            }
        } else if output_len != win32k_glue::COMPLETED_MSG_SNAPSHOT_BYTES
            || dispatch.arg_snapshot_len as usize != output_len
        {
            let failures = WIN32K_MSG_COPY_FAILURES.fetch_add(1, Ordering::Relaxed);
            if failures < 8 {
                print_str(b"[win32k-svc] completed callback MSG metadata invalid pi=");
                print_u64(completion_pi as u64);
                print_str(b" ssn=0x");
                print_hex(dispatch.ssn as u32);
                print_str(b" published=");
                print_u64(dispatch.provider_output_len as u64);
                print_str(b" snapshot=");
                print_u64(dispatch.arg_snapshot_len as u64);
                print_str(b"\n");
            }
            return CompletedEffect::Uncertain;
        }
        let message = (output_len != 0)
            .then(|| u32::from_le_bytes(dispatch.arg_snapshot[8..12].try_into().unwrap()));
        if output_len != 0
            && !img_spawn::client_copyout_mapped(
                completion_pi as u64,
                dispatch.args[0],
                &dispatch.arg_snapshot[..output_len],
                completion_scratch_base,
            )
        {
            let failures = WIN32K_MSG_COPY_FAILURES.fetch_add(1, Ordering::Relaxed);
            if failures < 8 {
                print_str(b"[win32k-svc] completed callback MSG copy-out failed pi=");
                print_u64(completion_pi as u64);
                print_str(b" buffer=0x");
                print_hex_u64(dispatch.args[0]);
                print_str(b"\n");
            }
            return CompletedEffect::Uncertain;
        }
        if output_len == win32k_glue::COMPLETED_MSG_SNAPSHOT_BYTES {
            if let Some(context) = dispatch.dispatch_context {
                observe_copied_left_button_message(
                    dispatch.ssn, dispatch.status, dispatch.provider_output_len,
                    &dispatch.arg_snapshot[..output_len], completion_pi, completion_tid,
                    completion_badge, context.dispatch_id, b"retained",
                );
            }
            copied_keyboard_output = nt_user_callback::published_keyboard_message(
                dispatch.ssn, dispatch.status, dispatch.provider_output_len,
                &dispatch.arg_snapshot[..output_len],
            );
            copied_char_output = nt_user_callback::published_char_message(
                dispatch.ssn, dispatch.status, dispatch.provider_output_len,
                &dispatch.arg_snapshot[..output_len],
            );
            if copied_char_output.is_some() {
                copied_char_unit = nt_user_callback::published_char_code_unit(
                    dispatch.ssn, dispatch.status, dispatch.provider_output_len,
                    &dispatch.arg_snapshot[..output_len],
                );
            }
        }
        let trace = CALLBACK_MESSAGE_COMPLETION_TRACE.fetch_add(1, Ordering::Relaxed);
        if trace < 32 {
            let hwnd = (output_len != 0)
                .then(|| u64::from_le_bytes(dispatch.arg_snapshot[0..8].try_into().unwrap()))
                .unwrap_or(0);
            let wparam = (output_len != 0)
                .then(|| u64::from_le_bytes(dispatch.arg_snapshot[16..24].try_into().unwrap()))
                .unwrap_or(0);
            print_str(b"[win32k-callback-output] ssn=0x");
            print_hex(dispatch.ssn as u32);
            print_str(b" result=0x");
            print_hex_u64(dispatch.status);
            print_str(b" bytes=");
            print_u64(output_len as u64);
            print_str(b" hwnd=0x");
            print_hex_u64(hwnd);
            print_str(b" message=0x");
            print_hex(message.unwrap_or(0));
            if message == Some(nt_user_callback::WM_CHAR) {
                print_str(b" wParam=<private>");
            } else {
                print_str(b" wParam=0x");
                print_hex_u64(wparam);
            }
            print_str(b"\n");
        }
        if winlogon_completion
            && nt_user_callback::message_dispatch_returned_message(dispatch.ssn, dispatch.status)
        {
            let hwnd = u64::from_le_bytes(dispatch.arg_snapshot[0..8].try_into().unwrap());
            let wparam = u64::from_le_bytes(dispatch.arg_snapshot[16..24].try_into().unwrap());
            winlogon_credential_observe_retrieved(hwnd, message.unwrap_or(0), wparam);
        }
    }
    // Outputs staged in the shared argument page: retained when the dispatch parked and
    // captured when the provider finished; a lost capture fails the completion.
    if let Some(context) = dispatch.dispatch_context {
        let output_effect = win32k_staged_output::copy_back_completed(
            nt_handler, context.dispatch_id, dispatch.ssn, dispatch.status,
            dispatch.dispatch_return, completion_pi, completion_scratch_base,
        );
        if output_effect != CompletedEffect::Settled {
            if win32k_staged_output::trace_retained_output_failure(dispatch.ssn)
                && win32k_staged_output::allow_retained_output_failure_trace(
                    dispatch.ssn, win32k_staged_output::FailureTraceSite::StagedOutput)
            {
                print_str(if dispatch.ssn == win32k_subsystem::SSN_NT_USER_INITIALIZE_REAL {
                    &b"[ntuser-real-output] stage=staged-output-refused dispatch="[..]
                } else {
                    &b"[win32k-output-refusal] stage=staged-output-refused dispatch="[..]
                });
                print_u64(context.dispatch_id);
                print_str(b"\n");
            }
            return output_effect;
        }
    }
    if dispatch.ssn == win32k_subsystem::SSN_NT_USER_INITIALIZE && dispatch.status == 0 {
        let blen = dispatch.args[2].min(win32k_subsystem::WIN32K_ARG_GENERAL_BYTES);
        if dispatch.arg_snapshot_len as u64 != blen {
            let failures = USERCONNECT_COPY_FAILURES.fetch_add(1, Ordering::Relaxed);
            if failures < 8 {
                print_str(
                    b"[win32k-svc] NtUserProcessConnect callback USERCONNECT snapshot missing pi=",
                );
                print_u64(completion_pi as u64);
                print_str(b" badge=");
                print_u64(completion_badge);
                print_str(b" tid=");
                print_u64(completion_tid);
                print_str(b" expected=");
                print_u64(blen);
                print_str(b" got=");
                print_u64(dispatch.arg_snapshot_len as u64);
                print_str(b"\n");
            }
            return CompletedEffect::Uncertain;
        }
        let userconnect = &mut dispatch.arg_snapshot[..blen as usize];
        if complete_ntuser_process_connect_copyout(
            nt_handler,
            completion_pi,
            completion_pml4,
            dispatch.args[1],
            userconnect,
            completion_scratch_base,
        ) {
            W32_CONNECTED_MASK.fetch_or(1u64 << completion_pi, Ordering::Relaxed);
        } else {
            return CompletedEffect::Uncertain;
        }
    }
    if winlogon_completion {
        crate::winlogon_dialog_visibility_probe::trace(
            crate::winlogon_dialog_visibility_probe::Phase::Settled,
            nt_handler, dispatch.logical_caller,
            dispatch.dispatch_context.map_or(0, |context| context.dispatch_id),
            dispatch.ssn, dispatch.args, None, None,
            Some(crate::winlogon_dialog_visibility_probe::ProviderResult {
                value: dispatch.status,
                value_known: dispatch.dispatch_return
                    .and_then(nt_user_callback::DispatchReturn::handler_value)
                    == Some(dispatch.status),
                entered: dispatch.dispatch_context.is_some(),
                provider_completed: true,
                handler_known: dispatch.dispatch_return
                    .and_then(nt_user_callback::DispatchReturn::handler_value)
                    == Some(dispatch.status),
            }),
        );
        observe_winlogon_completed_dispatch(
            dispatch,
            completion_pi as u64,
            completion_scratch_base,
        );
        observe_completed_dialog_modal_dispatch(dispatch, completion_badge, completion_tid);
    }
    observe_completed_gdi_batch_flush(nt_handler, dispatch.logical_caller, dispatch.batch_records);
    observe_completed_desktop_dispatch(nt_handler, dispatch.logical_caller,
        dispatch.ssn, dispatch.args, dispatch.status, dispatch.dispatch_return);
    // The entire parked completion has settled, including all staged outputs.
    // A provider result or a copied snapshot alone cannot arm the edit epoch.
    if let (Some(caller), Some(message), Some(context)) = (
        dispatch.logical_caller, copied_keyboard_output, dispatch.dispatch_context,
    ) {
        crate::gui_keyboard_trace::retained(
            nt_handler, caller, context.dispatch_id, message,
        );
    }
    if let (Some(caller), Some(message), Some(context)) = (
        dispatch.logical_caller, copied_char_output, dispatch.dispatch_context,
    ) {
        crate::explorer_text_paint_trace::arm_retained(
            nt_handler, caller, message, copied_char_unit, context.dispatch_id,
        );
    }
    if let Some(context) = dispatch.dispatch_context {
        crate::explorer_text_paint_trace::settle(
            nt_handler, dispatch.logical_caller, context.dispatch_id, dispatch.ssn,
            nt_user_callback::GdiBatchFlushReceipt::unpack(dispatch.batch_records),
            dispatch.status,
        );
    }
    if dispatch.ssn == NTUSER_SET_WINDOW_POS_SSN {
        let original = dispatch.logical_caller;
        let (pi, tid, badge) = original.map(|caller| (
            caller.pi(), u64::from(caller.thread().thread_id()), caller.badge(),
        )).unwrap_or((completion_pi, completion_tid, completion_badge));
        let refusal = if live_gui_caller_role(nt_handler, original, completion_pi)
            != Some(nt_exe_image::HostedProcessRole::InteractiveShell)
        {
            Some(b"retained-caller-not-live".as_slice())
        } else if dispatch.dispatch_context.is_none_or(|context| context.dispatch_id == 0) {
            Some(b"retained-dispatch-missing".as_slice())
        } else if dispatch.dispatch_return
            .and_then(nt_user_callback::DispatchReturn::handler_value) != Some(dispatch.status)
        {
            Some(b"retained-handler-return-missing".as_slice())
        } else if dispatch.status == 0 || dispatch.args[0] == 0 {
            Some(b"retained-zero-result".as_slice())
        } else {
            None
        };
        if let Some(reason) = refusal {
            start_menu_latency_trace::position_refusal(
                pi, tid, badge, dispatch.dispatch_context.map_or(0, |ctx| ctx.dispatch_id),
                reason,
            );
        } else if let Some(context) = dispatch.dispatch_context {
            start_menu_latency_trace::positioned_window(
                nt_handler, original, pi, tid, badge, dispatch.args[0], context.dispatch_id,
                nt_hosted_runtime::StartMenuPositionCompletion::SettledRetained {
                    value: dispatch.status,
                },
            );
        }
    }
    CompletedEffect::Settled
}

/// The provider publishes this count only after its real BatchFlushRoutine and original SSN
/// return on the same physical lane. Call here after the original Reply/output settlement so a
/// suspended prelude cannot become desktop evidence.
fn observe_completed_gdi_batch_flush(
    nt_handler: &mut ExecNtHandler,
    original_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    receipt: u64,
) {
    let receipt = nt_user_callback::GdiBatchFlushReceipt::unpack(receipt);
    GDI_BATCH_FLUSH_FAILURES.fetch_add(u64::from(receipt.failed_flushes), Ordering::Relaxed);
    let records = u64::from(receipt.records);
    if records == 0 { return; }
    let Some(caller) = original_caller else { return; };
    let Some(role) = live_gui_caller_role(nt_handler, Some(caller), caller.pi()) else {
        return;
    };
    GDI_BATCH_FLUSHES.fetch_add(1, Ordering::Relaxed);
    GDI_BATCH_RECORDS_FLUSHED.fetch_add(records, Ordering::Relaxed);
    nt_handler.observe_desktop_gui_for(caller, DesktopGuiFact::BatchFlush, 1);
    nt_handler.observe_desktop_gui_for(caller, DesktopGuiFact::BatchRecords, records);
    if role == nt_exe_image::HostedProcessRole::InteractiveShell {
        if EXPLORER_GDI_BATCH_FLUSHES.fetch_add(1, Ordering::Relaxed) == 0 {
            note_boot_progress(BootProgress::ExplorerGdiBatchObserved);
        }
        EXPLORER_GDI_BATCH_RECORDS.fetch_add(records, Ordering::Relaxed);
    }
}

/// Only settled provider output reaches this boundary, for inline and retained continuations.
fn observe_completed_desktop_dispatch(
    nt_handler: &mut ExecNtHandler,
    original_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    ssn: u64,
    args: [u64; 4],
    status: u64,
    dispatch_return: Option<nt_user_callback::DispatchReturn>,
) {
    let Some(caller) = original_caller else { return; };
    if dispatch_return.and_then(|returned| returned.handler_value()) != Some(status) { return; }
    if status == 0 { return; }
    let fact = match ssn {
        0x1077 => Some(DesktopGuiFact::WindowCreated),
        0x1036 => Some(DesktopGuiFact::MessageRegistered),
        NTUSER_BEGIN_PAINT_SSN => Some(DesktopGuiFact::BeginPaint),
        NTUSER_END_PAINT_SSN => Some(DesktopGuiFact::EndPaint),
        0x105b | 0x1298 if args[1] as u32 == (-4i32) as u32 => Some(DesktopGuiFact::WndProcCompleted),
        NTGDI_BIT_BLT_SSN | NTGDI_STRETCH_BLT_SSN | NTGDI_LINE_TO_SSN | NTGDI_PAT_BLT_SSN
            | NTGDI_POLY_PAT_BLT_SSN | NTGDI_ALPHA_BLEND_SSN | NTGDI_STRETCH_DIBITS_INTERNAL_SSN
            | NTUSER_FILL_WINDOW_SSN | NTGDI_RECTANGLE_SSN | nt_user_callback::NTGDI_EXT_TEXT_OUT_W_SSN => Some(DesktopGuiFact::DirectDraw),
        _ => None,
    };
    if let Some(fact) = fact { nt_handler.observe_desktop_gui_for(caller, fact, 1); }
}

unsafe fn copy_completed_paint_output(
    nt_handler: &mut ExecNtHandler,
    pi: usize,
    ssn: u64,
    claim: nt_user_callback::PaintOutputClaim,
    published_len: u32,
    output: &[u8],
    scratch_base: u64,
) -> bool {
    let expected = match ssn {
        NTUSER_BEGIN_PAINT_SSN => WIN32K_PAINTSTRUCT_STAGE_BYTES,
        NTUSER_GET_UPDATE_RECT_SSN => WIN32K_RECT_STAGE_BYTES,
        _ => return false,
    };
    if published_len == 0 {
        return true;
    }
    if published_len as usize != expected || output.len() < expected {
        return false;
    }
    img_spawn::client_write_process_mapped_for(
        nt_handler,
        pi as u64,
        claim.process,
        claim.client_pointer,
        &output[..expected],
        scratch_base,
    )
}

unsafe fn sync_completed_user_callback_win32k_context(
    nt_handler: &mut ExecNtHandler,
    completion_pi: usize,
    completion_tid: u64,
) -> bool {
    let expected_pid = nt_handler.pm_pid_for_pi(completion_pi).unwrap_or(0) as u64;
    sync_win32k_context_to_process_manager(nt_handler, completion_pi, expected_pid, completion_tid)
}

struct CurrentCallbackPaging<'a> {
    pi: usize,
    faults: usize,
    filled_pages: &'a mut [u64; 512],
}

unsafe fn drain_deferred_user_callback_returns(
    nt_handler: &mut ExecNtHandler,
    mut current: Option<CurrentCallbackPaging<'_>>,
    procs: &mut [ProcExec],
    pfilled: &mut [[u64; 512]],
) {
    let _ = callback_wait_retention::retry_callback_waits(nt_handler);
    loop {
        // A retained wait may have selected a Receive child during the retry above or
        // during the previous row. Service that exact child before another callback effect.
        if current.is_none()
            && crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
        {
            break;
        }
        let Some((slot, deferred)) = take_ready_deferred_user_callback_return() else {
            break;
        };
        let completion = win32k_glue::complete_controlled_user_callback(
            deferred.pi,
            deferred.badge,
            deferred.tid,
            deferred.result_pointer,
            deferred.result_length,
            deferred.callback_status,
            deferred.reply.resume_ip(),
            deferred.reply.resume_sp(),
            deferred.reply.resume_flags(),
        );
        if let Some(win32k_glue::CompletedUserCallback::PageBusy) = completion {
            // The Ready observation was only a hint. The physical page changed before
            // restore; leave this exact row and Reply eligible for a later scheduler pass.
            (&mut *core::ptr::addr_of_mut!(DEFERRED_CALLBACK_RETURNS))[slot].processing = false;
            break;
        }
        if let Some(win32k_glue::CompletedUserCallback::PageFenced) = completion {
            quarantine_deferred_user_callback_return(slot, deferred, None, None);
            continue;
        }
        let mut effects_ok;
        let mut outer_dispatch_completed = false;
        let mut retained_reply = false;
        let mut staged_context = None;
        let mut action = nt_user_callback::CompletedCallbackAction::Quarantine;
        let mut completed_arg_terminal = None;
        if let Some(completion) = completion {
            let completion_pi = deferred.pi as usize;
            effects_ok = completion_pi < MAX_PI;
            if effects_ok && !matches!(completion, win32k_glue::CompletedUserCallback::CaptureRefused { .. }) {
                effects_ok = sync_completed_user_callback_win32k_context(
                    nt_handler,
                    completion_pi,
                    deferred.tid,
                );
            }
            match completion {
                win32k_glue::CompletedUserCallback::PageBusy
                | win32k_glue::CompletedUserCallback::PageFenced => {
                    unreachable!("page refusal is retained before callback side effects")
                }
                win32k_glue::CompletedUserCallback::CaptureRefused {
                    lane, callback_token, provider_reply_cap,
                } => {
                    let _ = provider_reply_cap; // The exact provider Reply, including zero, is retained as evidence.
                    assert!(win32k_glue::retain_callback_outer_reply(
                        lane, callback_token, deferred.reply_cap,
                    ), "refused callback lost its two exact Reply owners");
                    retained_reply = true;
                }
                win32k_glue::CompletedUserCallback::Completed { outer_dispatch, callback_context } => {
                    staged_context = Some(callback_context);
                    if let Some(dispatch) = outer_dispatch {
                        if effects_ok {
                            let dispatch_ssn = dispatch.ssn;
                            let dispatch_status = dispatch.status;
                            let dispatch_return = dispatch.dispatch_return;
                            let completion_pml4 = procs[completion_pi].pml4;
                            let completion_scratch_base = procs[completion_pi].scratch_base;
                            let is_current = current.as_ref().is_some_and(|paging| paging.pi == completion_pi);
                            let completion_faults = if is_current {
                                current.as_ref().unwrap().faults
                            } else {
                                procs[completion_pi].faults as usize
                            };
                            let effect = if is_current {
                                process_completed_user_callback_outer_dispatch(
                                    nt_handler,
                                    completion_pi,
                                    completion_pml4,
                                    deferred.badge,
                                    deferred.tid,
                                    dispatch,
                                    &mut *current.as_mut().unwrap().filled_pages,
                                    completion_faults,
                                    completion_scratch_base,
                                )
                            } else {
                                process_completed_user_callback_outer_dispatch(
                                    nt_handler,
                                    completion_pi,
                                    completion_pml4,
                                    deferred.badge,
                                    deferred.tid,
                                    dispatch,
                                    &mut pfilled[completion_pi],
                                    completion_faults,
                                    completion_scratch_base,
                                )
                            };
                            action = nt_user_callback::decide_completed_callback(
                                dispatch_ssn, dispatch_status, dispatch_return, effect,
                            );
                            effects_ok = action != nt_user_callback::CompletedCallbackAction::Quarantine;
                            outer_dispatch_completed = effects_ok;
                            if effects_ok {
                                completed_arg_terminal = Some((
                                    dispatch.dispatch_context.map(|context| context.dispatch_id).unwrap_or(0),
                                    dispatch.arg_lease(), dispatch.dispatch_return, dispatch.status,
                                ));
                            }
                        }
                    } else if effects_ok {
                        action = nt_user_callback::CompletedCallbackAction::RestartUnchanged;
                    }
                }
                win32k_glue::CompletedUserCallback::ProviderWaitSuspended { .. }
                | win32k_glue::CompletedUserCallback::LpcWaitSuspended { .. }
                | win32k_glue::CompletedUserCallback::ReceiveSuspended { .. }
                | win32k_glue::CompletedUserCallback::ServiceWaitSuspended { .. } => {
                    let wait = RetainedCallbackWait::suspended(completion, deferred.reply_cap)
                        .expect("a suspended callback completion is a wait");
                    if !effects_ok {
                        // The caller's Ps identity was not published (#729). Admitting the
                        // wait would resume the lane as if it had been, so the wait is never
                        // admitted: this row keeps the lane's resume record and the caller's
                        // Reply for good, like a hung NT thread.
                        print_str(b"[user-callback] deferred wait quarantined: unpublished pi=");
                        print_u64(deferred.pi as u64);
                        print_str(b" tid=");
                        print_u64(deferred.tid);
                        print_str(b"\n");
                        quarantine_deferred_user_callback_return(
                            slot, deferred, Some(wait.transfer.context), Some(wait),
                        );
                        continue;
                    }
                    if !admit_or_quarantine_deferred_callback_wait(nt_handler, slot, deferred, wait) {
                        continue;
                    }
                    retained_reply = true;
                }
            }
        } else {
            effects_ok = false;
        }
        if !effects_ok {
            print_str(b"[user-callback] deferred NtCallbackReturn drain completed with failed side effect pi=");
            print_u64(deferred.pi as u64);
            print_str(b" badge=");
            print_u64(deferred.badge);
            print_str(b" tid=");
            print_u64(deferred.tid);
            print_str(b"\n");
        } else if outer_dispatch_completed {
            if let Some(paging) = current.as_ref() {
                pfilled[paging.pi] = *paging.filled_pages;
            }
        }
        if retained_reply {
            retire_deferred_user_callback_return(slot);
            continue;
        }
        let Some(context) = staged_context else {
            quarantine_deferred_user_callback_return(slot, deferred, staged_context, None);
            continue;
        };
        if action == nt_user_callback::CompletedCallbackAction::RestartWithZero
            && !win32k_glue::complete_staged_user_callback_context(context, 0)
        {
            quarantine_deferred_user_callback_return(slot, deferred, staged_context, None);
            continue;
        }
        if action == nt_user_callback::CompletedCallbackAction::Quarantine {
            quarantine_deferred_user_callback_return(slot, deferred, staged_context, None);
            continue;
        }
        if let Some((dispatch_id, exact, returned, result)) = completed_arg_terminal {
            if let Err(error) = crate::win32k_arg_capture::complete_dispatch(
                dispatch_id, exact, returned, result, true,
            ) {
                print_str(b"[win32k-arg-capture] retained callback terminal dispatch/error=");
                print_u64(dispatch_id);
                print_str(b"/");
                print_u64(error as u64);
                print_str(b"\n");
                quarantine_deferred_user_callback_return(slot, deferred, staged_context, None);
                continue;
            }
        }
        if !win32k_glue::restart_staged_user_callback_context(context, deferred.reply_cap) {
            quarantine_deferred_user_callback_return(slot, deferred, staged_context, None);
            continue;
        }
        retire_deferred_user_callback_return(slot);
        {
            release_reply_pool_cap(deferred.reply_cap);
            let n = USER_CALLBACK_DEFERRED_RETURNS_WOKEN.fetch_add(1, Ordering::Relaxed);
            if n < 32 {
                let (active_depth, continuation_depth) = win32k_glue::user_callback_stack_depths();
                print_str(b"[user-callback] drained deferred NtCallbackReturn #");
                print_u64(n + 1);
                print_str(b" pi=");
                print_u64(deferred.pi as u64);
                print_str(b" badge=");
                print_u64(deferred.badge);
                print_str(b" tid=");
                print_u64(deferred.tid);
                print_str(b" depth=");
                print_u64(active_depth as u64);
                print_str(b"/");
                print_u64(continuation_depth as u64);
                print_str(b"\n");
            }
        }
    }
}

fn win32k_callback_transport_idle() -> bool {
    let (active_depth, continuation_depth) = win32k_glue::user_callback_stack_depths();
    active_depth == 0
        && continuation_depth == 0
        && spawn_hosts::dispatch_depth() == 0
        && spawn_hosts::SUSPENDED_COMPONENT_OUTSTANDING.load(Ordering::Relaxed) == 0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StallDeferralSnapshot {
    UserCallbacks {
        active_depth: u64,
        continuation_depth: u64,
        dispatch_depth: u64,
        suspended: u64,
    },
    HostedIpc {
        pi: usize,
        badge: u64,
        tid: u64,
        head: u64,
        tail: u64,
    },
    ExplorerChrome {
        pi: usize,
        generation: u64,
        owner: u64,
        register_messages: u64,
        begin_paints: u64,
        end_paints: u64,
        direct_draws: u64,
        batch_flushes: u64,
    },
}

fn defer_quiesce_for_active_user_callbacks(site: &[u8]) -> bool {
    if win32k_callback_transport_idle() {
        return false;
    }
    let n = USER_CALLBACK_QUIESCE_DEFER_TRACE.fetch_add(1, Ordering::Relaxed);
    if n < 16 {
        let (active_depth, continuation_depth) = win32k_glue::user_callback_stack_depths();
        print_str(b"[quiesce] deferring ");
        print_str(site);
        print_str(b": win32k callbacks active-depth=");
        print_u64(active_depth as u64);
        print_str(b" continuation-depth=");
        print_u64(continuation_depth as u64);
        print_str(b" dispatch-depth=");
        print_u64(spawn_hosts::dispatch_depth());
        print_str(b" suspended-outstanding=");
        print_u64(spawn_hosts::SUSPENDED_COMPONENT_OUTSTANDING.load(Ordering::Relaxed));
        print_str(b"\n");
    }
    true
}

fn defer_quiesce_for_root_continuations(site: &[u8]) -> bool {
    // Process wait badges say nothing about a parked root turn. Its exact owner is
    // retained until the AddDevice or queued callback turn settles, and the root's
    // receive still has a wake source while either published fence is raised (#798).
    let turns = parked_turn_snapshot();
    if turns.add_device_exclusive || turns.queued_callback_exclusive {
        return true;
    }
    if pending_owned_file_work_outstanding() {
        if OWNED_FILE_QUIESCE_DEFER_TRACE.fetch_add(1, Ordering::Relaxed) < 8 {
            print_str(b"[quiesce] deferring ");
            print_str(site);
            print_str(b": committed owned File work needs root redrive\n");
        }
        return true;
    }
    if unsafe { crate::exec_handler::initial_thread_creation::retained_initial_reply_pending() } {
        if INITIAL_REPLY_QUIESCE_DEFER_TRACE.fetch_add(1, Ordering::Relaxed) < 8 {
            print_str(b"[quiesce] deferring ");
            print_str(site);
            print_str(b": retained initial creation Reply\n");
        }
        return true;
    }
    // A keyed rendezvous can retain its Reply or object-release tail even without a
    // reconciliation deadline. Every terminal gate must keep that exact owner alive.
    if keyed_wait_reconciliation_outstanding() {
        return true;
    }
    // A retained fold may be awaiting its capacity fence or a no-effect native
    // header retry. Both keep the root receive loop alive for the next wake.
    if crate::writable_fs::system_wal_fold_retry_pending() {
        return true;
    }
    defer_quiesce_for_active_user_callbacks(site)
}

static OWNED_FILE_QUIESCE_DEFER_TRACE: AtomicU64 = AtomicU64::new(0);

fn pending_owned_file_work_outstanding() -> bool {
    // The root alone owns this table during the terminal gate. A reserved slot is
    // not work; the table predicate observes only committed owned File rows.
    unsafe { (&*core::ptr::addr_of!(PENDING_FILE_IO)).has_root_owned_delivery_work() }
}

unsafe fn pending_hosted_fault_endpoint_sender(
    nt_handler: &ExecNtHandler,
) -> Option<(usize, HostedThreadQuiesceRecord, u64, u64)> {
    const OWNER_THREAD_BADGE_SNAPSHOT: usize = 64;
    const EP_STATE_SEND: u64 = 1;

    for pi in 0..MAX_PI {
        if !hosted_process_pi_can_run(nt_handler, pi) {
            continue;
        }
        let mut threads = [HostedThreadQuiesceRecord::empty(); OWNER_THREAD_BADGE_SNAPSHOT];
        let (count, _) = nt_handler.hosted_thread_quiesce_records_for_pi(pi, &mut threads);
        for thread in threads[..count].iter().copied() {
            if matches!(
                thread.state,
                Some(nt_process::ThreadState::Initialized)
                    | Some(nt_process::ThreadState::Suspended)
                    | Some(nt_process::ThreadState::Terminated)
            ) {
                continue;
            }
            let Some(tcb) = nt_handler.hosted_thread_tcb_for_badge(thread.badge) else {
                continue;
            };
            let mut state = [0u64; win32k_glue::TCB_DEBUG_STATE_WORDS];
            win32k_glue::tcb_read_debug_state(tcb, 0, &mut state);
            if state[win32k_glue::TCB_DBG_FAULT_EP_STATE] == EP_STATE_SEND
                && state[win32k_glue::TCB_DBG_FAULT_EP_HEAD] != win32k_glue::TCB_DEBUG_NONE
            {
                return Some((
                    pi,
                    thread,
                    state[win32k_glue::TCB_DBG_FAULT_EP_HEAD],
                    state[win32k_glue::TCB_DBG_FAULT_EP_TAIL],
                ));
            }
        }
    }
    None
}

unsafe fn defer_quiesce_for_pending_hosted_ipc(nt_handler: &ExecNtHandler, site: &[u8]) -> bool {
    let Some((pi, thread, head, tail)) = pending_hosted_fault_endpoint_sender(nt_handler) else {
        return false;
    };
    let n = HOSTED_IPC_QUIESCE_DEFER_TRACE.fetch_add(1, Ordering::Relaxed);
    if n < 16 {
        print_str(b"[quiesce] deferring ");
        print_str(site);
        print_str(b": hosted fault endpoint has queued sender pi=");
        print_u64(pi as u64);
        print_str(b" badge=");
        print_u64(thread.badge);
        print_str(b" tid=");
        print_u64(thread.tid);
        print_str(b" head=");
        print_u64(head);
        print_str(b" tail=");
        print_u64(tail);
        print_str(b"\n");
    }
    true
}

unsafe fn progress_stall_deferral_snapshot(
    nt_handler: &ExecNtHandler,
    crash_parked: u64,
    wait_parked: u64,
) -> Option<StallDeferralSnapshot> {
    if !win32k_callback_transport_idle() {
        let (active_depth, continuation_depth) = win32k_glue::user_callback_stack_depths();
        return Some(StallDeferralSnapshot::UserCallbacks {
            active_depth: active_depth as u64,
            continuation_depth: continuation_depth as u64,
            dispatch_depth: spawn_hosts::dispatch_depth(),
            suspended: spawn_hosts::SUSPENDED_COMPONENT_OUTSTANDING.load(Ordering::Relaxed),
        });
    }
    if let Some((pi, thread, head, tail)) = pending_hosted_fault_endpoint_sender(nt_handler) {
        return Some(StallDeferralSnapshot::HostedIpc {
            pi,
            badge: thread.badge,
            tid: thread.tid,
            head,
            tail,
        });
    }
    if interactive_shell_chrome_frontier_pending(nt_handler, crash_parked, wait_parked) {
        let pi = live_hosted_pi_for_execution_role(
            nt_handler,
            nt_exe_image::HostedProcessRole::InteractiveShell,
        )?;
        return Some(StallDeferralSnapshot::ExplorerChrome {
            pi,
            generation: nt_handler.hosted_process_generation(pi).unwrap_or(0),
            owner: nt_handler.hosted_process_top_badge(pi).unwrap_or(u64::MAX),
            register_messages: EXPLORER_REGISTER_WINDOW_MESSAGE_CAPTURES.load(Ordering::Relaxed),
            begin_paints: EXPLORER_BEGIN_PAINTS.load(Ordering::Relaxed),
            end_paints: EXPLORER_END_PAINTS.load(Ordering::Relaxed),
            direct_draws: EXPLORER_DIRECT_GDI_DRAW_RETURNS.load(Ordering::Relaxed),
            batch_flushes: EXPLORER_GDI_BATCH_FLUSHES.load(Ordering::Relaxed),
        });
    }
    None
}

unsafe fn trace_progress_stall_deferral(
    snapshot: StallDeferralSnapshot,
    nt_handler: &ExecNtHandler,
    crash_parked: u64,
    wait_parked: u64,
) {
    match snapshot {
        StallDeferralSnapshot::UserCallbacks { .. } => {
            let _ = defer_quiesce_for_active_user_callbacks(b"progress-stall");
        }
        StallDeferralSnapshot::HostedIpc { .. } => {
            let _ = defer_quiesce_for_pending_hosted_ipc(nt_handler, b"progress-stall");
        }
        StallDeferralSnapshot::ExplorerChrome { .. } => {
            let _ =
                defer_quiesce_for_interactive_shell_chrome(nt_handler, crash_parked, wait_parked);
        }
    }
}

fn align_up_u64(value: u64, align: u64) -> Option<u64> {
    value.checked_add(align - 1).map(|v| v & !(align - 1))
}

fn win32k_client_label<'a>(nt_handler: &'a ExecNtHandler, pi: usize) -> &'a [u8] {
    nt_handler.hosted_process_leaf(pi).unwrap_or(b"client")
}

fn record_hosted_client_gdi_mapping(
    nt_handler: &mut ExecNtHandler, pi: usize, gdi_va: u64,
    caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
) {
    let Some(caller) = caller else {
        return;
    };
    let role = live_gui_caller_role(nt_handler, Some(caller), pi).or_else(|| unsafe {
        crate::exec_handler::initial_thread_creation::process_create_provider_role(
            nt_handler, caller,
        )
    });
    let Some(role) = role else { return; };
    nt_handler.observe_desktop_gui_for(caller, DesktopGuiFact::GdiMapped, 1);
    let Some(image) = nt_handler.hosted_process_image(pi) else {
        return;
    };
    let first = match role {
        nt_exe_image::HostedProcessRole::InteractiveLogon => {
            WINLOGON_GDI_MAPPED.swap(1, Ordering::Relaxed) == 0
        }
        nt_exe_image::HostedProcessRole::InteractiveShellBootstrap => {
            USERINIT_GDI_MAPPED.swap(1, Ordering::Relaxed) == 0
        }
        nt_exe_image::HostedProcessRole::InteractiveShell => {
            EXPLORER_GDI_MAPPED.swap(1, Ordering::Relaxed) == 0
        }
        _ => false,
    };
    if first {
        print_str(b"[client-gdi] ");
        print_str(image.leaf);
        print_str(b" handle table alias @0x");
        print_hex((gdi_va >> 32) as u32);
        print_hex(gdi_va as u32);
        print_str(b" with live user attributes (PEB->GdiSharedHandleTable seeded pre-loader)\n");
    }
}

fn ntgdi_bitmap_format_rgb(bits: u32) -> u32 {
    if bits <= 1 {
        1
    } else if bits <= 4 {
        2
    } else if bits <= 8 {
        3
    } else if bits <= 16 {
        4
    } else if bits <= 24 {
        5
    } else if bits <= 32 {
        6
    } else {
        0
    }
}

fn ntgdi_bits_per_format(format: u32) -> Option<u64> {
    match format {
        1 => Some(1),
        2 => Some(4),
        3 => Some(8),
        4 => Some(16),
        5 => Some(24),
        6 => Some(32),
        _ => None,
    }
}

fn ntgdi_create_bitmap_bits_size(
    width: u64,
    height: u64,
    planes: u64,
    bits_pixel: u64,
) -> Option<usize> {
    let width = (width as u32) as i32;
    let height = (height as u32) as i32;
    let planes = planes as u32;
    let bits_pixel = bits_pixel as u32;
    let c_bits = planes.checked_mul(bits_pixel)?;
    let format = ntgdi_bitmap_format_rgb(c_bits);
    let real_bpp = ntgdi_bits_per_format(format)?;
    if width <= 0 || width >= 0x0800_0000 || height <= 0 || bits_pixel > 32 || planes > 32 {
        return None;
    }
    let row_bits = (width as u64).checked_mul(real_bpp)?;
    let row_bytes = row_bits.checked_add(15).map(|bits| (bits & !15) >> 3)?;
    let size = row_bytes.checked_mul(height as u64)?;
    if size >= 0x1_0000_0000 || size > usize::MAX as u64 {
        return None;
    }
    Some(size as usize)
}

fn sec_image_forward_policy() -> SecImageForwardPolicy {
    let slots_cap =
        ROOT_CSPACE_END.load(Ordering::Relaxed) - ROOT_CSPACE_START.load(Ordering::Relaxed);
    let slots_used = NEXT_SLOT.load(Ordering::Relaxed) - ROOT_CSPACE_START.load(Ordering::Relaxed);
    let slot_free = root_slot_available_count();
    let slot_soft = slots_cap != 0 && slot_free <= SEC_IMAGE_PREFETCH_SOFT_SLOT_HEADROOM;
    let slot_pressure = slots_cap != 0 && slot_free <= SEC_IMAGE_PREFETCH_LOW_SLOT_HEADROOM;
    let slot_critical = slots_cap != 0 && slot_free <= SEC_IMAGE_PREFETCH_CRITICAL_SLOT_HEADROOM;
    let frame_registry = client_frame_registry_stats();
    let untyped_total = UT_TOTAL_BYTES.load(Ordering::Relaxed);
    let untyped_free = crate::low_memory::available_bytes();
    let untyped_soft = untyped_total != 0
        && untyped_free
            <= MIN_BOOT_UNTYPED_HEADROOM_BYTES + SEC_IMAGE_PREFETCH_SOFT_UNTYPED_MARGIN_BYTES;
    let untyped_low = untyped_total != 0
        && untyped_free
            <= MIN_BOOT_UNTYPED_HEADROOM_BYTES + SEC_IMAGE_PREFETCH_LOW_UNTYPED_MARGIN_BYTES;
    let untyped_critical = untyped_total != 0
        && untyped_free
            <= MIN_BOOT_UNTYPED_HEADROOM_BYTES + SEC_IMAGE_PREFETCH_CRITICAL_UNTYPED_MARGIN_BYTES;
    let batch_pages = if slot_pressure || untyped_low {
        SEC_IMAGE_PREFETCH_LOW_PAGES
    } else if slot_soft || untyped_soft {
        SEC_IMAGE_PREFETCH_SOFT_PAGES
    } else {
        SEC_IMAGE_PREFETCH_STEADY_PAGES
    };
    let private_neighbours = batch_pages == SEC_IMAGE_PREFETCH_STEADY_PAGES;
    if batch_pages != SEC_IMAGE_PREFETCH_STEADY_PAGES {
        if SEC_IMAGE_PREFETCH_THROTTLE_LOGGED.swap(1, Ordering::Relaxed) == 0 {
            print_str(b"[sec-image] forward prefetch throttled under pool pressure: cslots=");
            print_u64(slots_used);
            print_str(b"/");
            print_u64(slots_cap);
            print_str(b" slot-free=");
            print_u64(slot_free);
            print_str(b" frame-reg=");
            print_u64(frame_registry.records as u64);
            print_str(b"/");
            print_u64(frame_registry.capacity as u64);
            print_str(b" ut-free=");
            print_u64(untyped_free >> 10);
            print_str(b"KiB");
            print_str(b" critical=");
            print_u64((slot_critical || untyped_critical) as u64);
            print_str(b" batch=");
            print_u64(batch_pages);
            print_str(b" private-neighbours=");
            print_u64(private_neighbours as u64);
            print_str(b"\n");
        }
    }
    SecImageForwardPolicy {
        pages: batch_pages,
        private_neighbours,
    }
}

fn sec_image_clean_writecopy_shareable(
    pe: &nt_pe_loader::PeFile,
    rva: u32,
    image_base: u64,
) -> bool {
    match pe.loader_writable_page_state_at_base(rva, image_base) {
        Ok(nt_pe_loader::LoaderWritablePageState::Clean) => {
            SEC_IMAGE_CLEAN_WRITECOPY_SHARED.fetch_add(1, Ordering::Relaxed);
            true
        }
        Ok(nt_pe_loader::LoaderWritablePageState::Iat) => {
            SEC_IMAGE_WRITECOPY_PRIVATE_LOADER_STATE.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PRIVATE_IAT.fetch_add(1, Ordering::Relaxed);
            false
        }
        Ok(nt_pe_loader::LoaderWritablePageState::Relocation) => {
            SEC_IMAGE_WRITECOPY_PRIVATE_LOADER_STATE.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PRIVATE_RELOC.fetch_add(1, Ordering::Relaxed);
            false
        }
        Ok(nt_pe_loader::LoaderWritablePageState::SecurityCookie) => {
            SEC_IMAGE_WRITECOPY_PRIVATE_LOADER_STATE.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PRIVATE_COOKIE.fetch_add(1, Ordering::Relaxed);
            false
        }
        Ok(nt_pe_loader::LoaderWritablePageState::TlsIndex) => {
            SEC_IMAGE_WRITECOPY_PRIVATE_LOADER_STATE.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PRIVATE_TLS.fetch_add(1, Ordering::Relaxed);
            false
        }
        Err(nt_pe_loader::LoaderWritablePageError::Import(_)) => {
            SEC_IMAGE_WRITECOPY_PREDICATE_ERRORS.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PREDICATE_IMPORT_ERRORS.fetch_add(1, Ordering::Relaxed);
            false
        }
        Err(nt_pe_loader::LoaderWritablePageError::Relocation(_)) => {
            SEC_IMAGE_WRITECOPY_PREDICATE_ERRORS.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PREDICATE_RELOC_ERRORS.fetch_add(1, Ordering::Relaxed);
            false
        }
        Err(nt_pe_loader::LoaderWritablePageError::LoadConfig(_)) => {
            SEC_IMAGE_WRITECOPY_PREDICATE_ERRORS.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PREDICATE_LOAD_CONFIG_ERRORS.fetch_add(1, Ordering::Relaxed);
            false
        }
        Err(nt_pe_loader::LoaderWritablePageError::Tls(_)) => {
            SEC_IMAGE_WRITECOPY_PREDICATE_ERRORS.fetch_add(1, Ordering::Relaxed);
            SEC_IMAGE_WRITECOPY_PREDICATE_TLS_ERRORS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

fn hosted_thread_tcb_or_zero(nt_handler: &ExecNtHandler, tid: u64) -> u64 {
    nt_handler.hosted_thread_tcb(tid).unwrap_or(0)
}

#[inline(never)]
unsafe fn reset_service_exe_images_work(
) -> &'static mut nt_exe_image::ImageTable<HOSTED_PROCESS_IMAGE_CAP> {
    let slot = core::ptr::addr_of_mut!(SERVICE_EXE_IMAGES_WORK);
    core::ptr::write(slot, nt_exe_image::ImageTable::new());
    &mut *slot
}

#[inline(never)]
unsafe fn reset_service_exe_image_catalog_work(
) -> &'static mut nt_exe_image::OwnedHostedImageCatalog<HOSTED_PROCESS_IMAGE_CAP> {
    let catalog = &mut *core::ptr::addr_of_mut!(SERVICE_EXE_IMAGE_CATALOG_WORK);
    catalog.clear();
    catalog
}

#[inline(never)]
unsafe fn reset_service_hosted_loaded_images_work() -> &'static mut HostedLoadedImageTable {
    let table = &mut *core::ptr::addr_of_mut!(SERVICE_HOSTED_LOADED_IMAGES_WORK);
    if !table.reset(MAX_PI) {
        panic!("hosted loaded image table allocation failed");
    }
    table
}

#[inline(never)]
unsafe fn reset_service_generic_sections_work() -> *mut GenericSectionTable {
    if SERVICE_GENERIC_SECTIONS_INITIALIZED.load(Ordering::Acquire) {
        // DriverEntry already populated this very table with canonical kernel Sections.
        // Preserve their identities and frames through the Ps/service handoff.
        return core::ptr::addr_of_mut!(SERVICE_GENERIC_SECTIONS_WORK);
    }
    SERVICE_GENERIC_SECTIONS_INITIALIZED.store(false, Ordering::Release);
    let slot = core::ptr::addr_of_mut!(SERVICE_GENERIC_SECTIONS_WORK);
    if !(*slot).reset() {
        panic!("generic section table allocation failed");
    }
    SERVICE_GENERIC_SECTIONS_INITIALIZED.store(true, Ordering::Release);
    slot
}

pub(crate) unsafe fn initialize_bootstrap_generic_sections_work() {
    let _durable = allocator::enter_durable();
    assert!(!SERVICE_GENERIC_SECTIONS_INITIALIZED.load(Ordering::Acquire));
    let _ = reset_service_generic_sections_work();
    BOOTSTRAP_SECTION_OWNER_ACTIVE.store(true, Ordering::Release);
}

/// DriverEntry's authenticated kernel Section lane uses the same table later adopted by the
/// service loop, but has no ExecNtHandler or process paging context.
pub(crate) fn bootstrap_section_table() -> Result<*mut GenericSectionTable, u32> {
    if !BOOTSTRAP_SECTION_OWNER_ACTIVE.load(Ordering::Acquire)
        || SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) != 0
        || !SERVICE_GENERIC_SECTIONS_INITIALIZED.load(Ordering::Acquire)
    { return Err(0xc000_00a3); }
    Ok(core::ptr::addr_of_mut!(SERVICE_GENERIC_SECTIONS_WORK))
}

/// The initialized canonical Section table is owned by the registered service handler even
/// while DriverEntry runs outside a per-process loop context. A stale handler or an unrelated
/// loop context cannot borrow it.
pub(crate) unsafe fn registered_section_table_for_handler(
    handler: *const ExecNtHandler,
) -> Result<*mut GenericSectionTable, u32> {
    let live = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire);
    if handler.is_null() || live == 0 || live != handler as u64
        || !SERVICE_GENERIC_SECTIONS_INITIALIZED.load(Ordering::Acquire)
    { return Err(0xc000_00a3); }
    let table = core::ptr::addr_of_mut!(SERVICE_GENERIC_SECTIONS_WORK);
    if (*handler).loop_ctx.is_some_and(|ctx| ctx.generic_sections != table) {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    Ok(table)
}

pub(crate) fn service_generic_section_stats() -> GenericSectionTableStats {
    unsafe { (&*core::ptr::addr_of!(SERVICE_GENERIC_SECTIONS_WORK)).stats() }
}

pub(crate) fn service_hosted_loaded_images_stats() -> (usize, usize, usize, usize, u64) {
    unsafe { (&*core::ptr::addr_of!(SERVICE_HOSTED_LOADED_IMAGES_WORK)).store_stats() }
}

#[inline(never)]
unsafe fn reset_service_procs_work(slots: usize) -> Option<&'static mut [ProcExec]> {
    let procs = &mut *core::ptr::addr_of_mut!(SERVICE_PROCS_WORK);
    procs.clear();
    if procs.try_reserve(slots).is_err() {
        SERVICE_PROCS_ALLOCATION_FAILURES.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    while procs.len() < slots {
        procs.push(ProcExec::empty());
    }
    Some(procs.as_mut_slice())
}

pub(crate) fn service_procs_work_stats() -> (usize, usize, u64) {
    unsafe {
        let procs = &*core::ptr::addr_of!(SERVICE_PROCS_WORK);
        (
            procs.len(),
            procs.capacity(),
            SERVICE_PROCS_ALLOCATION_FAILURES.load(Ordering::Relaxed),
        )
    }
}

#[inline(never)]
unsafe fn reset_service_dll_pe_store_work() -> &'static mut DllPeStore {
    let store = &mut *core::ptr::addr_of_mut!(SERVICE_DLL_PE_STORE_WORK);
    store.reset();
    store
}

pub(crate) fn service_dll_pe_store_stats() -> DllPeStoreStats {
    unsafe { (&*core::ptr::addr_of!(SERVICE_DLL_PE_STORE_WORK)).stats() }
}

/// Complete service-loop durability work before replying or receiving the next caller.
///
/// This boundary also progresses retained wait effects on timer-only activity, when no new user
/// syscall can arrive to drive a failed context write or capability retirement.
fn finalize_service_loop_state(nt_handler: &mut ExecNtHandler) -> u32 {
    let started = crate::disk_census_ticks();
    let status = finalize_service_loop_work(nt_handler);
    let finalized = crate::disk_census_ticks();
    // Include readiness created by any late post-action, on success and failure paths alike.
    unsafe { component_resume::reconcile(nt_handler) };
    if unsafe { driver_launch::hosted_scsi_receive_boundary_probe_due() } {
        let _message = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
        unsafe { driver_launch::trace_hosted_scsi_receive_boundary() };
    }
    unsafe { rearm_requested_mounted_native_timer(nt_handler) };
    crate::hot_service_latency_census::finalized(
        finalized.wrapping_sub(started), crate::disk_census_ticks().wrapping_sub(finalized));
    status
}

fn report_service_finalize_failure(stage: &[u8], status: u32) -> u32 {
    print_str(b"[service-finalize] stage=");
    print_str(stage);
    print_str(b" status=0x");
    print_hex(status);
    print_str(b"\n");
    status
}

const SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS: u64 = 5 * 10_000_000;
static SYSTEM_WAL_FIRST_DIRTY_100NS: AtomicU64 = AtomicU64::new(0);
static SYSTEM_WAL_USED_SECTORS: AtomicU64 = AtomicU64::new(0);
static SYSTEM_WAL_CAPACITY_SECTORS: AtomicU64 = AtomicU64::new(0);
// A timer scan records demand without entering CM or native snapshot I/O while its delivery
// gate and dispatcher borrows are live. The next safe service boundary owns the attempt.
static SYSTEM_WAL_FOLD_DUE: AtomicBool = AtomicBool::new(false);
// DUE keeps the retry deadline armed; READY grants one receive-boundary attempt.
static SYSTEM_WAL_FOLD_READY: AtomicBool = AtomicBool::new(false);
static SYSTEM_WAL_FOLD_RUNNING: AtomicBool = AtomicBool::new(false);
static SYSTEM_WAL_FOLD_RETRY_100NS: AtomicU64 = AtomicU64::new(0);
// Keep native-route capacity separate so repeated boot/draining deferrals cannot hide the
// eventual handoff. After the first 16 receipts, powers of two cover long bounded runs.
static SYSTEM_WAL_FOLD_PRE_NATIVE_TRACES: AtomicU64 = AtomicU64::new(0);
static SYSTEM_WAL_FOLD_NATIVE_TRACES: AtomicU64 = AtomicU64::new(0);

/// A bounded value-only receipt. The timer and fold owners remain the only scheduling and
/// admission authority; these independently sampled fields are diagnostic, not a new proof.
fn trace_system_wal_fold_boundary(stage: &[u8], status: u32, due_at_entry: bool) {
    if !due_at_entry { return; }
    use crate::volume_lazy_flush::StoragePath;
    let path = unsafe { crate::writable_fs::storage_path() };
    let count = if matches!(path, StoragePath::Native) {
        &SYSTEM_WAL_FOLD_NATIVE_TRACES
    } else {
        &SYSTEM_WAL_FOLD_PRE_NATIVE_TRACES
    };
    let Ok(prior) = count.fetch_update(
        Ordering::AcqRel, Ordering::Acquire,
        |used| (used < 1024).then_some(used + 1),
    ) else { return; };
    let ordinal = prior + 1;
    if ordinal > 16 && !ordinal.is_power_of_two() { return; }
    print_str(b"[system-wal-fold-boundary] stage="); print_str(stage);
    let path_label: &[u8] = match path {
        StoragePath::Unmounted => b"unmounted",
        StoragePath::Blocked => b"blocked",
        StoragePath::Boot => b"boot",
        StoragePath::Draining => b"draining",
        StoragePath::Native => b"native",
    };
    print_str(b" path="); print_str(path_label);
    print_str(b" first-dirty/used/capacity/due/ready/running/cm-idle/legacy/restored-required=");
    for value in [
        SYSTEM_WAL_FIRST_DIRTY_100NS.load(Ordering::Acquire),
        SYSTEM_WAL_USED_SECTORS.load(Ordering::Acquire),
        SYSTEM_WAL_CAPACITY_SECTORS.load(Ordering::Acquire),
        u64::from(SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire)),
        u64::from(SYSTEM_WAL_FOLD_READY.load(Ordering::Acquire)),
        u64::from(SYSTEM_WAL_FOLD_RUNNING.load(Ordering::Acquire)),
        u64::from(crate::config_manager_channel_idle()),
        u64::from(crate::writable_fs::legacy_snapshot_writes_allowed()),
        u64::from(crate::writable_fs::system_wal_fold_required_for_diagnostics()),
    ] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b" status=0x"); print_hex(status); print_str(b"\n");
}

fn retire_system_wal_fold_demand() {
    SYSTEM_WAL_FOLD_READY.store(false, Ordering::Release);
    SYSTEM_WAL_FOLD_DUE.store(false, Ordering::Release);
    SYSTEM_WAL_FOLD_RETRY_100NS.store(0, Ordering::Release);
}

/// Called only after the exact WAL continuation and both anchored snapshot headers are
/// installed. All durable volume WAL users share this publication boundary.
pub(crate) fn note_durable_system_wal_mutation(used_sectors: u64, capacity_sectors: u64) {
    let now = monotonic_time_100ns().max(1);
    let _ = SYSTEM_WAL_FIRST_DIRTY_100NS.compare_exchange(
        0, now, Ordering::AcqRel, Ordering::Acquire,
    );
    SYSTEM_WAL_USED_SECTORS.store(used_sectors, Ordering::Release);
    SYSTEM_WAL_CAPACITY_SECTORS.store(capacity_sectors, Ordering::Release);
    let first_dirty = SYSTEM_WAL_FIRST_DIRTY_100NS.load(Ordering::Acquire);
    if crate::wal_fold_cadence::background_fold_due(
        first_dirty, now, used_sectors, capacity_sectors,
    ) {
        if !SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire) {
            SYSTEM_WAL_FOLD_RETRY_100NS.store(
                now.saturating_add(SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS), Ordering::Release,
            );
            if SYSTEM_WAL_FOLD_DUE.compare_exchange(
                false, true, Ordering::AcqRel, Ordering::Acquire,
            ).is_ok() {
                SYSTEM_WAL_FOLD_READY.store(true, Ordering::Release);
            }
        }
    }
    unsafe { rearm_registered_active_delay_timer() };
}

/// A retained CM preparation needs the existing fold timer even when an explicit
/// fold, rather than the background cadence, first reached capacity admission.
pub(crate) fn note_system_wal_fold_retry(retry_after_100ns: u64) {
    SYSTEM_WAL_FOLD_RETRY_100NS.store(retry_after_100ns, Ordering::Release);
    SYSTEM_WAL_FOLD_READY.store(false, Ordering::Release);
    SYSTEM_WAL_FOLD_DUE.store(true, Ordering::Release);
    unsafe { rearm_registered_active_delay_timer() };
}

pub(crate) fn note_system_wal_fold_complete() {
    SYSTEM_WAL_FIRST_DIRTY_100NS.store(0, Ordering::Release);
    SYSTEM_WAL_USED_SECTORS.store(0, Ordering::Release);
    SYSTEM_WAL_CAPACITY_SECTORS.store(0, Ordering::Release);
    // An explicit or asynchronously completed fold bypasses maybe_fold_system_wal's success
    // branch. Its exact paired snapshot and CM ACK retire the pending timer demand as well.
    retire_system_wal_fold_demand();
}

pub(crate) fn system_wal_fold_next_deadline() -> Option<u64> {
    if SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire) {
        return Some(SYSTEM_WAL_FOLD_RETRY_100NS.load(Ordering::Acquire));
    }
    if !unsafe { crate::writable_fs::writable_fs_mounted() }
        || crate::writable_fs::legacy_snapshot_writes_allowed()
    {
        return None;
    }
    crate::wal_fold_cadence::next_background_fold_deadline(
        match SYSTEM_WAL_FIRST_DIRTY_100NS.load(Ordering::Acquire) {
            0 => None,
            at => Some(at),
        },
    )
}

/// Read-only receive-boundary diagnostic. Fields are sampled independently; the
/// timer selector remains the sole authority for choosing a wake deadline.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SystemWalFoldObservation {
    pub(crate) next_deadline: Option<u64>,
    pub(crate) due: bool,
    pub(crate) ready: bool,
    pub(crate) running: bool,
    pub(crate) retry_100ns: u64,
    pub(crate) first_dirty_100ns: u64,
}

pub(crate) fn system_wal_fold_observation() -> SystemWalFoldObservation {
    SystemWalFoldObservation {
        next_deadline: system_wal_fold_next_deadline(),
        due: SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire),
        ready: SYSTEM_WAL_FOLD_READY.load(Ordering::Acquire),
        running: SYSTEM_WAL_FOLD_RUNNING.load(Ordering::Acquire),
        retry_100ns: SYSTEM_WAL_FOLD_RETRY_100NS.load(Ordering::Acquire),
        first_dirty_100ns: SYSTEM_WAL_FIRST_DIRTY_100NS.load(Ordering::Acquire),
    }
}

pub(crate) fn record_due_system_wal_fold(now_100ns: u64) -> u64 {
    if !system_wal_fold_next_deadline().is_some_and(|deadline| deadline <= now_100ns) {
        return 0;
    }
    // If CM is still busy, keep a fixed future retry rather than minimum-arming the same
    // overdue shot. The WAL remains durable; this is only the background image fold.
    SYSTEM_WAL_FOLD_RETRY_100NS.store(
        now_100ns.saturating_add(SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS), Ordering::Release,
    );
    SYSTEM_WAL_FOLD_DUE.store(true, Ordering::Release);
    SYSTEM_WAL_FOLD_READY.store(true, Ordering::Release);
    1
}

pub(crate) fn system_wal_fold_work_pending() -> bool {
    SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire)
        && SYSTEM_WAL_FOLD_READY.load(Ordering::Acquire)
        && !SYSTEM_WAL_FOLD_RUNNING.load(Ordering::Acquire)
        && crate::config_manager_channel_idle()
}

/// Enter the same physical fold contract as the outer finalizer, but only after the nested
/// receiver has parked its exact parent. A busy native fold retains its owner and async work.
pub(crate) fn service_due_system_wal_fold() -> Result<bool, u32> {
    if !system_wal_fold_work_pending() {
        return Ok(false);
    }
    if SYSTEM_WAL_FOLD_RUNNING.swap(true, Ordering::AcqRel) {
        return Ok(false);
    }
    SYSTEM_WAL_FOLD_READY.store(false, Ordering::Release);
    let result = maybe_fold_system_wal();
    SYSTEM_WAL_FOLD_RUNNING.store(false, Ordering::Release);
    result?;
    Ok(!SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire))
}

/// Coalesce CM-owned SYSTEM mutations independently of ordinary file snapshot dirtiness.
/// A busy CM or reserve owner defers this background attempt; a physical uncertainty blocks
/// the mounted volume and must reach the service loop as a durability refusal.
fn maybe_fold_system_wal() -> Result<(), u32> {
    let trace_due = SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire);
    let now = if let Some(deadline) = crate::writable_fs::pre_capacity_fold_retry_deadline() {
        // A captured CM token owns its retry even if dirty/cadence observations
        // no longer describe the original WAL epoch. Ordinary finalization may
        // reach this path before the timer; do not slide the retained deadline.
        let now = monotonic_time_100ns();
        if now < deadline
            || !crate::config_manager_channel_idle()
            || crate::writable_fs::volume_owner::owns_volume()
        {
            return Ok(());
        }
        now
    } else {
        if !unsafe { crate::writable_fs::writable_fs_mounted() }
            || crate::writable_fs::legacy_snapshot_writes_allowed()
        {
            trace_system_wal_fold_boundary(b"unmounted-or-legacy", 0, trace_due);
            retire_system_wal_fold_demand();
            return Ok(());
        }
        let first_dirty = SYSTEM_WAL_FIRST_DIRTY_100NS.load(Ordering::Acquire);
        if first_dirty == 0 {
            // No epoch exists to fold. Retire stale timer demand without publishing a fold ACK.
            trace_system_wal_fold_boundary(b"no-dirty-epoch", 0, trace_due);
            retire_system_wal_fold_demand();
            return Ok(());
        }
        let Some(now) = crate::wal_fold_cadence::background_fold_due_time_if_owned(
            Some(first_dirty),
            SYSTEM_WAL_USED_SECTORS.load(Ordering::Acquire),
            SYSTEM_WAL_CAPACITY_SECTORS.load(Ordering::Acquire),
            monotonic_time_100ns,
        ) else {
            trace_system_wal_fold_boundary(b"cadence-wait", 0, trace_due);
            return Ok(());
        };
        now
    };
    let _transient = allocator::enter_transient();
    let _alloc_ctx = allocator::enter_context(allocator::ALLOC_CTX_WRITABLE_SNAPSHOT);
    let result = unsafe { crate::writable_fs::fold_system_wal_if_dirty(b"cadence") };
    let stage: &[u8] = match result {
        Ok(true) => b"fold-complete",
        Ok(false) => b"fold-clean",
        Err(_) => b"fold-refused",
    };
    trace_system_wal_fold_boundary(stage, result.err().unwrap_or(0), trace_due);
    // The retained capacity owner publishes and rearms its own deadline after
    // the refusal. Do not replace it with an earlier pre-attempt clock or rearm
    // the same deferred work again from this generic boundary.
    if crate::writable_fs::pre_capacity_fold_retry_deadline().is_none() {
        if result.is_ok() {
            SYSTEM_WAL_FOLD_DUE.store(false, Ordering::Release);
            SYSTEM_WAL_FOLD_RETRY_100NS.store(0, Ordering::Release);
        } else if !crate::writable_fs::system_wal_fold_blocked() {
            SYSTEM_WAL_FOLD_RETRY_100NS.store(
                now.saturating_add(SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS), Ordering::Release,
            );
            SYSTEM_WAL_FOLD_DUE.store(true, Ordering::Release);
        }
        unsafe { rearm_registered_active_delay_timer() };
    }
    match result {
        Ok(_) => Ok(()),
        Err(_status) if crate::writable_fs::system_wal_fold_ack_pending() => Ok(()),
        Err(_status) if !crate::writable_fs::system_wal_fold_blocked() => Ok(()),
        Err(status) => Err(status),
    }
}

fn finalize_service_loop_work(nt_handler: &mut ExecNtHandler) -> u32 {
    let trace_due = SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire);
    trace_system_wal_fold_boundary(b"outer-enter", 0, trace_due);
    if let Some(status) = redrive_service_loop_global_work(nt_handler) {
        trace_system_wal_fold_boundary(b"outer-prework-refused", status, trace_due);
        return status;
    }
    let started = crate::disk_census_ticks();
    let status = checkpoint_service_loop_volume(nt_handler);
    trace_system_wal_fold_boundary(b"outer-finished", status, trace_due);
    crate::hot_service_latency_census::checkpointed(crate::disk_census_ticks().wrapping_sub(started));
    status
}

/// Advance retained service owners before attempting a mounted-volume checkpoint.
/// A pending fold ACK, exclusive volume owner, or section-retirement error can defer it.
fn redrive_service_loop_global_work(nt_handler: &mut ExecNtHandler) -> Option<u32> {
    use crate::reply_tail_step_census::{begin, end, Step};
    // A native directory caller owns its original Reply until the exact Object Manager
    // request and local handle publication settle. Redrive before WAL early returns.
    let t = begin();
    {
        let _message = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
        unsafe { crate::native_directory_open_work::redrive(nt_handler) };
        unsafe { crate::native_file_target_open_work::redrive(nt_handler) };
        unsafe { crate::native_directory_effect_work::redrive_effects(nt_handler) };
        unsafe { crate::native_directory_effect_work::redrive_detached(nt_handler) };
    }
    end(Step::DirectoryWork, t, ());
    let t = begin();
    nt_handler.sweep_directory_security_bodies();
    nt_handler.sweep_data_section_security();
    end(Step::SecuritySweeps, t, ());
    let t = begin();
    // A hosted import can consume its last object reference while its primary Call still owns
    // the Reply. The dynamic delete drain waits for that primary's exact ready receipt, then
    // invokes DeleteProcedure on a separate PASSIVE worker.
    unsafe { driver_launch::hosted_driver_dynamic_delete::drain(); }
    // A DPC's final Event dereference on its IRQ lane retires here, at PASSIVE_LEVEL, once the
    // lane acknowledged that exact service.
    unsafe { driver_launch::hosted_driver_event_reference::drain_lane_deletions(); }
    unsafe { driver_launch::hosted_provider_export_lane::drain(); }
    unsafe { spawn_hosts::shared_ingress::owner::runtime::nested::drain_abort(); }
    unsafe { win32k_glue::drain_win32k_startup_restores(); }
    if unsafe { driver_launch::hosted_driver_dynamic_delete::next_deadline() }.is_some() {
        unsafe { rearm_registered_active_delay_timer_with_handler(nt_handler) };
    }
    if unsafe { driver_launch::hosted_provider_export_lane::next_deadline() }.is_some() {
        unsafe { rearm_registered_active_delay_timer_with_handler(nt_handler) };
    }
    if spawn_hosts::shared_ingress::owner::runtime::nested::next_abort_deadline().is_some() {
        unsafe { rearm_registered_active_delay_timer_with_handler(nt_handler) };
    }
    if unsafe { win32k_glue::win32k_startup_restore_next_deadline() }.is_some() {
        unsafe { rearm_registered_active_delay_timer_with_handler(nt_handler) };
    }
    if unsafe { kernel_provider_activation::yield_retry::next_deadline() }.is_some() {
        unsafe { rearm_registered_active_delay_timer_with_handler(nt_handler) };
    }
    if unsafe { kernel_provider_activation::resumed_next_deadline() }.is_some() {
        unsafe { rearm_registered_active_delay_timer_with_handler(nt_handler) };
    }
    end(Step::DeferredDrains, t, ());
    // A completed physical fold can be waiting only for its exact CM ACK. It still owns the
    // reserve, so redrive that receipt before any ordinary snapshot tries to acquire it.
    if crate::writable_fs::system_wal_fold_ack_pending() {
        if unsafe { crate::writable_fs::fold_system_wal_if_dirty(b"ack-redrive") }.is_err() {
            // The completed fold is durable, but the CM ACK result is uncertain. Keep its
            // physical reserve and token, and let the next timer wake retry this exact ACK.
            // An ordinary checkpoint cannot acquire the reserve until that proof arrives.
            SYSTEM_WAL_FOLD_RETRY_100NS.store(
                monotonic_time_100ns().saturating_add(SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS),
                Ordering::Release,
            );
            SYSTEM_WAL_FOLD_DUE.store(true, Ordering::Release);
            unsafe { rearm_registered_active_delay_timer() };
            return Some(nt_fs::STATUS_SUCCESS);
        }
    }
    // The journal owns the mounted volume, including all dirty state, until its terminal proof.
    // Leave maintenance flags untouched; an unavailable volume is neither clean nor absent.
    if crate::writable_fs::volume_owner::owns_volume() {
        return Some(nt_fs::STATUS_SUCCESS);
    }
    let t = begin();
    unsafe { kernel_provider_activation::publish_runtime_waits(nt_handler) };
    end(Step::RuntimeWaits, t, ());
    let t = begin();
    unsafe { inline_file_retirement::redrive(nt_handler) };
    unsafe { crate::object_wait_apc::redrive(nt_handler) };
    unsafe { crate::object_wait_reply::redrive(nt_handler) };
    unsafe { crate::pending_file_apc::redrive(nt_handler) };
    unsafe { crate::current_apc::redrive(nt_handler) };
    end(Step::WaitApcRedrive, t, ());
    // Ordinary IRPs no lane admitted wait in their File rows (#427). Their callers' Replies are
    // parked by now, so a freed lane may enter the next one; a queued cancel completes without
    // entry. Its terminal is delivered by the File I/O pass below.
    if !parked_turn_snapshot().queued_callback_exclusive
        && !unsafe { driver_launch::unsettled_queued_callback() }
        && driver_launch::queued_hosted_admission_due()
    {
        let _message = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
        // An admitted IRP's return frees its lane for the next queued one; settle that here,
        // before the root can block, until no queued IRP can move (bounded per pass).
        for _ in 0..64 {
            let candidates = driver_launch::queued_hosted_redrive_candidates();
            let mut progressed = 0;
            for id in candidates {
                // An earlier provider callback can reenter and change a later PI. Read this
                // generation before this candidate's callback, without retaining a PM borrow.
                let generation = if root_service_gap_census::has_active_file_route_gap() {
                    driver_launch::queued_hosted_redrive_origin_pi(id)
                        .and_then(|pi| nt_handler.hosted_process_generation(pi))
                } else { None };
                if driver_launch::redrive_queued_hosted_candidate(id, generation) {
                    progressed += 1;
                }
            }
            if progressed == 0 { break; }
            FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
            if !driver_launch::queued_hosted_admission_due() { break; }
        }
    }
    // An asynchronous caller held while its dispatch was in flight is released by a genuine
    // STATUS_PENDING return (#427).
    if unsafe { file_dispatch_handoff::release_returned_async_callers(nt_handler) } != 0 {
        FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
    }
    if FILE_IO_DELIVERY_RETRY_PENDING.swap(false, Ordering::AcqRel) {
        let t = begin();
        let mut progressed = 0u64;
        // This boundary can follow receive, before the new caller's arguments are captured.
        // Retained cancellation must also converge when a timer delivers its only completion.
        let _message = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
        unsafe {
            progressed += pending_file_io_redrive_all(nt_handler);
            progressed += file_cleanup_redrive_all(nt_handler);
            progressed += driver_launch::pump_hosted_file_lifecycle() as u64;
            progressed += file_irp_drain_redrive_all(nt_handler);
        }
        end(Step::RetryFileRedrive, t, progressed);
    }
    // Object Manager references can reach zero in handle, wait, debug, LPC, or teardown paths. The
    // serialized ownership barrier is the single convergence point for exact-generation final
    // process deletion; individual release sites may still make an eager attempt for low latency.
    let t = begin();
    let _ = nt_handler.drain_hosted_process_deletion_candidates();
    end(Step::ProcessDeletion, t, ());
    let t = begin();
    {
        let _message = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
        unsafe {
            nt_handler.retry_pending_section_view_rollbacks();
            let _ = lpc_connect_completion_drain(nt_handler);
        }
    }
    end(Step::SectionRollbacks, t, ());
    let t = begin();
    nt_handler.drain_native_process_images();
    end(Step::ProcessImages, t, ());
    if let Some(ctx) = nt_handler.loop_ctx {
        let t = begin();
        let retirement = unsafe {
            service_drain_section_retirement_for_handler(&mut *ctx.generic_sections, nt_handler)
        };
        end(Step::SectionRetirement, t, ());
        if let Err(status) = retirement {
            return Some(report_service_finalize_failure(b"section-retirement", status));
        }
    }
    let t = begin();
    unsafe { crate::writable_fs::redrive_file_cleanup_work() };
    // A failed launch whose rollback was refused finishes once its owners release it (#361).
    let _ = unsafe { driver_launch::retire_quarantined_launches() };
    end(Step::FileCleanup, t, ());
    None
}

/// Claim dirty state and publish the mounted-volume checkpoint at the original service boundary.
///
/// A busy checkpoint is not a refusal of this boundary: its commit is still writing, or another
/// owner holds the reserve. The durable requirement stays owed and the next boundary retries.
/// Success here therefore means "no durability refusal", not "the volume is clean".
fn checkpoint_service_loop_volume(nt_handler: &mut ExecNtHandler) -> u32 {
    use crate::volume_checkpoint_deferral::Outcome;
    use crate::volume_lazy_flush::episode_traced;
    let required_at_entry = nt_handler.writable_fs_commit_required;
    let trace_due = SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire);
    owe_lazy_volume_checkpoint(nt_handler);
    // An ordinary snapshot must not capture post-WAL namespace or CM state while preserving
    // the old replay base. The fold owns both snapshot slots and stages CM's SYSTEM image.
    // Required publication bypasses the background cadence only for dirty volume bytes or a
    // retained fold. A newly durable WAL suffix after a clean capture does not require another
    // fold for this checkpoint episode. The checkpoint below still acquires the exact reserve
    // to settle its clean publication, and rechecks the physical manifest before any slot write.
    let fold_status = if nt_handler.writable_fs_commit_required
        && (crate::writable_fs::system_wal_fold_owner_retained()
            || (crate::writable_fs::snapshot_publication_owed()
                && SYSTEM_WAL_FIRST_DIRTY_100NS.load(Ordering::Acquire) != 0))
        && !crate::writable_fs::legacy_snapshot_writes_allowed()
        && unsafe { crate::writable_fs::storage_path() }.serves_checkpoint()
    {
        let _transient = allocator::enter_transient();
        let _alloc_ctx = allocator::enter_context(allocator::ALLOC_CTX_WRITABLE_SNAPSHOT);
        unsafe { crate::writable_fs::fold_system_wal_if_dirty(b"required-checkpoint") }.err()
    } else {
        None
    };
    let checkpoint_status = if let Some(status) = fold_status {
        nt_handler.writable_fs_dirty = true;
        nt_handler.writable_fs_commit_required = true;
        status
    } else {
        match publish_required_dirty_volume(nt_handler, required_at_entry) {
            Ok(status) => status,
            Err(status) => return status,
        }
    };
    // NT's lazy writer leaves a deferred flush dirty for its next scan. A requirement already
    // present at entry, or a mount blocked by an uncertain write, turns refusal into a fault.
    let retry_lazily = |nt_handler: &mut ExecNtHandler, status: u32| {
        use crate::volume_lazy_flush::{classify_failed_checkpoint, FailedCheckpoint};
        let lazy_only = classify_failed_checkpoint(
            required_at_entry,
            crate::writable_fs::system_wal_fold_blocked(),
        ) == FailedCheckpoint::RetryLazily;
        if lazy_only {
            nt_handler.writable_fs_commit_required = false;
            print_str(b"[writable-fs-snapshot] lazy checkpoint deferred status=0x");
            print_hex(status);
            print_str(b"\n");
        }
        lazy_only
    };
    match nt_handler.volume_checkpoint_deferral.observe(
        checkpoint_status, crate::writable_fs::reserve_progress, monotonic_time_100ns,
    ) {
        Outcome::Settled { episode, deferrals, waited_100ns } => {
            trace_system_wal_fold_boundary(b"checkpoint-settled", checkpoint_status, trace_due);
            let lazy = VOLUME_LAZY_FLUSH_OWED.swap(false, Ordering::AcqRel);
            if (deferrals != 0 || lazy) && episode_traced(episode) {
                print_str(b"[writable-fs-snapshot] service-loop checkpoint published episode=");
                print_u64(episode);
                print_str(b" lazy=");
                print_u64(u64::from(lazy));
                print_str(b" deferrals=");
                print_u64(deferrals);
                print_str(b" waited-100ns=");
                print_u64(waited_100ns);
                print_str(b"\n");
            }
            match fold_background_system_wal(nt_handler) {
                Ok(()) => nt_fs::STATUS_SUCCESS,
                Err(status) => status,
            }
        }
        Outcome::Deferred { episode, first } => {
            if !first {
                trace_system_wal_fold_boundary(b"checkpoint-deferred-again", checkpoint_status, trace_due);
            }
            if first && episode_traced(episode) {
                print_str(b"[writable-fs-snapshot] service-loop checkpoint deferred episode=");
                print_u64(episode);
                print_str(b" status=0x");
                print_hex(checkpoint_status);
                print_str(b"\n");
            }
            nt_fs::STATUS_SUCCESS
        }
        Outcome::Stalled { status, .. } if retry_lazily(nt_handler, status) => {
            nt_fs::STATUS_SUCCESS
        }
        Outcome::Failed(status) if retry_lazily(nt_handler, status) => nt_fs::STATUS_SUCCESS,
        Outcome::Stalled { status, deferrals, stalled_100ns } => {
            print_str(b"[writable-fs-snapshot] service-loop checkpoint stalled deferrals=");
            print_u64(deferrals);
            print_str(b" stalled-100ns=");
            print_u64(stalled_100ns);
            print_str(b"\n");
            report_service_finalize_failure(b"volume-checkpoint-stalled", status)
        }
        Outcome::Failed(status) => {
            print_str(b"[writable-fs-snapshot] service-loop checkpoint status=0x");
            print_hex(status);
            print_str(b"\n");
            report_service_finalize_failure(b"volume-checkpoint", status)
        }
    }
}

/// Open interval of the lazy volume flush, as [`crate::volume_lazy_flush::LazyFlush`] raw.
/// The lazy flush owed the checkpoint now in flight; its publication is traced as lazy.
static VOLUME_LAZY_FLUSH_OWED: AtomicBool = AtomicBool::new(false);
static CHECKPOINT_TRIGGER_MEASURES: AtomicU64 = AtomicU64::new(0);
static CHECKPOINT_TRIGGER_LIMIT_REPORTED: AtomicBool = AtomicBool::new(false);
static VOLUME_LAZY_FLUSH: AtomicU64 =
    AtomicU64::new(crate::volume_lazy_flush::LazyFlush::new().into_raw());

/// Owe a checkpoint for volume bytes that have stayed dirty for the lazy-flush delay. Only a
/// storage path that can serve it qualifies: a draining boot source waits for the native disk
/// stack, and a blocked mount waits for boot recovery.
fn owe_lazy_volume_checkpoint(nt_handler: &mut ExecNtHandler) {
    use crate::volume_lazy_flush::LazyFlush;
    let eligible = unsafe { crate::writable_fs::storage_path() }.serves_checkpoint();
    let mut lazy = LazyFlush::from_raw(VOLUME_LAZY_FLUSH.load(Ordering::Acquire));
    let opened = lazy.deadline().is_none();
    let due = lazy.observe(
        eligible && crate::writable_fs::snapshot_publication_owed(),
        monotonic_time_100ns(),
    );
    VOLUME_LAZY_FLUSH.store(lazy.into_raw(), Ordering::Release);
    if due {
        nt_handler.writable_fs_dirty = true;
        nt_handler.writable_fs_commit_required = true;
        VOLUME_LAZY_FLUSH_OWED.store(true, Ordering::Release);
    }
    if due || (opened && lazy.deadline().is_some()) {
        unsafe { rearm_registered_active_delay_timer() };
    }
}

pub(crate) fn volume_lazy_flush_deadline() -> Option<u64> {
    crate::volume_lazy_flush::LazyFlush::from_raw(VOLUME_LAZY_FLUSH.load(Ordering::Acquire))
        .deadline()
}

/// Preserve dirty-state and commit requirements until the volume snapshot is durable.
fn publish_required_dirty_volume(nt_handler: &mut ExecNtHandler,
    required_at_entry: bool) -> Result<u32, u32> {
    let writable_fs_mount_dirty = crate::writable_fs::take_mount_dirty();
    let writable_fs_runtime_dirty = crate::writable_fs::take_runtime_dirty();
    let handler_dirty = nt_handler.writable_fs_dirty;
    let writable_fs_touched =
        nt_handler.writable_fs_dirty || writable_fs_mount_dirty || writable_fs_runtime_dirty;
    let mut checkpoint_status = nt_fs::STATUS_SUCCESS;
    if writable_fs_touched {
        let _alloc_scope = allocator::enter_scope(b"service-loop-writable-fs");
        nt_handler.writable_fs_dirty = false;
        if crate::writable_fs::snapshot_restore_seen() {
            if let Err(status) = nt_handler.refresh_boot_hive_checkpoints_from_writable_config() {
                nt_handler.writable_fs_dirty = true;
                return Err(report_service_finalize_failure(b"hive-refresh", status));
            }
        }
        if nt_handler.writable_fs_commit_required {
            let lazy_owed = VOLUME_LAZY_FLUSH_OWED.load(Ordering::Acquire);
            let begun_before = crate::writable_fs::checkpoint_epochs().0;
            let checkpoint_result = {
                let _transient = allocator::enter_transient();
                let _alloc_ctx = allocator::enter_context(allocator::ALLOC_CTX_WRITABLE_SNAPSHOT);
                unsafe { crate::writable_fs::checkpoint_dirty_volume() }
            };
            let begun_after = crate::writable_fs::checkpoint_epochs().0;
            if begun_after != begun_before {
                const LIMIT: u64 = 2048;
                if CHECKPOINT_TRIGGER_MEASURES.fetch_update(Ordering::AcqRel,
                    Ordering::Acquire, |used| (used < LIMIT).then_some(used + 1)).is_ok()
                {
                    // The required bit may come from a prior lazy retry or a caller.
                    // These flags identify the service boundary, not a unique mutator.
                    // Cumulative operation counters let a log compare each checkpoint with
                    // the previous one without claiming a mixed interval was hive-only.
                    print_str(b"[writable-fs-checkpoint-trigger] epoch/required-at-entry/lazy-owed/handler-dirty/mount-dirty/runtime-dirty/hive-boot/hive-dynamic/create/read/write/set-info=");
                    for value in [begun_after, u64::from(required_at_entry),
                        u64::from(lazy_owed), u64::from(handler_dirty),
                        u64::from(writable_fs_mount_dirty), u64::from(writable_fs_runtime_dirty),
                        REG_FLUSH_KEY_BOOT_HIVE_CHECKPOINTS.load(Ordering::Relaxed),
                        REG_FLUSH_KEY_DYNAMIC_HIVE_CHECKPOINTS.load(Ordering::Relaxed),
                        crate::writable_fs::OVERLAY_CREATES.load(Ordering::Relaxed),
                        crate::writable_fs::OVERLAY_READS.load(Ordering::Relaxed),
                        crate::writable_fs::OVERLAY_WRITES.load(Ordering::Relaxed),
                        crate::writable_fs::OVERLAY_SET_INFO.load(Ordering::Relaxed)] {
                        print_str(b"/"); print_u64(value);
                    }
                    print_str(b"\n");
                } else if !CHECKPOINT_TRIGGER_LIMIT_REPORTED.swap(true, Ordering::AcqRel) {
                    print_str(b"[writable-fs-checkpoint-trigger] trace-limit-exhausted=2048\n");
                }
            }
            checkpoint_status = checkpoint_result.err().unwrap_or(nt_fs::STATUS_SUCCESS);
            if checkpoint_status == nt_fs::STATUS_SUCCESS {
                if checkpoint_result == Ok(true) {
                    let _ = unsafe { crate::writable_fs::compact_unreferenced_blobs() };
                }
                nt_handler.complete_committed_mutable_hive_journal_snapshot(b"service-loop");
            }
        }
    }
    if checkpoint_status == nt_fs::STATUS_SUCCESS {
        nt_handler.writable_fs_commit_required = false;
    } else {
        // A failed checkpoint did not discharge the durable write. Keep both signals live so the
        // next ownership barrier retries the durable publication before a later success reply.
        nt_handler.writable_fs_dirty = true;
        nt_handler.writable_fs_commit_required = true;
    }
    Ok(checkpoint_status)
}

/// Background WAL folding follows a successful required checkpoint. Its current failure remains
/// a service-boundary refusal and retains both dirty retry signals.
fn fold_background_system_wal(nt_handler: &mut ExecNtHandler) -> Result<(), u32> {
    if let Err(status) = maybe_fold_system_wal() {
        nt_handler.writable_fs_dirty = true;
        nt_handler.writable_fs_commit_required = true;
        return Err(report_service_finalize_failure(b"system-wal-fold", status));
    }
    Ok(())
}

/// The native lookup owner has already parked its original Reply. Publish a pending canonical
/// CREATE with that saved capability, or cancel its unused File reservation after inline work.
pub(crate) unsafe fn finish_preparked_file_target_dispatch(
    handler: &mut ExecNtHandler,
    status: u32,
    reply: u64,
    native_call_transport: bool,
    resume_ip: u64,
    sp: u64,
    flags: u64,
) -> bool {
    if let Some(pending) = handler.pending_file_io_transfer.as_mut() {
        assert_eq!(status, nt_status::NtStatus::PENDING.raw() as u32);
        assert_ne!(reply, 0);
        assert_eq!(pending.reply_cap, 0);
        pending.reply_cap = reply;
        pending.reply_required = true;
        pending.native_call_transport = native_call_transport;
    }
    let handoff = file_dispatch_handoff::before_post_action(
        handler, ExecPostAction::None, native_call_transport, resume_ip, sp, flags,
    );
    if handoff.inline_retirement_needs_redrive() {
        inline_file_retirement::redrive(handler);
    }
    file_dispatch_handoff::finish_after_inline_retirement(handler, handoff).is_some()
}

fn checkpoint_boot_hives_at_quiesce(nt_handler: &mut ExecNtHandler) -> u32 {
    let legacy = crate::writable_fs::legacy_snapshot_writes_allowed();
    let dynamic_status = if legacy {
        nt_handler.checkpoint_dirty_dynamic_mutable_hives()
    } else {
        nt_fs::STATUS_SUCCESS
    };
    if dynamic_status != nt_fs::STATUS_SUCCESS {
        return dynamic_status;
    }
    if !unsafe { crate::writable_fs::writable_fs_mounted() } {
        return if legacy {
            nt_fs::STATUS_SUCCESS
        } else {
            nt_handler.verify_clean_dynamic_hives_at_quiesce()
        };
    }
    let dirty_cells = nt_handler.boot_mutable_hive_dirty_cells();
    let pending_journal_records = nt_handler.mutable_hive_journal_pending_records;
    if legacy && dirty_cells == 0 && pending_journal_records == 0
        && !nt_handler.writable_fs_commit_required
    {
        return nt_fs::STATUS_SUCCESS;
    }
    if legacy {
        print_str(b"[cm-flush] quiesce boot hive checkpoint dirty-cells=");
    } else {
        print_str(b"[cm-flush] quiesce v2 boot hive WAL proof dirty-cells=");
    }
    print_u64(dirty_cells as u64);
    print_str(b"\n");
    let status = if legacy {
        nt_handler.checkpoint_dirty_boot_mutable_hives_preserving_headroom()
    } else {
        nt_handler.verify_durable_v2_mutable_hives()
    };
    if status != nt_fs::STATUS_SUCCESS {
        print_str(b"[cm-flush] quiesce boot hive checkpoint failed status=0x");
        print_hex(status);
        print_str(b"\n");
        return status;
    }
    if !legacy {
        // The exact paired WAL and a clean snapshot were proven under the physical reserve.
        // Folding a WAL or launching a native checkpoint here would require replies from the
        // receive loop that has already terminated.
        return nt_fs::STATUS_SUCCESS;
    }
    if pending_journal_records != 0 {
        print_str(b"[cm-flush] quiesce mutable hive journal snapshot records=");
        print_u64(pending_journal_records as u64);
        print_str(b" dirty-cells=");
        print_u64(dirty_cells as u64);
        print_str(b"\n");
    }
    let snapshot_result = {
        let _transient = allocator::enter_transient();
        let _alloc_ctx = allocator::enter_context(allocator::ALLOC_CTX_WRITABLE_SNAPSHOT);
        unsafe { crate::writable_fs::checkpoint_dirty_volume() }
    };
    let snapshot_status = snapshot_result.err().unwrap_or(nt_fs::STATUS_SUCCESS);
    if snapshot_status == nt_fs::STATUS_SUCCESS {
        if snapshot_result == Ok(true) {
            let _ = unsafe { crate::writable_fs::compact_unreferenced_blobs() };
        }
        nt_handler.complete_committed_mutable_hive_journal_snapshot(b"quiesce");
        nt_handler.writable_fs_commit_required = false;
    } else {
        nt_handler.writable_fs_dirty = true;
        nt_handler.writable_fs_commit_required = true;
        print_str(b"[writable-fs-snapshot] quiesce checkpoint status=0x");
        print_hex(snapshot_status);
        print_str(b"\n");
    }
    snapshot_status
}

#[path = "service_section_pagein.rs"]
pub(crate) mod section_pagein;
pub(crate) use section_pagein::service_generic_section_frame;
pub(crate) use section_pagein::service_prepare_data_section_file;

/// Overlay-backed pages are written synchronously through the writable volume. Routed pages
/// are written by retained paging IRPs in `section_writeback_work`.
fn generic_section_writes_back(section: GenericSection) -> bool {
    section.backing.kind == GENERIC_SECTION_BACKING_OVERLAY
}

fn generic_section_tracks_dirty(section: GenericSection) -> bool {
    generic_section_writes_back(section)
        || section.backing.kind == nt_memory_manager::GENERIC_SECTION_BACKING_ROUTED
}

fn generic_section_mark_dirty_if_backed(
    generic_sections: &mut GenericSectionTable,
    section_index: usize,
    section: GenericSection,
    page_index: u64,
) -> Result<(), u32> {
    if !generic_section_tracks_dirty(section) {
        return Ok(());
    }
    if generic_sections.mark_page_dirty(section_index, page_index) {
        GENERIC_SECTION_DIRTY_MARKS.fetch_add(1, Ordering::Relaxed);
        if !generic_section_writes_back(section) {
            section_writeback_work::request_scan();
        }
        Ok(())
    } else {
        Err(nt_address_space::STATUS_NOT_COMMITTED)
    }
}

#[path = "service_section_writeback.rs"]
mod section_writeback;
#[path = "section_writeback_work.rs"]
pub(crate) mod section_writeback_work;
#[path = "routed_write_coherence.rs"]
pub(crate) mod routed_write_coherence;
#[path = "pagefile_work.rs"]
pub(crate) mod pagefile_work;
#[path = "pagefile_create_work.rs"]
pub(crate) mod pagefile_create_work;
#[path = "section_extend_work.rs"]
pub(crate) mod section_extend_work;
#[path = "service_section_scratch.rs"]
mod section_scratch;
pub(crate) use section_scratch::{service_read_file_coherent, service_resize_file_coherent, service_write_file_coherent};
pub(crate) use section_scratch::section_scratch_is_quiescent;
#[path = "service_section_retirement.rs"]
mod section_retirement;
pub(crate) use section_retirement::{service_drain_section_retirement, service_drain_section_retirement_for_handler, service_unmap_section_view_mappings};
pub(crate) use section_writeback::{
    service_generic_section_writeback_file, service_generic_section_writeback_plan,
    service_generic_section_writeback_view,
    service_generic_section_writeback_unpublished_selftest,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenericSectionFaultResult {
    Unmapped,
    Mapped,
    RoutedPageIn,
}

pub(crate) unsafe fn service_generic_section_fault(
    nt_handler: &mut ExecNtHandler,
    generic_sections: *mut GenericSectionTable,
    pi: usize,
    page: u64,
    pml4: u64,
    scratch_base: u64,
    fault_access: nt_address_space::FaultAccess,
    defer_routed: bool,
    routed_metadata_validated: bool,
) -> Result<GenericSectionFaultResult, u32> {
    let process = nt_handler
        .capture_process_identity(pi)
        .ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)?;
    let lifetime = nt_memory_manager::MemoryLifetime::Process(process);
    hosted_thread_memory_access(pi as u64, page, 0x1000)?;
    let write_fault = fault_access == nt_address_space::FaultAccess::Write;
    let Some((section_index, view)) = (&*generic_sections).view_for_page(pi, page) else {
        return Ok(GenericSectionFaultResult::Unmapped);
    };
    if view.lifetime != lifetime {
        return Err(nt_address_space::STATUS_NOT_COMMITTED);
    }
    let Some(section) = (&*generic_sections).section(section_index) else {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    };
    let section_identity = (&*generic_sections)
        .section_identity(section_index)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let section_page_offset = view.section_offset + (page - view.base);
    let page_index = section_page_offset / 0x1000;
    let Some(view_info) = process_committed_mapping_basic_information(pi as u64, page) else {
        return Err(nt_address_space::STATUS_NOT_COMMITTED);
    };
    if view_info.type_ != nt_address_space::MEM_MAPPED {
        return Err(nt_address_space::STATUS_CONFLICTING_ADDRESSES);
    }
    nt_address_space::mapped_view_fault_access_status(view_info.protect, fault_access)?;
    if nt_handler.restore_process_pagefile_page(pi, page, pml4, scratch_base)? {
        return Ok(GenericSectionFaultResult::Mapped);
    }
    let resident = nt_memory_manager::admit_resident_reprotect(
        pi as u64,
        process,
        page,
        &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY),
    )?;
    if resident.is_some() {
        if fault_access == nt_address_space::FaultAccess::Lock {
            return Ok(GenericSectionFaultResult::Mapped);
        }
        let fault_plan = nt_address_space::mapped_view_fault_plan(view_info.protect, write_fault);
        if write_fault && resident.is_some_and(|record| record.owns_frame) {
            let protection = nt_address_space::private_backing_protection(view_info.protect);
            vm_reprotect_private_page(pi, process, page, protection, protection, pml4)?;
            return Ok(GenericSectionFaultResult::Mapped);
        }
        if write_fault && fault_plan.copy_on_write {
            crate::win32k_glue::detach_attached_client_page_with_access(
                pi as u64,
                page,
                &crate::retirement_memory_access::Access::Process {
                    process,
                    handler: &*nt_handler,
                },
            )?;
            let old_protection =
                nt_address_space::mapped_view_fault_plan(view_info.protect, false).map_protection;
            vm_promote_mapped_cow_page(
                nt_handler,
                pi,
                page,
                0,
                old_protection,
                fault_plan.map_protection,
                pml4,
                scratch_base,
            )?;
            return Ok(GenericSectionFaultResult::Mapped);
        }
        if write_fault && fault_plan.mark_dirty {
            let old_protection =
                nt_address_space::mapped_view_fault_plan(view_info.protect, false).map_protection;
            generic_section_mark_dirty_if_backed(
                &mut *generic_sections,
                section_index,
                section,
                page_index,
            )?;
            vm_reprotect_private_page(
                pi,
                process,
                page,
                old_protection,
                view_info.protect,
                pml4,
            )?;
            return Ok(GenericSectionFaultResult::Mapped);
        }
        return Err(0xC000_0005); // STATUS_ACCESS_VIOLATION
    }
    nt_handler.ensure_process_working_set_admission(pi, page, scratch_base)?;
    let fault_plan = nt_address_space::mapped_view_fault_plan(view_info.protect, write_fault);
    if defer_routed
        && section.backing.kind == nt_memory_manager::GENERIC_SECTION_BACKING_ROUTED
        && (&*generic_sections).page_frame(section_index, page_index).is_none()
    {
        return Ok(GenericSectionFaultResult::RoutedPageIn);
    }
    let frame = service_generic_section_frame(
        generic_sections,
        section_index,
        section_identity,
        section,
        page_index,
        scratch_base,
        routed_metadata_validated,
    )?;
    if (&*generic_sections).view_for_page(pi, page) != Some((section_index, view))
        || process_committed_mapping_basic_information(pi as u64, page) != Some(view_info)
    {
        return Err(nt_address_space::STATUS_NOT_COMMITTED);
    }
    if fault_plan.copy_on_write {
        let old_protection =
            nt_address_space::mapped_view_fault_plan(view_info.protect, false).map_protection;
        vm_promote_mapped_cow_page(
            nt_handler,
            pi,
            page,
            frame,
            old_protection,
            fault_plan.map_protection,
            pml4,
            scratch_base,
        )?;
        return Ok(GenericSectionFaultResult::Mapped);
    }
    hosted_thread_memory_access(pi as u64, page, nt_address_space::PAGE_SIZE)?;
    ensure_process_user_page_table(nt_handler, pi, page, pml4)?;
    if fault_plan.mark_dirty {
        generic_section_mark_dirty_if_backed(&mut *generic_sections, section_index, section, page_index)?;
    }
    let (map_cap, copy_error) = copy_cap_r(frame);
    if copy_error != 0 {
        if map_cap != 0 {
            let _ = cnode_delete_recycle_r(map_cap);
        }
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }
    let map_error = page_map_r(
        map_cap,
        page,
        vm_page_rights(fault_plan.map_protection),
        pml4,
    );
    if map_error != 0 {
        let _ = cnode_delete_recycle_r(map_cap);
        if map_error == 8 && csrss_frame_get_exact(pi as u64, page).0 != 0 {
            return Ok(GenericSectionFaultResult::Mapped);
        }
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }
    let source_cap = csrss_frame_create_source_copy(map_cap, pi as u64, page, b"section-map");
    if source_cap == 0 || !csrss_frame_put_section_mapping(pi as u64, lifetime, page, map_cap, source_cap) {
        if source_cap != 0 {
            let _ = cnode_delete_recycle_r(source_cap);
        }
        let _ = page_unmap_r(map_cap);
        let _ = cnode_delete_recycle_r(map_cap);
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }
    let trace = GENERIC_SECTION_FAULT_TRACE.fetch_add(1, Ordering::Relaxed);
    if trace < 32 {
        print_str(b"[section] fault pi=");
        print_u64(pi as u64);
        print_str(b" page=0x");
        print_hex((page >> 32) as u32);
        print_hex(page as u32);
        print_str(b" sec-page=");
        print_u64(page_index);
        print_str(b" frame=0x");
        print_hex(frame as u32);
        print_str(b"\n");
    }
    Ok(GenericSectionFaultResult::Mapped)
}

fn sec_image_page_shareable(
    pe: &nt_pe_loader::PeFile,
    rva: u32,
    base: u64,
    main_image_base: u64,
    protection: u32,
    plan: nt_address_space::VmImageViewFaultPlan,
) -> bool {
    base != main_image_base
        && (nt_address_space::image_view_shared_cacheable(protection, plan.map_protection)
            || (!plan.copy_on_write
                && (protection & 0xff) == nt_address_space::PAGE_WRITECOPY
                && sec_image_clean_writecopy_shareable(pe, rva, base)))
}

unsafe fn discard_unpublished_image_backing(source: u64, faults: &mut u64) {
    if source != 0 {
        recycle_mapped_cap(source);
        *faults = faults.checked_sub(1).expect("unpublished image fill owns its scratch slot");
    }
}

/// Make one committed SEC_IMAGE page resident through the same cache, COW, fill, and registration
/// authorities used by a real user fault. `fault_observed` requests a remap when a retained private
/// source frame proves the page was previously filled but the user mapping faulted again.
pub(crate) unsafe fn service_image_page_residency(
    nt_handler: &mut ExecNtHandler,
    pi: usize,
    page: u64,
    base: u64,
    pe: &nt_pe_loader::PeFile,
    pml4: u64,
    scratch_base: u64,
    fault_access: nt_address_space::FaultAccess,
    fault_observed: bool,
    filled_pages: &mut [u64; 512],
    faults: &mut u64,
) -> Result<(), u32> {
    let process = nt_handler.capture_process_identity(pi)
        .ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)?;
    let lifetime = nt_memory_manager::MemoryLifetime::Process(process);
    hosted_thread_memory_access(pi as u64, page, 0x1000)?;
    let info = process_committed_mapping_basic_information(pi as u64, page)
        .ok_or(nt_address_space::STATUS_NOT_COMMITTED)?;
    let residency = nt_address_space::vm_residency_page_plan(page, info)?;
    if residency.source != nt_address_space::VmResidencySource::Image {
        return Err(nt_address_space::STATUS_CONFLICTING_ADDRESSES);
    }
    nt_address_space::image_view_fault_access_status(info.protect, fault_access)?;
    if nt_handler.restore_process_pagefile_page(pi, page, pml4, scratch_base)? {
        return Ok(());
    }
    let resident = nt_memory_manager::admit_resident_reprotect(
        pi as u64,
        process,
        page,
        &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY),
    )?;

    let write_fault = fault_access == nt_address_space::FaultAccess::Write;
    let fault_plan = nt_address_space::image_view_fault_plan(info.protect, write_fault);
    let rights = vm_page_rights(fault_plan.map_protection);
    if rights == 0 {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    let rva = page
        .checked_sub(base)
        .and_then(|offset| u32::try_from(offset).ok())
        .ok_or(nt_address_space::STATUS_CONFLICTING_ADDRESSES)?;
    let shared_mapping_registered = shared_image_mapping_contains_for(pi as u64, process, page)?;

    if fault_plan.requires_private_backing()
        && (resident.is_some() || shared_mapping_registered)
    {
        let read_protection =
            nt_address_space::image_view_fault_plan(info.protect, false).map_protection;
        let prepared = nt_handler.prepare_private_mapping_backing(pi, page)?;
        vm_promote_image_cow_page(
            pi,
            lifetime,
            page,
            read_protection,
            fault_plan.map_protection,
            pml4,
            scratch_base,
        )?;
        nt_handler.commit_process_commit_charge(prepared);
        let filled_count = (*faults as usize).min(filled_pages.len());
        for filled_page in filled_pages.iter_mut().take(filled_count) {
            if *filled_page == page {
                *filled_page = 0;
            }
        }
        return Ok(());
    }

    let main_image_base = nt_handler.loop_ctx.and_then(|ctx| ctx.for_process(pi))
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?.img_base;
    let shareable = sec_image_page_shareable(pe, rva, base, main_image_base, info.protect, fault_plan);
    let cached = if shareable { dll_cache_get(page) } else { 0 };

    if !fault_observed
        && (resident.is_some() || shared_mapping_registered)
    {
        return Ok(());
    }

    nt_handler.ensure_process_working_set_admission(pi, page, scratch_base)?;

    let replacing_shared_mapping = shareable && fault_observed && shared_mapping_registered;
    if replacing_shared_mapping {
        let end = page
            .checked_add(0x1000)
            .ok_or(nt_address_space::STATUS_CONFLICTING_ADDRESSES)?;
        // Retire the old mapped cap before installing a sibling for the same physical frame.
        shared_image_mapping_unmap_range(pi as u64, process, page, end)?;
    }

    if !shareable {
        let resident = nt_memory_manager::admit_resident_reprotect(
            pi as u64,
            process,
            page,
            &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY),
        )?;
        let existing = resident
            .map(|record| record.frame)
            .unwrap_or_else(|| dll_cache_get(page));
        if existing != 0 && existing != dll_cache_get(page) {
            if !fault_observed {
                return Ok(());
            }
            let (map_cap, copy_error) = copy_cap_r(existing);
            if copy_error != 0 {
                if map_cap != 0 {
                    let _ = cnode_delete_recycle_r(map_cap);
                }
                return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
            }
            let map_error = page_map_r(map_cap, page, rights, pml4);
            if map_error != 0 {
                let _ = cnode_delete_recycle_r(map_cap);
                return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
            }
            let trace = FIXUP_REMAP_N.fetch_add(1, Ordering::Relaxed);
            if trace < 16 {
                print_str(b"[fixup-remap] pi=");
                print_u64(pi as u64);
                print_str(b" page=0x");
                print_hex(page as u32);
                print_str(b" frame preserved\n");
            }
            return Ok(());
        }
    }

    let prepared = if fault_plan.requires_private_backing() {
        nt_handler.prepare_private_mapping_backing(pi, page)?
    } else {
        crate::exec_handler::PreparedProcessCommitCharge::default()
    };
    let (frame, private_alias, private_source_cap) = if cached != 0 {
        DLL_SHARED_HITS.fetch_add(1, Ordering::Relaxed);
        (cached, 0, 0)
    } else {
        if *faults >= SEC_IMAGE_FAULT_CAP {
            return Err(nt_address_space::STATUS_COMMITMENT_LIMIT);
        }
        let scratch = scratch_base
            .checked_add(
                faults
                    .checked_mul(0x1000)
                    .ok_or(nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?,
            )
            .ok_or(nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?;
        let (frame, frame_error) = alloc_frame_r();
        if frame_error != 0 {
            if frame != 0 {
                let _ = cnode_delete_recycle_r(frame);
            }
            return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
        }
        if page_map_r(frame, scratch, RW_NX, CAP_INIT_THREAD_VSPACE) != 0 {
            let _ = cnode_delete_recycle_r(frame);
            return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
        }
        let _ = fill_image_page(pe, rva, scratch);
        if shareable {
            if !dll_cache_put(page, frame) {
                let _ = page_unmap_r(frame);
                let _ = cnode_delete_recycle_r(frame);
                return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
            }
        }
        *faults += 1;
        (
            frame,
            if shareable { 0 } else { scratch },
            if shareable { 0 } else { frame },
        )
    };

    let (map_cap, copy_error) = copy_cap_r(frame);
    if copy_error != 0 {
        if map_cap != 0 {
            let _ = cnode_delete_recycle_r(map_cap);
        }
        discard_unpublished_image_backing(private_source_cap, faults);
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }
    let map_error = page_map_r(map_cap, page, rights, pml4);
    if map_error != 0 {
        let _ = cnode_delete_recycle_r(map_cap);
        discard_unpublished_image_backing(private_source_cap, faults);
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }

    if shareable {
        if !shared_image_mapping_put_banked(pi as u64, process, page, map_cap) {
            let _ = page_unmap_r(map_cap);
            let _ = cnode_delete_recycle_r(map_cap);
            return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
        }
        if replacing_shared_mapping {
            IMAGE_MAP_CAP_REPLACEMENTS.fetch_add(1, Ordering::Relaxed);
        }
    } else if private_source_cap != 0 {
        if !csrss_frame_put_at_cap_source_backing(
            pi as u64,
            lifetime,
            page,
            map_cap,
            private_alias,
            private_source_cap,
            private_source_cap,
            fault_plan.requires_private_backing(),
            if fault_plan.requires_private_backing() { private_source_cap } else { 0 },
        ) {
            let _ = page_unmap_r(map_cap);
            let _ = cnode_delete_recycle_r(map_cap);
            discard_unpublished_image_backing(private_source_cap, faults);
            return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
        }
        let filled_index = (*faults as usize).saturating_sub(1);
        nt_handler.commit_process_commit_charge(prepared);
        if filled_index < filled_pages.len() {
            filled_pages[filled_index] = if fault_plan.requires_private_backing() {
                0
            } else {
                page
            };
        }
    }
    note_boot_progress(BootProgress::PageMappingPublished);
    Ok(())
}

pub(crate) fn vm_fault_access_from_x86_error(error_code: u64) -> nt_address_space::FaultAccess {
    if error_code & 0x10 != 0 {
        nt_address_space::FaultAccess::Execute
    } else if error_code & 0x2 != 0 {
        nt_address_space::FaultAccess::Write
    } else {
        nt_address_space::FaultAccess::Read
    }
}

/// Serve the committed PE images owned by the hosted executable loader or DLL registry.
/// Native Section views are resolved first by callers; this path keeps the original PE
/// reader, process generation, VAD, and resident COW backing tied to the selected process.
pub(crate) unsafe fn service_legacy_image_page_residency(
    handler: &mut ExecNtHandler,
    pi: usize,
    page: u64,
    access: nt_address_space::FaultAccess,
    observation: nt_address_space::ImageFaultObservation,
) -> Result<(), u32> {
    let ctx = handler.loop_ctx.and_then(|ctx| ctx.for_process(pi))
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let target = (&*ctx.procs).get(pi).copied()
        .filter(|target| target.pml4 != 0 && target.scratch_base != 0)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let process = handler.capture_process_identity(pi)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let allocation = process_committed_image_allocation(pi as u64, page)
        .ok_or(nt_address_space::STATUS_NOT_COMMITTED)?;
    let base = allocation.allocation_base;
    let info = process_committed_mapping_basic_information(pi as u64, page)
        .ok_or(nt_address_space::STATUS_NOT_COMMITTED)?;
    let resident_mapping = if observation == nt_address_space::ImageFaultObservation::Protection {
        (&*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY))
            .get(pi as u64, page)
            .is_some_and(|record| record.is_resident()
                && record.lifetime == nt_memory_manager::MemoryLifetime::Process(process))
            || shared_image_mapping_contains_for(pi as u64, process, page)?
    } else {
        false
    };
    nt_address_space::legacy_image_receive_fault_status(
        info, base, access, observation, resident_mapping,
    )?;
    let _image_reader = if base == target.img_base {
        let _durable = crate::allocator::enter_durable();
        let image = (&*ctx.exe_image_catalog).get_by_pi(pi)
            .ok_or(nt_address_space::STATUS_CONFLICTING_ADDRESSES)?;
        Some(crate::hosted_loaded_images::HostedImageReadScope::capture(
            ctx.hosted_loaded_images, nt_exe_image::SpawnTarget::from_image(image),
        ).map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?)
    } else {
        None
    };
    let pe = if base == target.img_base {
        (&*ctx.hosted_loaded_images).pe_by_pi(pi)
            .ok_or(nt_address_space::STATUS_CONFLICTING_ADDRESSES)?
    } else if !ctx.ntdll_pe.is_null() && base == ctx.nt_base {
        &*ctx.ntdll_pe
    } else {
        let (index, _) = (&*ctx.reg).dll_for_page(pi, base)
            .ok_or(nt_address_space::STATUS_CONFLICTING_ADDRESSES)?;
        ctx.dll_pes().get(index).and_then(|slot| slot.as_ref())
            .ok_or(nt_address_space::STATUS_CONFLICTING_ADDRESSES)?
    };
    service_image_page_residency(
        handler, pi, page, base, pe, target.pml4, target.scratch_base,
        access, observation != nt_address_space::ImageFaultObservation::CopyAccess,
        &mut *ctx.filled_pages, &mut *ctx.faults,
    )
}

use nt_user_host::receive_stop_receipt::ChildFaultStop;

/// How the outer boundary disposed of a selected Receive child's fault.
pub(super) enum ReceiveChildFaultOutcome {
    /// The page is installed; the boundary replies to the child and settles its parent.
    Serviced,
    /// An owned page-in row parked the child's Reply before any provider READ. It replies once
    /// after exact terminal, copy, acknowledgement and installation; the parent stays held.
    PageInOwned,
    /// The mapping changed after the fault was captured and nothing was done. The boundary
    /// restarts the instruction, which faults again if the new state still refuses it.
    Stale,
    /// The fault definitely failed: the thread gets this exception. If it cannot be handed
    /// over, the child stays retained with the receipt `undelivered`.
    Raise {
        outcome: nt_thread_start::user_exception::PageFaultOutcome,
        undelivered: ChildFaultStop,
    },
    /// The service may have taken part of its effect: the process terminates. If that is
    /// refused, the child stays retained with the receipt `refused`.
    Terminate { refused: ChildFaultStop },
}

/// The outer boundary alone owns the handler and may service a retained Receive child.
unsafe fn service_receive_child_fault(
    handler: &mut ExecNtHandler,
    observed: crate::spawn_hosts::shared_ingress::owner::runtime::ReceiveChildObservation,
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    pml4: u64,
    scratch_base: u64,
    callback_turn: Option<QueuedCallbackSelector>,
) -> Result<ReceiveChildFaultOutcome, ChildFaultStop> {
    use nt_thread_start::user_exception::PageFaultOutcome;
    use nt_user_host::receive_child_fault::{service_failure, ChildFaultFailure};
    use nt_user_host::receive_stop_receipt::{ChildFaultCapture as Capture, ChildFaultEffect};
    // A check refused before any service ran; a service's own status does not prove that.
    let refused = |capture, status| ChildFaultStop { capture, effect: ChildFaultEffect::NoEffect, status };
    let served = |capture| move |status| ChildFaultStop {
        capture, effect: ChildFaultEffect::Unproven, status,
    };
    let failed = |capture, status| match service_failure(capture, status) {
        ChildFaultFailure::Raise(status) => Ok(ReceiveChildFaultOutcome::Raise {
            outcome: PageFaultOutcome::from_access_fault_status(status),
            undelivered: served(capture)(status),
        }),
        ChildFaultFailure::Terminate(refused) =>
            Ok(ReceiveChildFaultOutcome::Terminate { refused }),
        ChildFaultFailure::Retain(stop) => Err(stop),
    };
    match observed.observation {
        crate::win32k_glue::ReceiveFaultCapture::Resident(resident) => {
            use crate::exec_handler::private_residency::ResidentReadFaultService as Service;
            match handler.service_captured_private_read_fault(resident, binding) {
                Ok(Service::Serviced) => Ok(ReceiveChildFaultOutcome::Serviced),
                Ok(Service::Stale) => Ok(ReceiveChildFaultOutcome::Stale),
                Err(status) => failed(Capture::Resident, status),
            }
        }
        crate::win32k_glue::ReceiveFaultCapture::StackGuard(guard) => {
            if guard.child != binding
                || handler.capture_process_identity(binding.pi) != Some(binding.process)
            {
                return Err(refused(Capture::StackGuard, nt_process::STATUS_INVALID_HANDLE));
            }
            let page = guard.address & !(nt_address_space::PAGE_SIZE - 1);
            let unchanged = process_vm_region_map(binding.pi).is_some_and(|map| {
                map.extent_at(page).is_some_and(|extent| {
                    extent.allocation_base == guard.allocation_base
                        && extent.type_ == nt_address_space::MEM_PRIVATE
                        && extent.state == nt_address_space::VmExtentState::Committed
                }) && map.protection_at(page) == Some(guard.protection)
            });
            if !unchanged {
                return Ok(ReceiveChildFaultOutcome::Stale);
            }
            match crate::hosted_stack_growth::service_hosted_stack_growth(
                handler,
                binding.pi,
                binding.badge,
                guard.address,
                pml4,
                scratch_base,
                vm_fault_access_from_x86_error(guard.error_code),
            ) {
                Ok(Some(nt_thread_start::stack_vad::StackVadOutcome::Grown)) =>
                    Ok(ReceiveChildFaultOutcome::Serviced),
                Ok(Some(_)) => Ok(ReceiveChildFaultOutcome::Raise {
                    outcome: PageFaultOutcome::StackOverflow,
                    undelivered: served(Capture::StackGuard)(
                        nt_thread_start::user_exception::STATUS_STACK_OVERFLOW),
                }),
                // The page is no longer this thread's stack guard.
                Ok(None) => Ok(ReceiveChildFaultOutcome::Stale),
                Err(status) => failed(Capture::StackGuard, status),
            }
        }
        crate::win32k_glue::ReceiveFaultCapture::NativeImage(image) => {
            if image.child != binding
                || handler.capture_process_identity(binding.pi) != Some(binding.process)
            {
                return Err(refused(Capture::NativeImage, nt_process::STATUS_INVALID_HANDLE));
            }
            // A private copy that went to a paging file comes back from there, not the image.
            if process_committed_mapping_basic_information(binding.pi as u64, image.page)
                    != Some(image.information)
                || pagefile_work::is_away(binding.pi, image.page)
            {
                return Ok(ReceiveChildFaultOutcome::Stale);
            }
            // A routed source that is not ready would make Direct residency dispatch a READ
            // that can return Pending. Own it first; a ready or local page stays inline.
            let queued_child_permitted = callback_turn.is_some_and(|held|
                ParkedRootQueuedCallbackPermit::permits_receive_child(held));
            let deferral_refusal = crate::receive_child_pagein::deferral_refusal(queued_child_permitted);
            let page_in_owned = deferral_refusal.is_none()
                && match crate::native_image_pagein_work::submit_receive_child(
                    handler, binding, observed.child, observed.parent,
                    image.page, image.access, image.observation,
                ) {
                    Ok(owned) => owned,
                    // Refused before the Reply was parked: nothing took effect.
                    Err(status) => return failed(Capture::NativeImage, status),
                };
            if page_in_owned {
                if queued_child_permitted {
                    print_str(b"[receive-child-pagein] parked callback badge/reply/page=");
                    for value in [binding.badge, observed.child.reply(), image.page] {
                        print_str(b"/");
                        print_hex_u64(value);
                    }
                    print_str(b"\n");
                }
                return Ok(ReceiveChildFaultOutcome::PageInOwned);
            }
            let resident = handler.service_native_image_page_residency(
                binding.pi,
                image.page,
                image.access,
                image.observation,
            ).and_then(|resident| match resident {
                Some(()) => Ok(()),
                None => service_legacy_image_page_residency(
                    handler, binding.pi, image.page, image.access, image.observation,
                ),
            });
            match resident {
                Ok(()) => Ok(ReceiveChildFaultOutcome::Serviced),
                Err(status) => {
                    crate::receive_child_pagein::trace_inline_fault_failure(
                        deferral_refusal, binding.badge, observed.child.reply(), image.page, status,
                    );
                    failed(Capture::NativeImage, status)
                }
            }
        }
    }
}


unsafe fn service_private_guard_page_fault(
    nt_handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    page: u64,
    pml4: u64,
    scratch_base: u64,
    fault_access: nt_address_space::FaultAccess,
) -> Result<bool, u32> {
    hosted_thread_memory_access(pi as u64, page, nt_address_space::PAGE_SIZE)?;
    let process = nt_handler
        .capture_process_identity(pi)
        .ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)?;
    let resident = nt_memory_manager::admit_resident_reprotect(
        pi as u64,
        process,
        page,
        &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY),
    )?;
    let Some(vm_map) = process_vm_region_map_mut(pi) else {
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    };
    let before = &mut *core::ptr::addr_of_mut!(VM_MAP_BEFORE);
    let after = &mut *core::ptr::addr_of_mut!(VM_MAP_AFTER);
    *before = *vm_map;
    let Some(extent) = before.extent_at(page) else {
        return Ok(false);
    };
    if extent.state != nt_address_space::VmExtentState::Committed {
        return Ok(false);
    }
    let Some(old_protection) = before.protection_at(page) else {
        return Ok(false);
    };
    let Some(new_protection) =
        nt_address_space::private_guard_page_fault_plan(old_protection, fault_access)
    else {
        return Ok(false);
    };
    *after = *before;
    let plan = after.protect(page, nt_address_space::PAGE_SIZE, new_protection)?;
    let map_result = if resident.is_some() {
        vm_reprotect_private_page(
            pi,
            process,
            page,
            old_protection,
            plan.new_protection,
            pml4,
        )
    } else {
        vm_map_private_page(
            nt_handler,
            pi,
            page,
            plan.new_protection,
            pml4,
            scratch_base,
        )
    };
    map_result?;
    *vm_map = *after;

    let mut teb_write_ok = false;
    if nt_handler
        .hosted_thread_user_stack_for_badge(badge, pi)
        .is_some_and(|(allocation_base, stack_base, _)| {
            page >= allocation_base && page < stack_base
        })
    {
        if let Some(teb) = nt_handler.hosted_thread_teb_for_badge(badge) {
            teb_write_ok = img_spawn::client_copyout_mapped(
                pi as u64,
                teb + 0x10,
                &page.to_le_bytes(),
                scratch_base,
            );
        }
    }

    let trace = PRIVATE_GUARD_PAGE_TRACE.fetch_add(1, Ordering::Relaxed);
    if trace < 32 {
        print_str(b"[guard-page] pi=");
        print_u64(pi as u64);
        print_str(b" badge=");
        print_u64(badge);
        print_str(b" page=0x");
        print_hex((page >> 32) as u32);
        print_hex(page as u32);
        print_str(b" old=0x");
        print_hex(old_protection);
        print_str(b" new=0x");
        print_hex(plan.new_protection);
        print_str(b" teb=");
        print_u64(teb_write_ok as u64);
        print_str(b"\n");
    }
    Ok(true)
}

/// Bootstrap owns no delay wait: every NtDelayExecution wait is a CALLS timer row.
pub(crate) fn bootstrap_dispatcher_deadlines(
    timers: Option<&nt_provider_wait::ProviderTimerTable>,
    now: nt_time::TimeSnapshot,
) -> nt_user_host::dispatcher_deadlines::DispatcherDeadlines {
    nt_user_host::dispatcher_deadlines::DispatcherDeadlines::collect(None, timers, now)
}

unsafe fn register_service_delay_drain_context(handler: &mut ExecNtHandler) {
    BOOTSTRAP_SECTION_OWNER_ACTIVE.store(false, Ordering::Release);
    SERVICE_DELAY_DRAIN_HANDLER.store(handler as *mut ExecNtHandler as u64, Ordering::Release);
}

/// Resolve only a published live hosted binding. Shared ingress still queries the captured Reply
/// against this exact TCB; neither the badge nor a construction-time runtime is authority.
pub(crate) unsafe fn hosted_ingress_binding(
    badge: u64,
) -> Option<nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if handler.is_null() { return None; }
    (&*handler).admit_hosted_thread_ingress(badge).ok().map(|runtime| runtime.binding())
}

/// Revalidate only the already retained processor job. Ordinary new ingress remains fenced
/// while its physical placement loan is active.
pub(crate) unsafe fn hosted_processor_binding(
    caller: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    placement: nt_user_host::thread_physical_placement::PlacementIdentity,
    job: nt_component_suspension::LiveJobId,
    route: &nt_user_host::processor_route::ProcessorReadRoute,
) -> Option<nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if handler.is_null() { return None; }
    let handler = &*handler;
    let current = handler.capture_thread_process_identity(caller.pi, caller.tid);
    let attached_generation = hosted_process_runtime_for_pi(caller.pi)
        .map(|runtime| runtime.generation);
    if current != Some(caller.process)
        || !current.is_some_and(|process| {
            nt_user_host::process_identity::hosted_runtime_attachment_matches(
                process, attached_generation)
        })
    { return None; }
    handler.thread_runtime.retained_processor_owner(caller, placement, job, route)
        .map(|runtime| runtime.binding())
}

/// Called only after a provider operation returned; no handler borrow crosses its execution.
pub(crate) unsafe fn service_observe_desktop_gui_for(
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
    fact: DesktopGuiFact,
    amount: u64,
) {
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if !pointer.is_null() { (*pointer).observe_desktop_gui_for(caller, fact, amount); }
}

pub(crate) unsafe fn service_observe_desktop_callback_return(
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
    api_index: u32,
    callback_status: u64,
) {
    if api_index != 0 {
        return;
    }
    let fact = if callback_status as i32 >= 0 {
        DesktopGuiFact::CallbackCompleted
    } else {
        DesktopGuiFact::CallbackFailed
    };
    service_observe_desktop_gui_for(caller, fact, 1);
}

unsafe fn clear_service_delay_drain_context() {
    SERVICE_DELAY_DRAIN_HANDLER.store(0, Ordering::Release);
    W32_CLIENT_PI.store(u64::MAX, Ordering::Release);
    SERVICE_CRASH_PARKED_MASK.store(0, Ordering::Release);
}

/// Admission for kernel aliases of managed section views. The nested provider pump uses the
/// existing live handler and process epoch; legacy copybacks are serialized by the same owner.
/// `None` means this is not a data-section view, never that admission failed.
pub(crate) unsafe fn service_admit_section_alias(
    pi: u64,
    page: u64,
    write: bool,
    generation: Option<u64>,
) -> Result<Option<u64>, u32> {
    hosted_thread_memory_access(pi, page, 0x1000)?;
    if !process_committed_mapping_basic_information(pi, page)
        .is_some_and(|info| info.type_ == nt_address_space::MEM_MAPPED)
    {
        return Ok(None);
    }
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if pointer.is_null() { return Err(0xC000_00A3); } // STATUS_DEVICE_NOT_READY
    let pi = usize::try_from(pi).map_err(|_| nt_fs::STATUS_INVALID_HANDLE)?;
    let handler = &mut *pointer;
    if generation.is_some_and(|generation| generation == 0 || handler.hosted_process_generation(pi) != Some(generation)) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    handler.prepare_mapped_section_alias(pi, page, write).map(Some)
}

/// Put a trimmed private page back into its process before win32k uses it. `Ok(false)` when the
/// page was not trimmed. A page that has to be read first is refused; the pump
/// asks [`pagefile_work::provider_fault`] before it comes here.
pub(crate) unsafe fn service_restore_trimmed_page(
    pi: u64,
    page: u64,
    generation: u64,
) -> Result<bool, u32> {
    const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;
    if !(&*core::ptr::addr_of!(PROCESS_PAGEFILE)).contains(pi, page) {
        return Ok(false);
    }
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if pointer.is_null() { return Err(0xC000_00A3); } // STATUS_DEVICE_NOT_READY
    let pi = usize::try_from(pi).map_err(|_| nt_fs::STATUS_INVALID_HANDLE)?;
    let handler = &mut *pointer;
    if generation == 0 || handler.hosted_process_generation(pi) != Some(generation) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    if pagefile_work::is_away(pi, page) {
        return Err(STATUS_IN_PAGE_ERROR);
    }
    let target = handler
        .loop_ctx
        .and_then(|ctx| ctx.for_process(pi))
        .and_then(|ctx| (&*ctx.procs).get(pi).copied())
        .filter(|target| target.pml4 != 0 && target.scratch_base != 0)
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    handler.restore_process_pagefile_page(pi, page, target.pml4, target.scratch_base)
}

#[inline]
fn service_watchdog_record_crash_parked(mask: u64) {
    SERVICE_CRASH_PARKED_MASK.store(mask, Ordering::Relaxed);
}

pub(crate) unsafe fn rearm_registered_delay_timer() -> nt_kernel_exec::TimerRearmOutcome {
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler_ptr.is_null() || !delay_timer_init() {
        return nt_kernel_exec::TimerRearmOutcome::Unavailable;
    }
    delay_timer_rearm(&*handler_ptr)
}

/// Scheduler completion may rearm the live owner, but cannot initialize a bootstrap timer.
pub(crate) unsafe fn rearm_registered_active_delay_timer() {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if !handler.is_null() {
        rearm_registered_active_delay_timer_with_handler(&*handler);
    }
}

/// Rearm from a native owner that already borrows the live handler. The broker must release
/// its mutable state before deadline selection reads that same state.
pub(crate) unsafe fn rearm_registered_active_delay_timer_with_handler(handler: &ExecNtHandler) {
    if DELAY_TIMER_HANDLER.load(Ordering::Relaxed) == 0
        || DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire) != DELAY_TIMER_IRQ_ACTIVE
    {
        return;
    }
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) != 0 {
        delay_timer_rearm(handler);
    }
}

/// Backend dispatch only publishes a request. The live handler is read at an outer boundary,
/// after backend and mounted queue borrows have been released.
static MOUNTED_NATIVE_TIMER_REARM_DEMAND: nt_kernel_exec::TimerRearmDemand =
    nt_kernel_exec::TimerRearmDemand::new();

pub(crate) fn request_mounted_native_timer_rearm() {
    let now = monotonic_time_100ns();
    crate::driver_launch::publish_mounted_native_block_wake(now);
    request_mounted_native_timer_rearm_after_service();
}

pub(crate) fn request_mounted_native_timer_rearm_after_service() {
    MOUNTED_NATIVE_TIMER_REARM_DEMAND.publish();
}

unsafe fn rearm_requested_mounted_native_timer(handler: &ExecNtHandler) {
    if DELAY_TIMER_HANDLER.load(Ordering::Relaxed) == 0
        || DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire) != DELAY_TIMER_IRQ_ACTIVE
        || SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0
    {
        return;
    }
    if !MOUNTED_NATIVE_TIMER_REARM_DEMAND.is_pending() {
        return;
    }
    let claimable = if driver_launch::mounted_native_block_next_deadline(monotonic_time_100ns()).is_some() {
        Some(true)
    } else {
        crate::mounted_volume::mounted_sector_claimable()
    };
    let Some(attempt) = MOUNTED_NATIVE_TIMER_REARM_DEMAND.begin(claimable) else { return };
    let outcome = delay_timer_rearm(handler);
    let _ = attempt.finish(outcome);
}

/// Resolve the active process handle table for a win32k Event handle operation.
/// KeStackAttachProcess changes this table without changing the original IPC caller.
fn resolve_win32k_event_handle_pi(
    handler: &ExecNtHandler,
    channel: &spawn_hosts::PumpChannel,
    original_pi: usize,
) -> Result<usize, u32> {
    let invalid = nt_process::STATUS_INVALID_HANDLE;
    let logical = channel.logical_caller.ok_or(invalid)?;
    if !handler.validate_provider_logical_caller(logical)
        || logical.pi() != original_pi
        || logical.pi() as u64 != channel.client_pi
        || logical.process().generation !=
            nt_user_host::process_identity::ProcessGeneration::Hosted(channel.client_generation)
    {
        return Err(invalid);
    }
    let active = unsafe { crate::win32k_glue::current_query_process(logical, channel.pml4) }
        .ok_or(invalid)?;
    if handler.pm_pid_for_pi(active.pi) != Some(active.process.pid)
        || handler.hosted_process_generation(active.pi)
            != match active.process.generation {
                nt_user_host::process_identity::ProcessGeneration::Hosted(generation) => Some(generation),
                _ => None,
            }
    {
        return Err(invalid);
    }
    Ok(active.pi)
}

/// Route kernel Event requests through their retained activation; hosted requests use the live handler.
/// The nested component pump is serialized with native dispatch, so no second handler pointer or
/// lock domain is introduced. GUI redrive remains deferred until the outer dispatch can resume.
pub(crate) fn service_win32k_projected_event_set(
    handler: &mut ExecNtHandler,
    body: u64,
) -> (i32, u64, u64, u64) {
    match handler.provider_set_event(body) {
        Ok((previous, _id, index, _kind)) => {
            if !previous {
                let _ = unsafe { crate::wait_wake_event_set(index, handler) };
                let current = handler
                    .provider_read_event(body)
                    .expect("newly signalled provider Event lost its canonical identity");
                (0, u64::from(previous), u64::from(current), 0)
            } else {
                (0, 1, 1, 0)
            }
        }
        Err(status) => (status as i32, 0, 0, 0),
    }
}

pub(crate) fn service_win32k_projected_event_dereference(
    handler: &mut ExecNtHandler,
    body: u64,
) -> (i32, u64, u64, u64) {
    handler
        .provider_dereference_event(body)
        .map(|count| (0, count as u64, 0, 0))
        .unwrap_or_else(|status| (status as i32, 0, 0, 0))
}

pub(crate) fn service_win32k_projected_event_reclaim(
    handler: &mut ExecNtHandler,
    op: u64,
    first: u64,
    second: u64,
) -> (i32, u64, u64, u64) {
    match op {
        crate::win32k_subsystem::W32_EVENT_OP_DRAIN_RECLAIM => handler
            .pending_event_provider_reclaim()
            .map(|(id, body)| (0, id, body, 0))
            .unwrap_or((0, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_ACK_RECLAIM => handler
            .complete_event_provider_reclaim(first, second)
            .map(|()| (0, 0, 0, 0))
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        _ => (nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0),
    }
}

pub(crate) unsafe fn service_win32k_event_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    message_info: u64,
    op: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> (i32, u64, u64, u64) {
    const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
    const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;
    if op == crate::win32k_subsystem::W32_EVENT_OP_CREATE_NAMED {
        return service_win32k_named_event_request(channel, reply_cap, badge, message_info,
            arg1, arg2, arg3);
    }
    if channel.kernel_caller.is_some() {
        return kernel_provider_activation::service_event(
            channel,
            nt_user_host::provider_kernel_activation::KernelProviderServiceEnvelope {
                badge,
                message_info,
                reply_cap,
            },
            op,
            arg1,
            arg2,
            arg3,
        );
    }
    let client_pi = channel.client_pi;
    let client_generation = channel.client_generation;
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler_ptr.is_null() {
        return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
    }
    let handler = &mut *handler_ptr;
    let provider_scoped = matches!(
        op,
        crate::win32k_subsystem::W32_SYNC_OP_PUBLISH
            | crate::win32k_subsystem::W32_SYNC_OP_RELEASE_SEMAPHORE
            | crate::win32k_subsystem::W32_SYNC_OP_RELEASE_MUTANT
            | crate::win32k_subsystem::W32_SYNC_OP_RETIRE
            | crate::win32k_subsystem::W32_SYNC_OP_ACK_RETIREMENT
            | crate::win32k_subsystem::W32_SYNC_OP_QUERY
            |
        crate::win32k_subsystem::W32_EVENT_OP_PUBLISH_LOCAL
            | crate::win32k_subsystem::W32_EVENT_OP_RETIRE_LOCAL
            | crate::win32k_subsystem::W32_EVENT_OP_ACK_LOCAL_RETIREMENT
            | crate::win32k_subsystem::W32_EVENT_OP_SET_LOCAL
            | crate::win32k_subsystem::W32_EVENT_OP_RESET_LOCAL
            | crate::win32k_subsystem::W32_EVENT_OP_CLEAR_LOCAL
            | crate::win32k_subsystem::W32_EVENT_OP_PULSE_LOCAL
            | crate::win32k_subsystem::W32_EVENT_OP_READ_LOCAL
            | crate::win32k_subsystem::W32_TIMER_OP_PUBLISH_LOCAL
            | crate::win32k_subsystem::W32_TIMER_OP_RETIRE_LOCAL
            | crate::win32k_subsystem::W32_TIMER_OP_ACK_LOCAL_RETIREMENT
            | crate::win32k_subsystem::W32_TIMER_OP_SET_LOCAL
            | crate::win32k_subsystem::W32_TIMER_OP_CANCEL_LOCAL
            | crate::win32k_subsystem::W32_TIMER_OP_READ_LOCAL
    );
    let pi = if provider_scoped {
        0
    } else {
        let Ok(pi) = usize::try_from(client_pi) else {
            return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
        };
        if client_generation == 0
            || handler.pm_pid_for_pi(pi).is_none()
            || handler.hosted_process_generation(pi) != Some(client_generation)
        {
            return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
        }
        pi
    };
    match op {
        crate::win32k_subsystem::W32_SYNC_OP_PUBLISH
        | crate::win32k_subsystem::W32_SYNC_OP_RELEASE_SEMAPHORE
        | crate::win32k_subsystem::W32_SYNC_OP_RELEASE_MUTANT
        | crate::win32k_subsystem::W32_SYNC_OP_RETIRE
        | crate::win32k_subsystem::W32_SYNC_OP_ACK_RETIREMENT
        | crate::win32k_subsystem::W32_SYNC_OP_QUERY => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            let owner = if op == crate::win32k_subsystem::W32_SYNC_OP_RELEASE_MUTANT {
                let Some(caller) = channel.logical_caller else {
                    return (STATUS_INVALID_PARAMETER, 0, 0, 0);
                };
                if !handler.validate_provider_logical_caller(caller)
                    || caller.pi() as u64 != channel.client_pi
                    || caller.process().generation !=
                        nt_user_host::process_identity::ProcessGeneration::Hosted(channel.client_generation)
                {
                    return (STATUS_INVALID_PARAMETER, 0, 0, 0);
                }
                Some(nt_provider_wait::ProviderWaitOwner {
                    provider_domain: provider.domain,
                    provider_generation: provider.generation,
                    dispatch_id: 1,
                    caller: nt_component_suspension::SuspensionCaller::Hosted(
                        nt_component_suspension::SuspensionHostedClient {
                            client_pi: caller.pi() as u32,
                            client_generation: channel.client_generation,
                            client_tid: u64::from(caller.thread().thread_id()),
                            client_badge: caller.badge(),
                        },
                    ),
                })
            } else {
                None
            };
            service_win32k_provider_sync_request(provider, owner, op, arg1, arg2, arg3)
        }
        crate::win32k_subsystem::W32_EVENT_OP_CREATE => handler
            .provider_create_event(pi, arg1 as u32, arg2 as u32, arg3 != 0)
            .map(|handle| (0, handle, 0, 0))
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_REFERENCE =>
            resolve_win32k_event_handle_pi(handler, channel, pi)
            .and_then(|active_pi| handler.provider_reference_event(active_pi, arg1, arg3 as u32, arg2))
            .map(|(body, id, metadata, granted_access)| {
                (
                    0,
                    body,
                    id.0 .0,
                    (metadata << 32) | u64::from(granted_access),
                )
            })
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_CLOSE =>
            resolve_win32k_event_handle_pi(handler, channel, pi)
            .and_then(|active_pi| handler.provider_close_event(active_pi, arg1))
            .map(|()| (0, 0, 0, 0))
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_DEREFERENCE =>
            service_win32k_projected_event_dereference(handler, arg1),
        crate::win32k_subsystem::W32_EVENT_OP_DRAIN_RECLAIM
        | crate::win32k_subsystem::W32_EVENT_OP_ACK_RECLAIM =>
            service_win32k_projected_event_reclaim(handler, op, arg1, arg2),
        crate::win32k_subsystem::W32_EVENT_OP_RETAIN_POINTER => handler
            .provider_retain_event_pointer(arg1)
            .map(|count| (0, count as u64, 0, 0))
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_SET =>
            service_win32k_projected_event_set(handler, arg1),
        crate::win32k_subsystem::W32_EVENT_OP_RESET => handler
            .provider_reset_event(arg1)
            .map(|previous| (0, u64::from(previous), 0, 0))
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_CLEAR => handler
            .provider_clear_event(arg1)
            .map(|()| (0, 0, 0, 0))
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_PULSE => match handler.provider_pulse_event(arg1) {
            Ok((previous, _id, index, _kind)) => {
                if previous {
                    handler
                        .provider_reset_event(arg1)
                        .expect("provider pulse lost its canonical Event identity");
                    (0, 1, 0, 0)
                } else {
                    let _ = crate::wait_wake_event_pulse(index, handler);
                    (0, 0, 0, 0)
                }
            }
            Err(status) => (status as i32, 0, 0, 0),
        },
        crate::win32k_subsystem::W32_EVENT_OP_READ => handler
            .provider_read_event(arg1)
            .map(|signaled| (0, u64::from(signaled), 0, 0))
            .unwrap_or_else(|status| (status as i32, 0, 0, 0)),
        crate::win32k_subsystem::W32_EVENT_OP_PUBLISH_LOCAL => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            handler
                .provider_publish_local_event(provider, arg1, arg2 as u32, arg3 != 0)
                .map(|(id, metadata)| {
                    (
                        0,
                        id.0.slot().checked_add(1).unwrap_or(0),
                        u64::from(id.0.generation().0),
                        metadata,
                    )
                })
                .unwrap_or_else(|status| (status as i32, 0, 0, 0))
        }
        crate::win32k_subsystem::W32_EVENT_OP_RETIRE_LOCAL => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            handler
                .provider_retire_local_event(provider, arg1)
                .map(|ready| match ready {
                    Some(id) => (
                        0,
                        id.0.slot().checked_add(1).unwrap_or(0),
                        u64::from(id.0.generation().0),
                        0,
                    ),
                    None => (0x0000_0103, 0, 0, 0),
                })
                .unwrap_or_else(|status| (status as i32, 0, 0, 0))
        }
        crate::win32k_subsystem::W32_EVENT_OP_ACK_LOCAL_RETIREMENT => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            let Some(id) = nt_kernel_exec::EventObjectId::from_wire_parts(arg2, arg3) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, 0);
            };
            handler
                .provider_ack_local_event_retirement(
                    provider,
                    arg1,
                    id,
                )
                .map(|()| (0, 0, 0, 0))
                .unwrap_or_else(|status| (status as i32, 0, 0, 0))
        }
        crate::win32k_subsystem::W32_EVENT_OP_SET_LOCAL
        | crate::win32k_subsystem::W32_EVENT_OP_PULSE_LOCAL => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            use nt_user_host::provider_local_event_request::LocalEventRequest;
            let mode = match LocalEventRequest::decode(op, arg1, arg2, arg3) {
                Ok(LocalEventRequest::Set { .. }) => nt_kernel_exec::EventSignalMode::Set,
                Ok(LocalEventRequest::Pulse { .. }) => nt_kernel_exec::EventSignalMode::Pulse,
                Err(status) => return (status as i32, 0, 0, 0),
                _ => unreachable!("local signaling opcode decoded as another operation"),
            };
            crate::provider_local_event::signal(handler, provider, arg1, mode)
                .unwrap_or_else(|status| (status as i32, 0, 0, 0))
        }
        crate::win32k_subsystem::W32_EVENT_OP_RESET_LOCAL => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            handler
                .provider_reset_local_event(provider, arg1)
                .and_then(|previous| handler.provider_read_local_event_with_sequence(provider, arg1)
                    .map(|(_, sequence)| (0, u64::from(previous), 0, sequence)))
                .unwrap_or_else(|status| (status as i32, 0, 0, 0))
        }
        crate::win32k_subsystem::W32_EVENT_OP_CLEAR_LOCAL => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            handler
                .provider_clear_local_event(provider, arg1)
                .and_then(|()| handler.provider_read_local_event_with_sequence(provider, arg1)
                    .map(|(_, sequence)| (0, 0, 0, sequence)))
                .unwrap_or_else(|status| (status as i32, 0, 0, 0))
        }
        crate::win32k_subsystem::W32_EVENT_OP_READ_LOCAL => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            handler
                .provider_read_local_event_with_sequence(provider, arg1)
                .map(|(signaled, sequence)| (0, u64::from(signaled), 0, sequence))
                .unwrap_or_else(|status| (status as i32, 0, 0, 0))
        }
        crate::win32k_subsystem::W32_TIMER_OP_PUBLISH_LOCAL
        | crate::win32k_subsystem::W32_TIMER_OP_RETIRE_LOCAL
        | crate::win32k_subsystem::W32_TIMER_OP_ACK_LOCAL_RETIREMENT
        | crate::win32k_subsystem::W32_TIMER_OP_SET_LOCAL
        | crate::win32k_subsystem::W32_TIMER_OP_CANCEL_LOCAL
        | crate::win32k_subsystem::W32_TIMER_OP_READ_LOCAL => {
            let Some(provider) = crate::current_win32k_provider_domain() else {
                return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
            };
            service_win32k_provider_timer_request(provider, op, arg1, arg2, arg3)
        }
        _ => (STATUS_INVALID_PARAMETER, 0, 0, 0),
    }
}

/// Capture the inline named-Event frame under the exact physical provider job before any
/// namespace or handle effect. The attached process is the target handle table.
unsafe fn service_win32k_named_event_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    name_len: u64,
    sd_len: u64,
    reserved: u64,
) -> (i32, u64, u64, u64) {
    let invalid = nt_process::STATUS_INVALID_HANDLE;
    if reserved != 0 || channel.kernel_caller.is_some() {
        return (nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0);
    }
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_EVENT_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return (status as i32, 0, 0, 0),
    };
    let Some(logical) = channel.logical_caller else { return (invalid as i32, 0, 0, 0) };
    let Some(target) = crate::win32k_glue::current_query_process(logical, channel.pml4)
    else { return (invalid as i32, 0, 0, 0) };
    let capture = match crate::win32k_subsystem::named_event::read_owned(
        (route, dispatch, caller), name_len, sd_len,
    ) {
        Ok(capture) => capture,
        Err(status) => return (status as i32, 0, 0, 0),
    };
    let handler = match registry_live_handler() {
        Ok(handler) => handler,
        Err(status) => return (status as i32, 0, 0, 0),
    };
    if handler.pm_pid_for_pi(target.pi) != Some(target.process.pid)
        || handler.hosted_process_generation(target.pi)
            != match target.process.generation {
                nt_user_host::process_identity::ProcessGeneration::Hosted(generation) => Some(generation),
                _ => None,
            }
    {
        return (invalid as i32, 0, 0, 0);
    }
    handler.provider_create_named_event(target.pi, caller, &capture)
        .map(|(status, handle)| (status as i32, handle, 0, 0))
        .unwrap_or_else(|status| (status as i32, 0, 0, 0))
}

/// Authenticate at the entry adapter, then mutate one exact root-owned sync identity.
/// Release triggers the existing canonical waiter selector after the mutation is visible.
pub(crate) unsafe fn service_win32k_provider_sync_request(
    provider: nt_provider_wait::ProviderDomainIdentity,
    owner: Option<nt_provider_wait::ProviderWaitOwner>,
    op: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> (i32, u64, u64, u64) {
    use crate::win32k_subsystem::*;
    const INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
    let result: Result<(u64, u64, u64), u32> = match op {
        W32_SYNC_OP_PUBLISH => {
            let kind = match arg2 >> 32 {
                1 => nt_provider_wait::ProviderSyncKind::Semaphore {
                    initial_count: arg2 as u32 as i32,
                    limit: arg3 as u32 as i32,
                },
                2 if arg2 as u32 == 0 && arg3 == 0 => nt_provider_wait::ProviderSyncKind::Mutant,
                _ => return (INVALID_PARAMETER, 0, 0, 0),
            };
            crate::provider_dispatcher_backend::publish_sync(provider, arg1, kind)
                .map(|canonical| (canonical.object_id, canonical.object_generation, 0))
        }
        W32_SYNC_OP_RELEASE_SEMAPHORE if arg3 == 0 =>
            crate::provider_dispatcher_backend::release_sync_semaphore(provider, arg1, arg2 as u32 as i32)
                .map(|previous| (previous as u32 as u64, 0, 0)),
        W32_SYNC_OP_RELEASE_MUTANT if arg2 == 0 && arg3 == 0 =>
            owner.ok_or(INVALID_PARAMETER as u32).and_then(|owner|
                crate::provider_dispatcher_backend::release_sync_mutant(provider, arg1, owner))
                .map(|previous| (previous as u32 as u64, 0, 0)),
        W32_SYNC_OP_RETIRE if arg2 == 0 && arg3 == 0 =>
            crate::provider_dispatcher_backend::begin_retire_sync(provider, arg1)
                .map(|retirement| (retirement.canonical.object_id,
                    retirement.canonical.object_generation,
                    retirement.canonical.object_type as u64)),
        W32_SYNC_OP_ACK_RETIREMENT => {
            let kind = match arg3 >> 32 {
                2 => nt_provider_wait::ProviderWaitObjectType::Semaphore,
                7 => nt_provider_wait::ProviderWaitObjectType::Mutant,
                _ => return (INVALID_PARAMETER, 0, 0, 0),
            };
            let canonical = nt_provider_wait::ProviderWaitObject::new(kind, arg2, arg3 as u32 as u64);
            crate::provider_dispatcher_backend::ack_retire_sync(provider, arg1, canonical)
                .map(|()| (0, 0, 0))
        }
        W32_SYNC_OP_QUERY => {
            let kind = match arg3 >> 32 {
                2 => nt_provider_wait::ProviderWaitObjectType::Semaphore,
                7 => nt_provider_wait::ProviderWaitObjectType::Mutant,
                _ => return (INVALID_PARAMETER, 0, 0, 0),
            };
            let canonical = nt_provider_wait::ProviderWaitObject::new(kind, arg2, arg3 as u32 as u64);
            // A kernel-job caller passes its own authenticated owner; a hosted channel passes none.
            let querying = owner.map(|owner| owner.caller);
            crate::provider_dispatcher_backend::snapshot_sync(provider, arg1, canonical)
                .and_then(|snapshot| {
                    let (tid, generation) = nt_provider_wait::ProviderSyncQueryOwner::select(
                        snapshot.mutant_owner, querying,
                    ).ok_or(INVALID_PARAMETER as u32)?.words();
                    Ok((snapshot.signal_state as u32 as u64, tid, generation))
                })
        }
        _ => Err(INVALID_PARAMETER as u32),
    };
    match result {
        Ok((out1, out2, out3)) => {
            if matches!(op, W32_SYNC_OP_RELEASE_SEMAPHORE | W32_SYNC_OP_RELEASE_MUTANT) {
                let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
                if let Some(handler) = handler.as_mut() {
                    let mut objects = handler.dispatcher_objects(None);
                    let _ = provider_wait_select_ready(&mut objects);
                } else {
                    let _ = dispatcher_bootstrap::with_provider_objects(|mut objects| {
                        provider_wait_select_ready(&mut objects)
                    });
                }
            }
            (0, out1, out2, out3)
        }
        Err(status) => (status as i32, 0, 0, 0),
    }
}

pub(crate) unsafe fn service_win32k_provider_timer_request(
    provider: nt_provider_wait::ProviderDomainIdentity,
    op: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> (i32, u64, u64, u64) {
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    let result = if let Some(handler) = handler_ptr.as_mut() {
        crate::provider_local_timer_request::dispatch(
            &mut handler.provider_timers, provider, op, arg1, arg2, arg3,
        )
    } else {
        match dispatcher_bootstrap::with_local_timers(|timers| {
            crate::provider_local_timer_request::dispatch(timers, provider, op, arg1, arg2, arg3)
        }) {
            Ok(result) => result,
            Err(status) => Err(status),
        }
    };
    match result {
        Ok(response) => {
            if matches!(
                op,
                crate::win32k_subsystem::W32_TIMER_OP_SET_LOCAL
                    | crate::win32k_subsystem::W32_TIMER_OP_CANCEL_LOCAL
            ) {
                let _ = rearm_registered_delay_timer();
            }
            response
        }
        Err(status) => (status as i32, 0, 0, 0),
    }
}

/// Revalidate retained routing metadata without holding any handler borrow across provider IPC.
pub(crate) unsafe fn validate_provider_logical_caller(
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
) -> bool {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    handler.as_ref().is_some_and(|handler| handler.validate_provider_logical_caller(caller))
}

pub(crate) unsafe fn authenticate_win32k_service_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    expected_mi: u64,
) -> Result<(
    nt_component_suspension::peer_registry::PeerRoute,
    nt_component_suspension::LaneDispatchIdentity,
    nt_process::native_handle::NativeHandleCaller,
), u32> {
    let (route, dispatch) = crate::provider_service_ingress::authenticate(
        channel, reply_cap, badge, mi, expected_mi,
    )?;
    let caller = crate::provider_registry_caller::resolve(channel)?;
    Ok((route, dispatch, caller))
}

pub(crate) unsafe fn service_win32k_gdi_image_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    spare: [u64; 2],
) -> crate::gdi_routed_image_work::SubmitResult {
    use crate::gdi_routed_image_work::SubmitResult;
    let rejected = |stage: &[u8], status: u32| {
        print_str(b"[gdi-image-ingress] rejected stage="); print_str(stage);
        print_str(b" status=0x"); print_hex(status);
        print_str(b" tcb=0x"); print_hex_u64(channel.tcb);
        print_str(b" packet=0x"); print_hex_u64(packet);
        print_str(b" length="); print_u64(length); print_str(b"\n");
        SubmitResult::Ready((status as i32, 0))
    };
    if spare[0] == 0 || spare[1] != 0 {
        return rejected(b"spare", nt_process::STATUS_INVALID_PARAMETER);
    }
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_GDI_LOAD_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return rejected(b"authentication", status),
    };
    if !matches!(crate::win32k_glue::win32k_physical_stack_route_for_channel(
        channel.tcb, channel.fault_ep, reply_cap,
    ), Some((physical_route, physical_dispatch, _, _))
        if physical_route == route && physical_dispatch == dispatch)
    {
        return rejected(b"physical-stack-route", nt_process::STATUS_INVALID_PARAMETER);
    }
    use spawn_hosts::shared_ingress::owner::runtime;
    let source = match runtime::physical_source(route) {
        Ok(source) => source,
        Err(_) => return rejected(b"physical-source", nt_process::STATUS_INVALID_PARAMETER),
    };
    if source.tcb != channel.tcb || source.pml4 != channel.pml4 {
        return rejected(b"physical-vspace", nt_process::STATUS_INVALID_PARAMETER);
    }
    let runtime::PhysicalDomain::Provider { catalog, domain } = source.domain else {
        return rejected(b"provider-kind", nt_process::STATUS_INVALID_PARAMETER);
    };
    if (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() != Some(catalog)
        || !crate::win32k_provider_domain_is_current(domain)
    {
        return rejected(b"provider-generation", nt_process::STATUS_INVALID_PARAMETER);
    }
    print_str(b"[gdi-image-ingress] admitted tcb=0x"); print_hex_u64(channel.tcb);
    print_str(b" packet=0x"); print_hex_u64(packet);
    print_str(b" length="); print_u64(length); print_str(b"\n");
    match nt_fs::installed_image_reader(crate::fs_loader::exec_fs_mount_identity().and_then(
        crate::fs_loader::exec_block_route_kind,
    )) {
        Some(nt_fs::InstalledImageReader::BootReader) => {
            crate::gdi_routed_image_work::submit_routed_gdi_image(
                route, dispatch, reply_cap, caller, source, packet, length, spare[0],
                nt_fs::InstalledImageReader::BootReader,
            )
        }
        Some(nt_fs::InstalledImageReader::MountedVolume) => {
            crate::gdi_routed_image_work::submit_routed_gdi_image(
                route, dispatch, reply_cap, caller, source, packet, length, spare[0],
                nt_fs::InstalledImageReader::MountedVolume,
            )
        }
        None => rejected(b"mount-route", nt_fs::STATUS_DEVICE_NOT_READY),
    }
}

/// Directory-object requests carry only inline IPC words; all authority is reconstructed here.
pub(crate) unsafe fn service_win32k_directory_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    op: u64,
    m1: u64,
    m2: u64,
    m3: u64,
) -> crate::provider_directory_broker::SubmitResult {
    use crate::provider_directory_broker::SubmitResult;
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi, (crate::win32k_subsystem::W32_DIRECTORY_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
    };
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if pointer.is_null() {
        return SubmitResult::Ready((0xC000_00A3u32 as i32, 0, 0, 0));
    }
    crate::provider_directory_broker::dispatch(
        &mut *pointer, route, dispatch, caller, reply_cap, op, m1, m2, m3)
}

/// Create-only Section broker. The provider's packet is data, never caller authority.
pub(crate) unsafe fn service_win32k_section_create_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
    generation: u64,
) -> crate::provider_section_broker::SubmitResult {
    use crate::provider_section_broker::SubmitResult;
    use nt_io_manager::win32k_mm_section_wire as mm_wire;
    if matches!(op, mm_wire::OP_DEREFERENCE | mm_wire::OP_UNMAP | mm_wire::OP_UNMAP_CLIENT) {
        return crate::provider_section_cleanup::service_win32k_section_cleanup_request(
            channel, reply_cap, badge, mi, op, first, second, third,
        );
    }
    let expected_words = if matches!(op,
        crate::provider_section_broker::OP_CREATE | crate::provider_section_broker::OP_CREATE_OBJECT)
        { 5 } else { 4 };
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel,
        reply_cap,
        badge,
        mi,
        (crate::win32k_subsystem::W32_SECTION_CREATE_LABEL << 12) | expected_words,
    ) {
        Ok(owner) => owner,
        Err(status) => {
            print_str(b"[kernel-section-service-failed] stage=authentication op=0x");
            print_hex_u64(op);
            print_str(b" first=0x"); print_hex_u64(first);
            print_str(b" tcb=0x"); print_hex_u64(channel.tcb);
            print_str(b" status=0x"); print_hex(status); print_str(b"\n");
            return SubmitResult::Ready((status as i32, 0, 0, 0));
        }
    };
    if matches!(op, crate::provider_section_broker::OP_CREATE |
        crate::provider_section_broker::OP_CREATE_OBJECT) {
        let bootstrap = match registry_live_handler() {
            Ok(handler) if registered_section_table_for_handler(handler).is_ok() => false,
            Ok(_) => return SubmitResult::Ready((0xC000_00A3u32 as i32, 0, 0, 0)),
            Err(_) if bootstrap_section_table().is_ok()
                && crate::provider_section_broker::bootstrap_caller_admitted(caller) => true,
            Err(_) => return SubmitResult::Ready((0xC000_00A3u32 as i32, 0, 0, 0)),
        };
        let source = match crate::provider_service_ingress::physical_win32k_provider(
            channel, route, dispatch,
        ) {
            Ok(source) => source,
            Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
        };
        return crate::provider_section_broker::submit_capture(
            route, dispatch, caller, reply_cap, source, op, first, second, third,
            generation, bootstrap,
        );
    }
    let handler = match registry_live_handler() {
        Ok(handler) if registered_section_table_for_handler(handler).is_ok() => handler,
        Ok(_) => return SubmitResult::Ready((0xC000_00A3u32 as i32, 0, 0, 0)),
        Err(_) => {
            if bootstrap_section_table().is_err() || op == mm_wire::OP_MAP_CLIENT
                || !crate::provider_section_broker::bootstrap_caller_admitted(caller)
            {
                return SubmitResult::Ready((0xC000_00A3u32 as i32, 0, 0, 0));
            }
            let physical = match crate::provider_service_ingress::physical_win32k_provider(
                channel, route, dispatch,
            ) {
                Ok(physical) => physical,
                Err(status) => return SubmitResult::Ready((status as i32, 0, 0, 0)),
            };
            if matches!(op, mm_wire::OP_REFERENCE | mm_wire::OP_MAP) {
                if third != 0 || (op == mm_wire::OP_REFERENCE && second != 0) {
                    return SubmitResult::Ready((nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0));
                }
                let result = match op {
                    mm_wire::OP_REFERENCE => crate::provider_mm_section_objects::reference(
                        core::ptr::null_mut(), first, physical).map(|count| (count, 0)),
                    mm_wire::OP_MAP => crate::provider_mm_section_objects::map(
                        core::ptr::null_mut(), first, physical, second, caller),
                    _ => unreachable!(),
                };
                return SubmitResult::Ready(match result {
                    Ok((first, second)) => (0, first, second, 0),
                    Err(status) => (status as i32, 0, 0, 0),
                });
            }
            return crate::provider_section_broker::submit_bootstrap(
                route, dispatch, caller, physical, op, first, second, third, None, 0,
            );
        }
    };
    if matches!(op, mm_wire::OP_REFERENCE | mm_wire::OP_MAP | mm_wire::OP_MAP_CLIENT)
    {
        if (op != mm_wire::OP_MAP_CLIENT && third != 0)
            || (op == mm_wire::OP_REFERENCE && second != 0)
        {
            return SubmitResult::Ready((nt_process::STATUS_INVALID_PARAMETER as i32, 0, 0, 0));
        }
        let physical = match spawn_hosts::shared_ingress::owner::runtime::physical_source(route) {
            Ok(physical) => physical,
            Err(_) => {
                print_str(b"[kernel-section-service-failed] stage=physical-source op=0x");
                print_hex_u64(op);
                print_str(b" first=0x"); print_hex_u64(first); print_str(b"\n");
                return SubmitResult::Ready((nt_process::STATUS_INVALID_HANDLE as i32, 0, 0, 0));
            }
        };
        let handler = handler as *mut ExecNtHandler;
        if op == mm_wire::OP_MAP {
            return crate::provider_section_map_work::submit(
                &mut *handler, channel, route, dispatch, caller, physical, first, second);
        }
        let result = match op {
            mm_wire::OP_REFERENCE => crate::provider_mm_section_objects::reference(handler, first, physical)
                .map(|count| (count, 0)),
            mm_wire::OP_MAP_CLIENT => crate::provider_mm_section_objects::map_client(
                handler, first, physical, second, third >> 8, (third & 0xff) as u32),
            _ => unreachable!(),
        };
        return SubmitResult::Ready(match result {
            Ok((first, second)) => (0, first, second, 0),
            Err(status) => (status as i32, 0, 0, 0),
        });
    }
    crate::provider_section_broker::submit(
        handler, route, dispatch, caller, op, first, second, third, None, 0, reply_cap,
    )
}

pub(crate) unsafe fn service_win32k_section_map_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
    generation: u64,
) -> Option<(i32, u64, u64, u64)> {
    let expected_words = if op == crate::provider_section_map_broker::OP_MAP { 5 } else { 4 };
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel,
        reply_cap,
        badge,
        mi,
        (crate::win32k_subsystem::W32_SECTION_MAP_LABEL << 12) | expected_words,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some((status as i32, 0, 0, 0)),
    };
    let handler = match registry_live_handler() {
        Ok(handler) if handler.loop_ctx.is_some() => handler,
        _ => return Some((0xC000_00A3u32 as i32, 0, 0, 0)),
    };
    if op == crate::provider_section_map_broker::OP_MAP {
        let source = match crate::provider_service_ingress::physical_win32k_provider(
            channel, route, dispatch,
        ) {
            Ok(source) => source,
            Err(status) => return Some((status as i32, 0, 0, 0)),
        };
        return crate::provider_section_map_broker::submit_map(
            route, dispatch, caller, reply_cap, source, first, second, third, generation,
        );
    }
    Some(crate::provider_section_map_broker::dispatch(
        handler, route, dispatch, caller, op, first, second, third,
    ))
}

pub(crate) unsafe fn service_win32k_section_unmap_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
) -> (i32, u64, u64, u64) {
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel,
        reply_cap,
        badge,
        mi,
        (crate::win32k_subsystem::W32_SECTION_UNMAP_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return (status as i32, 0, 0, 0),
    };
    let handler = match registry_live_handler() {
        Ok(handler) if handler.loop_ctx.is_some() => handler,
        _ => return (0xC000_00A3u32 as i32, 0, 0, 0),
    };
    crate::provider_section_unmap_broker::dispatch(
        handler, route, dispatch, caller, op, first, second, third,
    )
}

/// Capture and release a canonical subject for one exact win32k Object Manager parse job.
pub(crate) unsafe fn service_win32k_subject_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    op: u64,
    first: u64,
    second: u64,
    third: u64,
    generation: u64,
) -> Option<(i32, u64, u64, u64)> {
    let expected_mi = (crate::win32k_subsystem::W32_SUBJECT_LABEL << 12)
        | if op == 4 { 5 } else { 4 };
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel,
        reply_cap,
        badge,
        mi,
        expected_mi,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some((status as i32, 0, 0, 0)),
    };
    let caller = if channel.logical_caller.is_some() {
        match with_provider_process_manager(|pm| {
            pm.capture_native_handle_caller(caller.original_thread(), nt_types::AccessMode::UserMode)
        }) {
            Ok(caller) => caller,
            Err(status) => return Some((status as i32, 0, 0, 0)),
        }
    } else {
        caller
    };
    if op == 4 {
        let source = match crate::provider_service_ingress::physical_win32k_provider(
            channel, route, dispatch,
        ) {
            Ok(source) => source,
            Err(status) => return Some((status as i32, 0, 0, 0)),
        };
        return crate::provider_win32k_subject::submit_assign(
            route, dispatch, caller, reply_cap, source, first, second, third, generation,
        ).map(|status| (status, 0, 0, 0));
    }
    Some(crate::provider_win32k_subject::dispatch(route, dispatch, caller, op, first, second, third))
}

pub(crate) unsafe fn service_win32k_file_close_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    handle: u64,
    spare: [u64; 3],
) -> crate::hosted_routed_file_close_work::SubmitResult {
    use crate::hosted_routed_file_close_work::SubmitResult;
    if spare != [0; 3] {
        return SubmitResult::Ready(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    let caller = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi, (crate::win32k_subsystem::W32_FILE_CLOSE_LABEL << 12) | 4,
    ) {
        Ok((_, _, caller)) => caller,
        Err(status) => return SubmitResult::Ready(status as i32),
    };
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return SubmitResult::Ready(0xC000_00A3u32 as i32);
    }
    crate::hosted_routed_file_close_work::submit(channel, caller, handle)
}

pub(crate) unsafe fn service_win32k_section_close_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    handle: u64,
    previous_mode: u64,
    spare: [u64; 2],
) -> i32 {
    if previous_mode > 1 || spare != [0; 2] {
        return nt_process::STATUS_INVALID_PARAMETER as i32;
    }
    let (_, _, caller) = match authenticate_win32k_service_request(
        channel,
        reply_cap,
        badge,
        mi,
        (crate::win32k_subsystem::W32_SECTION_CLOSE_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return status as i32,
    };
    let handler = match registry_live_handler() {
        Ok(handler) if handler.loop_ctx.is_some() => handler,
        _ => return 0xC000_00A3u32 as i32, // STATUS_DEVICE_NOT_READY
    };
    let caller = if previous_mode != 0 {
        if channel.logical_caller.is_none() {
            return nt_process::STATUS_INVALID_PARAMETER as i32;
        }
        match handler.pm.capture_native_handle_caller(
            caller.original_thread(),
            nt_types::AccessMode::UserMode,
        ) {
            Ok(caller) => caller,
            Err(status) => return status as i32,
        }
    } else {
        caller
    };
    if let Err(status) = handler.pm.lookup_native_section_handle(caller, handle) {
        return status as i32;
    }
    match handler.pm.close_native_handle(caller, handle) {
        Ok(closed) => {
            handler.release_handle_object(closed.into_object());
            0
        }
        Err(nt_process::native_handle::NativeCloseError::Status(status)) => status as i32,
        Err(nt_process::native_handle::NativeCloseError::BugCheck { code, parameters }) => {
            crate::provider_bugcheck::report(code, parameters)
        }
    }
}

pub(crate) unsafe fn service_win32k_file_create_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    spare: [u64; 2],
) -> Option<nt_io_manager::io_create_file_reply::IoCreateFileReply> {
    use nt_io_manager::io_create_file_reply::IoCreateFileReply;
    let rejected = |status| Some(IoCreateFileReply::Rejected { status });
    if spare[0] == 0 || spare[1] != 0 {
        return rejected(nt_process::STATUS_INVALID_PARAMETER);
    }
    let (route, dispatch, _) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi, (crate::win32k_subsystem::W32_FILE_CREATE_LABEL << 12) | 4,
    ) {
        Ok(authenticated) => authenticated,
        Err(status) => return rejected(status),
    };
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return rejected(0xC000_00A3);
    }
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return rejected(status),
    };
    crate::driver_launch::service_win32k_io_create_file(
        channel, route, dispatch, reply_cap, source, packet, length, spare[0],
    )
}

pub(crate) unsafe fn service_win32k_file_query_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    handle: u64,
    spare: u64,
    generation: u64,
) -> Option<i32> {
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi, (crate::win32k_subsystem::W32_FILE_QUERY_LABEL << 12) | 5,
    ) { Ok(owner) => owner, Err(status) => return Some(status as i32) };
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) { Ok(source) => source, Err(status) => return Some(status as i32) };
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return Some(0xC000_00A3u32 as i32);
    }
    crate::driver_launch::service_win32k_file_query(
        route, dispatch, caller, reply_cap, source, packet, length, handle, spare, generation,
    )
}

pub(crate) unsafe fn service_win32k_file_read_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    handle: u64,
    reserved: u64,
    generation: u64,
) -> Option<i32> {
    if reserved != 0 {
        return Some(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi, (crate::win32k_subsystem::W32_FILE_READ_LABEL << 12) | 5,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some(status as i32),
    };
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return Some(status as i32),
    };
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return Some(0xC000_00A3u32 as i32);
    }
    crate::driver_launch::service_win32k_file_read(
        route, dispatch, caller, reply_cap, source, packet, length, handle, generation,
    )
}

pub(crate) unsafe fn service_win32k_file_read_completion(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    token: u64,
    handle: u64,
    reserved1: u64,
    reserved2: u64,
) -> i32 {
    if reserved1 != 0 || reserved2 != 0 {
        return nt_process::STATUS_INVALID_PARAMETER as i32;
    }
    if let Err(status) = authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_FILE_READ_COMPLETION_LABEL << 12) | 4,
    ) {
        return status as i32;
    }
    crate::driver_launch::service_win32k_file_read_completion(channel, token, handle)
}

pub(crate) unsafe fn service_win32k_file_read_release(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    token: u64,
    handle: u64,
    reserved1: u64,
    reserved2: u64,
) -> i32 {
    if reserved1 != 0 || reserved2 != 0 {
        return nt_process::STATUS_INVALID_PARAMETER as i32;
    }
    if let Err(status) = authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_FILE_READ_RELEASE_LABEL << 12) | 4,
    ) {
        return status as i32;
    }
    crate::driver_launch::service_win32k_file_read_release(channel, token, handle)
}

pub(crate) unsafe fn service_win32k_file_ioctl_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    handle: u64,
    reserved: u64,
    generation: u64,
) -> Option<i32> {
    if reserved != 0 {
        return Some(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    let (route, dispatch, caller) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi, (crate::win32k_subsystem::W32_FILE_IOCTL_LABEL << 12) | 5,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some(status as i32),
    };
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return Some(status as i32),
    };
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return Some(0xC000_00A3u32 as i32);
    }
    crate::driver_launch::service_win32k_file_ioctl(
        route, dispatch, caller, reply_cap, source, packet, length, handle, generation,
    )
}

pub(crate) unsafe fn service_win32k_file_ioctl_completion(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    token: u64,
    handle: u64,
    reserved1: u64,
    reserved2: u64,
) -> i32 {
    if reserved1 != 0 || reserved2 != 0 {
        return nt_process::STATUS_INVALID_PARAMETER as i32;
    }
    if let Err(status) = authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_FILE_IOCTL_COMPLETION_LABEL << 12) | 4,
    ) {
        return status as i32;
    }
    crate::driver_launch::service_win32k_file_ioctl_completion(channel, token, handle)
}

pub(crate) unsafe fn service_win32k_file_ioctl_release(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    token: u64,
    handle: u64,
    reserved1: u64,
    reserved2: u64,
) -> i32 {
    if reserved1 != 0 || reserved2 != 0 {
        return nt_process::STATUS_INVALID_PARAMETER as i32;
    }
    if let Err(status) = authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_FILE_IOCTL_RELEASE_LABEL << 12) | 4,
    ) {
        return status as i32;
    }
    crate::driver_launch::service_win32k_file_ioctl_release(channel, token, handle)
}

pub(crate) unsafe fn service_win32k_source_ioctl_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    provider_stack_pointer: u64,
    reserved2: u64,
    packet_generation: u64,
) -> Option<i32> {
    if provider_stack_pointer == 0 || reserved2 != 0 {
        return Some(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    let (route, dispatch, _) = match authenticate_win32k_service_request(
        channel,
        reply_cap,
        badge,
        mi,
        (crate::win32k_subsystem::W32_SOURCE_IOCTL_LABEL << 12) | 5,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some(status as i32),
    };
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return Some(status as i32),
    };
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() {
        return Some(0xC000_00A3u32 as i32);
    }
    crate::driver_launch::service_win32k_source_ioctl(
        channel, reply_cap, packet, length, provider_stack_pointer, packet_generation, source, handler,
    )
}

pub(crate) unsafe fn service_win32k_source_pnp_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    stack_pointer: u64,
    reserved: u64,
    packet_generation: u64,
) -> Option<i32> {
    if reserved != 0 { return Some(nt_process::STATUS_INVALID_PARAMETER as i32); }
    let (route, dispatch, _) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_SOURCE_PNP_LABEL << 12) | 5,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some(status as i32),
    };
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return Some(status as i32),
    };
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() { return Some(0xC000_00A3u32 as i32); }
    crate::driver_launch::service_win32k_source_pnp(
        channel, reply_cap, packet, length, stack_pointer, packet_generation, source, handler,
    )
}

pub(crate) unsafe fn service_win32k_source_fsd_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    stack_pointer: u64,
    packet_generation: u64,
) -> Option<i32> {
    let (route, dispatch, _) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_SOURCE_FSD_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return Some(status as i32),
    };
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return Some(status as i32),
    };
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() { return Some(0xC000_00A3u32 as i32); }
    crate::driver_launch::service_win32k_source_fsd(
        channel, reply_cap, packet, length, stack_pointer, packet_generation, source, handler,
    )
}

pub(crate) unsafe fn service_win32k_source_armed_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    length: u64,
    spare: [u64; 2],
) -> Option<i32> {
    if spare[0] == 0 || spare[1] != 0 {
        return Some(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    let (route, dispatch, _) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_SOURCE_ARMED_LABEL << 12) | 4,
    ) {
        Ok(authenticated) => authenticated,
        Err(status) => return Some(status as i32),
    };
    let source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return Some(status as i32),
    };
    crate::driver_launch::service_win32k_source_armed(
        route, dispatch, reply_cap, source, packet, length, spare[0],
    )
}

pub(crate) unsafe fn service_win32k_file_query_delivered(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet: u64,
    handle: u64,
    retained: Option<spawn_hosts::GuiCopyoutPending>,
    spare: [u64; 2],
    effect_entered: &mut bool,
) -> Result<i32, spawn_hosts::GuiCopyoutPending> {
    let mut stale_or_initial_error = |status| {
        if let Some(mut owner) = retained {
            *effect_entered = true;
            owner.capture_state = spawn_hosts::GuiCopyoutCaptureState::Stale;
            Err(owner)
        } else {
            Ok(status)
        }
    };
    if spare != [0; 2] {
        return stale_or_initial_error(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    let (route, dispatch, _) = match authenticate_win32k_service_request(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL << 12) | 4,
    ) {
        Ok(owner) => owner,
        Err(status) => return stale_or_initial_error(status as i32),
    };
    let physical_source = match crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        Ok(source) => source,
        Err(status) => return stale_or_initial_error(status as i32),
    };
    if retained.is_some_and(|owner| {
        owner.route != route || owner.dispatch != dispatch
            || owner.physical_source != physical_source
            || owner.reply_cap != reply_cap || owner.badge != badge
            || owner.mi != mi || owner.packet != packet || owner.bytes != 0
            || !owner.matches_channel(channel)
            || !matches!(owner.kind,
                spawn_hosts::GuiCopyoutPendingKind::FileDeliveryAck { handle: saved }
                    if saved == handle)
    }) {
        return stale_or_initial_error(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    let pending = |capture_state, generation| spawn_hosts::GuiCopyoutPending {
        route, dispatch, reply_cap, tcb: channel.tcb,
        client_pi: channel.client_pi, client_generation: channel.client_generation,
        badge, mi, packet, bytes: 0, generation, physical_source, capture_state,
        kind: spawn_hosts::GuiCopyoutPendingKind::FileDeliveryAck { handle },
    };
    match crate::driver_launch::service_win32k_file_query_delivered(
        channel, packet, handle, retained.map(|owner| owner.generation), handler, effect_entered,
    ) {
        crate::driver_launch::FileDeliveryAck::Ready(status) => Ok(status),
        crate::driver_launch::FileDeliveryAck::BusyNoEffect { generation } =>
            Err(pending(spawn_hosts::GuiCopyoutCaptureState::BusyNoEffect, generation)),
        crate::driver_launch::FileDeliveryAck::Stale { generation } =>
            Err(pending(spawn_hosts::GuiCopyoutCaptureState::Stale, generation)),
        crate::driver_launch::FileDeliveryAck::Indeterminate { generation } =>
            Err(pending(spawn_hosts::GuiCopyoutCaptureState::Indeterminate, generation)),
    }
}

pub(crate) unsafe fn service_win32k_file_cancel_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    handle: u64,
    reserved1: u64,
    reserved2: u64,
    reserved3: u64,
) -> Option<i32> {
    if let Err(status) = authenticate_win32k_service_request(
        channel, reply_cap, badge, mi, (crate::win32k_subsystem::W32_FILE_CANCEL_LABEL << 12) | 4,
    ) {
        return Some(status as i32);
    }
    if reserved1 != 0 || reserved2 != 0 || reserved3 != 0 {
        return Some(nt_process::STATUS_INVALID_PARAMETER as i32);
    }
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return Some(0xC000_00A3u32 as i32);
    }
    crate::driver_launch::service_win32k_file_cancel(channel, handle)
}

/// The canonical shared-ingress completion owns final cleanup of unpublished stages.
pub(crate) unsafe fn retire_win32k_directory_route(
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) {
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if pointer.is_null() {
        return;
    }
    crate::provider_directory_broker::retire_completed(&mut *pointer, route, dispatch);
}

pub(crate) unsafe fn retire_win32k_section_create_route(
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) {
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if !pointer.is_null() {
        crate::provider_section_broker::retire_completed(&mut *pointer, route, dispatch);
    }
}

pub(crate) unsafe fn retire_win32k_section_map_route(
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) {
    let pointer = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if !pointer.is_null() {
        crate::provider_section_map_broker::retire_completed(&mut *pointer, route, dispatch);
    }
}

pub(crate) unsafe fn retire_win32k_section_unmap_route(
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) {
    crate::provider_section_unmap_broker::retire_completed(route, dispatch);
}

/// Service Ps queries issued by the win32k component against the canonical Process Manager.
/// Stable EPROCESS/ETHREAD projections cross this boundary; mutable Ps state does not.
pub(crate) unsafe fn service_win32k_ps_request(
    channel: &spawn_hosts::PumpChannel,
    op: u64,
    object: u64,
    value: u64,
) -> (i32, u64, u64, u64) {
    const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
    const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;

    let client_pi = channel.client_pi;
    let client_generation = channel.client_generation;
    let logical_caller = channel.logical_caller;
    if logical_caller.is_some() && channel.kernel_caller.is_some() {
        return (STATUS_INVALID_PARAMETER, 0, 0, 0);
    }
    if matches!(
        op,
        win32k_subsystem::W32_PS_OP_SET_OBJECT_HANDLE_FLAGS
            | win32k_subsystem::W32_PS_OP_QUERY_OBJECT_HANDLE_FLAGS
    ) {
        if (op == win32k_subsystem::W32_PS_OP_SET_OBJECT_HANDLE_FLAGS
            && value > u16::MAX as u64)
            || (op == win32k_subsystem::W32_PS_OP_QUERY_OBJECT_HANDLE_FLAGS && value != 0)
        {
            return (STATUS_INVALID_PARAMETER, 0, 0, 0);
        }
        if let Err(status) = provider_ps_projection::authenticated_target(channel) {
            return (status as i32, 0, 0, 0);
        }
        let caller = match provider_registry_caller::resolve(channel) {
            Ok(caller) => caller,
            Err(status) => return (status as i32, 0, 0, 0),
        };
        if op == win32k_subsystem::W32_PS_OP_QUERY_OBJECT_HANDLE_FLAGS {
            return match with_provider_process_manager(|pm| {
                pm.query_native_object_handle_flag_information(caller, object)
            }) {
                Ok(encoded) => (0, u16::from_le_bytes(encoded) as u64, 0, 0),
                Err(status) => (status as i32, 0, 0, 0),
            };
        }
        let encoded = (value as u16).to_le_bytes();
        let result = with_provider_process_manager(|pm| {
            pm.set_native_object_handle_flag_information(caller, object, &encoded)
        });
        return (result.err().unwrap_or(0) as i32, 0, 0, 0);
    }
    if let Some(caller) = channel.kernel_caller {
        return kernel_provider_activation::service_ps(channel, caller, op, object, value);
    }
    let target = match provider_ps_projection::authenticated_target(channel) {
        Ok(target) => target,
        Err(status) => return (status as i32, 0, 0, 0),
    };
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler_ptr.is_null() {
        return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
    }
    let handler = &mut *handler_ptr;
    let Ok(pi) = usize::try_from(client_pi) else {
        return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
    };
    if logical_caller.is_some_and(|caller| {
        caller.pi() != pi || !handler.validate_provider_logical_caller(caller)
    }) {
        return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
    }
    if client_generation == 0
        || handler.pm_pid_for_pi(pi).is_none()
        || handler.hosted_process_generation(pi) != Some(client_generation)
    {
        return (STATUS_DEVICE_NOT_READY, 0, 0, 0);
    }
    if native_thread_priority::is_priority_effect_op(op) {
        return native_thread_priority::dispatch(handler, op, object, value);
    }
    if op == win32k_subsystem::W32_PS_OP_WAIT_THREAD_IDENTITY {
        if value != 0 { return (STATUS_INVALID_PARAMETER, 0, 0, 0); }
        return match provider_ps_wait::acquire(&mut handler.pm, target, object, client_pi, client_generation) {
            Ok((tid, generation, token)) => (0, tid, generation, token),
            Err(status) => (status as i32, 0, 0, 0),
        };
    }
    if op == win32k_subsystem::W32_PS_OP_RELEASE_THREAD_WAIT {
        if value != 0 { return (STATUS_INVALID_PARAMETER, 0, 0, 0); }
        return match provider_ps_wait::release(&mut handler.pm, target, object) {
            Ok(()) => (0, 0, 0, 0),
            Err(status) => (status as i32, 0, 0, 0),
        };
    }
    provider_ps::dispatch(
        &mut handler.pm,
        op,
        object,
        value,
        |pm, job| unsafe { crate::exec_handler::native_job_bodies::ensure(pm, job) },
        |pm, body| provider_ps_projection::grant(target, pm, body),
    )
}

/// Execute a hosted driver's checked thread-priority request against the same retained
/// PM/native TCB owner as win32k. The caller was authenticated by the driver ingress service.
pub(crate) unsafe fn service_hosted_driver_thread_priority(
    thread: u64,
    priority: i32,
) -> (i32, u64) {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() {
        return (0xC000_00A3u32 as i32, 0);
    }
    let (status, previous, _, _) = native_thread_priority::dispatch(
        &mut *handler,
        win32k_subsystem::W32_PS_OP_SET_THREAD_PRIORITY,
        thread,
        priority as u32 as u64,
    );
    (status, previous)
}

/// Serialized memory-only ownership operation, across the bootstrap-to-live Ps store transfer.
/// No manager borrow may escape the callback or span IPC/reentrant dispatch.
pub(crate) unsafe fn with_provider_process_manager<R>(
    operation: impl FnOnce(&mut nt_process::ProcessManager) -> Result<R, u32>,
) -> Result<R, u32> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() {
        ps_bootstrap::with_process_manager(operation)
    } else {
        operation(&mut (*handler).pm)
    }
}

/// Memory-only paired-store operation. Neither borrow may span provider IPC.
pub(crate) unsafe fn with_provider_security_managers<R>(
    operation: impl FnOnce(&mut nt_process::ProcessManager, &mut nt_security::TokenStore) -> Result<R, u32>,
) -> Result<R, u32> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() {
        ps_bootstrap::with_security_managers(operation)
    } else {
        operation(&mut (*handler).pm, &mut (*handler).token_store)
    }
}

pub(crate) unsafe fn registry_live_handler() -> Result<&'static mut ExecNtHandler, u32> {
    registry_live_handler_pointer()?.as_mut().ok_or(0xc000_00a3)
}

/// Effectful adapters retain a raw execution owner, never a handler borrow across native IPC.
pub(crate) fn registry_live_handler_pointer() -> Result<*mut ExecNtHandler, u32> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() { Err(0xc000_00a3) } else { Ok(handler) }
}

/// Service win32k's Mm imports for the authenticated hosted process generation it is attached
/// to. A secure handle is an opaque executive lease token meaningful only to the matching
/// unsecure call; allocations and frees are the native private-VAD effect on that process.
pub(crate) unsafe fn service_win32k_mm_request(
    client_pi: u64,
    client_generation: u64,
    words: [u64; nt_io_manager::win32k_virtual_memory_wire::WORDS],
) -> (i32, u64, u64) {
    use nt_io_manager::win32k_virtual_memory_wire::VirtualMemoryRequest;
    const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
    const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;

    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler_ptr.is_null() {
        return (STATUS_DEVICE_NOT_READY, 0, 0);
    }
    let handler = &mut *handler_ptr;
    let Ok(pi) = usize::try_from(client_pi) else {
        return (STATUS_DEVICE_NOT_READY, 0, 0);
    };
    if client_generation == 0
        || handler.pm_pid_for_pi(pi).is_none()
        || handler.hosted_process_generation(pi) != Some(client_generation)
    {
        return (STATUS_DEVICE_NOT_READY, 0, 0);
    }
    let Ok(request) = VirtualMemoryRequest::decode(words) else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    let range = |result: Result<(u64, u64), u32>| match result {
        Ok((base, size)) => (0, base, size),
        Err(status) => (status as i32, 0, 0),
    };
    // win32k reports these refusals only as a NULL bitmap or a failed pool section; name the
    // request and the client's VAD occupancy here.
    let refused = |trace: &[u8], base: u64, size: u64, kind: u32, protect: u32, status: u32| {
        static REFUSALS_TRACED: AtomicU64 = AtomicU64::new(0);
        if REFUSALS_TRACED.fetch_add(1, Ordering::Relaxed) >= 32 {
            return;
        }
        print_str(trace);
        print_str(b" pi=");
        print_u64(pi as u64);
        print_str(b" base=0x");
        print_hex_u64(base);
        print_str(b" size=0x");
        print_hex_u64(size);
        print_str(b" type=0x");
        print_hex(kind);
        print_str(b" protect=0x");
        print_hex(protect);
        print_str(b" status=0x");
        print_hex(status);
        print_str(b" vad=");
        print_u64(process_vm_region_map(pi).map_or(0, |map| map.extent_count() as u64));
        print_str(b"/");
        print_u64(crate::VM_REGION_CAPACITY as u64);
        print_str(b"\n");
    };

    match request {
        VirtualMemoryRequest::Secure {
            address,
            size,
            protection,
        } => handler
            .service_win32k_secure_virtual_memory(pi, address, size, protection)
            .map(|handle| (0, handle, 0))
            .unwrap_or_else(|status| {
                // win32k's EngSecureMem reports a refusal as NULL and its callers fail
                // without a message; name the range here.
                static REFUSALS_TRACED: AtomicU64 = AtomicU64::new(0);
                if REFUSALS_TRACED.fetch_add(1, Ordering::Relaxed) < 16 {
                    print_str(b"[win32k-secure-refused] pi=");
                    print_u64(pi as u64);
                    print_str(b" address=0x");
                    print_hex_u64(address);
                    print_str(b" size=0x");
                    print_hex_u64(size);
                    print_str(b" protect=0x");
                    print_hex(protection);
                    print_str(b" status=0x");
                    print_hex(status);
                    print_str(b"\n");
                }
                (status as i32, 0, 0)
            }),
        VirtualMemoryRequest::Unsecure { handle } => handler
            .service_win32k_unsecure_virtual_memory(pi, handle)
            .map_or_else(|status| (status as i32, 0, 0), |()| (0, 0, 0)),
        VirtualMemoryRequest::Allocate {
            base,
            size,
            allocation_type,
            protection,
        } => range(
            handler
                .service_win32k_allocate_virtual_memory(pi, base, size, allocation_type, protection)
                .inspect_err(|&status| {
                    refused(b"[win32k-alloc-refused]", base, size, allocation_type, protection, status)
                }),
        ),
        VirtualMemoryRequest::Free {
            base,
            size,
            free_type,
        } => range(
            handler
                .service_win32k_free_virtual_memory(pi, base, size, free_type)
                .inspect_err(|&status| {
                    refused(b"[win32k-free-refused]", base, size, free_type, 0, status)
                }),
        ),
    }
}

/// Service a bounded win32k global-atom request against the executive-lifetime native atom table.
pub(crate) unsafe fn service_win32k_atom_request(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    operation: u64,
    value: u64,
) -> (i32, u64) {
    const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
    const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;

    let (route, dispatch) = match crate::provider_service_ingress::authenticate(
        channel, reply_cap, badge, mi,
        (crate::win32k_subsystem::W32_ATOM_LABEL << 12) | 2,
    ) {
        Ok(owner) => owner,
        Err(status) => return (status as i32, 0),
    };
    if let Err(status) = crate::provider_service_ingress::physical_win32k_provider(
        channel, route, dispatch,
    ) {
        return (status as i32, 0);
    }
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler_ptr.is_null() {
        // Before the runtime handler exists, only the exact root-issued kernel activation may
        // mutate the bootstrap owner. A hosted or absent caller needs live generation checks.
        if channel.kernel_caller.is_none() || channel.logical_caller.is_some() {
            return (STATUS_DEVICE_NOT_READY, 0);
        }
    }
    if channel.kernel_caller.is_none() {
        let handler = &mut *handler_ptr;
        let Some(caller) = channel.logical_caller else {
            return (STATUS_DEVICE_NOT_READY, 0);
        };
        if caller.pi() as u64 != channel.client_pi
            || caller.process().generation
                != nt_user_host::process_identity::ProcessGeneration::Hosted(
                    channel.client_generation,
                )
            || !crate::win32k_glue::registry_logical_caller_is_current(channel)
            || !handler.validate_provider_logical_caller(caller)
        {
            return (STATUS_DEVICE_NOT_READY, 0);
        }
        let Ok(pi) = usize::try_from(channel.client_pi) else {
            return (STATUS_DEVICE_NOT_READY, 0);
        };
        if channel.client_generation == 0
            || handler.pm_pid_for_pi(pi).is_none()
            || handler.hosted_process_generation(pi) != Some(channel.client_generation)
        {
            return (STATUS_DEVICE_NOT_READY, 0);
        }
    }

    let mut add_atom = |integer, name| {
        if handler_ptr.is_null() {
            crate::atom_bootstrap::add_kernel_atom(integer, name)
        } else {
            (&mut *handler_ptr).add_kernel_global_atom(integer, name)
        }
    };

    let result = match operation {
        crate::win32k_subsystem::W32_ATOM_OP_ADD_INTEGER => {
            if value > u16::MAX as u64 {
                return (STATUS_INVALID_PARAMETER, 0);
            }
            add_atom(Some(value as u16), &[])
        }
        crate::win32k_subsystem::W32_ATOM_OP_ADD_NAME => {
            let Ok(byte_length) = usize::try_from(value) else {
                return (STATUS_INVALID_PARAMETER, 0);
            };
            if byte_length > nt_kernel_exec::rtl_atom::NAME_CAP * 2 || byte_length & 1 != 0 {
                return (STATUS_INVALID_PARAMETER, 0);
            }
            let name = core::slice::from_raw_parts(
                (crate::win32k_subsystem::WIN32K_JOB_ATOM_VADDR
                    + crate::win32k_subsystem::WIN32K_JOB_ATOM_PAYLOAD_OFF)
                    as *const u16,
                byte_length / 2,
            );
            add_atom(None, name)
        }
        _ => return (STATUS_INVALID_PARAMETER, 0),
    };
    result
        .map(|atom| (0, u64::from(atom)))
        .unwrap_or_else(|status| (status as i32, 0))
}

unsafe fn delay_timer_rearm_after_park(
    handler: &mut ExecNtHandler,
    has_deadline: bool,
) {
    if has_deadline {
        let _ = delay_timer_rearm_and_drain_overdue(handler);
    } else {
        delay_timer_rearm(handler);
    }
}

pub(crate) unsafe fn drain_nested_pump_timer_delivery() -> bool {
    if DELAY_TIMER_HANDLER.load(Ordering::Acquire) == 0 {
        return false;
    }
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler_ptr.is_null() {
        return false;
    }
    // Claim before consuming notifications or constructing references from published pointers.
    let Some(delivery) = TIMER_DELIVERY_GATE.try_enter() else {
        return false;
    };
    let ticks = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::Relaxed);
    if ticks == 0 {
        return false;
    }
    PUMP_TIMER_TICKS_DRAINED.fetch_add(ticks, Ordering::Relaxed);
    delay_timer_interrupt_claimed(&mut *handler_ptr, &delivery);
    let n = SERVICE_DELAY_NESTED_DRAINS.fetch_add(1, Ordering::Relaxed);
    if n < 8 {
        print_str(b"[delay] nested pump drained timer ticks=");
        print_u64(ticks);
        print_str(b"\n");
    }
    true
}

/// Reports queued by bootstrap or a provider belong to ordinary handler maintenance.
/// The existing receive poll is the wake for that pass, but only after the root is free
/// of physical parent/child fences. Keep this at the ordinary receive boundary so a
/// nested provider cannot publish an unserviceable notification timer.
unsafe fn request_committed_report_poll_at_ordinary_receive() {
    if !crate::registry_mutation_work::committed_reports_pending() { return; }
    let turns = parked_turn_snapshot();
    if turns.add_device_exclusive || turns.queued_callback_exclusive
        || held_settlement_owner().is_some()
        || crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
    { return; }
    crate::timer_deadline::expedite_queued_work_receive_poll(monotonic_time_100ns());
}

/// A nested receive may ACK a one-shot while the root still owns the current
/// hosted Reply. Settle that deferred tick in place before using the Reply for
/// a new receive; the caller must not replay its current message or response.
unsafe fn prepare_service_receive(
    handler: &mut ExecNtHandler,
) -> bool {
    // A timer only announces the retained retry. Its exact owner may enter retirement once
    // the ordinary root scope is free, even if a parked turn already consumed the wake.
    if crate::spawn_hosts::shared_ingress::owner::runtime::autonomous_retirement_due()
        && crate::executive_ingress::ordinary_autonomous_retirement_scope()
    {
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let _ = crate::spawn_hosts::shared_ingress::owner::runtime::redrive_autonomous_retirements();
    }
    loop {
        match component_resume::prepare_receive(handler) {
            component_resume::ReceivePreparation::Ready => {
                crate::section_pagein_work::refresh_published_read_wake();
                crate::provider_section_map_work::refresh_published_read_wake();
                crate::section_metadata_work::refresh_published_header_wake();
                pagefile_work::refresh_completed_wake();
                request_committed_report_poll_at_ordinary_receive();
                return arm_root_receive(handler, ReceiveArm::Idle);
            }
            component_resume::ReceivePreparation::PendingDelivery => {
                let ticks = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
                if ticks == 0 { continue; }
                PUMP_TIMER_TICKS_DRAINED.fetch_add(ticks, Ordering::Relaxed);
                delay_timer_interrupt(handler);
            }
        }
    }
}

/// CONNECT and HOOK own their source Replies and provider projections directly. Their nested
/// redrive does not borrow the File handler used by the other hosted work runners.
unsafe fn redrive_nested_hosted_input_work()
    -> Option<nt_component_suspension::NestedChildRedrive> {
    use nt_component_suspension::{fold_nested_child_redrive, NestedChildRedrive as Outcome};
    let mut pass = None;
    if crate::driver_launch::nested_hosted_start_fdo_ready() {
        // A ready row can disappear into another nested pass before selection. No row
        // entered in that case, so it cannot fence the parked parent.
        let outcome = crate::driver_launch::redrive_nested_hosted_start_fdo()
            .unwrap_or(Outcome::Waiting);
        pass = fold_nested_child_redrive(pass, outcome);
        if outcome == Outcome::Progressed { return pass; }
    }
    if crate::driver_launch::nested_hosted_connect_forward_ready() {
        let outcome = Outcome::from(crate::driver_launch::redrive_nested_hosted_connect_forward());
        pass = fold_nested_child_redrive(pass, outcome);
        if outcome == Outcome::Progressed { return pass; }
    }
    if crate::driver_launch::nested_hosted_hook_forward_ready() {
        let outcome = Outcome::from(crate::driver_launch::redrive_nested_hosted_hook_forward());
        pass = fold_nested_child_redrive(pass, outcome);
    }
    pass
}

/// Keep the exact typed result in the enclosing child pass. A certified no-entry
/// START refusal must remain Waiting when the parked parent's decision is made.
unsafe fn redrive_nested_hosted_input_pass(
    pass: &mut Option<nt_component_suspension::NestedChildRedrive>,
) -> bool {
    use nt_component_suspension::{fold_nested_child_redrive, NestedChildRedrive as Outcome};
    let Some(outcome) = redrive_nested_hosted_input_work() else { return false; };
    *pass = fold_nested_child_redrive(*pass, outcome);
    outcome == Outcome::Progressed
}

/// Every time-gated nested runner's retry deadline, the identity of ready nested runners. Each
/// is also an owner in the registry the parked receive arms from (#656).
unsafe fn nested_runner_deadlines() -> [Option<u64>; 7] {
    [
        crate::driver_launch::hosted_win32k_create_capture_next_deadline(),
        crate::driver_launch::win32k_file_query_capture_next_deadline(),
        crate::driver_launch::win32k_async_read_capture_next_deadline(),
        crate::provider_section_broker::nested_next_deadline(),
        crate::provider_section_map_broker::next_deadline(),
        win32k_file_object_device_name_next_deadline(),
        crate::provider_directory_broker::next_deadline(),
    ]
}

/// The work the root can run now with no further event, with each kind's identity (#656).
/// A parked receive polls for it instead of blocking: the root never blocks while work is
/// ready now. Each identity moves only with progress, so a refusal cannot make it spin.
pub(crate) unsafe fn root_work_ready_now(
    handler: &ExecNtHandler,
    turns: &ParkedTurns,
) -> nt_driver_start::ReadyNow {
    let class_startup = crate::driver_launch::nested_hosted_hook_class_startup_retry_identity();
    let nested_runner = (nested_hosted_file_work_ready() || class_startup.is_some()).then(|| {
        let deadlines = nested_runner_deadlines().into_iter()
            .fold(0xcbf2_9ce4_8422_2325u64, |hash, deadline|
                (hash ^ deadline.unwrap_or(u64::MAX)).wrapping_mul(0x100_0000_01b3));
        class_startup.map_or(deadlines, |identity|
            (deadlines ^ identity).wrapping_mul(0x100_0000_01b3))
    });
    nt_driver_start::ReadyNow {
        kept_pumps: crate::driver_launch::with_service_continuations(|services|
            services.ready_identity()),
        nested_runner,
        add_device_child: turns.add_device()
            .and_then(|owner| root_add_device_disposition(handler, owner))
            .and_then(|(disposition, bits)|
                (disposition == nt_driver_start::ParkedAddDeviceDisposition::RunChild)
                    .then_some(bits)),
        deferred_start: parked_turns::deferred_start_ready().then_some(0),
        queued_settlement: queued_settlement_ready(),
        ps_exit_retry: kernel_provider_activation::process_exit_retry_ready_identity(),
        plain_file_restore: crate::driver_launch::plain_file_restore_ready_identity(),
        kept_start_receive: crate::driver_launch::kept_start_receive_ready_identity(),
    }
}

/// Admit a nested pump only when a local runner can advance. Keep this gate beside the
/// runners; a later runner is rechecked after earlier work changes its readiness.
pub(crate) unsafe fn nested_hosted_file_work_ready() -> bool {
    let input = crate::driver_launch::nested_hosted_start_fdo_ready()
        || crate::driver_launch::nested_hosted_connect_forward_ready()
        || crate::driver_launch::nested_hosted_hook_forward_ready();
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return input || crate::provider_section_broker::bootstrap_capture_ready();
    }
    input
        || crate::spawn_hosts::shared_ingress::owner::runtime::nested::source_ioctl_parent_ready()
        || crate::driver_launch::nested_hosted_driver_create_ready()
        || crate::driver_launch::nested_hosted_query_path_ready()
        || crate::driver_launch::nested_hosted_internal_control_ready()
        || crate::driver_launch::nested_hosted_buffered_control_ready()
        || crate::driver_launch::nested_hosted_write_ready()
        || crate::driver_launch::nested_hosted_read_ready()
        || crate::driver_launch::nested_hosted_flush_ready()
        || crate::driver_launch::nested_hosted_query_information_ready()
        || crate::driver_launch::nested_hosted_lower_pnp_ready()
        || crate::driver_launch::nested_hosted_lower_file_ready()
        || crate::driver_launch::nested_hosted_kernel_file_read_query_ready()
        || crate::driver_launch::nested_hosted_win32k_async_read_ready()
        || crate::driver_launch::nested_hosted_file_lifecycle_work_ready()
        || crate::hosted_routed_file_close_work::nested_work_ready()
        || crate::driver_launch::nested_win32k_source_work_ready()
        || crate::provider_section_broker::nested_work_ready()
        || crate::provider_section_map_broker::nested_work_ready()
        || provider_file_objects::device_name_nested_ready()
        || crate::provider_directory_broker::nested_work_ready()
}

// Read-only readiness census for an indeterminate nested child under a Pending CONNECT.
// Bits 0..2: StartFdo, CONNECT, HOOK; 3..20 follow the remaining runners in
// redrive_nested_hosted_file_work, from create through directory broker.
unsafe fn nested_child_ready_bits() -> u64 {
    macro_rules! bit { ($index:expr, $ready:expr) => { u64::from($ready) << $index }; }
    let input = bit!(0, crate::driver_launch::nested_hosted_start_fdo_ready())
        | bit!(1, crate::driver_launch::nested_hosted_connect_forward_ready())
        | bit!(2, crate::driver_launch::nested_hosted_hook_forward_ready());
    if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {
        return input | bit!(18, crate::provider_section_broker::bootstrap_capture_ready());
    }
    input | bit!(3, crate::driver_launch::nested_hosted_driver_create_ready())
        | bit!(4, crate::driver_launch::nested_hosted_query_path_ready())
        | bit!(5, crate::driver_launch::nested_hosted_internal_control_ready())
        | bit!(6, crate::driver_launch::nested_hosted_buffered_control_ready())
        | bit!(7, crate::driver_launch::nested_hosted_write_ready())
        | bit!(8, crate::driver_launch::nested_hosted_read_ready())
        | bit!(9, crate::driver_launch::nested_hosted_flush_ready())
        | bit!(10, crate::driver_launch::nested_hosted_query_information_ready())
        | bit!(11, crate::driver_launch::nested_hosted_lower_pnp_ready())
        | bit!(12, crate::driver_launch::nested_hosted_lower_file_ready())
        | bit!(13, crate::driver_launch::nested_hosted_kernel_file_read_query_ready())
        | bit!(14, crate::driver_launch::nested_hosted_win32k_async_read_ready())
        | bit!(15, crate::driver_launch::nested_hosted_file_lifecycle_work_ready())
        | bit!(16, crate::hosted_routed_file_close_work::nested_work_ready())
        | bit!(17, crate::driver_launch::nested_win32k_source_work_ready())
        | bit!(18, crate::provider_section_broker::nested_work_ready())
        | bit!(19, crate::provider_section_map_broker::nested_work_ready())
        | bit!(21, provider_file_objects::device_name_nested_ready())
        | bit!(20, crate::provider_directory_broker::nested_work_ready())
        | bit!(22, crate::spawn_hosts::shared_ingress::owner::runtime::nested::source_ioctl_parent_ready())
}

/// The inputs of a CONNECT pump's empty child decision (#652): `drive_one_nested_file_child_step`
/// returns `NoReady` when no runner is ready or every ready row was refused admission (or its
/// publication was busy with no effect, which waits on its root-polled owner's own deadline).
pub(crate) unsafe fn local_child_inputs() -> nt_driver_start::LocalChildInputs {
    nt_driver_start::LocalChildInputs {
        ready: nested_child_ready_bits(),
        nested_parked: crate::spawn_hosts::shared_ingress::owner::runtime::nested::parked_parent_generation(),
        admission: crate::driver_launch::hosted_admission_epoch(),
        execution_busy: component_execution_is_busy(),
        fresh_dispatch_busy: component_fresh_dispatch_busy(),
    }
}

unsafe fn trace_nested_child_selection(stage: u64, detail: u64) {
    static COUNT: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    if !crate::driver_launch::hosted_connect_pending_reply_published()
        || COUNT.fetch_add(1, Ordering::Relaxed) >= 18 { return; }
    print_str(b"[connect-nested-child] stage/detail=");
    print_u64(stage); print_str(b"/"); print_hex_u64(detail); print_str(b"\n");
}

unsafe fn trace_nested_child_readiness(stage: u64) {
    if crate::driver_launch::hosted_connect_pending_reply_published() {
        trace_nested_child_selection(stage, nested_child_ready_bits());
    }
}

/// Evidence for one outer-loop child pass under a retained physical parent. A ready runner
/// that reports no progress may have made an uncertain native effect, so it cannot authorize
/// parent restoration without an exact owned completion. The no-ready case checks only owner
/// readiness and enters no runner.
enum NestedChildStepOutcome {
    NoReady,
    Progressed,
    OwnedPending,
    Indeterminate,
}

/// A one-use observation from the outer runner. Only this module can issue it after checking
/// readiness and, when ready, running one selected child. A copyable boolean is not authority
/// to resume a physically parked parent.
#[must_use = "retain until the exact child-work parent is restored or quarantined"]
pub(crate) struct NestedChildStep {
    outcome: NestedChildStepOutcome,
}

pub(crate) enum NestedChildStepDecision {
    RestoreParent,
    Quarantine,
}

impl NestedChildStep {
    pub(crate) fn ran_child(&self) -> bool {
        !matches!(self.outcome, NestedChildStepOutcome::NoReady)
    }

    pub(crate) fn into_decision(self) -> NestedChildStepDecision {
        match self.outcome {
            NestedChildStepOutcome::NoReady | NestedChildStepOutcome::Progressed
            | NestedChildStepOutcome::OwnedPending =>
                NestedChildStepDecision::RestoreParent,
            NestedChildStepOutcome::Indeterminate => NestedChildStepDecision::Quarantine,
        }
    }
}

pub(crate) unsafe fn drive_one_nested_file_child_step() -> NestedChildStep {
    let ready = nested_hosted_file_work_ready();
    crate::provider_directory_broker::trace_token_two_pending(
        b"child", None, u64::from(ready), 0);
    trace_nested_child_readiness(0);
    if !ready {
        return NestedChildStep { outcome: NestedChildStepOutcome::NoReady };
    }
    let observe = crate::driver_launch::hosted_connect_pending_reply_published();
    let before_ready = if observe { nested_child_ready_bits() } else { 0 };
    let before_admission = if observe {
        crate::driver_launch::hosted_admission_counts()
    } else { nt_component_suspension::AdmissionCounts::default() };
    // A nested pass can itself enter another child pass. Preserve that pass's diagnostic slot.
    let outer_site = NESTED_UNCERTAIN_RUNNER_SITE.swap(0, Ordering::AcqRel);
    let (pass, progressed) = redrive_nested_hosted_file_work();
    let uncertain_site = NESTED_UNCERTAIN_RUNNER_SITE.swap(outer_site, Ordering::AcqRel);
    trace_nested_child_selection(1, u64::from(progressed));
    trace_nested_child_readiness(2);
    // A pass whose every tried row was refused admission entered nothing: it waits for a lane
    // and its parent restores. Without progress, any uncertain row makes it uncertain (#427).
    let outcome = match pass.unwrap_or(nt_component_suspension::NestedChildRedrive::Uncertain) {
        nt_component_suspension::NestedChildRedrive::Progressed => NestedChildStepOutcome::Progressed,
        nt_component_suspension::NestedChildRedrive::Waiting => NestedChildStepOutcome::NoReady,
        nt_component_suspension::NestedChildRedrive::OwnedPending => NestedChildStepOutcome::OwnedPending,
        nt_component_suspension::NestedChildRedrive::Uncertain => NestedChildStepOutcome::Indeterminate,
    };
    if observe && matches!(outcome, NestedChildStepOutcome::Indeterminate) {
        trace_uncertain_nested_child_pass(
            uncertain_site, before_ready, nested_child_ready_bits(),
            before_admission,
            crate::driver_launch::hosted_admission_counts(), pass);
    }
    NestedChildStep { outcome }
}

/// Under an unready top File pump, only that pump's captured class source can
/// satisfy the callback's child request. Generic runner progress would consume
/// its one-use observation without advancing the File pump.
unsafe fn drive_one_nested_hook_class_child_step_for_parent_file(row_id: u64) -> NestedChildStep {
    use nt_component_suspension::NestedChildRedrive as Outcome;
    let outcome = match crate::driver_launch::redrive_nested_hosted_hook_class_for_parent_file(row_id) {
        Outcome::Waiting => NestedChildStepOutcome::NoReady,
        Outcome::Progressed => NestedChildStepOutcome::Progressed,
        Outcome::OwnedPending => NestedChildStepOutcome::OwnedPending,
        Outcome::Uncertain => NestedChildStepOutcome::Indeterminate,
    };
    NestedChildStep { outcome }
}

static NESTED_UNCERTAIN_RUNNER_SITE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

fn trace_uncertain_nested_child_pass(
    site: u64, before_ready: u64, after_ready: u64,
    before: nt_component_suspension::AdmissionCounts,
    after: nt_component_suspension::AdmissionCounts,
    pass: Option<nt_component_suspension::NestedChildRedrive>,
) {
    static COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    let pass_code = match pass {
        None => 0,
        Some(nt_component_suspension::NestedChildRedrive::Waiting) => 1,
        Some(nt_component_suspension::NestedChildRedrive::Uncertain) => 2,
        Some(nt_component_suspension::NestedChildRedrive::Progressed) => 3,
        Some(nt_component_suspension::NestedChildRedrive::OwnedPending) => 4,
    };
    print_str(b"[nested-child-uncertain] site/pass/ready-before/ready-after/refused-before/refused-after/admitted-before/admitted-after=");
    print_u64(site); print_str(b"/"); print_u64(pass_code);
    print_str(b"/"); print_hex_u64(before_ready);
    print_str(b"/"); print_hex_u64(after_ready);
    print_str(b"/"); print_u64(before.refusals);
    print_str(b"/"); print_u64(after.refusals);
    print_str(b"/"); print_u64(before.admitted);
    print_str(b"/"); print_u64(after.admitted);
    print_str(b"\n");
}

/// Run one locally ready retained child while the exact parent invocation is parked. A caller
/// can repeat the pass when more work is ready. Each runner checks and claims its retained
/// request before making a native effect.
/// One nested-work pass, as a three-way outcome (#427). Each ready runner tried yields its own
/// result: progressed, refused admission with nothing entered (waiting), or no progress for any
/// other reason (uncertain). `None` means no ready runner was tried; the flag is whether any
/// runner progressed.
pub(crate) unsafe fn redrive_nested_hosted_file_work()
    -> (Option<nt_component_suspension::NestedChildRedrive>, bool) {
    let mut pass = None;
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    if handler.is_null() {
        if redrive_nested_hosted_input_pass(&mut pass) {
            return (pass, true);
        }
        if crate::provider_section_broker::bootstrap_capture_ready() {
            pass = nt_component_suspension::fold_nested_child_redrive(pass,
                nt_component_suspension::NestedChildRedrive::from(
                    crate::provider_section_broker::redrive_nested_ready(core::ptr::null_mut())));
        }
        return (pass, pass == Some(nt_component_suspension::NestedChildRedrive::Progressed));
    }
    // Check each owner immediately before entry. A runner may reserve a large Work frame even
    // when its row is not ready, so never enter a later runner after one has progressed.
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_driver_create_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_driver_create(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_query_path_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_query_path(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_internal_control_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_internal_control(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_buffered_control_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_buffered_control(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_write_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_write(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_read_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_read(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_flush_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_flush(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_query_information_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_query_information(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_lower_pnp_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_lower_pnp(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_lower_file_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_lower_file(handler) }) { return (pass, true); }
    if redrive_nested_hosted_input_pass(&mut pass) {
        return (pass, true);
    }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_kernel_file_read_query_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_kernel_file_read_query(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_win32k_async_read_ready(),
        || unsafe { crate::driver_launch::redrive_nested_hosted_win32k_async_read(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::driver_launch::nested_hosted_file_lifecycle_work_ready(),
        || crate::driver_launch::redrive_nested_hosted_file_lifecycle_work()) { return (pass, true); }
    if nested_runner(&mut pass, crate::hosted_routed_file_close_work::nested_work_ready(),
        || unsafe { crate::hosted_routed_file_close_work::redrive_nested_ready(handler) }) { return (pass, true); }
    if crate::spawn_hosts::shared_ingress::owner::runtime::nested::drain_source_ioctl_parent(handler) {
        return (nt_component_suspension::fold_nested_child_redrive(pass,
            nt_component_suspension::NestedChildRedrive::Progressed), true);
    }
    if nested_runner(&mut pass, !crate::spawn_hosts::shared_ingress::owner::runtime::nested::source_ioctl_parent_retained()
        && crate::driver_launch::nested_win32k_source_work_ready(),
        || unsafe { crate::driver_launch::redrive_nested_win32k_source_work(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::provider_section_broker::nested_work_ready(),
        || unsafe { crate::provider_section_broker::redrive_nested_ready(handler) }) { return (pass, true); }
    if nested_runner(&mut pass, crate::provider_section_map_broker::nested_work_ready(),
        || unsafe { crate::provider_section_map_broker::redrive(&mut *handler) }) { return (pass, true); }
    if nested_runner(&mut pass, provider_file_objects::device_name_nested_ready(),
        || unsafe { provider_file_objects::redrive_device_name() }) { return (pass, true); }
    if nested_runner(&mut pass, crate::provider_directory_broker::nested_work_ready(),
        || unsafe { crate::provider_directory_broker::redrive_nested_ready_outcome(handler) }) { return (pass, true); }
    crate::provider_mm_section_objects::redrive(handler);
    (pass, false)
}

/// The row attempts recorded by the nested runner now running (#427).
static mut NESTED_ROW_ATTEMPTS: Option<nt_component_suspension::NestedChildRedrive> = None;

/// One nested runner's pass over its retained rows, recording each row attempt's own outcome
/// for the runner now running (#427).
pub(crate) unsafe fn nested_ready_pass<R: Into<nt_component_suspension::NestedRowAttempt>>(
    attempts: usize, redrive_one: impl FnMut() -> R,
) -> bool {
    let (progressed, rows) = nt_component_suspension::nested_rows_pass(
        attempts, crate::driver_launch::hosted_admission_counts, redrive_one);
    let recorded = &mut *core::ptr::addr_of_mut!(NESTED_ROW_ATTEMPTS);
    if let Some(rows) = rows { *recorded = nt_component_suspension::fold_nested_child_redrive(*recorded, rows); }
    progressed
}

/// Try one ready nested runner and fold the row attempts it recorded into `pass` (#427). A
/// runner without row passes contributes its typed progress, owned wait, or uncertainty.
#[track_caller]
fn nested_runner<R: Into<nt_component_suspension::NestedChildRedrive>>(
    pass: &mut Option<nt_component_suspension::NestedChildRedrive>,
    ready: bool,
    redrive: impl FnOnce() -> R,
) -> bool {
    if !ready { return false; }
    // Nested passes may recur inside a provider; each runner sees only its own attempts.
    let outer = unsafe { (*core::ptr::addr_of_mut!(NESTED_ROW_ATTEMPTS)).take() };
    let outcome = redrive().into();
    let progressed = outcome == nt_component_suspension::NestedChildRedrive::Progressed;
    let recorded = unsafe {
        core::mem::replace(&mut *core::ptr::addr_of_mut!(NESTED_ROW_ATTEMPTS), outer)
    };
    let runner = recorded.unwrap_or(outcome);
    if runner == nt_component_suspension::NestedChildRedrive::Uncertain {
        let _ = NESTED_UNCERTAIN_RUNNER_SITE.compare_exchange(
            0, u64::from(core::panic::Location::caller().line()),
            Ordering::AcqRel, Ordering::Acquire);
    }
    *pass = nt_component_suspension::fold_nested_child_redrive(*pass, runner);
    progressed
}

pub(crate) unsafe fn watchdog_defer_if_hosted_work_can_run(site: &[u8]) -> bool {
    if crate::WATCHDOG_TRIPPED.load(Ordering::Relaxed) != 1 {
        return false;
    }
    let handler_ptr = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if handler_ptr.is_null() {
        return false;
    }
    let nt_handler = &*handler_ptr;
    let live = live_top_badges(nt_handler);
    let crash_parked = SERVICE_CRASH_PARKED_MASK.load(Ordering::Relaxed);
    let wait_parked = wait_parked_owner_mask(nt_handler);
    let runnable = live & !(crash_parked | wait_parked);
    if runnable == 0 {
        return false;
    }
    if !crate::watchdog_defer_runnable_silence() {
        return false;
    }
    let n = WATCHDOG_RUNNABLE_DEFER_TRACE.fetch_add(1, Ordering::Relaxed);
    if n < 16 {
        print_str(b"[deadman] deferred candidate at ");
        print_str(site);
        print_str(b": runnable-hosted=0x");
        print_hex_u64(runnable);
        print_str(b" live=0x");
        print_hex_u64(live);
        print_str(b" crash=0x");
        print_hex_u64(crash_parked);
        print_str(b" wait=0x");
        print_hex_u64(wait_parked);
        print_str(b"\n");
    }
    true
}

unsafe fn load_hosted_bootstrap_image(
    catalog: &mut nt_exe_image::OwnedHostedImageCatalog<HOSTED_PROCESS_IMAGE_CAP>,
    loaded_images: &mut HostedLoadedImageTable,
    index: usize,
    spec: HostedBootstrapLoadSpec,
) {
    let backing = crate::fs_loader::exec_fs()
        .and_then(|fs| crate::fs_loader::fat_open_path_metadata(&fs, spec.disk_path))
        .filter(|entry| !entry.metadata.is_directory)
        .and_then(|entry| crate::fs_loader::exec_fs_file_identity(entry.metadata.file_id));
    print_str(b"[sec-init] bootstrap-image item=");
    print_u64(index as u64);
    print_str(b" pi=");
    print_u64(spec.image.pi as u64);
    print_str(b" stem=");
    print_str(spec.stem);
    print_str(b" load-begin\n");
    let (pe, va) = load_dll_from_fs(spec.disk_path, spec.stem);
    if let Some(ref image_pe) = pe {
        print_str(b"[sec-init] bootstrap-image item=");
        print_u64(index as u64);
        print_str(b" relocate-begin\n");
        apply_relocations_to_buf(image_pe, va, PE_LOAD_BASE);
        let e_lfanew = core::ptr::read_volatile((va + 0x3c) as *const u32) as u64;
        core::ptr::write_volatile((va + e_lfanew + 0x30) as *mut u64, PE_LOAD_BASE);
        print_str(b"[sec-init] bootstrap-image item=");
        print_u64(index as u64);
        print_str(b" relocate-end\n");
    }
    let loaded = pe.is_some();
    print_str(b"[sec-init] bootstrap-image item=");
    print_u64(index as u64);
    print_str(b" catalog-begin loaded=");
    print_u64(loaded as u64);
    print_str(b" va=0x");
    print_hex((va >> 32) as u32);
    print_hex(va as u32);
    print_str(b"\n");
    register_loaded_hosted_image(catalog, spec.image, loaded)
        .expect("hosted bootstrap image metadata must register once when loaded");
    if loaded {
        let target = nt_exe_image::SpawnTarget::from_image(spec.image);
        catalog.bind_registered_backing(
            target,
            backing.expect("loaded bootstrap image retains its exact mounted File identity"),
        ).expect("bootstrap image File identity must bind its registered generation once");
        catalog.bind_registered_launch_policy(target, spec.allowed_creator)
            .expect("bootstrap creator policy must bind after its exact mounted File");
    }
    print_str(b"[sec-init] bootstrap-image item=");
    print_u64(index as u64);
    print_str(b" loaded-table-begin\n");
    loaded_images
        .register_if_loaded(spec.image, pe, va)
        .expect("loaded hosted executable PE metadata must register once");
    print_str(b"[sec-init] bootstrap-image item=");
    print_u64(index as u64);
    print_str(b" end\n");
}

#[derive(Clone, Copy)]
struct Win32kTokenContext {
    authentication_id: u64,
    user_sid: [u8; win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX],
    user_sid_len: u32,
}

fn win32k_token_context(nt_handler: &ExecNtHandler, pi: usize) -> Win32kTokenContext {
    let authentication_id = nt_handler
        .primary_token_authentication_id_for_pi(pi)
        .map(|luid| luid.low as u64 | ((luid.high as u32 as u64) << 32))
        .unwrap_or(0);
    let mut user_sid = [0u8; win32k_subsystem::WIN32K_TOKEN_USER_SID_MAX];
    let user_sid_len = nt_handler
        .primary_token_user_sid_for_pi(pi, &mut user_sid)
        .unwrap_or(0) as u32;
    Win32kTokenContext {
        authentication_id,
        user_sid,
        user_sid_len,
    }
}

fn registered_gui_dispatch_client(handler: &ExecNtHandler, pi: usize, badge: u64, tid: u64) -> bool {
    let Some(runtime) = handler.thread_runtime.executable_by_badge(badge) else { return false; };
    let Some(thread) = handler.pm.thread_lifetime(tid as nt_process::ThreadId) else { return false; };
    runtime.pi == pi && runtime.tid == tid && !runtime.publication.is_busy()
        && handler.pm.validate_thread_lifetime(thread)
        && handler.capture_process_identity(pi) == Some(runtime.process)
        && runtime.process.pid == thread.process_id()
}

/// Memory-only observation of the exact retained logical caller while its provider callout runs.
/// A canonical body can already be published even before the PM mirror imports the dispatch.
pub(crate) fn callback_client_runtime(
    client: crate::spawn_hosts::UserCallbackClient,
) -> Option<(u64, bool)> {
    let caller = client.logical_caller?;
    let pointer = registry_live_handler_pointer().ok()?;
    let handler = unsafe { &*pointer };
    if !handler.validate_provider_logical_caller(caller)
        || caller.process().pid as u64 != client.pid
        || caller.thread().thread_id() as u64 != client.tid
        || caller.badge() != client.badge
        || handler.capture_process_identity(client.pi as usize) != Some(caller.process())
        || handler.hosted_process_generation(client.pi as usize) != Some(client.generation)
    { return None; }
    let runtime = handler.thread_runtime.executable_by_badge(client.badge)?;
    if runtime.pi != client.pi as usize || runtime.tcb != client.tcb
        || handler.pm.thread_teb(caller.thread().thread_id()) != Some(client.teb)
        || runtime.publication.is_busy()
    { return None; }
    let alias = handler.hosted_gui_thread_teb_alias_for(caller)?;
    let converted = crate::ps_object_backing::read_thread_win32(&handler.pm, caller.thread())
        .ok()? != 0;
    Some((alias, converted))
}

/// Publish the registered provider's GDI resources before real ClientThreadSetup caches the PEB.
/// This does not convert a thread or grant GUI-call authority.
pub(crate) unsafe fn prepare_callback_gdi_projection(
    client: crate::spawn_hosts::UserCallbackClient,
) -> bool {
    if callback_client_runtime(client).is_none() { return false; }
    let Some(caller) = client.logical_caller else { return false; };
    let Ok(pointer) = registry_live_handler_pointer() else { return false; };
    let pi = client.pi as usize;
    let pml4 = (&(*pointer).process_vspaces).get(pi).copied().unwrap_or(0);
    let Ok(process) = (*pointer).pm.query_process_basic(caller.process().pid, u64::MAX) else {
        return false;
    };
    let peb = process.peb_base_address;
    if pml4 == 0 || peb == 0 { return false; }
    let Some(field) = peb.checked_add(0xf8) else { return false; };
    let table = win32k_glue::map_gdi_shared_handle_table_into_client(&mut *pointer, pml4, pi);
    if table == 0 || callback_client_runtime(client).is_none()
        || (&(*pointer).process_vspaces).get(pi).copied() != Some(pml4)
    { return false; }
    if (*pointer).process_memory_write_checked(pi, field, &table.to_le_bytes()).is_err()
        || callback_client_runtime(client).is_none()
        || (&(*pointer).process_vspaces).get(pi).copied() != Some(pml4)
    { return false; }
    record_hosted_client_gdi_mapping(&mut *pointer, pi, table, Some(caller));
    true
}

fn win32k_client_context_for_thread(
    nt_handler: &ExecNtHandler,
    pi: usize,
    badge: u64,
    tid: u64,
    tcb: u64,
    role: Option<HostedThreadRole>,
    teb: u64,
    peb_mirror: u64,
    scratch_base: u64,
) -> win32k_glue::Win32kClientContext {
    let pid = nt_handler.pm_pid_for_pi(pi).unwrap_or(0);
    let token = win32k_token_context(nt_handler, pi);
    win32k_glue::Win32kClientContext {
        logical_caller: nt_handler.capture_provider_logical_caller(pi, tid, badge, tcb),
        pi: pi as u32,
        generation: nt_handler
            .hosted_process_image(pi)
            .map(|image| image.generation)
            .unwrap_or(0),
        pid: pid as u64,
        badge,
        tid,
        tcb,
        eprocess: nt_handler.pm.process_kernel_object(pid).unwrap_or(0),
        ethread: nt_handler
            .pm
            .thread_kernel_object(tid as nt_process::ThreadId)
            .unwrap_or(0),
        role,
        process_role: nt_handler.live_execution_role(pi),
        top_badge: nt_handler.hosted_process_top_badge(pi).unwrap_or(0),
        teb,
        peb_mirror,
        scratch_base,
        token_authentication_id: token.authentication_id,
        token_user_sid: token.user_sid,
        token_user_sid_len: token.user_sid_len,
    }
}

unsafe fn sync_win32k_context_to_process_manager(
    nt_handler: &mut ExecNtHandler,
    expected_pi: usize,
    expected_pid: u64,
    expected_tid: u64,
) -> bool {
    let captured = if expected_pi < MAX_PI {
        win32k_glue::take_suspended_published_win32k_context(
            expected_pi as u32,
            expected_pid,
            expected_tid,
        )
    } else {
        None
    };
    let published = match captured {
        Some(published) => published,
        None => {
            let Some(published) =
                win32k_glue::take_matching_published_win32k_context(expected_pid, expected_tid)
            else {
                return true;
            };
            published
        }
    };
    let pid = if published.pid != 0 {
        published.pid
    } else {
        expected_pid
    };
    let tid = if published.tid != 0 {
        published.tid
    } else {
        expected_tid
    };
    if expected_pid != 0 && pid != expected_pid {
        print_str(b"[win32k-context] ERROR: matched context identity mismatch expected-pid=");
        print_u64(expected_pid);
        print_str(b" actual=");
        print_u64(pid);
        print_str(b"\n");
        return false;
    }

    if pid != 0 && pid <= nt_process::ProcessId::MAX as u64 {
        let pid = pid as nt_process::ProcessId;
        if published.eprocess != 0 {
            if !nt_handler
                .pm
                .publish_process_kernel_object(pid, published.eprocess)
            {
                return false;
            }
        }
        if published.w32process != 0 {
            if !nt_handler.pm.set_process_win32(pid, published.w32process) {
                return false;
            }
            if let Err(status) =
                nt_handler.publish_process_win32_job_membership(pid, published.w32process)
            {
                print_str(b"[ps-job] failed to attach W32PROCESS pid=");
                print_u64(pid as u64);
                print_str(b" status=0x");
                print_hex(status);
                print_str(b"\n");
                return false;
            }
        }
    }
    if tid != 0 && tid <= nt_process::ThreadId::MAX as u64 {
        let tid = tid as nt_process::ThreadId;
        if pid != 0 {
            let Some(client_id) = nt_handler.pm.client_id(tid) else {
                let n = WIN32K_CONTEXT_IMPORT_TRACE.fetch_add(1, Ordering::Relaxed);
                if n < 32 {
                    print_str(b"[win32k-context] ERROR: published TID unknown tid=");
                    print_u64(tid as u64);
                    print_str(b" pid=");
                    print_u64(pid);
                    print_str(b"\n");
                }
                return false;
            };
            if client_id.unique_process as u64 != pid {
                let n = WIN32K_CONTEXT_IMPORT_TRACE.fetch_add(1, Ordering::Relaxed);
                if n < 32 {
                    print_str(b"[win32k-context] ERROR: published TID belongs to pid=");
                    print_u64(client_id.unique_process as u64);
                    print_str(b" expected-pid=");
                    print_u64(pid);
                    print_str(b" tid=");
                    print_u64(tid as u64);
                    print_str(b"\n");
                }
                return false;
            }
        }
        if expected_tid != 0 && tid as u64 != expected_tid {
            let n = WIN32K_CONTEXT_IMPORT_TRACE.fetch_add(1, Ordering::Relaxed);
            if n < 32 {
                print_str(b"[win32k-context] imported published thread expected-tid=");
                print_u64(expected_tid);
                print_str(b" actual-tid=");
                print_u64(tid as u64);
                print_str(b" pid=");
                print_u64(pid);
                print_str(b"\n");
            }
        }
        if published.ethread != 0 {
            if !nt_handler
                .pm
                .publish_thread_kernel_object(tid, published.ethread)
            {
                return false;
            }
        }
        if published.w32thread != 0 {
            let _ = nt_handler.pm.set_thread_win32(tid, published.w32thread);
        }
    }
    true
}

/// Consume the exact provider process-create publication before the initial loader can run.
/// The PM mirror then owns W32PROCESS and will issue the real process-exit callout before
/// provider object finalization. A missing or mismatched publication is an indeterminate
/// post-callout state; callers must retain the process and never invoke create again.
pub(crate) unsafe fn import_early_win32k_process_context(
    nt_handler: &mut ExecNtHandler,
    pi: usize,
    process: nt_types::ProcessIdentity,
    tid: u64,
) -> Option<u64> {
    if nt_handler.capture_process_identity(pi) != Some(process) { return None; }
    let pid = process.pid;
    let tid32 = nt_process::ThreadId::try_from(tid).ok()?;
    let published = win32k_glue::published_win32k_context();
    if published.pid != u64::from(pid) || published.tid != tid
        || published.eprocess == 0 || published.ethread == 0
        || published.eprocess != nt_handler.pm.process_kernel_object(pid).unwrap_or(0)
        || published.ethread != nt_handler.pm.thread_kernel_object(tid32).unwrap_or(0)
        || published.w32process == 0 || published.w32thread != 0
    { return None; }
    if !sync_win32k_context_to_process_manager(nt_handler, pi, u64::from(pid), tid)
        || nt_handler.capture_process_identity(pi) != Some(process)
        || nt_handler.pm.process_win32(pid) != Some(published.w32process)
    { return None; }
    Some(published.w32process)
}

unsafe fn dispatch_win32k_for_client(
    nt_handler: &mut ExecNtHandler,
    ssn: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    caller_sp: u64,
    stack_args: &[u64],
    client: win32k_glue::Win32kClientContext,
) -> (u64, bool) {
    let win32k_glue::Win32kDispatchOutcome::Known { value, completed } =
        win32k_glue::win32k_dispatch_wide(ssn, a0, a1, a2, a3, caller_sp, stack_args, client);
    if sync_win32k_context_to_process_manager(
        nt_handler,
        client.pi as usize,
        client.pid,
        client.tid,
    ) {
        (value, completed)
    } else {
        (0xC000_00A3u32 as u64, false)
    }
}

unsafe fn dispatch_win32k_for_client_with_completion_args(
    nt_handler: &mut ExecNtHandler,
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
    client: win32k_glue::Win32kClientContext,
    dispatch_return: &mut Option<nt_user_callback::DispatchReturn>,
    pre_entry_busy: &mut Option<win32k_glue::Win32kPreEntryBusyReceipt>,
    dispatch_entered: &mut bool,
    dispatch_context: &mut Option<nt_user_callback::DispatchContext>,
) -> (u64, bool) {
    let result = win32k_glue::win32k_dispatch_wide_with_return_receipt(
        dispatch_id,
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
        dispatch_entered,
        dispatch_context,
    );
    *dispatch_return = result.dispatch_return;
    *pre_entry_busy = result.pre_entry_busy;
    let win32k_glue::Win32kDispatchOutcome::Known { value, completed } = result.outcome;
    if result.pre_entry_busy.is_some() {
        // No provider entered and no win32k context changed. Preserve the exact
        // refusal so root can return its retained physical Call and Reply.
        return (value, completed);
    }
    if sync_win32k_context_to_process_manager(
        nt_handler,
        client.pi as usize,
        client.pid,
        client.tid,
    ) {
        (value, completed)
    } else {
        (0xC000_00A3u32 as u64, false)
    }
}

unsafe fn post_winlogon_second_sas_after_welcome_drain(
    logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pi: usize,
    generation: u64,
    badge: u64,
    current_tid: u64,
    current_tcb: u64,
    current_role: Option<HostedThreadRole>,
    process_role: Option<nt_exe_image::HostedProcessRole>,
    top_badge: u64,
    main_tid: u64,
    pid: u64,
    client_teb: u64,
    peb_mirror: u64,
    scratch_base: u64,
    token: Win32kTokenContext,
) -> bool {
    let sas1 = WINLOGON_SAS1_RETRIEVED.load(Ordering::Relaxed);
    let sas2 = WINLOGON_SAS2_INJECTED.load(Ordering::Relaxed);
    let paint_now = win32k_glue::real_wm_paint_callback_returns();
    let paint_at_sas1 = WINLOGON_PAINT_RETURNS_AT_SAS1.load(Ordering::Relaxed);
    let paint_hwnd = win32k_glue::last_real_wm_paint_hwnd();
    let paint_pwnd = if paint_hwnd != 0 {
        winlogon_pwnd_for_hwnd(paint_hwnd)
    } else {
        0
    };
    if process_role != Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
        || badge != top_badge
        || current_tid == 0
        || main_tid != current_tid
        || sas1 == 0
        || sas2 != 0
    {
        return false;
    }
    if paint_now <= paint_at_sas1 {
        return false;
    }
    if paint_pwnd == 0 {
        return false;
    }

    let session = core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_SESSION) as *const u64,
    );
    let mut logon_state = 0u32;
    if session != 0 {
        const WLSESSION_LOGONSTATE_OFF: u64 = 0x118;
        let mut bytes = [0u8; 4];
        if img_spawn::smss_copyin(session + WLSESSION_LOGONSTATE_OFF, &mut bytes) {
            logon_state = u32::from_le_bytes(bytes);
        }
    }
    print_str(b"[wl-main] welcome queue drained after real paint; Session->LogonState=0x");
    print_hex(logon_state);
    print_str(b"\n");
    if logon_state != nt_user_callback::WINLOGON_STATE_LOGGED_OFF {
        return false;
    }

    WINLOGON_SAS_LOGONSTATE.store(logon_state as u64, Ordering::Relaxed);
    let _ = winlogon_dialog_observe_logged_off(session, logon_state);
    let hwnd = core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_HWND) as *const u64,
    );
    if hwnd == 0 {
        return false;
    }
    WINLOGON_KEY_OPENED_AT_INJECT.store(
        WINLOGON_KEY_OPENED.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
    print_str(b"[wl-main] posting simulated Ctrl-Alt-Del through real NtUserPostMessage hwnd=0x");
    print_hex(hwnd as u32);
    print_str(b"\n");
    let win32k_glue::Win32kDispatchOutcome::Known { value: post_value, completed: post_completed } = win32k_glue::win32k_dispatch_wide(
        0x100e,
        hwnd,
        nt_user_callback::WLX_WM_SAS as u64,
        nt_user_callback::WLX_SAS_TYPE_CTRL_ALT_DEL,
        0,
        0,
        &[],
        win32k_glue::Win32kClientContext {
            logical_caller,
            pi: pi as u32,
            generation,
            pid,
            badge,
            tid: current_tid,
            tcb: current_tcb,
            eprocess: 0,
            ethread: 0,
            role: current_role,
            process_role,
            top_badge,
            teb: client_teb,
            peb_mirror,
            scratch_base,
            token_authentication_id: token.authentication_id,
            token_user_sid: token.user_sid,
            token_user_sid_len: token.user_sid_len,
        },
    );
    print_str(b"[wl-main] NtUserPostMessage(WLX_WM_SAS) -> ret=0x");
    print_hex(post_value as u32);
    print_str(b"\n");
    if post_completed && post_value != 0 {
        WINLOGON_SAS2_INJECTED.store(1, Ordering::Relaxed);
        true
    } else {
        false
    }
}

fn winlogon_second_sas_route_proven() -> bool {
    WINLOGON_SAS2_INJECTED.load(Ordering::Relaxed) != 0
        || WINLOGON_SAS2_RETRIEVED.load(Ordering::Relaxed) != 0
}

unsafe fn read_winlogon_session_logon_state() -> Option<(u64, u32)> {
    let session = core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_SESSION) as *const u64,
    );
    if session == 0 {
        return None;
    }

    const WLSESSION_LOGONSTATE_OFF: u64 = 0x118;
    let mut bytes = [0u8; 4];
    img_spawn::smss_copyin(session + WLSESSION_LOGONSTATE_OFF, &mut bytes)
        .then(|| (session, u32::from_le_bytes(bytes)))
}

unsafe fn observe_winlogon_sas_logon_state() {
    if WINLOGON_SAS1_RETRIEVED.load(Ordering::Relaxed) == 0
        || WINLOGON_SAS_LOGONSTATE.load(Ordering::Relaxed) != 0
    {
        return;
    }
    let Some((session, logon_state)) = read_winlogon_session_logon_state() else {
        return;
    };
    if logon_state == 0 {
        return;
    }

    WINLOGON_SAS_LOGONSTATE.store(logon_state as u64, Ordering::Relaxed);
    if logon_state == nt_user_callback::WINLOGON_STATE_LOGGED_OFF {
        let _ = winlogon_dialog_observe_logged_off(session, logon_state);
    }
    print_str(b"[wl-main] observed post-SAS Session->LogonState=0x");
    print_hex(logon_state);
    print_str(b"\n");
}

fn hosted_top_badge_for_pi(nt_handler: &ExecNtHandler, pi: usize) -> u64 {
    nt_handler.hosted_process_top_badge(pi).unwrap_or(0)
}

pub(crate) fn live_hosted_pi_for_observation_role(
    nt_handler: &ExecNtHandler,
    role: nt_exe_image::HostedProcessRole,
) -> Option<usize> {
    let mut selected = None;
    for pi in 0..MAX_PI {
        let Some(image) = nt_handler.hosted_process_image(pi) else {
            continue;
        };
        let Some(runtime) = hosted_process_runtime_for_pi(pi) else {
            continue;
        };
        if image.pi != pi
            || image.observation_role() != role
            || runtime.observation_role != role
            || runtime.pi != image.pi
            || runtime.generation != image.generation
            || !runtime
                .spawned
                .is_some_and(|spawned| spawned.load(Ordering::Relaxed) == 1)
        {
            continue;
        }
        let Some(mechanism) = nt_handler.process_mechanisms.get(pi) else {
            continue;
        };
        let Some(identity) = nt_handler.capture_process_identity(pi) else {
            continue;
        };
        if mechanism.pi != pi
            || mechanism.generation != image.generation
            || mechanism.top_badge != image.top_badge
            || identity.pid != mechanism.pid
            || identity.generation != nt_memory_manager::ProcessGeneration::Hosted(image.generation)
            || !nt_handler
                .pm
                .process(identity.pid)
                .is_some_and(|process| process.state == nt_process::ProcessState::Running)
        {
            continue;
        }
        if selected.is_some() {
            return None;
        }
        selected = Some(pi);
    }
    selected
}

fn live_hosted_pi_for_execution_role(
    nt_handler: &ExecNtHandler,
    role: nt_exe_image::HostedProcessRole,
) -> Option<usize> {
    nt_handler.unique_live_execution_target(role).map(|(target, _)| target.pi)
}

fn hosted_pi_for_top_badge(nt_handler: &ExecNtHandler, badge: u64) -> Option<usize> {
    let runtime = nt_handler.admit_hosted_thread_ingress(badge).ok()?;
    (nt_handler.hosted_process_top_badge(runtime.pi) == Some(badge))
        .then_some(runtime.pi)
}

fn hosted_non_native_top_level_badge(nt_handler: &ExecNtHandler, badge: u64) -> bool {
    hosted_pi_for_top_badge(nt_handler, badge)
        .and_then(|pi| nt_handler.live_execution_role(pi))
        .is_some_and(|role| role != nt_exe_image::HostedProcessRole::NativeSession)
}

fn hosted_pi_has_role(
    nt_handler: &ExecNtHandler,
    pi: usize,
    role: nt_exe_image::HostedProcessRole,
) -> bool {
    nt_handler.live_execution_role(pi) == Some(role)
}

fn hosted_main_badge_has_role(
    nt_handler: &ExecNtHandler,
    badge: u64,
    role: nt_exe_image::HostedProcessRole,
) -> bool {
    hosted_pi_for_top_badge(nt_handler, badge)
        .is_some_and(|pi| hosted_pi_has_role(nt_handler, pi, role))
}

fn hosted_owner_has_role(
    nt_handler: &ExecNtHandler,
    badge: u64,
    role: nt_exe_image::HostedProcessRole,
) -> bool {
    nt_handler.admit_hosted_thread_ingress(badge)
        .ok()
        .is_some_and(|runtime| nt_handler.live_execution_role(runtime.pi) == Some(role))
}

fn hosted_leaf_for_fault_badge(nt_handler: &ExecNtHandler, badge: u64) -> Option<&[u8]> {
    let runtime = nt_handler.admit_hosted_thread_ingress(badge).ok()?;
    nt_handler.hosted_process_leaf(runtime.pi)
}

fn interactive_shell_frontier_pi(nt_handler: &ExecNtHandler) -> Option<usize> {
    let connected = W32_CONNECTED_MASK.load(Ordering::Relaxed);
    let create_window_attempted =
        INTERACTIVE_SHELL_CREATE_WINDOW_ATTEMPT_MASK.load(Ordering::Relaxed);
    for pi in 0..MAX_PI.min(64) {
        if nt_handler.hosted_process_observation_role(pi)
            != Some(nt_exe_image::HostedProcessRole::InteractiveShell)
        {
            continue;
        }
        if nt_handler.pm_pid_for_pi(pi).is_none() {
            continue;
        }
        let bit = 1u64 << pi;
        if connected & bit == 0 || create_window_attempted & bit != 0 {
            continue;
        }
        return Some(pi);
    }
    None
}

unsafe fn interactive_shell_chrome_frontier_pending(
    nt_handler: &ExecNtHandler,
    crash_parked: u64,
    wait_parked: u64,
) -> bool {
    if explorer_chrome_runtime_milestones_reached() {
        return false;
    }
    let Some(pi) = live_hosted_pi_for_execution_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveShell,
    ) else {
        return false;
    };
    let Some(owner) = nt_handler.hosted_process_top_badge(pi) else {
        return false;
    };
    if owner >= 64 {
        return false;
    }
    let owner_bit = 1u64 << owner;
    if crash_parked & owner_bit != 0 {
        return false;
    }
    owner_bit & !(crash_parked | wait_parked) != 0
}

unsafe fn defer_quiesce_for_interactive_shell_chrome(
    nt_handler: &ExecNtHandler,
    crash_parked: u64,
    wait_parked: u64,
) -> bool {
    if !interactive_shell_chrome_frontier_pending(nt_handler, crash_parked, wait_parked) {
        return false;
    }
    let n = SHELL_CHROME_QUIESCE_DEFER_TRACE.fetch_add(1, Ordering::Relaxed);
    if n < 8 {
        print_str(b"[quiesce] deferring while Explorer shell chrome frontier is live: register-window-messages=");
        print_u64(EXPLORER_REGISTER_WINDOW_MESSAGE_CAPTURES.load(Ordering::Relaxed));
        print_str(b" begin-paints=");
        print_u64(EXPLORER_BEGIN_PAINTS.load(Ordering::Relaxed));
        print_str(b" direct-gdi=");
        print_u64(EXPLORER_DIRECT_GDI_DRAW_RETURNS.load(Ordering::Relaxed));
        print_str(b" gdi-batches=");
        print_u64(EXPLORER_GDI_BATCH_FLUSHES.load(Ordering::Relaxed));
        print_str(b"\n");
    }
    true
}

unsafe fn pre_user_shell_frontier_pending(
    nt_handler: &ExecNtHandler,
    crash_parked: u64,
    wait_parked: u64,
    reason: &[u8],
) -> bool {
    if live_hosted_pi_for_execution_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveShellBootstrap,
    ).is_some()
        || live_hosted_pi_for_execution_role(
            nt_handler,
            nt_exe_image::HostedProcessRole::ServiceControlManager,
        ).is_none()
    {
        return false;
    }

    // Services may sit in normal finite NT waits while their idle worker loops poll IOCP/timeouts.
    // Those waiters are live, but they are not runnable work that should defer the interactive
    // login gate once the pre-user-shell path has otherwise gone idle.
    let mut runnable_owners = runnable_top_badges(nt_handler) & !(crash_parked | wait_parked);
    if let Some(winlogon_badge) = live_hosted_pi_for_execution_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveLogon,
    ).and_then(|pi| nt_handler.hosted_process_top_badge(pi))
    {
        if winlogon_badge < 64 {
            runnable_owners &= !(1u64 << winlogon_badge);
        }
    }
    if runnable_owners == 0 {
        return false;
    }

    let n = PRE_USER_SHELL_QUIESCE_DEFER_TRACE.fetch_add(1, Ordering::Relaxed);
    if n < 8 {
        print_str(b"[quiesce] ");
        print_str(reason);
        print_str(b": deferring gate while pre-user-shell hosted work is runnable: owners=0x");
        print_hex_u64(runnable_owners);
        print_str(b" services-events=");
        print_u64(SERVICES_NAMED_EVENTS.load(Ordering::Relaxed));
        print_str(b" query-dir=");
        print_u64(SERVICES_QUERY_DIR_OBJECT.load(Ordering::Relaxed));
        print_str(b" lsa-active=");
        print_u64(LSA_RPC_SERVER_ACTIVE_SIGNALLED.load(Ordering::Relaxed));
        print_str(b" userinit=");
        print_u64(live_hosted_pi_for_execution_role(
            nt_handler,
            nt_exe_image::HostedProcessRole::InteractiveShellBootstrap,
        ).is_some() as u64);
        print_str(b"\n");
    }
    true
}

unsafe fn dump_shell_launch_quiesce(
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    let userinit_pi = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveShellBootstrap,
    );
    let explorer_pi = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveShell,
    );
    if userinit_pi.is_some()
        && USERINIT_SHELL_IMAGE_ATTEMPTS.load(Ordering::Relaxed) == 0
        && EXPLORER_IMAGE_OPEN_SUCCESSES.load(Ordering::Relaxed) == 0
    {
        if let Some(pi) = userinit_pi {
            if SHELL_LAUNCH_QUIESCE_DUMPED.fetch_or(1, Ordering::Relaxed) & 1 == 0 {
                print_str(b"[shell-launch] userinit spawned but no shell image open attempt; pi=");
                print_u64(pi as u64);
                print_str(b" spawned=");
                print_u64(1);
                print_str(b" shell-attempts=");
                print_u64(USERINIT_SHELL_IMAGE_ATTEMPTS.load(Ordering::Relaxed));
                print_str(b" explorer-opens=");
                print_u64(EXPLORER_IMAGE_OPEN_SUCCESSES.load(Ordering::Relaxed));
                print_str(b"\n");
                dump_hosted_main_thread_quiesce(
                    b"userinit-quiesce",
                    pi,
                    nt_handler,
                    loaded_images,
                    reg,
                    ntdll,
                    procs,
                    pfilled,
                );
            }
        }
    }

    if explorer_pi.is_some()
        && EXPLORER_CREATE_WINDOW_STRING_CAPTURES.load(Ordering::Relaxed) == 0
    {
        if let Some(pi) = explorer_pi {
            if SHELL_LAUNCH_QUIESCE_DUMPED.fetch_or(2, Ordering::Relaxed) & 2 == 0 {
                print_str(
                    b"[shell-launch] explorer spawned before first captured CreateWindow string; pi=",
                );
                print_u64(pi as u64);
                print_str(b" spawned=");
                print_u64(1);
                print_str(b" create-window-strings=");
                print_u64(EXPLORER_CREATE_WINDOW_STRING_CAPTURES.load(Ordering::Relaxed));
                print_str(b" connected-mask=0x");
                print_hex_u64(W32_CONNECTED_MASK.load(Ordering::Relaxed));
                print_str(b"\n");
                dump_hosted_main_thread_quiesce(
                    b"explorer-quiesce",
                    pi,
                    nt_handler,
                    loaded_images,
                    reg,
                    ntdll,
                    procs,
                    pfilled,
                );
            }
        }
    }

    if explorer_pi.is_some()
        && (EXPLORER_REGISTER_WINDOW_MESSAGE_CAPTURES.load(Ordering::Relaxed) == 0
            || EXPLORER_BEGIN_PAINTS.load(Ordering::Relaxed) == 0)
    {
        if let Some(pi) = explorer_pi {
            if SHELL_LAUNCH_QUIESCE_DUMPED.fetch_or(4, Ordering::Relaxed) & 4 == 0 {
                print_str(b"[shell-launch] explorer spawned before shell chrome milestones; pi=");
                print_u64(pi as u64);
                print_str(b" register-window-messages=");
                print_u64(EXPLORER_REGISTER_WINDOW_MESSAGE_CAPTURES.load(Ordering::Relaxed));
                print_str(b" begin-paints=");
                print_u64(EXPLORER_BEGIN_PAINTS.load(Ordering::Relaxed));
                print_str(b" direct-gdi=");
                print_u64(EXPLORER_DIRECT_GDI_DRAW_RETURNS.load(Ordering::Relaxed));
                print_str(b" gdi-batches=");
                print_u64(EXPLORER_GDI_BATCH_FLUSHES.load(Ordering::Relaxed));
                print_str(b"\n");
                dump_hosted_main_thread_quiesce(
                    b"explorer-chrome",
                    pi,
                    nt_handler,
                    loaded_images,
                    reg,
                    ntdll,
                    procs,
                    pfilled,
                );
            }
        }
    }
}

unsafe fn dump_lsa_readiness_quiesce(
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    if LSA_RPC_SERVER_ACTIVE_SIGNALLED.load(Ordering::Relaxed) != 0 {
        return;
    }

    let services_pi = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::ServiceControlManager,
    );
    let lsass_pi = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::LocalSecurityAuthority,
    );
    if services_pi.is_none()
        && lsass_pi.is_none()
        && LSASS_SRM_CONNECTED.load(Ordering::Relaxed) == 0
    {
        return;
    }
    if LSA_READINESS_QUIESCE_DUMPED.fetch_or(1, Ordering::Relaxed) & 1 != 0 {
        return;
    }

    print_str(b"[lsa-readiness] no lsa_rpc_server_active before quiesce");
    print_str(b" services-pi=");
    match services_pi {
        Some(pi) => print_u64(pi as u64),
        None => print_str(b"none"),
    }
    print_str(b" lsass-pi=");
    match lsass_pi {
        Some(pi) => print_u64(pi as u64),
        None => print_str(b"none"),
    }
    print_str(b" services-spawned=");
    print_u64(services_pi.is_some() as u64);
    print_str(b" lsass-spawned=");
    print_u64(lsass_pi.is_some() as u64);
    print_str(b" srm-port=0x");
    print_hex_u64(SRM_COMMAND_PORT_OBJECT_HANDLE.load(Ordering::Relaxed));
    print_str(b" srm-connected=");
    print_u64(LSASS_SRM_CONNECTED.load(Ordering::Relaxed));
    print_str(b" named-events=");
    print_u64(SERVICES_NAMED_EVENTS.load(Ordering::Relaxed));
    print_str(b" query-dir=");
    print_u64(SERVICES_QUERY_DIR_OBJECT.load(Ordering::Relaxed));
    print_str(b"\n");

    print_str(b"[lsa-readiness] lpc auth-port=0x");
    print_hex_u64(LSA_AUTH_PORT_OBJECT_HANDLE.load(Ordering::Relaxed));
    print_str(b" delivered=");
    print_u64(LSA_CONNECT_DELIVERED.load(Ordering::Relaxed));
    print_str(b" completed=");
    print_u64(LSA_CONNECT_COMPLETED.load(Ordering::Relaxed));
    print_str(b" requests=");
    print_u64(LSA_REQUESTS_DELIVERED.load(Ordering::Relaxed));
    print_str(b" replies=");
    print_u64(LSA_REPLIES_DELIVERED.load(Ordering::Relaxed));
    print_str(b" rpc-clients=");
    print_u64(LSA_RPC_NEW_CLIENT_REQUESTS.load(Ordering::Relaxed));
    print_str(b" workers=");
    print_u64(LSA_RPC_EXTRA_WORKERS_CLAIMED.load(Ordering::Relaxed));
    print_str(b" worker-ssn=");
    print_u64(LSA_WORKER_SYSCALLS.load(Ordering::Relaxed));
    print_str(b"\n");

    if let Some(pi) = services_pi {
        dump_hosted_main_thread_quiesce(
            b"services-readiness",
            pi,
            nt_handler,
            loaded_images,
            reg,
            ntdll,
            procs,
            pfilled,
        );
    }
    if let Some(pi) = lsass_pi {
        dump_hosted_main_thread_quiesce(
            b"lsass-readiness",
            pi,
            nt_handler,
            loaded_images,
            reg,
            ntdll,
            procs,
            pfilled,
        );
    }
}

unsafe fn dump_services_start_quiesce(
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    let services_pi = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::ServiceControlManager,
    );
    let userinit_pi = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveShellBootstrap,
    );
    let explorer_pi = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveShell,
    );
    if services_pi.is_none() || userinit_pi.is_some() || explorer_pi.is_some() {
        return;
    }
    if SERVICES_START_QUIESCE_DUMPED.fetch_or(1, Ordering::Relaxed) & 1 != 0 {
        return;
    }

    print_str(b"[services-quiesce] services spawned before user shell launch");
    print_str(b" pi=");
    match services_pi {
        Some(pi) => print_u64(pi as u64),
        None => print_str(b"none"),
    }
    print_str(b" named-events=");
    print_u64(SERVICES_NAMED_EVENTS.load(Ordering::Relaxed));
    print_str(b" query-dir=");
    print_u64(SERVICES_QUERY_DIR_OBJECT.load(Ordering::Relaxed));
    print_str(b" lsa-active=");
    print_u64(LSA_RPC_SERVER_ACTIVE_SIGNALLED.load(Ordering::Relaxed));
    print_str(b" scm-worker-faults=");
    print_u64(SCM_WORKER_FAULTS.load(Ordering::Relaxed));
    print_str(b" userinit=");
    print_u64(userinit_pi.is_some() as u64);
    print_str(b" explorer=");
    print_u64(explorer_pi.is_some() as u64);
    print_str(b"\n");

    if let Some(pi) = services_pi {
        dump_hosted_main_thread_quiesce(
            b"services-quiesce",
            pi,
            nt_handler,
            loaded_images,
            reg,
            ntdll,
            procs,
            pfilled,
        );
    }
}

unsafe fn dump_interactive_shell_frontier_quiesce(
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    dump_shell_launch_quiesce(nt_handler, loaded_images, reg, ntdll, procs, pfilled);
    let Some(pi) = interactive_shell_frontier_pi(nt_handler) else {
        return;
    };
    print_str(
        b"[shell-frontier] no progress after NtUserProcessConnect before first NtUserCreateWindowEx; pi=",
    );
    print_u64(pi as u64);
    print_str(b" connected-mask=0x");
    print_hex_u64(W32_CONNECTED_MASK.load(Ordering::Relaxed));
    print_str(b" create-window-mask=0x");
    print_hex_u64(INTERACTIVE_SHELL_CREATE_WINDOW_ATTEMPT_MASK.load(Ordering::Relaxed));
    print_str(b"\n");
    dump_hosted_main_thread_quiesce(
        b"shell-quiesce",
        pi,
        nt_handler,
        loaded_images,
        reg,
        ntdll,
        procs,
        pfilled,
    );
}

struct HostedExeSpawn<'a> {
    image: nt_exe_image::HostedProcessImageRef<'a>,
    runtime: HostedProcessRuntime,
    pe: &'a nt_pe_loader::PeFile<'static>,
    layout: nt_exe_image::ProcessImageLayout,
    spawned: &'static AtomicU64,
    _image_reader: crate::hosted_loaded_images::HostedImageReadScope,
}

#[derive(Clone, Copy)]
enum HostedMultiplexedThreadSpawner {
    ServicesListener,
    LsassListener,
    LsassListener2,
    LsassListener3,
}

#[derive(Clone, Copy)]
struct HostedThreadSpawnSpec {
    owner_role: nt_exe_image::HostedProcessRole,
    badge: u64,
    role: HostedThreadRole,
    spawner: HostedMultiplexedThreadSpawner,
    spawn_prefix: &'static [u8],
    spawned_prefix: &'static [u8],
    spawned_suffix: &'static [u8],
}

fn hosted_multiplexed_thread_spawn_for(
    kind: HostedMultiplexedThreadKind,
) -> Option<HostedThreadSpawnSpec> {
    match kind {
        HostedMultiplexedThreadKind::ServicesListener => Some(HostedThreadSpawnSpec {
            owner_role: nt_exe_image::HostedProcessRole::ServiceControlManager,
            badge: SVC_LISTENER_BADGE,
            role: HostedThreadRole::ServicesListener,
            spawner: HostedMultiplexedThreadSpawner::ServicesListener,
            spawn_prefix: b"[svc-thread] spawning + RESUMING REAL RPC listener thread: entry=0x",
            spawned_prefix: b"[svc-thread] spawned + resumed tcb=0x",
            spawned_suffix: b" (runs into the main multiplex, badge 7)\n",
        }),
        HostedMultiplexedThreadKind::LsassListener { slot: 0 } => Some(HostedThreadSpawnSpec {
            owner_role: nt_exe_image::HostedProcessRole::LocalSecurityAuthority,
            badge: LSASS_LISTENER_BADGE,
            role: HostedThreadRole::LsassListener,
            spawner: HostedMultiplexedThreadSpawner::LsassListener,
            spawn_prefix: b"[lsass-thread] spawning + RESUMING REAL LSA server thread: entry=0x",
            spawned_prefix: b"[lsass-thread] spawned + resumed tcb=0x",
            spawned_suffix: b" (runs into the main multiplex, badge 9)\n",
        }),
        HostedMultiplexedThreadKind::LsassListener { slot: 1 } => Some(HostedThreadSpawnSpec {
            owner_role: nt_exe_image::HostedProcessRole::LocalSecurityAuthority,
            badge: LSASS_LISTENER2_BADGE,
            role: HostedThreadRole::LsassListener2,
            spawner: HostedMultiplexedThreadSpawner::LsassListener2,
            spawn_prefix: b"[lsass-thread2] spawning + RESUMING 2nd LSA server thread: entry=0x",
            spawned_prefix: b"[lsass-thread2] spawned + resumed tcb=0x",
            spawned_suffix: b" (runs into the main multiplex, badge 10)\n",
        }),
        HostedMultiplexedThreadKind::LsassListener { slot: 2 } => Some(HostedThreadSpawnSpec {
            owner_role: nt_exe_image::HostedProcessRole::LocalSecurityAuthority,
            badge: LSASS_LISTENER3_BADGE,
            role: HostedThreadRole::LsassListener3,
            spawner: HostedMultiplexedThreadSpawner::LsassListener3,
            spawn_prefix: b"[lsass-thread3] spawning + RESUMING 3rd LSA worker: entry=0x",
            spawned_prefix: b"[lsass-thread3] spawned + resumed tcb=0x",
            spawned_suffix: b" (runs into the main multiplex, badge 14)\n",
        }),
        _ => None,
    }
}

unsafe fn hosted_exe_spawn_for<'a>(
    request: nt_exe_image::SpawnRequest,
    catalog: &'a nt_exe_image::OwnedHostedImageCatalog<HOSTED_PROCESS_IMAGE_CAP>,
    loaded_images: *mut HostedLoadedImageTable,
) -> Option<HostedExeSpawn<'a>> {
    let target = request.target?;
    let image = catalog.get_by_pi(target.pi)?;
    if !image.leaf.eq_ignore_ascii_case(request.leaf())
        || nt_exe_image::SpawnTarget::from_image(image) != target
    {
        return None;
    }
    let runtime = hosted_process_runtime_for_pi(target.pi)?;
    let spawned = runtime.spawned?;
    let image_reader = {
        let _durable = allocator::enter_durable();
        unsafe { crate::hosted_loaded_images::HostedImageReadScope::capture(loaded_images, target).ok()? }
    };
    let pe = unsafe { (&*loaded_images).pe_by_pi(target.pi)? };
    let layout = (&*loaded_images).layout_by_pi(target.pi)?;
    Some(HostedExeSpawn {
        image,
        runtime,
        pe,
        layout,
        spawned,
        _image_reader: image_reader,
    })
}

/// Complete one already reserved image spawn before the syscall's original Reply is sent.
/// Both immediate and retained process-image paths use this same physical publication.
pub(crate) enum HostedExeSpawnError {
    Unentered(u32),
    Entered(u32),
    EnteredAbortable(u32),
    EnteredUnregistered(u32, child_main_publication::ChildMainPublication),
    EnteredInvalidOwner(u32, img_spawn::SecImageSpawn),
}

pub(crate) unsafe fn publish_reserved_hosted_exe(
    request: nt_exe_image::SpawnRequest,
    catalog: &nt_exe_image::OwnedHostedImageCatalog<HOSTED_PROCESS_IMAGE_CAP>,
    loaded_images: *mut HostedLoadedImageTable,
    ntdll: (u64, &nt_pe_loader::PeFile),
    fault_ep: u64,
    procs: &mut [ProcExec],
    nt_handler: &mut ExecNtHandler,
    exe_images: &mut nt_exe_image::ImageTable<HOSTED_PROCESS_IMAGE_CAP>,
) -> Result<(u64, bool), HostedExeSpawnError> {
    let Some(spec) = hosted_exe_spawn_for(request, catalog, loaded_images) else {
        return Err(HostedExeSpawnError::Unentered(nt_process::STATUS_INVALID_PARAMETER));
    };
    if spec.spawned.load(Ordering::Relaxed) != 0 {
        return Err(HostedExeSpawnError::Unentered(nt_process::STATUS_INVALID_PARAMETER));
    }
    let is_csrss = spec.image.role == nt_exe_image::HostedProcessRole::Win32Subsystem;
    let handle = spawn_requested_hosted_exe(
        request, spec, ntdll, fault_ep, procs, nt_handler, exe_images,
    )?;
    Ok((handle, is_csrss))
}

unsafe fn spawn_requested_hosted_exe(
    request: nt_exe_image::SpawnRequest,
    spec: HostedExeSpawn<'_>,
    ntdll: (u64, &nt_pe_loader::PeFile),
    fault_ep: u64,
    procs: &mut [ProcExec],
    nt_handler: &mut ExecNtHandler,
    exe_images: &mut nt_exe_image::ImageTable<HOSTED_PROCESS_IMAGE_CAP>,
) -> Result<u64, HostedExeSpawnError> {
    let pi = spec.image.pi;
    let child_pid = nt_handler
        .pm_pid_for_pi(pi)
        .ok_or(HostedExeSpawnError::Unentered(nt_process::STATUS_INVALID_HANDLE))?;
    let child_tid = nt_handler
        .pm_main_tid_for_pi(pi)
        .ok_or(HostedExeSpawnError::Unentered(nt_process::STATUS_INVALID_HANDLE))?;
    let creator_pid = nt_handler
        .pm_pid_for_pi(request.creator_pi)
        .ok_or(HostedExeSpawnError::Unentered(nt_process::STATUS_INVALID_HANDLE))?;
    let initial_priority = native_thread_priority::initial_priority(&nt_handler.pm, u64::from(child_tid))
        .map_err(HostedExeSpawnError::Unentered)?;
    let identity = nt_handler.capture_process_identity(pi)
        .ok_or(HostedExeSpawnError::Unentered(nt_process::STATUS_INVALID_HANDLE))?;
    let fault_badge = mint_badged(fault_ep, spec.image.top_badge)
        .map_err(HostedExeSpawnError::Unentered)?;
    let mut child_spawn = spawn_hosted_sec_image_for_image(
        spec.image,
        nt_memory_manager::MemoryLifetime::Process(identity),
        spec.pe,
        spec.layout,
        fault_badge,
        Some(ntdll),
        true,
        false,
        0,
        child_pid as u64,
        child_tid as u64,
        initial_priority,
    ).map_err(|error| HostedExeSpawnError::Unentered(match error {
        HostedProcessRuntimeRegistrationError::InsufficientResources =>
            nt_process::STATUS_INSUFFICIENT_RESOURCES,
        _ => nt_process::STATUS_INVALID_HANDLE,
    }))?;
    procs[pi].pid = child_pid as u64;
    procs[pi].pml4 = child_spawn.pml4;
    let mut child_owner = match child_main_publication::ChildMainPublication::new(
        child_spawn, identity, u64::from(child_tid),
    ) {
        Ok(owner) => owner,
        Err(spawn) => return Err(HostedExeSpawnError::EnteredInvalidOwner(
            nt_process::STATUS_INVALID_PARAMETER, spawn,
        )),
    };
    match child_owner.advance(pi, nt_handler) {
        Ok(true) => {}
        Err(status) if child_owner.runtime_published() =>
            return Err(HostedExeSpawnError::EnteredAbortable(status)),
        Err(status) =>
            return Err(HostedExeSpawnError::EnteredUnregistered(status, child_owner)),
        Ok(false) => return Err(HostedExeSpawnError::EnteredUnregistered(
            nt_process::STATUS_DEVICE_BUSY, child_owner,
        )),
    }
    hosted_debug_filter_process::install_hosted_user_alias(nt_handler, pi)
        .map_err(|error| if error.retained_uncertain {
            HostedExeSpawnError::Entered(error.status)
        } else {
            HostedExeSpawnError::EnteredAbortable(error.status)
        })?;
    procs[pi].img_base = spec.layout.base();
    procs[pi].img_end = spec.layout.end();
    procs[pi].scratch_base = spec.runtime.scratch_base;
    map_demand_scratch_pts(spec.runtime.scratch_base);

    let process_handle = match nt_handler.insert_process_handle(
        creator_pid,
        nt_process::HandleObject::Process(child_pid),
        nt_process::map_process_access(request.desired_access),
    ) {
        Ok(handle) => handle as u64,
        Err(status) => {
            return Err(HostedExeSpawnError::Entered(status));
        }
    };

    if !nt_handler.publish_created_process(request.process_handle_out, process_handle, SMSS_PEB_VA)
    {
        return Err(HostedExeSpawnError::Entered(0xC000_0005));
    }
    if exe_images.publish(request, process_handle).is_err() {
        return Err(HostedExeSpawnError::Entered(0xC000_000D));
    }
    spec.spawned.store(1, Ordering::Relaxed);

    print_str(b"[ntos-exec] NtCreateProcessEx: spawned ");
    print_str(spec.image.leaf);
    print_str(b" (badge ");
    print_u64(spec.image.top_badge);
    print_str(b") -> handle 0x");
    print_hex((process_handle >> 32) as u32);
    print_hex(process_handle as u32);
    if pi >= 5 {
        print_str(b"; initial thread awaits NtCreateThread\n");
    } else {
        print_str(b"; its ntdll loader now multiplexed into this loop\n");
    }
    Ok(process_handle)
}

/// The provider retains its pinned packet and desktop owners until this exact Call is answered.
/// Pool Busy is a pre-effect refusal; the GUI pump transfers its physical Reply to a retained
/// continuation without sending any status to the provider.
pub(crate) unsafe fn service_win32k_gui_client_info(
    channel: &spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    packet_address: u64,
    packet_bytes: u64,
    generation: u64,
    reserved1: u64,
    effect_entered: &mut bool,
) -> Result<i32, spawn_hosts::GuiCopyoutPending> {
    hosted_gui_client_info::service(
        channel, reply_cap, badge, mi, packet_address, packet_bytes, generation, reserved1,
        effect_entered,
    )
}

fn log_refreshed_gui_thread_client_info(
    winlogon_gui_client: bool,
    pi: usize,
    tid: u64,
    teb_alias: u64,
    client_deskinfo: u64,
    pti: u64,
    delta: u64,
    client_pcti: u64,
    old_pti: u64,
) {
    if winlogon_gui_client {
        if WINLOGON_DESKHEAP_MAPPED.swap(1, Ordering::Relaxed) == 0 {
            print_str(
                b"[wl-main] winlogon CLIENTINFO seeded for client-side ValidateHwnd: pDeskInfo=0x",
            );
            print_hex((client_deskinfo >> 32) as u32);
            print_hex(client_deskinfo as u32);
            print_str(b" pti=0x");
            print_hex((pti >> 32) as u32);
            print_hex(pti as u32);
            print_str(b" ulClientDelta=0x");
            print_hex((delta >> 32) as u32);
            print_hex(delta as u32);
            print_str(b" pClientThreadInfo=0x");
            print_hex((client_pcti >> 32) as u32);
            print_hex(client_pcti as u32);
            print_str(b"\n");
        }
        return;
    }

    if old_pti == pti {
        return;
    }

    let n = GUI_CLIENTINFO_SEED_TRACE.fetch_add(1, Ordering::Relaxed);
    if n < 64 {
        print_str(b"[gui-clientinfo] pi=");
        print_u64(pi as u64);
        print_str(b" tid=");
        print_u64(tid);
        print_str(b" teb=0x");
        print_hex((teb_alias >> 32) as u32);
        print_hex(teb_alias as u32);
        print_str(b" CLIENTINFO seeded for client-side ValidateHwnd: old-pti=0x");
        print_hex((old_pti >> 32) as u32);
        print_hex(old_pti as u32);
        print_str(b" pDeskInfo=0x");
        print_hex((client_deskinfo >> 32) as u32);
        print_hex(client_deskinfo as u32);
        print_str(b" pti=0x");
        print_hex((pti >> 32) as u32);
        print_hex(pti as u32);
        print_str(b" ulClientDelta=0x");
        print_hex((delta >> 32) as u32);
        print_hex(delta as u32);
        print_str(b" pClientThreadInfo=0x");
        print_hex((client_pcti >> 32) as u32);
        print_hex(client_pcti as u32);
        print_str(b"\n");
    }
}

unsafe fn complete_ntuser_process_connect_copyout(
    nt_handler: &mut ExecNtHandler,
    pi: usize,
    pml4: u64,
    client_buffer: u64,
    buffer: &mut [u8],
    scratch_base: u64,
) -> bool {
    let blen = buffer.len();
    let min_sharedinfo_len = (win32k_subsystem::UC_SI_DELTA + 8) as usize;
    if client_buffer == 0 || blen == 0 || blen < min_sharedinfo_len {
        let failures = USERCONNECT_COPY_FAILURES.fetch_add(1, Ordering::Relaxed);
        if failures < 8 {
            print_str(b"[win32k-svc] NtUserProcessConnect USERCONNECT copy-out invalid target pi=");
            print_u64(pi as u64);
            print_str(b" buffer=0x");
            print_hex_u64(client_buffer);
            print_str(b" bytes=");
            print_u64(blen as u64);
            print_str(b"\n");
        }
        return false;
    }

    // gSharedInfo CLIENT-MAPPING. win32k's NtUserProcessConnect handler filled the USERCONNECT's
    // siClient with pointers into its OWN session-space USER heap (gpsi / gHandleTable / the
    // handle-entry array). Map that USER heap into the GUI client and rewrite siClient to the
    // client-relative view before user32 resumes.
    let Some(delta) = win32k_glue::map_win32k_user_heap_into_client(nt_handler, pml4, pi) else {
        let failures = USERCONNECT_COPY_FAILURES.fetch_add(1, Ordering::Relaxed);
        if failures < 8 {
            print_str(b"[win32k-svc] NtUserProcessConnect USER heap map failed pi=");
            print_u64(pi as u64);
            print_str(b"\n");
        }
        return false;
    };
    let heap_lo = crate::win32k_session_views::BASE;
    let heap_hi = heap_lo + crate::win32k_session_views::BYTES;
    let handler_delta = userconnect_read_u64(buffer, win32k_subsystem::UC_SI_DELTA);
    let psi_client = userconnect_read_u64(buffer, win32k_subsystem::UC_SI_PSI);
    let ahe_client = userconnect_read_u64(buffer, win32k_subsystem::UC_SI_AHELIST);
    let psi_server = psi_client.wrapping_add(handler_delta);
    let ahe_server = ahe_client.wrapping_add(handler_delta);
    if psi_client == 0
        || ahe_client == 0
        || psi_server < heap_lo
        || psi_server >= heap_hi
        || ahe_server < heap_lo
        || ahe_server >= heap_hi
    {
        let failures = USERCONNECT_COPY_FAILURES.fetch_add(1, Ordering::Relaxed);
        if failures < 8 {
            print_str(b"[win32k-svc] NtUserProcessConnect incomplete SHAREDINFO pi=");
            print_u64(pi as u64);
            print_str(b" psi=0x");
            print_hex_u64(psi_client);
            print_str(b" ahe=0x");
            print_hex_u64(ahe_client);
            print_str(b" handler-delta=0x");
            print_hex_u64(handler_delta);
            print_str(b"\n");
        }
        return false;
    }

    core::ptr::write_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_AHELIST) as *mut u64,
        ahe_server,
    );
    userconnect_write_u64(
        buffer,
        win32k_subsystem::UC_SI_PSI,
        psi_server.wrapping_sub(delta),
    );
    userconnect_write_u64(
        buffer,
        win32k_subsystem::UC_SI_AHELIST,
        ahe_server.wrapping_sub(delta),
    );
    userconnect_write_u64(buffer, win32k_subsystem::UC_SI_DELTA, delta);
    userconnect_write_u64(buffer, win32k_subsystem::UC_SI_PDISPINFO, 0);

    if !img_spawn::client_write_mapped(
        pi as u64,
        client_buffer,
        buffer,
        scratch_base,
    ) {
        let failures = USERCONNECT_COPY_FAILURES.fetch_add(1, Ordering::Relaxed);
        if failures < 8 {
            print_str(b"[win32k-svc] NtUserProcessConnect USERCONNECT copy-out failed pi=");
            print_u64(pi as u64);
            print_str(b" buffer=0x");
            print_hex_u64(client_buffer);
            print_str(b" bytes=");
            print_u64(blen as u64);
            print_str(b"\n");
        }
        return false;
    }

    true
}

fn userconnect_read_u64(buffer: &[u8], offset: u64) -> u64 {
    let offset = offset as usize;
    u64::from_le_bytes([
        buffer[offset],
        buffer[offset + 1],
        buffer[offset + 2],
        buffer[offset + 3],
        buffer[offset + 4],
        buffer[offset + 5],
        buffer[offset + 6],
        buffer[offset + 7],
    ])
}

fn userconnect_write_u64(buffer: &mut [u8], offset: u64, value: u64) {
    let offset = offset as usize;
    buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

unsafe fn observe_winlogon_completed_dispatch(
    dispatch: win32k_glue::CompletedWin32kDispatch,
    pi: u64,
    scratch_base: u64,
) {
    if dispatch.ssn != 0x1077 || dispatch.status == 0 {
        return;
    }
    let hwnd = dispatch.status as u32 as u64;
    let class = dispatch.args[1];
    let name = dispatch.args[3];
    let sas_hwnd = core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_HWND) as *const u64,
    );
    if sas_hwnd != 0 && hwnd == sas_hwnd {
        if WINLOGON_SAS_MILESTONE.swap(1, Ordering::Relaxed) == 0 {
            print_str(
                b"[wl-main] winlogon created SAS window (completed NtUserCreateWindowEx -> HWND 0x",
            );
            print_hex(hwnd as u32);
            print_str(b")\n");
        }
        return;
    }
    if WINLOGON_SAS_MILESTONE.load(Ordering::Relaxed) == 0 {
        return;
    }

    if class != nt_user_callback::WC_DIALOG_ATOM {
        return;
    }
    WINLOGON_DIALOG_WINDOWS.fetch_add(1, Ordering::Relaxed);
    if !winlogon_second_sas_route_proven()
        || WINLOGON_KEY_OPENED.load(Ordering::Relaxed)
            <= WINLOGON_KEY_OPENED_AT_INJECT.load(Ordering::Relaxed)
        || name == 0
    {
        return;
    }

    let mut raw = [0u8; 16];
    let descriptor_read =
        img_spawn::client_copyin_mapped(pi, name, &mut raw, scratch_base);
    let descriptor = descriptor_read
        .then(|| nt_user_callback::LargeUnicodeStringDescriptor::parse(&raw))
        .and_then(Result::ok);
    let raw_length = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let raw_maximum_and_ansi = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let raw_buffer = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let source = if descriptor.is_some()
        && csrss_frame_get_exact_record(pi, raw_buffer & !0xfff)
            .and_then(nt_memory_manager::ClientFrameRecord::mapped_alias)
            .is_some()
    {
        1
    } else if descriptor.is_some() && csrss_frame_get(pi, raw_buffer & !0xfff) != 0 {
        3
    } else if descriptor.is_some() && client_copyin_frame_get(pi, raw_buffer & !0xfff) != 0 {
        4
    } else {
        0
    };
    let mut bytes = [0u8; nt_user_callback::MAX_DIALOG_CAPTION_CODE_UNITS * 2];
    let mut units = [0u16; nt_user_callback::MAX_DIALOG_CAPTION_CODE_UNITS];
    let mut count = 0usize;
    let mut caption_read = false;
    if let Some(descriptor) = descriptor {
        let length = descriptor.length_bytes as usize;
        caption_read = img_spawn::client_copyin_mapped(
            pi,
            descriptor.buffer,
            &mut bytes[..length],
            scratch_base,
        );
        if caption_read {
            count =
                nt_user_callback::decode_utf16le_bounded(&bytes[..length], &mut units).unwrap_or(0);
        }
    }
    let style = smss_stack_read(dispatch.caller_sp + 0x28) as u32;
    let top_level = style & 0x8000_0000 != 0 && style & 0x4000_0000 == 0;
    let caption_match = caption_read && units[..count] == nt_user_callback::IDD_LOGON_CAPTION;
    let session = core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_SHARED_VADDR + win32k_subsystem::SH_SAS_SESSION) as *const u64,
    );
    let correlated = if caption_read {
        winlogon_dialog_capture_idd_logon(session, hwnd, class, &units[..count], top_level, true)
    } else {
        false
    };
    print_str(b"[dialog-caption] hwnd=0x");
    print_hex(hwnd as u32);
    print_str(b" descriptor-read=");
    print_u64(descriptor_read as u64);
    print_str(b" parse=");
    print_u64(descriptor.is_some() as u64);
    print_str(b" len=");
    print_u64(raw_length as u64);
    print_str(b" maxansi=0x");
    print_hex(raw_maximum_and_ansi);
    print_str(b" buf=0x");
    print_hex((raw_buffer >> 32) as u32);
    print_hex(raw_buffer as u32);
    print_str(b" source=");
    print_u64(source);
    print_str(b" caption-read=");
    print_u64(caption_read as u64);
    print_str(b" units=");
    print_u64(count as u64);
    print_str(b" Logon=");
    print_u64(caption_match as u64);
    print_str(b" top-level=");
    print_u64(top_level as u64);
    print_str(b" correlated=");
    print_u64(correlated as u64);
    print_str(b"\n");
}

unsafe fn observe_completed_dialog_modal_dispatch(
    dispatch: win32k_glue::CompletedWin32kDispatch,
    badge: u64,
    tid: u64,
) {
    if winlogon_dialog_modal_expected_ssn() != dispatch.ssn {
        return;
    }
    let owner_matches = if WINLOGON_DIALOG_MODAL_COMPLETED.load(Ordering::Relaxed) != 0 {
        winlogon_dialog_modal_thread_is_owner(badge, tid)
    } else {
        winlogon_dialog_modal_thread_matches(badge, tid, dispatch.args[0])
    };
    if !owner_matches {
        return;
    }
    let (hwnd, message) = if dispatch.ssn == nt_user_callback::NTUSER_DISPATCH_MESSAGE_SSN {
        if dispatch.arg_snapshot_len as usize >= 12 {
            (
                u64::from_le_bytes(dispatch.arg_snapshot[0..8].try_into().unwrap()),
                u32::from_le_bytes(dispatch.arg_snapshot[8..12].try_into().unwrap()),
            )
        } else {
            print_str(b"[dialog-pump] ERROR completed DispatchMessage snapshot missing\n");
            (0, 0)
        }
    } else {
        (
            smss_stack_read(dispatch.args[0]),
            smss_stack_read(dispatch.args[0] + 8) as u32,
        )
    };
    let _ = winlogon_dialog_modal_observe(dispatch.ssn, dispatch.status, hwnd, message);
}

/// Capture region in dedicated shared win32k ARG pages, after the four general marshal pages.
/// Each slot has an exact dispatch owner until the authenticated provider return and its caller
/// outputs settle; nested callbacks cannot overwrite a parked capture.
pub(crate) const RC_ARG_CAPTURE_SLOT: u64 = 0x0240;
const RC_ARG_CAPTURE_SLOTS: u64 = crate::win32k_arg_capture::SLOT_COUNT as u64;
const _: () = assert!(
    RC_ARG_CAPTURE_SLOT * RC_ARG_CAPTURE_SLOTS
        <= win32k_subsystem::WIN32K_ARG_CAPTURE_FRAMES * 0x1000
);
const RC_CLASS_MENU_DESC_OFF: u64 = 0x0080;
const RC_CLASS_MENU_BUF_OFF: u64 = 0x00A0;
const GET_ICON_INFO_ICONINFO_BYTES: usize = 32;
const GET_ICON_INFO_BPP_OFF: u64 = 0x20;
const GET_ICON_INFO_STRING_BUF_OFF: u64 = 0x20;
const GET_ICON_INFO_STRING_STAGE_CAP: u64 = RC_ARG_CAPTURE_SLOT - GET_ICON_INFO_STRING_BUF_OFF;
const DEVMODEW_DMSIZE_OFF: usize = 0x44;
const DEVMODEW_DMDRIVEREXTRA_OFF: usize = 0x46;
const DEVMODEW_MIN_BYTES: usize = 0x48;
/// Covers a MAX_PATH UTF-16 wallpaper name plus its terminator within one capture slot.
const RC_ARG_BUF_CAP: u64 = RC_ARG_CAPTURE_SLOT - 0x20;
const RC_WALLPAPER_MAX_BYTES: u64 = 260 * 2;
static REGISTER_CLASS_CAPTURE_REJECT_TRACE: AtomicU64 = AtomicU64::new(0);
static ARG_CAPTURE_REFUSAL_TRACE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct CapturedStringArg {
    desc: u64,
    length: u64,
    maximum: u64,
    buffer: u64,
    staged_buffer: u64,
    ansi: bool,
}

/// Capture a client counted-string argument (`UNICODE_STRING` when `large` is false, `LARGE_STRING`
/// when true) into the shared win32k ARG frame — the NT "probe and capture" contract applied at the
/// executive's cross-VSpace boundary. Both layouts put `Buffer` at +8; they differ only in the width
/// of the leading `Length` field and in `LARGE_STRING`'s `MaximumLength:31 | bAnsi:1` word.
///
/// Returns the ARG-frame VA of the captured descriptor, or `sp_va` UNCHANGED when capture is
/// impossible. Even `Length == 0` atom/resource forms are staged: win32k still probes the descriptor
/// before interpreting `Buffer` as the atom. For nonzero strings, both descriptor and bytes are copied
/// unconditionally when readable. Legacy callers leave the original pointer for the provider's
/// own probe when capture fails; exact-witness callers use `try_capture_client_string_arg_for`
/// and fail the request before provider dispatch instead.
unsafe fn capture_client_string_arg(
    arg_capture: &mut CaptureScope,
    pi: u64,
    sp_va: u64,
    large: bool,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> u64 {
    try_capture_client_string_arg(arg_capture, pi, sp_va, large, false, filled_pages, nfilled, scratch_base)
        .map(|capture| capture.desc)
        .unwrap_or(sp_va)
}

unsafe fn try_capture_client_string_arg(
    arg_capture: &mut CaptureScope,
    pi: u64,
    sp_va: u64,
    large: bool,
    capture_empty_buffer: bool,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<CapturedStringArg> {
    try_capture_client_string_arg_impl(arg_capture,
        pi, None, sp_va, large, capture_empty_buffer, scratch_base,
    )
}

unsafe fn try_capture_client_string_arg_for(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    sp_va: u64,
    large: bool,
    capture_empty_buffer: bool,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<CapturedStringArg> {
    try_capture_client_string_arg_impl(arg_capture,
        pi, Some(process), sp_va, large, capture_empty_buffer, scratch_base,
    )
}

unsafe fn copy_client_string_bytes(
    pi: u64,
    process: Option<nt_memory_manager::ProcessIdentity>,
    va: u64,
    dst: &mut [u8],
    scratch_base: u64,
) -> bool {
    match process {
        Some(process) => img_spawn::client_copyin_process_mapped_for(
            pi, process, va, dst, scratch_base,
        ),
        None => img_spawn::client_copyin_mapped(
            pi, va, dst, scratch_base,
        ),
    }
}

unsafe fn client_read_u64_for(
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    va: u64,
    scratch_base: u64,
) -> Option<u64> {
    let mut bytes = [0u8; 8];
    img_spawn::client_copyin_process_mapped_for(
        pi, process, va, &mut bytes, scratch_base,
    )
    .then_some(u64::from_le_bytes(bytes))
}

unsafe fn try_capture_client_string_arg_impl(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process: Option<nt_memory_manager::ProcessIdentity>,
    sp_va: u64,
    large: bool,
    capture_empty_buffer: bool,
    scratch_base: u64,
) -> Option<CapturedStringArg> {
    if sp_va == 0 {
        return None;
    }
    let mut sd = [0u8; 16];
    if !copy_client_string_bytes(pi, process, sp_va, &mut sd, scratch_base) {
        return None;
    }
    let (length, maximum, ansi, buffer) = if large {
        let input = nt_kernel_exec::user_string::large_string_input(&sd, RC_ARG_BUF_CAP)?;
        (input.length, input.maximum, input.ansi, input.buffer)
    } else {
        let input = nt_kernel_exec::user_string::unicode_string_input(&sd, RC_ARG_BUF_CAP)?;
        (input.length, input.maximum, false, input.buffer)
    };
    let terminator_bytes = if ansi { 1 } else { 2 };
    let stage_buffer = length != 0 || (capture_empty_buffer && buffer != 0);
    let slot = arg_capture.reserve_slot()? as u64;
    let desc = rc_arg_slot_base(slot);
    let buf = desc + 0x20;
    let captured_buffer = if stage_buffer {
        let mut chars = [0u8; RC_ARG_BUF_CAP as usize];
        if length != 0
            && !copy_client_string_bytes(
                pi,
                process,
                buffer,
                &mut chars[..length as usize],
                scratch_base,
            )
        {
            return None;
        }
        core::ptr::write_bytes(desc as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
        if length != 0 {
            core::ptr::copy_nonoverlapping(chars.as_ptr(), buf as *mut u8, length as usize);
        }
        if ansi {
            core::ptr::write_volatile((buf + length) as *mut u8, 0);
        } else {
            core::ptr::write_volatile((buf + length) as *mut u16, 0);
        }
        buf
    } else {
        core::ptr::write_bytes(desc as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
        buffer
    };
    let staged_maximum = if stage_buffer || length != 0 {
        length + terminator_bytes
    } else {
        maximum
    };
    if large {
        // LARGE_STRING: Length(u32), MaximumLength:31|bAnsi:1 (u32), Buffer(u64). Preserve bAnsi.
        let ansi_bit = if ansi { 0x8000_0000 } else { 0 };
        core::ptr::write_volatile(desc as *mut u32, length as u32);
        core::ptr::write_volatile((desc + 4) as *mut u32, staged_maximum as u32 | ansi_bit);
    } else {
        core::ptr::write_volatile(desc as *mut u16, length as u16);
        core::ptr::write_volatile((desc + 2) as *mut u16, staged_maximum as u16);
        core::ptr::write_volatile((desc + 4) as *mut u32, 0); // explicit x64 padding
    }
    core::ptr::write_volatile((desc + 8) as *mut u64, captured_buffer);
    Some(CapturedStringArg {
        desc,
        length,
        maximum,
        buffer,
        staged_buffer: captured_buffer,
        ansi,
    })
}

unsafe fn capture_client_devmodew_arg(
    arg_capture: &mut CaptureScope,
    pi: u64,
    devmode: u64,
    scratch_base: u64,
) -> u64 {
    if devmode == 0 {
        return 0;
    }
    let mut header = [0u8; DEVMODEW_MIN_BYTES];
    if !img_spawn::client_copyin_mapped(
        pi,
        devmode,
        &mut header,
        scratch_base,
    ) {
        return devmode;
    }
    let dm_size = u16::from_le_bytes(
        header[DEVMODEW_DMSIZE_OFF..DEVMODEW_DMSIZE_OFF + 2]
            .try_into()
            .unwrap(),
    ) as usize;
    let dm_driver_extra = u16::from_le_bytes(
        header[DEVMODEW_DMDRIVEREXTRA_OFF..DEVMODEW_DMDRIVEREXTRA_OFF + 2]
            .try_into()
            .unwrap(),
    ) as usize;
    let Some(size) = dm_size.checked_add(dm_driver_extra) else {
        return devmode;
    };
    if !(DEVMODEW_MIN_BYTES..=RC_ARG_CAPTURE_SLOT as usize).contains(&size) {
        return devmode;
    }

    let Some(slot) = arg_capture.reserve_slot() else { return devmode };
    let slot = slot as u64;
    let staged = rc_arg_slot_base(slot);
    core::ptr::write_bytes(staged as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    let mut bytes = [0u8; RC_ARG_CAPTURE_SLOT as usize];
    if !img_spawn::client_copyin_mapped(
        pi,
        devmode,
        &mut bytes[..size],
        scratch_base,
    ) {
        return devmode;
    }
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), staged as *mut u8, size);
    staged
}

unsafe fn capture_required_client_unicode_string_arg(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    descriptor: u64,
    scratch_base: u64,
) -> Option<u64> {
    if descriptor == 0 {
        return None;
    }
    let mut sd = [0u8; 16];
    if !copy_client_string_bytes(
        pi, Some(process), descriptor, &mut sd, scratch_base,
    ) {
        return None;
    }
    let input = nt_kernel_exec::user_string::required_unicode_string(&sd, RC_ARG_BUF_CAP as usize)?;
    let length = input.length;
    let mut chars = [0u8; RC_ARG_BUF_CAP as usize];
    if !copy_client_string_bytes(
        pi, Some(process), input.buffer, &mut chars[..input.probe_length], scratch_base,
    ) {
        return None;
    }

    let slot = arg_capture.reserve_slot()? as u64;
    let desc = rc_arg_slot_base(slot);
    let buf = desc + 0x20;
    core::ptr::write_bytes(desc as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    if length != 0 {
        core::ptr::copy_nonoverlapping(chars.as_ptr(), buf as *mut u8, length);
    }
    core::ptr::write_volatile((buf + length as u64) as *mut u16, 0);
    core::ptr::write_volatile(desc as *mut u16, length as u16);
    core::ptr::write_volatile((desc + 2) as *mut u16, (length + 2) as u16);
    core::ptr::write_volatile((desc + 4) as *mut u32, 0);
    core::ptr::write_volatile((desc + 8) as *mut u64, buf);
    Some(desc)
}

unsafe fn stage_unicode_string_descriptor_for_win32k(
    pi: u64,
    process: Option<nt_memory_manager::ProcessIdentity>,
    descriptor: u64,
    desc_out: u64,
    buf_out: u64,
    buf_cap: u64,
    scratch_base: u64,
) -> bool {
    core::ptr::write_bytes(desc_out as *mut u8, 0, 16);
    if descriptor == 0 {
        return true;
    }
    let mut sd = [0u8; 16];
    if !copy_client_string_bytes(
        pi, process, descriptor, &mut sd, scratch_base,
    ) {
        return false;
    }
    let length = u16::from_le_bytes([sd[0], sd[1]]) as u64;
    let maximum = u16::from_le_bytes([sd[2], sd[3]]) as u64;
    let buffer = u64::from_le_bytes(sd[8..16].try_into().unwrap());
    if length & 1 != 0 {
        return false;
    }
    if length != 0 && (buffer == 0 || length > maximum || length + 2 > buf_cap) {
        return false;
    }
    core::ptr::copy_nonoverlapping(sd.as_ptr(), desc_out as *mut u8, sd.len());
    if length != 0 {
        let out = core::slice::from_raw_parts_mut(buf_out as *mut u8, length as usize);
        if !copy_client_string_bytes(
            pi, process, buffer, out, scratch_base,
        ) {
            return false;
        }
        core::ptr::write_volatile((buf_out + length) as *mut u16, 0);
        core::ptr::write_volatile((desc_out + 2) as *mut u16, (length + 2) as u16);
        core::ptr::write_volatile((desc_out + 8) as *mut u64, buf_out);
    }
    true
}

#[derive(Clone, Copy)]
struct CapturedGetClassInfo {
    process: nt_memory_manager::ProcessIdentity,
    wnd_client: u64,
    menu_client: u64,
    class_desc: u64,
    wnd_out: u64,
    menu_out: u64,
}

#[derive(Clone, Copy)]
struct CapturedGetClassName {
    process: nt_memory_manager::ProcessIdentity,
    desc_client: u64,
    buffer_client: u64,
    desc_out: u64,
    buffer_out: u64,
    maximum: u16,
}

#[derive(Clone, Copy)]
struct CapturedGetAtomName {
    process: nt_memory_manager::ProcessIdentity,
    buffer_client: u64,
    desc_out: u64,
    buffer_out: u64,
    maximum: u16,
}

impl CapturedGetClassName {
    fn class_string_plan(self) -> nt_kernel_exec::win32k_class_output::ClassStringOutputPlan {
        nt_kernel_exec::win32k_class_output::ClassStringOutputPlan {
            owner: self.process,
            staged_descriptor: self.desc_out,
            staged_buffer: self.buffer_out,
            staged_maximum: (self.maximum as u64).min(RC_ARG_BUF_CAP) as u16,
            client_buffer: self.buffer_client,
            client_maximum: self.maximum,
        }
    }
}

impl CapturedGetAtomName {
    fn class_string_plan(self) -> nt_kernel_exec::win32k_class_output::ClassStringOutputPlan {
        nt_kernel_exec::win32k_class_output::ClassStringOutputPlan {
            owner: self.process,
            staged_descriptor: self.desc_out,
            staged_buffer: self.buffer_out,
            staged_maximum: (self.maximum as u64).min(RC_ARG_BUF_CAP) as u16,
            client_buffer: self.buffer_client,
            client_maximum: self.maximum,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CapturedUnicodeStringOut {
    desc_client: u64,
    buffer_client: u64,
    maximum_client: u16,
    desc_out: u64,
    buffer_out: u64,
    buffer_cap: u16,
    original_desc: [u8; 16],
}

#[derive(Clone, Copy)]
pub(crate) struct CapturedGetIconInfo {
    iconinfo_client: u64,
    iconinfo_out: u64,
    bpp_client: u64,
    bpp_out: u64,
    module: Option<CapturedUnicodeStringOut>,
    resource: Option<CapturedUnicodeStringOut>,
}

impl CapturedGetIconInfo {
    const fn empty() -> Self {
        Self {
            iconinfo_client: 0,
            iconinfo_out: 0,
            bpp_client: 0,
            bpp_out: 0,
            module: None,
            resource: None,
        }
    }
}

fn rc_arg_slot_base(slot: u64) -> u64 {
    win32k_subsystem::WIN32K_ARG_CAPTURE_BASE + slot * RC_ARG_CAPTURE_SLOT
}

fn is_int_resource_value(value: u64) -> bool {
    value != 0 && value <= 0xffff
}

unsafe fn capture_get_class_info_graph(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    class_name: u64,
    wnd_class: u64,
    menu_name_ptr: u64,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<CapturedGetClassInfo> {
    use nt_kernel_exec::user_class::WNDCLASSEXW_SIZE;

    if class_name == 0 || wnd_class == 0 {
        return None;
    }
    let class_slot = arg_capture.reserve_slot()? as u64;
    let out_slot = arg_capture.reserve_slot()? as u64;
    let class_base = rc_arg_slot_base(class_slot);
    let out_base = rc_arg_slot_base(out_slot);
    core::ptr::write_bytes(class_base as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    core::ptr::write_bytes(out_base as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    if !stage_unicode_string_descriptor_for_win32k(
        pi,
        Some(process),
        class_name,
        class_base,
        class_base + 0x20,
        RC_ARG_CAPTURE_SLOT - 0x20,
        scratch_base,
    ) {
        return None;
    }

    let mut wnd = [0u8; WNDCLASSEXW_SIZE];
    // ReactOS preserves caller-owned fields such as cbSize and lpszClassName while populating the
    // remaining WNDCLASSEXW result. The isolation boundary must therefore capture the complete seed
    // and fail closed if any byte is inaccessible.
    if !img_spawn::client_copyin_process_mapped_for(
        pi,
        process,
        wnd_class,
        &mut wnd,
        scratch_base,
    ) {
        return None;
    }
    let wnd_out = out_base;
    let menu_out = out_base + WNDCLASSEXW_SIZE as u64;
    core::ptr::copy_nonoverlapping(wnd.as_ptr(), wnd_out as *mut u8, wnd.len());
    core::ptr::write_unaligned(menu_out as *mut u64, 0);
    Some(CapturedGetClassInfo {
        process,
        wnd_client: wnd_class,
        menu_client: menu_name_ptr,
        class_desc: class_base,
        wnd_out,
        menu_out,
    })
}

unsafe fn copy_back_get_class_info(
    handler: &mut ExecNtHandler,
    pi: usize,
    capture: CapturedGetClassInfo,
    stage: &impl nt_kernel_exec::win32k_staged_output::StageBytes,
    scratch_base: u64,
) -> Result<(), win32k_staged_output::CopyBackFailed> {
    use nt_kernel_exec::user_class::WNDCLASSEXW_SIZE;
    use win32k_staged_output::CopyBackFailed;

    // Check every staged range before entering the first client write.
    let wnd_bytes = stage.bytes(capture.wnd_out, WNDCLASSEXW_SIZE)
        .ok_or(CopyBackFailed::BeforeClientWrite)?;
    let menu_value = if capture.menu_client == 0 {
        None
    } else {
        Some(stage.bytes(capture.menu_out, 8)
            .ok_or(CopyBackFailed::BeforeClientWrite)?)
    };
    if let Some(menu_value) = menu_value {
        if !img_spawn::client_write_process_mapped_for(
            handler, pi as u64, capture.process, capture.menu_client, menu_value, scratch_base,
        ) {
            return Err(CopyBackFailed::WriteEntered);
        }
    }
    if !img_spawn::client_write_process_mapped_for(
        handler, pi as u64, capture.process, capture.wnd_client, wnd_bytes, scratch_base,
    ) {
        return Err(CopyBackFailed::WriteEntered);
    }
    Ok(())
}

unsafe fn capture_get_class_name_out(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    class_name: u64,
    scratch_base: u64,
) -> Option<CapturedGetClassName> {
    if class_name == 0 {
        return None;
    }
    let mut raw = [0u8; 16];
    if !img_spawn::client_copyin_process_mapped_for(
        pi,
        process,
        class_name,
        &mut raw,
        scratch_base,
    ) {
        return None;
    }
    let length = u16::from_le_bytes([raw[0], raw[1]]);
    let maximum = u16::from_le_bytes([raw[2], raw[3]]);
    let buffer = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if length & 1 != 0 || maximum < length || maximum == 0 || buffer == 0 {
        return None;
    }
    let staged_max = (maximum as u64).min(RC_ARG_BUF_CAP) as u16;
    if staged_max < 2 || length > staged_max {
        return None;
    }

    let slot = arg_capture.reserve_slot()? as u64;
    let desc_out = rc_arg_slot_base(slot);
    let buffer_out = desc_out + 0x20;
    core::ptr::write_bytes(desc_out as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    raw[2..4].copy_from_slice(&staged_max.to_le_bytes());
    raw[8..16].copy_from_slice(&buffer_out.to_le_bytes());
    core::ptr::copy_nonoverlapping(raw.as_ptr(), desc_out as *mut u8, raw.len());
    Some(CapturedGetClassName {
        process,
        desc_client: class_name,
        buffer_client: buffer,
        desc_out,
        buffer_out,
        maximum,
    })
}

unsafe fn copy_back_get_class_name(
    handler: &mut ExecNtHandler,
    pi: u64,
    capture: CapturedGetClassName,
    stage: &impl nt_kernel_exec::win32k_staged_output::StageBytes,
    chars_returned: u64,
    scratch_base: u64,
) -> Result<(), win32k_staged_output::CopyBackFailed> {
    use win32k_staged_output::CopyBackFailed;
    let plan = capture.class_string_plan();
    let Some(output) = nt_kernel_exec::win32k_class_output::ClassStringOutput::prepare(
        stage, plan, capture.process, chars_returned,
    ) else { return Err(CopyBackFailed::BeforeClientWrite) };
    if !img_spawn::client_write_process_mapped_for(
        handler,
        pi,
        capture.process,
        capture.buffer_client,
        output.text,
        scratch_base,
    ) {
        return Err(CopyBackFailed::WriteEntered);
    }
    if !img_spawn::client_write_process_mapped_for(
        handler,
        pi,
        capture.process,
        capture.desc_client,
        &output.descriptor,
        scratch_base,
    ) {
        return Err(CopyBackFailed::WriteEntered);
    }
    Ok(())
}

unsafe fn capture_get_atom_name_out(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    atom_name: u64,
    scratch_base: u64,
) -> Option<CapturedGetAtomName> {
    if atom_name == 0 {
        return None;
    }
    let mut raw = [0u8; 16];
    if !copy_client_string_bytes(
        pi, Some(process), atom_name, &mut raw, scratch_base,
    ) {
        return None;
    }
    let maximum = u16::from_le_bytes([raw[2], raw[3]]);
    let buffer = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if maximum < 2 || buffer == 0 {
        return None;
    }

    let staged_max = (maximum as u64).min(RC_ARG_BUF_CAP) as u16;
    let slot = arg_capture.reserve_slot()? as u64;
    let desc_out = rc_arg_slot_base(slot);
    let buffer_out = desc_out + 0x20;
    core::ptr::write_bytes(desc_out as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    raw[2..4].copy_from_slice(&staged_max.to_le_bytes());
    raw[8..16].copy_from_slice(&buffer_out.to_le_bytes());
    core::ptr::copy_nonoverlapping(raw.as_ptr(), desc_out as *mut u8, raw.len());
    Some(CapturedGetAtomName {
        process,
        buffer_client: buffer,
        desc_out,
        buffer_out,
        maximum,
    })
}

unsafe fn copy_back_get_atom_name(
    handler: &mut ExecNtHandler,
    pi: u64,
    capture: CapturedGetAtomName,
    stage: &impl nt_kernel_exec::win32k_staged_output::StageBytes,
    chars_returned: u64,
    scratch_base: u64,
) -> Result<(), win32k_staged_output::CopyBackFailed> {
    use win32k_staged_output::CopyBackFailed;
    let plan = capture.class_string_plan();
    let Some(output) = nt_kernel_exec::win32k_class_output::AtomStringOutput::prepare(
        stage, plan, capture.process, chars_returned,
    ) else { return Err(CopyBackFailed::BeforeClientWrite) };
    if !img_spawn::client_write_process_mapped_for(
        handler,
        pi,
        capture.process,
        capture.buffer_client,
        output.text,
        scratch_base,
    ) {
        return Err(CopyBackFailed::WriteEntered);
    }
    Ok(())
}

unsafe fn stage_session_atom_name(
    nt_handler: &mut ExecNtHandler,
    atom: u16,
    capture: CapturedGetAtomName,
) -> Option<u64> {
    let mut units = [0u16; nt_kernel_exec::user_class::CLASS_ATOM_NAME_CAP];
    let len = nt_handler.lookup_class_atom_name(atom, &mut units)?;
    let byte_len = len.checked_mul(2)?;
    let total_len = byte_len.checked_add(2)?;
    let max = (capture.maximum as usize).min(RC_ARG_BUF_CAP as usize);
    if total_len > max {
        nt_handler.record_class_atom_name_serve(false);
        return None;
    }
    for (index, unit) in units[..len].iter().enumerate() {
        core::ptr::write_unaligned((capture.buffer_out + index as u64 * 2) as *mut u16, *unit);
    }
    core::ptr::write_unaligned((capture.buffer_out + byte_len as u64) as *mut u16, 0);
    core::ptr::write_unaligned(capture.desc_out as *mut u16, byte_len as u16);
    nt_handler.record_class_atom_name_serve(true);
    Some(len as u64)
}

unsafe fn stage_unicode_string_output_for_win32k(
    arg_capture: &mut CaptureScope,
    pi: u64,
    descriptor: u64,
    scratch_base: u64,
) -> Option<CapturedUnicodeStringOut> {
    if descriptor == 0 {
        return None;
    }

    let mut raw = [0u8; 16];
    if !img_spawn::client_copyin_mapped(
        pi,
        descriptor,
        &mut raw,
        scratch_base,
    ) {
        return None;
    }

    let maximum_client = u16::from_le_bytes([raw[2], raw[3]]);
    let buffer_client = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let buffer_cap = (maximum_client as u64).min(GET_ICON_INFO_STRING_STAGE_CAP) as u16;
    if maximum_client != 0 && (buffer_client == 0 || buffer_cap < 2) {
        return None;
    }

    let slot = arg_capture.reserve_slot()? as u64;
    let desc_out = rc_arg_slot_base(slot);
    let buffer_out = desc_out + GET_ICON_INFO_STRING_BUF_OFF;
    core::ptr::write_bytes(desc_out as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    core::ptr::write_unaligned(desc_out as *mut u16, 0);
    core::ptr::write_unaligned((desc_out + 2) as *mut u16, buffer_cap);
    core::ptr::write_unaligned((desc_out + 4) as *mut u32, 0);
    core::ptr::write_unaligned(
        (desc_out + 8) as *mut u64,
        if buffer_cap != 0 { buffer_out } else { 0 },
    );

    Some(CapturedUnicodeStringOut {
        desc_client: descriptor,
        buffer_client,
        maximum_client,
        desc_out,
        buffer_out,
        buffer_cap,
        original_desc: raw,
    })
}

#[derive(Clone, Copy)]
enum RegisterClassGraphCaptureError {
    Probe,
    InvalidParameter,
}

unsafe fn capture_register_class_graph(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    wnd_class: u64,
    class_menu: u64,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Result<CapturedRegisterClassGraph, RegisterClassGraphCaptureError> {
    use nt_kernel_exec::user_class::WNDCLASSEXW_SIZE;

    let mut wnd = [0u8; WNDCLASSEXW_SIZE];
    if wnd_class == 0
        || !copy_client_string_bytes(
            pi, Some(process), wnd_class, &mut wnd, scratch_base,
        )
    {
        return Err(RegisterClassGraphCaptureError::Probe);
    }
    let mut menu = [0u8; 24];
    if class_menu == 0
        || !copy_client_string_bytes(
            pi, Some(process), class_menu, &mut menu, scratch_base,
        )
    {
        return Err(RegisterClassGraphCaptureError::Probe);
    }

    let slot = arg_capture.reserve_slot().ok_or(RegisterClassGraphCaptureError::Probe)? as u64;
    let base = win32k_subsystem::WIN32K_ARG_CAPTURE_BASE + slot * RC_ARG_CAPTURE_SLOT;
    let wnd_out = base;
    let menu_out = base + WNDCLASSEXW_SIZE as u64 + 0x10;
    let menu_desc_out = base + RC_CLASS_MENU_DESC_OFF;
    let menu_buf_out = base + RC_CLASS_MENU_BUF_OFF;
    let menu_buf_cap = RC_ARG_CAPTURE_SLOT - RC_CLASS_MENU_BUF_OFF;
    core::ptr::write_bytes(base as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    core::ptr::copy_nonoverlapping(wnd.as_ptr(), wnd_out as *mut u8, wnd.len());
    let mut staged_wnd = [0u8; WNDCLASSEXW_SIZE];
    core::ptr::copy_nonoverlapping(
        wnd_out as *const u8,
        staged_wnd.as_mut_ptr(),
        staged_wnd.len(),
    );
    let valid_client_header = nt_kernel_exec::user_class::valid_register_class_header(&wnd);
    if !valid_client_header || staged_wnd != wnd {
        if REGISTER_CLASS_CAPTURE_REJECT_TRACE.fetch_add(1, Ordering::Relaxed) < 16 {
            print_str(b"[w32marshal] RegisterClassExWOW rejected class header pi=");
            print_u64(pi);
            print_str(b" client-cbsize=0x");
            print_hex_u64(u32::from_le_bytes(wnd[..4].try_into().unwrap()) as u64);
            print_str(b" staged-cbsize=0x");
            print_hex_u64(u32::from_le_bytes(staged_wnd[..4].try_into().unwrap()) as u64);
            print_str(b" changed=");
            print_u64((staged_wnd != wnd) as u64);
            print_str(b"\n");
        }
        return Err(if valid_client_header {
            RegisterClassGraphCaptureError::Probe
        } else {
            RegisterClassGraphCaptureError::InvalidParameter
        });
    }

    let menu_descriptor = u64::from_le_bytes(menu[16..24].try_into().unwrap());
    if menu_descriptor == 0 {
        return Err(RegisterClassGraphCaptureError::Probe);
    }
    if !stage_unicode_string_descriptor_for_win32k(
        pi,
        Some(process),
        menu_descriptor,
        menu_desc_out,
        menu_buf_out,
        menu_buf_cap,
        scratch_base,
    ) {
        return Err(RegisterClassGraphCaptureError::Probe);
    }
    let menu_length = core::ptr::read_unaligned(menu_desc_out as *const u16) as u64;
    let menu_buffer = core::ptr::read_unaligned((menu_desc_out + 8) as *const u64);
    if !nt_kernel_exec::user_class::valid_register_class_menu_name(menu_length, menu_buffer) {
        return Err(RegisterClassGraphCaptureError::InvalidParameter);
    }
    menu[16..24].copy_from_slice(&menu_desc_out.to_le_bytes());
    core::ptr::copy_nonoverlapping(menu.as_ptr(), menu_out as *mut u8, menu.len());
    Ok(CapturedRegisterClassGraph {
        wnd: wnd_out,
        menu: menu_out,
        menu_desc: menu_desc_out,
        menu_buffer: menu_buf_out,
    })
}

#[derive(Clone, Copy)]
struct CapturedRegisterClassGraph {
    wnd: u64,
    menu: u64,
    menu_desc: u64,
    menu_buffer: u64,
}

enum CapturedCursorString {
    Atom(u16),
    Text(usize),
}

#[derive(Clone, Copy)]
struct CapturedClassAtomName {
    len: usize,
    units: [u16; nt_kernel_exec::user_class::CLASS_ATOM_NAME_CAP],
}

impl CapturedClassAtomName {
    fn as_slice(&self) -> &[u16] {
        &self.units[..self.len]
    }
}

/// Capture one `UNICODE_STRING` used by `NtUserFindExistingCursorIcon`. A zero-length resource is
/// the MAKEINTRESOURCE form: its Buffer field is the integer identity and is never dereferenced.
unsafe fn capture_cursor_counted_string(
    pi: u64,
    descriptor: u64,
    allow_atom: bool,
    units: &mut [u16; nt_kernel_exec::user_cursor::CURSOR_TEXT_CAP],
    scratch_base: u64,
) -> Option<CapturedCursorString> {
    use nt_kernel_exec::user_cursor::{
        decode_utf16, parse_string_descriptor, CursorStringDescriptor,
    };

    let mut raw = [0u8; 16];
    if descriptor == 0
        || !img_spawn::client_copyin_mapped(
            pi, descriptor, &mut raw, scratch_base,
        )
    {
        return None;
    }
    let (length, buffer) = match parse_string_descriptor(&raw, allow_atom)? {
        CursorStringDescriptor::Atom(atom) => return Some(CapturedCursorString::Atom(atom)),
        CursorStringDescriptor::Text { byte_len, buffer } => (byte_len, buffer),
    };
    let mut bytes = [0u8; nt_kernel_exec::user_cursor::CURSOR_TEXT_CAP * 2];
    if !img_spawn::client_copyin_mapped(
        pi, buffer, &mut bytes[..length], scratch_base,
    ) {
        return None;
    }
    decode_utf16(&bytes[..length], units).map(CapturedCursorString::Text)
}

unsafe fn staged_class_name_identity(
    descriptor: u64,
    staged_buffer: u64,
    buffer_cap: u64,
    allow_none: bool,
) -> Option<(
    nt_kernel_exec::user_class::ClassNameIdentity,
    Option<CapturedClassAtomName>,
)> {
    use nt_kernel_exec::user_class::{ClassNameIdentity, CLASS_ATOM_NAME_CAP};
    use nt_kernel_exec::user_cursor::{
        decode_utf16, parse_string_descriptor, CursorStringDescriptor, CURSOR_TEXT_CAP,
    };

    let mut raw = [0u8; 16];
    core::ptr::copy_nonoverlapping(descriptor as *const u8, raw.as_mut_ptr(), raw.len());
    let length = u16::from_le_bytes([raw[0], raw[1]]);
    let buffer = u64::from_le_bytes(raw[8..16].try_into().ok()?);
    if allow_none && length == 0 && buffer == 0 {
        return Some((ClassNameIdentity::none(), None));
    }
    match parse_string_descriptor(&raw, true)? {
        CursorStringDescriptor::Atom(atom) => Some((ClassNameIdentity::atom(atom), None)),
        CursorStringDescriptor::Text { byte_len, buffer } => {
            if buffer != staged_buffer || (byte_len as u64).checked_add(2)? > buffer_cap {
                return None;
            }
            let bytes = core::slice::from_raw_parts(buffer as *const u8, byte_len);
            let mut captured = [0u16; CURSOR_TEXT_CAP];
            let len = decode_utf16(bytes, &mut captured)?;
            let identity = ClassNameIdentity::name(&captured[..len])?;
            let atom_name = if len <= CLASS_ATOM_NAME_CAP {
                let mut units = [0u16; CLASS_ATOM_NAME_CAP];
                units[..len].copy_from_slice(&captured[..len]);
                Some(CapturedClassAtomName { len, units })
            } else {
                None
            };
            Some((identity, atom_name))
        }
    }
}

unsafe fn capture_cursor_identity_key(
    pi: u64,
    module_descriptor: u64,
    resource_descriptor: u64,
    icon_kind: u32,
    scratch_base: u64,
) -> Option<nt_kernel_exec::user_cursor::CursorLookupKey> {
    use nt_kernel_exec::user_cursor::{CursorLookupKey, CursorResource, CURSOR_TEXT_CAP};

    let mut module = [0u16; CURSOR_TEXT_CAP];
    let module_len = match capture_cursor_counted_string(
        pi,
        module_descriptor,
        false,
        &mut module,
        scratch_base,
    )? {
        CapturedCursorString::Text(len) => len,
        CapturedCursorString::Atom(_) => return None,
    };
    let mut resource_name = [0u16; CURSOR_TEXT_CAP];
    let resource = match capture_cursor_counted_string(
        pi,
        resource_descriptor,
        true,
        &mut resource_name,
        scratch_base,
    )? {
        CapturedCursorString::Atom(atom) => CursorResource::atom(atom),
        CapturedCursorString::Text(len) => CursorResource::name(&resource_name[..len])?,
    };
    CursorLookupKey::new(&module[..module_len], resource, icon_kind)
}

unsafe fn capture_find_existing_cursor_key(
    pi: u64,
    module_descriptor: u64,
    resource_descriptor: u64,
    parameter: u64,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<nt_kernel_exec::user_cursor::CursorLookupKey> {
    if parameter == 0 {
        return None;
    }
    let mut params = [0u8; 12];
    if !img_spawn::client_copyin_mapped(
        pi,
        parameter,
        &mut params,
        scratch_base,
    ) {
        return None;
    }
    let icon_kind = (u32::from_le_bytes(params[0..4].try_into().ok()?) != 0) as u32;
    capture_cursor_identity_key(
        pi,
        module_descriptor,
        resource_descriptor,
        icon_kind,
        scratch_base,
    )
}

unsafe fn stage_cursor_lookup_args(
    arg_capture: &mut CaptureScope,
    pi: u64,
    module_descriptor: u64,
    resource_descriptor: u64,
    parameter: u64,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<(u64, u64, u64)> {
    let module = try_capture_client_string_arg(arg_capture,
        pi,
        module_descriptor,
        false,
        false,
        filled_pages,
        nfilled,
        scratch_base,
    )?;
    let resource = try_capture_client_string_arg(arg_capture,
        pi,
        resource_descriptor,
        false,
        false,
        filled_pages,
        nfilled,
        scratch_base,
    )?;
    if parameter == 0 {
        return None;
    }
    let mut params = [0u8; 12];
    if !img_spawn::client_copyin_mapped(
        pi,
        parameter,
        &mut params,
        scratch_base,
    ) {
        return None;
    }

    let slot = arg_capture.reserve_slot()? as u64;
    let param_out = rc_arg_slot_base(slot);
    core::ptr::write_bytes(param_out as *mut u8, 0, RC_ARG_CAPTURE_SLOT as usize);
    core::ptr::copy_nonoverlapping(params.as_ptr(), param_out as *mut u8, params.len());
    Some((module.desc, resource.desc, param_out))
}

/// Capture the identity assigned by a real `NtUserSetCursorIconData`. `CURSORDATA.rt` is RT_CURSOR
/// (1) or RT_ICON (3); normalize it to the canonical BOOL stored by a later lookup key.
unsafe fn capture_cursor_set_data_key(
    pi: u64,
    module_descriptor: u64,
    resource_descriptor: u64,
    cursor_data: u64,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<nt_kernel_exec::user_cursor::CursorLookupKey> {
    let mut data_prefix = [0u8; 18];
    if cursor_data == 0
        || !img_spawn::client_copyin_mapped(
            pi,
            cursor_data,
            &mut data_prefix,
            scratch_base,
        )
    {
        return None;
    }
    let icon_kind = match u16::from_le_bytes([data_prefix[16], data_prefix[17]]) {
        1 => 0,
        3 => 1,
        _ => return None,
    };
    capture_cursor_identity_key(
        pi,
        module_descriptor,
        resource_descriptor,
        icon_kind,
        scratch_base,
    )
}

unsafe fn stage_optional_cursor_string_arg(
    arg_capture: &mut CaptureScope,
    pi: u64,
    descriptor: u64,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<u64> {
    if descriptor == 0 {
        return Some(0);
    }
    try_capture_client_string_arg(arg_capture,
        pi,
        descriptor,
        false,
        false,
        filled_pages,
        nfilled,
        scratch_base,
    )
    .map(|capture| capture.desc)
}

/// Capture `NtUserSetCursorIconData`'s pointer graph before isolated win32k probes it. ReactOS first
/// copies the top-level `CURSORDATA`, then, for animated cursors, copies `aspcur`, `aicur`, and
/// `ajifRate` into kernel memory and rewrites the three pointers. The isolated provider needs the
/// same ownership boundary because the original pointers are process-private client VAs.
unsafe fn stage_cursor_icon_data_args(
    arg_capture: &mut CaptureScope,
    pi: u64,
    process_generation: u64,
    hcursor: u64,
    module_descriptor: u64,
    resource_descriptor: u64,
    cursor_data: u64,
    filled_pages: &[u64],
    nfilled: usize,
    scratch_base: u64,
) -> Option<(u64, u64, u64, win32k_bulk_mapping::BulkStage)> {
    let staged_module = stage_optional_cursor_string_arg(arg_capture,
        pi,
        module_descriptor,
        filled_pages,
        nfilled,
        scratch_base,
    )?;
    let staged_resource = stage_optional_cursor_string_arg(arg_capture,
        pi,
        resource_descriptor,
        filled_pages,
        nfilled,
        scratch_base,
    )?;

    let mut data = [0u8; CURSORDATA_BYTES];
    if cursor_data == 0
        || !img_spawn::client_copyin_mapped(
            pi,
            cursor_data,
            &mut data,
            scratch_base,
        )
    {
        return None;
    }

    let flags = u32::from_le_bytes(
        data[CURSORDATA_FLAGS_OFF..CURSORDATA_FLAGS_OFF + 4]
            .try_into()
            .unwrap(),
    );
    let rt = u16::from_le_bytes(data[0x10..0x12].try_into().unwrap());
    let cpcur = u32::from_le_bytes(
        data[CURSORDATA_CPCUR_OFF..CURSORDATA_CPCUR_OFF + 4]
            .try_into()
            .unwrap(),
    );
    let cicur = u32::from_le_bytes(
        data[CURSORDATA_CICUR_OFF..CURSORDATA_CICUR_OFF + 4]
            .try_into()
            .unwrap(),
    );
    let trace = SET_CURSOR_ICON_DATA_MARSHAL_TRACE.fetch_add(1, Ordering::Relaxed);
    if trace < 96 {
        print_str(b"[w32marshal] NtUserSetCursorIconData pi=");
        print_u64(pi);
        print_str(b" hcursor=0x");
        print_hex_u64(hcursor);
        print_str(b" rt=");
        print_u64(rt as u64);
        print_str(b" flags=0x");
        print_hex_u64(flags as u64);
        print_str(b" cpcur=");
        print_u64(cpcur as u64);
        print_str(b" cicur=");
        print_u64(cicur as u64);
    }

    if flags & CURSORF_ACON == 0 {
        let layout = nt_hosted_runtime::Win32kBulkLayout::flat(CURSORDATA_BYTES as u64)?;
        let stage = win32k_bulk_mapping::reserve(pi as u32, process_generation, layout)?;
        let base = stage.base();
        core::ptr::copy_nonoverlapping(data.as_ptr(), base as *mut u8, data.len());
        core::ptr::write_unaligned((base + CURSORDATA_ASPCUR_OFF as u64) as *mut u64, 0);
        core::ptr::write_unaligned((base + CURSORDATA_AICUR_OFF as u64) as *mut u64, 0);
        core::ptr::write_unaligned((base + CURSORDATA_AJIFRATE_OFF as u64) as *mut u64, 0);
        if trace < 96 {
            print_str(b" staged=0x");
            print_hex_u64(base);
            print_str(b" standard\n");
        }
        return Some((staged_module, staged_resource, base, stage));
    }

    if cpcur == 0 || cicur == 0 || cpcur > CURSORDATA_ACON_LIMIT || cicur > CURSORDATA_ACON_LIMIT {
        if trace < 96 {
            print_str(b" range-fail\n");
        }
        return None;
    }
    let aspcur_client = u64::from_le_bytes(
        data[CURSORDATA_ASPCUR_OFF..CURSORDATA_ASPCUR_OFF + 8]
            .try_into()
            .unwrap(),
    );
    let aicur_client = u64::from_le_bytes(
        data[CURSORDATA_AICUR_OFF..CURSORDATA_AICUR_OFF + 8]
            .try_into()
            .unwrap(),
    );
    let ajif_rate_client = u64::from_le_bytes(
        data[CURSORDATA_AJIFRATE_OFF..CURSORDATA_AJIFRATE_OFF + 8]
            .try_into()
            .unwrap(),
    );
    if aspcur_client == 0 || aicur_client == 0 || ajif_rate_client == 0 {
        if trace < 96 {
            print_str(b" null-acon-pointers aspcur=0x");
            print_hex_u64(aspcur_client);
            print_str(b" aicur=0x");
            print_hex_u64(aicur_client);
            print_str(b" ajif=0x");
            print_hex_u64(ajif_rate_client);
            print_str(b"\n");
        }
        return None;
    }

    let mut offset = align_up_u64(CURSORDATA_BYTES as u64, 8)?;
    let aspcur_bytes = (cpcur as u64).checked_mul(CURSORDATA_BYTES as u64)?;
    let aicur_bytes = (cicur as u64).checked_mul(4)?;
    let ajif_rate_bytes = (cicur as u64).checked_mul(4)?;

    let aspcur_offset = offset;
    offset = align_up_u64(offset.checked_add(aspcur_bytes)?, 8)?;
    let aicur_offset = offset;
    offset = align_up_u64(offset.checked_add(aicur_bytes)?, 4)?;
    let ajif_rate_offset = offset;
    offset = align_up_u64(offset.checked_add(ajif_rate_bytes)?, 4)?;
    let Some(layout) = nt_hosted_runtime::Win32kBulkLayout::flat(offset) else {
        if trace < 96 {
            print_str(b" layout-fail bytes=");
            print_u64(offset);
            print_str(b"\n");
        }
        return None;
    };
    let Some(stage) = win32k_bulk_mapping::reserve(pi as u32, process_generation, layout) else {
        if trace < 96 {
            print_str(b" stage-fail bytes=");
            print_u64(offset);
            print_str(b"\n");
        }
        return None;
    };
    let base = stage.base();
    let staged_aspcur = base + aspcur_offset;
    let staged_aicur = base + aicur_offset;
    let staged_ajif_rate = base + ajif_rate_offset;
    core::ptr::copy_nonoverlapping(data.as_ptr(), base as *mut u8, data.len());

    if !img_spawn::client_copyin_mapped(
        pi,
        aspcur_client,
        core::slice::from_raw_parts_mut(staged_aspcur as *mut u8, aspcur_bytes as usize),
        scratch_base,
    ) || !img_spawn::client_copyin_mapped(
        pi,
        aicur_client,
        core::slice::from_raw_parts_mut(staged_aicur as *mut u8, aicur_bytes as usize),
        scratch_base,
    ) || !img_spawn::client_copyin_mapped(
        pi,
        ajif_rate_client,
        core::slice::from_raw_parts_mut(staged_ajif_rate as *mut u8, ajif_rate_bytes as usize),
        scratch_base,
    ) {
        if trace < 96 {
            print_str(b" copy-fail aspcur=0x");
            print_hex_u64(aspcur_client);
            print_str(b" aicur=0x");
            print_hex_u64(aicur_client);
            print_str(b" ajif=0x");
            print_hex_u64(ajif_rate_client);
            print_str(b"\n");
        }
        if !win32k_bulk_mapping::settle(stage, false, false) {
            print_str(b"[win32k-bulk] cursor staging cancellation failed\n");
            park();
        }
        return None;
    }

    core::ptr::write_unaligned(
        (base + CURSORDATA_ASPCUR_OFF as u64) as *mut u64,
        staged_aspcur,
    );
    core::ptr::write_unaligned(
        (base + CURSORDATA_AICUR_OFF as u64) as *mut u64,
        staged_aicur,
    );
    core::ptr::write_unaligned(
        (base + CURSORDATA_AJIFRATE_OFF as u64) as *mut u64,
        staged_ajif_rate,
    );

    if trace < 96 {
        print_str(b" aspcur=0x");
        print_hex_u64(aspcur_client);
        print_str(b" aicur=0x");
        print_hex_u64(aicur_client);
        print_str(b" ajif=0x");
        print_hex_u64(ajif_rate_client);
        print_str(b" staged=0x");
        print_hex_u64(base);
        print_str(b" bytes=");
        print_u64(offset);
        print_str(b"\n");
    }

    Some((staged_module, staged_resource, base, stage))
}

unsafe fn capture_builtin_class_key(
    graph: CapturedRegisterClassGraph,
    class_name: CapturedStringArg,
    class_version: CapturedStringArg,
    fn_id: u32,
    flags: u32,
) -> Option<nt_kernel_exec::user_class::BuiltinClassKey> {
    use nt_kernel_exec::user_class::{BuiltinClassKey, WNDCLASSEXW_SIZE};

    let mut wnd = [0u8; WNDCLASSEXW_SIZE];
    core::ptr::copy_nonoverlapping(graph.wnd as *const u8, wnd.as_mut_ptr(), wnd.len());
    let class_name = staged_class_name_identity(
        class_name.desc, class_name.desc + 0x20, RC_ARG_BUF_CAP, false,
    )?.0;
    let class_version = staged_class_name_identity(
        class_version.desc, class_version.desc + 0x20, RC_ARG_BUF_CAP, false,
    )?.0;
    let menu_name = staged_class_name_identity(
        graph.menu_desc, graph.menu_buffer,
        RC_ARG_CAPTURE_SLOT - RC_CLASS_MENU_BUF_OFF, true,
    )?.0;
    BuiltinClassKey::decode(&wnd, class_name, class_version, menu_name, fn_id, flags)
}

/// Initialize the live executive once and service its hosted processes, starting with the primary
/// image and its ntdll. Generated SEC_IMAGE probes use `sec_image_diagnostic` instead.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PrimaryBootstrapStage { Runtime, ExecutionRole, Vspace, SyscallScratch }

#[derive(Clone, Copy)]
pub(crate) struct PrimaryBootstrapOrigin {
    pub(crate) pi: usize,
    pub(crate) generation: u64,
    pub(crate) tid: u64,
    pub(crate) tcb: u64,
    pub(crate) sched_context: u64,
}

pub(crate) struct PrimaryBootstrapFailure {
    pub(crate) stage: PrimaryBootstrapStage,
    pub(crate) status: u32,
    pub(crate) role_error: Option<nt_exe_image::execution_role::ExecutionRoleError>,
    pub(crate) origin: PrimaryBootstrapOrigin,
    pub(crate) runtime_transferred: bool,
    /// The exact construction inventory remains here if runtime registration refused before
    /// placement transfer. If transfer happened first, the handler-owned runtime keeps TCB/SC.
    pub(crate) spawn: img_spawn::SecImageSpawn,
}

fn primary_bootstrap_failure(
    stage: PrimaryBootstrapStage,
    status: u32,
    role_error: Option<nt_exe_image::execution_role::ExecutionRoleError>,
    spawn: img_spawn::SecImageSpawn,
    origin: PrimaryBootstrapOrigin,
) -> PrimaryBootstrapFailure {
    let runtime_transferred = spawn.placement.is_none();
    PrimaryBootstrapFailure {
        stage, status, role_error, origin, runtime_transferred, spawn,
    }
}

pub(crate) unsafe fn service_sec_image(
    fault_ep: u64,
    mut primary_spawn: img_spawn::SecImageSpawn,
    primary_image: nt_exe_image::HostedProcessImageRef<'static>,
    pe: &nt_pe_loader::PeFile,
    scratch_base: u64,
    ntdll: (u64, &nt_pe_loader::PeFile),
    driver_starts: DriverStartBootstrap,
) -> Result<(
    u64,
    u64,
    u64,
    u64,
    u64,
    BootDriverStartReports,
    NativeDriverLoadReport,
    LiveDeviceActionReport,
    StartDeviceCallReport,
    DesktopAcceptanceReport,
), PrimaryBootstrapFailure> {
    let pml4 = primary_spawn.pml4;
    let main_tcb = primary_spawn.main_tcb;
    loader_trace_clear();
    reset_deferred_user_callback_returns();
    let primary_layout = primary_spawn.layout;
    let img_base = primary_layout.base();
    let img_end = primary_layout.end();
    let nt_base = ntdll.0;
    let nt_end = nt_base + image_extent(ntdll.1);
    // Per-process demand-fault backstop (see the use sites). BATCH-22: raised from 2000 now that the
    // persistent scratch VA is decoupled from this count (bounded ≤256 slots) — it's a frame-budget /
    // runaway guard only, sized to let lsass's full LSA-init DLL tree page in within the frame pool.
    // Per-process fresh-fill ceiling. Each fresh fill consumes a UNIQUE monotonic scratch slot
    // (`scratch_base + faults*0x1000`), so this must stay under the per-process scratch window
    // (now 64 MiB = 16384 slots, see map_demand_scratch_pts). (A) EAGER IMAGE-MAP front-loads a
    // process's whole DLL tree, so raised 6000→15000 (headroom under 16384) to let lsass's full
    // LSA-init tree page in eagerly without hitting the cap. Runaway/frame-pool guard only.
    // page VA filled at each fault index → its persistent executive scratch is
    // scratch_base + index*0x1000. Lets a syscall handler copy OUT to any already-mapped image
    // page (e.g. an ntdll .data global), not just the stack (which has its own mirror).
    // Working buffer for the current pi's demand-filled page VAs — a STATIC (not a 4 KiB stack local)
    // so the 5th hosted process doesn't pressure the rootserver stack on the deep FS-walk call
    // chain (see FILLED_WORK). Loaded from / saved to `pfilled[pi]` around each dispatch below.
    let filled_pages: &mut [u64; 512] = &mut *core::ptr::addr_of_mut!(FILLED_WORK);
    // DIAG ring buffer of the last serviced SSNs, to locate the silent 0x80000005.
    let ssn_ring = &mut *core::ptr::addr_of_mut!(SERVICE_SSN_RING_WORK);
    ssn_ring.fill(0);
    let ssn_ring_badge = &mut *core::ptr::addr_of_mut!(SERVICE_SSN_RING_BADGE_WORK);
    ssn_ring_badge.fill(0);
    // winlogon-main-only ring (badge==WINLOGON_BADGE) — isolate winlogon's sequence from the
    // services (badge 6) noise that dominates the shared ring, to diagnose the StartLsass wall.
    let wl_ring = &mut *core::ptr::addr_of_mut!(SERVICE_WL_RING_WORK);
    wl_ring.fill(0);
    let wl_ri = 0usize;
    let ssn_ri = 0usize;
    // Generic owner-local file/section/spawn state for hosted executable images.
    let exe_images = reset_service_exe_images_work();
    let exe_image_catalog = reset_service_exe_image_catalog_work();
    let generic_sections = reset_service_generic_sections_work();
    register_loaded_hosted_image(exe_image_catalog, primary_image, !pe.bytes().is_empty())
        .expect("primary hosted image metadata must register once");
    let primary_backing = crate::fs_loader::exec_fs()
        .and_then(|fs| crate::fs_loader::fat_open_path_metadata(&fs, crate::installed_layout::SMSS))
        .filter(|entry| !entry.metadata.is_directory)
        .and_then(|entry| crate::fs_loader::exec_fs_file_identity(entry.metadata.file_id))
        .expect("primary SMSS image requires its exact mounted File identity");
    let primary_target = nt_exe_image::SpawnTarget::from_image(primary_image);
    exe_image_catalog.bind_registered_backing(primary_target, primary_backing)
        .expect("primary SMSS File identity must bind once");
    exe_image_catalog.bind_registered_launch_policy(
        primary_target, nt_exe_image::HostedProcessRole::NativeSession,
    ).expect("primary SMSS execution policy must bind once");
    let primary_pi = primary_image.pi;
    let primary_origin = PrimaryBootstrapOrigin {
        pi: primary_pi,
        generation: primary_image.generation,
        tid: primary_spawn.main_runtime.thread_id,
        tcb: primary_spawn.main_tcb,
        sched_context: primary_spawn.main_mechanism.sched_context,
    };
    let Some(start_driver_transfer_scratch) = loop_syscall::reserve_start_driver_transfer_scratch()
    else {
        return Err(primary_bootstrap_failure(
            PrimaryBootstrapStage::SyscallScratch,
            nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw() as u32,
            None, primary_spawn, primary_origin,
        ));
    };
    if let Some(runtime) = hosted_process_runtime_for_pi(primary_pi) {
        if let Some(spawned) = runtime.spawned {
            spawned.store(1, Ordering::Release);
        }
    }
    // csrss's loadable DLLs (csrsrv + the ServerDlls basesrv/winsrv) are tracked by the generic
    // nt-dll-registry, built below once their PEs are parsed. Each hosted VSpace gets its own
    // exact dynamic parent paging owner as images map; placement is not paging authority.
    // The bootstrap manifest supplies disk paths,
    // image identity, and runtime layout; each loaded PE is relocated to PE_LOAD_BASE and published
    // into the loaded-image registry below.
    let mut csrss_pi = usize::MAX;
    for index in 0..HOSTED_BOOTSTRAP_LOAD_COUNT {
        let spec = hosted_bootstrap_load_spec(index).expect("bootstrap load spec index is bounded");
        if spec.image.role == nt_exe_image::HostedProcessRole::Win32Subsystem {
            csrss_pi = spec.image.pi;
            break;
        }
    }
    assert!(
        csrss_pi != usize::MAX,
        "bootstrap manifest must include CSRSS"
    );
    let hosted_loaded_images = reset_service_hosted_loaded_images_work();
    // The primary image uses the same loaded-image authority as later child processes. Its
    // backing bytes remain valid throughout this service loop, like the supplied ntdll image.
    let primary_bytes = core::slice::from_raw_parts(pe.bytes().as_ptr(), pe.bytes().len());
    let primary_pe = nt_pe_loader::PeFile::parse(primary_bytes)
        .expect("the primary image has already passed PE validation");
    hosted_loaded_images
        .register_if_loaded(primary_image, Some(primary_pe), primary_bytes.as_ptr() as u64)
        .expect("primary executable backing must register once");
    let hosted_loaded_images_ptr = hosted_loaded_images as *mut HostedLoadedImageTable;
    print_str(b"[sec-init] bootstrap-image-load begin\n");
    for index in 0..HOSTED_BOOTSTRAP_LOAD_COUNT {
        let spec = hosted_bootstrap_load_spec(index).expect("bootstrap load spec index is bounded");
        load_hosted_bootstrap_image(
            exe_image_catalog,
            hosted_loaded_images,
            index,
            spec,
        );
    }
    print_str(b"[sec-init] bootstrap-image-load end\n");
    // Seeded Ps objects precede image loading. Admit each exact process only after its attached
    // executable has passed PE parsing; win32k Ps WOW64 queries must never infer x64 from a name.
    for pi in 0..HOSTED_PROCESS_MANAGER_SEED_COUNT {
        let image = exe_image_catalog
            .get_by_pi(pi)
            .expect("seeded Ps process retains its hosted image identity");
        let (validated_pe, _) = unsafe { hosted_loaded_images.pe_and_pool_for_image(image) }
            .expect("seeded Ps process needs its exact parsed executable");
        let cid = ps_bootstrap::hosted_main_client_id(pi)
            .expect("seeded Ps process retains its exact main client ID");
        unsafe { ps_bootstrap::with_process_manager(|pm| {
            pm.admit_validated_process_image(cid.unique_process, validated_pe)
        }) }
        .expect("seeded Ps process architecture admission failed");
    }
    // Retain the existing bootstrap DLL registry and its parsed pool-backed images for legacy
    // bootstrap consumers. Ordinary File opens do not populate this store: canonical SEC_IMAGE
    // admission captures the opened File, and image residency reads that retained source.
    const DLL_PINS: [(&[u8], &[u8]); DLL_PIN_COUNT] = [
        (b"csrsrv", crate::installed_layout::CSRSRV),
        (b"kernel32_vista", crate::installed_layout::KERNEL32_VISTA),
        (b"advapi32_vista", crate::installed_layout::ADVAPI32_VISTA),
        (b"ntdll_vista", crate::installed_layout::NTDLL_VISTA),
    ];
    // Bootstrap parsed-PE storage lives for the whole service loop.
    let dll_pe_store = reset_service_dll_pe_store_work();
    let mut reg = nt_dll_registry::Registry::new(DLL_ARENA_START, DLL_ARENA_END);
    print_str(b"[sec-init] pinned-dll-load begin\n");
    // Allocate metadata only for these loaded bootstrap images; csrsrv keeps slot 0 and its base.
    for (i, &(stem, path)) in DLL_PINS.iter().enumerate() {
        print_str(b"[sec-init] pinned-dll-load item=");
        print_u64(i as u64);
        print_str(b" stem=");
        print_str(stem);
        print_str(b"\n");
        let (pe, va) = load_dll_from_fs(path, stem);
        let (sz, ent) = pe
            .as_ref()
            .map(|p| (image_extent(p), p.entry_point_rva()))
            .unwrap_or((0, 0));
        let slot = reg.register(stem, sz, ent);
        if let Some(ref p) = pe {
            let base = reg.base(slot);
            apply_relocations_to_buf(p, va, base);
            let e_lfanew = core::ptr::read_volatile((va + 0x3c) as *const u32) as u64;
            core::ptr::write_volatile((va + e_lfanew + 0x30) as *mut u64, base);
        }
        if dll_pe_store.set(slot, pe).is_err() {
            print_str(b"[sec-init] dll-pe-store pin allocation failed slot=");
            print_u64(slot as u64);
            print_str(b"\n");
        }
    }
    print_str(b"[sec-init] pinned-dll-load end\n");
    // The real NT syscall path (seam): dispatch SSNs the handler implements; the remaining legacy
    // broker-owned SSNs continue through the broker match below.
    let nt_dispatcher = NativeSyscallDispatcher::new(build_nt_table());
    clear_service_delay_drain_context();
    // Bootstrap still owns Ps here. Drain provider CM work and its journal before moving Ps into
    // the handler, whose constructor runs setup with an exclusive mutable borrow.
    boot_registry_mutation_work::drain_boot_registry_before_handler_constructor()
        .expect("provider registry owner must quiesce before live setup");
    let mut nt_handler = initialize_exec_nt_handler_once(
        exe_image_catalog as *const nt_exe_image::OwnedHostedImageCatalog<HOSTED_PROCESS_IMAGE_CAP>,
        driver_starts,
    );
    print_str(b"[sec-init] handler-ready\n");
    if let Err(status) = nt_handler.register_main_thread_spawn(primary_pi, &mut primary_spawn) {
        return Err(primary_bootstrap_failure(
            PrimaryBootstrapStage::Runtime, status.status(), None, primary_spawn, primary_origin,
        ));
    }
    if let Err(status) = nt_handler.seed_bootstrap_execution_role(primary_pi, primary_backing) {
        return Err(primary_bootstrap_failure(
            PrimaryBootstrapStage::ExecutionRole,
            if status == nt_exe_image::execution_role::ExecutionRoleError::Full {
                nt_process::STATUS_INSUFFICIENT_RESOURCES
            } else {
                nt_process::STATUS_INVALID_PARAMETER
            },
            Some(status),
            primary_spawn,
            primary_origin,
        ));
    }
    nt_handler.global_atoms = Some(crate::atom_bootstrap::take());
    register_service_delay_drain_context(&mut nt_handler);
    // Bootstrap may already have armed the PIT. Reconcile the transferred deadlines
    // with the runtime owner before receiving; failed handoff must not strand work.
    let timer_handoff = rearm_registered_delay_timer();
    assert!(
        timer_handoff.owner_available(),
        "runtime timer ownership handoff failed: {:?}",
        timer_handoff,
    );
    publish_kuser_clocks();
    let alias = kuser_page_alias_get(0);
    if alias != 0 {
        KUSER_CLOCK_INITIAL_TICK.store(
            u64::from(nt_ntdll_layout::kuser::read_tick_count(alias as *const u8)),
            Ordering::Release,
        );
    }
    KUSER_CLOCK_INIT_OK.store(true, Ordering::Release);
    let _ = nt_handler.boot_launch_controller.drive(
        &mut nt_handler.pending_driver_starts,
        true,
        true,
    );
    // Per-hosted-process state, indexed by fault badge (0 = smss, 1 = csrss). The SINGLE service
    // loop multiplexes both: each thread faults through a fault-EP cap minted with its badge, so the
    // recv badge selects whose VSpace / image / scratch / fault-bookkeeping to use. Slot 1 (csrss)
    // is filled in when NtCreateProcess spawns it; until then only slot 0 (smss) is live. The `mut`
    // working locals (pml4/scratch_base/img_end/pe via shadowing, faults/first/ntfaults/filled_pages)
    // are LOADED from these at the top of each iteration and SAVED back before each recv, so the
    // ~30 body references stay unchanged.
    // Slots are EPROCESS-linked via the handler-owned process mechanism lookup. smss is live from
    // the initial recv; later hosted processes claim their pid on the native create-process path and
    // fill pml4/scratch/img_end when the service loop constructs their seL4 mechanism.
    let procs =
        reset_service_procs_work(MAX_PI).expect("service process scratch allocation failed");
    for (i, p) in procs.iter_mut().enumerate() {
        p.pid = nt_handler
            .pm_pid_for_pi(i)
            .map(|pid| pid as u64)
            .unwrap_or(0);
    }
    procs[primary_pi].pml4 = pml4;
    let primary_vspace_caps = *primary_spawn.vspace_caps.as_ref()
        .expect("primary construction retains its VSpace before publication");
    if let Err(status) = nt_handler.publish_hosted_process_vspace(primary_pi, primary_vspace_caps) {
        return Err(primary_bootstrap_failure(
            PrimaryBootstrapStage::Vspace, status, None, primary_spawn, primary_origin,
        ));
    }
    primary_spawn.vspace_caps.take();
    procs[primary_pi].scratch_base = scratch_base;
    procs[primary_pi].img_end = img_end;
    procs[primary_pi].img_base = img_base;
    // Per-process demand-fill bookkeeping is kept out of the bounded rootserver stack. It is now a
    // heap-backed slice sized for the runtime process-index window instead of a fixed BSS matrix.
    let pfilled = reset_pfilled_work(MAX_PI).expect("process fault scratch allocation failed");
    if !reset_process_vm_region_maps(MAX_PI) {
        panic!("process VAD map allocation failed");
    }
    // Cooperative wait tables own durable state across syscall iterations. Reserve their expected
    // boot footprint up front; later growth remains valid through the tables' ordinary ownership.
    if !object_waiter_table_reset() {
        panic!("object wait table allocation failed");
    }
    if !io_completion_waiter_table_reset() {
        panic!("IO completion wait table allocation failed");
    }
    if !hosted_io_owner_tables_reset() {
        panic!("hosted I/O owner table allocation failed");
    }
    if !thread_wait_state_reset() {
        panic!("thread wait parked-state allocation failed");
    }
    if !keyed_wait_tables_reset() {
        panic!("keyed wait table allocation failed");
    }
    if !reset_lpc_receive_waits() {
        panic!("LPC receive waiter table allocation failed");
    }
    if !reset_lpc_connect_waits() {
        panic!("LPC connect waiter table allocation failed");
    }
    if !reset_lpc_request_waits() {
        panic!("LPC request waiter table allocation failed");
    }
    if !reset_lpc_component_waits() {
        panic!("component LPC readiness table allocation failed");
    }
    // Driver import catalogs are durable and may be consulted from later PnP or win32k loads.
    // Populate their expected boot footprint before entering the service loop.
    if !initialize_fsd_export_registry() {
        panic!("hosted driver export registry allocation failed");
    }
    #[cfg(not(feature = "mup-provider-kernel-only"))]
    if !win32k_subsystem::initialize_export_registry() {
        panic!("win32k export registry allocation failed");
    }
    if pending_driver_start_redrive_needed(&nt_handler) {
        let _ = pump_hosted_io_and_redrive_driver_starts(
            driver_launch::drain_hosted_driver_dpcs(),
            &mut nt_handler,
        );
    }
    #[cfg(feature = "source-irp-integration")]
    {
        // Record the retained probe owner; the service loop delivers its mounted File I/O,
        // lane dispatches and retirement evidence, then reports the result marker.
        let status = crate::win32k_glue::source_irp_integration::submit_configured();
        assert_eq!(status, 0, "native source IRP fixture could not be submitted");
    }
    nt_handler.capture_desktop_launch_contract();
    #[cfg(not(feature = "mup-provider-kernel-only"))]
    let primary_alias_activation = {
        let primary_alias_owner = nt_hosted_runtime::PrimaryAliasOwner {
            process_index: primary_pi,
            process_generation: nt_handler.hosted_process_generation(primary_pi)
                .expect("primary process retains its generation"),
            tcb: main_tcb,
        };
        let mut activation = nt_hosted_runtime::PrimaryAliasActivation::new(
            primary_alias_owner,
        ).expect("primary process retains its TCB and generation");
        PRIMARY_ALIAS_RETRY_DEADLINE.store(u64::MAX, Ordering::Release);
        PRIMARY_ALIAS_RETRY_WAKE_PENDING.store(false, Ordering::Release);
        attempt_primary_alias_activation(&mut nt_handler, &mut activation);
        activation
    };
    #[cfg(feature = "mup-provider-kernel-only")]
    print_str(b"[mup-provider-gate] SMSS remains suspended during native driver proof\n");
    SERVICE_FAULT_EP.store(fault_ep, Ordering::Release);
    // ★★ PARK + QUIESCE CONTRACT — see docs/n-threads-multiplex.md §1a for the authoritative catalog
    // of every park site + the quiesce predicate. Load-bearing: moving a park's location/condition or
    // changing the quiesce logic can hang the boot (never quiesce) or quiesce EARLY (miss specs / skip
    // the desktop paint). The two helpers below (`park_and_log!` crash parks, `mark_wait_parked!`
    // wakeable waits) + the `crash_parked`/`wait_parked` bitmasks ARE the unified park mechanism; the
    // remaining direct-`break` sites are per-process steady-state predicates (notably the
    // LSA_RPC_SERVER_ACTIVE_SIGNALLED paint-ordering guard) intentionally kept distinct.
    // ★ FAULT ISOLATION (generalized park-and-log). An UNHANDLED / UNRECOVERABLE fault in ONE hosted
    // process must PARK THAT PROCESS (with a clear one-line log) and let the shared loop CONTINUE
    // servicing the others — a process crash does not halt the kernel (fundamental OS fault isolation).
    // This replaces the recurring whack-a-mole of adding a bespoke park arm per new terminal wall
    // (smss-190, the listener-parks, the lsass-post-signal park, …). `crash_parked` is a bitmask of
    // top-level process badges (0/2/4/6/8, all < 64) that have hit an unrecoverable crash; a parked
    // process's further faults are re-parked WITHOUT re-logging (the `already` guard). QUIESCE
    // (break → gate) only when no live top-level process can make forward progress — every live one
    // is crash-parked (so `recv` would block forever). Cooperative parks (wait/delay/listener) are a
    // DIFFERENT, wakeable state and are left as-is; only a real crash sets a `crash_parked` bit.
    let crash_parked: u64 = 0;
    service_watchdog_record_crash_parked(crash_parked);
    // Boot-milestone watchdog state is wall-clock based (iteration counts are useless here:
    // each win32k dispatch is a whole-component TCG round-trip taking SECONDS, so the loop does only
    // ~1-2 iterations/sec and an iter-count stall never trips within the boot budget). `last_progress_t`
    // is the monotonic time (100ns units) at the last epoch bump (a new image/page publication,
    // finite credential/dialog or shell milestone, or committed registry mutation). An expired
    // milestone window requests bounded stall validation, not proof of a deadlock. Evaluate it
    // only without an owned client ingress: every accepted Call must reach dispatch and its
    // exact reply/park boundary before validation may stop the service loop.
    let progress_epoch = boot_progress_epoch;
    let last_progress_epoch = progress_epoch();
    let last_progress_t = monotonic_time_100ns();
    let stall_deferrals =
        nt_hosted_runtime::ProgressDeferralBudget::new(last_progress_epoch, 2);
    // FORWARD-PROGRESS CENSUS (see `print_progress_census`): attribute the wall-clock between two
    // consecutive loop tops to the badge that was serviced in between, and count the iterations.
    let census_prev_t = last_progress_t;
    let census_prev_badge = usize::MAX;
    // …and dump that census every `CENSUS_PERIOD_100NS`, so a boot that never quiesces (killed by
    // the harness at RUNEXIT=124, before the gate/final census ever runs) STILL says where its
    // wall-clock went. Successive dumps turn a runaway into a measurable RATE. The clock is a
    // STATIC because the win32k dispatch arm's nested pump ticks it too (see `w32_census_enter`).
    CENSUS_LAST_DUMP.store(last_progress_t, Ordering::Relaxed);
    let root_start_prerequisite: Option<RootStartPrerequisite> = None;
    let add_device_selection_evidence = nt_driver_start::AddDeviceSelectionEvidence::new(64);
    let memory_context = ExecLoopCtx {
        owner_pi: primary_pi,
        owner_pid: nt_handler.capture_process_identity(primary_pi)
            .expect("primary process retains its mechanism identity").pid,
        owner_generation: primary_image.generation,
        live_paging: None,
        pml4,
        procs,
        pfilled,
        reg: &mut reg as *mut nt_dll_registry::Registry,
        hosted_loaded_images: hosted_loaded_images_ptr,
        exe_images: exe_images as *mut nt_exe_image::ImageTable<HOSTED_PROCESS_IMAGE_CAP>,
        exe_image_catalog: exe_image_catalog
            as *mut nt_exe_image::OwnedHostedImageCatalog<HOSTED_PROCESS_IMAGE_CAP>,
        filled_pages: &mut pfilled[primary_pi] as *mut [u64; 512],
        faults: &mut procs[primary_pi].faults as *mut u64,
        scratch_base,
        ntdll_pe: ntdll.1 as *const nt_pe_loader::PeFile as *const ()
            as *const nt_pe_loader::PeFile<'static>,
        img_end,
        img_base,
        nt_base,
        nt_end,
        dll_pe_store: dll_pe_store as *mut DllPeStore,
        generic_sections,
    };
    nt_handler.loop_ctx = Some(memory_context);
    receive_vspace::install(nt_handler.hosted_vspace_observer());
    let mut lp = LoopState {
        exit: LoopExit::new(),
        parks: Parks { crash_parked, crash_logged: 0, wait_parked: 0 },
        msg: Message { badge: 0, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0 },
        ingress: Ingress {
            fault_ep, receive_boundary: None,
            receive_restore_step: None,
            receive_page_progress: nt_user_host::receive_page_progress::ReceivePageProgressGate::new(),
            receive_page_holder_ingress: nt_user_host::receive_page_progress::ReceivePageHolderIngressGate::new(),
            pending_page_busy: None,
            autonomous_root_continuation: None,
            parked_turns: ParkedTurns::new(executor::ParkedTurnPublisher::for_root(
                &require_root(b"service-loop"),
            )),
            root_start_prerequisite,
            add_device_selection_evidence,
            #[cfg(not(feature = "mup-provider-kernel-only"))]
            primary_alias_activation,
        },
        procs: Procs {
            procs,
            pfilled,
            filled_pages,
            primary_pi,
            csrss_process_handle: 0,
        },
        images: Images {
            exe_images,
            exe_image_catalog,
            generic_sections,
            hosted_loaded_images,
            hosted_loaded_images_ptr,
            dll_pe_store,
            reg: &mut reg,
            pe,
            ntdll,
            nt_base,
        },
        memory_context,
        handler: nt_handler,
        dispatcher: &nt_dispatcher,
        start_driver_transfer_scratch: Some(start_driver_transfer_scratch),
        diag: Diag {
            ssn_ring,
            ssn_ring_badge,
            wl_ring,
            wl_ri,
            ssn_ri,
            progress_epoch,
            milestones: nt_hosted_runtime::BootMilestoneWatch::new(
                last_progress_epoch,
                last_progress_t,
                loop_maintenance::BOOT_MILESTONE_STALL_BUDGET_100NS,
            ),
            stall_deferrals,
            census_prev_t,
            census_prev_badge,
            alpc_create_ingress_trace: AtomicU64::new(0),
        },
    };
    // Bind the first caller's Reply and retain any continuation through the same
    // preparation and settlement gate used by the subsequent service receives.
    let first_ready = match loop_receive::receive(
        &mut lp.ingress, &mut *lp.handler, &mut lp.exit, fault_ep,
        || REPLY_MAIN_SLOT.load(Ordering::Relaxed),
    ) {
        ControlFlow::Continue(received) => {
            (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
            true
        }
        ControlFlow::Break(Turn::Rescan) => {
            lp.ingress.parked_turns.begin_rescan();
            true
        }
        ControlFlow::Break(Turn::Next) => true,
        ControlFlow::Break(Turn::Exit) => false,
    };
    if first_ready {
        while loop_body::turn(&mut lp).is_continue() {}
    }
    Ok(post_loop::report(&mut lp, csrss_pi))
}

#[inline(never)]
unsafe fn spawn_requested_multiplexed_thread(
    nt_handler: &mut ExecNtHandler,
    spec: HostedThreadSpawnSpec,
    procs: &[ProcExec],
    start: nt_thread_start::Amd64ThreadContext,
    initial_context: &nt_thread_start::amd64_context::InitialAmd64Context,
    initial_teb: nt_thread_start::InitialTeb64,
    publication: PreparedHostedThreadPublication,
    fault_ep: u64,
) -> Result<(), u32> {
    let Some((owner_pi, cid_proc, pml4)) =
        live_process_context_for_role(nt_handler, procs, spec.owner_role) else {
            nt_handler.abort_unbuilt_hosted_thread_request(publication);
            return Err(nt_process::STATUS_INVALID_HANDLE);
        };
    let tid = publication.tid();
    if publication.pid() != cid_proc
        || nt_handler.hosted_thread_tid_for_role(owner_pi, spec.role) != Some(tid)
    {
        nt_handler.abort_unbuilt_hosted_thread_publication(
            publication, owner_pi, spec.badge, spec.role,
        );
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }

    let suspended = publication.create_suspended();
    let resume = !suspended;

    print_str(spec.spawn_prefix);
    print_hex_u64(start.rip);
    print_str(b" rcx=0x");
    print_hex_u64(start.rcx);
    print_str(b" rdx=0x");
    print_hex_u64(start.rdx);
    print_str(b" rsp=0x");
    print_hex_u64(start.rsp);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" stack=(");
    print_hex_u64(initial_teb.stack_base);
    print_str(b",");
    print_hex_u64(initial_teb.stack_limit);
    print_str(b",");
    print_hex_u64(initial_teb.allocated_stack_base);
    print_str(b") suspended=");
    print_u64(suspended as u64);
    print_str(b" resume=");
    print_u64(resume as u64);
    print_str(b"\n");

    let runtime_publication = match nt_handler.prepare_hosted_thread_runtime_publication(
        owner_pi, tid, spec.badge, spec.role,
    ) {
        Ok(prepared) => prepared,
        Err(status) => {
            nt_handler.abort_unbuilt_hosted_thread_publication(publication, owner_pi, spec.badge, spec.role);
            return Err(status);
        }
    };
    let spawned = match spec.spawner {
        HostedMultiplexedThreadSpawner::ServicesListener => spawn_svc_listener_thread(
            nt_handler,
            owner_pi,
            pml4,
            start,
            initial_context,
            initial_teb,
            cid_proc,
            tid,
            fault_ep,
        ),
        HostedMultiplexedThreadSpawner::LsassListener => spawn_lsass_listener_thread(
            nt_handler,
            owner_pi,
            pml4,
            start,
            initial_context,
            initial_teb,
            cid_proc,
            tid,
            fault_ep,
        ),
        HostedMultiplexedThreadSpawner::LsassListener2 => spawn_lsass_listener2_thread(
            nt_handler,
            owner_pi,
            pml4,
            start,
            initial_context,
            initial_teb,
            cid_proc,
            tid,
            fault_ep,
        ),
        HostedMultiplexedThreadSpawner::LsassListener3 => spawn_lsass_listener3_thread(
            nt_handler,
            owner_pi,
            pml4,
            start,
            initial_context,
            initial_teb,
            cid_proc,
            tid,
            fault_ep,
        ),
    };
    let spawned = match spawned {
        Ok(spawned) => spawned,
        Err(failure) => {
            nt_handler.fail_hosted_thread_runtime_publication(runtime_publication, failure);
            nt_handler.abort_unbuilt_hosted_thread_publication(publication, owner_pi, spec.badge, spec.role);
            return Err(nt_process::STATUS_INSUFFICIENT_RESOURCES);
        }
    };
    let tcb = spawned.tcb();
    nt_handler.finish_hosted_thread_publication(runtime_publication, spawned, publication, resume)?;

    print_str(spec.spawned_prefix);
    print_hex(tcb as u32);
    print_str(b" stack-record=");
    print_u64(1);
    print_str(b" resume=");
    print_u64(resume as u64);
    print_str(spec.spawned_suffix);
    Ok(())
}

#[inline(never)]
unsafe fn dump_interactive_logon_quiesce(
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    let Some(pi) = live_hosted_pi_for_observation_role(
        nt_handler,
        nt_exe_image::HostedProcessRole::InteractiveLogon,
    ) else {
        print_str(b"[wl-quiesce] no runtime-registered interactive logon process\n");
        return;
    };
    dump_hosted_main_thread_quiesce(
        b"wl-quiesce",
        pi,
        nt_handler,
        loaded_images,
        reg,
        ntdll,
        procs,
        pfilled,
    );
}

unsafe fn dump_hot_hosted_thread_quiesce(
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    let mut hot_badge = u64::MAX;
    let mut hot_time = 0u64;
    let mut hot_events = 0u64;
    for badge in 0..36usize {
        let events = BADGE_EVENTS[badge].load(Ordering::Relaxed);
        if events == 0 {
            continue;
        }
        let time = BADGE_TIME_100NS[badge].load(Ordering::Relaxed);
        if time > hot_time || (time == hot_time && events > hot_events) {
            hot_badge = badge as u64;
            hot_time = time;
            hot_events = events;
        }
    }
    if hot_badge == u64::MAX {
        print_str(b"[hot-quiesce] no hosted badge census entries\n");
        return;
    }
    if HOT_HOSTED_QUIESCE_DUMPED.fetch_or(1, Ordering::Relaxed) & 1 != 0 {
        return;
    }

    let Some(pi) = nt_handler.hosted_thread_pi_for_badge(hot_badge) else {
        print_str(b"[hot-quiesce] hot badge has no hosted thread runtime badge=");
        print_u64(hot_badge);
        print_str(b" events=");
        print_u64(hot_events);
        print_str(b" ms=");
        print_u64(hot_time / 10_000);
        print_str(b"\n");
        return;
    };
    let Some(tid) = nt_handler.hosted_thread_tid_for_badge(hot_badge) else {
        print_str(b"[hot-quiesce] hot badge has no hosted tid badge=");
        print_u64(hot_badge);
        print_str(b" pi=");
        print_u64(pi as u64);
        print_str(b"\n");
        return;
    };
    let Some(tcb) = nt_handler.hosted_thread_tcb_for_badge(hot_badge) else {
        print_str(b"[hot-quiesce] hot badge has no hosted tcb badge=");
        print_u64(hot_badge);
        print_str(b" pi=");
        print_u64(pi as u64);
        print_str(b" tid=");
        print_u64(tid);
        print_str(b"\n");
        return;
    };

    print_str(b"[hot-quiesce] badge=");
    print_u64(hot_badge);
    print_str(b" pi=");
    print_u64(pi as u64);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" events=");
    print_u64(hot_events);
    print_str(b" ms=");
    print_u64(hot_time / 10_000);
    print_str(b"\n");
    dump_hosted_thread_quiesce(
        b"hot-quiesce",
        pi,
        tid,
        tcb,
        hot_badge,
        nt_handler,
        loaded_images,
        reg,
        ntdll,
        procs,
        pfilled,
    );
}

#[inline]
fn print_quiesce_tag(label: &[u8], suffix: &[u8]) {
    print_str(b"[");
    print_str(label);
    print_str(suffix);
    print_str(b"]");
}

#[inline(never)]
unsafe fn dump_hosted_quiesce_rip_mapping(label: &[u8], pi: usize, rip: u64) {
    let page = rip & !0xfff;
    print_quiesce_tag(label, b"-rip-map");
    print_str(b" page=0x");
    print_hex_u64(page);
    if let Some(info) = process_committed_mapping_basic_information(pi as u64, page) {
        print_str(b" base=0x");
        print_hex_u64(info.base_address);
        print_str(b" alloc=0x");
        print_hex_u64(info.allocation_base);
        print_str(b" size=0x");
        print_hex_u64(info.region_size);
        print_str(b" state=0x");
        print_hex(info.state);
        print_str(b" protect=0x");
        print_hex(info.protect);
        print_str(b" type=0x");
        print_hex(info.type_);
    } else {
        print_str(b" committed=none");
    }
    if let Some(image) = process_committed_image_allocation(pi as u64, page) {
        print_str(b" image=[0x");
        print_hex_u64(image.allocation_base);
        print_str(b"..0x");
        print_hex_u64(image.allocation_end);
        print_str(b")");
    } else {
        print_str(b" image=none");
    }
    if let Some(record) = csrss_frame_get_exact_record(pi as u64, page) {
        print_str(b" exact-frame=0x");
        print_hex(record.frame as u32);
        print_str(b" alias=0x");
        print_hex(record.alias as u32);
        print_str(b" source=0x");
        print_hex(record.source_cap as u32);
        print_str(b" owns=");
        print_u64(record.owns_frame as u64);
    } else {
        print_str(b" exact-frame=none");
    }
    match shared_image_mapping_debug(pi as u64, page) {
        Some(SharedImageMappingCap::Root(map_cap)) => {
            print_str(b" shared-map=0x");
            print_hex(map_cap as u32);
        }
        Some(SharedImageMappingCap::Bank { cnode, slot }) => {
            print_str(b" shared-map-bank=0x");
            print_hex(cnode as u32);
            print_str(b"/");
            print_u64(slot as u64);
        }
        None => print_str(b" shared-map=none"),
    }
    let shared_cache = dll_cache_get(page);
    print_str(b" shared-cache=0x");
    print_hex(shared_cache as u32);
    print_str(b"\n");
}

#[inline(never)]
unsafe fn dump_hosted_main_thread_quiesce(
    label: &[u8],
    pi: usize,
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    let Some((tid, tcb, badge)) =
        nt_handler.hosted_thread_identity_for_role(pi, HostedThreadRole::Main)
    else {
        print_quiesce_tag(label, b"");
        print_str(b" process has no live main-thread TCB pi=");
        print_u64(pi as u64);
        print_str(b"\n");
        return;
    };

    dump_hosted_thread_quiesce(
        label,
        pi,
        tid,
        tcb,
        badge,
        nt_handler,
        loaded_images,
        reg,
        ntdll,
        procs,
        pfilled,
    );
}

#[inline(never)]
unsafe fn dump_hosted_thread_quiesce(
    label: &[u8],
    pi: usize,
    tid: u64,
    tcb: u64,
    badge: u64,
    nt_handler: &ExecNtHandler,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
    pfilled: &[[u64; 512]],
) {
    let Some(caller) = hosted_quiesce::quiesce_caller(nt_handler, pi, tid, tcb, badge) else {
        print_quiesce_tag(label, b"-caller");
        print_str(b" unavailable (no exact current process/thread lifetime)\n");
        return;
    };
    let process = Some(caller.process());
    let wait = object_wait_snapshot_for_caller(caller);
    hosted_quiesce::print_wait_snapshot(label, wait);
    let reply = wait.filter(|wait| !wait.reply_sent).map_or(0, |wait| wait.reply_cap);
    if reply == 0 {
        print_quiesce_tag(label, b"-reply");
        print_str(b" unavailable (no exact unsent dispatcher-wait Reply)\n");
    }
    crate::win32k_glue::trace_hosted_tcb_debug_state(label, tcb, reply);
    let context = match crate::thread_context::LegacyThreadContext::read(tcb) {
        Ok(context) => context,
        Err(error) => {
            print_quiesce_tag(label, b"-registers");
            print_str(b" unavailable tcb=0x");
            print_hex_u64(tcb);
            print_str(b" error=0x");
            print_hex_u64(error);
            print_str(b"\n");
            return;
        }
    };
    let regs = context.registers;
    let rip = regs[nt_user_callback::USER_CONTEXT_RIP];
    let rsp = regs[nt_user_callback::USER_CONTEXT_RSP];
    let rax = regs[nt_user_callback::USER_CONTEXT_RAX];
    let rcx = regs[nt_user_callback::USER_CONTEXT_RCX];
    let rdx = regs[nt_user_callback::USER_CONTEXT_RDX];
    let r8 = regs[nt_user_callback::USER_CONTEXT_R8];
    let r9 = regs[nt_user_callback::USER_CONTEXT_R9];

    print_quiesce_tag(label, b"");
    print_str(b" pi=");
    print_u64(pi as u64);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" tcb=0x");
    print_hex(tcb as u32);
    print_str(b" state=");
    if tid <= nt_process::ThreadId::MAX as u64 {
        match nt_handler
            .pm
            .thread(tid as nt_process::ThreadId)
            .map(|thread| thread.state)
        {
            Some(nt_process::ThreadState::Initialized) => print_str(b"Initialized"),
            Some(nt_process::ThreadState::Ready) => print_str(b"Ready"),
            Some(nt_process::ThreadState::Running) => print_str(b"Running"),
            Some(nt_process::ThreadState::Waiting) => print_str(b"Waiting"),
            Some(nt_process::ThreadState::Suspended) => print_str(b"Suspended"),
            Some(nt_process::ThreadState::Terminated) => print_str(b"Terminated"),
            None => print_str(b"?"),
        }
    } else {
        print_str(b"?");
    }
    print_str(b" parked=");
    print_u64(thread_wait_state_badge_parked(badge) as u64);
    print_str(b" rip=");
    print_quiesce_addr(rip, pi, loaded_images, reg, ntdll);
    print_str(b" rsp=0x");
    print_hex_u64(rsp);
    print_str(b" rax=0x");
    print_hex_u64(rax);
    print_str(b" rcx=0x");
    print_hex_u64(rcx);
    print_str(b" rdx=0x");
    print_hex_u64(rdx);
    print_str(b" r8=0x");
    print_hex_u64(r8);
    print_str(b" r9=0x");
    print_hex_u64(r9);
    print_str(b"\n");

    dump_hosted_quiesce_rip_mapping(label, pi, rip);

    let mut threads = [HostedThreadQuiesceRecord::empty(); 32];
    let (count, overflow) = nt_handler.hosted_thread_quiesce_records_for_pi(pi, &mut threads);
    print_quiesce_tag(label, b"-threads");
    print_str(b" overflow=");
    print_u64(overflow as u64);
    print_str(b" threads=");
    for thread in threads[..count].iter().copied() {
        print_wait_snapshot_thread(thread);
    }
    print_str(b"\n");

    let Some((stack_base, stack_size, stack_mirror, _, _)) =
        mirror_ctx_for(nt_handler, badge, pi, tid)
    else {
        print_quiesce_tag(label, b"-runtime-retired");
        print_str(b"\n");
        return;
    };
    let mirror_stack_end = stack_base.checked_add(stack_size);
    let hosted_stack_range = nt_handler.hosted_thread_user_stack_for_badge(badge, pi);
    let rsp_has_qword =
        rsp.checked_add(8)
            .is_some_and(|end| match (mirror_stack_end, hosted_stack_range) {
                (Some(mirror_end), _) if rsp >= stack_base && end <= mirror_end => true,
                (_, Some((allocation_base, stack_base, _))) => {
                    rsp >= allocation_base && end <= stack_base
                }
                _ => false,
            });
    let read_wl = |va: u64| -> Option<u64> {
        unsafe {
            let end = va.checked_add(8)?;
            if mirror_stack_end.is_some_and(|mirror_end| va >= stack_base && end <= mirror_end) {
                return Some(core::ptr::read_volatile(
                    (stack_mirror + (va - stack_base)) as *const u64,
                ));
            }
            let mut bytes = [0u8; 8];
            quiesce_copyin_process_bytes(pi, process, va, &mut bytes, procs)
                .then(|| u64::from_le_bytes(bytes))
        }
    };

    print_quiesce_tag(label, b"-stack");
    print_str(b" rsp=0x");
    print_hex_u64(rsp);
    print_str(b" mirror=[0x");
    print_hex_u64(stack_base);
    print_str(b"..0x");
    if let Some(mirror_end) = mirror_stack_end {
        print_hex_u64(mirror_end);
    } else {
        print_str(b"overflow");
    }
    print_str(b") runtime=");
    if let Some((allocation_base, stack_base, _)) = hosted_stack_range {
        print_str(b"[0x");
        print_hex_u64(allocation_base);
        print_str(b"..0x");
        print_hex_u64(stack_base);
        print_str(b")");
    } else {
        print_str(b"none");
    }
    if !rsp_has_qword {
        print_str(b" invalid-stack-pointer -> stack walk skipped\n");
        print_quiesce_tag(label, b"-callers");
        print_str(b" skipped-invalid-rsp\n");
        return;
    }
    print_str(b" top:");
    for slot in 0..8u64 {
        print_str(b" +");
        print_u64(slot * 8);
        print_str(b"=");
        match rsp.checked_add(slot.saturating_mul(8)).and_then(&read_wl) {
            Some(value) => print_hex_u64(value),
            None => print_str(b"?"),
        }
    }
    print_str(b"\n");
    print_quiesce_tag(label, b"-callers");
    let mut shown = 0usize;
    let mut iat_shown = 0usize;
    for slot in 0..160u64 {
        let Some(value) = rsp.checked_add(slot.saturating_mul(8)).and_then(&read_wl) else {
            continue;
        };
        if !quiesce_addr_is_known(value, pi, loaded_images, reg, ntdll) {
            continue;
        }
        print_str(b" +");
        print_u64(slot * 8);
        print_str(b"=");
        print_quiesce_addr(value, pi, loaded_images, reg, ntdll);
        shown += 1;
        if iat_shown < 4
            && print_quiesce_iat_call_site(
                label,
                value,
                pi,
                process,
                loaded_images,
                reg,
                ntdll,
                procs,
            )
        {
            iat_shown += 1;
        }
        if shown >= 24 {
            break;
        }
    }
    if shown == 0 {
        print_str(b" <none>");
    }
    print_str(b"\n");
}

#[inline]
unsafe fn quiesce_copyin_process_bytes(
    pi: usize,
    process: Option<nt_memory_manager::ProcessIdentity>,
    va: u64,
    dst: &mut [u8],
    procs: &[ProcExec],
) -> bool {
    let Some(process) = process else {
        return false;
    };
    if pi >= MAX_PI {
        return false;
    }
    img_spawn::client_copyin_process_mapped_for(
        pi as u64,
        process,
        va,
        dst,
        procs[pi].scratch_base,
    )
}

#[inline]
unsafe fn print_quiesce_iat_call_site(
    label: &[u8],
    return_address: u64,
    pi: usize,
    process: Option<nt_memory_manager::ProcessIdentity>,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
    procs: &[ProcExec],
) -> bool {
    let Some(insn_address) = return_address.checked_sub(6) else {
        return false;
    };
    let mut insn = [0u8; 6];
    if !quiesce_copyin_process_bytes(pi, process, insn_address, &mut insn, procs) {
        return false;
    }
    if insn[0] != 0xff || insn[1] != 0x15 {
        return false;
    }
    let disp = i32::from_le_bytes([insn[2], insn[3], insn[4], insn[5]]) as i64;
    let slot_address = if disp >= 0 {
        return_address.checked_add(disp as u64)
    } else {
        return_address.checked_sub(disp.unsigned_abs())
    };
    let Some(slot_address) = slot_address else {
        return false;
    };
    let mut target_bytes = [0u8; 8];
    let target =
        if quiesce_copyin_process_bytes(pi, process, slot_address, &mut target_bytes, procs) {
            Some(u64::from_le_bytes(target_bytes))
        } else {
            None
        };

    print_str(b"\n");
    print_quiesce_tag(label, b"-iat");
    print_str(b" ret=");
    print_quiesce_addr(return_address, pi, loaded_images, reg, ntdll);
    print_str(b" slot=0x");
    print_hex_u64(slot_address);
    print_str(b" target=");
    match target {
        Some(address) => print_quiesce_addr(address, pi, loaded_images, reg, ntdll),
        None => print_str(b"?"),
    }
    true
}

#[inline]
unsafe fn quiesce_addr_is_known(
    address: u64,
    pi: usize,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
) -> bool {
    if let Some(layout) = loaded_images.layout_by_pi(pi) {
        if layout.rva(address).is_some() {
            return true;
        }
    }
    let (base, pe) = ntdll;
    if address >= base && address < base + image_extent(pe) {
        return true;
    }
    reg.dll_for_page(pi, address).is_some()
}

#[inline]
unsafe fn print_quiesce_addr(
    address: u64,
    pi: usize,
    loaded_images: &HostedLoadedImageTable,
    reg: &nt_dll_registry::Registry,
    ntdll: (u64, &nt_pe_loader::PeFile),
) {
    print_str(b"0x");
    print_hex_u64(address);
    print_str(b"(");
    if let Some(layout) = loaded_images.layout_by_pi(pi) {
        if let Some(rva) = layout.rva(address) {
            match loaded_images.get_by_pi(pi) {
                Some(image) => print_str(image.leaf()),
                None => print_str(b"exe"),
            }
            print_str(b"+0x");
            print_hex(rva as u32);
            print_str(b")");
            return;
        }
    }
    let (base, pe) = ntdll;
    if address >= base && address < base + image_extent(pe) {
        print_str(b"ntdll+0x");
        print_hex((address - base) as u32);
        print_str(b")");
        return;
    }
    if let Some((i, rva)) = reg.dll_for_page(pi, address) {
        let name = reg.name(i);
        if name.is_empty() {
            print_str(b"dll");
        } else {
            print_str(name);
        }
        print_str(b"+0x");
        print_hex(rva);
        print_str(b")");
        return;
    }
    print_str(b"unknown)");
}

#[inline]
fn live_process_context_for_role(
    nt_handler: &ExecNtHandler,
    procs: &[ProcExec],
    role: nt_exe_image::HostedProcessRole,
) -> Option<(usize, u64, u64)> {
    let (target, process) = nt_handler.unique_live_execution_target(role)?;
    let pi = target.pi;
    if nt_handler.pm_pid_for_pi(pi)? != process.pid {
        return None;
    }
    Some((pi, process.pid as u64, procs.get(pi)?.pml4))
}

#[inline(never)]
unsafe fn spawn_requested_local_thread(
    nt_handler: &mut ExecNtHandler,
    request: HostedThreadSpawnRequest,
    procs: &[ProcExec],
    fault_ep: u64,
) -> Result<(), u32> {
    let (publication, start, stack_origin) = match &request {
        HostedThreadSpawnRequest::Multiplexed { publication, start, initial_teb, .. }
        | HostedThreadSpawnRequest::Winlogon { publication, start, initial_teb, .. } =>
            (publication, *start, ThreadStackOrigin::Caller(*initial_teb)),
        HostedThreadSpawnRequest::TpWorker { publication, start, stack_origin, .. } =>
            (publication, *start, *stack_origin),
    };
    if let ThreadStackOrigin::Caller(initial_teb) = stack_origin {
        if let Err(status) = nt_handler.validate_hosted_caller_stack(
            publication.owner_pi, start, initial_teb,
        ) {
            let publication = match request {
                HostedThreadSpawnRequest::Multiplexed { publication, .. }
                | HostedThreadSpawnRequest::Winlogon { publication, .. }
                | HostedThreadSpawnRequest::TpWorker { publication, .. } => publication,
            };
            nt_handler.abort_unbuilt_hosted_thread_request(publication);
            return Err(status);
        }
    }
    match request {
        HostedThreadSpawnRequest::Multiplexed {
            kind,
            start,
            initial_context,
            initial_teb,
            publication,
        } => {
            let Some(spec) = hosted_multiplexed_thread_spawn_for(kind) else {
                nt_handler.abort_unbuilt_hosted_thread_request(publication);
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            };
            spawn_requested_multiplexed_thread(
                nt_handler,
                spec,
                procs,
                start,
                &initial_context,
                initial_teb,
                publication,
                fault_ep,
            )
        }
        HostedThreadSpawnRequest::Winlogon {
            slot,
            start,
            initial_context,
            initial_teb,
            publication,
        } => {
            let (role, badge, teb) = match slot {
                0 => (
                    HostedThreadRole::WinlogonListener,
                    WINLOGON_WORKER_BADGE,
                    WL_LISTENER_TEB_VA,
                ),
                1 => (
                    HostedThreadRole::WinlogonWorker { slot },
                    WINLOGON_WORKER2_BADGE,
                    WL_WORKER2_TEB_VA,
                ),
                2 => (
                    HostedThreadRole::WinlogonWorker { slot },
                    WINLOGON_WORKER3_BADGE,
                    WL_WORKER3_TEB_VA,
                ),
                _ => {
                    nt_handler.abort_unbuilt_hosted_thread_request(publication);
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                }
            };
            let Some((wl_pi, cid_proc, pml4)) = live_process_context_for_role(
                nt_handler,
                procs,
                nt_exe_image::HostedProcessRole::InteractiveLogon,
            ) else {
                nt_handler.abort_unbuilt_hosted_thread_request(publication);
                return Err(nt_process::STATUS_INVALID_HANDLE);
            };
            let tid = publication.tid();
            if publication.pid() != cid_proc
                || nt_handler.hosted_thread_tid_for_role(wl_pi, role) != Some(tid)
            {
                print_str(b"[wl-thread] missing reserved runtime role before spawn\n");
                nt_handler.abort_unbuilt_hosted_thread_publication(
                    publication, wl_pi, badge, role,
                );
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            }
            print_str(b"[wl-thread] spawning REAL worker slot=");
            print_u64(slot as u64);
            print_str(b" (multiplexed): entry=0x");
            print_hex((start.rip >> 32) as u32);
            print_hex(start.rip as u32);
            print_str(b" arg0=0x");
            print_hex((start.rcx >> 32) as u32);
            print_hex(start.rcx as u32);
            print_str(b" arg1=0x");
            print_hex((start.rdx >> 32) as u32);
            print_hex(start.rdx as u32);
            print_str(b" tid=");
            print_u64(tid);
            print_str(b"\n");
            let suspended = publication.create_suspended();
            let runtime_publication = match nt_handler.prepare_hosted_thread_runtime_publication(wl_pi, tid, badge, role) {
                Ok(prepared) => prepared,
                Err(status) => {
                    nt_handler.abort_unbuilt_hosted_thread_publication(publication, wl_pi, badge, role);
                    return Err(status);
                }
            };
            let spawned = spawn_wl_listener_thread(
                nt_handler,
                wl_pi,
                slot,
                pml4,
                start,
                &initial_context,
                initial_teb,
                cid_proc,
                tid,
                fault_ep,
            );
            let spawned = match spawned {
                Ok(spawned) => spawned,
                Err(failure) => {
                    nt_handler.fail_hosted_thread_runtime_publication(runtime_publication, failure);
                    nt_handler.abort_unbuilt_hosted_thread_publication(publication, wl_pi, badge, role);
                    return Err(nt_process::STATUS_INSUFFICIENT_RESOURCES);
                }
            };
            let tcb = spawned.tcb();
            nt_handler.finish_hosted_thread_publication(runtime_publication, spawned, publication, !suspended)?;
            if slot == 0 {
                let mapped_low = initial_teb
                    .stack_limit
                    .checked_sub(nt_thread_start::USER_PAGE_SIZE)
                    .filter(|&low| {
                        initial_teb.allocated_stack_base & 0xfff == 0
                            && initial_teb.stack_base & 0xfff == 0
                            && initial_teb.allocated_stack_base <= low
                            && low < initial_teb.stack_base
                            && csrss_frame_get_exact(wl_pi as u64, low).0 != 0
                    })
                    .unwrap_or(0);
                if mapped_low != 0 {
                    WL_LISTENER_STACK_ALLOCATION_BASE
                        .store(initial_teb.allocated_stack_base, Ordering::Release);
                    WL_LISTENER_STACK_BASE_REAL.store(initial_teb.stack_base, Ordering::Release);
                    WL_LISTENER_STACK_MAPPED_LOW.store(mapped_low, Ordering::Release);
                } else {
                    WL_LISTENER_STACK_ALLOCATION_BASE.store(0, Ordering::Release);
                    WL_LISTENER_STACK_BASE_REAL.store(0, Ordering::Release);
                    WL_LISTENER_STACK_MAPPED_LOW.store(0, Ordering::Release);
                    print_str(b"[wl-thread] real stack reservation could not be armed\n");
                }
                WL_LISTENER_THREAD_MINTED.store(1, Ordering::Relaxed);
            }
            print_str(b"[wl-thread] spawned tcb=0x");
            print_hex(tcb as u32);
            print_str(b" TEB=0x");
            print_hex((teb >> 32) as u32);
            print_hex(teb as u32);
            print_str(if suspended {
                b" (SUSPENDED; NtResumeThread owns first run; real ETHREAD + TEB)\n"
            } else {
                b" (RESUMED into multiplex; real ETHREAD + TEB)\n"
            });
            Ok(())
        }
        HostedThreadSpawnRequest::TpWorker {
            pi,
            slot,
            start,
            initial_context,
            stack_origin,
            publication,
        } => {
            if pi < MAX_PI && slot < TP_WORKER_SLOT_COUNT {
                spawn_requested_tp_worker(
                    nt_handler,
                    pi,
                    slot,
                    procs[pi].pml4,
                    start,
                    &initial_context,
                    stack_origin,
                    publication,
                    fault_ep,
                )
            } else {
                nt_handler.release_unmapped_hosted_tp_worker_slot(pi, slot, publication.tid());
                nt_handler.abort_hosted_thread_publication(publication);
                Err(nt_process::STATUS_INVALID_PARAMETER)
            }
        }
    }
}

/// The service loop's hosted-thread fault endpoint, published once before its first receive so
/// a root service outside a syscall turn can build a thread mechanism on the same endpoint.
static SERVICE_FAULT_EP: AtomicU64 = AtomicU64::new(0);

/// Build and commit a constructor-stack thread requested by a provider service (kernel-mode
/// RtlCreateUserThread). This is the same mechanism a syscall turn commits for NtCreateThreadEx.
pub(crate) unsafe fn spawn_provider_thread(
    nt_handler: &mut ExecNtHandler,
    request: HostedThreadSpawnRequest,
) -> Result<(), u32> {
    let HostedThreadSpawnRequest::TpWorker {
        pi, slot, start, initial_context, stack_origin, publication,
    } = request else {
        unreachable!("provider threads use the constructor-stack worker window");
    };
    let fault_ep = SERVICE_FAULT_EP.load(Ordering::Acquire);
    let pml4 = nt_handler.hosted_process_vspace(pi);
    let (Some(pml4), true) = (pml4, fault_ep != 0 && pi < MAX_PI && slot < TP_WORKER_SLOT_COUNT)
    else {
        nt_handler.release_unmapped_hosted_tp_worker_slot(pi, slot, publication.tid());
        nt_handler.abort_hosted_thread_publication(publication);
        return Err(nt_process::STATUS_PROCESS_IS_TERMINATING);
    };
    spawn_requested_tp_worker(
        nt_handler, pi, slot, pml4, start, &initial_context, stack_origin, publication, fault_ep,
    )
}

#[inline(never)]
unsafe fn spawn_requested_tp_worker(
    nt_handler: &mut ExecNtHandler,
    pi: usize,
    worker_slot: usize,
    pml4: u64,
    start: nt_thread_start::Amd64ThreadContext,
    initial_context: &nt_thread_start::amd64_context::InitialAmd64Context,
    stack_origin: ThreadStackOrigin,
    publication: PreparedHostedThreadPublication,
    fault_ep: u64,
) -> Result<(), u32> {
    let badge = tp_worker_badge(pi, worker_slot);
    if nt_handler.hosted_thread_tcb_for_badge(badge).is_some() {
        nt_handler.release_unmapped_hosted_tp_worker_slot(pi, worker_slot, publication.tid());
        nt_handler.abort_hosted_thread_publication(publication);
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }

    let tid = publication.tid();
    if nt_handler.hosted_thread_tid_for_badge(badge) != Some(tid) {
        nt_handler.release_unmapped_hosted_tp_worker_slot(pi, worker_slot, tid);
        nt_handler.abort_hosted_thread_publication(publication);
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let role = nt_handler
        .hosted_thread_role_for_badge(badge)
        .unwrap_or(HostedThreadRole::TpWorker { slot: worker_slot });
    let cid_proc = nt_handler.pm_pid_for_pi(pi).unwrap_or(0) as u64;
    let suspended = publication.create_suspended();
    let rpc_worker = role.is_scm_rpc_worker() || role.is_lsa_rpc_worker();
    let runtime_publication = match nt_handler.prepare_hosted_thread_runtime_publication(pi, tid, badge, role) {
        Ok(prepared) => prepared,
        Err(status) => {
            nt_handler.abort_unbuilt_hosted_thread_publication(publication, pi, badge, role);
            return Err(status);
        }
    };
    let spawned = spawn_tp_worker_thread(
        nt_handler,
        pi,
        worker_slot,
        pml4,
        start,
        initial_context,
        stack_origin,
        cid_proc,
        tid,
        fault_ep,
    );
    let spawned = match spawned {
        Ok(spawned) => spawned,
        Err(failure) => {
            nt_handler.fail_hosted_thread_runtime_publication(runtime_publication, failure);
            nt_handler.abort_unbuilt_hosted_thread_publication(publication, pi, badge, role);
            return Err(nt_process::STATUS_INSUFFICIENT_RESOURCES);
        }
    };
    let tcb = spawned.tcb();
    nt_handler.finish_hosted_thread_publication(runtime_publication, spawned, publication, !suspended)?;

    print_str(if rpc_worker {
        b"[rpc-worker] spawned pi="
    } else {
        b"[tp-worker] spawned pi="
    });
    print_u64(pi as u64);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" tid=");
    print_u64(tid);
    if pi == 0 {
        print_str(b" start_rcx=0x");
        print_hex_u64(start.rcx);
        print_str(b" start_rdx=0x");
        print_hex_u64(start.rdx);
    }
    print_str(b" tcb=0x");
    print_hex(tcb as u32);
    if let Some(kind) = role.rpc_worker_kind() {
        print_str(b" role=");
        print_str(kind.trace_role());
    }
    if worker_slot != 0 {
        print_str(b" slot=");
        print_u64(worker_slot as u64);
    }
    print_str(if suspended {
        b" suspended; NtResumeThread owns first run\n"
    } else {
        b" resumed into generic multiplex\n"
    });
    Ok(())
}

/// ★ Build the seL4 thread for a pending cross-VSpace `NtCreateThread`: the MECHANISM half of
/// `create_remote_thread`. The new thread's faults/syscalls arrive on the MAIN service endpoint
/// badged with its `(target pi, slot)` identity, so the loop's existing N-threads multiplex
/// (`tp_worker_identity_from_badge` → `mirror_ctx_for`) sub-selects it exactly like any other extra
/// thread of that process — a remote thread is not a special kind of thread once it exists.
///
/// Any hosted-process index under MAX_PI has a unique worker badge and mirror window.
pub(crate) unsafe fn spawn_requested_remote_thread(
    nt_handler: &mut ExecNtHandler,
    request: RemoteThreadRequest,
    fault_ep: u64,
) -> Result<u64, u32> {
    if request.target_pi >= MAX_PI || request.slot >= TP_WORKER_SLOT_COUNT {
        nt_handler.release_unmapped_hosted_tp_worker_slot(
            request.target_pi,
            request.slot,
            request.cid_thread,
        );
        nt_handler.abort_hosted_thread_publication(request.publication);
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let badge = tp_worker_badge(request.target_pi, request.slot);
    let role = HostedThreadRole::TpWorker { slot: request.slot };
    if let ThreadStackOrigin::Caller(initial_teb) = request.stack_origin {
        if let Err(status) = nt_handler.validate_hosted_caller_stack(
            request.target_pi, request.start, initial_teb,
        ) {
            nt_handler.abort_unbuilt_hosted_thread_publication(
                request.publication, request.target_pi, badge, role,
            );
            return Err(status);
        }
    }
    let runtime_publication = match nt_handler.prepare_hosted_thread_runtime_publication(
        request.target_pi, request.cid_thread, badge, role,
    ) {
        Ok(prepared) => prepared,
        Err(status) => {
            nt_handler.abort_unbuilt_hosted_thread_publication(request.publication, request.target_pi, badge, role);
            return Err(status);
        }
    };
    let spawned = rendezvous::spawn_slot_thread(
        nt_handler,
        &rendezvous::RemoteThreadSpawn {
            target_pi: request.target_pi,
            slot: request.slot,
            pml4: request.pml4,
            start: request.start,
            initial_context: &request.initial_context,
            stack_origin: request.stack_origin,
            cid_proc: request.cid_proc,
            cid_thread: request.cid_thread,
            fault_ep: ThreadFaultEndpoint::Badged { source: fault_ep, badge },
            use_loader: true,
            native: true,
        },
    );
    let spawned = match spawned {
        Ok(spawned) => spawned,
        Err(failure) => {
            nt_handler.fail_hosted_thread_runtime_publication(runtime_publication, failure);
            nt_handler.abort_unbuilt_hosted_thread_publication(request.publication, request.target_pi, badge, role);
            return Err(nt_process::STATUS_INSUFFICIENT_RESOURCES);
        }
    };
    let tcb = spawned.tcb();
    nt_handler.finish_hosted_thread_publication(runtime_publication, spawned, request.publication, request.resume)?;
    PM_REMOTE_THREADS_SPAWNED.fetch_add(1, Ordering::Relaxed);
    print_str(b"[remote-thread] spawned target_pi=");
    print_u64(request.target_pi as u64);
    print_str(b" slot=");
    print_u64(request.slot as u64);
    print_str(b" tid=");
    print_u64(request.cid_thread);
    print_str(b" tcb=0x");
    print_hex(tcb as u32);
    print_str(b"\n");
    Ok(tcb)
}

/// The active memory context for the thread identified by `badge`: stack base/size/mirror, process
/// heap mirror, and its demand scratch window. This is the same selection the main service
/// loop makes. Parked-I/O delivery temporarily switches to the parked thread's context.
#[inline]
fn mirror_ctx_for(
    handler: &ExecNtHandler, badge: u64, pi: usize, tid: u64,
) -> Option<(u64, u64, u64, u64, u64)> {
    let process = handler.capture_thread_process_identity(pi, tid)?;
    let runtime = match process.generation {
        nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =>
            hosted_process_runtime_for_exact(pi, generation)?,
        nt_user_host::process_identity::ProcessGeneration::Temporary(_) =>
            hosted_process_runtime_for_pi(pi)?,
    };
    let (stack_base, stack_frames) =
        crate::hosted_thread_runtime::hosted_thread_fixed_stack_geometry(pi, badge);
    let stack_mirror =
        if let Some((tp_pi, tp_slot)) = tp_worker_identity_from_badge(badge) {
            debug_assert_eq!(tp_pi, pi);
            tp_worker_stack_mirror_va(tp_pi, tp_slot)
        } else {
            match badge {
                SVC_LISTENER_BADGE => SVC_LISTENER_STACK_MIRROR_VA,
                LSASS_LISTENER_BADGE => LSASS_LISTENER_STACK_MIRROR_VA,
                LSASS_LISTENER2_BADGE => LSASS_LISTENER2_STACK_MIRROR_VA,
                LSASS_LISTENER3_BADGE => LSASS_LISTENER3_STACK_MIRROR_VA,
                WINLOGON_WORKER2_BADGE => WINLOGON_WORKER2_STACK_MIRROR_VA,
                WINLOGON_WORKER3_BADGE => WINLOGON_WORKER3_STACK_MIRROR_VA,
                WINLOGON_WORKER_BADGE => WINLOGON_WORKER_STACK_MIRROR_VA,
                _ => {
                    // A top-level process MAIN thread — keyed by pi like the loop's default arm.
                    runtime.stack_mirror_va
                }
            }
        };
    Some((
        stack_base,
        stack_frames * 0x1000,
        stack_mirror,
        runtime.heap_mirror_va,
        runtime.scratch_base,
    ))
}

pub(crate) unsafe fn with_section_metadata_context<R>(
    handler: &mut ExecNtHandler,
    pi: usize,
    tid: u64,
    badge: u64,
    resume_ip: u64,
    sp: u64,
    flags: u64,
    native_call_transport: bool,
    service_number: u32,
    run: impl FnOnce(&mut ExecNtHandler) -> R,
) -> Option<R> {
    with_pagein_caller_target_context(handler, pi, pi, tid, badge, resume_ip, sp,
        flags, native_call_transport, service_number, run)
}

/// A foreign VM-lock page-in uses the caller's stack and thread authority while mapping
/// the independently captured target process. Never infer the caller from the target PI.
pub(crate) unsafe fn with_pagein_caller_target_context<R>(
    handler: &mut ExecNtHandler,
    caller_pi: usize,
    target_pi: usize,
    tid: u64,
    badge: u64,
    resume_ip: u64,
    sp: u64,
    flags: u64,
    native_call_transport: bool,
    service_number: u32,
    run: impl FnOnce(&mut ExecNtHandler) -> R,
) -> Option<R> {
    let saved_ctx = handler.loop_ctx;
    let ctx = saved_ctx?.for_process(target_pi)?;
    let saved_client = (
        crate::executor::local().client_pi.load(Ordering::Relaxed),
        crate::executor::local().scratch_base.load(Ordering::Relaxed),
    );
    let saved_caller = (
        handler.pi, handler.current_tid, handler.current_badge,
        handler.current_resume_ip, handler.current_sp, handler.current_flags,
        handler.current_native_call_transport, handler.current_service_number,
    );
    // The caller's exact thread must still have a live memory context.
    mirror_ctx_for(handler, badge, caller_pi, tid)?;
    crate::executor::local().client_pi.store(caller_pi as u64, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(ctx.scratch_base, Ordering::Relaxed);
    handler.loop_ctx = Some(ctx);
    handler.pi = caller_pi;
    handler.current_tid = tid;
    handler.current_badge = badge;
    handler.current_resume_ip = resume_ip;
    handler.current_sp = sp;
    handler.current_flags = flags;
    handler.current_native_call_transport = native_call_transport;
    handler.current_service_number = service_number;
    let result = run(handler);
    crate::executor::local().client_pi.store(saved_client.0, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(saved_client.1, Ordering::Relaxed);
    handler.pi = saved_caller.0;
    handler.current_tid = saved_caller.1;
    handler.current_badge = saved_caller.2;
    handler.current_resume_ip = saved_caller.3;
    handler.current_sp = saved_caller.4;
    handler.current_flags = saved_caller.5;
    handler.current_native_call_transport = saved_caller.6;
    handler.current_service_number = saved_caller.7;
    handler.loop_ctx = saved_ctx;
    Some(result)
}

/// When the first parked receive runs out of time.
pub(crate) unsafe fn lpc_receive_wait_next_deadline(now: nt_time::TimeSnapshot) -> Option<u64> {
    (&*core::ptr::addr_of!(LPC_RECEIVE_WAITS))
        .earliest_waiting(|continuation| continuation.deadline.monotonic_target(now))
}

pub(crate) unsafe fn lpc_receive_wait_wake_due(
    handler: &mut ExecNtHandler,
    now: nt_time::TimeSnapshot,
) -> u64 {
    match lpc_receive_wait_next_deadline(now) {
        Some(deadline) if deadline <= now.monotonic_100ns => lpc_receive_wait_redrive_all(handler),
        _ => 0,
    }
}

unsafe fn lpc_receive_wait_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    let now = nt_time_snapshot();
    let saved_client_pi = crate::executor::local().client_pi.load(Ordering::Relaxed);
    let saved_scratch_base = crate::executor::local().scratch_base.load(Ordering::Relaxed);
    let saved_w32_client_pi = W32_CLIENT_PI.load(Ordering::Relaxed);
    let saved_pi = nt_handler.pi;
    let saved_tid = nt_handler.current_tid;
    let saved_badge = nt_handler.current_badge;
    let saved_user_memory = nt_handler.current_user_memory;
    let saved_ctx = nt_handler.loop_ctx;
    let mut woken = 0u64;

    let mut generation = 0u64;
    while let Some((slot, current_generation, wait)) = (&*core::ptr::addr_of!(LPC_RECEIVE_WAITS))
        .next_waiting_after(generation)
        .map(|(slot, generation, wait)| (slot, generation, *wait))
    {
        generation = current_generation;
        LPC_RECEIVE_WAIT_REDRIVES.fetch_add(1, Ordering::Relaxed);
        let continuation = wait.continuation;
        let pi = continuation.pi as usize;
        // Resolve the exact parked receiver before taking a message from the port. A receiver
        // whose process or runtime has retired must not consume a message another server
        // thread could still receive; its wait is cancelled without a broker effect.
        let mirror = (pi < MAX_PI
            && nt_handler.capture_thread_process_identity(pi, continuation.tid)
                == Some(continuation.process)).then(||
            mirror_ctx_for(nt_handler, continuation.badge, pi, continuation.tid)).flatten();
        let receive = if mirror.is_none() {
            Some(Err(nt_status::NtStatus::INVALID_HANDLE.raw() as u32))
        } else {
            match lpc_client().map(|lpc| lpc.reply_wait_receive(wait.request.port_handle)) {
                Some(Ok(received)) => Some(Ok(received)),
                Some(Err(status)) if status == nt_status::NtStatus::PENDING =>
                    continuation.deadline.is_due(now).then_some(Err(nt_provider_wait::STATUS_TIMEOUT as u32)),
                Some(Err(status)) => Some(Err(status.raw() as u32)),
                None => Some(Err(nt_status::NtStatus::UNSUCCESSFUL.raw() as u32)),
            }
        };
        let Some(receive) = receive else {
            continue;
        };
        let status = if let Some((_, _, _, _, scratch_base)) = mirror {
            crate::executor::local().client_pi.store(pi as u64, Ordering::Relaxed);
            crate::executor::local().scratch_base.store(scratch_base, Ordering::Relaxed);
            W32_CLIENT_PI.store(pi as u64, Ordering::Relaxed);
            nt_handler.loop_ctx = saved_ctx.and_then(|ctx| ctx.for_process(pi));
            nt_handler.pi = pi;
            nt_handler.current_tid = continuation.tid;
            nt_handler.current_badge = continuation.badge;
            nt_handler.current_user_memory = continuation.memory;
            match receive {
                Ok(received) => nt_handler
                    .lpc_publish_received_message(pi, continuation.memory, wait.request, &received)
                    .map(|()| 0)
                    .unwrap_or_else(|status| status),
                Err(status) => status,
            }
        } else {
            nt_status::NtStatus::INVALID_HANDLE.raw() as u32
        };
        let Ok(ticket) = (&mut *core::ptr::addr_of_mut!(LPC_RECEIVE_WAITS))
            .begin_reply(slot, status) else {
            continue;
        };
        let replied = reply_parked_syscall(
            wait.continuation.reply_cap,
            status as u64,
        );
        let completed = (&mut *core::ptr::addr_of_mut!(LPC_RECEIVE_WAITS))
            .finish_reply(ticket, replied);
        if let Some(completed) = completed {
            release_reply_pool_cap(completed.continuation.reply_cap);
            thread_wait_state_clear_badge_ready(nt_handler, completed.continuation.badge);
            LPC_RECEIVE_WAIT_WOKEN.fetch_add(1, Ordering::Relaxed);
            woken += 1;
        } else {
            LPC_RECEIVE_WAIT_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        print_str(b"[lpc-recv] WAKE pi=");
        print_u64(wait.continuation.pi as u64);
        print_str(b" badge=");
        print_u64(wait.continuation.badge);
        print_str(b" tid=");
        print_u64(wait.continuation.tid);
        print_str(b" port=0x");
        print_hex_u64(wait.request.port_handle);
        print_str(b" status=0x");
        print_hex(status);
        print_str(b" replied=");
        print_u64(replied as u64);
        print_str(b"\n");
    }

    crate::executor::local().client_pi.store(saved_client_pi, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(saved_scratch_base, Ordering::Relaxed);
    W32_CLIENT_PI.store(saved_w32_client_pi, Ordering::Relaxed);
    nt_handler.pi = saved_pi;
    nt_handler.current_tid = saved_tid;
    nt_handler.current_badge = saved_badge;
    nt_handler.current_user_memory = saved_user_memory;
    nt_handler.loop_ctx = saved_ctx;
    woken
}

/// Drain broker progress into every typed LPC waiter. Producers that mutate the broker outside the
/// ordinary native-syscall dispatch phase call this at the mutation boundary so a parked server or
/// requester cannot remain asleep until an unrelated syscall happens to enter the service loop.
pub(crate) unsafe fn lpc_endpoint_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    if !nt_handler.lpc_endpoint_progress {
        return 0;
    }
    lpc_receive_wait_redrive_all(nt_handler) + lpc_request_wait_redrive_all(nt_handler)
}

unsafe fn lpc_request_wait_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    let saved_client_pi = crate::executor::local().client_pi.load(Ordering::Relaxed);
    let saved_scratch_base = crate::executor::local().scratch_base.load(Ordering::Relaxed);
    let saved_w32_client_pi = W32_CLIENT_PI.load(Ordering::Relaxed);
    let saved_pi = nt_handler.pi;
    let saved_tid = nt_handler.current_tid;
    let saved_badge = nt_handler.current_badge;
    let saved_user_memory = nt_handler.current_user_memory;
    let saved_ctx = nt_handler.loop_ctx;
    let mut woken = 0u64;

    let mut generation = 0u64;
    while let Some((slot, current_generation, wait)) = (&*core::ptr::addr_of!(LPC_REQUEST_WAITS))
        .next_waiting_after(generation)
        .map(|(slot, generation, wait)| (slot, generation, *wait))
    {
        generation = current_generation;
        LPC_REQUEST_WAIT_REDRIVES.fetch_add(1, Ordering::Relaxed);
        let completion = match lpc_client().map(|lpc| {
            lpc.receive_reply(
                wait.request.port_handle,
                wait.request.client_process,
                wait.request.client_thread,
                wait.request.message_id,
            )
        }) {
            Some(Ok(Some(reply))) => Some(Ok(reply)),
            Some(Ok(None)) => None,
            Some(Err(status)) => Some(Err(status.raw() as u32)),
            None => Some(Err(nt_status::NtStatus::UNSUCCESSFUL.raw() as u32)),
        };
        let Some(completion) = completion else {
            continue;
        };

        let continuation = wait.continuation;
        let pi = continuation.pi as usize;
        let completed_lsa_auth_request = pi < MAX_PI
            && nt_handler.lpc_connection_is(
                wait.request.port_handle,
                pi,
                b"\\LsaAuthenticationPort",
            );
        let lsa_reply_api_status = completed_lsa_auth_request
            .then(|| completion.as_ref().ok())
            .flatten()
            .and_then(|reply| {
                (reply.len() >= nt_lpc_abi::PORT_MESSAGE_HEADER_LEN + 8).then(|| {
                    let api_offset = nt_lpc_abi::PORT_MESSAGE_HEADER_LEN;
                    (
                        u32::from_le_bytes(reply[api_offset..api_offset + 4].try_into().unwrap()),
                        u32::from_le_bytes(
                            reply[api_offset + 4..api_offset + 8].try_into().unwrap(),
                        ),
                    )
                })
            });
        let mirror = (pi < MAX_PI
            && nt_handler.capture_thread_process_identity(pi, continuation.tid)
                == Some(continuation.process)).then(||
            mirror_ctx_for(nt_handler, continuation.badge, pi, continuation.tid)).flatten();
        let status = if let Some((_, _, _, _, scratch_base)) = mirror {
            crate::executor::local().client_pi.store(pi as u64, Ordering::Relaxed);
            crate::executor::local().scratch_base.store(scratch_base, Ordering::Relaxed);
            W32_CLIENT_PI.store(pi as u64, Ordering::Relaxed);
            nt_handler.loop_ctx = saved_ctx.and_then(|ctx| ctx.for_process(pi));
            nt_handler.pi = pi;
            nt_handler.current_tid = continuation.tid;
            nt_handler.current_badge = continuation.badge;
            nt_handler.current_user_memory = continuation.memory;
            match completion {
                Ok(reply) => nt_handler.lpc_publish_request_reply(
                    pi,
                    continuation.memory,
                    wait.request,
                    continuation.completion,
                    &reply,
                ),
                Err(status) => status,
            }
        } else {
            nt_status::NtStatus::INVALID_HANDLE.raw() as u32
        };
        let completed_csr_api_request = status == nt_syscall::STATUS_SUCCESS
            && pi < MAX_PI
            && nt_handler.lpc_connection_is(wait.request.port_handle, pi, b"\\windows\\apiport");

        let Ok(ticket) = (&mut *core::ptr::addr_of_mut!(LPC_REQUEST_WAITS))
            .begin_reply(slot, status) else {
            continue;
        };
        let replied = reply_parked_syscall(
            wait.continuation.reply_cap,
            status as u64,
        );
        let completed = (&mut *core::ptr::addr_of_mut!(LPC_REQUEST_WAITS))
            .finish_reply(ticket, replied);
        if let Some(completed) = completed {
            release_reply_pool_cap(completed.continuation.reply_cap);
            thread_wait_state_clear_badge_ready(nt_handler, completed.continuation.badge);
            LPC_REQUEST_WAIT_WOKEN.fetch_add(1, Ordering::Relaxed);
            if completed_csr_api_request {
                CSR_API_REAL_REPLIES.fetch_add(1, Ordering::Relaxed);
            }
            if status == nt_syscall::STATUS_SUCCESS && completed_lsa_auth_request {
                LSA_REPLIES_DELIVERED.fetch_add(1, Ordering::Relaxed);
                if let Some((api_number, api_status)) = lsa_reply_api_status {
                    match api_number {
                        2 => {
                            LSA_LOGON_REPLY_STATUS.store(api_status as u64, Ordering::Relaxed);
                            crate::latch_logon_dialog_evidence();
                        }
                        3 => {
                            LSA_LOOKUP_REPLY_STATUS.store(api_status as u64, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
                LSA_LOGON_IN_FLIGHT.store(0, Ordering::Relaxed);
            }
            woken += 1;
        } else {
            LPC_REQUEST_WAIT_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        print_str(b"[lpc-request-wait] WAKE pi=");
        print_u64(wait.continuation.pi as u64);
        print_str(b" badge=");
        print_u64(wait.continuation.badge);
        print_str(b" tid=");
        print_u64(wait.continuation.tid);
        print_str(b" msgid=");
        print_u64(wait.request.message_id as u64);
        print_str(b" status=0x");
        print_hex(status);
        print_str(b" replied=");
        print_u64(replied as u64);
        print_str(b"\n");
    }

    crate::executor::local().client_pi.store(saved_client_pi, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(saved_scratch_base, Ordering::Relaxed);
    W32_CLIENT_PI.store(saved_w32_client_pi, Ordering::Relaxed);
    nt_handler.pi = saved_pi;
    nt_handler.current_tid = saved_tid;
    nt_handler.current_badge = saved_badge;
    nt_handler.current_user_memory = saved_user_memory;
    nt_handler.loop_ctx = saved_ctx;
    woken
}

pub(crate) unsafe fn lpc_connect_completion_drain(nt_handler: &mut ExecNtHandler) -> usize {
    let mut delivered = 0;
    let pending = nt_handler.lpc_connect_completions.len();
    for _ in 0..pending {
        let Some(completion) = nt_handler.lpc_connect_completions.pop_front() else { break; };
        if lpc_connect_wait_complete(nt_handler, completion) { delivered += 1; }
    }
    delivered
}

unsafe fn lpc_connect_wait_complete(
    nt_handler: &mut ExecNtHandler,
    mut completion: PendingLpcConnectCompletion,
) -> bool {
    if completion.retained_refusal {
        nt_handler.queue_lpc_connect_completion(completion);
        return false;
    }
    let Some((_slot, wait)) = (&*core::ptr::addr_of!(LPC_CONNECT_WAITS))
        .find_connection(completion.connection_id)
        .map(|(slot, wait)| (slot, *wait))
    else {
        LPC_CONNECT_WAIT_FAILURES.fetch_add(1, Ordering::Relaxed);
        print_str(b"[lpc-connect-wait] terminal result has no connector conn=");
        print_u64(completion.connection_id);
        print_str(b" status=0x");
        print_hex(completion.status);
        print_str(b"\n");
        completion.retained_refusal = true;
        nt_handler.queue_lpc_connect_completion(completion);
        return false;
    };

    let ticket = match (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS))
        .begin_completion(completion.connection_id, completion) {
        Ok(ticket) => ticket,
        Err((_, mut terminal)) => {
            terminal.retained_refusal = true;
            nt_handler.queue_lpc_connect_completion(terminal);
            LPC_CONNECT_WAIT_FAILURES.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    };
    let completion = (&*core::ptr::addr_of!(LPC_CONNECT_WAITS)).completion(&ticket)
        .expect("exact completion admission retains terminal data").view();

    let saved_client_pi = crate::executor::local().client_pi.load(Ordering::Relaxed);
    let saved_scratch_base = crate::executor::local().scratch_base.load(Ordering::Relaxed);
    let saved_w32_client_pi = W32_CLIENT_PI.load(Ordering::Relaxed);
    let saved_pi = nt_handler.pi;
    let saved_tid = nt_handler.current_tid;
    let saved_badge = nt_handler.current_badge;
    let saved_user_memory = nt_handler.current_user_memory;
    let saved_ctx = nt_handler.loop_ctx;

    let continuation = wait.continuation;
    let pi = continuation.pi as usize;
    let connection_name = &continuation.name[..continuation.name_len as usize];
    let completed_csr_api_connect = completion.status == nt_syscall::STATUS_SUCCESS
        && matches!(
            wait.request.operation,
            nt_lpc_continuation::ConnectOperation::SecureConnect
        )
        && lpc_client()
            .and_then(|client| client.query_handle(completion.client_handle).ok())
            .is_some_and(|port| lpc_name_is(&port.name, b"\\Windows\\ApiPort"));
    let completed_lsa_auth_connect = completion.status == nt_syscall::STATUS_SUCCESS
        && lpc_name_is(connection_name, b"\\LsaAuthenticationPort");
    // Publish only into the exact connector that parked; a retired or reused process index
    // receives no handle or connection data.
    let mirror = (pi < MAX_PI
        && nt_handler.capture_thread_process_identity(pi, continuation.tid)
            == Some(continuation.process)).then(||
        mirror_ctx_for(nt_handler, continuation.badge, pi, continuation.tid)).flatten();
    let status = if let Some((_, _, _, _, scratch_base)) = mirror {
        crate::executor::local().client_pi.store(pi as u64, Ordering::Relaxed);
        crate::executor::local().scratch_base.store(scratch_base, Ordering::Relaxed);
        W32_CLIENT_PI.store(pi as u64, Ordering::Relaxed);
        nt_handler.loop_ctx = saved_ctx.and_then(|ctx| ctx.for_process(pi));
        nt_handler.pi = pi;
        nt_handler.current_tid = continuation.tid;
        nt_handler.current_badge = continuation.badge;
        nt_handler.current_user_memory = continuation.memory;
        nt_handler.lpc_publish_connect_completion(
            pi,
            continuation.memory,
            wait.request,
            connection_name,
            &completion,
        )
    } else {
        // The connector retired before its terminal result. Close the accepted client
        // communication port through its owner rather than leaving it for process teardown.
        if completion.status == nt_syscall::STATUS_SUCCESS && completion.client_handle != 0 {
            let _ = nt_handler.close_lpc_endpoint_owned(completion.connection_id,
                nt_lpc_abi::handle_endpoint::CLIENT_COMM_PORT, completion.client_handle);
        }
        nt_status::NtStatus::INVALID_HANDLE.raw() as u32
    };

    crate::executor::local().client_pi.store(saved_client_pi, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(saved_scratch_base, Ordering::Relaxed);
    W32_CLIENT_PI.store(saved_w32_client_pi, Ordering::Relaxed);
    nt_handler.pi = saved_pi;
    nt_handler.current_tid = saved_tid;
    nt_handler.current_badge = saved_badge;
    nt_handler.current_user_memory = saved_user_memory;
    nt_handler.loop_ctx = saved_ctx;

    if (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS)).begin_reply(&ticket, status).is_err() {
        LPC_CONNECT_WAIT_FAILURES.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let replied = reply_parked_syscall(
        wait.continuation.reply_cap,
        status as u64,
    );
    if replied {
        let Some((completed, completion)) = (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS))
            .finish_reply(ticket, true) else {
            LPC_CONNECT_WAIT_FAILURES.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        release_reply_pool_cap(completed.continuation.reply_cap);
        thread_wait_state_clear_badge_ready(nt_handler, completed.continuation.badge);
        LPC_CONNECT_WAIT_WOKEN.fetch_add(1, Ordering::Relaxed);
        if status == nt_syscall::STATUS_SUCCESS && completed_csr_api_connect {
            CSR_AUTHENTIC_ACCEPTS.fetch_add(1, Ordering::Relaxed);
            CSR_AUTHENTIC_ACCEPT_MASK.fetch_or(1u64 << pi, Ordering::Relaxed);
            CSR_CONNECTED_MASK.fetch_or(1u64 << pi, Ordering::Relaxed);
            if nt_handler.live_execution_role(pi)
                == Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
            {
                WINLOGON_CSR_CONNECTED.store(1, Ordering::Relaxed);
            }
        }
        if status == nt_syscall::STATUS_SUCCESS && completed_lsa_auth_connect {
            LSA_CONNECT_COMPLETED.fetch_add(1, Ordering::Relaxed);
            let operational_mode = completion
                .connection_information
                .get(4..8)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()) as u64)
                .unwrap_or(0);
            LSA_OPERATIONAL_MODE.store(operational_mode, Ordering::Relaxed);
            if nt_handler.live_execution_role(pi)
                == Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
            {
                WINLOGON_LSA_PORT_HANDLE.store(completion.client_handle, Ordering::Relaxed);
                WINLOGON_LSA_CONNECTED.store(1, Ordering::Relaxed);
            }
        }
    } else {
        let _ = (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS)).finish_reply(ticket, false);
        LPC_CONNECT_WAIT_FAILURES.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    print_str(b"[lpc-connect-wait] WAKE pi=");
    print_u64(wait.continuation.pi as u64);
    print_str(b" badge=");
    print_u64(wait.continuation.badge);
    print_str(b" tid=");
    print_u64(wait.continuation.tid);
    print_str(b" conn=");
    print_u64(wait.request.connection_id);
    print_str(b" status=0x");
    print_hex(status);
    print_str(b" replied=");
    print_u64(replied as u64);
    print_str(b"\n");
    replied
}

pub(crate) unsafe fn lpc_receive_wait_abandon_thread(
    nt_handler: &mut ExecNtHandler,
    tid: u64,
) -> u64 {
    let table = &mut *core::ptr::addr_of_mut!(LPC_RECEIVE_WAITS);
    let mut abandoned = 0u64;
    for slot in 0..table.slot_count() {
        let Some(wait) = table.get(slot).copied() else {
            continue;
        };
        if wait.continuation.tid != tid {
            continue;
        }
        let cap = wait.continuation.reply_cap;
        let (ticket, reconcile_stop) = match table.begin_cancel(slot) {
            Ok(ticket) => (ticket, false),
            Err(_) if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(cap) => {
                let Ok(ticket) = table.begin_reconcile_stop(slot) else { continue; };
                (ticket, true)
            }
            Err(_) => continue,
        };
        let stopped = !reconcile_stop
            || spawn_hosts::shared_ingress::owner::runtime::stop_and_cancel_hosted(cap).is_ok();
        let cancelled = stopped && cancel_parked_reply_transport(cap);
        let removed = if reconcile_stop {
            table.finish_reconcile_stop(ticket, cancelled)
        } else {
            table.finish_cancel(ticket, cancelled)
        };
        let Some(removed) = removed else { continue; };
        release_reply_pool_cap(removed.continuation.reply_cap);
        abandoned += 1;
    }
    let still_owned = (0..table.slot_count()).any(|slot| {
        table.get(slot).is_some_and(|wait| wait.continuation.tid == tid)
    });
    if abandoned != 0 && !still_owned {
        thread_wait_state_clear_tid(nt_handler, tid);
    }
    abandoned
}

pub(crate) unsafe fn lpc_connect_wait_abandon_thread(
    nt_handler: &mut ExecNtHandler,
    tid: u64,
) -> u64 {
    let mut abandoned = 0u64;
    let slots = (&*core::ptr::addr_of!(LPC_CONNECT_WAITS)).slot_count();
    for slot in 0..slots {
        let Some(wait) = (&*core::ptr::addr_of!(LPC_CONNECT_WAITS)).get(slot).copied() else {
            continue;
        };
        if wait.continuation.tid != tid {
            continue;
        }
        let ticket = match (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS)).begin_cancel(wait.request.connection_id) {
            Ok(ticket) => ticket,
            Err(_) => continue,
        };
        let cap = wait.continuation.reply_cap;
        let cancelled = cancel_parked_reply_transport(cap);
        let Some(removed) = (&mut *core::ptr::addr_of_mut!(LPC_CONNECT_WAITS)).finish_cancel(ticket, cancelled) else {
            continue;
        };
        if let Some(client) = lpc_client() {
            let _ = client.accept_connect(removed.request.connection_id, false, 0);
        }
        nt_handler.abort_lpc_connection_views(removed.request.connection_id);
        release_reply_pool_cap(cap);
        abandoned += 1;
    }
    let still_owned = (0..(&*core::ptr::addr_of!(LPC_CONNECT_WAITS)).slot_count()).any(|slot| {
        (&*core::ptr::addr_of!(LPC_CONNECT_WAITS)).get(slot)
            .is_some_and(|wait| wait.continuation.tid == tid)
    });
    if abandoned != 0 && !still_owned {
        thread_wait_state_clear_tid(nt_handler, tid);
    }
    abandoned
}

pub(crate) unsafe fn lpc_request_wait_abandon_thread(
    nt_handler: &mut ExecNtHandler,
    tid: u64,
) -> u64 {
    let table = &mut *core::ptr::addr_of_mut!(LPC_REQUEST_WAITS);
    let mut abandoned = 0u64;
    for slot in 0..table.slot_count() {
        let Some(wait) = table.get(slot).copied() else {
            continue;
        };
        if wait.continuation.tid != tid {
            continue;
        }
        let cap = wait.continuation.reply_cap;
        let (ticket, reconcile_stop) = match table.begin_cancel(slot) {
            Ok(ticket) => (ticket, false),
            Err(_) if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(cap) => {
                let Ok(ticket) = table.begin_reconcile_stop(slot) else { continue; };
                (ticket, true)
            }
            Err(_) => continue,
        };
        let broker_settled = lpc_client().is_some_and(|client| {
            client.cancel_request(
                wait.request.port_handle,
                wait.request.client_process,
                wait.request.client_thread,
                wait.request.message_id,
            ).is_ok()
        });
        let stopped = broker_settled && (!reconcile_stop
            || spawn_hosts::shared_ingress::owner::runtime::stop_and_cancel_hosted(cap).is_ok());
        let cancelled = stopped && cancel_parked_reply_transport(cap);
        let removed = if reconcile_stop {
            table.finish_reconcile_stop(ticket, cancelled)
        } else {
            table.finish_cancel(ticket, cancelled)
        };
        let Some(removed) = removed else {
            continue;
        };
        release_reply_pool_cap(removed.continuation.reply_cap);
        abandoned += 1;
    }
    let still_owned = (0..table.slot_count()).any(|slot| {
        table.get(slot).is_some_and(|wait| wait.continuation.tid == tid)
    });
    if abandoned != 0 && !still_owned {
        thread_wait_state_clear_tid(nt_handler, tid);
    }
    abandoned
}

unsafe fn io_completion_park(
    nt_handler: &mut ExecNtHandler,
    park: IoCompletionPark,
) -> bool {
    let port_id = park.port;
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    if stolen == 0 {
        return false;
    }
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return false;
    };
    if nt_handler.io_completion_ports.retain(port_id).is_err() {
        return false;
    }
    let Some(process) = nt_handler.capture_thread_process_identity(
        nt_handler.pi, nt_handler.current_tid,
    ) else {
        nt_handler.release_io_completion_reference(port_id);
        return false;
    };
    let mut waiter = nt_io_completion::CompletionWaiter::default();
    waiter.port_id = port_id;
    waiter.process_index = nt_handler.pi as u8;
    waiter.process = Some(process);
    waiter.reply_cap = stolen;
    waiter.thread_id = nt_handler.current_tid;
    waiter.badge = nt_handler.current_badge;
    waiter.output = park.output;
    waiter.user_apc = park.user_apc;
    waiter.deadline = park.timeout.deadline();
    let waiters = unsafe { &mut *core::ptr::addr_of_mut!(IO_COMPLETION_WAITERS) };
    if waiters.insert(waiter).is_err() {
        nt_handler.release_io_completion_reference(port_id);
        return false;
    }
    reply_park.commit();
    IO_COMPLETION_PARKED_COUNT.fetch_add(1, Ordering::Relaxed);
    thread_wait_state_mark_badge_waiting(nt_handler, nt_handler.current_badge);
    true
}

unsafe fn io_completion_deliver(nt_handler: &mut ExecNtHandler) -> bool {
    let _ = io_completion_redrive_returned_packets(nt_handler);
    let mut delivered_any = false;
    let mut cursor = 0;
    while let Some((slot, waiter, packet)) =
        (&*core::ptr::addr_of!(IO_COMPLETION_WAITERS)).next_wake_from(cursor)
    {
    cursor = slot + 1;
    if nt_handler.capture_thread_process_identity(
        waiter.process_index as usize,
        waiter.thread_id,
    ) != waiter.process {
        continue;
    }
    // A retired process cannot accept copyout. The row still owns its packet, Reply and port.
    let Some((_, _, _, _, scratch_base)) =
        mirror_ctx_for(nt_handler, waiter.badge, waiter.process_index as usize,
            waiter.thread_id)
    else {
        continue;
    };
    let saved_client_pi = crate::executor::local().client_pi.load(Ordering::Relaxed);
    let saved_scratch_base = crate::executor::local().scratch_base.load(Ordering::Relaxed);
    let saved_pi = nt_handler.pi;
    let saved_ctx = nt_handler.loop_ctx;

    crate::executor::local().client_pi.store(waiter.process_index as u64, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(scratch_base, Ordering::Relaxed);
    nt_handler.loop_ctx = saved_ctx.and_then(|ctx| ctx.for_process(waiter.process_index as usize));
    nt_handler.pi = waiter.process_index as usize;

    // A batched remove stored its count of one before parking.
    let copied = waiter
        .output
        .store_packet(0, packet, &mut |va, bytes| nt_handler.xas_try_write_buf(va, bytes));
    crate::exec_handler::trace_io_completion_packet(
        waiter.process_index as usize,
        if copied {
            b"deliver"
        } else {
            b"deliver-copy-failed"
        },
        waiter.port_id,
        nt_handler.io_completion_ports.depth(waiter.port_id).ok(),
        0,
        waiter.badge,
        packet,
    );

    crate::executor::local().client_pi.store(saved_client_pi, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(saved_scratch_base, Ordering::Relaxed);
    nt_handler.pi = saved_pi;
    nt_handler.loop_ctx = saved_ctx;

    if !(&mut *core::ptr::addr_of_mut!(IO_COMPLETION_WAITERS))
        .begin_wake_reply_exact(waiter)
    {
        continue;
    }
    let delivered = reply_parked_syscall(
        waiter.reply_cap,
        if copied { 0 } else { 0xC000_0005 },
    );
    if !delivered {
        // The transport may have completed despite an uncertain receipt. Never replay it.
        continue;
    }
    let Some(waiter) = (&mut *core::ptr::addr_of_mut!(IO_COMPLETION_WAITERS))
        .finish_exact(waiter, delivered) else { continue; };
    release_reply_pool_cap(waiter.reply_cap);
    thread_wait_state_clear_badge_ready(nt_handler, waiter.badge);
    nt_handler.release_io_completion_reference(waiter.port_id);
    IO_COMPLETION_WOKEN_COUNT.fetch_add(1, Ordering::Relaxed);
    delivered_any = true;
    }
    delivered_any
}


/// Redirect one alertable pre-dispatch File acquisition waiter when its target
/// thread has a queued user APC.
unsafe fn reconcile_user_apc_file_acquisition_wait(
    nt_handler: &mut ExecNtHandler,
    tid: u64,
) -> bool {
    synchronous_file_apc::request(nt_handler, tid)
}

/// Reconcile a queued APC with either phase of an alertable synchronous File
/// wait. Pre-dispatch acquisition returns immediately; an in-flight IRP is
/// cancelled exactly and remains parked until terminal completion wins.
pub(crate) unsafe fn reconcile_user_apc_file_wait(
    nt_handler: &mut ExecNtHandler,
    tid: u64,
) -> bool {
    if reconcile_user_apc_file_acquisition_wait(nt_handler, tid) {
        return true;
    }
    crate::pending_file_apc::request(nt_handler, tid)
}

/// Reconcile every alertable wait class that can own a hosted thread continuation. Object/File
/// acquisition interruptions retain their exact owners through APC effects; in-flight I/O first
/// requests cancellation and stays owned until its real terminal completion wins the race. A
/// parked delay becomes due and delivers the APC from its own completion; a parked completion
/// remove delivers it at once.
pub(crate) unsafe fn reconcile_user_apc_waits(nt_handler: &mut ExecNtHandler, tid: u64) -> bool {
    crate::object_wait_apc::request(nt_handler, tid)
        || reconcile_user_apc_file_wait(nt_handler, tid)
        || crate::delay_apc::request(nt_handler, tid)
        || crate::io_completion_apc::request(nt_handler, tid)
}

/// Transfer one general File syscall into its exact pending-IRP delivery owner. Synchronous
/// operations also move the live syscall reply into that owner; asynchronous operations do not.
unsafe fn synchronous_file_wait_park(
    mut waiter: nt_io_manager::SynchronousFileWaiter,
    reservation: nt_io_manager::SynchronousFileWaitReservation,
) -> bool {
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    if stolen == 0 {
        return false;
    }
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        return false;
    };
    waiter.reply_cap = stolen;
    let table = &mut *core::ptr::addr_of_mut!(SYNCHRONOUS_FILE_WAITERS);
    if table.park_reserved(reservation, waiter).is_none() {
        return false;
    }
    reply_park.commit();
    true
}

/// Start the one canonical lifecycle owned by the transferred final-handle
/// reference. This is bookkeeping only: the retained lifecycle runner enters the
/// driver after this handler borrow ends, including from a held nested pump.
pub(crate) unsafe fn start_file_cleanup(nt_handler: &mut ExecNtHandler, file_id: u64) {
    let first_start = nt_handler
        .file_completion
        .mark_cleanup_lifecycle_started(file_id)
        .expect("File cleanup started without its Busy/reference owner");
    if !first_start {
        return;
    }

    // FsContext is mutable driver payload, so retire the auxiliary endpoint
    // indices only once cleanup actually owns its place behind ordinary I/O.
    if let Some((_, fs_context)) = driver_launch::hosted_file_route(file_id) {
        let server_context =
            nt_io_manager::pipe_server_file_id_for_endpoint(fs_context).unwrap_or(fs_context);
        crate::pipe_server_preconnected_forget(server_context);
        crate::pipe_fid_name_forget(fs_context);
    }
    driver_launch::release_hosted_file(file_id)
        .expect("canonical File cleanup was rejected before driver acceptance");
    // CLEANUP can complete retained reads/listens. Their ordinary completion
    // owners must publish and ACK before the manager is allowed to send CLOSE.
    nt_handler.pipe_endpoint_progress = true;
    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
}

/// Retire manager-complete cleanup owners without allocating or manufacturing a
/// user completion. Synchronous Busy is released before the transferred File
/// reference, matching the FILE_OBJECT delete invariant.
unsafe fn file_cleanup_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    let mut cursor = 0usize;
    let mut completed = 0u64;
    while let Some((slot, file_id)) = nt_handler.file_completion.active_cleanup_from(cursor) {
        cursor = slot + 1;
        let cleanup_complete = driver_launch::io_manager_mut()
            .file(nt_io_manager::FileId(file_id))
            .is_none_or(|file| {
                matches!(
                    file.state,
                    nt_io_manager::FileState::CleanupComplete
                        | nt_io_manager::FileState::ClosePending
                        | nt_io_manager::FileState::Closed
                )
            });
        if !cleanup_complete {
            // start_file_cleanup transferred the final-handle owner once. The
            // manager and retained lifecycle row own every pending retry;
            // observing a nonterminal File does not grant another release.
            continue;
        }
        let continuation =
            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_CLEANUP_WAITS)).take_file(file_id);
        if nt_handler
            .file_completion
            .io_mode(file_id)
            .expect("completed cleanup lost its File policy")
            .is_synchronous()
        {
            let release = nt_handler
                .file_completion
                .release_cleanup_io(file_id)
                .expect("completed cleanup lost synchronous Busy");
            assert_eq!(
                release.waiters, 0,
                "last-handle cleanup completed before ordinary File waiters"
            );
        }
        nt_handler.release_file_cleanup_reference(file_id);
        if let Some(pending) = continuation {
            let _ = reply_parked_syscall(pending.reply_cap, 0);
            release_reply_pool_cap(pending.reply_cap);
            thread_wait_state_clear_badge_ready(nt_handler, pending.badge);
        }
        completed += 1;
    }
    completed
}

/// Read only the exact parked continuation; the caller never takes its Reply.
pub(crate) fn file_cleanup_receive_owner_snapshot() -> Option<[u64; 6]> {
    let table = unsafe { &*core::ptr::addr_of!(PENDING_FILE_CLEANUP_WAITS) };
    let pending = table.parked().next()?;
    Some([
        pending.file_id, u64::from(pending.pi), pending.tid,
        pending.badge, pending.reply_cap, table.parked().count() as u64,
    ])
}

pub(crate) fn trace_file_cleanup_receive_owner_rows() {
    let table = unsafe { &*core::ptr::addr_of!(PENDING_FILE_CLEANUP_WAITS) };
    for pending in table.parked().take(4) {
        print_str(b"[retained-receive-cleanup] file/pi/tid/badge/reply=");
        for (index, value) in [pending.file_id, u64::from(pending.pi), pending.tid,
            pending.badge, pending.reply_cap].into_iter().enumerate() {
            if index != 0 { print_str(b"/"); }
            print_u64(value);
        }
        print_str(b"\n");
    }
}

impl PendingStartSyscallReply {
    /// Capture the exact caller and reserve a replacement root Reply before DriverEntry or
    /// AddDevice can run. A failure here has no native effect and may return a normal status.
    pub(crate) unsafe fn before_native(handler: &ExecNtHandler, slot: usize) -> Option<Self> {
        let pi = handler.pi;
        let tid = handler.current_tid;
        let badge = handler.current_badge;
        let thread = handler.pm.thread_lifetime(tid as nt_process::ThreadId)?;
        let tcb = handler.hosted_thread_tcb(tid)?;
        let reply_cap = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
        let reply_identity = wait_reply_pool_ref().find_cap(reply_cap)?;
        if reply_cap == 0
            || !handler.pm.validate_thread_lifetime(thread)
            || handler.pm_pid_for_pi(pi) != Some(thread.process_id())
            || handler.hosted_thread_pi_for_tid(tid) != Some(pi)
            || handler.hosted_thread_badge_for_tid(tid) != Some(badge)
            || spawn_hosts::query_component_reply_binding(tcb, reply_cap)
                != Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget)
        {
            return None;
        }
        let replacement = root_reply_park::RootReplyReservation::before_native()?;
        let pre_entry_selector_mismatch = replacement.active() != reply_cap
            || replacement.active_identity() != reply_identity;
        Some(Self {
            slot, pi, tid, badge, tcb, thread, reply_cap, reply_identity,
            replacement: Some(replacement), receive_detached: false, send_attempted: false,
            send_succeeded: false, pre_entry_selector_mismatch,
            abandoned: false, delivery_retired: false,
        })
    }

    /// Cancelling the unused spare is a pure pool transition. A refusal returns the exact
    /// lease so a synchronous result can be transferred instead of silently discarding it.
    pub(crate) unsafe fn cancel_unused(mut self) -> Result<(), Self> {
        let Some(replacement) = self.replacement.take() else { return Ok(()) };
        match replacement.try_cancel_unused() {
            Ok(()) => Ok(()),
            Err(replacement) => {
                self.replacement = Some(replacement);
                Err(self)
            }
        }
    }

    /// The semantic owner is already published. Only then may the main selector change.
    /// A refused transition may continue unrelated root work on an independently free Reply.
    unsafe fn publish_selector(&mut self) -> bool {
        if self.receive_detached {
            self.retry_unused_cancellation();
            return true;
        }
        if self.pre_entry_selector_mismatch {
            // A different root Call became selected during pure preflight. The original
            // lease cannot rotate that Call's selector. Cancel it while preserving this
            // caller's exact Reply and wait for independent receive authority.
            self.retry_unused_cancellation();
            self.receive_detached = self.replacement.is_none()
                && root_reply_park::current_receive_authority(self.reply_identity).is_some();
            return self.receive_detached;
        }
        let Some(replacement) = self.replacement.take() else { return false };
        match replacement.try_commit() {
            root_reply_park::RootReplyReservationCommit::Committed => {
                self.receive_detached = true;
                true
            }
            root_reply_park::RootReplyReservationCommit::Refused(replacement) => {
                self.replacement = Some(replacement);
                if root_reply_park::current_receive_authority(self.reply_identity).is_some() {
                    self.receive_detached = true;
                    self.retry_unused_cancellation();
                    true
                } else {
                    false
                }
            }
            root_reply_park::RootReplyReservationCommit::Uncertain => false,
        }
    }

    unsafe fn retry_unused_cancellation(&mut self) {
        if let Some(replacement) = self.replacement.take() {
            if let Err(replacement) = replacement.try_cancel_unused() {
                self.replacement = Some(replacement);
            }
        }
    }

    unsafe fn live_authority(&self, handler: &ExecNtHandler) -> bool {
        self.thread.thread_id() as u64 == self.tid
            && handler.pm_pid_for_pi(self.pi) == Some(self.thread.process_id())
            && handler.pm.thread_lifetime(self.thread.thread_id()) == Some(self.thread)
            && handler.pm.validate_thread_lifetime(self.thread)
            && handler.hosted_thread_pi_for_tid(self.tid) == Some(self.pi)
            && handler.hosted_thread_tcb(self.tid) == Some(self.tcb)
            && handler.hosted_thread_badge_for_tid(self.tid) == Some(self.badge)
            && wait_reply_pool_ref().find_cap(self.reply_cap) == Some(self.reply_identity)
            && wait_reply_pool_ref().state(self.reply_identity).ok()
                == Some(nt_component_suspension::RootReplySlotState::Used)
            && spawn_hosts::query_component_reply_binding(self.tcb, self.reply_cap)
                == Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget)
    }

    /// Exactly one physical send attempt. An uncertain send or stale identity retains this row.
    unsafe fn send_once(&mut self, handler: &mut ExecNtHandler, status: u32) -> bool {
        if !self.receive_detached || self.send_attempted || self.abandoned { return false; }
        self.retry_unused_cancellation();
        if self.replacement.is_some() { return false; }
        self.send_attempted = true;
        if !self.live_authority(handler) { return false; }
        if !reply_parked_syscall(self.reply_cap, status as u64) { return false; }
        self.send_succeeded = true;
        release_reply_pool_cap(self.reply_cap);
        thread_wait_state_clear_badge_ready(handler, self.badge);
        true
    }

    /// Caller retirement revokes delivery only. The native load or START batch and its
    /// request identity remain in their owner row until they produce a real outcome.
    unsafe fn retire_delivery(&mut self) {
        self.abandoned = true;
        if self.delivery_retired || !self.receive_detached { return; }
        self.retry_unused_cancellation();
        if self.replacement.is_some()
            || wait_reply_pool_ref().find_cap(self.reply_cap) != Some(self.reply_identity)
        {
            return;
        }
        if cancel_parked_reply_transport(self.reply_cap) {
            release_reply_pool_cap(self.reply_cap);
            thread_wait_state_clear_badge(self.badge);
            self.delivery_retired = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn pending_driver_start_transfer(
    nt_handler: &mut ExecNtHandler,
    transfer: PendingDriverStartTransfer,
) -> StartPublishedOwner {
    match transfer {
        PendingDriverStartTransfer::ExistingSlot { slot } => return StartPublishedOwner::Slot(slot),
        PendingDriverStartTransfer::Loading {
            slot, operation, spec, reservation, request, reply,
        } => {
            let Some(buffer) = nt_handler.pending_start_driver_loads.get_mut(slot)
                .and_then(StartDriverLoadSlot::take_reserved) else {
                nt_handler.pending_driver_start_transfer = Some(
                    PendingDriverStartTransfer::Loading {
                        slot, operation, spec, reservation, request, reply,
                    });
                return StartPublishedOwner::Retained;
            };
            nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Loading {
                operation, spec, reservation, request, reply,
            });
            return StartPublishedOwner::Slot(slot);
        }
        PendingDriverStartTransfer::Terminal { slot, status, request, reply } => {
            let Some(buffer) = nt_handler.pending_start_driver_loads.get_mut(slot)
                .and_then(StartDriverLoadSlot::take_reserved) else {
                nt_handler.pending_driver_start_transfer = Some(
                    PendingDriverStartTransfer::Terminal { slot, status, request, reply });
                return StartPublishedOwner::Retained;
            };
            nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Terminal {
                status, request, reply,
            });
            return StartPublishedOwner::Slot(slot);
        }
        PendingDriverStartTransfer::CancelTerminal {
            slot, reservation, batch, status, request, reply,
        } => {
            let Some(buffer) = nt_handler.pending_start_driver_loads.get_mut(slot)
                .and_then(StartDriverLoadSlot::take_reserved) else {
                nt_handler.pending_driver_start_transfer = Some(
                    PendingDriverStartTransfer::CancelTerminal {
                        slot, reservation, batch, status, request, reply,
                    });
                return StartPublishedOwner::Retained;
            };
            nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::CancelTerminal {
                reservation, batch, status, request, reply,
            });
            return StartPublishedOwner::Slot(slot);
        }
        PendingDriverStartTransfer::EvidenceMissing {
            slot, reservation, batch, status, request, reply,
        } => {
            let Some(buffer) = nt_handler.pending_start_driver_loads.get_mut(slot)
                .and_then(StartDriverLoadSlot::take_reserved) else {
                nt_handler.pending_driver_start_transfer = Some(
                    PendingDriverStartTransfer::EvidenceMissing {
                        slot, reservation, batch, status, request, reply,
                    });
                return StartPublishedOwner::Retained;
            };
            nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::EvidenceMissing {
                reservation, batch, status, request, reply,
            });
            return StartPublishedOwner::Slot(slot);
        }
    }
}

#[derive(Clone, Copy)]
enum StartPublishedOwner {
    Slot(usize),
    /// Exact owner remains in the handler's unpublished transfer; no receive is authorized.
    Retained,
}

impl StartPublishedOwner {
    unsafe fn reply_mut(self, handler: &mut ExecNtHandler) -> Option<&mut PendingStartSyscallReply> {
        match self {
            Self::Slot(index) => {
                let slot = handler.pending_start_driver_loads.get_mut(index)?;
                match slot {
                    StartDriverLoadSlot::Pending(owner) => match owner.as_mut() {
                        PendingStartDriverLoad::Loading { reply, .. }
                        | PendingStartDriverLoad::BatchDriving { reply, .. }
                        | PendingStartDriverLoad::Terminal { reply, .. }
                        | PendingStartDriverLoad::BarrierTerminal { reply, .. }
                        | PendingStartDriverLoad::CancelTerminal { reply, .. }
                        | PendingStartDriverLoad::EvidenceMissing { reply, .. }
                        | PendingStartDriverLoad::InvalidLoadOutcome { reply, .. } => Some(reply),
                        PendingStartDriverLoad::Unpublished(pending) => match &mut pending.as_mut()?.owner {
                            PendingDriverStartOwner::User { reply, .. } => reply.as_mut(),
                            _ => None,
                        },
                    },
                    _ => None,
                }
            }
            Self::Retained => None,
        }
    }

    unsafe fn admit_receive(self, handler: &mut ExecNtHandler) -> bool {
        self.reply_mut(handler).is_some_and(|reply| reply.publish_selector())
    }
}

unsafe fn pending_pnp_operation_transfer(
    nt_handler: &mut ExecNtHandler,
    transfer: PendingPnpOperationTransfer,
) -> bool {
    let PendingPnpOperationTransfer {
        operation,
        reservation,
        raw_start,
    } = transfer;
    if let Some(raw_start) = raw_start {
        let mut owner = Some(PendingPnpOperation {
            operation, reservation, reply: None, raw_start: Some(raw_start),
        });
        let slot = match nt_handler.pending_pnp_operations.publish_from(reservation, &mut owner) {
            Ok(slot) => slot,
            Err(_) => {
                let Some(owner) = owner else { return false };
                nt_handler.pending_pnp_operation_transfer = Some(PendingPnpOperationTransfer {
                    operation: owner.operation, reservation, raw_start: owner.raw_start,
                });
                return false;
            }
        };
        return nt_handler.pending_pnp_operations.get_mut(slot)
            .and_then(|pending| pending.raw_start.as_mut())
            .and_then(|raw| raw.reply.as_mut())
            .is_some_and(|reply| reply.publish_selector());
    }
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    assert_ne!(
        stolen, 0,
        "pending PnP operation Reply object disappeared after preflight"
    );
    let reply_park = root_reply_park::RootReplyPark::prepare()
        .expect("pending PnP operation Reply-pool claim disappeared after preflight");
    let reply = Some(PendingPnpSyscallReply {
        tid: nt_handler.current_tid,
        badge: nt_handler.current_badge,
        reply_cap: stolen,
    });
    nt_handler
        .pending_pnp_operations
        .publish(reservation, PendingPnpOperation { operation, reservation, reply, raw_start: None })
        .expect("reserved PnP continuation rejected its exact operation");
    reply_park.commit();
    true
}

unsafe fn pending_driver_start_reply_owner(
    nt_handler: &mut ExecNtHandler,
    cap: u64,
    badge: u64,
    status: u32,
) -> bool {
    let delivered = reply_parked_syscall(cap, status as u64);
    assert!(delivered, "driver START retains uncertain Reply completion");
    release_reply_pool_cap(cap);
    thread_wait_state_clear_badge_ready(nt_handler, badge);
    delivered
}

pub(crate) unsafe fn complete_registry_mutation_reply(
    handler: &mut ExecNtHandler,
    tid: u64,
    badge: u64,
    reply: u64,
    status: u32,
) -> bool {
    assert!(crate::registry_mutation_work::has_thread(tid));
    if !reply_parked_syscall(reply, status as u64) {
        return false;
    }
    let _ = (handler, badge);
    true
}

pub(crate) unsafe fn complete_mutable_hive_mutation_reply(
    _handler: &mut ExecNtHandler,
    tid: u64,
    reply: u64,
    status: u32,
) -> bool {
    assert!(crate::mutable_hive_mutation_work::has_thread(tid));
    reply_parked_syscall(reply, status as u64)
}

fn record_pending_start_result(
    nt_handler: &mut ExecNtHandler,
    request: nt_pnp_manager::StartDeviceRequestIdentity,
    batch: &mut OwnedHostedPnpStartBatch,
    status: u32,
    ownership_lost: bool,
) -> bool {
    if !nt_handler.pnp_start_device_calls.can_complete(request) {
        return false;
    }
    let Some(evidence) = batch.take_single_start_evidence() else { return false };
    let result = match evidence {
        SingleStartEvidence::Consumed => return false,
        SingleStartEvidence::NotDispatched => {
            if !ownership_lost && status == nt_status::NtStatus::SUCCESS.raw() as u32 {
                nt_handler
                    .pnp_start_device_calls
                    .complete_protocol_without_start_irp(request, status)
            } else {
                nt_handler
                    .pnp_start_device_calls
                    .complete_without_start_irp(request, status)
            }
        }
        SingleStartEvidence::Lifecycle { receipt } => if ownership_lost {
            nt_handler.pnp_start_device_calls.complete_protocol_ownership_lost(
                request, receipt.dispatch().canonical_irp_id, Some(receipt), status,
            )
        } else {
            nt_handler.pnp_start_device_calls.complete_lifecycle(request, receipt, status)
        },
        SingleStartEvidence::Dispatched { irp_id } => if ownership_lost {
            nt_handler.pnp_start_device_calls.complete_ownership_lost(
                request, irp_id, None, status,
            )
        } else {
            nt_handler.pnp_start_device_calls.complete_protocol_ownership_lost(
                request, irp_id, None, status,
            )
        },
        SingleStartEvidence::OwnershipLost { irp_id, receipt } => if ownership_lost {
            nt_handler.pnp_start_device_calls.complete_ownership_lost(
                request, irp_id, receipt, status,
            )
        } else {
            nt_handler.pnp_start_device_calls.complete_protocol_ownership_lost(
                request, irp_id, receipt, status,
            )
        },
    };
    result.is_ok()
}

fn record_pending_start_reply(
    nt_handler: &mut ExecNtHandler,
    request: nt_pnp_manager::StartDeviceRequestIdentity,
    status: u32,
    raw_reply_cap: Option<u64>,
) -> bool {
    nt_handler.pnp_record_start_device_reply(request, status, true, raw_reply_cap).is_ok()
}

fn trace_pending_driver_start_wait(
    slot: usize,
    pending: &mut PendingDriverStart,
    stage: hosted_pnp_start::HostedPnpWaitStage,
) {
    if pending.observed_wait_stage == Some(stage) {
        return;
    }
    pending.observed_wait_stage = Some(stage);
    print_str(b"[pnp-start-wait] slot=");
    print_u64(slot as u64);
    print_str(b" service=");
    print_str(pending.batch.service_name().as_bytes());
    print_str(b" stage=");
    print_str(stage.label());
    print_str(b"\n");
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RootAddDeviceOwner {
    DriverStart(nt_driver_start::PendingOperationReservation),
    PnpRebalance(nt_driver_start::PendingOperationReservation),
}
type RootStartPrerequisite = nt_driver_start::RetainedStartPrerequisite<RootAddDeviceOwner>;
/// Proof that the parked AddDevice turn's reservation is exact and still parked. It borrows
/// the pending table rather than copying a reservation into a second owner.
pub(crate) struct ParkedRootAddDevicePermit<'a> {
    handler: &'a ExecNtHandler,
    owner: RootAddDeviceOwner,
}

impl<'a> ParkedRootAddDevicePermit<'a> {
    /// `owner` is the parked turn's owner, as `ParkedTurns::add_device` names it.
    pub(crate) fn retained(owner: RootAddDeviceOwner, handler: &'a ExecNtHandler) -> Option<Self> {
        let permit = Self { handler, owner };
        permit.is_exact().then_some(permit)
    }

    pub(crate) fn is_exact(&self) -> bool {
        parked_turn_snapshot().add_device_exclusive
            && root_add_device_owner_exact_present(self.handler, self.owner)
            && root_add_device_still_parked(self.handler, self.owner)
    }
}

static ROOT_QUEUED_CALLBACK_FAILURE_TRACE: AtomicU64 = AtomicU64::new(0);

/// A claimed Receive Parent owns the root while its exact restore remains pending.
static ROOT_RECEIVE_RESTORE_RETRY_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);
static ROOT_RECEIVE_RESTORE_UNCHANGED_WAKES: AtomicU64 = AtomicU64::new(0);
const ROOT_RECEIVE_RESTORE_RETRY_100NS: u64 = 1_000_000;

pub(crate) fn trace_receive_restore_stage(
    previous: Option<nt_user_host::physical_execution_restore::RestoreStep>,
    current: nt_user_host::physical_execution_restore::RestoreStep,
) {
    let unchanged = previous == Some(current);
    let wakes = if unchanged {
        ROOT_RECEIVE_RESTORE_UNCHANGED_WAKES.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        ROOT_RECEIVE_RESTORE_UNCHANGED_WAKES.store(0, Ordering::Relaxed);
        0
    };
    if !unchanged || wakes <= 4 || wakes.is_power_of_two() {
        print_str(b"[receive-restore] stage=");
        print_u64(current as u64);
        print_str(b" unchanged-wakes=");
        print_u64(wakes);
        print_str(b"\n");
    }
}

pub(crate) fn root_receive_restore_retry_deadline() -> Option<u64> {
    let deadline = ROOT_RECEIVE_RESTORE_RETRY_DEADLINE.load(Ordering::Acquire);
    (deadline != u64::MAX).then_some(deadline)
}

pub(crate) fn root_receive_restore_retry_wake_due(now: u64) -> u64 {
    let Some(deadline) = root_receive_restore_retry_deadline() else { return 0 };
    if now < deadline { return 0 }
    u64::from(ROOT_RECEIVE_RESTORE_RETRY_DEADLINE.compare_exchange(
        deadline, u64::MAX, Ordering::AcqRel, Ordering::Acquire,
    ).is_ok())
}

pub(crate) fn clear_root_receive_restore_retry() {
    ROOT_RECEIVE_RESTORE_RETRY_DEADLINE.store(u64::MAX, Ordering::Release);
}

/// Only the root notification may wake this retained Parent; it never receives an endpoint Call.
unsafe fn prepare_parked_receive_restore_retry() -> bool {
    let deadline = monotonic_time_100ns()
        .saturating_add(ROOT_RECEIVE_RESTORE_RETRY_100NS)
        .min(u64::MAX - 1);
    ROOT_RECEIVE_RESTORE_RETRY_DEADLINE.store(deadline, Ordering::Release);
    if delay_timer_program(deadline, DELAY_TIMER_SOURCE_ROOT_RECEIVE_RESTORE_RETRY) {
        true
    } else {
        clear_root_receive_restore_retry();
        false
    }
}

/// Retain every receipt while the Parent is held. IRQ dispatch and other timer owners can
/// enter providers, so both remain deferred until physical restoration has completed.
unsafe fn service_parked_receive_restore_notification(
    badge: u64,
) -> Result<(), nt_status::NtStatus> {
    if badge == COMPOSITE_SEND_ERROR_BADGE
        || (!badge_has_delay_timer(badge) && hosted_irq_lines_from_badge(badge) == 0)
    {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let _ = driver_launch::latch_hosted_irq_badge(badge);
    if badge_has_delay_timer(badge) {
        ack_parked_receive_restore_retry_timer()?;
        DELAY_TIMER_TICKS_PENDING.fetch_add(1, Ordering::AcqRel);
    }
    Ok(())
}

/// Failure-only root receipt. Selector snapshots are copied identities, never ACK authority.
unsafe fn trace_queued_callback_root_failure(
    stage: &str,
    current: &[QueuedCallbackSelector],
    permit: Option<&ParkedRootQueuedCallbackPermit>,
) {
    if ROOT_QUEUED_CALLBACK_FAILURE_TRACE.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    use core::fmt::Write;
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    let action = crate::driver_launch::queued_callback_root_action().map(|action| match action {
        Action::NeedsChild(selector) => ("needs-child", selector.diagnostic_identity()),
        Action::ResumeRecordedStep(selector) => ("resume-step", selector.diagnostic_identity()),
        Action::RetryRestore(selector) => ("retry-restore", selector.diagnostic_identity()),
        Action::ServiceOwnedWait(selector) => ("service-owned-wait", selector.diagnostic_identity()),
    });
    let top = current.last().copied();
    let mut record = nt_printf::record::RecordBuffer::<1536>::new();
    let _ = writeln!(record,
        "[queued-callback-root-failure] stage={} depth={} permit={:?} permit-floor/watch={:?}/{:?} top={:?} top-retired={:?} selected={:?} unsettled={}",
        stage, current.len(), permit.map(|permit| permit.0.diagnostic_identity()),
        permit.map(|permit| crate::driver_launch::queued_callback_file_floor(permit.0).is_some()),
        permit.map(|permit| crate::driver_launch::queued_callback_root_watch_present(permit.0)),
        top.map(|selector| selector.diagnostic_identity()),
        top.map(|selector| crate::driver_launch::queued_callback_root_retired(selector)),
        action, u8::from(crate::driver_launch::unsettled_queued_callback()));
    sel4_rt::print_record(record.bytes());
}

/// One terminal notification refusal ends the loop, so this fixed-shape receipt is bounded
/// without sampling. Both identities are complete or explicitly absent; no formatting buffer
/// can silently truncate the claim, physical dispatch epoch, or Reply that refused credit.
unsafe fn trace_queued_callback_notification_refusal(
    stage: &'static [u8], current: &[QueuedCallbackSelector],
) {
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    let selected = crate::driver_launch::queued_callback_root_action();
    let (kind, selector) = match selected {
        Some(Action::NeedsChild(selector)) => (b"needs-child".as_slice(), Some(selector)),
        Some(Action::ResumeRecordedStep(selector)) => (b"resume-step".as_slice(), Some(selector)),
        Some(Action::RetryRestore(selector)) => (b"retry-restore".as_slice(), Some(selector)),
        Some(Action::ServiceOwnedWait(selector)) => (b"service-owned-wait".as_slice(), Some(selector)),
        None => (b"none".as_slice(), None),
    };
    let print_identity = |owner: Option<QueuedCallbackSelector>| {
        match owner {
            Some(owner) => {
                print_str(b"present");
                for word in owner.diagnostic_identity() {
                    print_str(b"/");
                    print_u64(word);
                }
            }
            None => print_str(b"none"),
        }
    };
    print_str(b"[queued-callback-notification-refusal] stage=");
    print_str(stage);
    print_str(b" depth=");
    print_u64(current.len() as u64);
    print_str(b" top=");
    print_identity(current.last().copied());
    print_str(b" selected-kind=");
    print_str(kind);
    print_str(b" selected=");
    print_identity(selector);
    print_str(b" identity=index/sequence/domain/cookie/head/item/lane/lane-gen/epoch/reply missing=explicit truncated=0\n");
}

/// Census totals of asynchronous callers held while their dispatch was in flight (#427).
pub(crate) fn print_inflight_caller_census() {
    file_dispatch_handoff::print_inflight_caller_census();
}

/// A hosted File IRP's dispatch returned to its owner; ready any caller held on it (#427).
pub(crate) fn hosted_file_dispatch_returned(irp_id: u64) {
    file_dispatch_handoff::dispatch_returned(irp_id);
}

/// The parked AddDevice turn stopped with an uncertain parent (#420). Fail its devnode, keep
/// the parent fenced, and release the turn so the service loop continues. `Ok(false)` means the
/// devnode could not be failed and the stop remains the loop's.
unsafe fn fail_parked_root_add_device(
    handler: &mut ExecNtHandler,
    current: &mut ParkedTurns,
    owner: RootAddDeviceOwner,
) -> Result<bool, &'static [u8]> {
    use nt_driver_start::{root_add_device_stop_action, RootAddDeviceStop, RootAddDeviceStopAction};
    if root_add_device_stop_action(RootAddDeviceStop::ParentRetained)
        != RootAddDeviceStopAction::FailDevnode
        || !fail_uncertain_root_add_device(handler, owner)
    {
        return Ok(false);
    }
    release_root_add_device_turn(current, owner).map(|()| true)
}

/// The parked turn's parent is hung on a CONNECT that never returns (#382 S4f). Keep it
/// parked in its batch with its Reply and its devnode as they are, stop every PnP device
/// action, and release the turn: as on NT, where the hung AddDevice holds the PnP worker
/// but every other thread keeps running. `Ok(false)` means the hang could not be recorded
/// and the turn remains the loop's.
unsafe fn hang_parked_root_add_device(
    handler: &mut ExecNtHandler,
    current: &mut ParkedTurns,
    owner: RootAddDeviceOwner,
) -> Result<bool, &'static [u8]> {
    // The worker is held once, for good: a second hang cannot be recorded over the first.
    if handler.pnp_freeze.is_some() {
        return Ok(false);
    }
    let hung = match owner {
        RootAddDeviceOwner::DriverStart(reservation) => handler.pending_driver_starts
            .get_mut(reservation.slot()).filter(|pending| pending.reservation == reservation)
            .and_then(|pending| {
                let service = alloc::string::String::from(pending.batch.service_name());
                pending.batch.hang_add_device_on_quarantined_connect()
                    .map(|(devnode, connect)| (service, alloc::string::String::from(devnode), connect))
            }),
        RootAddDeviceOwner::PnpRebalance(reservation) => handler.pending_pnp_operations
            .get_mut(reservation.slot()).filter(|pending| pending.reservation == reservation)
            .and_then(|pending| match &mut pending.operation {
                OwnedPendingPnpOperation::Rebalance(batch) => batch
                    .hang_add_device_on_quarantined_connect()
                    .map(|(devnode, connect)| (alloc::string::String::new(),
                        alloc::string::String::from(devnode), connect)),
                OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } => None,
            }),
    };
    let Some((service, devnode, connect)) = hung else { return Ok(false) };
    let freeze = handler.pnp_freeze
        .insert(hosted_pnp_start::HungAddDevice { devnode, row: connect.row });
    print_str(b"[pnp-add-device-awaits-connect] devnode=");
    print_str(freeze.devnode.as_bytes());
    print_str(b" service=");
    print_str(service.as_bytes());
    print_str(b" row=");
    print_u64(freeze.row as u64);
    print_str(b" cause=");
    print_str(connect.cause);
    print_str(if connect.exact { b" join=exact" } else { b" join=any" });
    print_str(b" pnp=frozen\n");
    release_root_add_device_turn(current, owner).map(|()| true)
}

/// The root's idle receive is never reached while a lane runs: that lane's next message
/// belongs to the pump continuation that resumed it, whichever resume path returned. Drive the
/// retained owners, in the root's settlement order, until the lane parks or terminates. A
/// ready outer receive boundary is itself that continuation and is driven by the receive.
///
/// The gate captures no parked-turn state: each pass reads the turns as they are now. A pass
/// may redrive the AddDevice turn's owner to its return, and the START that owner enters next
/// can take the running lane; a turn named before that pass would keep both the reserved and
/// the unreserved START drivers from it (KVM 47970263104).
unsafe fn running_lane_gate(
    handler: &mut ExecNtHandler,
    turns: &mut ParkedTurns,
    prerequisite: &mut Option<RootStartPrerequisite>,
) -> ControlFlow<&'static [u8], nt_user_host::component_pump::RunningLaneGate> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    // The turn the last pass read, for the undriven receipt only.
    let mut add_device_owner = None;
    let mut passes = 0u64;
    let gate = nt_user_host::component_pump::drive_running_lane_before_idle_receive(
        || if runtime::outer_boundary_ready() { None } else { runtime::hold_snapshot().running },
        runtime::lane_receives,
        |running| {
            passes += 1;
            let add_device = current_add_device_turn(turns, prerequisite, handler);
            add_device_owner = add_device;
            trace_running_lane_gate(running, passes, add_device.is_some());
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            // The receive preparation's own classification: a Blocked settlement stops the
            // root with its own reason, whatever this pass did to the lane.
            match loop_receive::settle_queued_callbacks_before_receive() {
                Err(reason) => return ControlFlow::Break(reason),
                Ok(settlement) if settlement != loop_receive::QueuedSettlement::Settled => {
                    trace_unreserved_running_start(1, 0, 0, 0);
                    return ControlFlow::Continue(());
                }
                Ok(_) => {}
            }
            crate::driver_launch::redrive_entered_hosted_connect_completions();
            let (connect, deferred_running) = settle_suspended_connect_pumps_with_defer();
            if !matches!(&connect, ConnectPumpSettlement::Settled) {
                // CONNECT may restore parent state before it defers a new receive.
                // Re-read the physical owner and refuse a changed running dispatch.
                let current_running = runtime::hold_snapshot().running.filter(|current|
                    current.lane == running.lane && current.route == running.route
                        && current.dispatch == running.dispatch);
                let witness_matches = current_running.as_ref().is_some_and(|current|
                    deferred_running.is_some_and(|owner| owner.matches_current(current)));
                let mut candidate_count = 0u64;
                let mut selected_ticket = 0u64;
                let mut step_code = 0u64;
                // A CONNECT on another route may have retained its exact Reply
                // because this running lane owns execution. Only that typed
                // no-new-receive defer can expose the current lane's uniquely
                // authenticated START; broad Retained/Blocked cannot.
                if matches!(&connect, ConnectPumpSettlement::Retained) {
                    if let Some(current) = current_running.as_ref() {
                        if let Some(route) = current.route {
                            if let Some(candidates) =
                                crate::driver_launch::running_start_parent_candidates(current)
                            {
                                candidate_count = candidates.iter()
                                    .filter(|candidate| candidate.ticket != 0).count() as u64;
                                if let nt_driver_start::AddDeviceStartPrerequisite::DriveExactStartParent {
                                    ticket, route,
                                } = nt_driver_start::select_running_start_after_cross_lane_defer(
                                    add_device.is_none() && !parked_turn_snapshot().add_device_exclusive,
                                    deferred_running.is_some_and(|owner| owner.matches_current(current)),
                                    route, &candidates,
                                )
                                {
                                    selected_ticket = ticket;
                                    step_code = match crate::driver_launch::run_one_exact_running_start_parent_step(
                                        ticket, route, current,
                                        || !parked_turn_snapshot().add_device_exclusive,
                                    ) {
                                        crate::driver_launch::ExactStartPrerequisiteProgress::Blocked => 1,
                                        crate::driver_launch::ExactStartPrerequisiteProgress::Retained => 2,
                                        crate::driver_launch::ExactStartPrerequisiteProgress::Returned => 3,
                                    };
                                }
                            }
                        }
                    }
                }
                trace_cross_lane_running_start_refusal(
                    connect, witness_matches, candidate_count, selected_ticket, step_code,
                );
                return ControlFlow::Continue(());
            }
            // A retained START parent may still own this lane's next receive after its
            // first root redrive returned no completed ticket. Drive that exact kept
            // owner before the gate decides whether an idle receive is safe (#494).
            if add_device.is_none() {
                // The generic kept-pump selector can be fenced by an unrelated
                // younger owner. This running lane has one physical receiver:
                // resume only its exact retained START before the broad pass.
                let mut ticket = 0;
                let mut step = 0;
                let mut exact_resumed = false;
                let current = runtime::hold_snapshot().running.filter(|current|
                    current.lane == running.lane && current.route == running.route
                        && current.dispatch == running.dispatch);
                if let Some(current) = current.as_ref() {
                    let parked = parked_turn_snapshot();
                    if !parked.add_device_exclusive && !parked.queued_callback_exclusive
                        && (component_resume::redrive_exact_running_root_maintenance(handler, current)
                            || component_resume::redrive_exact_running_gui_copyout(handler, current))
                    {
                        // This owner holds the next receive. The gate itself checks that
                        // the attempted continuation actually receives or stops the lane.
                        return ControlFlow::Continue(());
                    }
                    if let Some(route) = current.route {
                        if let Some(candidates) =
                            crate::driver_launch::running_start_parent_candidates(current)
                        {
                            if let nt_driver_start::AddDeviceStartPrerequisite::DriveExactStartParent {
                                ticket: selected, route,
                            } = nt_driver_start::select_exact_running_start_parent(route, &candidates)
                            {
                                ticket = selected;
                                step = match crate::driver_launch::run_one_exact_running_start_parent_step(
                                    selected, route, current,
                                    || !parked_turn_snapshot().add_device_exclusive
                                        && !parked_turn_snapshot().queued_callback_exclusive,
                                ) {
                                    crate::driver_launch::ExactStartPrerequisiteProgress::Blocked => 1,
                                    crate::driver_launch::ExactStartPrerequisiteProgress::Retained => {
                                        exact_resumed = true;
                                        2
                                    }
                                    crate::driver_launch::ExactStartPrerequisiteProgress::Returned => {
                                        exact_resumed = true;
                                        3
                                    }
                                };
                            }
                        }
                    }
                }
                // A resumed exact parent can publish a younger owner. Recheck
                // that owner on the next pass. A pre-effect Blocked result must
                // still let the generic pass clear its possible File fence.
                let generic = if !exact_resumed && crate::driver_launch::pending_start_parent_retryable() {
                    crate::driver_launch::drive_kept_pumps()
                } else { 0 };
                trace_unreserved_running_start(2, ticket, step, generic as u64);
            }
            if let Some(turn) = add_device {
                let _ = drive_exact_running_start_parent(running, handler, turn);
            }
            if let Some(owner) = add_device {
                if matches!(root_add_device_disposition(handler, owner),
                    Some((nt_driver_start::ParkedAddDeviceDisposition::RetryParent, _))) {
                    redrive_flat_root_add_device_selected(handler, owner);
                }
            }
            ControlFlow::Continue(())
        },
    );
    if gate == ControlFlow::Continue(nt_user_host::component_pump::RunningLaneGate::Undriven) {
        if let Some(running) = runtime::hold_snapshot().running {
            crate::nested_restore_owner::trace_running_lane_owner(&running);
            root_maintenance_owner::trace_running_lane_owner(&running);
            if let Some(route) = running.route {
                if crate::driver_launch::trace_kept_start_owners_for_running_route(route) {
                    print_str(b"[kept-start-add-device] owner=");
                    if let Some(owner) = add_device_owner {
                        print_root_add_device_owner(handler, owner);
                    } else {
                        print_str(b"none");
                    }
                    print_str(b"\n");
                }
            }
            print_str(b"[running-lane-gate] undriven lane/gen/route=");
            print_u64(running.lane.index as u64);
            print_str(b"/");
            print_u64(running.lane.generation);
            print_str(b"/");
            print_u64(running.route.map_or(0, |route| route.badge()));
            print_str(b"\n");
            trace_running_lane_transitions();
        }
    }
    gate
}

/// #732: which lane-table operation last started a running lane and which last stopped
/// one, for a root that finds a lane running with nothing driving it.
#[cold]
#[inline(never)]
unsafe fn trace_running_lane_transitions() {
    let transitions = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).running_transitions();
    print_str(b"[running-lane-last-transition]");
    for (label, transition) in [
        (b" set=".as_slice(), transitions.last_set),
        (b" clear=".as_slice(), transitions.last_clear),
    ] {
        print_str(label);
        let Some(transition) = transition else {
            print_str(b"none");
            continue;
        };
        print_str(transition.op.name().as_bytes());
        print_str(b"/lane="); print_u64(u64::from(transition.lane.index));
        print_str(b"/"); print_u64(transition.lane.generation);
        print_str(b"/epoch="); print_u64(transition.dispatch_epoch.unwrap_or(0));
        print_str(b"/seq="); print_u64(transition.sequence);
    }
    print_str(b"\n");
}

/// The AddDevice turn as it is now. Its owner's turn lasts while that owner is parked in its
/// AddDevice wait: an exact owner that has left it ends its turn here, as maintenance ends it.
/// An owner that is gone keeps the turn for maintenance's exact exit.
unsafe fn current_add_device_turn(
    turns: &mut ParkedTurns,
    prerequisite: &mut Option<RootStartPrerequisite>,
    handler: &ExecNtHandler,
) -> Option<RootAddDeviceOwner> {
    let owner = turns.add_device()?;
    if !root_add_device_owner_exact_present(handler, owner)
        || root_add_device_still_parked(handler, owner)
    {
        return Some(owner);
    }
    match release_root_add_device_turn(turns, owner) {
        Ok(()) => {
            *prerequisite = None;
            None
        }
        Err(_) => Some(owner),
    }
}

/// Bounded root-gate receipt: queued callback refusal (stage 1), or exact START
/// and generic kept-pump outcomes after callback and CONNECT settlement (stage 2).
fn trace_unreserved_running_start(stage: u64, ticket: u64, step: u64, generic: u64) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    print_str(b"[running-start-gate] n/stage/ticket/step/generic=");
    for value in [n, stage, ticket, step, generic] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

/// The running lane may belong to an ordinary retained START even while a
/// different AddDevice batch owns the root turn. The physical candidate probe
/// selects one exact kept parent; the turn, reservation and physical owner are
/// rechecked before its own receive. No AddDevice child observation is minted.
unsafe fn drive_exact_running_start_parent(
    running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
    handler: &ExecNtHandler,
    owner: RootAddDeviceOwner,
) -> bool {
    let Some(route) = running.route else { return false; };
    let exact = || ParkedRootAddDevicePermit::retained(owner, handler).is_some();
    let Some(candidates) = crate::driver_launch::running_start_parent_candidates(running)
    else { return false; };
    let nt_driver_start::AddDeviceStartPrerequisite::DriveExactStartParent { ticket, route } =
        nt_driver_start::select_running_lane_start_parent(
            owner, owner, exact(), route, &candidates,
        ) else { return false; };
    crate::driver_launch::run_one_exact_running_start_parent_step(
        ticket, route, running, exact,
    ) != crate::driver_launch::ExactStartPrerequisiteProgress::Blocked
}

fn trace_running_lane_gate(
    running: &crate::spawn_hosts::shared_ingress::owner::runtime::RunningSnapshot,
    passes: u64,
    add_device: bool,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    print_str(b"[running-lane-gate] n=");
    print_u64(n);
    print_str(b" lane=");
    print_u64(running.lane.index as u64);
    print_str(b" pass=");
    print_u64(passes);
    print_str(b" add-device-turn=");
    print_u64(u64::from(add_device));
    print_str(b"\n");
}

/// Bounded observation only; the physical owner checks above remain authoritative.
fn trace_cross_lane_running_start_refusal(
    connect: ConnectPumpSettlement,
    witness_matches: bool,
    candidate_count: u64,
    selected_ticket: u64,
    step_code: u64,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    let connect_code = match connect {
        ConnectPumpSettlement::Settled => 0,
        ConnectPumpSettlement::AwaitingLocalChild => 1,
        ConnectPumpSettlement::RetryableRestore => 2,
        ConnectPumpSettlement::Retained => 3,
        ConnectPumpSettlement::Blocked => 4,
        ConnectPumpSettlement::Fault(_) => 6,
    };
    print_str(b"[cross-lane-start] n/connect/witness/candidates/ticket/step=");
    for value in [n, connect_code, u64::from(witness_matches), candidate_count,
        selected_ticket, step_code] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

/// Retry the root-owned restores (#333). Only a root-level boundary calls this: the service
/// loop before it admits work, and a root-level loop before it services or receives again.
/// Report new progress so a root waiter can retry its own retained pump before sleeping.
pub(crate) unsafe fn drain_root_restores() -> bool {
    let drain = crate::spawn_hosts::shared_ingress::owner::runtime::nested::drain_root_restore_queue();
    trace_root_restore_drain(drain);
    let finished = crate::driver_launch::drive_kept_pumps();
    drain.restored != 0 || finished != 0
}

/// Whether a root-level owner may block in the root progress loop here (#420): the live
/// runtime timer owner is registered, and this frame is neither inside a timer delivery nor a
/// component-resume pass, whose own turn must return before the root receives again.
pub(crate) unsafe fn root_wait_may_block() -> bool {
    SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) != 0
        && crate::DELAY_TIMER_HANDLER.load(Ordering::Relaxed) != 0
        && crate::DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire) == crate::DELAY_TIMER_IRQ_ACTIVE
        && !crate::TIMER_DELIVERY_GATE.is_active()
        && !component_resume::is_running()
}

/// Why a root progress pass could not run to its receive.
pub(crate) enum RootPassError {
    /// A retained-service, autonomous or receive transition returned an error; its owner
    /// keeps the entered state, and this waiter may not receive past it.
    Transport,
}

/// One pass of the root's own work for a root-level owner waiting on retained execution
/// (#420), the runtime counterpart of `bootstrap_receive::drive` and the loop in
/// `run_kernel_job`. Only call it where [`root_wait_may_block`] holds.
pub(crate) unsafe fn root_progress_pass() -> Result<(), RootPassError> {
    use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;
    if redrive_nested_hosted_file_work().1 { return Ok(()); }
    {
        let scope = crate::driver_launch::ComponentSchedulerScope::enter();
        drop(scope.service_irq_yield(0));
    }
    let restored_or_settled = drain_root_restores();
    crate::registry_mutation_work::redrive_provider();
    crate::mutable_hive_mutation_work::redrive_nested();
    if ingress::resume_acknowledged_retained_services().map_err(|_| RootPassError::Transport)? {
        return Ok(());
    }
    if !crate::writable_fs::volume_owner::owns_volume() {
        use crate::executive_ingress::AutonomousServiceProgress as Progress;
        match ingress::service_autonomous().map_err(|_| RootPassError::Transport)? {
            Progress::Progressed => return Ok(()),
            Progress::Idle => {}
            _ => return Err(RootPassError::Transport),
        }
    }
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    let _ = crate::native_driver_wall_transfer::redrive(&mut *handler);
    component_resume::run_outer(handler);
    let _ = kernel_provider_activation::redrive_ready_completions();
    // A settled service may have handed the parent back to this waiter's retained pump.
    // Give it a retry before entering a receive that has no outstanding wake.
    if restored_or_settled { return Ok(()); }
    match component_resume::prepare_receive(&mut *handler) {
        component_resume::ReceivePreparation::Ready => {}
        // No delivery is running above this frame, so this owner can drain the tick itself;
        // the next pass receives.
        component_resume::ReceivePreparation::PendingDelivery => {
            let _ = drain_nested_pump_timer_delivery();
            return Ok(());
        }
    }
    let arrival = ingress::receive(nt_component_suspension::IngressExecutionOwner::Idle, 1, true, false)
        .map_err(|_| RootPassError::Transport)?;
    if let ingress::Arrival::Notification(message) = arrival {
        crate::spawn_hosts::pump_handle_executive_event_badge(message.badge());
    }
    Ok(())
}

/// Bounded evidence for the root restore queue; silent while it is empty.
fn trace_root_restore_drain(drain: nt_component_suspension::RootRestoreDrain) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    if drain == nt_component_suspension::RootRestoreDrain::default() { return; }
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    print_str(b"[root-restore-drain] n=");
    print_u64(n);
    print_str(b" restored/refused/quarantined/busy=");
    print_u64(u64::from(drain.restored)); print_str(b"/");
    print_u64(u64::from(drain.refused)); print_str(b"/");
    print_u64(u64::from(drain.quarantined)); print_str(b"/");
    print_u64(u64::from(drain.busy));
    print_str(b"\n");
}

static QUEUED_ROOT_RECEIVE_ARM_TRACED: AtomicU64 = AtomicU64::new(0);

/// Bounded evidence for `executor::flow::wait_retained_settlement`.
fn trace_retained_settlement_wait(
    add_device_turn: bool, queued_turn: bool, can_park: bool, awaits: bool, epoch: u64,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() {
        return;
    }
    print_str(b"[retained-settlement-wait] n=");
    print_u64(n);
    print_str(b" add-device-turn=");
    print_u64(u64::from(add_device_turn));
    print_str(b" queued-turn=");
    print_u64(u64::from(queued_turn));
    print_str(b" can-park/awaits/epoch=");
    for value in [u64::from(can_park), u64::from(awaits), epoch] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// The queued callback may be retained below a different AddDevice root turn. Record that
/// turn's reservation, not only the published boolean, so a later parked receive can be
/// attributed to the exact live owner.
fn trace_retained_add_device_owner(
    handler: &ExecNtHandler, owner: Option<RootAddDeviceOwner>,
) {
    let Some(owner) = owner else { return; };
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    let (kind, reservation) = match owner {
        RootAddDeviceOwner::DriverStart(reservation) => (1, reservation),
        RootAddDeviceOwner::PnpRebalance(reservation) => (2, reservation),
    };
    print_str(b"[retained-add-device-owner] n/kind/slot/gen/exact/parked/queued-unsettled=");
    for word in [n, kind, reservation.slot() as u64,
        reservation.diagnostic_generation(),
        u64::from(root_add_device_owner_exact_present(handler, owner)),
        u64::from(root_add_device_still_parked(handler, owner)),
        u64::from(unsafe { crate::driver_launch::unsettled_queued_callback() })] {
        print_u64(word); print_str(b"/");
    }
    print_str(b" owner=");
    print_root_add_device_owner(handler, owner);
    print_str(b"\n");
}

unsafe fn service_parked_queued_callback_notification(
    badge: u64,
) -> Result<(), nt_status::NtStatus> {
    let _ = driver_launch::latch_hosted_irq_badge(badge);
    let _ = driver_launch::drain_pending_hosted_irqs();
    if badge_has_delay_timer(badge) {
        ack_parked_queued_callback_timer(badge)?;
    }
    Ok(())
}

/// Only the File-owned receipt can consume this notification. There is no
/// callback credit, provider redrive or ordinary timer fanout here.
unsafe fn service_parked_file_entry_notification(
    current: &mut ParkedTurns, badge: u64, rescan: bool,
) -> Result<Option<bool>, nt_status::NtStatus> {
    current.consume_file_entry_receive_event(badge, rescan)
}

unsafe fn ack_parked_file_entry_notification(badge: u64) -> Result<(), nt_status::NtStatus> {
    let _ = driver_launch::latch_hosted_irq_badge(badge);
    let _ = driver_launch::drain_pending_hosted_irqs();
    if badge_has_delay_timer(badge) {
        let _delivery = TIMER_DELIVERY_GATE.try_enter().ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
        LAST_REARM_AUTHORITY.invalidate();
        TIMER_TICKS_SEEN.fetch_add(1, Ordering::Relaxed);
        delay_timer_ack_irq()?;
    }
    Ok(())
}

unsafe fn service_parked_add_device_notification(
    badge: u64,
) -> Result<(), nt_status::NtStatus> {
    let _ = driver_launch::latch_hosted_irq_badge(badge);
    let _ = driver_launch::drain_pending_hosted_irqs();
    if badge_has_delay_timer(badge) {
        ack_parked_add_device_retry_timer()?;
    }
    Ok(())
}

/// The innermost settlement owner that still holds a physical parent and its Reply (#382 S2):
/// a queued callback, then a Hook or generic File pump, then a port CONNECT pump. Each is the
/// child of the next, so the first one found is the owner the root's progress waits on.
pub(crate) unsafe fn held_settlement_owner() -> Option<nt_driver_start::ParkedTurn> {
    use nt_driver_start::ParkedTurn as Owner;
    if crate::driver_launch::unsettled_queued_callback() {
        Some(Owner::QueuedCallback)
    } else if crate::driver_launch::generic_file_pump_unsettled()
        || crate::driver_launch::hook_source_unsettled()
    {
        Some(Owner::FilePump)
    } else if crate::driver_launch::unsettled_suspended_connect_pump() {
        Some(Owner::ConnectPump)
    } else {
        None
    }
}

/// Proof that a held settlement owner of one kind still holds the root (#382 S2). It is checked
/// again at the deferral, so a Call returns to its row only while that owner is held.
pub(crate) struct ParkedRootHeldOwnerPermit(nt_driver_start::ParkedTurn);

impl ParkedRootHeldOwnerPermit {
    pub(crate) unsafe fn retained() -> Option<Self> {
        held_settlement_owner().map(Self)
    }

    pub(crate) fn owner(&self) -> nt_driver_start::ParkedTurn {
        self.0
    }

    pub(crate) unsafe fn is_exact(&self) -> bool {
        held_settlement_owner() == Some(self.0)
    }
}

/// Proof that the newest physical queue callback still needs a local child or a certified
/// no-effects restore retry. The selector includes queue generation and physical Reply identity;
/// it is reselected at every park because the Reply can be refreshed within one generation.
pub(crate) struct ParkedRootQueuedCallbackPermit(
    pub(crate) crate::driver_launch::QueuedCallbackSelector,
    pub(crate) crate::driver_launch::QueuedCallbackRootAction,
);

impl ParkedRootQueuedCallbackPermit {
    /// The independently authenticated Receive child can wait below the newest parked
    /// callback. Only the same claim can refresh its physical witness across a resume.
    unsafe fn permits_receive_child(held: QueuedCallbackSelector) -> bool {
        Self::retained().is_some_and(|permit| {
            (permit.0 == held || permit.0.refreshes(held)) && permit.is_exact()
        })
    }

    unsafe fn retained() -> Option<Self> {
        use crate::driver_launch::QueuedCallbackRootAction as Action;
        let action = crate::driver_launch::queued_callback_root_action()?;
        let selector = match action {
            Action::NeedsChild(selector) | Action::ResumeRecordedStep(selector)
            | Action::RetryRestore(selector) | Action::ServiceOwnedWait(selector) => selector,
        };
        crate::driver_launch::queued_callback_file_floor(selector)?;
        Some(Self(selector, action))
    }

    pub(crate) unsafe fn is_exact(&self) -> bool {
        use crate::driver_launch::QueuedCallbackRootAction as Action;
        matches!(crate::driver_launch::queued_callback_root_action(),
            Some(Action::NeedsChild(selector) | Action::ResumeRecordedStep(selector)
                | Action::RetryRestore(selector) | Action::ServiceOwnedWait(selector))
                if selector == self.0)
            && crate::driver_launch::queued_callback_file_floor(self.0).is_some()
    }
}

fn ready_flat_root_add_device(
    handler: &ExecNtHandler,
) -> nt_driver_start::AddDeviceSelection<RootAddDeviceOwner> {
    use nt_driver_start::AddDeviceReadiness;
    let starts = &handler.pending_driver_starts;
    let driver_starts = starts.occupied_slots().filter_map(|slot| starts.get(slot)).map(|pending| {
        // A Ready boot batch can still be ordered behind an earlier enumerator. The
        // selected root pass must not repeatedly choose that row ahead of an eligible
        // sibling or rebalance restart. General redrive handles an uncertain predecessor.
        let behind_predecessor = pending.bootstrap_predecessors.iter().any(|predecessor| {
            starts.get_exact(*predecessor).is_some_and(|older| {
                matches!(&older.owner, PendingDriverStartOwner::Boot { .. })
            })
        });
        let readiness = if behind_predecessor {
            AddDeviceReadiness::NotReady
        } else {
            pending.batch.flat_root_add_device_readiness()
        };
        (RootAddDeviceOwner::DriverStart(pending.reservation), readiness)
    });
    let operations = &handler.pending_pnp_operations;
    let rebalances = operations.occupied_slots().filter_map(|slot| operations.get(slot))
        .filter_map(|pending| match &pending.operation {
            OwnedPendingPnpOperation::Rebalance(batch) => Some((
                RootAddDeviceOwner::PnpRebalance(pending.reservation),
                batch.flat_root_add_device_readiness(),
            )),
            OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } => None,
        });
    nt_driver_start::select_add_device_row(driver_starts.chain(rebalances))
}

/// Bounded native evidence for a flat root selection that passed over, or stopped at, a row
/// whose bus PDO has not been reported. `selected=none` means no row could enter AddDevice.
fn trace_flat_root_add_device_selection(
    handler: &ExecNtHandler,
    selection: nt_driver_start::AddDeviceSelection<RootAddDeviceOwner>,
) {
    let (selected, awaiting) = match selection {
        nt_driver_start::AddDeviceSelection::Selected { owner, passed_over: Some(awaiting) } =>
            (Some(owner), awaiting),
        nt_driver_start::AddDeviceSelection::AwaitingBusRelations(awaiting) => (None, awaiting),
        _ => return,
    };
    print_str(b"[pnp-add-device-select] selected=");
    match selected {
        Some(owner) => print_root_add_device_owner(handler, owner),
        None => print_str(b"none"),
    }
    print_str(b" awaiting-bus-pdo=");
    print_u64(awaiting.rows as u64);
    print_str(b" first=");
    print_root_add_device_owner(handler, awaiting.first);
    print_str(b"\n");
}

fn print_root_add_device_owner(handler: &ExecNtHandler, owner: RootAddDeviceOwner) {
    let (kind, slot, identity) = match owner {
        RootAddDeviceOwner::DriverStart(reservation) => (
            b"start".as_slice(),
            reservation.slot(),
            handler.pending_driver_starts.get_exact(reservation)
                .map(|pending| pending.batch.next_devnode_identity()),
        ),
        RootAddDeviceOwner::PnpRebalance(reservation) => (
            b"rebalance".as_slice(),
            reservation.slot(),
            handler.pending_pnp_operations.get_exact(reservation)
                .and_then(|pending| match &pending.operation {
                    OwnedPendingPnpOperation::Rebalance(batch) =>
                        Some(batch.next_devnode_identity()),
                    OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } => None,
                }),
        ),
    };
    print_str(kind);
    print_str(b" slot=");
    print_u64(slot as u64);
    if let Some((service, devnode)) = identity {
        print_str(b" service=");
        print_str(service.as_bytes());
        print_str(b" devnode=");
        print_str(devnode.unwrap_or("none").as_bytes());
    }
}

fn root_add_device_still_parked(handler: &ExecNtHandler, owner: RootAddDeviceOwner) -> bool {
    match owner {
        RootAddDeviceOwner::DriverStart(reservation) => handler.pending_driver_starts
            .get_exact(reservation).is_some_and(|pending|
                pending.batch.wait_stage() == hosted_pnp_start::HostedPnpWaitStage::AddDevice),
        RootAddDeviceOwner::PnpRebalance(reservation) => handler.pending_pnp_operations
            .get_exact(reservation).is_some_and(|pending| match &pending.operation {
                OwnedPendingPnpOperation::Rebalance(batch) => batch.add_device_wait_stage(),
                OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } => false,
            }),
    }
}

fn root_add_device_owner_exact_present(
    handler: &ExecNtHandler,
    owner: RootAddDeviceOwner,
) -> bool {
    match owner {
        RootAddDeviceOwner::DriverStart(reservation) =>
            handler.pending_driver_starts.get_exact(reservation).is_some(),
        RootAddDeviceOwner::PnpRebalance(reservation) =>
            handler.pending_pnp_operations.get_exact(reservation).is_some(),
    }
}

fn root_add_device_disposition(handler: &ExecNtHandler, owner: RootAddDeviceOwner)
    -> Option<(nt_driver_start::ParkedAddDeviceDisposition, u64)>
{
    match owner {
        RootAddDeviceOwner::DriverStart(reservation) => handler.pending_driver_starts
            .get_exact(reservation).and_then(|pending|
                pending.batch.root_add_device_observation()),
        RootAddDeviceOwner::PnpRebalance(reservation) => handler.pending_pnp_operations
            .get_exact(reservation).and_then(|pending| match &pending.operation {
                OwnedPendingPnpOperation::Rebalance(batch) => batch.root_add_device_observation(),
                OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } => None,
            }),
    }
}

fn root_add_device_needs_child_step(
    handler: &ExecNtHandler, owner: RootAddDeviceOwner,
) -> bool {
    match owner {
        RootAddDeviceOwner::DriverStart(reservation) => handler.pending_driver_starts
            .get_exact(reservation).is_some_and(|pending|
                pending.batch.needs_add_device_child_step()),
        RootAddDeviceOwner::PnpRebalance(reservation) => handler.pending_pnp_operations
            .get_exact(reservation).is_some_and(|pending| match &pending.operation {
                OwnedPendingPnpOperation::Rebalance(batch) =>
                    batch.needs_add_device_child_step(),
                OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } => false,
            }),
    }
}

/// The parked parent's AddDevice is uncertain: fail its devnode as NT does (ReactOS
/// `PiCallDriverAddDevice`: `CM_PROB_FAILED_ADD`) and publish its batch's failure (#420). The
/// parent, its Reply, banks and its driver's rows stay fenced in the batch row. Returns whether
/// the devnode failed; if not, the turn still owns an AddDevice it can continue.
unsafe fn fail_uncertain_root_add_device(
    handler: &mut ExecNtHandler, owner: RootAddDeviceOwner,
) -> bool {
    let instance = match owner {
        RootAddDeviceOwner::DriverStart(reservation) => handler.pending_driver_starts
            .get_mut(reservation.slot()).filter(|pending| pending.reservation == reservation)
            .and_then(|pending| pending.batch.fail_uncertain_add_device().map(alloc::string::String::from)),
        RootAddDeviceOwner::PnpRebalance(reservation) => handler.pending_pnp_operations
            .get_mut(reservation.slot()).filter(|pending| pending.reservation == reservation)
            .and_then(|pending| match &mut pending.operation {
                OwnedPendingPnpOperation::Rebalance(batch) =>
                    batch.fail_uncertain_add_device().map(alloc::string::String::from),
                OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } => None,
            }),
    };
    let Some(instance) = instance else { return false };
    let failure = nt_driver_start::UNCERTAIN_ADD_DEVICE;
    let recorded = handler.pnp_store_runtime_status(
        &instance, failure.devnode_status, failure.problem);
    print_str(b"[pnp-add-device-failed] devnode=");
    print_str(instance.as_bytes());
    print_str(b" status=0x");
    print_hex(failure.status);
    print_str(b" problem=0x");
    print_hex(failure.problem);
    print_str(b" recorded=0x");
    print_hex(recorded);
    print_str(b"\n");
    redrive_flat_root_add_device_selected(handler, owner);
    true
}

unsafe fn redrive_flat_root_add_device_selected(
    handler: &mut ExecNtHandler, owner: RootAddDeviceOwner,
) -> u64 {
    match owner {
        RootAddDeviceOwner::DriverStart(reservation) =>
            pending_driver_start_redrive_flat_root_selected(handler, reservation),
        RootAddDeviceOwner::PnpRebalance(reservation) =>
            pending_pnp_operation_redrive_flat_root_selected(handler, reservation),
    }
}

/// The root's pass over the selected parked AddDevice.
struct ParkedAddDeviceStep {
    owner: RootAddDeviceOwner,
    ran_child: bool,
    /// A certain, no-effect File refusal can certify one distinct START parent on
    /// that exact route. The AddDevice batch still owns its turn and receives no step.
    /// A kept refusal is offered again on every drive while its lane epoch holds (#758).
    refused_prerequisite: Option<hosted_pnp_start::RetainedAddDeviceRefusal>,
}

/// What one child step of a parked AddDevice did, judged by the admission it got.
enum AddDeviceChildRun {
    /// Deposit this receipt in the batch.
    Deposit(NestedChildStep),
    /// No lane admitted the child, so nothing entered (#427). The parent stays parked
    /// unchanged, with no receipt to deposit, until a lane goes idle.
    Refused {
        step: NestedChildStep,
        witness: Option<nt_driver_start::RefusedFileChild>,
    },
}

/// Bounded native evidence for a parked AddDevice's child waiting on a lane (#420).
fn trace_add_device_child_wait(stage: &[u8], epoch: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    print_str(b"[add-device-child-wait] stage=");
    print_str(stage);
    print_str(b" epoch=");
    print_u64(epoch);
    print_str(b"\n");
}

/// Bounded receipt at the exact root failure decision. Codes: 0 missing exact owner,
/// 1 child, 2 retry, 3 physical own-wake, 4 CONNECT wait, 5 uncertain, 6 quarantined CONNECT,
/// 7 owed scheduler service. The census
/// includes the exact Ready cursor and owner kind. Badge/consumed and CONNECT origin
/// correlate the decision with physical root events and child progress probes.
fn trace_add_device_failure_decision(
    handler: &ExecNtHandler, owner: RootAddDeviceOwner,
    observation: Option<(nt_driver_start::ParkedAddDeviceDisposition, u64)>,
    badge: u64, event_consumed: bool, connect_origin: u64,
) {
    use nt_driver_start::ParkedAddDeviceDisposition as Disposition;
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    let (code, bits) = match observation {
        None => (0, 0),
        Some((Disposition::RunChild, bits)) => (1, bits),
        Some((Disposition::RetryParent, bits)) => (2, bits),
        Some((Disposition::AwaitOwnWake, bits)) => (3, bits),
        Some((Disposition::AwaitConnect, bits)) => (4, bits),
        Some((Disposition::Uncertain, bits)) => (5, bits),
        Some((Disposition::AwaitQuarantinedConnect, bits)) => (6, bits),
        Some((Disposition::AwaitRootSchedulerService, bits)) => (7, bits),
    };
    print_str(b"[add-device-decision] owner=");
    print_root_add_device_owner(handler, owner);
    let generation = match owner {
        RootAddDeviceOwner::DriverStart(reservation)
        | RootAddDeviceOwner::PnpRebalance(reservation) => reservation.diagnostic_generation(),
    };
    print_str(b" gen="); print_u64(generation);
    print_str(b" n/code/bits/badge/consumed/connect=");
    print_u64(n); print_str(b"/"); print_u64(code);
    print_str(b"/"); print_u64(bits);
    print_str(b"/"); print_u64(badge);
    print_str(b"/"); print_u64(u64::from(event_consumed));
    print_str(b"/"); print_u64(connect_origin);
    print_str(b"\n");
}

/// Bounded read-only evidence for the post-discard START prerequisite decision (#589).
/// Stages: 1 File refusal; 2 exact AddDevice permit and candidate census; 3 selection;
/// 4 exact START transfer. Values are stage-specific and never grant authority.
fn trace_add_device_prerequisite(stage: u64, epoch: u64, values: [u64; 6]) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    print_str(b"[add-device-prerequisite] n/stage/epoch/a/b/c/d/e/f=");
    print_u64(n);
    print_str(b"/"); print_u64(stage);
    print_str(b"/"); print_u64(epoch);
    for value in values {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

unsafe fn run_add_device_child(epoch: u64) -> AddDeviceChildRun {
    let before = crate::driver_launch::hosted_admission_counts();
    let before_discard = crate::driver_launch::discarded_no_entry_sequence();
    let step = drive_one_nested_file_child_step();
    let after = crate::driver_launch::hosted_admission_counts();
    // A Waiting pass reports NoReady (#427); only its refusal tells it from "nothing ready".
    if !step.ran_child() && after.refusals != before.refusals {
        trace_add_device_child_wait(b"refused", epoch);
        let witness = (before.refusals.checked_add(1) == Some(after.refusals))
            .then(|| crate::driver_launch::one_discarded_no_entry_since(before_discard, epoch))
            .flatten();
        trace_add_device_prerequisite(1, epoch, [
            before.refusals, after.refusals, before_discard,
            crate::driver_launch::discarded_no_entry_sequence(),
            u64::from(witness.is_some()),
            witness.map_or(0, |witness| match witness {
                nt_driver_start::RefusedFileChild::NoEntry { irp_id, .. } => irp_id,
                nt_driver_start::RefusedFileChild::Indeterminate => 0,
            }),
        ]);
        return AddDeviceChildRun::Refused {
            step,
            witness,
        };
    }
    AddDeviceChildRun::Deposit(step)
}

/// A completed no-entry child pass belongs to the root, not to the AddDevice
/// batch that happened to request it. If its exact refused route is held by a
/// ready START, hand that single no-effect certificate to the START while the
/// AddDevice turn, batch, and Reply remain parked (#589).
///
/// The selection reads the START candidates as they are now. With none selectable the
/// refusal is handed back for its batch to keep, so a START that becomes retryable or
/// child-ready later in the same lane epoch is found on a later drive (#758).
unsafe fn resume_add_device_start_prerequisite(
    turn: RootAddDeviceOwner,
    handler: *const ExecNtHandler,
    owner: RootAddDeviceOwner,
    refusal: hosted_pnp_start::RetainedAddDeviceRefusal,
    retained: &mut Option<RootStartPrerequisite>,
) -> Result<bool, hosted_pnp_start::RetainedAddDeviceRefusal> {
    // One parked AddDevice turn retains at most one START chain. A fresh refusal
    // cannot replace an unfinished chain or borrow its no-effect observation.
    if retained.is_some() { return Err(refusal); }
    let (route, epoch) = (refusal.route(), crate::driver_launch::hosted_admission_epoch());
    let exact = || ParkedRootAddDevicePermit::retained(turn, unsafe { &*handler }).is_some();
    let starts = crate::driver_launch::matching_start_prerequisite_candidates(route, epoch);
    let exact_parked = exact();
    trace_add_device_prerequisite(2, epoch, [
        route.badge(), u64::from(exact_parked), starts[0].ticket,
        u64::from(starts[0].child_ready), starts[1].ticket,
        u64::from(starts[1].child_ready),
    ]);
    let offer = refusal.offer(turn, owner, exact_parked, epoch, &starts);
    trace_add_device_prerequisite(3, epoch, [
        u64::from(matches!(offer, nt_driver_start::RefusalOffer::Selected(_))),
        u64::from(offer == nt_driver_start::RefusalOffer::Retain), 0, 0, 0, 0,
    ]);
    let selected = match offer {
        nt_driver_start::RefusalOffer::Selected(selected) => selected,
        nt_driver_start::RefusalOffer::Retain => return Err(refusal),
        // The lane epoch moved: the refused child reruns, so this observation is spent.
        nt_driver_start::RefusalOffer::Stale => { drop(refusal); return Ok(false) }
    };
    let (step, witness) = refusal.into_parts();
    let (ticket, progress) = match selected {
        nt_driver_start::AddDeviceStartPrerequisite::DriveExactStart { ticket, route } => {
            let progress = crate::driver_launch::resume_refused_start_prerequisite(
                ticket, route, epoch, step, exact,
            );
            (ticket, progress)
        }
        nt_driver_start::AddDeviceStartPrerequisite::DriveExactStartParent { ticket, route } => {
            // The refused AddDevice child had no provider entry. It supplies no
            // observation to a START parent that is ready on its own service Call.
            drop(step);
            let progress = crate::driver_launch::run_one_exact_start_prerequisite_parent_step(
                ticket, route, exact,
            );
            (ticket, progress)
        }
        nt_driver_start::AddDeviceStartPrerequisite::AwaitLaneIdle =>
            unreachable!("a selected refusal offer names one exact START"),
    };
    if progress == crate::driver_launch::ExactStartPrerequisiteProgress::Retained {
        *retained = RootStartPrerequisite::after_progress(
            turn, owner, exact(), epoch, witness, selected,
        );
    }
    // A real return is already held for the START caller's exact ticket. No
    // retained chain remains to prevent a later refusal selecting another route.
    let resumed = progress != crate::driver_launch::ExactStartPrerequisiteProgress::Blocked;
    trace_add_device_prerequisite(4, epoch, [ticket, u64::from(resumed), 0, 0, 0, 0]);
    Ok(resumed)
}

/// Return an unspent refusal to its exact parked AddDevice batch (#758). A batch that no
/// longer waits on that refusal's lane epoch hands it back; its child reruns instead.
unsafe fn retain_root_add_device_refusal(
    handler: *mut ExecNtHandler,
    owner: RootAddDeviceOwner,
    refusal: hosted_pnp_start::RetainedAddDeviceRefusal,
) {
    let kept = match owner {
        RootAddDeviceOwner::DriverStart(reservation) => match (*handler).pending_driver_starts
            .get_mut(reservation.slot()).filter(|pending| pending.reservation == reservation)
        {
            Some(pending) => pending.batch.retain_add_device_refusal(refusal),
            None => Err(refusal),
        },
        RootAddDeviceOwner::PnpRebalance(reservation) => match (*handler).pending_pnp_operations
            .get_mut(reservation.slot()).filter(|pending| pending.reservation == reservation)
            .map(|pending| &mut pending.operation)
        {
            Some(OwnedPendingPnpOperation::Rebalance(batch)) =>
                batch.retain_add_device_refusal(refusal),
            _ => Err(refusal),
        },
    };
    // Not kept: the lane epoch moved or the batch left its AddDevice wait, so the
    // observation certifies nothing further.
    drop(kept);
}

/// Only a certain no-entry refusal certifies a START prerequisite; any other refused pass
/// entered nothing and leaves no observation to keep.
fn retained_refusal(
    step: NestedChildStep,
    witness: Option<nt_driver_start::RefusedFileChild>,
) -> Option<hosted_pnp_start::RetainedAddDeviceRefusal> {
    witness.and_then(|witness| nt_driver_start::RetainedRefusal::new(step, witness).ok())
}

/// Run at most one certified nested File step for an exact retained AddDevice batch. Its
/// Ready cursor cannot retire during this step: redrive waits until the receipt is deposited.
/// A child refused admission reruns only once the lane-idle epoch moves (#420).
unsafe fn run_one_pending_add_device_child_step(
    handler: *mut ExecNtHandler,
) -> Option<ParkedAddDeviceStep> {
    use nt_driver_start::AddDeviceChildAction;
    let epoch = crate::driver_launch::hosted_admission_epoch();
    let selected = {
        let table = &(*handler).pending_driver_starts;
        table.occupied_slots().find_map(|slot| {
            let pending = table.get(slot)?;
            (pending.batch.wait_stage() == hosted_pnp_start::HostedPnpWaitStage::AddDevice)
                .then_some((slot, pending.reservation,
                    pending.batch.needs_add_device_child_step(),
                    pending.batch.add_device_child_action(epoch)))
        })
    };
    if let Some((slot, reservation, needs_child, action)) = selected {
        let owner = RootAddDeviceOwner::DriverStart(reservation);
        if !needs_child {
            return Some(ParkedAddDeviceStep { owner, ran_child: false, refused_prerequisite: None });
        }
        if action == AddDeviceChildAction::AwaitLaneIdle {
            // Offer the kept refusal again: a START may have become selectable (#758).
            let refused_prerequisite = (*handler).pending_driver_starts.get_mut(slot)
                .filter(|pending| pending.reservation == reservation)
                .and_then(|pending| pending.batch.take_add_device_refusal());
            return Some(ParkedAddDeviceStep { owner, ran_child: false, refused_prerequisite });
        }
        let run = run_add_device_child(epoch);
        let pending = (*handler).pending_driver_starts.get_mut(slot)
            .filter(|pending| pending.reservation == reservation)
            .expect("selected AddDevice batch cannot retire before its child receipt is deposited");
        let step = match run {
            AddDeviceChildRun::Deposit(step) => step,
            AddDeviceChildRun::Refused { step, witness } => {
                pending.batch.observe_add_device_child_refused(epoch);
                return Some(ParkedAddDeviceStep { owner, ran_child: false,
                    refused_prerequisite: retained_refusal(step, witness) });
            }
        };
        let ran_child = step.ran_child();
        // A quarantined receipt stays in the batch, whose parent the turn then fails (#420).
        return match pending.batch.record_add_device_child_step(step) {
            Ok(_) => Some(ParkedAddDeviceStep { owner, ran_child,
                refused_prerequisite: None }),
            Err(_) => unreachable!("exact AddDevice batch refused its selected child receipt"),
        };
    }
    let selected = {
        let table = &(*handler).pending_pnp_operations;
        table.occupied_slots().find_map(|slot| {
            let pending = table.get(slot)?;
            let OwnedPendingPnpOperation::Rebalance(batch) = &pending.operation else {
                return None;
            };
            batch.add_device_wait_stage().then_some((slot, pending.reservation,
                batch.needs_add_device_child_step(), batch.add_device_child_action(epoch)))
        })
    };
    let (slot, reservation, needs_child, action) = selected?;
    let owner = RootAddDeviceOwner::PnpRebalance(reservation);
    if !needs_child {
        return Some(ParkedAddDeviceStep { owner, ran_child: false, refused_prerequisite: None });
    }
    if action == AddDeviceChildAction::AwaitLaneIdle {
        // Offer the kept refusal again: a START may have become selectable (#758).
        let refused_prerequisite = (*handler).pending_pnp_operations.get_mut(slot)
            .filter(|pending| pending.reservation == reservation)
            .and_then(|pending| match &mut pending.operation {
                OwnedPendingPnpOperation::Rebalance(batch) => batch.take_add_device_refusal(),
                OwnedPendingPnpOperation::Removal(_) | OwnedPendingPnpOperation::RawStart(_)
                | OwnedPendingPnpOperation::RawStartNoProvider
                | OwnedPendingPnpOperation::RawStartUnroutable { .. } =>
                    None,
            });
        return Some(ParkedAddDeviceStep { owner, ran_child: false, refused_prerequisite });
    }
    let run = run_add_device_child(epoch);
    let pending = (*handler).pending_pnp_operations.get_mut(slot)
        .filter(|pending| pending.reservation == reservation)
        .expect("selected rebalance AddDevice cannot retire before its child receipt is deposited");
    let OwnedPendingPnpOperation::Rebalance(batch) = &mut pending.operation else {
        unreachable!("exact rebalance AddDevice changed operation kind");
    };
    let step = match run {
        AddDeviceChildRun::Deposit(step) => step,
        AddDeviceChildRun::Refused { step, witness } => {
            batch.observe_add_device_child_refused(epoch);
            return Some(ParkedAddDeviceStep { owner, ran_child: false,
                refused_prerequisite: retained_refusal(step, witness) });
        }
    };
    let ran_child = step.ran_child();
    match batch.record_add_device_child_step(step) {
        Ok(_) => Some(ParkedAddDeviceStep { owner, ran_child,
            refused_prerequisite: None }),
        Err(_) => unreachable!("exact rebalance AddDevice refused its selected child receipt"),
    }
}

/// Settle every inner CONNECT owner before an AddDevice parent or unrelated provider resumes.
/// Each selected child has one sealed observation. An empty local pass is retryable only after
/// the exact selector and its observation are deposited back in the CONNECT owner.
enum ConnectPumpSettlement {
    Settled,
    AwaitingLocalChild,
    /// A retryable physical restore or scheduler yield still owns its original Reply.
    RetryableRestore,
    Retained,
    Blocked,
    /// A root bookkeeping invariant broke (#382 S3a): the loop stops under its own name.
    Fault(crate::driver_launch::SettlementFault),
}

/// Capped root checkpoint around CONNECT, queue, and Hook settlement. This reads only
/// owner readiness; no provider or shared-ring operation is issued by the probe.
/// Stages: 0 CONNECT redrive entry, 1 CONNECT redrive returned,
/// 2 CONNECT settled, 3 queue settled,
/// 4 Hook redrive entry, 5 Hook redrive returned. Settlement: 0 none,
/// 1 settled, 2 awaiting child, 3 retained, 4 blocked, 5 retryable restore, 6 fault.
unsafe fn trace_connect_root_checkpoint(
    stage: u64, settlement: Option<&ConnectPumpSettlement>,
) {
    static ARMED: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    static COUNT: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    if !ARMED.load(core::sync::atomic::Ordering::Relaxed) {
        let connect_owner = crate::driver_launch::hosted_connect_pending_reply_published();
        if !connect_owner { return; }
        ARMED.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= 128 { return; }
    let settlement = match settlement {
        None => 0,
        Some(ConnectPumpSettlement::Settled) => 1,
        Some(ConnectPumpSettlement::AwaitingLocalChild) => 2,
        Some(ConnectPumpSettlement::RetryableRestore) => 5,
        Some(ConnectPumpSettlement::Retained) => 3,
        Some(ConnectPumpSettlement::Blocked) => 4,
        Some(ConnectPumpSettlement::Fault(_)) => 6,
    };
    print_str(b"[connect-root-checkpoint] stage/settlement/hook-ready/queue-held/file-held=");
    print_u64(stage); print_str(b"/");
    print_u64(settlement); print_str(b"/");
    print_u64(u64::from(crate::driver_launch::nested_hosted_hook_forward_ready()));
    print_str(b"/");
    print_u64(u64::from(crate::driver_launch::unsettled_queued_callback()));
    print_str(b"/");
    print_u64(u64::from(crate::driver_launch::generic_file_pump_unsettled()));
    print_str(b"\n");
}

// Stages: 1 recorded pump result (0 no work, 1 returned, 2 yielded,
// 3 retained, 4 blocked), 2 settlement (1 settled, 2 awaiting, 3 retained,
// 4 blocked, 5 retryable restore, 6 fault), 3 AddDevice still-parked/awaiting-child/ran-child bits,
// 4 parked receive prepared, 5 native AddDevice continuation bits, 6 CONNECT
// origin bits. Phase comes from the live CONNECT owner.
unsafe fn trace_connect_add_device_boundary(stage: u64, detail: u64) {
    static COUNT: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    if !crate::driver_launch::hosted_connect_pending_reply_published() { return; }
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 32 { return; }
    print_str(b"[connect-add-device] stage/detail/phase/unsettled=");
    print_u64(stage); print_str(b"/"); print_u64(detail); print_str(b"/");
    print_u64(crate::driver_launch::hosted_connect_root_probe_phase()); print_str(b"/");
    print_u64(u64::from(crate::driver_launch::unsettled_suspended_connect_pump()));
    print_str(b"\n");
}

unsafe fn trace_connect_pump_progress(progress: &crate::driver_launch::PortConnectPumpProgress) {
    use crate::driver_launch::PortConnectPumpProgress as Progress;
    let code = match progress {
        Progress::NoWork => 0, Progress::Returned => 1, Progress::Yielded => 2,
        Progress::Retained => 3, Progress::Blocked => 4,
        Progress::DeferredRunning(_) => 5,
        Progress::Fault(_) => 6, Progress::Quarantined => 7,
    };
    trace_connect_add_device_boundary(1, code);
}

unsafe fn settle_suspended_connect_pumps() -> ConnectPumpSettlement {
    settle_suspended_connect_pumps_with_defer().0
}

/// The ordinary settlement keeps its existing broad Retained result. Only the
/// running-lane gate receives the separate, exact no-new-receive defer witness.
unsafe fn settle_suspended_connect_pumps_with_defer() -> (
    ConnectPumpSettlement,
    Option<crate::driver_launch::DeferredRunningLane>,
) {
    let mut deferred_running = None;
    let result = settle_suspended_connect_pumps_inner(&mut deferred_running);
    let code = match &result {
        ConnectPumpSettlement::Settled => 1,
        ConnectPumpSettlement::AwaitingLocalChild => 2,
        ConnectPumpSettlement::RetryableRestore => 5,
        ConnectPumpSettlement::Retained => 3,
        ConnectPumpSettlement::Blocked => 4,
        ConnectPumpSettlement::Fault(_) => 6,
    };
    trace_connect_add_device_boundary(2, code);
    (result, deferred_running)
}

/// Run one recorded CONNECT pump step as a root turn on a driver-turn pool member, which
/// parks at each of its provider's receives for root to perform (#382 step 2c). The step never
/// runs on root's own stack: with no pool, or a turn refused before its request, it is a named
/// stop and the pump stays recorded with every Reply it holds.
unsafe fn redrive_recorded_connect_pump_turn(
    selector: crate::driver_launch::PortConnectPumpSelector,
) -> crate::driver_launch::PortConnectPumpProgress {
    use crate::driver_launch::PortConnectPumpProgress as Progress;
    #[cfg(feature = "executor-processor-number-route")]
    {
        let owner = NATIVE_WORKER_PROBE_OWNER.load(Ordering::Acquire);
        let (stage, status): (&[u8], u64) = if owner.is_null() {
            (b"no-pool", 0)
        } else {
            match unsafe { (&mut *owner).run_connect_pump_turn(selector) } {
                Ok(progress) => return progress,
                Err(error) => (error.stage, error.status),
            }
        };
        static REFUSALS: AtomicU64 = AtomicU64::new(0);
        if REFUSALS.fetch_add(1, Ordering::Relaxed) < 16 {
            crate::print_str(b"[executor-turn] connect-refused stage=");
            crate::print_str(stage);
            crate::print_str(b" status=");
            crate::print_hex_u64(status);
            crate::print_str(b"\n");
        }
        Progress::Blocked
    }
    #[cfg(not(feature = "executor-processor-number-route"))]
    {
        let _ = Progress::Blocked;
        crate::driver_launch::redrive_recorded_connect_pump(selector)
    }
}

/// Result of handing a provider step to a driver-turn member.
pub(crate) enum ProviderPumpStepTurn {
    Ran(crate::driver_launch::ProviderPumpStepResult),
    /// No admissible pool member: the step never ran. A member's release is its wake.
    NoMember(crate::driver_launch::ProviderPumpStep),
    /// Refused before the member's Call for another reason, or with no pool: the step never
    /// ran, and it never runs on root's own stack instead.
    Refused(crate::driver_launch::ProviderPumpStep),
    /// The step was handed to the member and stays there with the kept run.
    Lost,
}

#[derive(Clone, Copy)]
enum ProviderStepOwner {
    QueuedCallback,
    AddDevice,
}

/// Run one queued callback's provider step while root retains the queue row.
pub(crate) unsafe fn run_queued_callback_step_turn(
    step: crate::driver_launch::ProviderPumpStep,
) -> ProviderPumpStepTurn {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    run_owned_provider_step(
        step, ProviderStepOwner::QueuedCallback,
        b"[executor-turn] queued-callback-refused stage=", &REFUSALS,
    )
}

/// Run one AddDevice provider step while root retains the batch and leased pages.
pub(crate) unsafe fn run_add_device_step_turn(
    step: crate::driver_launch::ProviderPumpStep,
) -> ProviderPumpStepTurn {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    run_owned_provider_step(
        step, ProviderStepOwner::AddDevice,
        b"[executor-turn] add-device-refused stage=", &REFUSALS,
    )
}

unsafe fn run_owned_provider_step(
    step: crate::driver_launch::ProviderPumpStep,
    owner_kind: ProviderStepOwner,
    prefix: &[u8],
    refusals: &AtomicU64,
) -> ProviderPumpStepTurn {
    let receipt = |stage: &[u8], status: u64| {
        if refusals.fetch_add(1, Ordering::Relaxed) < 16 {
            crate::print_str(prefix);
            crate::print_str(stage);
            crate::print_str(b" status=");
            crate::print_hex_u64(status);
            crate::print_str(b"\n");
        }
    };
    #[cfg(feature = "executor-processor-number-route")]
    {
        use crate::executor::{PumpTurnError, PumpTurnSelector};
        let owner = NATIVE_WORKER_PROBE_OWNER.load(Ordering::Acquire);
        if !owner.is_null() {
            let probe = unsafe { &mut *owner };
            let result = match owner_kind {
                ProviderStepOwner::QueuedCallback => unsafe { probe.run_queued_callback_turn(step) },
                ProviderStepOwner::AddDevice => unsafe { probe.run_add_device_turn(step) },
            };
            return match result {
                Ok(result) => ProviderPumpStepTurn::Ran(result),
                Err(PumpTurnError::Unrun { selector, failure, no_member }) => {
                    receipt(failure.stage, failure.status);
                    let step = match (owner_kind, selector) {
                        (ProviderStepOwner::QueuedCallback, PumpTurnSelector::QueuedCallback(step))
                        | (ProviderStepOwner::AddDevice, PumpTurnSelector::AddDevice(step)) => step,
                        _ => return ProviderPumpStepTurn::Lost,
                    };
                    if no_member {
                        ProviderPumpStepTurn::NoMember(step)
                    } else {
                        ProviderPumpStepTurn::Refused(step)
                    }
                }
                Err(PumpTurnError::Lost(failure)) => {
                    receipt(failure.stage, failure.status);
                    ProviderPumpStepTurn::Lost
                }
            };
        }
    }
    #[cfg(not(feature = "executor-processor-number-route"))]
    let _ = owner_kind;
    receipt(b"no-pool", 0);
    ProviderPumpStepTurn::Refused(step)
}

unsafe fn settle_suspended_connect_pumps_inner(
    deferred_running: &mut Option<crate::driver_launch::DeferredRunningLane>,
) -> ConnectPumpSettlement {
    use crate::driver_launch::PortConnectPumpProgress as Progress;
    crate::driver_launch::trace_port_connect_root_probe(80, 0);
    loop {
        // A CONNECT child can enter a queued callback before its File/Hook source
        // publishes. That callback's physical Reply must settle first.
        match settle_queued_callbacks() {
            ConnectPumpSettlement::Settled => {}
            other => return other,
        }
        if let Some(selector) = crate::driver_launch::recorded_suspended_connect_pump() {
            match settle_suspended_file_pumps() {
                ConnectPumpSettlement::Settled => {}
                other => return other,
            }
            let progress = redrive_recorded_connect_pump_turn(selector);
            trace_connect_pump_progress(&progress);
            match progress {
                Progress::Blocked => return ConnectPumpSettlement::Blocked,
                Progress::Fault(fault) => return ConnectPumpSettlement::Fault(fault.into()),
                Progress::Retained => return ConnectPumpSettlement::Retained,
                Progress::DeferredRunning(owner) => {
                    *deferred_running = Some(owner);
                    return ConnectPumpSettlement::Retained;
                }
                // A quarantined row left selection; reselect without it (#382 S3c).
                Progress::Quarantined => continue,
                Progress::NoWork | Progress::Returned | Progress::Yielded => continue,
            }
        }
        match crate::driver_launch::redrive_retryable_connect_pump() {
            Progress::Blocked => return ConnectPumpSettlement::Blocked,
            Progress::Fault(fault) => return ConnectPumpSettlement::Fault(fault.into()),
            Progress::Retained => return ConnectPumpSettlement::Retained,
            Progress::DeferredRunning(owner) => {
                *deferred_running = Some(owner);
                return ConnectPumpSettlement::Retained;
            }
            Progress::Quarantined => {}
            Progress::NoWork | Progress::Returned | Progress::Yielded => {}
        }
        let Some(selector) = crate::driver_launch::claim_suspended_port_connect_pump()
        else { break };
        crate::driver_launch::trace_port_connect_root_probe(81, 1);
        let step = drive_one_nested_file_child_step();
        let ran_child = step.ran_child();
        crate::driver_launch::trace_port_connect_root_probe(82, u64::from(ran_child));
        // The child receipt is move-only. The CONNECT Work must own it before any
        // inner Hook settlement can yield or refuse a root turn.
        match crate::driver_launch::record_suspended_connect_pump_child_step(selector, step) {
            Progress::Retained => {}
            Progress::Blocked => return ConnectPumpSettlement::Blocked,
            Progress::Fault(fault) => return ConnectPumpSettlement::Fault(fault.into()),
            _ => return ConnectPumpSettlement::Retained,
        }
        // A reverse Hook can itself yield a nested File pump. Its exact invocation and
        // mutable Type3 input belong to that Hook owner, so settle it at the flat root
        // before restoring this CONNECT parent's physical Reply.
        let inner_settlement = settle_suspended_file_pumps();
        crate::driver_launch::trace_port_connect_root_probe(83, match inner_settlement {
            ConnectPumpSettlement::Settled => 0,
            ConnectPumpSettlement::AwaitingLocalChild => 1,
            ConnectPumpSettlement::RetryableRestore => 4,
            ConnectPumpSettlement::Retained => 2,
            ConnectPumpSettlement::Blocked => 3,
            ConnectPumpSettlement::Fault(_) => 5,
        });
        match inner_settlement {
            ConnectPumpSettlement::Settled => {}
            ConnectPumpSettlement::AwaitingLocalChild =>
                return ConnectPumpSettlement::AwaitingLocalChild,
            ConnectPumpSettlement::RetryableRestore =>
                return ConnectPumpSettlement::RetryableRestore,
            ConnectPumpSettlement::Retained => return ConnectPumpSettlement::Retained,
            ConnectPumpSettlement::Blocked => return ConnectPumpSettlement::Blocked,
            ConnectPumpSettlement::Fault(fault) => return ConnectPumpSettlement::Fault(fault),
        }
        let progress = redrive_recorded_connect_pump_turn(selector);
        trace_connect_pump_progress(&progress);
        match progress {
            Progress::Blocked => return ConnectPumpSettlement::Blocked,
            Progress::Fault(fault) => return ConnectPumpSettlement::Fault(fault.into()),
            Progress::Retained => return ConnectPumpSettlement::Retained,
            Progress::DeferredRunning(owner) => {
                *deferred_running = Some(owner);
                return ConnectPumpSettlement::Retained;
            }
            Progress::Yielded if !ran_child => return ConnectPumpSettlement::AwaitingLocalChild,
            Progress::Quarantined => continue,
            Progress::NoWork | Progress::Returned | Progress::Yielded => {}
        }
    }
    if crate::driver_launch::unsettled_suspended_connect_pump() {
        ConnectPumpSettlement::Retained
    } else {
        ConnectPumpSettlement::Settled
    }
}

/// Run every nested Hook File child after its caller's stack has unwound. A claimed parent
/// retains its one-use child observation while a newer Hook pump settles; retry resumes only
/// that recorded parent and never redispatches its original IRP.
fn trace_hook_root_boundary(stage: u64) {
    static COUNT: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    if COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= 64 { return; }
    print_str(b"[hook-root-boundary] stage=");
    print_u64(stage);
    print_str(b"\n");
}

unsafe fn settle_suspended_file_pumps() -> ConnectPumpSettlement {
    // A queued callback may be the child of a File pump. Its receipt must settle before
    // the older File parent resumes. Recheck the newest exact queue row after every File
    // transition because that transition can itself create another callback.
    for _ in 0..512 {
        match settle_queued_callback_turn() {
            FilePumpTurn::Progressed => continue,
            FilePumpTurn::AwaitingLocalChild =>
                return ConnectPumpSettlement::AwaitingLocalChild,
            FilePumpTurn::RetryableRestore =>
                return ConnectPumpSettlement::RetryableRestore,
            FilePumpTurn::Retained => return ConnectPumpSettlement::Retained,
            FilePumpTurn::Blocked => return ConnectPumpSettlement::Blocked,
            FilePumpTurn::Fault(fault) => return ConnectPumpSettlement::Fault(fault),
            FilePumpTurn::Settled => {}
        }
        match settle_one_generic_file_pump_after(0) {
            FilePumpTurn::Progressed => continue,
            FilePumpTurn::AwaitingLocalChild =>
                return ConnectPumpSettlement::AwaitingLocalChild,
            FilePumpTurn::RetryableRestore =>
                return ConnectPumpSettlement::RetryableRestore,
            FilePumpTurn::Retained => return ConnectPumpSettlement::Retained,
            FilePumpTurn::Blocked => return ConnectPumpSettlement::Blocked,
            FilePumpTurn::Fault(fault) => return ConnectPumpSettlement::Fault(fault),
            FilePumpTurn::Settled => return if crate::driver_launch::hook_source_unsettled() {
                ConnectPumpSettlement::Retained
            } else {
                ConnectPumpSettlement::Settled
            },
        }
    }
    // Every owner and one-use receipt remains in its durable row; no provider is replayed
    // after this per-turn progress bound.
    ConnectPumpSettlement::Retained
}

enum FilePumpTurn {
    Progressed,
    Settled,
    AwaitingLocalChild,
    /// The selected callback is durable and may retry after a root timer/IRQ receive.
    RetryableRestore,
    Retained,
    Blocked,
    Fault(crate::driver_launch::SettlementFault),
}

/// Bounded observation of a queued callback whose requested child had no runnable
/// nested provider. The callback's exact File floor is checked before comparing it
/// with File owners; this receipt grants no right to settle or resume any owner.
fn trace_hook_queued_callback_no_child(selector: QueuedCallbackSelector) {
    if !crate::driver_launch::hosted_hook_port_waiting() { return; }
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let sample = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    let identity = selector.diagnostic_identity();
    let floor = unsafe { crate::driver_launch::queued_callback_file_floor(selector) };
    let high_water = crate::driver_launch::generic_file_owner_high_water();
    let newer = floor.is_some_and(crate::driver_launch::generic_file_pump_unsettled_after);
    print_str(b"[hook-queued-no-child] sample/index/seq/lane/gen/epoch/reply/floor-valid/floor/file-high/live-newer=");
    for value in [sample, identity[0], identity[1], identity[6], identity[7], identity[8], identity[9],
        u64::from(floor.is_some()), floor.unwrap_or(0), high_water, u64::from(newer)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// Settle only one queued callback transition. Its File floor is captured before native
/// callback entry, so an older File parent stays parked until this callback completes.
unsafe fn settle_queued_callback_turn() -> FilePumpTurn {
    use crate::driver_launch::{QueuedCallbackProgress as Progress,
        QueuedCallbackRootAction as Action};
    let Some(action) = crate::driver_launch::queued_callback_root_action() else {
        // A newest Parked row the root cannot select would own the root for good (#382 S3a).
        return match crate::driver_launch::settle_unselectable_queued_callback() {
            Some(crate::driver_launch::UnselectableRow::Quarantined) => FilePumpTurn::Progressed,
            Some(crate::driver_launch::UnselectableRow::Fault(fault)) => FilePumpTurn::Fault(fault.into()),
            None if crate::driver_launch::unsettled_queued_callback() => FilePumpTurn::Retained,
            None => FilePumpTurn::Settled,
        };
    };
    let selector = match action {
        Action::NeedsChild(selector) | Action::ResumeRecordedStep(selector)
        | Action::RetryRestore(selector) | Action::ServiceOwnedWait(selector) => selector,
    };
    let Some(floor) = crate::driver_launch::queued_callback_file_floor(selector) else {
        return FilePumpTurn::Retained;
    };
    // Waking this callback's exact service wait only ACKs its suspended Reply. It does not
    // restore or execute the callback, so a newer File child still settles first below.
    // Service the wait before inspecting that child: it may itself be waiting for this ACK.
    if matches!(action, Action::ServiceOwnedWait(_))
        && crate::driver_launch::queued_callback_root_action() == Some(action)
        && crate::driver_launch::service_queued_callback_owner_due_wait(selector, action) != 0
    {
        return FilePumpTurn::Progressed;
    }
    // A nested File receive above this callback's floor can become ready without another
    // child Call. Settle it before even a NeedsChild step, or that step can repeatedly find
    // no runnable child while the ACKed File owner waits ready (#785).
    let hook_parent = match settle_one_generic_file_pump_after(floor) {
        FilePumpTurn::Progressed => return FilePumpTurn::Progressed,
        FilePumpTurn::Settled => None,
        FilePumpTurn::Retained if matches!(action, Action::NeedsChild(_)) => {
            let Some(row) = crate::driver_launch::top_generic_file_waiting_for_child_after(floor)
                .filter(|row| crate::driver_launch::nested_hosted_hook_class_ready_for_parent_file(*row))
            else { return FilePumpTurn::Retained };
            Some(row)
        }
        FilePumpTurn::Retained if matches!(action, Action::ServiceOwnedWait(_)) => {
            // The selected callback's own Reply stays unACKed. Its newer File
            // pump can still own a distinct class source that needs a worker
            // before the File return can wake this service wait.
            let Some(row) = crate::driver_launch::top_generic_file_waiting_for_child_after(floor)
                .filter(|row| crate::driver_launch::nested_hosted_hook_class_ready_for_parent_file(*row))
            else { return FilePumpTurn::Retained };
            if crate::driver_launch::queued_callback_root_action() != Some(action) {
                return FilePumpTurn::Progressed;
            }
            let outcome =
                crate::driver_launch::redrive_nested_hosted_hook_class_for_parent_file_service_wait(row);
            if crate::driver_launch::queued_callback_root_action() != Some(action) {
                return FilePumpTurn::Progressed;
            }
            return match outcome {
                nt_component_suspension::NestedChildRedrive::Progressed => FilePumpTurn::Progressed,
                nt_component_suspension::NestedChildRedrive::Waiting
                | nt_component_suspension::NestedChildRedrive::OwnedPending
                | nt_component_suspension::NestedChildRedrive::Uncertain => FilePumpTurn::Retained,
            };
        }
        // This callback's service wait is still unACKed. A newer File child may wait for
        // that ACK, but it cannot grant a callback child turn or terminal retirement watch.
        FilePumpTurn::AwaitingLocalChild if matches!(action, Action::ServiceOwnedWait(_)) =>
            return FilePumpTurn::Retained,
        other => return other,
    };
    // The File transition may have created a newer callback. Only the same exact row may
    // resume; a different selected row must first settle in physical LIFO order.
    if crate::driver_launch::queued_callback_root_action() != Some(action) {
        return FilePumpTurn::Progressed;
    }
    // The next settlement reselects RetryRestore only after the wait Reply is ACKed.
    if matches!(action, Action::ServiceOwnedWait(_)) { return FilePumpTurn::Retained; }
    if let Action::NeedsChild(selector) = action {
        let step = match hook_parent {
            Some(row) => drive_one_nested_hook_class_child_step_for_parent_file(row),
            None => drive_one_nested_file_child_step(),
        };
        return match crate::driver_launch::record_queued_callback_child_step(selector, step) {
            Progress::RecordedStep => FilePumpTurn::Progressed,
            Progress::AwaitingLocalChild => {
                trace_hook_queued_callback_no_child(selector);
                FilePumpTurn::AwaitingLocalChild
            }
            Progress::Blocked => FilePumpTurn::Blocked,
            Progress::Fault(fault) => FilePumpTurn::Fault(fault.into()),
            _ => FilePumpTurn::Retained,
        };
    }
    match crate::driver_launch::resume_queued_callback_after_file_settlement(selector) {
        // A quarantined row left selection; reselect without it in the same pass.
        Progress::Completed | Progress::TerminalFailure(_) | Progress::NeedsChild
        | Progress::Quarantined => FilePumpTurn::Progressed,
        Progress::RecordedStep | Progress::InnerFilePending => FilePumpTurn::Retained,
        // The unrun step is back in its row; the next pass runs once a member is released.
        Progress::AwaitingMember => FilePumpTurn::Retained,
        Progress::AwaitingRootService => FilePumpTurn::Retained,
        Progress::AwaitingLocalChild => FilePumpTurn::AwaitingLocalChild,
        // The resumed callback can park a *new* service wait with a rotated Reply. The
        // restore attempt is complete, but its new wait must be ACKed before another
        // callback receive turn or retirement watch is opened.
        Progress::PendingRestore if matches!(crate::driver_launch::queued_callback_root_action(),
            Some(Action::ServiceOwnedWait(_))) => FilePumpTurn::Retained,
        Progress::PendingRestore => FilePumpTurn::RetryableRestore,
        Progress::Blocked => FilePumpTurn::Blocked,
        Progress::Fault(fault) => FilePumpTurn::Fault(fault.into()),
    }
}

/// Queued-callback settlements that spent their budget on progress (#700).
static QUEUED_SETTLEMENT_BUDGETS_SPENT: AtomicU64 = AtomicU64::new(0);
/// The last queued-callback settlement spent its budget with work left.
static QUEUED_SETTLEMENT_WORK_LEFT: AtomicBool = AtomicBool::new(false);

/// The work a spent settlement budget left, identified by the count of spent budgets. It is
/// ready now: no native completion follows it, only the root's next pass (#700).
fn queued_settlement_ready() -> Option<u64> {
    QUEUED_SETTLEMENT_WORK_LEFT.load(Ordering::Acquire)
        .then(|| QUEUED_SETTLEMENT_BUDGETS_SPENT.load(Ordering::Acquire))
}

/// A queue-only pass is used before ordinary CONNECT/Hook redrives. It does not inspect an
/// unrelated Hook source that can only finish after its own parent has resumed.
///
/// A pass that spends its whole budget on progress still has work left. It returns `Retained`
/// so its callers wait in the root's receive, but that work is reported ready now
/// ([`root_work_ready_now`]): the receive polls once per spent budget and the next pass settles
/// on, instead of blocking as though an owner awaited its own completion (#700).
unsafe fn settle_queued_callbacks() -> ConnectPumpSettlement {
    for _ in 0..512 {
        let settlement = match settle_queued_callback_turn() {
            FilePumpTurn::Progressed => continue,
            FilePumpTurn::Settled => ConnectPumpSettlement::Settled,
            FilePumpTurn::AwaitingLocalChild => ConnectPumpSettlement::AwaitingLocalChild,
            FilePumpTurn::RetryableRestore => ConnectPumpSettlement::RetryableRestore,
            FilePumpTurn::Retained => ConnectPumpSettlement::Retained,
            FilePumpTurn::Blocked => ConnectPumpSettlement::Blocked,
            FilePumpTurn::Fault(fault) => ConnectPumpSettlement::Fault(fault),
        };
        QUEUED_SETTLEMENT_WORK_LEFT.store(false, Ordering::Release);
        return settlement;
    }
    QUEUED_SETTLEMENT_BUDGETS_SPENT.fetch_add(1, Ordering::AcqRel);
    QUEUED_SETTLEMENT_WORK_LEFT.store(true, Ordering::Release);
    ConnectPumpSettlement::Retained
}

/// Advance one generic File owner, then return to the queue selector before any other
/// File parent can resume. A selected child receipt is deposited before this function
/// returns, including when the child creates another queued callback.
unsafe fn settle_one_generic_file_pump_after(floor: u64) -> FilePumpTurn {
    use crate::driver_launch::GenericFilePumpDrive as Progress;
    {
        static COUNT: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        let returned = crate::driver_launch::returned_hook_pump_ready();
        let generic = crate::driver_launch::generic_file_pump_unsettled();
        let source = crate::driver_launch::hook_source_unsettled();
        if crate::driver_launch::hosted_hook_port_waiting()
            && COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 256
        {
            print_str(b"[hook-root-settle] returned/generic/source=");
            print_u64(u64::from(returned)); print_str(b"/");
            print_u64(u64::from(generic)); print_str(b"/");
            print_u64(u64::from(source)); print_str(b"\n");
        }
    }
    // A queued callback's floor excludes its older File/Hook parent. Source rows keep
    // their exact File owner ID even after the File row retires.
    // A plain pump's return outlived its row: the root's records disagree (#723).
    if let Some(fault) = crate::driver_launch::plain_file_pump_fault() {
        return FilePumpTurn::Fault(fault.into());
    }
    // An unconsumed Hook source whose pump row is gone can never advance: stop by name.
    if let Some(fault) = crate::driver_launch::lost_hook_pump_after(floor) {
        return FilePumpTurn::Fault(fault.into());
    }
    if crate::driver_launch::returned_hook_pump_ready_after(floor) {
        return if crate::driver_launch::redrive_returned_hook_pump_after(floor) {
            FilePumpTurn::Progressed
        } else {
            FilePumpTurn::Retained
        };
    }
    // The exact File's parked Zw wait can own the selected result even while
    // this invocation keeps its entry parent. ACK only that retained Reply;
    // a later selection may restore the File after its actual next Call.
    if crate::driver_launch::service_generic_file_entry_wait_after(floor) != 0 {
        return FilePumpTurn::Progressed;
    }
    let (progress, deposited) = if let Some(selector) =
        crate::driver_launch::claim_suspended_generic_file_pump_after(floor)
    {
        let step = drive_one_nested_file_child_step();
        (crate::driver_launch::record_suspended_generic_file_pump_child_step(selector, step), true)
    } else if let Some(selector) =
        crate::driver_launch::recorded_suspended_generic_file_pump_after(floor)
    {
        (crate::driver_launch::redrive_recorded_generic_file_pump(selector), false)
    } else {
        (crate::driver_launch::redrive_retryable_generic_file_pump_after(floor), false)
    };
    match progress {
        Progress::NoWork if crate::driver_launch::generic_file_pump_unsettled_after(floor)
            || crate::driver_launch::hook_source_unsettled_after(floor) =>
            FilePumpTurn::Retained,
        Progress::NoWork => FilePumpTurn::Settled,
        // A scheduler-yielded continuation owns a running lane; it is driven again, never
        // waited for with an idle root receive.
        Progress::Returned | Progress::Pending | Progress::Yielded | Progress::SchedulerYielded =>
            FilePumpTurn::Progressed,
        // A successful deposit returns Retained while the sealed receipt is held by the
        // row. It is progress, not a restore refusal.
        Progress::Retained if deposited => FilePumpTurn::Progressed,
        Progress::Retained => FilePumpTurn::Retained,
        Progress::AwaitingLocalChild => FilePumpTurn::AwaitingLocalChild,
        // The row holds its pump for good and no longer owns the root (#382 S3b).
        Progress::Quarantined => FilePumpTurn::Progressed,
        Progress::Fault(fault) => FilePumpTurn::Fault(fault.into()),
    }
}

unsafe fn pending_driver_start_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    pending_driver_start_redrive_selected(nt_handler, None, false)
}

/// Settle a real typed load terminal without carrying the operation into START-batch frames.
#[inline(never)]
#[inline(never)]
unsafe fn drive_start_after_completed_load(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    driver_id: u64,
    ready_for_pnp: bool,
    spec: DriverServiceLaunchSpec,
    reservation: nt_driver_start::PendingOperationReservation,
    request: Option<nt_pnp_manager::StartDeviceRequestIdentity>,
    reply: PendingStartSyscallReply,
    buffer: alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>,
) -> u64 {
    // The exact heap cell was reserved before DriverEntry. Construct the batch in that cell
    // and let the next root pass drive it with the same Reply selector and START reservation.
    nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
        buffer,
        PendingStartDriverLoad::BatchDriving {
            batch: OwnedHostedPnpStartBatch::new_for_driver(
                driver_id, ready_for_pnp, spec, HostedPnpStartOptions::demand_start(),
            ),
            reservation,
            request,
            reply,
        },
    );
    1
}

unsafe fn finish_pending_start_driver_load(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    result: Result<driver_launch::DriverComponent, nt_status::NtStatus>,
    spec: DriverServiceLaunchSpec,
    reservation: nt_driver_start::PendingOperationReservation,
    request: Option<nt_pnp_manager::StartDeviceRequestIdentity>,
    reply: PendingStartSyscallReply,
    buffer: alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>,
) -> u64 {
                        let context = match result {
                            Ok(loaded) => driver_launch::loaded_driver_pnp_start_context(
                                &spec.driver_object_path,
                            ).filter(|context| context.0 == loaded.driver_id)
                                .ok_or(nt_status::NtStatus::DEVICE_NOT_READY),
                            Err(status) => Err(status),
                        };
                        match context {
                            Err(status) => {
                                let status = status.raw() as u32;
                                if nt_handler.pending_driver_starts.cancel(reservation).is_ok() {
                                    if let Some(request) = request {
                                        let _ = nt_handler.pnp_start_device_calls
                                            .complete_without_start_irp(request, status);
                                    }
                                    nt_handler.pending_start_driver_loads[slot] =
                                        StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Terminal {
                                            status, request, reply,
                                        });
                                } else {
                                    nt_handler.pending_start_driver_loads[slot] =
                                        StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::CancelTerminal {
                                            reservation, batch: None, status, request, reply,
                                        });
                                }
                            }
                            Ok((driver_id, ready_for_pnp)) if !ready_for_pnp => {
                                let status = nt_status::NtStatus::DEVICE_NOT_READY.raw() as u32;
                                if nt_handler.pending_driver_starts.cancel(reservation).is_ok() {
                                    if let Some(request) = request {
                                        let _ = nt_handler.pnp_start_device_calls
                                            .complete_without_start_irp(request, status);
                                    }
                                    nt_handler.pending_start_driver_loads[slot] =
                                        StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Terminal {
                                            status, request, reply,
                                        });
                                } else {
                                    nt_handler.pending_start_driver_loads[slot] =
                                        StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::CancelTerminal {
                                            reservation, batch: None, status, request, reply,
                                        });
                                }
                                let _ = driver_id;
                            }
                            Ok((driver_id, ready_for_pnp)) => {
                                return drive_start_after_completed_load(
                                    nt_handler, slot, driver_id, ready_for_pnp, spec,
                                    reservation, request, reply, buffer,
                                );
                            }
                        }
    1
}

#[inline(never)]
unsafe fn redrive_pending_start_driver_load(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    operation: driver_launch::PendingDriverOperation,
    spec: DriverServiceLaunchSpec,
    reservation: nt_driver_start::PendingOperationReservation,
    request: Option<nt_pnp_manager::StartDeviceRequestIdentity>,
    mut reply: PendingStartSyscallReply,
    buffer: alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>,
) -> u64 {
    let mut progressed = 0u64;
                if !reply.receive_detached && !reply.publish_selector() {
                    nt_handler.pending_start_driver_loads[slot] =
                        StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Loading {
                            operation, spec, reservation, request, reply,
                        });
                    return progressed;
                }
                match operation.poll() {
                    driver_launch::DriverOperationProgress::Pending(operation) => {
                        nt_handler.pending_start_driver_loads[slot] =
                            StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Loading {
                                operation, spec, reservation, request, reply,
                            });
                    }
                    driver_launch::DriverOperationProgress::LoadDone(result) => {
                        return finish_pending_start_driver_load(
                            nt_handler, slot, result, spec, reservation, request, reply, buffer,
                        );
                    }
                    driver_launch::DriverOperationProgress::UnloadDone(_) => {
                        nt_handler.pending_start_driver_loads[slot] =
                            StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::InvalidLoadOutcome {
                                spec, reservation, request, reply,
                            });
                    }
                }
    progressed
}

#[inline(never)]
unsafe fn redrive_start_batch_in_slot(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    mut batch: OwnedHostedPnpStartBatch,
    reservation: nt_driver_start::PendingOperationReservation,
    request: Option<nt_pnp_manager::StartDeviceRequestIdentity>,
    mut reply: PendingStartSyscallReply,
    buffer: alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>,
) -> u64 {
    if !reply.receive_detached && !reply.publish_selector() {
        nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
            buffer, PendingStartDriverLoad::BatchDriving { batch, reservation, request, reply },
        );
        return 0;
    }
    match batch.drive(PnpDeviceActions::of(&nt_handler.pnp_freeze)) {
        OwnedHostedPnpStartProgress::AwaitingCompletion => {
            let mut pending = Some(PendingDriverStart {
                batch, reservation,
                bootstrap_predecessors: alloc::vec::Vec::new(),
                owner: PendingDriverStartOwner::User { request, reply: Some(reply) },
                observed_wait_stage: None,
            });
            if nt_handler.pending_driver_starts.publish_from(reservation, &mut pending).is_ok() {
                nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::Reserved(buffer);
            } else {
                nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
                    buffer, PendingStartDriverLoad::Unpublished(pending),
                );
            }
            1
        }
        OwnedHostedPnpStartProgress::Complete(result) => {
            let status = match result {
                Ok(_) => nt_status::NtStatus::SUCCESS.raw() as u32,
                Err(failure) => failure.status.raw() as u32,
            };
            let owner = if nt_handler.pending_driver_starts.cancel(reservation).is_err() {
                PendingStartDriverLoad::CancelTerminal {
                    reservation, batch: Some(batch), status, request, reply,
                }
            } else if request.is_some_and(|request| !record_pending_start_result(
                nt_handler, request, &mut batch, status, false,
            )) {
                PendingStartDriverLoad::EvidenceMissing {
                    reservation: None, batch, status, request, reply,
                }
            } else {
                PendingStartDriverLoad::Terminal { status, request, reply }
            };
            nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(buffer, owner);
            1
        }
        OwnedHostedPnpStartProgress::OwnershipLost(failure) => {
            let status = failure.status.raw() as u32;
            if request.is_some_and(|request| !record_pending_start_result(
                nt_handler, request, &mut batch, status, true,
            )) {
                nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
                    buffer, PendingStartDriverLoad::EvidenceMissing {
                        reservation: Some(reservation), batch, status, request, reply,
                    },
                );
                return 1;
            }
            let mut pending = Some(PendingDriverStart {
                batch, reservation,
                bootstrap_predecessors: alloc::vec::Vec::new(),
                owner: PendingDriverStartOwner::User { request: None, reply: None },
                observed_wait_stage: None,
            });
            if nt_handler.pending_driver_starts.publish_from(reservation, &mut pending).is_ok() {
                nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
                    buffer, PendingStartDriverLoad::Terminal { status, request, reply },
                );
            } else {
                nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
                    buffer, PendingStartDriverLoad::BarrierTerminal {
                        pending, status, request, reply,
                    },
                );
            }
            1
        }
    }
}

#[inline(never)]
unsafe fn redrive_start_cancel_terminal(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    reservation: nt_driver_start::PendingOperationReservation,
    mut batch: Option<OwnedHostedPnpStartBatch>,
    status: u32,
    request: Option<nt_pnp_manager::StartDeviceRequestIdentity>,
    mut reply: PendingStartSyscallReply,
    buffer: alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>,
) -> u64 {
                if nt_handler.pending_driver_starts.cancel(reservation).is_ok() {
                    let mut result_recorded = true;
                    if let Some(request) = request {
                        if let Some(batch) = batch.as_mut() {
                            result_recorded = record_pending_start_result(
                                nt_handler, request, batch, status, false,
                            );
                        } else {
                            result_recorded = nt_handler.pnp_start_device_calls
                                .complete_without_start_irp(request, status).is_ok();
                        }
                    }
                    if !result_recorded {
                        if let Some(batch) = batch {
                            nt_handler.pending_start_driver_loads[slot] =
                                StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::EvidenceMissing {
                                    reservation: None, batch, status, request, reply,
                                });
                            return 0;
                        }
                        reply.send_attempted = true;
                    }
                    nt_handler.pending_start_driver_loads[slot] =
                        StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Terminal {
                            status, request, reply,
                        });
                    return 1;
                } else {
                    nt_handler.pending_start_driver_loads[slot] =
                        StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::CancelTerminal {
                            reservation, batch, status, request, reply,
                        });
                }
    0
}

#[inline(never)]
unsafe fn redrive_start_load_transfer(nt_handler: &mut ExecNtHandler) -> u64 {
    let Some(transfer) = nt_handler.pending_driver_start_transfer.take() else { return 0; };
    let published = pending_driver_start_transfer(nt_handler, transfer);
    u64::from(published.admit_receive(nt_handler))
}

/// Consume only variants whose typed transition actually moves the large owner.
/// The original allocation stays reserved until that transition returns.
#[inline(never)]
unsafe fn redrive_start_load_consuming(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    boxed: alloc::boxed::Box<PendingStartDriverLoad>,
) -> u64 {
    let raw = alloc::boxed::Box::into_raw(boxed);
    let owner = raw.read();
    let buffer = alloc::boxed::Box::from_raw(
        raw.cast::<core::mem::MaybeUninit<PendingStartDriverLoad>>(),
    );
    match owner {
        PendingStartDriverLoad::BatchDriving { batch, reservation, request, reply } => {
            redrive_start_batch_in_slot(nt_handler, slot, batch, reservation, request, reply, buffer)
        }
        PendingStartDriverLoad::CancelTerminal { reservation, batch, status, request, reply } => {
            redrive_start_cancel_terminal(
                nt_handler, slot, reservation, batch, status, request, reply, buffer,
            )
        }
        PendingStartDriverLoad::Loading { operation, spec, reservation, request, reply } => {
            redrive_pending_start_driver_load(
                nt_handler, slot, operation, spec, reservation, request, reply, buffer,
            )
        }
        // The exact barrier owner was published in place. The caller's real terminal
        // remains in its pre-reserved cell for the next reply pass.
        PendingStartDriverLoad::BarrierTerminal { pending: None, status, request, reply } => {
            nt_handler.pending_start_driver_loads[slot] =
                StartDriverLoadSlot::from_buffer(buffer, PendingStartDriverLoad::Terminal {
                    status, request, reply,
                });
            1
        }
        _ => unreachable!("only a consuming START-load transition moves the owner"),
    }
}

unsafe fn pending_start_driver_load_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    let mut progressed = redrive_start_load_transfer(nt_handler);
    for slot in 0..nt_handler.pending_start_driver_loads.len() {
        let state = core::mem::replace(
            &mut nt_handler.pending_start_driver_loads[slot],
            StartDriverLoadSlot::Driving,
        );
        let StartDriverLoadSlot::Pending(mut boxed) = state else {
            nt_handler.pending_start_driver_loads[slot] = state;
            continue;
        };
        // The row is Driving while it can enter a provider or publish a Reply, but
        // all unchanged owners remain in their original heap allocation.
        match boxed.as_mut() {
            PendingStartDriverLoad::Unpublished(pending) => {
                let reservation = pending.as_ref().map(|pending| pending.reservation);
                if reservation.is_some_and(|reservation|
                    nt_handler.pending_driver_starts.publish_from(reservation, pending).is_ok())
                {
                    // Publication took the owner, leaving Unpublished(None). Drop the now
                    // empty enum in place, then return the exact cell to the terminal spare.
                    let raw = alloc::boxed::Box::into_raw(boxed);
                    raw.drop_in_place();
                    let buffer = alloc::boxed::Box::from_raw(
                        raw.cast::<core::mem::MaybeUninit<PendingStartDriverLoad>>(),
                    );
                    nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::Reserved(buffer);
                    progressed = progressed.saturating_add(1);
                    continue;
                }
            }
            PendingStartDriverLoad::BarrierTerminal { pending, .. } => {
                let reservation = pending.as_ref().map(|pending| pending.reservation);
                if reservation.is_some_and(|reservation|
                    nt_handler.pending_driver_starts.publish_from(reservation, pending).is_ok())
                {
                    progressed = progressed.saturating_add(redrive_start_load_consuming(
                        nt_handler, slot, boxed,
                    ));
                    continue;
                }
            }
            PendingStartDriverLoad::InvalidLoadOutcome { .. }
            | PendingStartDriverLoad::EvidenceMissing { .. } => {
                // A fenced outcome keeps its exact reservation, batch and Reply.
            }
            PendingStartDriverLoad::Terminal { status, request, reply } => {
                if reply.abandoned {
                    if !reply.receive_detached { let _ = reply.publish_selector(); }
                    reply.retire_delivery();
                }
                let settled = (reply.abandoned && reply.delivery_retired)
                    || ((reply.send_succeeded || reply.send_once(nt_handler, *status))
                        && request.is_none_or(|request|
                            record_pending_start_reply(nt_handler, request, *status, None)));
                if settled {
                    nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::Vacant;
                    drop(boxed);
                    progressed = progressed.saturating_add(1);
                    continue;
                }
                // Keep a successful send's one-shot receipt in-place if its canonical
                // publication was refused. An uncertain send also remains fenced.
            }
            PendingStartDriverLoad::BatchDriving { .. }
            | PendingStartDriverLoad::CancelTerminal { .. }
            | PendingStartDriverLoad::Loading { .. } => {
                progressed = progressed.saturating_add(redrive_start_load_consuming(
                    nt_handler, slot, boxed,
                ));
                continue;
            }
        }
        nt_handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::Pending(boxed);
    }
    progressed
}

unsafe fn pending_driver_start_redrive_flat_root_selected(
    nt_handler: &mut ExecNtHandler,
    reservation: nt_driver_start::PendingOperationReservation,
) -> u64 {
    pending_driver_start_redrive_selected(nt_handler, Some(reservation), true)
}

unsafe fn stage_start_terminal_reply(
    handler: &mut ExecNtHandler,
    status: u32,
    request: Option<nt_pnp_manager::StartDeviceRequestIdentity>,
    reply: PendingStartSyscallReply,
) {
    let slot = reply.slot;
    if let Some(buffer) = handler.pending_start_driver_loads.get_mut(slot)
        .and_then(StartDriverLoadSlot::take_reserved)
    {
        handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
            buffer, PendingStartDriverLoad::Terminal { status, request, reply },
        );
    } else {
        // The exact Reply remains a root transfer if its terminal cell was disturbed.
        handler.pending_driver_start_transfer = Some(PendingDriverStartTransfer::Terminal {
            slot, status, request, reply,
        });
    }
}

unsafe fn stage_start_missing_evidence(
    handler: &mut ExecNtHandler,
    reservation: Option<nt_driver_start::PendingOperationReservation>,
    batch: OwnedHostedPnpStartBatch,
    status: u32,
    request: Option<nt_pnp_manager::StartDeviceRequestIdentity>,
    reply: PendingStartSyscallReply,
) {
    let slot = reply.slot;
    if let Some(buffer) = handler.pending_start_driver_loads.get_mut(slot)
        .and_then(StartDriverLoadSlot::take_reserved)
    {
        handler.pending_start_driver_loads[slot] = StartDriverLoadSlot::from_buffer(
            buffer, PendingStartDriverLoad::EvidenceMissing {
                reservation, batch, status, request, reply,
            },
        );
    } else {
        handler.pending_driver_start_transfer = Some(PendingDriverStartTransfer::EvidenceMissing {
            slot, reservation, batch, status, request, reply,
        });
    }
}

/// The root can settle only a selected parked AddDevice batch before any unrelated start row.
/// Ordinary completion redrive uses the same terminal publication logic with no selector.
unsafe fn pending_driver_start_redrive_selected(
    nt_handler: &mut ExecNtHandler,
    selected: Option<nt_driver_start::PendingOperationReservation>,
    flat_root_add_device_permit: bool,
) -> u64 {
    let mut completed = 0u64;
    for slot in 0..nt_handler.pending_driver_starts.slot_count() {
        if selected.is_some_and(|reservation| nt_handler.pending_driver_starts
            .get(slot).is_none_or(|pending| pending.reservation != reservation))
        {
            continue;
        }
        if let Some(pending) = nt_handler.pending_driver_starts.get_mut(slot) {
            if let PendingDriverStartOwner::User { reply: Some(reply), .. } = &mut pending.owner {
                if !reply.receive_detached { let _ = reply.publish_selector(); }
            }
        }
        let bootstrap_barrier = {
            let table = &nt_handler.pending_driver_starts;
            let Some(pending) = table.get(slot) else {
                continue;
            };
            if let PendingDriverStartOwner::User { reply: Some(reply), .. } = &pending.owner {
                if !reply.receive_detached
                    || !matches!(nt_handler.pending_start_driver_loads.get(reply.slot),
                        Some(StartDriverLoadSlot::Reserved(_)))
                {
                    // The native batch may have entered, but the original Reply still owns
                    // the selected root receive or its pre-reserved terminal row is absent.
                    continue;
                }
            }
            if selected.is_some()
                && matches!(pending.batch.wait_stage(),
                    hosted_pnp_start::HostedPnpWaitStage::AddDevice
                    | hosted_pnp_start::HostedPnpWaitStage::AddDeviceFailed
                    | hosted_pnp_start::HostedPnpWaitStage::AddDeviceConnectHung)
            {
                // This exact AddDevice has already entered native code. A predecessor may
                // affect later START policy, but cannot revoke its physical Reply owner.
                0u8
            } else if !matches!(&pending.owner, PendingDriverStartOwner::Boot { .. }) {
                0u8
            } else if pending.bootstrap_predecessors.iter().any(|predecessor| {
                table.get_exact(*predecessor).is_some_and(|older| {
                    matches!(
                        &older.owner,
                        PendingDriverStartOwner::Boot {
                            report_published: true,
                            ..
                        }
                    )
                })
            }) {
                // An uncertain predecessor keeps its exact slot and cannot publish a child PDO.
                2
            } else if pending.bootstrap_predecessors.iter().any(|predecessor| {
                table.get_exact(*predecessor).is_some_and(|older| {
                    matches!(&older.owner, PendingDriverStartOwner::Boot { .. })
                })
            }) {
                1
            } else {
                0
            }
        };
        if bootstrap_barrier == 1 {
            if let Some(pending) = nt_handler.pending_driver_starts.get_mut(slot) {
                trace_pending_driver_start_wait(
                    slot,
                    pending,
                    hosted_pnp_start::HostedPnpWaitStage::BootstrapPredecessor,
                );
            }
            continue;
        }
        let progress = {
            let actions = PnpDeviceActions::of(&nt_handler.pnp_freeze);
            let Some(pending) = nt_handler.pending_driver_starts.get_mut(slot) else {
                continue;
            };
            if bootstrap_barrier == 2 {
                pending.batch.fail_unentered_bootstrap_barrier(
                    nt_status::NtStatus::INVALID_DEVICE_REQUEST,
                )
            } else {
                if flat_root_add_device_permit {
                    pending.batch.drive_flat_root_add_device(actions)
                } else {
                    pending.batch.drive_after_completion_pump(actions)
                }
            }
        };
        match progress {
            OwnedHostedPnpStartProgress::AwaitingCompletion => {
                if let Some(pending) = nt_handler.pending_driver_starts.get_mut(slot) {
                    let stage = pending.batch.wait_stage();
                    trace_pending_driver_start_wait(slot, pending, stage);
                }
            }
            OwnedHostedPnpStartProgress::Complete(result) => {
                let status = match result {
                    Ok(_) => nt_status::NtStatus::SUCCESS.raw() as u32,
                    Err(failure) => failure.status.raw() as u32,
                };
                let Some(mut pending) = nt_handler.pending_driver_starts.take(slot) else {
                    continue;
                };
                match &mut pending.owner {
                    PendingDriverStartOwner::CriticalChild { claim } => {
                        if let Some(claim) = claim.take() {
                            driver_launch::complete_hosted_critical_child_start(claim, status);
                        }
                    }
                    PendingDriverStartOwner::Boot { target, .. } => nt_handler
                        .boot_driver_start_reports
                        .merge(*target, pending.batch.report()),
                    PendingDriverStartOwner::User { request, reply } => {
                        let request = request.take();
                        let result_recorded = request.is_none_or(|request|
                            record_pending_start_result(
                                nt_handler, request, &mut pending.batch, status, false,
                            ));
                        let reply = reply.take();
                        if let Some(reply) = reply {
                            if result_recorded {
                                stage_start_terminal_reply(nt_handler, status, request, reply);
                            } else {
                                stage_start_missing_evidence(
                                    nt_handler, None, pending.batch, status, request, reply,
                                );
                            }
                        }
                    }
                }
                completed += 1;
            }
            OwnedHostedPnpStartProgress::OwnershipLost(failure) => {
                let status = failure.status.raw() as u32;
                let mut boot_report = None;
                let user = {
                    let Some(pending) = nt_handler.pending_driver_starts.get_mut(slot) else {
                        continue;
                    };
                    match &mut pending.owner {
                        PendingDriverStartOwner::CriticalChild { claim } => {
                            if let Some(claim) = claim.take() {
                                driver_launch::quarantine_hosted_critical_child_start(claim);
                            }
                            None
                        }
                        PendingDriverStartOwner::Boot {
                            target,
                            report_published,
                        } => {
                            if !*report_published {
                                boot_report = Some((*target, pending.batch.report()));
                                *report_published = true;
                            }
                            None
                        }
                        PendingDriverStartOwner::User { request, reply } => {
                            let can_complete = request.as_ref().copied().is_none_or(|identity|
                                nt_handler.pnp_start_device_calls.can_complete(identity));
                            Some((
                                request.take(),
                                reply.take(),
                                if can_complete { pending.batch.take_single_start_evidence() }
                                else { None },
                            ))
                        }
                    }
                };
                if let Some((target, report)) = boot_report {
                    nt_handler.boot_driver_start_reports.merge(target, report);
                }
                if let Some((request, reply, evidence)) = user {
                    let result_recorded = match (request, evidence) {
                        (None, _) => true,
                        (Some(request), Some(SingleStartEvidence::NotDispatched)) => nt_handler
                            .pnp_start_device_calls.complete_without_start_irp(request, status).is_ok(),
                        (Some(request), Some(SingleStartEvidence::Lifecycle { receipt })) =>
                            nt_handler.pnp_start_device_calls.complete_protocol_ownership_lost(
                                request, receipt.dispatch().canonical_irp_id, Some(receipt), status,
                            ).is_ok(),
                        (Some(request), Some(SingleStartEvidence::Dispatched { irp_id })) =>
                            nt_handler.pnp_start_device_calls.complete_ownership_lost(
                                request, irp_id, None, status,
                            ).is_ok(),
                        (Some(request), Some(SingleStartEvidence::OwnershipLost { irp_id, receipt })) =>
                            nt_handler.pnp_start_device_calls.complete_ownership_lost(
                                request, irp_id, receipt, status,
                            ).is_ok(),
                        _ => false,
                    };
                    if !result_recorded {
                        if let Some(reply) = reply {
                            if let Some(pending) = nt_handler.pending_driver_starts.take(slot) {
                                stage_start_missing_evidence(nt_handler, Some(pending.reservation),
                                    pending.batch, status, request, reply);
                            } else {
                                let mut reply = reply;
                                reply.send_attempted = true;
                                stage_start_terminal_reply(nt_handler, status, request, reply);
                            }
                        }
                        continue;
                    }
                    if let Some(reply) = reply {
                        stage_start_terminal_reply(nt_handler, status, request, reply);
                        completed += 1;
                    }
                }
            }
        }
    }
    completed
}

unsafe fn pending_pnp_operation_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    pending_pnp_operation_redrive_selected(nt_handler, None, false)
}

unsafe fn pending_pnp_operation_redrive_flat_root_selected(
    nt_handler: &mut ExecNtHandler,
    reservation: nt_driver_start::PendingOperationReservation,
) -> u64 {
    pending_pnp_operation_redrive_selected(nt_handler, Some(reservation), true)
}

unsafe fn settle_pending_raw_start(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    progress: RawPdoStartProgress,
) -> u64 {
    let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
        .and_then(|pending| pending.raw_start.as_mut()) else { return 0 };
    if raw.settlement.is_none() && !matches!(progress, RawPdoStartProgress::Awaiting) {
        raw.settlement = Some(RawStartSettlement::Observed(progress));
    }
    let Some(settlement) = raw.settlement.take() else { return 0 };
    let settlement = match settlement {
        RawStartSettlement::Observed(RawPdoStartProgress::Awaiting) => return 0,
        RawStartSettlement::Observed(RawPdoStartProgress::NotEntered { request, status }) => {
            let Some(request) = request else {
                raw.settlement = Some(RawStartSettlement::Observed(
                    RawPdoStartProgress::NotEntered { request: None, status },
                ));
                return 0;
            };
            let result = if status == 0 {
                nt_handler.pnp_start_device_calls.complete_protocol_without_start_irp(request, status)
            } else {
                nt_handler.pnp_start_device_calls.complete_without_start_irp(request, status)
            };
            if result.is_err() {
                nt_handler.pending_pnp_operations.get_mut(slot)
                    .and_then(|pending| pending.raw_start.as_mut())
                    .map(|raw| raw.settlement = Some(RawStartSettlement::Observed(
                        RawPdoStartProgress::NotEntered { request: Some(request), status },
                    )));
                return 0;
            }
            RawStartSettlement::LedgerRecorded { request, status, ownership_lost: false }
        }
        RawStartSettlement::Observed(RawPdoStartProgress::Complete { request, receipt, status }) => {
            let Some(request) = request else {
                nt_handler.pending_pnp_operations.get_mut(slot)
                    .and_then(|pending| pending.raw_start.as_mut())
                    .map(|raw| raw.settlement = Some(RawStartSettlement::LateReceipt(receipt)));
                return 0;
            };
            match nt_handler.pnp_start_device_calls
                .complete_lifecycle_retaining(request, receipt, status)
            {
                Ok(()) => RawStartSettlement::LedgerRecorded {
                    request, status, ownership_lost: false,
                },
                Err((_, receipt)) => {
                    nt_handler.pending_pnp_operations.get_mut(slot)
                        .and_then(|pending| pending.raw_start.as_mut())
                        .map(|raw| raw.settlement = Some(RawStartSettlement::Observed(
                            RawPdoStartProgress::Complete { request: Some(request), receipt, status },
                        )));
                    return 0;
                }
            }
        }
        RawStartSettlement::Observed(RawPdoStartProgress::OwnershipLost { request, irp_id, status }) => {
            if nt_handler.pnp_start_device_calls
                .complete_ownership_lost(request, irp_id, None, status).is_err()
            {
                nt_handler.pending_pnp_operations.get_mut(slot)
                    .and_then(|pending| pending.raw_start.as_mut())
                    .map(|raw| raw.settlement = Some(RawStartSettlement::Observed(
                        RawPdoStartProgress::OwnershipLost { request, irp_id, status },
                    )));
                return 0;
            }
            RawStartSettlement::LedgerRecorded { request, status, ownership_lost: true }
        }
        RawStartSettlement::Observed(RawPdoStartProgress::Released) => {
            let has_reply = nt_handler.pending_pnp_operations.get(slot)
                .and_then(|pending| pending.raw_start.as_ref())
                .is_some_and(|raw| raw.reply.is_some());
            if !has_reply {
                nt_handler.pending_pnp_operations.take(slot);
            } else {
                nt_handler.pending_pnp_operations.get_mut(slot)
                    .and_then(|pending| pending.raw_start.as_mut())
                    .map(|raw| raw.settlement = Some(RawStartSettlement::Observed(
                        RawPdoStartProgress::Released,
                    )));
            }
            return 0;
        }
        RawStartSettlement::LateReceipt(receipt) => {
            nt_handler.pending_pnp_operations.get_mut(slot)
                .and_then(|pending| pending.raw_start.as_mut())
                .map(|raw| raw.settlement = Some(RawStartSettlement::LateReceipt(receipt)));
            return 0;
        }
        recorded @ RawStartSettlement::LedgerRecorded { .. } => recorded,
    };
    let RawStartSettlement::LedgerRecorded { request, status, ownership_lost } = settlement
        else { return 0 };
    let reply = nt_handler.pending_pnp_operations.get_mut(slot)
        .and_then(|pending| pending.raw_start.as_mut())
        .and_then(|raw| raw.reply.take());
    let Some(mut reply) = reply else {
        if let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
            .and_then(|pending| pending.raw_start.as_mut()) {
            raw.settlement = Some(RawStartSettlement::LedgerRecorded {
                request, status, ownership_lost,
            });
        }
        return 0;
    };
    if reply.abandoned {
        reply.retire_delivery();
        let ledger_abandoned = nt_handler.pending_pnp_operations.get(slot)
            .and_then(|pending| pending.raw_start.as_ref())
            .is_some_and(|raw| raw.ledger_abandoned);
        let ledger_abandoned = if ledger_abandoned {
            true
        } else if nt_handler.pnp_start_device_calls.abandon(request).is_ok() {
            if let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
                .and_then(|pending| pending.raw_start.as_mut()) {
                raw.ledger_abandoned = true;
            }
            true
        } else {
            false
        };
        if !ledger_abandoned || (!reply.delivery_retired && !reply.send_succeeded) {
            if let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
                .and_then(|pending| pending.raw_start.as_mut()) {
                raw.reply = Some(reply);
                raw.settlement = Some(RawStartSettlement::LedgerRecorded {
                    request, status, ownership_lost,
                });
            }
            return 0;
        }
        if ownership_lost {
            if let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
                .and_then(|pending| pending.raw_start.as_mut()) {
                raw.settlement = None;
            }
        } else {
            nt_handler.pending_pnp_operations.take(slot);
        }
        return 0;
    }
    if !reply.send_succeeded {
        let _ = reply.send_once(nt_handler, status);
    }
    let sent = reply.send_succeeded;
    let reply_cap = reply.reply_cap;
    if let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
        .and_then(|pending| pending.raw_start.as_mut()) {
        raw.reply = Some(reply);
        raw.settlement = Some(RawStartSettlement::LedgerRecorded {
            request, status, ownership_lost,
        });
    }
    if !sent || !record_pending_start_reply(nt_handler, request, status, Some(reply_cap)) {
        return 0;
    }
    if ownership_lost {
        if let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
            .and_then(|pending| pending.raw_start.as_mut()) {
            raw.reply = None;
            raw.settlement = None;
        }
    } else {
        nt_handler.pending_pnp_operations.take(slot);
    }
    1
}

unsafe fn pending_pnp_operation_redrive_selected(
    nt_handler: &mut ExecNtHandler,
    selected: Option<nt_driver_start::PendingOperationReservation>,
    flat_root_add_device_permit: bool,
) -> u64 {
    let mut completed = 0u64;
    for slot in 0..nt_handler.pending_pnp_operations.slot_count() {
        if selected.is_some_and(|reservation| nt_handler.pending_pnp_operations
            .get(slot).is_none_or(|pending| pending.reservation != reservation))
        {
            continue;
        }
        let progress = {
            let actions = PnpDeviceActions::of(&nt_handler.pnp_freeze);
            let Some(pending) = nt_handler.pending_pnp_operations.get_mut(slot) else {
                continue;
            };
            if let Some(reply) = pending.raw_start.as_mut()
                .and_then(|raw| raw.reply.as_mut())
            {
                if !reply.receive_detached {
                    let _ = reply.publish_selector();
                }
            }
            if flat_root_add_device_permit {
                match &mut pending.operation {
                    OwnedPendingPnpOperation::Rebalance(batch) =>
                        match batch.drive_flat_root_add_device(actions) {
                            OwnedHostedPnpRebalanceProgress::AwaitingCompletion =>
                                OwnedPendingPnpOperationProgress::AwaitingCompletion,
                            OwnedHostedPnpRebalanceProgress::Complete(result) =>
                                OwnedPendingPnpOperationProgress::Complete(match result {
                                    Ok(_) => nt_status::NtStatus::SUCCESS.raw() as u32,
                                    Err(failure) => failure.status.raw() as u32,
                                }),
                            OwnedHostedPnpRebalanceProgress::OwnershipLost(failure) =>
                                OwnedPendingPnpOperationProgress::OwnershipLost(
                                    failure.status.raw() as u32),
                        },
                    OwnedPendingPnpOperation::Removal(_)
                    | OwnedPendingPnpOperation::RawStart(_)
                    | OwnedPendingPnpOperation::RawStartNoProvider
                    | OwnedPendingPnpOperation::RawStartUnroutable { .. } =>
                        OwnedPendingPnpOperationProgress::AwaitingCompletion,
                }
            } else {
                if pending.raw_start.as_ref()
                    .is_some_and(|raw| raw.settlement.is_some())
                {
                    OwnedPendingPnpOperationProgress::RawStart(RawPdoStartProgress::Awaiting)
                } else {
                    pending.operation.drive_after_completion_pump(actions)
                }
            }
        };
        match progress {
            OwnedPendingPnpOperationProgress::AwaitingCompletion => {}
            OwnedPendingPnpOperationProgress::Complete(status) => {
                let mut pending = nt_handler
                    .pending_pnp_operations
                    .take(slot)
                    .expect("completed PnP operation continuation disappeared");
                if let Some(reply) = pending.reply.take() {
                    pending_driver_start_reply_owner(
                        nt_handler,
                        reply.reply_cap,
                        reply.badge,
                        status,
                    );
                }
                completed = completed.saturating_add(1);
            }
            OwnedPendingPnpOperationProgress::OwnershipLost(status) => {
                let reply = nt_handler
                    .pending_pnp_operations
                    .get_mut(slot)
                    .and_then(|pending| pending.reply.take());
                if let Some(reply) = reply {
                    pending_driver_start_reply_owner(
                        nt_handler,
                        reply.reply_cap,
                        reply.badge,
                        status,
                    );
                    completed = completed.saturating_add(1);
                }
            }
            OwnedPendingPnpOperationProgress::RawStart(progress) => {
                completed = completed.saturating_add(
                    settle_pending_raw_start(nt_handler, slot, progress),
                );
            }
        }
    }
    completed
}

/// A claimed critical child keeps its exact START reservation across DriverEntry. The root
/// converts it to a START batch only after the load has truly settled.
pub(crate) struct PendingCriticalChildDriverLoad {
    claim: nt_pnp_manager::CriticalChildStartClaim,
    spec: DriverServiceLaunchSpec,
    reservation: nt_driver_start::PendingOperationReservation,
    operation: driver_launch::PendingDriverOperation,
    row_storage: alloc::boxed::Box<Option<PendingDriverStart>>,
}

/// Reserved is published before DriverEntry, so reentrant root work cannot consume its
/// capacity or reuse the slot while the native effect is still on the caller's stack.
pub(crate) enum CriticalChildDriverLoadSlot {
    Vacant,
    Reserved,
    Pending(PendingCriticalChildDriverLoad),
    /// The exact START row refused its reserved table generation after DriverEntry or
    /// AddDevice. Keep its batch and claim; no sibling can reinterpret this result.
    UnpublishedStart(alloc::boxed::Box<Option<PendingDriverStart>>),
    /// The batch completed but cancellation refused its exact reservation. Retain both
    /// the batch and claim; its result cannot be reported until ownership is reconciled.
    CompletedReservation {
        row: alloc::boxed::Box<Option<PendingDriverStart>>,
        status: u32,
    },
    /// A terminal load could not cancel its exact START reservation. Keep the claim and
    /// observed status without publishing it as a terminal critical-child result.
    FailedReservation {
        claim: nt_pnp_manager::CriticalChildStartClaim,
        reservation: nt_driver_start::PendingOperationReservation,
        status: nt_status::NtStatus,
    },
    /// A retained load returned the wrong typed terminal. Keep its exact START claim and
    /// observed result without inventing a load status or admitting a sibling child.
    TypedMismatch {
        claim: nt_pnp_manager::CriticalChildStartClaim,
        reservation: nt_driver_start::PendingOperationReservation,
        spec: DriverServiceLaunchSpec,
        result: Result<(), nt_status::NtStatus>,
    },
}

fn reserve_critical_child_load_slot(nt_handler: &mut ExecNtHandler) -> Result<usize, ()> {
    if let Some(index) = nt_handler.pending_critical_child_loads.iter()
        .position(|slot| matches!(slot, CriticalChildDriverLoadSlot::Vacant)) {
        nt_handler.pending_critical_child_loads[index] = CriticalChildDriverLoadSlot::Reserved;
        return Ok(index);
    }
    nt_handler.pending_critical_child_loads.try_reserve(1).map_err(|_| ())?;
    let index = nt_handler.pending_critical_child_loads.len();
    nt_handler.pending_critical_child_loads.push(CriticalChildDriverLoadSlot::Reserved);
    Ok(index)
}

static CRITICAL_CHILD_LOAD_PROGRESS_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

struct CriticalChildLoadProgressGuard;

impl CriticalChildLoadProgressGuard {
    fn enter() -> Option<Self> {
        (!CRITICAL_CHILD_LOAD_PROGRESS_ACTIVE.swap(true, Ordering::AcqRel)).then_some(Self)
    }
}

impl Drop for CriticalChildLoadProgressGuard {
    fn drop(&mut self) {
        CRITICAL_CHILD_LOAD_PROGRESS_ACTIVE.store(false, Ordering::Release);
    }
}

unsafe fn fail_critical_child_driver_load(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    claim: nt_pnp_manager::CriticalChildStartClaim,
    reservation: nt_driver_start::PendingOperationReservation,
    status: nt_status::NtStatus,
) {
    if nt_handler.pending_driver_starts.cancel(reservation).is_ok() {
        nt_handler.pending_critical_child_loads[slot] = CriticalChildDriverLoadSlot::Vacant;
        driver_launch::complete_hosted_critical_child_start(claim, status.raw() as u32);
    } else {
        nt_handler.pending_critical_child_loads[slot] =
            CriticalChildDriverLoadSlot::FailedReservation { claim, reservation, status };
    }
}

unsafe fn finish_critical_child_driver_load(
    nt_handler: &mut ExecNtHandler,
    slot: usize,
    claim: nt_pnp_manager::CriticalChildStartClaim,
    reservation: nt_driver_start::PendingOperationReservation,
    spec: DriverServiceLaunchSpec,
    mut row_storage: alloc::boxed::Box<Option<PendingDriverStart>>,
) {
    let Some((driver_id, ready_for_pnp)) =
        driver_launch::loaded_driver_pnp_start_context(&spec.driver_object_path) else {
        fail_critical_child_driver_load(nt_handler, slot, claim, reservation,
            nt_status::NtStatus::DEVICE_NOT_READY);
        return;
    };
    if !ready_for_pnp {
        fail_critical_child_driver_load(nt_handler, slot, claim, reservation,
            nt_status::NtStatus::DEVICE_NOT_READY);
        return;
    }
    let mut batch = OwnedHostedPnpStartBatch::new_for_driver(
        driver_id, ready_for_pnp, spec, HostedPnpStartOptions::demand_start(),
    );
    match batch.drive(PnpDeviceActions::of(&nt_handler.pnp_freeze)) {
        OwnedHostedPnpStartProgress::Complete(result) => {
            let status = result.map(|_| 0).unwrap_or_else(|failure| failure.status.raw() as u32);
            if nt_handler.pending_driver_starts.cancel(reservation).is_ok() {
                nt_handler.pending_critical_child_loads[slot] = CriticalChildDriverLoadSlot::Vacant;
                driver_launch::complete_hosted_critical_child_start(claim, status);
            } else {
                *row_storage = Some(PendingDriverStart {
                    batch, reservation, bootstrap_predecessors: alloc::vec::Vec::new(),
                    owner: PendingDriverStartOwner::CriticalChild { claim: Some(claim) },
                    observed_wait_stage: None,
                });
                nt_handler.pending_critical_child_loads[slot] =
                    CriticalChildDriverLoadSlot::CompletedReservation {
                        row: row_storage, status,
                    };
            }
        }
        OwnedHostedPnpStartProgress::AwaitingCompletion => {
            *row_storage = Some(PendingDriverStart {
                batch, reservation, bootstrap_predecessors: alloc::vec::Vec::new(),
                owner: PendingDriverStartOwner::CriticalChild { claim: Some(claim) },
                observed_wait_stage: None,
            });
            nt_handler.pending_critical_child_loads[slot] =
                match nt_handler.pending_driver_starts.publish_from(reservation, &mut row_storage) {
                    Ok(_) => CriticalChildDriverLoadSlot::Vacant,
                    Err(_) => CriticalChildDriverLoadSlot::UnpublishedStart(row_storage),
                };
        }
        OwnedHostedPnpStartProgress::OwnershipLost(_) => {
            driver_launch::quarantine_hosted_critical_child_start(claim);
            *row_storage = Some(PendingDriverStart {
                batch, reservation, bootstrap_predecessors: alloc::vec::Vec::new(),
                owner: PendingDriverStartOwner::CriticalChild { claim: None },
                observed_wait_stage: None,
            });
            nt_handler.pending_critical_child_loads[slot] =
                match nt_handler.pending_driver_starts.publish_from(reservation, &mut row_storage) {
                    Ok(_) => CriticalChildDriverLoadSlot::Vacant,
                    Err(_) => CriticalChildDriverLoadSlot::UnpublishedStart(row_storage),
                };
        }
    }
}

unsafe fn redrive_pending_critical_child_loads(nt_handler: &mut ExecNtHandler) -> u64 {
    if hosted_pnp_start::hosted_start_batch_drive_active() {
        return 0;
    }
    let Some(_guard) = CriticalChildLoadProgressGuard::enter() else {
        return 0;
    };
    let mut settled = 0u64;
    for index in 0..nt_handler.pending_critical_child_loads.len() {
        if !matches!(&nt_handler.pending_critical_child_loads[index],
            CriticalChildDriverLoadSlot::Pending(_)) {
            continue;
        }
        let CriticalChildDriverLoadSlot::Pending(mut pending) = core::mem::replace(
            &mut nt_handler.pending_critical_child_loads[index],
            CriticalChildDriverLoadSlot::Reserved,
        ) else { unreachable!("inspected critical-child load slot changed") };
        match pending.operation.poll() {
            driver_launch::DriverOperationProgress::Pending(operation) => {
                pending.operation = operation;
                assert!(matches!(&nt_handler.pending_critical_child_loads[index],
                    CriticalChildDriverLoadSlot::Reserved));
                nt_handler.pending_critical_child_loads[index] =
                    CriticalChildDriverLoadSlot::Pending(pending);
            }
            driver_launch::DriverOperationProgress::LoadDone(result) => {
                // The reserved slot remains owned while the START batch may reenter root work.
                assert!(matches!(&nt_handler.pending_critical_child_loads[index],
                    CriticalChildDriverLoadSlot::Reserved));
                if result.is_ok() {
                    finish_critical_child_driver_load(nt_handler, index, pending.claim,
                        pending.reservation, pending.spec, pending.row_storage);
                } else {
                    let status = result.err().expect("checked failed critical load");
                    fail_critical_child_driver_load(nt_handler, index, pending.claim,
                        pending.reservation, status);
                }
                settled += 1;
            }
            driver_launch::DriverOperationProgress::UnloadDone(result) => {
                driver_launch::quarantine_hosted_critical_child_start(pending.claim);
                nt_handler.pending_critical_child_loads[index] =
                    CriticalChildDriverLoadSlot::TypedMismatch {
                        claim: pending.claim,
                        reservation: pending.reservation,
                        spec: pending.spec,
                        result,
                    };
                print_str(b"[pnp-critical-start] mismatched load outcome retained\n");
            }
        }
    }
    settled
}

unsafe fn start_committed_critical_children(nt_handler: &mut ExecNtHandler) -> u64 {
    // A synchronous boot/config batch may reenter this pump between AddDevice and START,
    // before its continuation has been published in pending_driver_starts.
    if hosted_pnp_start::hosted_start_batch_drive_active() {
        return 0;
    }
    let Some(_guard) = CriticalChildLoadProgressGuard::enter() else {
        return 0;
    };
    let Some(mount) = LIVE_CONFIG_MANAGER_SYSTEM_MOUNT else {
        return 0;
    };
    let mut progress = 0u64;
    for _ in 0..8 {
        // A terminal bus START can queue its initial relations during the redrive above or
        // during an earlier iteration. Admit no sibling START before that query dispatches.
        if driver_launch::hosted_bus_relation_pending() {
            break;
        }
        let claim = match driver_launch::claim_hosted_critical_child_start_ready(
            mount.identity_token(),
            |key, instance| !nt_handler.pending_driver_starts.occupied_slots().any(|slot| {
                nt_handler.pending_driver_starts.get(slot).is_some_and(|pending| {
                    pending.batch.owns_current_bus_child(instance, key.child().pdo_object_id())
                })
            }) && !nt_handler.pending_critical_child_loads.iter().any(|slot| {
                match slot {
                    CriticalChildDriverLoadSlot::Pending(pending) => pending.spec.devnodes.iter()
                        .any(|devnode| devnode.instance_id.eq_ignore_ascii_case(instance)),
                    CriticalChildDriverLoadSlot::Vacant => false,
                    // A refused reservation retains an exact claim or batch. Fence new
                    // critical children until that ownership is reconciled.
                    CriticalChildDriverLoadSlot::Reserved
                    | CriticalChildDriverLoadSlot::UnpublishedStart(_)
                    | CriticalChildDriverLoadSlot::CompletedReservation { .. }
                    | CriticalChildDriverLoadSlot::FailedReservation { .. }
                    | CriticalChildDriverLoadSlot::TypedMismatch { .. } => true,
                }
            }),
        ) {
            Ok(Some(claim)) => claim,
            Ok(None) => break,
            Err(nt_pnp_manager::CriticalChildStartError::StalePublication) => {
                progress += 1;
                continue;
            }
            Err(_) => break,
        };
        let instance = driver_launch::hosted_critical_child_instance_id(claim)
            .expect("critical child claim lost its instance identity");
        print_str(b"[pnp-critical-start] instance=");
        print_str(instance.as_bytes());
        print_str(b"\n");
        let state = driver_launch::hosted_pnp_device_state_for_instance(instance);
        match nt_pnp_manager::existing_device_start_disposition(state) {
            nt_pnp_manager::ExistingDeviceStartDisposition::AlreadyStarted => {
                driver_launch::complete_hosted_critical_child_start(claim, 0);
                progress += 1;
                continue;
            }
            nt_pnp_manager::ExistingDeviceStartDisposition::Busy => {
                driver_launch::complete_hosted_critical_child_start(
                    claim,
                    nt_status::NtStatus::DEVICE_BUSY.raw() as u32,
                );
                progress += 1;
                continue;
            }
            nt_pnp_manager::ExistingDeviceStartDisposition::NoSuchDevice => {
                driver_launch::complete_hosted_critical_child_start(claim, 0xC000_000E);
                progress += 1;
                continue;
            }
            nt_pnp_manager::ExistingDeviceStartDisposition::RequiresAction => {}
        }
        progress += 1;
        let spec = match live_config_existing_device_launch_spec(instance, SERVICE_DEMAND_START, false) {
            Ok(spec) if spec.class == driver_launch::DriverClass::Device && spec.devnodes.len() == 1 => spec,
            Ok(_) => {
                driver_launch::complete_hosted_critical_child_start(
                    claim,
                    nt_status::NtStatus::INVALID_PARAMETER.raw() as u32,
                );
                continue;
            }
            Err(status) => {
                driver_launch::complete_hosted_critical_child_start(claim, status as u32);
                continue;
            }
        };
        let load_slot = match reserve_critical_child_load_slot(nt_handler) {
            Ok(slot) => slot,
            Err(()) => {
                driver_launch::complete_hosted_critical_child_start(
                    claim, nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw() as u32,
                );
                continue;
            }
        };
        // The row's durable storage is reserved before DriverEntry or AddDevice. A later
        // pending/refused START can move into this page without allocating after effects.
        let Some(row_storage) = crate::boot_launch_controller::reserve_pending_start_row() else {
            nt_handler.pending_critical_child_loads[load_slot] = CriticalChildDriverLoadSlot::Vacant;
            driver_launch::complete_hosted_critical_child_start(
                claim, nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw() as u32,
            );
            continue;
        };
        let reservation = match nt_handler.pending_driver_starts.reserve() {
            Ok(reservation) => reservation,
            Err(_) => {
                nt_handler.pending_critical_child_loads[load_slot] = CriticalChildDriverLoadSlot::Vacant;
                driver_launch::complete_hosted_critical_child_start(
                    claim,
                    nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw() as u32,
                );
                continue;
            }
        };
        if driver_launch::loaded_driver_pnp_start_context(&spec.driver_object_path).is_some() {
            finish_critical_child_driver_load(nt_handler, load_slot, claim, reservation, spec,
                row_storage);
            continue;
        }
        if driver_launch::driver_id_by_name(&spec.driver_object_path).is_some() {
            fail_critical_child_driver_load(nt_handler, load_slot, claim, reservation,
                nt_status::NtStatus::DEVICE_NOT_READY);
            continue;
        }
        let Some(fs) = exec_fs() else {
            fail_critical_child_driver_load(nt_handler, load_slot, claim, reservation,
                nt_status::NtStatus::OBJECT_NAME_NOT_FOUND);
            continue;
        };
        // The exact slot was published before DriverEntry. Reentrant root work cannot
        // steal its capacity or claim identity.
        let load = driver_launch::begin_load_driver(
            &fs, &spec.image_path, spec.class, &spec.driver_object_path,
            initial_system_driver_caller(),
        );
        match driver_launch::PendingDriverOperation::try_load(load) {
            Ok(operation) => nt_handler.pending_critical_child_loads[load_slot] =
                CriticalChildDriverLoadSlot::Pending(PendingCriticalChildDriverLoad {
                    claim, spec, reservation, operation, row_storage,
                }),
            Err(Ok(_)) => {
                finish_critical_child_driver_load(nt_handler, load_slot, claim, reservation, spec,
                    row_storage);
            }
            Err(Err(status)) => {
                fail_critical_child_driver_load(nt_handler, load_slot, claim, reservation, status);
            }
        }
    }
    progress
}

/// An exact native settlement may resolve a mounted backend after its first service pass.
/// Admit one follow-up backend pass while all queue and provider borrows are released.
fn service_mounted_native_blocks_and_redrive_backends() -> u64 {
    let native_blocks = driver_launch::service_mounted_native_blocks() as u64;
    if native_blocks == 0 { return 0; }
    native_blocks.saturating_add(driver_launch::service_pending_file_backends() as u64)
}

/// Advance hosted I/O, driver, File, and LPC owners after the current syscall.
/// Keep the original ordering and retry-flag claim.
unsafe fn redrive_global_post_syscall_work(nt_handler: &mut ExecNtHandler) {
    use crate::reply_tail_step_census::{begin, end, Step};
    let t = begin();
    let _ = end(Step::LifecyclePump, t, driver_launch::pump_hosted_file_lifecycle());
    let t = begin();
    let activated = end(Step::Dpcs, t, driver_launch::drain_hosted_driver_dpcs());
    let hosted_io_progress = pump_hosted_io_and_redrive_driver_starts(
        activated,
        nt_handler,
    );
    if hosted_io_progress != 0
        || FILE_IO_DELIVERY_RETRY_PENDING.swap(false, Ordering::AcqRel)
    {
        let t = begin();
        let delivered = pending_file_io_redrive_all(nt_handler);
        let cleaned = file_cleanup_redrive_all(nt_handler);
        let pumped = driver_launch::pump_hosted_file_lifecycle() as u64;
        end(Step::ProgressFileRedrive, t, delivered + cleaned + pumped);
    }
    if nt_handler.pipe_endpoint_progress || hosted_io_progress != 0 {
        let t = begin();
        let _ = end(Step::PipeFileRedrive, t, pending_file_io_redrive_all(nt_handler));
    }
    // Cancellation drains are ordered after the original IRP owners. A waiter becomes
    // runnable only once generic/LISTEN publication has ACKed and removed every exact
    // manager IRP for its File and requestor thread.
    let t = begin();
    let _ = end(Step::IrpDrain, t, file_irp_drain_redrive_all(nt_handler));
    if nt_handler.lpc_endpoint_progress {
        let t = begin();
        let _ = end(Step::LpcEndpoint, t, lpc_endpoint_redrive_all(nt_handler));
    }
    let t = begin();
    let _ = end(Step::LpcConnect, t, lpc_connect_completion_drain(nt_handler));
}

// Callers execute DPCs before borrowing the handler and pass only the completed work count.
unsafe fn pump_hosted_io_and_redrive_driver_starts(
    activated: u64,
    nt_handler: &mut ExecNtHandler,
) -> u64 {
    use crate::reply_tail_step_census::{begin, end, Step};
    let t = begin();
    let retired = end(Step::FileRetirements, t, driver_launch::drain_hosted_file_retirements());
    let t = begin();
    let video_retired =
        end(Step::VideoRetirements, t, crate::video_device::drain_video_file_retirements());
    let t = begin();
    let serviced = end(Step::Backends, t, driver_launch::service_pending_file_backends() as u64);
    let (native_blocks, pumped) = nt_hosted_runtime::service_mounted_around_io_pump(
        || {
            let t = begin();
            end(Step::NativeBlocks, t, service_mounted_native_blocks_and_redrive_backends())
        },
        || {
            let t = begin();
            end(Step::IoCompletions, t, driver_launch::pump_hosted_io_completions())
        },
        driver_launch::mounted_native_physical_irp_pending,
    );
    let overlay_probe = crate::mounted_volume_ingress_probe::redrive_overlay_probe_retirement();
    if crate::config_manager_take_device_action_wake() {
        nt_handler.pnp_signal_pending_action();
    }
    let boot_launch = nt_handler.boot_launch_controller.drive(
        &mut nt_handler.pending_driver_starts, true, true,
    );
    let t = begin();
    let load_starts = pending_start_driver_load_redrive_all(nt_handler);
    let batch_starts = pending_driver_start_redrive_all(nt_handler);
    // A load or START batch can become terminal in this turn. Settle its retained Reply before
    // a receive can block with no further wake source.
    let terminal_starts = pending_start_driver_load_redrive_all(nt_handler);
    let terminal_after_batch = pending_start_driver_load_redrive_all(nt_handler);
    let driver_starts = end(Step::DriverStarts, t, load_starts
        .saturating_add(batch_starts)
        .saturating_add(terminal_starts)
        .saturating_add(terminal_after_batch)
        .saturating_add(crate::native_driver_wall_transfer::redrive(nt_handler)));
    let t = begin();
    let critical_children = end(Step::CriticalChildren, t,
        redrive_pending_critical_child_loads(nt_handler)
            .saturating_add(start_committed_critical_children(nt_handler)));
    let t = begin();
    let pnp_operations = end(Step::PnpOperations, t, pending_pnp_operation_redrive_all(nt_handler));
    let mut progress = activated
        .saturating_add(retired)
        .saturating_add(video_retired)
        .saturating_add(serviced)
        .saturating_add(native_blocks)
        .saturating_add(pumped)
        .saturating_add(overlay_probe)
        .saturating_add(boot_launch)
        .saturating_add(driver_starts)
        .saturating_add(critical_children)
        .saturating_add(pnp_operations);
    // Deferred bus relations can load another boot-start driver after the initial plan loop.
    // Dispatch boot callbacks only at a turn with no relation or START admission in flight;
    // keep the boot phase open so a later exact registration is still owned and dispatched.
    let t = begin();
    let before_callbacks = progress;
    if !hosted_pnp_start::hosted_start_batch_drive_active()
        && !driver_launch::hosted_bus_relation_pending()
        && !driver_launch::hosted_critical_child_start_pending()
        && nt_handler.boot_launch_controller.finished()
        && !nt_handler.pending_critical_child_loads.iter().any(|slot|
            !matches!(slot, CriticalChildDriverLoadSlot::Vacant))
        && nt_handler.pending_driver_starts.occupied_slots().next().is_none()
        && nt_handler.pending_start_driver_loads.iter()
            .all(|slot| !matches!(slot, StartDriverLoadSlot::Pending(_)))
        && nt_handler.pending_pnp_operations.occupied_slots().next().is_none()
    {
        progress = progress.saturating_add(
            driver_launch::run_pending_boot_callbacks()
                .expect("boot driver reinitialization lost its exact callback terminal") as u64,
        );
        progress = progress.saturating_add(
            driver_launch::run_pending_ordinary_callbacks()
                .expect("driver reinitialization lost its exact callback terminal") as u64,
        );
    }
    end(Step::ReinitCallbacks, t, progress != before_callbacks);
    if progress != 0 {
        FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
    }
    rearm_requested_mounted_native_timer(nt_handler);
    progress
}

fn pending_driver_start_redrive_needed(nt_handler: &ExecNtHandler) -> bool {
    let driver_start = nt_handler
        .pending_driver_starts
        .occupied_slots()
        .any(|slot| {
            nt_handler
                .pending_driver_starts
                .get(slot)
                .is_some_and(|pending| pending.batch.needs_completion_redrive())
        });
    driver_start
        || !nt_handler.boot_launch_controller.finished()
        || nt_handler.pending_critical_child_loads.iter().any(|slot|
            matches!(slot, CriticalChildDriverLoadSlot::Pending(_)))
        || nt_handler
            .pending_pnp_operations
            .occupied_slots()
            .any(|slot| {
                nt_handler
                    .pending_pnp_operations
                    .get(slot)
                    .is_some_and(|pending| pending.operation.needs_completion_redrive()
                        || pending.raw_start.as_ref().is_some_and(|raw|
                            raw.settlement.as_ref().is_some_and(|settlement|
                                !matches!(settlement, RawStartSettlement::LateReceipt(_)))))
            })
}

fn pending_driver_start_reports_snapshot(nt_handler: &ExecNtHandler) -> BootDriverStartReports {
    let mut reports = nt_handler.boot_driver_start_reports;
    for slot in nt_handler.pending_driver_starts.occupied_slots() {
        let Some(pending) = nt_handler.pending_driver_starts.get(slot) else {
            continue;
        };
        let PendingDriverStartOwner::Boot {
            target,
            report_published,
        } = &pending.owner
        else {
            continue;
        };
        if !*report_published {
            reports.merge(*target, pending.batch.report());
        }
    }
    reports
}

pub(crate) unsafe fn pending_driver_start_abandon_thread(
    nt_handler: &mut ExecNtHandler,
    tid: u64,
) -> u64 {
    let mut abandoned = 0u64;
    for slot in 0..nt_handler.pending_start_driver_loads.len() {
        let request = {
            let Some(StartDriverLoadSlot::Pending(owner)) =
                nt_handler.pending_start_driver_loads.get_mut(slot) else { continue };
            let (request, reply) = match owner.as_mut() {
                PendingStartDriverLoad::Loading { request, reply, .. }
                | PendingStartDriverLoad::BatchDriving { request, reply, .. }
                | PendingStartDriverLoad::Terminal { request, reply, .. }
                | PendingStartDriverLoad::BarrierTerminal { request, reply, .. }
                | PendingStartDriverLoad::CancelTerminal { request, reply, .. }
                | PendingStartDriverLoad::EvidenceMissing { request, reply, .. }
                | PendingStartDriverLoad::InvalidLoadOutcome { request, reply, .. } =>
                    (request.as_ref().copied(), reply),
                PendingStartDriverLoad::Unpublished(pending) => {
                    let Some(pending) = pending.as_mut() else { continue };
                    match &mut pending.owner {
                        PendingDriverStartOwner::User { request, reply: Some(reply) } =>
                            (request.as_ref().copied(), reply),
                        _ => continue,
                    }
                }
            };
            if reply.tid != tid || reply.abandoned { continue; }
            reply.retire_delivery();
            request
        };
        if let Some(request) = request {
            let _ = nt_handler.pnp_start_device_calls.abandon(request);
        }
        abandoned = abandoned.saturating_add(1);
    }
    for slot in 0..nt_handler.pending_driver_starts.slot_count() {
        let matches = nt_handler
            .pending_driver_starts
            .get(slot)
            .is_some_and(|pending| {
                matches!(
                    &pending.owner,
                    PendingDriverStartOwner::User {
                        request: Some(_),
                        reply: Some(reply),
                    } if reply.tid == tid && reply.reply_cap != 0 && !reply.abandoned
                )
            });
        if !matches {
            continue;
        }
        let request = {
            let pending = nt_handler
                .pending_driver_starts
                .get_mut(slot)
                .expect("matched StartDevice owner disappeared during abandonment");
            let PendingDriverStartOwner::User { request, reply } = &mut pending.owner else {
                unreachable!()
            };
            let request = request.as_ref().copied();
            if let Some(reply) = reply.as_mut() { reply.retire_delivery(); }
            request
        };
        if let Some(request) = request {
            let _ = nt_handler.pnp_start_device_calls.abandon(request);
        }
        abandoned += 1;
    }
    for slot in 0..nt_handler.pending_pnp_operations.slot_count() {
        let raw_request = nt_handler.pending_pnp_operations.get_mut(slot)
            .and_then(|pending| {
                let raw = pending.raw_start.as_mut()?;
                let reply = raw.reply.as_mut()?;
                if reply.tid != tid || reply.abandoned { return None; }
                reply.retire_delivery();
                let request = match raw.settlement.as_ref() {
                    Some(RawStartSettlement::Observed(RawPdoStartProgress::NotEntered { request, .. }))
                    | Some(RawStartSettlement::Observed(RawPdoStartProgress::Complete { request, .. })) => *request,
                    Some(RawStartSettlement::Observed(RawPdoStartProgress::OwnershipLost { request, .. }))
                    | Some(RawStartSettlement::LedgerRecorded { request, .. }) => Some(*request),
                    _ => match &pending.operation {
                        OwnedPendingPnpOperation::RawStart(start) => start.request_identity(),
                        OwnedPendingPnpOperation::RawStartUnroutable { request, .. } => *request,
                        _ => None,
                    },
                };
                Some(request)
            });
        if let Some(request) = raw_request {
            if let Some(request) = request {
                if nt_handler.pnp_start_device_calls.abandon(request).is_ok() {
                    if let Some(raw) = nt_handler.pending_pnp_operations.get_mut(slot)
                        .and_then(|pending| pending.raw_start.as_mut()) {
                        raw.ledger_abandoned = true;
                    }
                }
            }
            abandoned = abandoned.saturating_add(1);
            continue;
        }
        let matches = nt_handler
            .pending_pnp_operations
            .get(slot)
            .and_then(|pending| pending.reply.as_ref())
            .is_some_and(|reply| reply.tid == tid && reply.reply_cap != 0);
        if !matches {
            continue;
        }
        let (reply, raw_request) = {
            let pending = nt_handler.pending_pnp_operations.get_mut(slot)
                .expect("PnP operation owner disappeared during abandonment");
            let request = match &mut pending.operation {
                OwnedPendingPnpOperation::RawStart(start) => start.request_identity(),
                OwnedPendingPnpOperation::RawStartUnroutable { request, .. } => *request,
                OwnedPendingPnpOperation::Rebalance(_) | OwnedPendingPnpOperation::Removal(_)
                | OwnedPendingPnpOperation::RawStartNoProvider => None,
            };
            let reply = pending.reply.take()
                .expect("PnP operation reply disappeared during abandonment");
            (reply, request)
        };
        if let Some(request) = raw_request {
            let _ = nt_handler.pnp_start_device_calls.abandon(request);
        }
        let cap = reply.reply_cap;
        let cancelled = cancel_parked_reply_transport(cap);
        if cancelled {
            release_reply_pool_cap(cap);
        }
        thread_wait_state_clear_badge(reply.badge);
        abandoned = abandoned.saturating_add(1);
    }
    abandoned
}

pub(crate) fn print_pending_file_route(route: nt_io_manager::PendingFileRoute) {
    use nt_io_manager::{LocalFileObject, PendingFileRoute};
    match route {
        PendingFileRoute::Hosted(id) => {
            print_str(b"hosted/");
            print_u64(id);
        }
        PendingFileRoute::Local(LocalFileObject::ReadonlyFile(id)) => {
            print_str(b"readonly-file/");
            print_u64(u64::from(id));
        }
        PendingFileRoute::Local(LocalFileObject::Overlay(id)) => {
            print_str(b"overlay/");
            print_u64(id);
        }
    }
}

enum PendingFileTransferClaim {
    Ordinary(nt_io_manager::PendingFileIoReservation),
    Basic(nt_io_manager::PendingBasicPrimaryReservation),
}

unsafe fn pending_file_io_transfer(
    mut pending: nt_io_manager::PendingFileIo,
    wait_for_completion: bool,
    reservation: PendingFileTransferClaim,
    basic_owner: Option<nt_io_manager::PendingBasicPreparedOwner<crate::writable_fs::BasicFileReference>>,
    basic_sidecar: Option<nt_io_manager::PendingBasicPreparedReservation>,
    basic_reply: Option<crate::root_reply_park::RootReplyReservation>,
    native_call_transport: bool,
    resume_ip: u64,
    sp: u64,
    flags: u64,
) -> nt_io_manager::PendingFileIoIdentity {
    fn commit_error_code(error: nt_io_manager::PendingFileIoParkError) -> u64 {
        match error {
            nt_io_manager::PendingFileIoParkError::StaleReservation => 1,
            nt_io_manager::PendingFileIoParkError::OccupiedReservation => 2,
            nt_io_manager::PendingFileIoParkError::InvalidRecord => 3,
            nt_io_manager::PendingFileIoParkError::DuplicateIrp => 4,
        }
    }

    unsafe fn commit_or_panic(
        table: &mut nt_io_manager::PendingFileIoTable,
        reservation: PendingFileTransferClaim,
        pending: nt_io_manager::PendingFileIo,
        basic_owner: Option<nt_io_manager::PendingBasicPreparedOwner<crate::writable_fs::BasicFileReference>>,
        basic_sidecar: Option<nt_io_manager::PendingBasicPreparedReservation>,
        synchronous: bool,
    ) -> nt_io_manager::PendingFileIoIdentity {
        let reservation = match reservation {
            PendingFileTransferClaim::Basic(primary) => {
                if let Some(owner) = basic_owner {
                    let sidecar = basic_sidecar
                        .expect("prepared Basic owner lost its pre-effect sidecar slot");
                    return native_basic_set_handoff::publish_basic_preflighted(
                        table, primary, sidecar, pending, owner,
                    );
                }
                assert!(basic_sidecar.is_none());
                // Preparation failed before any Basic metadata effect. The same primary's
                // inline shape and exact Reply were checked before File retain/reset.
                let identity = match table.try_park_basic_primary(primary, pending) {
                    Ok(identity) => identity,
                    Err((_, row, primary)) => {
                        print_str(b"[basic-inline-invariant] slot/reply=");
                        print_u64(primary.identity().slot() as u64);
                        print_str(b"/"); print_u64(row.reply_cap);
                        print_str(b"\n");
                        core::mem::forget(primary);
                        panic!("preflighted Basic inline owner changed before commit");
                    }
                };
                crate::pending_file_caller::publish_identity(identity, pending);
                return identity;
            }
            PendingFileTransferClaim::Ordinary(reservation) => reservation,
        };
        let error = match table.park_reserved(reservation, pending) {
            Ok(_) => {
                crate::pending_file_caller::publish(reservation, pending);
                assert!(basic_sidecar.is_none());
                return reservation.identity();
            }
            Err(error) => error,
        };
        assert!(basic_sidecar.is_none());
        print_str(b"[pending-file-owner] commit rejected error/file/irp/major/pi/tid/badge/sync/reply=");
        print_u64(commit_error_code(error));
        print_str(b"/");
        print_pending_file_route(pending.route);
        print_str(b"/");
        print_u64(pending.irp_id);
        print_str(b"/");
        print_u64(pending.major as u64);
        print_str(b"/");
        print_u64(pending.pi as u64);
        print_str(b"/");
        print_u64(pending.tid);
        print_str(b"/");
        print_u64(pending.badge);
        print_str(b"/");
        print_u64(synchronous as u64);
        print_str(b"/");
        print_u64(pending.reply_required as u64);
        print_str(b" output/iosb/apc/iocp/event=0x");
        print_hex((pending.output_va >> 32) as u32);
        print_hex(pending.output_va as u32);
        print_str(b"/0x");
        print_hex((pending.iosb_va >> 32) as u32);
        print_hex(pending.iosb_va as u32);
        print_str(b"/0x");
        print_hex((pending.apc_routine >> 32) as u32);
        print_hex(pending.apc_routine as u32);
        print_str(b"/");
        print_u64(pending.publish_iocp as u64);
        print_str(b"/");
        print_u64(pending.event_obj_idx);
        print_str(b"\n");
        panic!("pre-dispatch pending File reservation rejected its exact IRP");
    }

    // A preparked Reply belongs to the original native caller, not the timer or ingress
    // event that happens to redrive its File CREATE.
    if pending.reply_cap == 0 {
        pending.native_call_transport = native_call_transport;
    }
    if let Some(reply) = basic_reply {
        assert!(wait_for_completion && pending.reply_cap == 0);
        pending.reply_cap = reply.active();
        pending.reply_required = true;
        pending.resume_ip = resume_ip;
        pending.resume_sp = sp;
        pending.resume_flags = flags;
        let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
        let identity = commit_or_panic(table, reservation, pending, basic_owner,
            basic_sidecar, true);
        assert!(reply.commit(), "published Basic row lost its pre-reserved root Reply");
        return identity;
    }
    if !wait_for_completion {
        assert_eq!(pending.reply_cap, 0, "nonwaiting File transfer retained a parked Reply");
        let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
        return commit_or_panic(table, reservation, pending, basic_owner, basic_sidecar, false);
    }
    if pending.reply_cap != 0 {
        // The original caller already owns this saved Reply. A redriven CREATE must transfer
        // that exact capability to its reserved File owner, leaving the current ingress Reply
        // untouched. Validation also rejects an alias of the active main slot.
        parked_reply::validate_saved(pending.reply_cap)
            .expect("pending File transfer lost its preparked Reply");
        assert!(pending.reply_required);
        pending.resume_ip = resume_ip;
        pending.resume_sp = sp;
        pending.resume_flags = flags;
        let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
        return commit_or_panic(table, reservation, pending, basic_owner, basic_sidecar, true);
    }
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    assert_ne!(
        stolen, 0,
        "pending File reply cap disappeared after preflight"
    );
    let reply_park = root_reply_park::RootReplyPark::prepare()
        .expect("pending File reply-pool claim disappeared after preflight");
    pending.reply_cap = stolen;
    pending.reply_required = true;
    pending.resume_ip = resume_ip;
    pending.resume_sp = sp;
    pending.resume_flags = flags;
    let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
    let identity = commit_or_panic(table, reservation, pending, basic_owner, basic_sidecar, true);
    reply_park.commit();
    identity
}

unsafe fn file_irp_drain_transfer(
    mut pending: nt_io_manager::PendingFileIrpDrain,
    reservation: nt_io_manager::PendingFileIrpDrainReservation,
) {
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    assert_ne!(
        stolen, 0,
        "File IRP drain reply cap disappeared after preflight"
    );
    let reply_park = root_reply_park::RootReplyPark::prepare()
        .expect("File IRP drain reply-pool claim disappeared after preflight");
    pending.reply_cap = stolen;
    (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IRP_DRAINS))
        .park_reserved(reservation, pending)
        .expect("reserved File IRP drain owner rejected its exact continuation");
    reply_park.commit();
}

/// Transfer the final-handle `NtClose` reply only when its canonical File lifecycle still exists.
/// Inline CLEANUP/CLOSE completion retires the policy before this tail and therefore needs no park.
unsafe fn file_cleanup_wait_transfer(
    nt_handler: &mut ExecNtHandler,
    mut pending: nt_io_manager::PendingFileCleanupWait,
    reservation: nt_io_manager::PendingFileCleanupWaitReservation,
) -> bool {
    let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_CLEANUP_WAITS);
    if nt_handler.file_completion.io_mode(pending.file_id).is_err() {
        assert!(
            table.cancel_reservation(reservation),
            "inline File cleanup left a stale continuation reservation"
        );
        return false;
    }
    let stolen = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    assert_ne!(
        stolen, 0,
        "File cleanup reply cap disappeared after preflight"
    );
    let reply_park = root_reply_park::RootReplyPark::prepare()
        .expect("File cleanup reply-pool claim disappeared after preflight");
    pending.reply_cap = stolen;
    table
        .park_reserved(reservation, pending)
        .expect("reserved File cleanup owner rejected its exact continuation");
    reply_park.commit();
    true
}

unsafe fn pending_set_file_name_caller_is_live(
    handler: &ExecNtHandler,
    identity: nt_io_manager::PendingFileIoIdentity,
    pending: nt_io_manager::PendingFileIo,
) -> bool {
    (&*core::ptr::addr_of!(PENDING_FILE_IO))
        .get_exact(identity)
        .is_some_and(|live| live.irp_id == pending.irp_id && !live.consumer_abandoned)
        && crate::pending_file_caller::caller(identity, pending)
            .is_some_and(|caller| handler.set_file_name_caller_is_current(caller))
}

unsafe fn pending_file_native_caller(
    handler: &ExecNtHandler,
    identity: nt_io_manager::PendingFileIoIdentity,
    pending: nt_io_manager::PendingFileIo,
) -> Result<nt_process::native_handle::NativeHandleCaller, u32> {
    if !pending_set_file_name_caller_is_live(handler, identity, pending) {
        return Err(nt_status::NtStatus::CANCELLED.raw() as u32);
    }
    let caller = crate::pending_file_caller::caller(identity, pending)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    handler.pm.capture_native_handle_caller(caller.thread(), nt_types::AccessMode::KernelMode)
}

static NEXT_FILE_MODE_INPUT_PAGE_TOKEN: AtomicU64 = AtomicU64::new(1);

/// A routed page worker returns only to the exact FileMode input owner which admitted it.
/// The original Reply and File Busy remain in that row until normal terminal delivery.
pub(crate) unsafe fn file_mode_input_page_completed(
    identity: nt_io_manager::PendingFileIoIdentity, irp_id: u64, token: u64,
    pi: usize, page: u64, status: u32,
) -> bool {
    let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
    let exact = table.get_exact(identity).is_some_and(|pending| {
        pending.irp_id == irp_id && pending.pi as usize == pi
            && matches!(pending.operation,
                nt_io_manager::PendingFileIoOperation::OwnedModeInputCapture(input)
                if input.pending_token == token && input.pending_page == page)
    });
    if !exact || table.complete_mode_input_page_exact(identity, irp_id, page, token, status).is_none() {
        return false;
    }
    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
    true
}

/// Return true only after input capture becomes terminal or mode precommit. The row was parked
/// before this function can run; no routed source work is submitted by the native syscall entry.
unsafe fn redrive_file_mode_input(
    handler: &mut ExecNtHandler,
    identity: nt_io_manager::PendingFileIoIdentity,
    pending: nt_io_manager::PendingFileIo,
) -> bool {
    use nt_io_manager::PendingFileIoOperation::OwnedModeInputCapture;
    let OwnedModeInputCapture(input) = pending.operation else { return true; };
    macro_rules! table { () => { &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO) }; }
    if input.pending_token != 0 { return false; }
    if pending.consumer_abandoned || pending.reply_cap == 0 {
        return table!().fail_mode_input_exact(identity, pending.irp_id, nt_fs::STATUS_CANCELLED).is_some();
    }
    let pi = pending.pi as usize;
    let current = handler.capture_thread_process_identity(pi, pending.tid);
    let caller_live = crate::pending_file_caller::caller(identity, pending)
        .is_some_and(|caller| handler.validate_provider_logical_caller(caller));
    if current.is_none() || !caller_live {
        return table!().fail_mode_input_exact(identity, pending.irp_id, nt_fs::STATUS_INVALID_HANDLE).is_some();
    }
    let step = with_pagein_caller_target_context(
        handler, pi, pi, pending.tid, pending.badge,
        pending.resume_ip, pending.resume_sp, pending.resume_flags,
        pending.native_call_transport, 0,
        |handler| {
            if !input.signal_reset {
                let result = match pending.route {
                    nt_io_manager::PendingFileRoute::Hosted(file_id) =>
                        handler.file_completion.set_signaled(file_id, false),
                    nt_io_manager::PendingFileRoute::Local(
                        nt_io_manager::LocalFileObject::Overlay(file_object)) =>
                        crate::writable_fs::set_file_signaled(file_object, false),
                    _ => Err(nt_fs::STATUS_INVALID_HANDLE),
                };
                match result {
                    Ok(()) => {
                        if table!().mark_mode_input_signal_reset_exact(identity, pending.irp_id).is_none() {
                            return false;
                        }
                        FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                        return false;
                    }
                    Err(status) => return table!().fail_mode_input_exact(identity, pending.irp_id, status).is_some(),
                }
            }
            let Some(end) = input.input_va.checked_add(input.length as u64) else {
                return table!().fail_mode_input_exact(identity, pending.irp_id,
                    nt_address_space::STATUS_ACCESS_VIOLATION).is_some();
            };
            if input.next_page >= end {
                let captured = handler.capture_file_mode_resident_input(input.input_va, input.length);
                return match captured {
                    Ok(requested_mode) => table!().finish_mode_input_capture_exact(
                        identity, pending.irp_id, requested_mode).is_some(),
                    Err(status) => table!().fail_mode_input_exact(identity, pending.irp_id, status).is_some(),
                };
            }
            let page = input.next_page;
            match handler.copy_page_admission(pi, page, nt_address_space::FaultAccess::Read) {
                Ok(exec_handler::CopyPageAdmission::Resident) => {
                    if table!().complete_mode_input_page_exact(identity, pending.irp_id, page, 0, 0).is_none() {
                        return false;
                    }
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                    false
                }
                Err(status) => table!().fail_mode_input_exact(identity, pending.irp_id, status).is_some(),
                Ok(exec_handler::CopyPageAdmission::NeedsRoutedPageIn) => {
                    let Some(token) = NEXT_FILE_MODE_INPUT_PAGE_TOKEN.try_update(
                        Ordering::AcqRel, Ordering::Acquire, |value| value.checked_add(1)
                    ).ok().filter(|token| *token != 0) else {
                        return table!().fail_mode_input_exact(identity, pending.irp_id,
                            nt_fs::STATUS_INSUFFICIENT_RESOURCES).is_some();
                    };
                    if table!().begin_mode_input_page_exact(identity, pending.irp_id, page, token).is_none() {
                        return false;
                    }
                    let info = handler.query_memory_basic_information(pi, page);
                    let result = match info.map(|info| info.type_) {
                        Ok(nt_address_space::MEM_MAPPED) =>
                            crate::section_pagein_work::submit_for_file_mode_input(
                                handler, pi, page, pending.reply_cap, identity, pending.irp_id, token)
                                .map(Some),
                        Ok(nt_address_space::MEM_IMAGE) =>
                            crate::native_image_pagein_work::submit_for_file_mode_input(
                                handler, pi, page, pending.reply_cap, identity, pending.irp_id, token),
                        Ok(_) => Err(nt_address_space::STATUS_CONFLICTING_ADDRESSES),
                        Err(status) => Err(status),
                    };
                    match result {
                        Ok(Some(_)) => false,
                        Ok(None) => {
                            if table!().abort_unentered_mode_input_page_exact(identity, pending.irp_id, page, token).is_some() {
                                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                            }
                            false
                        }
                        Err(status) => {
                            if table!().abort_unentered_mode_input_page_exact(identity, pending.irp_id, page, token).is_none() {
                                return false;
                            }
                            table!().fail_mode_input_exact(identity, pending.irp_id, status).is_some()
                        }
                    }
                }
            }
        });
    step.unwrap_or_else(|| table!().fail_mode_input_exact(identity, pending.irp_id,
        nt_fs::STATUS_INVALID_HANDLE).is_some())
}

/// Publish terminal results for general pending File IRPs in NT completion order. The backend
/// completion remains retained until every required surface and synchronous reply is visible.
unsafe fn pending_file_io_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    let (delivered, settled) = pending_file_io_redrive_pass(nt_handler, false);
    if settled == 0 {
        return delivered;
    }
    // Complete newly settled Busy owners before sleeping on the fault endpoint. This bounded
    // pass cannot create more release/wake work or require an unrelated syscall to deliver replies.
    delivered + pending_file_io_redrive_pass(nt_handler, true).0
}

unsafe fn pending_file_io_redrive_pass(
    nt_handler: &mut ExecNtHandler,
    finish_settled_busy_only: bool,
) -> (u64, usize) {
    if !finish_settled_busy_only {
        nt_handler.redrive_set_file_name_retirement();
        synchronous_file_retry::redrive_retirement(nt_handler);
        synchronous_file_cancellation::redrive(nt_handler);
        crate::pending_file_apc::redrive(nt_handler);
        nt_handler.publish_local_byte_lock_completions();
    }
    let saved_client_pi = crate::executor::local().client_pi.load(Ordering::Relaxed);
    let saved_scratch_base = crate::executor::local().scratch_base.load(Ordering::Relaxed);
    let saved_pi = nt_handler.pi;
    let saved_tid = nt_handler.current_tid;
    let saved_badge = nt_handler.current_badge;
    let saved_resume_ip = nt_handler.current_resume_ip;
    let saved_sp = nt_handler.current_sp;
    let saved_flags = nt_handler.current_flags;
    let saved_native_call_transport = nt_handler.current_native_call_transport;
    let saved_ctx = nt_handler.loop_ctx;
    macro_rules! restore_file_io_mirrors {
        () => {{
            crate::executor::local().client_pi.store(saved_client_pi, Ordering::Relaxed);
            crate::executor::local().scratch_base.store(saved_scratch_base, Ordering::Relaxed);
            nt_handler.pi = saved_pi;
            nt_handler.current_tid = saved_tid;
            nt_handler.current_badge = saved_badge;
            nt_handler.current_resume_ip = saved_resume_ip;
            nt_handler.current_sp = saved_sp;
            nt_handler.current_flags = saved_flags;
            nt_handler.current_native_call_transport = saved_native_call_transport;
            nt_handler.loop_ctx = saved_ctx;
        }};
    }

    let mut completions = crate::pending_file_completion_scan::CompletionScan::begin(
        driver_launch::publish_backend_completions);
    let mut snapshot: alloc::vec::Vec<_> = (&*core::ptr::addr_of!(PENDING_FILE_IO))
        .drain_exact()
        .filter(|(_, pending)| !finish_settled_busy_only
            || pending.busy.is_some_and(|busy| busy.is_settled()))
        .collect();
    // Publish provider CREATE metadata before transfers whose completion depends on that endpoint
    // transition. In particular, a client pipe CREATE records/consumes its exact server-instance
    // readiness before the accepted LISTEN exposes its completion event.
    snapshot.sort_by_key(|(_, pending)| {
        matches!(
            pending.operation,
            nt_io_manager::PendingFileIoOperation::Transfer
        )
    });
    let mut delivered = 0u64;
    for (identity, mut pending) in snapshot {
        let slot = identity.slot();
        let Some(live) = (&*core::ptr::addr_of!(PENDING_FILE_IO))
            .get_exact(identity).filter(|live| live.irp_id == pending.irp_id)
        else { continue; };
        pending = live;
        if matches!(pending.operation,
            nt_io_manager::PendingFileIoOperation::OwnedModeInputCapture(_))
        {
            if !redrive_file_mode_input(nt_handler, identity, pending) {
                continue;
            }
            let Some(live) = (&*core::ptr::addr_of!(PENDING_FILE_IO))
                .get_exact(identity).filter(|live| live.irp_id == pending.irp_id)
            else { continue; };
            pending = live;
        }
        if let nt_io_manager::PendingFileIoOperation::OwnedModePrecommit(operation) = pending.operation {
            // The original input, File reference, Busy and Reply already belong to this row.
            // Preparation is no-effect on Busy; never re-enter the syscall or read user input.
            let result = if pending.consumer_abandoned {
                Err(driver_launch::FileModePreparationError::Status(nt_fs::STATUS_CANCELLED))
            } else {
                nt_handler.commit_owned_file_mode_request(pending.route, operation.requested_mode, pending.tid)
            };
            let status = match result {
                Err(driver_launch::FileModePreparationError::Busy) => {
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                    continue;
                }
                Err(driver_launch::FileModePreparationError::Status(status)) => status,
                Ok(()) => nt_fs::STATUS_SUCCESS,
            };
            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .commit_owned_mode_exact(identity, pending.irp_id, status)
                .expect("non-reentrant mode commit lost its retained precommit owner");
            // The transition is recorded before any fallible delivery operation.
            pending = (&*core::ptr::addr_of!(PENDING_FILE_IO)).get_exact(identity)
                .expect("committed mode lost its delivery row");
        }
        if matches!(pending.operation,
            nt_io_manager::PendingFileIoOperation::OwnedBasicPreflight(_))
        {
            let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
            let owners = &mut *core::ptr::addr_of_mut!(PENDING_BASIC_PREPARED);
            let cancelled = pending.consumer_abandoned
                .then(|| owners.cancel_unentered_exact(table, identity, pending.irp_id))
                .flatten();
            if let Some(owner) = cancelled {
                owner.into_file().into_row();
            } else {
                let Some(claim) = owners.claim_exact(table, identity, pending.irp_id)
                    .or_else(|| owners.reclaim_applied_exact(table, identity, pending.irp_id))
                else { continue; };
                let Some(status) = crate::writable_fs::apply_basic_snapshot_claimed(
                    owners, table, &claim,
                ) else {
                    let _ = owners.release_unentered_claim_exact(table, &claim);
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                    continue;
                };
                match owners.commit_owned_basic_exact(table, claim, status) {
                    Ok(owner) => {
                        file_set_owner_receipts::basic_terminal(
                            identity, pending, status, owner.stable_file_id(), owner.input(),
                        );
                        owner.into_file().into_row();
                    }
                    Err(_) => {
                        FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                        continue;
                    }
                }
            }
            pending = table.get_exact(identity)
                .expect("settled Basic owner lost its delivery row");
        }
        let Ok(delivery) = pending_file_delivery::Delivery::begin(identity, pending.irp_id)
        else { continue; };
        let hosted_file_id = pending.route.hosted_file_id();
        let local_file_object = pending.route.local_file_object();
        let set_file_name_id = match pending.operation {
            nt_io_manager::PendingFileIoOperation::SetFileName(operation) => {
                nt_io_manager::PendingSetFileNameId::from_raw(operation.transaction_id)
            }
            _ => None,
        };
        let transaction_terminal = set_file_name_id.and_then(|id| {
            (&*core::ptr::addr_of!(PENDING_SET_FILE_NAMES))
                .get(id)
                .and_then(|transaction| transaction.terminal_result())
        });
        let attribute_inline_terminal = match pending.operation {
            nt_io_manager::PendingFileIoOperation::AttributeQuery(operation) => operation.inline_terminal,
            _ => None,
        };
        // Once local output is committed, the I/O owner retains the terminal result even after
        // the FSD acknowledges its bytes. Later surface/reference retries must not re-query it.
        let local_terminal = if let Some(terminal) = pending.owned_terminal_result() {
            Some(terminal)
        } else if let nt_io_manager::PendingFileIoOperation::LocalDirectoryNotify(operation) = pending.operation {
            if pending.consumer_abandoned
                && nt_handler.cancel_local_directory_notify(
                    local_file_object.expect("local notify lost its File route"), operation.notify_id,
                ).is_err()
            {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                continue;
            }
            match nt_handler.local_directory_notify_terminal(
                local_file_object.expect("local notify lost its File route"), operation.notify_id, pending.irp_id,
            ) {
                Ok(terminal) => terminal.map(|(status, information)| (status, u64::from(information))),
                Err(_) => {
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                    continue;
                }
            }
        } else {
            None
        };
        let mut completed = if pending.is_local()
            || matches!(pending.operation, nt_io_manager::PendingFileIoOperation::OwnedInline(_))
        {
            None
        } else {
            completions.lookup(|| driver_launch::published_completed_irp_exact(pending.irp_id))
        };
        // Provider completion lookup may dispatch nested work and retire/reuse this slot.
        if !(&*core::ptr::addr_of!(PENDING_FILE_IO))
            .get_exact(identity).is_some_and(|live| live.irp_id == pending.irp_id)
        {
            continue;
        }
        if completed.is_none() && transaction_terminal.is_none()
            && attribute_inline_terminal.is_none() && local_terminal.is_none() {
            pending_device_control_trace::stage(identity, pending.irp_id,
                pending_device_control_trace::Stage::AwaitTerminal, None);
            if !pending.is_local() && completions.copy_requires_retry(
                || driver_launch::published_completed_irp_copy_requires_retry(pending.irp_id))
            {
                pending_device_control_trace::stage(identity, pending.irp_id,
                    pending_device_control_trace::Stage::ProviderCopyRetry, None);
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
            }
            continue;
        }
        let is_pipe_transceive = !pending.is_local()
            && pending.major == nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL
            && pending.control_code == crate::exec_handler::FSCTL_PIPE_TRANSCEIVE;
        if let Some(completed) = completed {
            if !(&*core::ptr::addr_of!(PENDING_FILE_IO)).matches_completion_exact(
                slot,
                pending.irp_id,
                completed.file_id,
                completed.requestor_tid,
                completed.major,
            ) {
                panic!("pending File completion identity mismatch");
            }
            pending_device_control_trace::stage(identity, pending.irp_id,
                pending_device_control_trace::Stage::Terminal,
                Some((completed.status, completed.information)));
            if pending.major == nt_io_abi::major::IRP_MJ_WRITE {
                if let Some(file_id) = hosted_file_id {
                    let _ = nt_handler.complete_install_pipe_write(
                        pending.pi as usize, file_id, pending.irp_id,
                        completed.status, completed.information,
                    );
                    nt_handler.complete_rpc_op6_client_write(
                        pending.pi as usize, file_id, pending.irp_id,
                        completed.status, completed.information,
                    );
                }
            } else if is_pipe_transceive {
                if let Some(file_id) = hosted_file_id {
                    nt_handler.complete_rpc_op6_client_write(
                        pending.pi as usize, file_id, pending.irp_id,
                        completed.status, completed.information,
                    );
                }
            }
            pending_pipe_read_trace::terminal_observed(identity, pending.irp_id, completed.status);
            mounted_read_lifetime_trace::terminal_observed(identity, pending.irp_id,
                completed.status, completed.information);
            mounted_installer_file_trace::terminal(identity, pending.irp_id, completed.status);
            if pending.major == nt_io_abi::major::IRP_MJ_CREATE {
                mounted_create_owner_trace::terminal_exact(identity, pending.irp_id,
                    completed.file_id, completed.status);
            }
        }
        let is_pipe_listen = !pending.is_local()
            && pending.major == nt_io_abi::major::IRP_MJ_FILE_SYSTEM_CONTROL
            && pending.control_code == crate::exec_handler::FSCTL_PIPE_LISTEN;
        let pipe_listen_server_context = is_pipe_listen
            .then(|| hosted_file_id.and_then(driver_launch::hosted_file_route).map(|(_, context)| context))
            .flatten();
        if hosted_file_id.is_some_and(|id| nt_handler.hosted_file_is_named_pipe(id))
            && (matches!(
                pending.major,
                nt_io_abi::major::IRP_MJ_READ | nt_io_abi::major::IRP_MJ_WRITE
            ) || is_pipe_transceive)
        {
            nt_handler.pipe_endpoint_progress = true;
        }

        let Some(live) = (&*core::ptr::addr_of!(PENDING_FILE_IO))
            .get_exact(identity).filter(|live| live.irp_id == pending.irp_id)
        else { continue; };
        pending = live;
        // Publish only to the exact caller recorded at park time: its process generation,
        // thread lifetime and badge binding, not merely whatever now runs at this pi/tid.
        let exact_caller = crate::pending_file_caller::caller(identity, pending)
            .is_some_and(|caller| nt_handler.validate_provider_logical_caller(caller));
        let Some((_, _, _, _, scratch_base)) = exact_caller.then(||
            mirror_ctx_for(nt_handler, pending.badge, pending.pi as usize, pending.tid)).flatten()
        else {
            // Terminal provider output and the parked Reply remain owned by this exact row.
            // Do not acknowledge or publish either into a retired caller's address space.
            pending_device_control_trace::stage(identity, pending.irp_id,
                pending_device_control_trace::Stage::CallerInvalid, None);
            continue;
        };
        crate::executor::local().client_pi.store(pending.pi as u64, Ordering::Relaxed);
        crate::executor::local().scratch_base.store(scratch_base, Ordering::Relaxed);
        nt_handler.loop_ctx = saved_ctx.and_then(|ctx| ctx.for_process(pending.pi as usize));
        nt_handler.pi = pending.pi as usize;
        nt_handler.current_tid = pending.tid;
        nt_handler.current_badge = pending.badge;
        nt_handler.current_resume_ip = pending.resume_ip;
        nt_handler.current_sp = pending.resume_sp;
        nt_handler.current_flags = pending.resume_flags;
        nt_handler.current_native_call_transport = pending.native_call_transport;

        let mut delivery_state = pending.delivery_state;
        let mut terminal_status = transaction_terminal
            .map(|result| result.0)
            .or_else(|| attribute_inline_terminal.map(|result| result.0))
            .or_else(|| local_terminal.map(|result| result.0))
            .or_else(|| completed.map(|completion| completion.status))
            .expect("pending File owner has no terminal status");
        let mut terminal_information = transaction_terminal
            .map(|result| result.1)
            .or_else(|| attribute_inline_terminal.map(|result| result.1))
            .or_else(|| local_terminal.map(|result| result.1))
            .or_else(|| completed.map(|completion| completion.information))
            .expect("pending File owner has no terminal information");
        if let Some(file_id) = hosted_file_id {
            if matches!(pending.major, nt_io_abi::major::IRP_MJ_READ | nt_io_abi::major::IRP_MJ_WRITE) {
                let fs_context = driver_launch::hosted_file_route(file_id)
                    .map_or(0, |(_, context)| context);
                crate::exec_handler::trace_setup_scm_pipe_transition(
                    b"terminal-seen", pending.pi as usize, pending.badge, pending.tid,
                    None, file_id, fs_context, pending.irp_id, pending.major,
                    terminal_status, terminal_information, pending.delivery_state,
                    pending.reply_required,
                );
            }
        }
        let mut backend_ack_required = completed.is_some();
        if let nt_io_manager::PendingFileIoOperation::ObjectNameQuery(query) = pending.operation {
            // A File name query the driver pended. Its output is the filesystem's
            // FileNameInformation, not the caller's record: format the answer here, then keep
            // only its status on the row. Every step before the settlement can be repeated.
            let file_id = hosted_file_id.expect("File name query lost its File");
            let completion = completed.expect("File name query lost its exact completion");
            let scratch = nt_io_manager::file_object_name::FILE_OBJECT_NAME_SCRATCH_BYTES;
            let wanted = if (completion.status as i32) >= 0 {
                usize::try_from(completion.information).map_or(scratch, |used| used.min(scratch))
            } else {
                0
            };
            let mut file_information = alloc::vec::Vec::new();
            let mut failed = file_information.try_reserve_exact(wanted).is_err();
            if !failed {
                file_information.resize(wanted, 0u8);
                let mut copied = 0usize;
                while copied < wanted {
                    match copy_file_delivery_output_once(
                        pending.irp_id, copied as u64, &mut file_information[copied..],
                    ) {
                        Ok(count) if count != 0 => copied += count,
                        _ => {
                            failed = true;
                            break;
                        }
                    }
                }
            }
            if failed {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            let status = if pending.consumer_abandoned {
                nt_status::NtStatus::CANCELLED.raw() as u32
            } else {
                nt_handler.publish_file_object_name(
                    file_id, None, completion.status as u32, &file_information,
                    completion.information, query.information_va, query.length,
                    query.return_length_va,
                )
            };
            if acknowledge_file_delivery_irp(pending.irp_id).is_err() {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .complete_object_name_query_exact(identity, pending.irp_id, status)
                .expect("File name query lost its retained owner");
            FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
            restore_file_io_mirrors!();
            continue;
        }
        if let nt_io_manager::PendingFileIoOperation::AttributeQuery(operation) = pending.operation {
            if pending.major == nt_io_abi::major::IRP_MJ_CREATE {
                let create = completed.expect("attribute CREATE lost its exact completion");
                if acknowledge_file_delivery_irp(pending.irp_id).is_err() {
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                    restore_file_io_mirrors!();
                    continue;
                }
                let file_id = hosted_file_id.expect("attribute CREATE lost its File");
                if (create.status as i32) < 0 {
                    (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                        .complete_attribute_query_inline_owner_exact(identity, pending.irp_id,
                            create.status, 0)
                        .expect("attribute CREATE terminal lost owner");
                } else {
                    let mut output = [0u8; 56];
                    let length = if operation.information_class == nt_fs::FILE_BASIC_INFORMATION {
                        40usize
                    } else { 56usize };
                    let query = pending_file_native_caller(nt_handler, identity, pending)
                        .and_then(|caller| driver_launch::dispatch_hosted_file_irp_result_exact(
                            file_id, nt_io_abi::major::IRP_MJ_QUERY_INFORMATION as u64,
                            operation.information_class as u64, caller, &[],
                            &mut output[..length], 0));
                    match query {
                        Ok((status, _, Some(irp_id), _)) if status == nt_status::NtStatus::PENDING.raw() => {
                            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                                .retarget_attribute_query_owner_exact(identity, pending.irp_id,
                                    irp_id.raw())
                                .expect("attribute query lost CREATE owner");
                            crate::exec_handler::smss_attribute_probe_trace::trace_smss_attribute_retarget(
                                pending.pi, pending.tid, file_id, pending.irp_id, irp_id.raw(),
                            );
                        }
                        result => {
                            let (status, information) = match result {
                                Ok((status, information, None, _)) if status >= 0 => {
                                    if information != length as u64 {
                                        (nt_fs::STATUS_DATA_ERROR, 0)
                                    } else if nt_handler.xas_try_write_buf(pending.output_va,
                                        &output[..length]) {
                                        (status as u32, information)
                                    } else { (0xC000_0005, 0) }
                                }
                                Ok((status, _, _, _)) => (status as u32, 0),
                                Err(status) => (status, 0),
                            };
                            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                                .complete_attribute_query_inline_owner_exact(identity, pending.irp_id,
                                    status, information)
                                .expect("inline attribute query lost CREATE owner");
                        }
                    }
                }
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            if pending.major == nt_io_abi::major::IRP_MJ_QUERY_INFORMATION
                && (terminal_status as i32) >= 0
                && terminal_information != u64::from(pending.output_len)
            {
                terminal_status = nt_fs::STATUS_DATA_ERROR;
                terminal_information = 0;
            }
        }
        if pending.major == nt_io_abi::major::IRP_MJ_QUERY_INFORMATION {
            if let Some(transaction_id) = set_file_name_id {
                let phase = (&*core::ptr::addr_of!(PENDING_SET_FILE_NAMES))
                    .get(transaction_id)
                    .expect("set-file-name source query lost its transaction")
                    .phase();
                assert_eq!(phase, nt_io_manager::PendingSetFileNamePhase::SourceQuery);
                // A late RootDirectory lookup must not consult a reused process/thread slot.
                if (terminal_status as i32) >= 0
                    && !pending_set_file_name_caller_is_live(nt_handler, identity, pending)
                {
                    terminal_status = nt_status::NtStatus::CANCELLED.raw() as u32;
                    terminal_information = 0;
                }
                if (terminal_status as i32) >= 0 {
                    const FILE_BASIC_INFORMATION_LEN: usize = 40;
                    let mut basic = [0u8; FILE_BASIC_INFORMATION_LEN];
                    if terminal_information < FILE_BASIC_INFORMATION_LEN as u64 {
                        terminal_status = nt_fs::STATUS_INFO_LENGTH_MISMATCH;
                        terminal_information = 0;
                    } else {
                        match copy_file_delivery_output_once(pending.irp_id, 0, &mut basic) {
                            Ok(FILE_BASIC_INFORMATION_LEN) => {}
                            Ok(_) => {
                                terminal_status = nt_fs::STATUS_INFO_LENGTH_MISMATCH;
                                terminal_information = 0;
                            }
                            Err(_) => {
                                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                                restore_file_io_mirrors!();
                                continue;
                            }
                        }
                        let source_is_directory =
                            match nt_fs::parse_file_basic_information_attributes(&basic) {
                                Ok(attributes) => attributes & nt_fs::FILE_ATTRIBUTE_DIRECTORY != 0,
                                Err(status) => {
                                    terminal_status = status;
                                    terminal_information = 0;
                                    false
                                }
                            };
                        if (terminal_status as i32) >= 0 {
                            if acknowledge_file_delivery_irp(pending.irp_id).is_err() {
                                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                                restore_file_io_mirrors!();
                                continue;
                            }
                            backend_ack_required = false;
                            completed = None;
                            let mut transaction =
                                (&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                                    .take_for_update(transaction_id)
                                    .expect("set-file-name query lost its captured buffers");
                            let create = pending_set_file_name_caller_is_live(nt_handler, identity, pending)
                                .then(|| crate::pending_file_caller::caller(identity, pending)).flatten()
                                .ok_or(nt_status::NtStatus::CANCELLED.raw() as u32)
                                .and_then(|caller| nt_handler.open_set_file_name_target(
                                    &mut transaction, source_is_directory, caller,
                                ));
                            let target_file_id = transaction.target_file_id;
                            match create {
                                Err(status) => {
                                    assert!(transaction.complete_inline(status, 0));
                                    terminal_status = status;
                                    terminal_information = 0;
                                }
                                Ok((status, create_information, create_irp, _)) => {
                                    let create_status = status as u32;
                                    if create_status == nt_status::NtStatus::PENDING.raw() as u32 {
                                        if let Some(create_irp) = create_irp {
                                            assert!((&mut *core::ptr::addr_of_mut!(
                                                PENDING_SET_FILE_NAMES
                                            ))
                                                .restore_update(transaction_id, transaction));
                                            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                                                .retarget_set_file_name_query_owner_exact(
                                                    identity,
                                                    pending.irp_id,
                                                    create_irp.raw(),
                                                    nt_io_abi::major::IRP_MJ_CREATE,
                                                    target_file_id,
                                                )
                                                .expect("set-file-name query owner rejected target CREATE");
                                            FILE_IO_DELIVERY_RETRY_PENDING
                                                .store(true, Ordering::Release);
                                            restore_file_io_mirrors!();
                                            continue;
                                        }
                                        terminal_status = nt_fs::STATUS_INSUFFICIENT_RESOURCES;
                                        terminal_information = 0;
                                    } else if (create_status as i32) < 0 {
                                        terminal_status = create_status;
                                        terminal_information = create_information;
                                    } else if let Err(status) = transaction.validate_target_open(create_information, || {
                                        driver_launch::owned_hosted_files_share_related_device(transaction.source_file_id, target_file_id)
                                    }) {
                                        terminal_status = status.raw() as u32;
                                        terminal_information = 0;
                                    } else {
                                        let length =
                                            u32::try_from(transaction.set_information().len());
                                        let dispatch = if !pending_set_file_name_caller_is_live(nt_handler, identity, pending) {
                                            Err(nt_status::NtStatus::CANCELLED.raw() as u32)
                                        } else { match length {
                                            Ok(length) => pending_file_native_caller(nt_handler, identity, pending).and_then(|caller| driver_launch::dispatch_hosted_file_set_information_irp_result_exact(
                                                transaction.source_file_id,
                                                caller,
                                                nt_io_manager::SetInformationParameters {
                                                    info_class: transaction.information_class,
                                                    length,
                                                    target_file: Some(nt_io_manager::FileId(
                                                        target_file_id,
                                                    )),
                                                    control: transaction.control,
                                                },
                                                transaction.set_information(),
                                            )),
                                            Err(_) => Err(nt_fs::STATUS_INVALID_PARAMETER),
                                        }};
                                        match dispatch {
                                            Ok((status, _, Some(irp_id), _))
                                                if status == nt_status::NtStatus::PENDING.raw() =>
                                            {
                                                assert!(transaction.advance_to_source_set());
                                                assert!((&mut *core::ptr::addr_of_mut!(
                                                    PENDING_SET_FILE_NAMES
                                                ))
                                                    .restore_update(transaction_id, transaction));
                                                (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                                                    .retarget_set_file_name_query_owner_exact(
                                                        identity,
                                                        pending.irp_id,
                                                        irp_id.raw(),
                                                        nt_io_abi::major::IRP_MJ_SET_INFORMATION,
                                                        target_file_id,
                                                    )
                                                    .expect("set-file-name query owner rejected source SET");
                                                FILE_IO_DELIVERY_RETRY_PENDING
                                                    .store(true, Ordering::Release);
                                                restore_file_io_mirrors!();
                                                continue;
                                            }
                                            Ok((status, _, None, _))
                                                if status == nt_status::NtStatus::PENDING.raw() =>
                                            {
                                                terminal_status =
                                                    nt_fs::STATUS_INSUFFICIENT_RESOURCES;
                                                terminal_information = 0;
                                            }
                                            Ok((status, information, _, _)) => {
                                                terminal_status = status as u32;
                                                terminal_information = information;
                                            }
                                            Err(status) => {
                                                terminal_status = status;
                                                terminal_information = 0;
                                            }
                                        }
                                    }
                                    assert!(transaction
                                        .complete_inline(terminal_status, terminal_information,));
                                }
                            }
                            assert!((&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                                .restore_update(transaction_id, transaction));
                        }
                    }
                }
            }
        }
        if pending.major == nt_io_abi::major::IRP_MJ_CREATE {
            if let Some(transaction_id) = set_file_name_id {
                let phase = (&*core::ptr::addr_of!(PENDING_SET_FILE_NAMES))
                    .get(transaction_id)
                    .expect("set-file-name transaction disappeared")
                    .phase();
                if phase == nt_io_manager::PendingSetFileNamePhase::TargetCreate
                    && (terminal_status as i32) >= 0
                {
                    let mut transaction = (&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                        .take_for_update(transaction_id)
                        .expect("set-file-name target CREATE lost its captured owner");
                    if let Err(status) = transaction.validate_target_open(terminal_information, || {
                        driver_launch::owned_hosted_files_share_related_device(transaction.source_file_id, transaction.target_file_id)
                    }) {
                        assert!(transaction.complete_inline(status.raw() as u32, 0));
                        assert!((&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                            .restore_update(transaction_id, transaction));
                        terminal_status = status.raw() as u32;
                        terminal_information = 0;
                    } else {
                        if acknowledge_file_delivery_irp(pending.irp_id).is_err() {
                            assert!((&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                                .restore_update(transaction_id, transaction));
                            FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                            restore_file_io_mirrors!();
                            continue;
                        }
                        backend_ack_required = false;
                        completed = None;
                        let length = match u32::try_from(transaction.set_information().len()) {
                            Ok(length) => length,
                            Err(_) => {
                                assert!(
                                    transaction.complete_inline(nt_fs::STATUS_INVALID_PARAMETER, 0)
                                );
                                terminal_status = nt_fs::STATUS_INVALID_PARAMETER;
                                terminal_information = 0;
                                0
                            }
                        };
                        if transaction.phase()
                            == nt_io_manager::PendingSetFileNamePhase::TargetCreate
                        {
                            let dispatch = if !pending_set_file_name_caller_is_live(nt_handler, identity, pending) {
                                Err(nt_status::NtStatus::CANCELLED.raw() as u32)
                            } else { pending_file_native_caller(nt_handler, identity, pending).and_then(|caller| driver_launch::dispatch_hosted_file_set_information_irp_result_exact(
                                transaction.source_file_id,
                                caller,
                                nt_io_manager::SetInformationParameters {
                                    info_class: transaction.information_class,
                                    length,
                                    target_file: Some(nt_io_manager::FileId(
                                        transaction.target_file_id,
                                    )),
                                    control: transaction.control,
                                },
                                transaction.set_information(),
                            ))};
                            match dispatch {
                                Ok((status, _information, Some(irp_id), _))
                                    if status == nt_status::NtStatus::PENDING.raw() =>
                                {
                                    assert!(transaction.advance_to_source_set());
                                    assert!((&mut *core::ptr::addr_of_mut!(
                                        PENDING_SET_FILE_NAMES
                                    ))
                                        .restore_update(transaction_id, transaction));
                                    (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                                        .retarget_set_file_name_irp_owner_exact(
                                            identity,
                                            pending.irp_id,
                                            irp_id.raw(),
                                        )
                                        .expect("set-file-name owner rejected its source SET IRP");
                                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                                    restore_file_io_mirrors!();
                                    continue;
                                }
                                Ok((status, _, None, _))
                                    if status == nt_status::NtStatus::PENDING.raw() =>
                                {
                                    terminal_status = nt_fs::STATUS_INSUFFICIENT_RESOURCES;
                                    terminal_information = 0;
                                }
                                Ok((status, information, _, _)) => {
                                    terminal_status = status as u32;
                                    terminal_information = information;
                                }
                                Err(status) => {
                                    terminal_status = status;
                                    terminal_information = 0;
                                }
                            }
                            assert!(
                                transaction.complete_inline(terminal_status, terminal_information)
                            );
                            assert!((&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                                .restore_update(transaction_id, transaction));
                        } else {
                            assert!((&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                                .restore_update(transaction_id, transaction));
                        }
                    }
                }
            }
        }
        if let Some(server_context) = pipe_listen_server_context {
            // Successful accept consumes the one-shot connect-before-listen edge; cancellation
            // deliberately leaves that edge intact when a client already won the race.
            if terminal_status == nt_fs::STATUS_SUCCESS
                || terminal_status == nt_io_manager::STATUS_PIPE_CONNECTED.raw() as u32
            {
                crate::pipe_server_preconnected_forget(server_context);
            }
        }
        if let nt_io_manager::PendingFileIoOperation::Create(create) = pending.operation {
            let file_id = hosted_file_id.expect("provider CREATE lost its File route");
            let completed = completed.expect("pending process-visible CREATE has no completion");
            if delivery_state & nt_io_manager::IO_DELIVERY_CREATE_COMMITTED == 0 {
                let reservation = ExecNtHandler::pending_create_reservation(create);
                let publication = if (completed.status as i32) < 0 {
                    nt_handler.cancel_hosted_create_publication(file_id, reservation);
                    HostedCreatePublication {
                        status: completed.status,
                        information: completed.information,
                        handle: 0,
                        wake_server_fid: 0,
                    }
                } else {
                    match nt_handler.publish_registered_create(
                        pending.major,
                        file_id,
                        completed.file_context.unwrap_or(0),
                        reservation,
                        create.desired_access,
                        create.provider_context,
                        completed.status,
                        completed.information,
                    ) {
                        Ok(publication) => publication,
                        Err(status) => {
                            nt_handler
                                .cancel_hosted_create_publication(file_id, reservation);
                            HostedCreatePublication {
                                status,
                                information: 0,
                                handle: 0,
                                wake_server_fid: 0,
                            }
                        }
                    }
                };
                crate::native_device_path_trace::pended_create(
                    b"completed", pending.pi as usize,
                    nt_handler.hosted_process_generation(pending.pi as usize), file_id,
                    Some((completed.status, completed.information, completed.file_context.unwrap_or(0))),
                    publication.status, publication.handle,
                );
                (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                    .commit_create_exact(
                        slot,
                        pending.irp_id,
                        publication.status,
                        publication.information,
                        publication.handle,
                    )
                    .expect("pending CREATE result could not be committed");
                if (publication.status as i32) >= 0 && publication.handle != 0 {
                    match pending.major {
                        nt_io_abi::major::IRP_MJ_CREATE_NAMED_PIPE => {
                            let _ = nt_handler.observe_install_pipe_server(pending.pi as usize, file_id);
                        }
                        nt_io_abi::major::IRP_MJ_CREATE => {
                            let _ = nt_handler.observe_install_pipe_child(pending.pi as usize, file_id);
                        }
                        _ => {}
                    }
                }
                if publication.wake_server_fid != 0 {
                    nt_handler.pipe_endpoint_progress = true;
                }
                delivery_state = (&*core::ptr::addr_of!(PENDING_FILE_IO))
                    .get_exact(identity)
                    .expect("committed pending CREATE owner disappeared")
                    .delivery_state;
            }
            pending = match crate::pending_file_create::deliver(nt_handler, identity) {
                Ok(pending) => pending,
                Err(()) => {
                    restore_file_io_mirrors!();
                    continue;
                }
            };
            let nt_io_manager::PendingFileIoOperation::Create(create) = pending.operation else {
                panic!("pending CREATE changed operation kind");
            };
            terminal_status = create.status;
            terminal_information = create.information;
            delivery_state = pending.delivery_state;
        }
        if matches!(pending.operation, nt_io_manager::PendingFileIoOperation::LocalBuffered(_)) {
            pending = match nt_handler.deliver_local_buffered_output(slot, pending) {
                Ok(pending) => pending,
                Err(()) => {
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                    restore_file_io_mirrors!();
                    continue;
                }
            };
            // A definitive payload fault changes Status and may suppress inline surfaces.
            // Use the refreshed owner, never the pre-copy snapshot, for the remaining delivery.
            (terminal_status, terminal_information) = pending.owned_terminal_result()
                .expect("buffered local result disappeared during delivery");
            delivery_state = pending.delivery_state;
        } else if pending.output_va != 0
            && pending.output_len != 0
            && delivery_state & nt_io_manager::IO_DELIVERY_BUFFER_PUBLISHED == 0
        {
            let delivery_len = if !nt_io_completion::file_io_status_copies_output(terminal_status) {
                0
            } else {
                u32::try_from(terminal_information)
                    .ok()
                    .filter(|length| *length <= pending.output_len)
                    .expect("terminal File output exceeds delivery target")
            };
            let mut offset = (&*core::ptr::addr_of!(PENDING_FILE_IO))
                .get_exact(identity)
                .expect("pending File output owner disappeared")
                .output_offset;
            let mut copy_failed = false;
            while offset < delivery_len {
                let chunk = ((delivery_len - offset) as usize).min(4096);
                let work = &mut *core::ptr::addr_of_mut!(FILE_IO_COPY_WORK);
                let copy_result = match pending.operation {
                    nt_io_manager::PendingFileIoOperation::OwnedInline(_)
                    | nt_io_manager::PendingFileIoOperation::LocalBuffered(_)
                    | nt_io_manager::PendingFileIoOperation::LocalFlush(_) => {
                        Err(nt_fs::STATUS_INVALID_PARAMETER)
                    }
                    nt_io_manager::PendingFileIoOperation::LocalDirectoryNotify(operation) => {
                        nt_handler.copy_local_directory_notify_completion(
                            local_file_object.expect("local notify lost its File route"),
                            operation.notify_id, pending.irp_id,
                            offset as usize, &mut work[..chunk],
                        )
                    }
                    _ => crate::completion_retry::retried(driver_launch::copy_completed_irp_output_exact(
                        pending.irp_id, offset as u64, &mut work[..chunk],
                    )),
                };
                let copied = match copy_result {
                    Ok(copied) if copied != 0 => copied,
                    _ => {
                        copy_failed = true;
                        break;
                    }
                };
                if !nt_handler.xas_try_write_buf(pending.output_va + offset as u64, &work[..copied])
                {
                    copy_failed = true;
                    break;
                }
                if let Some(file_id) = hosted_file_id.filter(|_| pending.major == nt_io_abi::major::IRP_MJ_READ || is_pipe_transceive) {
                    nt_handler.observe_completed_npfs_read(
                        pending.pi as usize,
                        file_id,
                        pending.badge,
                        terminal_status,
                        terminal_information,
                        &work[..copied],
                        offset == 0,
                    );
                }
                offset = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                    .advance_output_exact(slot, pending.irp_id, copied as u32, delivery_len)
                    .expect("pending File output progress lost");
            }
            if delivery_len == 0 {
                (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                    .advance_output_exact(slot, pending.irp_id, 0, 0)
                    .expect("pending File empty output owner disappeared");
            }
            if copy_failed {
                pending_device_control_trace::stage(identity, pending.irp_id,
                    pending_device_control_trace::Stage::OutputCopyRetry, None);
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            delivery_state = (&*core::ptr::addr_of!(PENDING_FILE_IO))
                .get_exact(identity)
                .expect("published File output owner disappeared")
                .delivery_state;
        }

        if let nt_io_manager::PendingFileIoOperation::LocalDirectoryNotify(operation) = pending.operation {
            assert!((&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .complete_local_directory_notify_exact(
                    pending.irp_id, operation.notify_id, terminal_status,
                    terminal_information as u32,
                    delivery_state & nt_io_manager::IO_DELIVERY_BUFFER_PUBLISHED != 0,
                ), "local directory completion lost its pending I/O owner");
        }

        if !matches!(pending.operation, nt_io_manager::PendingFileIoOperation::Create(_))
            && pending.iosb_va != 0
            && delivery_state
                & (nt_io_manager::IO_DELIVERY_IOSB_PUBLISHED | nt_io_manager::IO_DELIVERY_IOSB_FAULTED)
                == 0
        {
            let result = nt_handler.publish_file_io_status(
                pending.iosb_va, terminal_status, terminal_information,
            );
            let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
            delivery_state = match result {
                Ok(()) => table.mark_delivery_exact(
                    slot, pending.irp_id, nt_io_manager::IO_DELIVERY_IOSB_PUBLISHED,
                ),
                Err(nt_address_space::copy::MemoryCopyFailure::UserFault(status)) => {
                    if matches!(pending.operation, nt_io_manager::PendingFileIoOperation::LocalFlush(_)) {
                        table.mark_local_flush_iosb_faulted_exact(
                            slot, pending.irp_id, pending.iosb_va, status,
                        )
                    } else {
                        // Ordinary completion keeps its source result despite a permanent IOSB fault.
                        table.mark_iosb_faulted_exact(slot, pending.irp_id, pending.iosb_va)
                    }
                }
                Err(nt_address_space::copy::MemoryCopyFailure::Retry(_)) => {
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                    restore_file_io_mirrors!();
                    continue;
                }
            }
            .expect("pending File IOSB owner disappeared");
            pending = table.get_exact(identity).expect("settled File IOSB owner disappeared");
            if pending.major == nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL
                && matches!(pending.operation, nt_io_manager::PendingFileIoOperation::Transfer)
            {
                if let Some(file_id) = hosted_file_id {
                    crate::mounted_query_directory_trace::complete_pending(
                        file_id, pending.pi, pending.irp_id, terminal_status, terminal_information,
                    );
                }
            }
        }

        let completion_event = pending.completion_event();
        if completion_event != nt_io_manager::CompletionEvent::None
            && delivery_state & nt_io_manager::IO_DELIVERY_EVENT_PUBLISHED == 0
        {
            match completion_event {
                // The request's lease keeps the caller's Event alive and proves the index is
                // still that Event.
                nt_io_manager::CompletionEvent::Leased(event) => {
                    if event
                        .resolve(&nt_handler.event_objects)
                        .and_then(|native| nt_handler.events.set_existing(native))
                        .is_none()
                    {
                        FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                        restore_file_io_mirrors!();
                        continue;
                    }
                    let _ = wait_wake_dispatcher_set(nt_handler);
                }
                // A bare index may name a later object. Nothing is signalled.
                _ => trace_unleased_completion_event(&pending),
            }
            delivery_state = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .mark_delivery_exact(
                    slot,
                    pending.irp_id,
                    nt_io_manager::IO_DELIVERY_EVENT_PUBLISHED,
                )
                .expect("pending File event owner disappeared");
        }
        if pending.signal_file && delivery_state & nt_io_manager::IO_DELIVERY_FILE_PUBLISHED == 0 {
            let status = if pending.is_local() {
                nt_handler.signal_local_file_completion(local_file_object.expect("local completion lost its File route"))
            } else {
                nt_handler.signal_file_completion(hosted_file_id.expect("provider completion lost its File route"), terminal_status)
            };
            if status != nt_fs::STATUS_SUCCESS {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            delivery_state = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .mark_delivery_exact(
                    slot,
                    pending.irp_id,
                    nt_io_manager::IO_DELIVERY_FILE_PUBLISHED,
                )
                .expect("pending File signal owner disappeared");
        }

        if pending.apc_routine != 0
            && delivery_state & nt_io_manager::IO_DELIVERY_APC_PUBLISHED == 0
        {
            let status = nt_handler.queue_file_user_apc(
                pending.tid,
                pending.apc_routine,
                pending.apc_context,
                pending.iosb_va,
            );
            if status != nt_fs::STATUS_SUCCESS && !nt_handler.file_apc_target_gone(pending.tid) {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            delivery_state = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .mark_delivery_exact(
                    slot,
                    pending.irp_id,
                    nt_io_manager::IO_DELIVERY_APC_PUBLISHED,
                )
                .expect("pending File APC owner disappeared");
        } else if pending.apc_routine == 0
            && pending.publish_iocp
            && delivery_state & nt_io_manager::IO_DELIVERY_IOCP_PUBLISHED == 0
        {
            let status = nt_handler.post_pending_file_completion_packet(
                pending,
                terminal_status,
                terminal_information,
            );
            if status != nt_fs::STATUS_SUCCESS {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            let _ = io_completion_deliver(nt_handler);
            delivery_state = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .mark_delivery_exact(
                    slot,
                    pending.irp_id,
                    nt_io_manager::IO_DELIVERY_IOCP_PUBLISHED,
                )
                .expect("pending File IOCP owner disappeared");
        }

        if pending.busy.is_some_and(|busy| !busy.is_settled()) {
            pending_device_control_trace::stage(identity, pending.irp_id,
                pending_device_control_trace::Stage::Busy, None);
            pending_file_busy::release_if_ready(nt_handler, slot, pending);
            // Waking may enter provider cleanup and re-enter this loop. It runs only after the
            // snapshot walk, with a separate retained attempt; this owner cannot reply/ACK yet.
            restore_file_io_mirrors!();
            continue;
        }

        drop(delivery);
        if let Ok(view) = (&*core::ptr::addr_of!(PENDING_FILE_IO)).apc(identity) {
            if view.phase == nt_io_manager::PendingFileApcPhase::AwaitTerminal {
                (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                    .ready_apc_terminal(identity, pending.irp_id, terminal_status)
                    .expect("pending File APC reached staging before its terminal prefix settled");
            }
            crate::pending_file_apc::drive(nt_handler, identity);
            // The protocol retires the claim and Reply before normal backend ACK can resume.
            // Use a fresh row and delivery-state snapshot on the next completion visit.
            restore_file_io_mirrors!();
            continue;
        }

        if pending.reply_required
            && delivery_state & nt_io_manager::IO_DELIVERY_REPLY_PUBLISHED == 0
        {
            let cap = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .claim_reply_cap_exact(slot, pending.irp_id)
                .expect("pending File reply owner disappeared")
                .expect("pending File reply cap was claimed without publication");
            let replied = reply_parked_syscall(
                cap, pending.owned_syscall_status().unwrap_or(terminal_status) as u64,
            );
            if !replied {
                pending_device_control_trace::stage(identity, pending.irp_id,
                    pending_device_control_trace::Stage::ReplyFailed, None);
                (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                    .restore_reply_cap_exact(slot, pending.irp_id, cap)
                    .expect("failed File reply lost its exact capability owner");
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .mark_reply_published_exact(slot, pending.irp_id)
                .expect("pending File reply publication owner disappeared");
            pending_device_control_trace::stage(identity, pending.irp_id,
                pending_device_control_trace::Stage::ReplyPublished, None);
            file_set_owner_receipts::reply(identity, pending, terminal_status);
            if pending.major == nt_io_abi::major::IRP_MJ_CREATE {
                if let Some(file) = hosted_file_id {
                    mounted_create_owner_trace::reply_exact(identity, pending.irp_id,
                        file, terminal_status);
                }
            }
            pending_pipe_read_trace::reply_delivered(identity, pending.irp_id);
            mounted_read_lifetime_trace::reply_delivered(identity, pending.irp_id);
            mounted_installer_file_trace::reply(identity, pending.irp_id);
            release_reply_pool_cap(cap);
            thread_wait_state_clear_badge_ready(nt_handler, pending.badge);
            pending_device_control_trace::stage(identity, pending.irp_id,
                pending_device_control_trace::Stage::WakeReady, None);
        }

        if !(&*core::ptr::addr_of!(PENDING_FILE_IO))
            .completion_surfaces_settled_exact(slot, pending.irp_id)
        {
            panic!("pending File completion reached ACK before required surfaces");
        }
        if delivery_state & nt_io_manager::IO_DELIVERY_BACKEND_ACKED == 0 {
            let acknowledged = match pending.operation {
                nt_io_manager::PendingFileIoOperation::LocalDirectoryNotify(operation) => {
                    nt_handler.acknowledge_local_directory_notify_completion(
                        local_file_object.expect("local notify lost its File route"), operation.notify_id, pending.irp_id,
                    )
                }
                _ if backend_ack_required => acknowledge_file_delivery_irp(pending.irp_id),
                _ => Ok(()),
            };
            if acknowledged.is_err() {
                pending_device_control_trace::stage(identity, pending.irp_id,
                    pending_device_control_trace::Stage::AckFailed, None);
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            delivery_state = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .mark_backend_acked_exact(slot, pending.irp_id)
                .expect("ACKed pending File owner disappeared");
            pending_device_control_trace::stage(identity, pending.irp_id,
                pending_device_control_trace::Stage::BackendAcked, None);
            mounted_read_lifetime_trace::backend_acked(identity, pending.irp_id);
            mounted_installer_file_trace::ack(identity, pending.irp_id);
            if pending.major == nt_io_abi::major::IRP_MJ_CREATE {
                if let Some(file) = hosted_file_id {
                    mounted_create_owner_trace::ack_exact(identity, pending.irp_id,
                        file, terminal_status);
                }
            }
        }
        if (pending.is_local()
            || matches!(pending.operation, nt_io_manager::PendingFileIoOperation::OwnedInline(_)))
            && delivery_state & nt_io_manager::IO_DELIVERY_OWNED_REFERENCE_RELEASED == 0
        {
            let released = if let Some(file) = local_file_object {
                nt_handler.try_release_local_file_io_reference(file)
            } else {
                let receipt = (&*core::ptr::addr_of!(PENDING_FILE_IO))
                    .owned_reference_release_exact(identity, pending.irp_id);
                let receipt = match receipt {
                    Some(receipt) => Ok(receipt),
                    None => nt_handler.file_completion.release_file(
                        hosted_file_id.expect("Hosted-inline completion lost its File route"),
                    ).map(|receipt| {
                        (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                            .record_owned_reference_release_exact(identity, pending.irp_id, receipt)
                            .expect("consumed File reference lost its retained inline owner");
                        receipt
                    }),
                };
                receipt.and_then(|receipt| crate::file_reference_retirement::followup(nt_handler, receipt))
            };
            if released.is_err() {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .mark_owned_reference_released_exact(slot, pending.irp_id)
                .expect("released owned File reference lost its pending owner");
            file_set_owner_receipts::file_released(identity, pending, terminal_status);
        }
        assert!(
            !pending.operation.is_owned_work_uncommitted(),
            "nonterminal mode preparation cannot retire its retained File owner",
        );
        if matches!(pending.operation, nt_io_manager::PendingFileIoOperation::AttributeQuery(_)) {
            if driver_launch::abandon_unpublished_hosted_file(
                hosted_file_id.expect("attribute query lost its File route")
            ).is_err() {
                FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                restore_file_io_mirrors!();
                continue;
            }
            crate::exec_handler::smss_attribute_probe_trace::trace_smss_attribute_terminal(
                pending.pi, pending.tid, hosted_file_id, pending.irp_id,
                terminal_status, pending.owned_syscall_status().unwrap_or(terminal_status),
            );
        }
        let table = &mut *core::ptr::addr_of_mut!(PENDING_FILE_IO);
        let finished = table
            .finish_owner_exact(identity, pending.irp_id)
            .expect("completed pending File owner did not retire");
        pending_device_control_trace::stage(identity, pending.irp_id,
            pending_device_control_trace::Stage::Retired, None);
        file_set_owner_receipts::retired(identity, finished, terminal_status);
        pending_pipe_read_trace::retired(identity, pending.irp_id);
        mounted_read_lifetime_trace::retired(identity, pending.irp_id);
        mounted_installer_file_trace::retired(identity, pending.irp_id);
        if let Some(file_id) = finished.route.hosted_file_id() {
            if matches!(finished.major, nt_io_abi::major::IRP_MJ_READ | nt_io_abi::major::IRP_MJ_WRITE) {
                let fs_context = driver_launch::hosted_file_route(file_id)
                    .map_or(0, |(_, context)| context);
                crate::exec_handler::trace_setup_scm_pipe_transition(
                    b"owner-retired", finished.pi as usize, finished.badge, finished.tid,
                    None, file_id, fs_context, finished.irp_id, finished.major,
                    terminal_status, terminal_information, finished.delivery_state,
                    finished.reply_required,
                );
            }
        }
        crate::pending_file_caller::retire(identity);
        if finished.major == nt_io_abi::major::IRP_MJ_WRITE {
            routed_write_coherence::settle_pending(
                nt_handler, finished.irp_id, terminal_status, terminal_information,
            );
        }
        if let Some(event) = finished.transfer_event {
            assert!(finished.event_obj_idx == u64::MAX || finished.event_obj_idx == event.native_identity);
            nt_handler.release_transfer_event(event);
        }
        match finished.operation {
            nt_io_manager::PendingFileIoOperation::Transfer => {
                nt_handler.release_file_reference(finished.route.hosted_file_id().expect("provider completion lost its File route"));
            }
            nt_io_manager::PendingFileIoOperation::Create(create) => {
                crate::native_device_path_trace::pended_create(
                    b"final", finished.pi as usize,
                    nt_handler.hosted_process_generation(finished.pi as usize),
                    finished.route.hosted_file_id().unwrap_or(0), None,
                    terminal_status as u32, create.handle_value,
                );
                if create.handle_value == 0 {
                    nt_handler.release_unpublished_hosted_create(finished);
                }
            }
            nt_io_manager::PendingFileIoOperation::SetFileName(operation) => {
                let transaction_id =
                    nt_io_manager::PendingSetFileNameId::from_raw(operation.transaction_id)
                        .expect("set-file-name completion lost its transaction generation");
                let transaction = (&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                    .take_for_update(transaction_id)
                    .expect("set-file-name completion lost its captured transaction");
                if transaction.target_file_id != 0
                    && driver_launch::abandon_unpublished_hosted_file(transaction.target_file_id).is_err()
                {
                    assert!((&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                        .restore_retirement(transaction_id, transaction));
                    FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
                } else {
                    assert!((&mut *core::ptr::addr_of_mut!(PENDING_SET_FILE_NAMES))
                        .finish_update(transaction_id));
                }
                nt_handler.release_file_reference(finished.route.hosted_file_id().expect("provider rename lost its File route"));
            }
            nt_io_manager::PendingFileIoOperation::AttributeQuery(_) => {}
            // Settlement turns the row into an owned inline result, which releases its File
            // reference before retiring. A row that retires unsettled still holds it.
            nt_io_manager::PendingFileIoOperation::ObjectNameQuery(_) => {
                nt_handler.release_file_reference(finished.route.hosted_file_id().expect("File name query lost its File route"));
            }
            nt_io_manager::PendingFileIoOperation::LocalByteLock(_)
            | nt_io_manager::PendingFileIoOperation::LocalDirectoryNotify(_)
            | nt_io_manager::PendingFileIoOperation::OwnedInline(_)
            | nt_io_manager::PendingFileIoOperation::LocalBuffered(_)
            | nt_io_manager::PendingFileIoOperation::LocalFlush(_) => {}
            nt_io_manager::PendingFileIoOperation::OwnedModeInputCapture(_)
            | nt_io_manager::PendingFileIoOperation::OwnedModePrecommit(_)
            | nt_io_manager::PendingFileIoOperation::OwnedBasicPreflight(_) => {
                unreachable!("finished File owner retained nonterminal preparation")
            }
        }
        delivered += 1;
        let trace_completion = FILE_IO_COMPLETION_TRACE.fetch_add(1, Ordering::Relaxed) < 32
            || (is_pipe_transceive
                && PIPE_TRANSCEIVE_COMPLETION_TRACE.fetch_add(1, Ordering::Relaxed) < 16);
        if trace_completion {
            print_str(b"[file-io-complete] irp=0x");
            print_hex_u64(pending.irp_id);
            print_str(b" file=");
            print_pending_file_route(pending.route);
            print_str(b" major=0x");
            print_hex(pending.major as u32);
            if pending.control_code != 0 {
                print_str(b" control=0x");
                print_hex(pending.control_code);
            }
            print_str(b" status=0x");
            print_hex(terminal_status);
            print_str(b" info=");
            print_u64(terminal_information);
            print_str(b"\n");
        }
    }
    restore_file_io_mirrors!();
    nt_handler.loop_ctx = saved_ctx;
    if completions.finish() {
        // A row may have been visited before its completion was published. Redrive at this
        // boundary's finalization rather than waiting for an unrelated wake.
        FILE_IO_DELIVERY_RETRY_PENDING.store(true, Ordering::Release);
    }
    let settled = if finish_settled_busy_only {
        0
    } else {
        pending_file_busy::redrive_wakes(nt_handler)
    };
    restore_file_io_mirrors!();
    (delivered, settled)
}

/// Resume `NtCancelIoFile` only after every canonical IRP selected for its exact File/thread pair
/// has published through its original owner and been acknowledged. The cancellation syscall's own
/// IOSB is best effort, matching NT's guarded final write; a late invalidation cannot wedge drain.
unsafe fn file_irp_drain_redrive_all(nt_handler: &mut ExecNtHandler) -> u64 {
    if (&*core::ptr::addr_of!(PENDING_FILE_IRP_DRAINS)).is_empty() {
        return 0;
    }
    let saved_client_pi = crate::executor::local().client_pi.load(Ordering::Relaxed);
    let saved_scratch_base = crate::executor::local().scratch_base.load(Ordering::Relaxed);
    let saved_pi = nt_handler.pi;
    let saved_ctx = nt_handler.loop_ctx;
    let mut resumed = 0u64;
    let mut cursor = 0usize;
    while let Some((slot, pending)) =
        (&*core::ptr::addr_of!(PENDING_FILE_IRP_DRAINS)).next_from(cursor)
    {
        cursor = slot + 1;
        if !driver_launch::file_thread_io_drain_state(pending.file_id, pending.tid).is_drained() {
            continue;
        }
        if nt_handler.capture_thread_process_identity(pending.pi as usize, pending.tid)
            != pending.process
        {
            continue;
        }

        let Some((_, _, _, _, scratch_base)) =
            mirror_ctx_for(nt_handler, pending.badge, pending.pi as usize, pending.tid)
        else {
            // The drain row still owns the File reference and any unpublished Reply.
            continue;
        };
        crate::executor::local().client_pi.store(pending.pi as u64, Ordering::Relaxed);
        crate::executor::local().scratch_base.store(scratch_base, Ordering::Relaxed);
        nt_handler.loop_ctx = saved_ctx.and_then(|ctx| ctx.for_process(pending.pi as usize));
        nt_handler.pi = pending.pi as usize;

        let mut delivery_state = pending.delivery_state;
        if delivery_state & nt_io_manager::FILE_IRP_DRAIN_IOSB_PUBLISHED == 0 {
            let _ = nt_handler.xas_try_write_buf(pending.iosb_va, &0u32.to_le_bytes());
            let _ = nt_handler.xas_try_write_buf(pending.iosb_va + 8, &0u64.to_le_bytes());
            delivery_state = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IRP_DRAINS))
                .mark_iosb_published_exact(slot, pending.file_id, pending.tid)
                .expect("File IRP drain IOSB owner disappeared");
        }
        if delivery_state & nt_io_manager::FILE_IRP_DRAIN_REPLY_PUBLISHED == 0 {
            let Some(cap) = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IRP_DRAINS))
                .begin_reply_exact(slot, pending.file_id, pending.tid)
            else {
                // An entered Reply has an uncertain effect and must never be replayed.
                continue;
            };
            let replied = reply_parked_syscall(cap, 0);
            if !replied {
                // Keep the exact Reply and File owners until delivery can be reconciled.
                continue;
            }
            thread_wait_state_clear_badge_ready(nt_handler, pending.badge);
            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IRP_DRAINS))
                .finish_reply_exact(slot, pending.file_id, pending.tid, true)
                .expect("File IRP drain reply publication owner disappeared");
        }
        let finished = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IRP_DRAINS))
            .finish_exact(slot, pending.file_id, pending.tid)
            .expect("completed File IRP drain owner did not retire");
        release_reply_pool_cap(finished.reply_cap);
        nt_handler.release_file_reference(finished.file_id);
        resumed += 1;
    }
    crate::executor::local().client_pi.store(saved_client_pi, Ordering::Relaxed);
    crate::executor::local().scratch_base.store(saved_scratch_base, Ordering::Relaxed);
    nt_handler.pi = saved_pi;
    nt_handler.loop_ctx = saved_ctx;
    resumed
}

pub(crate) unsafe fn file_irp_drain_dependents_quiescent_exact(
    pi: u32,
    process: nt_user_host::process_identity::ProcessIdentity,
) -> bool {
    !(&*core::ptr::addr_of!(PENDING_FILE_IRP_DRAINS)).has_process_exact(pi, process)
}

/// The process has its own copy of this image page, but it was trimmed. Reading the file's page
/// instead would lose what the process wrote.
unsafe fn restore_trimmed_copyin_page(pi: u64, page: u64) -> bool {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if handler.is_null() {
        return false;
    }
    (*handler)
        .hosted_process_generation(pi as usize)
        .is_some_and(|generation| service_restore_trimmed_page(pi, page, generation) == Ok(true))
}

unsafe fn ensure_client_copyin_dll_page(
    pi: u64,
    page: u64,
    scratch_base: u64,
    reg: &nt_dll_registry::Registry,
    dll_pes: &[Option<nt_pe_loader::PeFile>],
) -> bool {
    if hosted_thread_memory_access(pi, page, nt_address_space::PAGE_SIZE).is_err() {
        return false;
    }
    if client_copyin_frame_retry_retirement(pi, page).is_err() {
        return false;
    }
    if csrss_frame_get(pi, page) != 0 || client_copyin_frame_get(pi, page) != 0 {
        return true;
    }
    if (&*core::ptr::addr_of!(PROCESS_PAGEFILE)).contains(pi, page) {
        return restore_trimmed_copyin_page(pi, page);
    }
    let Some((i, rva)) = reg.dll_for_page(pi as usize, page) else {
        return false;
    };
    let Some(slot) = dll_pes.get(i) else {
        return false;
    };
    let Some(tpe) = slot.as_ref() else {
        return false;
    };
    client_copyin_frame_build(pi, page, scratch_base, tpe, rva).is_ok()
}

unsafe fn ensure_client_copyin_dll_page_for(
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    page: u64,
    scratch_base: u64,
    reg: &nt_dll_registry::Registry,
    dll_pes: &[Option<nt_pe_loader::PeFile>],
) -> bool {
    if hosted_thread_memory_access(pi, page, nt_address_space::PAGE_SIZE).is_err()
        || client_copyin_frame_retry_retirement_for(pi, process, page).is_err()
    {
        return false;
    }
    let Ok(prefetch) = client_copyin_frame_lookup_for(pi, process, page) else {
        return false;
    };
    let Ok(backing) = nt_memory_manager::admit_client_copy_backing(
        pi,
        process,
        page,
        &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY),
        shared_image_mapping_identity(pi, page),
    ) else {
        return false;
    };
    if (&*core::ptr::addr_of!(PROCESS_PAGEFILE)).contains(pi, page) {
        return restore_trimmed_copyin_page(pi, page);
    }
    if backing.resident.is_some()
        || backing.shared_image
        || prefetch.is_some()
        || dll_cache_get(page) != 0
    {
        return true;
    }
    let Some((index, rva)) = reg.dll_for_page(pi as usize, page) else {
        return false;
    };
    let Some(pe) = dll_pes.get(index).and_then(Option::as_ref) else {
        return false;
    };
    client_copyin_frame_build_for(pi, process, page, scratch_base, pe, rva).is_ok()
}

unsafe fn prefill_client_copyin_dll_range_pages(
    pi: u64,
    va: u64,
    len: usize,
    scratch_base: u64,
    reg: &nt_dll_registry::Registry,
    dll_pes: &[Option<nt_pe_loader::PeFile>],
) {
    if hosted_thread_memory_access(pi, va, len as u64).is_err() {
        return;
    }
    if len == 0 {
        return;
    }
    let Some(last) = va.checked_add(len as u64 - 1) else {
        return;
    };
    let mut page = va & !0xfffu64;
    let last_page = last & !0xfffu64;
    loop {
        let _ = ensure_client_copyin_dll_page(pi, page, scratch_base, reg, dll_pes);
        if page == last_page {
            break;
        }
        page += 0x1000;
    }
}

unsafe fn prefill_client_large_string_pages(
    pi: u64,
    descriptor_va: u64,
    scratch_base: u64,
    reg: &nt_dll_registry::Registry,
    dll_pes: &[Option<nt_pe_loader::PeFile>],
) {
    let mut raw = [0u8; 16];
    if !img_spawn::client_copyin_mapped(
        pi,
        descriptor_va,
        &mut raw,
        scratch_base,
    ) {
        return;
    }
    let Ok(descriptor) = nt_user_callback::LargeUnicodeStringDescriptor::parse(&raw) else {
        return;
    };
    let mut offset = 0usize;
    let length = descriptor.length_bytes as usize;
    if hosted_thread_memory_access(pi, descriptor.buffer, length as u64).is_err() {
        return;
    }
    let mut last_page = u64::MAX;
    while offset < length {
        let current = descriptor.buffer + offset as u64;
        let page = current & !0xfffu64;
        if page != last_page {
            let _ = ensure_client_copyin_dll_page(pi, page, scratch_base, reg, dll_pes);
            last_page = page;
        }
        let page_remaining = 0x1000usize - (current as usize & 0xfff);
        offset += page_remaining.min(length - offset);
    }
}

unsafe fn prefill_client_large_string_pages_for(
    pi: u64,
    process: nt_memory_manager::ProcessIdentity,
    descriptor_va: u64,
    scratch_base: u64,
    reg: &nt_dll_registry::Registry,
    dll_pes: &[Option<nt_pe_loader::PeFile>],
) {
    let mut raw = [0u8; 16];
    if !img_spawn::client_copyin_process_mapped_for(
        pi, process, descriptor_va, &mut raw, scratch_base,
    ) {
        return;
    }
    let Some(input) = nt_kernel_exec::user_string::large_string_input(&raw, RC_ARG_BUF_CAP) else {
        return;
    };
    if input.length == 0
        || hosted_thread_memory_access(pi, input.buffer, input.length).is_err()
    {
        return;
    }
    let mut page = input.buffer & !0xfffu64;
    let last_page = (input.buffer + input.length - 1) & !0xfffu64;
    loop {
        let _ = ensure_client_copyin_dll_page_for(pi, process, page, scratch_base, reg, dll_pes);
        if page == last_page {
            break;
        }
        page += 0x1000;
    }
}

/// Resolve an executable thread's current process owner without decoding a replacement identity.
#[inline]
fn owner_top_badge_for(nt_handler: &ExecNtHandler, badge: u64) -> Option<u64> {
    let runtime = nt_handler.admit_hosted_thread_ingress(badge).ok()?;
    nt_handler.hosted_process_top_badge(runtime.pi)
}

fn owner_bit_for_badge(nt_handler: &ExecNtHandler, badge: u64) -> u64 {
    owner_top_badge_for(nt_handler, badge)
        .and_then(|owner| u32::try_from(owner).ok())
        .and_then(|owner| 1u64.checked_shl(owner))
        .unwrap_or(0)
}

fn wait_parked_owner_mask(nt_handler: &ExecNtHandler) -> u64 {
    const OWNER_THREAD_BADGE_SNAPSHOT: usize = 64;
    let mut mask = 0u64;
    for pi in 0..MAX_PI {
        let mut threads = [HostedThreadQuiesceRecord::empty(); OWNER_THREAD_BADGE_SNAPSHOT];
        if let Some(snapshot) = hosted_process_wait_snapshot(nt_handler, pi, &mut threads) {
            if snapshot.all_parked {
                mask |= 1u64 << snapshot.owner;
            }
        }
    }
    mask
}

#[derive(Clone, Copy)]
struct HostedProcessWaitSnapshot {
    owner: u64,
    count: usize,
    live: bool,
    all_parked: bool,
    overflow: bool,
}

fn hosted_process_wait_snapshot(
    nt_handler: &ExecNtHandler,
    pi: usize,
    threads: &mut [HostedThreadQuiesceRecord],
) -> Option<HostedProcessWaitSnapshot> {
    if !hosted_process_pi_can_run(nt_handler, pi) {
        return None;
    }
    let owner = nt_handler.hosted_process_top_badge(pi)?;
    if owner >= 64 {
        return None;
    }
    let (count, overflow) = nt_handler.hosted_thread_quiesce_records_for_pi(pi, threads);
    use nt_hosted_runtime::HostedThreadParkState as ParkState;
    let census = nt_hosted_runtime::hosted_thread_parked_census(
        threads[..count]
            .iter()
            .copied()
            .map(|thread| match thread.state {
                Some(nt_process::ThreadState::Ready) | Some(nt_process::ThreadState::Running) => {
                    ParkState::ReadyOrRunning
                }
                Some(nt_process::ThreadState::Waiting) => ParkState::Waiting {
                    parked: thread_wait_state_exact_caller_parked(thread.caller),
                },
                Some(nt_process::ThreadState::Initialized)
                | Some(nt_process::ThreadState::Suspended)
                | Some(nt_process::ThreadState::Terminated) => ParkState::Inactive,
                None => ParkState::Unknown,
            }),
        overflow,
    );
    Some(HostedProcessWaitSnapshot {
        owner,
        count,
        live: census.live,
        all_parked: census.all_parked,
        overflow,
    })
}

fn hosted_process_pi_can_run(nt_handler: &ExecNtHandler, pi: usize) -> bool {
    if !hosted_process_pi_is_live(pi) {
        return false;
    }
    nt_handler
        .pm_pid_for_pi(pi)
        .is_none_or(|pid| !nt_handler.pm.is_process_signaled(pid))
}

fn trace_wait_owner_mask_after_mark(
    nt_handler: &ExecNtHandler,
    pi: usize,
    badge: u64,
    live: u64,
    crash_parked: u64,
    wait_parked: u64,
) {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    if n >= 320 {
        return;
    }
    const OWNER_THREAD_BADGE_SNAPSHOT: usize = 64;
    let mut threads = [HostedThreadQuiesceRecord::empty(); OWNER_THREAD_BADGE_SNAPSHOT];
    let snapshot = hosted_process_wait_snapshot(nt_handler, pi, &mut threads);
    print_str(b"[wait-owner] #");
    print_u64(n);
    print_str(b" pi=");
    print_u64(pi as u64);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" owner=");
    if let Some(snapshot) = snapshot {
        print_u64(snapshot.owner);
    } else {
        print_str(b"unknown");
    }
    print_str(b" live=0x");
    print_hex_u64(live);
    print_str(b" crash=0x");
    print_hex_u64(crash_parked);
    print_str(b" wait=0x");
    print_hex_u64(wait_parked);
    print_str(b" remaining=0x");
    print_hex_u64(live & !(crash_parked | wait_parked));
    let Some(snapshot) = snapshot else {
        print_str(b" snapshot=unavailable\n");
        return;
    };
    print_str(b" owner-bit=");
    print_u64(((snapshot.owner < 64) && (wait_parked & (1u64 << snapshot.owner)) != 0) as u64);
    print_str(b" snapshot-live=");
    print_u64(snapshot.live as u64);
    print_str(b" all-parked=");
    print_u64(snapshot.all_parked as u64);
    print_str(b" overflow=");
    print_u64(snapshot.overflow as u64);
    print_str(b" threads=");
    for thread in threads[..snapshot.count].iter().copied() {
        print_wait_snapshot_thread(thread);
    }
    print_str(b"\n");
}

fn print_wait_snapshot_thread(thread: HostedThreadQuiesceRecord) {
    print_u64(thread.badge);
    print_str(b":");
    match thread.state {
        Some(nt_process::ThreadState::Initialized) => print_str(b"I"),
        Some(nt_process::ThreadState::Ready) => print_str(b"Ready"),
        Some(nt_process::ThreadState::Running) => print_str(b"Run"),
        Some(nt_process::ThreadState::Waiting) => print_str(b"Wait"),
        Some(nt_process::ThreadState::Suspended) => print_str(b"S"),
        Some(nt_process::ThreadState::Terminated) => print_str(b"T"),
        None => print_str(b"?"),
    }
    print_str(if thread_wait_state_badge_parked(thread.badge) {
        b"/P "
    } else {
        b"/- "
    });
}

fn trace_smss_file_busy_wait(waiter: nt_io_manager::SynchronousFileWaiter) {
    static N: AtomicU64 = AtomicU64::new(0);
    if waiter.pi != 0 || N.fetch_add(1, Ordering::Relaxed) >= 24 { return; }
    print_str(b"[smss-file-busy] ssn=");
    print_u64(waiter.service_number as u64);
    print_str(b" handle=0x");
    print_hex_u64(waiter.handle as u64);
    print_str(b" tid=");
    print_u64(waiter.tid);
    print_str(b" file=0x");
    match waiter.route {
        nt_io_manager::FileIoWaitRoute::Hosted { file_id, .. } => print_hex_u64(file_id),
        nt_io_manager::FileIoWaitRoute::LocalOverlay { file_object } => print_hex_u64(file_object),
    }
    print_str(b"\n");
}

/// A DEADLINE-LESS wait park is the one park that can wedge the boot: the parked thread can only be
/// woken by another RUNNABLE thread, and if none is left the loop's next `recv` blocks forever —
/// past even the wall-clock stall watchdog, which lives at the loop top and therefore never runs.
/// Trace each indefinite park with the masks read by the quiesce test. The wait owner mask is derived
/// from live per-thread parked state, not from the current thread's role.
#[track_caller]
fn trace_indefinite_wait_park(
    nt_handler: &ExecNtHandler,
    badge: u64,
    live: u64,
    crash_parked: u64,
    wait_parked: u64,
) {
    static N: AtomicU64 = AtomicU64::new(0);
    if N.fetch_add(1, Ordering::Relaxed) >= 320 {
        return;
    }
    print_str(b"[wait-park] site=");
    print_u64(core::panic::Location::caller().line() as u64);
    print_str(b" pi=");
    print_u64(nt_handler.pi as u64);
    print_str(b" tid=");
    print_u64(nt_handler.current_tid);
    print_str(b" ssn=");
    print_u64(nt_handler.current_service_number as u64);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" owner=");
    match owner_top_badge_for(nt_handler, badge) {
        Some(owner) => print_u64(owner),
        None => print_str(b"unknown"),
    }
    print_str(b" top-level=");
    print_u64(pi_is_top_level(nt_handler, badge) as u64);
    print_str(b" live=0x");
    print_hex_u64(live);
    print_str(b" crash=0x");
    print_hex_u64(crash_parked);
    print_str(b" wait=0x");
    print_hex_u64(wait_parked);
    print_str(b"\n");
}

/// A top-level process badge is the process's main hosted thread, not a listener/worker sub-thread.
#[inline]
fn pi_is_top_level(nt_handler: &ExecNtHandler, badge: u64) -> bool {
    hosted_pi_for_top_badge(nt_handler, badge).is_some()
}

/// The bitmask of LIVE top-level process badges (smss is always live; the rest once SPAWNED).
/// Used by the quiesce test: the boot has no forward progress possible once every live top-level
/// process is crash-parked (so the loop's next `recv` would block on the fault-EP forever).
#[inline]
unsafe fn live_top_badges(nt_handler: &ExecNtHandler) -> u64 {
    const OWNER_THREAD_BADGE_SNAPSHOT: usize = 64;
    let mut mask = 0u64;
    for pi in 0..MAX_PI {
        let mut threads = [HostedThreadQuiesceRecord::empty(); OWNER_THREAD_BADGE_SNAPSHOT];
        if let Some(snapshot) = hosted_process_wait_snapshot(nt_handler, pi, &mut threads) {
            if snapshot.live {
                mask |= 1u64 << snapshot.owner;
            }
        }
    }
    mask
}

/// Top-level process owners that currently have at least one Ready/Running hosted thread.
#[inline]
unsafe fn runnable_top_badges(nt_handler: &ExecNtHandler) -> u64 {
    const OWNER_THREAD_BADGE_SNAPSHOT: usize = 64;
    let mut mask = 0u64;
    for pi in 0..MAX_PI {
        let mut threads = [HostedThreadQuiesceRecord::empty(); OWNER_THREAD_BADGE_SNAPSHOT];
        if hosted_process_wait_snapshot(nt_handler, pi, &mut threads).is_none() {
            continue;
        }
        let Some(owner) = nt_handler.hosted_process_top_badge(pi) else {
            continue;
        };
        if owner >= 64 {
            continue;
        }
        if threads.iter().any(|thread| {
            matches!(
                thread.state,
                Some(nt_process::ThreadState::Ready) | Some(nt_process::ThreadState::Running)
            )
        }) {
            mask |= 1u64 << owner;
        }
    }
    mask
}

/// One-line progress trace for the dbgk target-blocking self-test: which fault the throwaway client
/// took and what its progress MARKER read at that moment. Six lines per boot — they are the
/// human-readable record of "parked, not progressed" / "resumed, and continued".
unsafe fn dbgk_blk_trace(tag: &[u8], msginfo: u64, m0: u64, m1: u64, marker: u64) {
    print_str(b"[dbgk-blk] ");
    print_str(tag);
    print_str(b" label=");
    print_u64(msginfo >> 12);
    print_str(b" m0=0x");
    print_hex(m0 as u32);
    print_str(b" m1=0x");
    print_hex(m1 as u32);
    print_str(b" marker=");
    print_u64(marker);
    print_str(b"\n");
}

/// One-line progress trace for the DbgUiRemoteBreakin self-test. The marker is the remote target's
/// private proof page: zero means the selected event was admission noise, `0x11` means the break-in
/// thread reached its entry point, and `0x12` means it resumed past the breakpoint.
unsafe fn dbgk_brk_trace(tag: &[u8], msginfo: u64, m0: u64, m1: u64, marker: u64) {
    print_str(b"[dbgk-brk] ");
    print_str(tag);
    print_str(b" label=");
    print_u64(msginfo >> 12);
    print_str(b" m0=0x");
    print_hex(m0 as u32);
    print_str(b" m1=0x");
    print_hex(m1 as u32);
    print_str(b" marker=0x");
    print_hex(marker as u32);
    print_str(b"\n");
}
