//! Park, quiesce and refusal steps of the service loop (issue #382, loop hoist).
//!
//! These were the loop-local macros `park_and_log!`, `mark_wait_parked!`,
//! `dbgk_forward_exception!`, `dbgk_block_and_park!` and `reject_hosted_ingress!`. A helper that
//! always ends the turn is a method of `LoopState` and returns `Turn`. A helper that can fall
//! through takes only the groups it needs, because its caller still holds the loop's other
//! references. Every function is `#[track_caller]`, so a recorded exit site is still the line of the outermost call.

use super::loop_receive::receive;
use super::*;
use crate::executor::local;

impl LoopState<'_> {
    // park_and_log!(label, ip, cr2): the generalized UNRECOVERABLE-fault handler. Logs once per
    // top-level process (`[parked] pi=.. badge=.. fault=.. ip=.. cr2=..`), marks its crash bit,
    // flushes this pi's fault bookkeeping, then QUIESCE-checks (if every live top-level process is
    // now crash-parked, break → the gate runs + qemu_exit) else recv-next WITHOUT replying (the
    // faulting thread stays blocked in-kernel, exactly like the cooperative listener-park) and
    // continue the loop for another badge. Uses the surrounding loop locals directly (single call
    // site style), so it must be invoked where they are all in scope.
    #[track_caller]
    pub(super) unsafe fn park_and_log(&mut self, pi: usize, label: &[u8], ip: u64, cr2: u64) -> Turn {
        let lp = self;
        let nt_handler = &mut *lp.handler;
        let procs = &mut *lp.procs.procs;
        let fault_ep = lp.ingress.fault_ep;
        assert!(drop_current_hosted_reply(), "crash containment must retire the current Call");
        let __bit = owner_bit_for_badge(nt_handler, lp.msg.badge);
        // ★ THE LOG LINE IS PER *THREAD* BADGE, the crash BIT is per process. A hosted process
        // has several threads and one of them can already have milestone-parked (which sets the
        // process's crash bit) — suppressing the print on the process bit then SILENCED a
        // genuinely NEW fault on a different thread, and the boot quiesced with no fault line at
        // all. Measured in batch 59: winlogon's worker parked on an empty GetMessage, then its
        // main thread faulted post-profile-copy and printed NOTHING.
        let __log_bit = 1u64 << (lp.msg.badge & 63);
        let __already = (lp.parks.crash_logged & __log_bit) != 0;
        lp.parks.crash_logged |= __log_bit;
        lp.parks.crash_parked |= __bit;
        service_watchdog_record_crash_parked(lp.parks.crash_parked);
        if !__already {
            print_str(b"[parked] pi=");
            print_u64(pi as u64);
            print_str(b" badge=");
            print_u64(lp.msg.badge);
            print_str(b" fault=");
            print_str(label);
            print_str(b" ip=0x");
            print_hex((ip >> 32) as u32);
            print_hex(ip as u32);
            print_str(b" cr2=0x");
            print_hex((cr2 >> 32) as u32);
            print_hex(cr2 as u32);
            print_str(b" -> PARK process (unrecoverable); loop continues\n");
        }
        procs[pi].faults = lp.exit.faults;
        procs[pi].first = lp.exit.first;
        procs[pi].ntfaults = lp.exit.ntfaults;
        // ★ DEAD-CLIENT CALLBACK UNWIND. If this process died while it was running a win32k
        // user-mode callback, win32k's dispatch is SUSPENDED inside `KeUserModeCallback` waiting
        // for a reply this thread can no longer send. Unwind those continuations now and resume
        // win32k with a failure NTSTATUS, so the isolated component returns to its idle dispatch
        // receive loop instead of being stranded (which would block the shared loop's next `recv`
        // forever = boot wedge, no gate, no measurement). No-op when the process held no
        // callbacks. See win32k_glue::unwind_dead_client_user_callbacks.
        let _ = win32k_glue::unwind_dead_client_user_callbacks(pi as u32);
        drain_deferred_user_callback_returns(
            nt_handler,
            CallbackDrain::WithinEvent,
            procs,
        );
        // QUIESCE: no live top-level process can still make forward progress → nothing left to
        // serve. A waiting process counts too (matching every other quiesce site): a crash-park plus
        // all-others-cooperatively-waiting leaves NO runnable signaler, so the next `recv` would
        // block forever. LSA readiness alone does not prove other processes have stopped.
        if !hosted_process_can_progress(nt_handler, lp.parks.crash_parked)
            && !pre_user_shell_frontier_pending(
                nt_handler,
                lp.parks.crash_parked,
                b"all-live-parked",
            )
            && !defer_quiesce_for_root_continuations(b"all-live-parked")
            && !crate::mounted_volume::mounted_create_outstanding()
            && !crate::mounted_volume::mounted_read_outstanding()
            && !crate::mounted_volume::mounted_directory_outstanding()
            && !crate::mounted_volume::disk_file_outstanding()
            && !driver_launch::mounted_native_physical_irp_pending()
            && !crate::native_directory_open_work::occupied()
            && !crate::native_file_target_open_work::occupied()
            && !crate::native_directory_effect_work::has_outstanding(nt_handler)
            && !crate::provider_directory_broker::has_outstanding()
        {
            print_str(b"[quiesce] all live processes parked/waiting -> run gate\n");
            lp.exit.stop = ip;
            lp.exit.record(b"crash-all-live-parked");
            return Turn::Exit;
        }
        let _ = finalize_service_loop_state(nt_handler);
        let (nb, nmi, nm0, nm1, nm2, nm3) = match receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep,
            || local().reply_main_slot.load(Ordering::Relaxed),
        ) {
            ControlFlow::Continue(message) => message,
            ControlFlow::Break(turn) => return turn,
        };
        lp.msg.badge = nb;
        lp.msg.mi = nmi;
        lp.msg.m0 = nm0;
        lp.msg.m1 = nm1;
        lp.msg.m2 = nm2;
        lp.msg.m3 = nm3;
        Turn::Next
    }

    /// The pass started with a selected Receive child pending and no page-in owns it (#710):
    /// only that child may run. Any other current arrival is not the child, and admitting it as
    /// the child panicked. A notification is latched as an executive event, an unrelated Call
    /// returns to its own row unexecuted, and a rescan's consumed message is left alone; then
    /// the root receives again, where the hosted selector delivers the child first.
    #[track_caller]
    pub(super) unsafe fn pending_receive_child_arrival(
        &mut self,
        rescan: bool,
    ) -> ControlFlow<Turn, HostedThreadRuntime> {
        use nt_user_host::pending_receive_child::{pending_child_arrival, PendingChildArrival};
        use crate::spawn_hosts::shared_ingress::owner::runtime;
        let lp = self;
        let reply = local().reply_main_slot.load(Ordering::Relaxed);
        match pending_child_arrival(receive_child_root_event(&lp.msg), rescan) {
            PendingChildArrival::AdmitChild => {
                let Ok(child) = lp.handler.admit_hosted_thread_ingress(lp.msg.badge) else {
                    return ControlFlow::Break(lp.reject_hosted_ingress());
                };
                assert!(runtime::receive_child_is_current(child.binding(), reply),
                    "only the exact selected Receive child may run while its parent is held");
                return ControlFlow::Continue(child);
            }
            PendingChildArrival::LatchNotification => {
                let _ = crate::spawn_hosts::pump_handle_executive_event_badge(lp.msg.badge);
            }
            PendingChildArrival::ReturnUnrelated => {
                return_current_call(&mut lp.ingress, &mut *lp.handler, &mut lp.exit, &mut lp.msg,
                    b"receive-child-unrelated-defer", None)?;
            }
            PendingChildArrival::ReceiveAgain => {}
        }
        let nt_handler = &mut *lp.handler;
        let fault_ep = lp.ingress.fault_ep;
        let received = match receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep,
            || local().reply_main_slot.load(Ordering::Relaxed),
        ) {
            ControlFlow::Continue(message) => message,
            ControlFlow::Break(turn) => return ControlFlow::Break(turn),
        };
        (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
        ControlFlow::Break(Turn::Next)
    }

        // This endpoint admits hosted faults/native Calls, not asynchronous Send traffic. A
        // rejected caller's uniquely owned Reply must be cancelled before the next receive.
    #[track_caller]
    pub(super) unsafe fn reject_hosted_ingress(&mut self) -> Turn {
        let lp = self;
        reject_hosted_ingress(&mut lp.ingress, &mut *lp.handler, &mut lp.exit, &mut lp.msg)
    }
}

/// Return the current, unexecuted Call to its ingress row, which delivers it again later. Its
/// caller then receives the next event.
///
/// When the row refuses, only a Call the refusal provably left untouched is rejected (#382 S4e):
/// its caller is stopped and the loop goes on. Any other refused Call may be partly returned, so
/// its Reply stays owned and the loop stops under `reason`, or under `receipt` when given.
#[track_caller]
pub(super) unsafe fn return_current_call(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    msg: &mut Message,
    reason: &'static [u8],
    receipt: Option<nt_user_host::receive_stop_receipt::ReceiveStopReceipt>,
) -> ControlFlow<Turn> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let reply = local().reply_main_slot.load(Ordering::Relaxed);
    let witness = runtime::witness_delivered_badge(msg.badge);
    if runtime::defer_hosted_delivery(reply, msg.badge).is_ok() {
        return ControlFlow::Continue(());
    }
    let untouched = witness.is_some_and(|witness| runtime::delivered_call_left_untouched(&witness));
    trace_handback_refusal(reason, msg.badge, untouched);
    if untouched {
        return ControlFlow::Break(reject_hosted_ingress(ingress, nt_handler, exit, msg));
    }
    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
    exit.stop_ssn = 0;
    match receipt {
        Some(receipt) => exit.record_receive_stop(receipt),
        None => exit.record(reason),
    }
    ControlFlow::Break(Turn::Exit)
}

/// Bounded by the Calls refused: an untouched Call is rejected once, and any other refusal
/// stops the loop.
fn trace_handback_refusal(reason: &[u8], badge: u64, untouched: bool) {
    print_str(b"[ingress-handback-refused] reason=");
    print_str(reason);
    print_str(b" badge=");
    print_u64(badge);
    print_str(if untouched { b" call=untouched action=reject\n" }
        else { b" call=partial action=stop\n" });
}

/// Name why a held owner's current delivery cannot be returned; the loop stops after it.
fn trace_ingress_owner_refusal(cause: &[u8]) {
    print_str(b"[retained-settlement-ingress-owner] cause=");
    print_str(cause);
    print_str(b"\n");
}

/// Reject the current hosted Call: stop and cancel its caller, then receive the next message.
/// Only an uncertain stop keeps the Reply and stops the loop.
pub(super) unsafe fn reject_hosted_ingress(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    msg: &mut Message,
) -> Turn {
    let fault_ep = ingress.fault_ep;
    print_str(b"[service-loop] rejected hosted ingress badge=");
    print_u64(msg.badge);
    print_str(b" label=");
    print_u64(msg.mi >> 12);
    print_str(b"\n");
    if !drop_current_hosted_reply()
        && !crate::root_reply_park::quarantine_current_hosted_reply()
    {
        // Stop is uncertain. Keep the original Reply and its Call owned; another
        // receive would reuse that Reply and could complete the wrong caller.
        print_str(b"[service-loop] rejected ingress Reply retained badge=");
        print_u64(msg.badge);
        print_str(b" reply=");
        print_u64(local().reply_main_slot.load(Ordering::Relaxed));
        print_str(b"\n");
        exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
        exit.stop_ssn = 0;
        exit.record(b"rejected-reply-retained");
        return Turn::Exit;
    }
    let received = match receive(
        ingress, nt_handler, exit, fault_ep,
        || local().reply_main_slot.load(Ordering::Relaxed),
    ) {
        ControlFlow::Continue(message) => message,
        ControlFlow::Break(turn) => return turn,
    };
    (msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3) = received;
    Turn::Next
}

/// An uncertain root-side effect leaves this caller with no answer NT could give (#382 S1).
/// Fence its exact Reply into the handoff table and contain the caller: its thread stays
/// blocked for good, like a hung NT thread, with the uncertain scope retained and never
/// reused, while every other owner keeps being served. As in NT, its process is not terminated
/// for it; whoever terminates that process picks the status, and the fence keeps the Reply
/// (#707). Only a refused fence, which leaves the Reply in root's slot, stops the loop, under
/// the site's `reason`.
#[track_caller]
pub(super) unsafe fn contain_fenced_caller(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    msg: &mut Message,
    procs: &mut [ProcExec],
    caller: nt_user_host::fenced_reply::FencedCaller,
    ssn: u64,
    reason: &'static [u8],
) -> Turn {
    let pi = caller.pi;
    let fenced = fence_win32k_handoff_caller(reason, caller, ssn);
    procs[pi].faults = exit.faults;
    procs[pi].first = exit.first;
    procs[pi].ntfaults = exit.ntfaults;
    if !fenced {
        exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
        exit.stop_ssn = ssn;
        exit.record(reason);
        return Turn::Exit;
    }
    // Bounded by the fence table: each contained caller holds one of its slots for good.
    receive_after_contained_caller(ingress, nt_handler, exit, msg, caller, ssn, reason)
}

/// A contained caller's one receipt, then the next event. The caller's Reply already has its
/// one owner, so the receive uses the Reply now in root's slot.
pub(super) unsafe fn receive_after_contained_caller(
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    msg: &mut Message,
    caller: nt_user_host::fenced_reply::FencedCaller,
    ssn: u64,
    reason: &'static [u8],
) -> Turn {
    print_str(b"[caller-contained] reason=");
    print_str(reason);
    print_str(b" pi/tid/ssn=");
    print_u64(caller.pi as u64);
    print_str(b"/");
    print_u64(caller.tid);
    print_str(b"/");
    print_hex_u64(ssn);
    print_str(b"\n");
    let fault_ep = ingress.fault_ep;
    let received = match receive(
        ingress, nt_handler, exit, fault_ep,
        || local().reply_main_slot.load(Ordering::Relaxed),
    ) {
        ControlFlow::Continue(message) => message,
        ControlFlow::Break(turn) => return turn,
    };
    (msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3) = received;
    Turn::Next
}

// ★ dbgk_forward_exception!(pi, record) — `DbgkForwardException` on the REAL fault path.
//
// Invoked at each site where this loop has CLASSIFIED an unrecoverable USER exception
// (`#PF`/`#GP`/`#UD`/int3/single-step), immediately BEFORE that site's existing handling.
// `ExecNtHandler::dbgk_forward_exception` consults `EPROCESS.DebugPort`: a process with no
// debugger attached returns `false` having done NOTHING (two lookups, no log, no state change),
// so the whole fault path — `park_and_log!`, `crash_parked`, the dead-client callback unwind,
// the win32k arms — behaves byte-identically to before this existed. That is the case for every
// process on the current boot (nothing calls `NtDebugActiveProcess`), so the live serial output
// is unchanged. When a debugger IS attached, a real `DbgKmExceptionApi` event carrying the
// faithful `EXCEPTION_RECORD` (code / flags / address / parameters + FirstChance) is queued on
// its `DEBUG_OBJECT` and any thread parked in `NtWaitForDebugEvent` is woken.
//
// ★ TARGET-SIDE BLOCKING (`DbgkpQueueMessage`'s wait on `DebugEvent->ContinueEvent`). After a
// successful forward the FAULTING THREAD IS PARKED on the event — its reply capability is stolen
// into the `DEBUG_EVENT` — and the site must recv the next event WITHOUT replying
// (`dbgk_block_and_park!` below does exactly that). `NtDebugContinue` then applies the continue
// status: `DBG_CONTINUE` resumes it with the FAULT-flavoured reply (a `#PF` retries the faulting
// instruction, an int3 resumes past it), `DBG_EXCEPTION_NOT_HANDLED` gives the exception
// to the thread's own handlers, and `DBG_TERMINATE_THREAD`/`DBG_TERMINATE_PROCESS` are ENFORCED.
// See `ntdll_plan.md` §D.
pub(super) unsafe fn dbgk_forward_exception(
    nt_handler: &mut ExecNtHandler,
    pi: usize,
    record: nt_process::dbgk::ExceptionRecord,
) -> bool {
    let tid = nt_handler.current_tid;
    let forwarded = nt_handler.dbgk_forward_exception(pi, tid, record, true);
    if forwarded {
        print_str(b"[dbgk] exception forwarded to debugger pi=");
        print_u64(pi as u64);
        print_str(b" code=0x");
        print_hex(record.exception_code);
        print_str(b" addr=0x");
        print_hex((record.exception_address >> 32) as u32);
        print_hex(record.exception_address as u32);
        print_str(b"\n");
    }
    forwarded
}

// dbgk_block_and_park!(pi, kind, ip, sp, flags): BLOCK the faulting thread on the debug event it
// just reported, then recv the next event WITHOUT replying (the thread stays blocked in-kernel,
// exactly like `park_and_log!`'s park, but WAKEABLE — the debugger's continue resumes it).
//
// ★ SAFETY. Reached only when `dbgk_forward_exception!` returned true, i.e. the process really
// has an `EPROCESS.DebugPort` — never on the live boot. If the park cannot be taken (no reply
// object, pool exhausted) it yields `false` and the site's ordinary handling runs unchanged.
// A blocked reporter counts toward the all-parked QUIESCE (it is a cooperative wait), so a
// debugger that never continues still lets the boot reach the gate.
//
// `msg` comes last so that a caller can pass message registers by value before lending it.
#[track_caller]
pub(super) unsafe fn dbgk_block_and_park(
    exit: &mut LoopExit,
    parks: &mut Parks,
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    procs: &mut [ProcExec],
    pi: usize,
    kind: u8,
    ip: u64,
    sp: u64,
    flags: u64,
    msg: &mut Message,
) -> ControlFlow<Turn, bool> {
    let fault_ep = ingress.fault_ep;
    let tid = nt_handler.current_tid;
    let blocked = nt_handler.dbgk_block_reporter(
        pi,
        tid,
        msg.badge,
        kind,
        0,
        ip,
        sp,
        flags,
        0,
    );
    if blocked {
        print_str(b"[dbgk] reporter BLOCKED on continue (fault kind=");
        print_u64(kind as u64);
        print_str(b") pi=");
        print_u64(pi as u64);
        print_str(b" ip=0x");
        print_hex((ip >> 32) as u32);
        print_hex(ip as u32);
        print_str(b"\n");
        procs[pi].faults = exit.faults;
        procs[pi].first = exit.first;
        procs[pi].ntfaults = exit.ntfaults;
        if let ControlFlow::Break(turn) = mark_wait_parked(parks, nt_handler, exit, msg.badge, pi, ip) {
            return ControlFlow::Break(turn);
        }
        let _ = finalize_service_loop_state(nt_handler);
        let (nb, nmi, nm0, nm1, nm2, nm3) = match receive(
            ingress, nt_handler, exit, fault_ep,
            || local().reply_main_slot.load(Ordering::Relaxed),
        ) {
            ControlFlow::Continue(message) => message,
            ControlFlow::Break(turn) => return ControlFlow::Break(turn),
        };
        msg.badge = nb;
        msg.mi = nmi;
        msg.m0 = nm0;
        msg.m1 = nm1;
        msg.m2 = nm2;
        msg.m3 = nm3;
    }
    ControlFlow::Continue(blocked)
}

// mark_wait_parked!(pi): record the current hosted thread as blocked in a deadline-less wait. If no
// process can make progress on its own any more, QUIESCE (break -> the gate runs). `$ip` is the
// reported stop value.
#[track_caller]
pub(super) unsafe fn mark_wait_parked(
    parks: &mut Parks,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    badge: u64,
    pi: usize,
    ip: u64,
) -> ControlFlow<Turn> {
    thread_wait_state_park_badge_waiting(nt_handler, badge);
    trace_wait_owner_mask_after_mark(nt_handler, pi, badge, parks.crash_parked);
    quiesce_if_all_live_parked(parks, nt_handler, exit, pi, ip)
}

/// Run the ordinary all-live and pending-work gate after a caller has published its
/// parked state. Preserve the gate's short-circuit order and exit recording for
/// the existing wait-park path.
#[track_caller]
pub(super) unsafe fn quiesce_if_all_live_parked(
    parks: &Parks,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    pi: usize,
    ip: u64,
) -> ControlFlow<Turn> {
    // Only the validation profile compiles the retained source-probe owner.
    #[cfg(feature = "source-irp-integration")]
    let source_irp_probe_outstanding =
        crate::win32k_glue::source_irp_integration::has_outstanding();
    #[cfg(not(feature = "source-irp-integration"))]
    let source_irp_probe_outstanding = false;
    if !cfg!(feature = "mup-provider-kernel-only")
        && !hosted_process_can_progress(nt_handler, parks.crash_parked)
        && !pre_user_shell_frontier_pending(
            nt_handler,
            parks.crash_parked,
            b"all-live-waiting",
        )
        && !defer_quiesce_for_root_continuations(b"all-live-waiting")
        && nt_handler.pending_driver_start_transfer.is_none()
        && nt_handler.pending_start_driver_loads.iter()
            .all(|slot| !matches!(slot, StartDriverLoadSlot::Pending(_)))
        && !driver_launch::native_disk_proof_hardware_irp_pending()
        && !driver_launch::active_relation_wal_retained()
        && root_maintenance_owner::next_ready_ticket().is_none()
        && !crate::mounted_volume::mounted_create_outstanding()
        && !crate::mounted_volume::mounted_read_outstanding()
        && !crate::mounted_volume::mounted_directory_outstanding()
        && !crate::mounted_volume::disk_file_outstanding()
        && !driver_launch::mounted_native_physical_irp_pending()
        && crate::registry_mutation_work::pending_count() == 0
        && !crate::registry_mutation_work::committed_reports_pending()
        && crate::registry_mutation_work::next_deadline().is_none()
        && !installer_child_span_census::has_pending_gap_observation()
        && crate::mutable_hive_mutation_work::next_deadline(
            monotonic_time_100ns()).is_none()
        && crate::section_metadata_work::next_deadline().is_none()
        && crate::process_image_snapshot_work::next_deadline().is_none()
        && crate::section_pagein_work::next_deadline().is_none()
        && crate::provider_section_map_work::next_deadline().is_none()
        && !crate::provider_section_map_broker::outstanding()
        && crate::native_image_pagein_work::next_deadline().is_none()
        && crate::vm_lock_pagein_work::next_deadline().is_none()
        && crate::vm_copy_work::next_deadline().is_none()
        && crate::service_sec_image::section_writeback_work::next_deadline().is_none()
        && crate::service_sec_image::section_extend_work::next_deadline().is_none()
        && !crate::service_sec_image::pagefile_work::outstanding()
        && crate::service_sec_image::pagefile_create_work::next_deadline().is_none()
        && !driver_launch::hosted_driver_image_fetch::outstanding()
        && crate::provider_section_broker::next_deadline().is_none()
        && !crate::gdi_routed_image_work::has_outstanding()
        && !crate::hosted_kernel_win32k_source_armed::has_outstanding()
        && !crate::provider_win32k_subject::has_outstanding_assigns()
        && !crate::service_sec_image::win32k_file_object_device_name_has_outstanding()
        && !driver_launch::win32k_buffered_ioctl_capture_outstanding()
        && !driver_launch::win32k_async_read_capture_outstanding()
        && !driver_launch::win32k_file_query_capture_outstanding()
        && !driver_launch::source_pnp_capture_outstanding()
        && !driver_launch::source_ioctl_capture_outstanding()
        && !driver_launch::source_fsd_capture_outstanding()
        && !crate::service_sec_image::win32k_process_query_has_outstanding()
        && !source_irp_probe_outstanding
        && !crate::native_directory_open_work::occupied()
        && !crate::native_file_target_open_work::occupied()
        && !crate::native_directory_effect_work::has_outstanding(nt_handler)
        && !crate::provider_directory_broker::has_outstanding()
        && crate::provider_directory_broker::next_deadline().is_none()
    {
        unsafe { driver_launch::print_hosted_pnp_enumeration_evidence(); }
        driver_launch::print_mounted_native_block_quiesce_snapshot();
        print_str(
            b"[quiesce] every live process parked/waiting (no signaler left) -> run gate\n",
        );
        exit.stop = ip;
        let _ = pi;
        exit.record(b"wait-all-live-parked");
        return ControlFlow::Break(Turn::Exit);
    }
    ControlFlow::Continue(())
}

/// What the root's current arrival is while a selected Receive child is pending.
pub(super) unsafe fn receive_child_root_event(
    msg: &Message,
) -> nt_user_host::receive_child_pagein::ReceiveChildRootEvent {
    use nt_user_host::receive_child_pagein::ReceiveChildRootEvent as Event;
    if badge_has_delay_timer(msg.badge) || hosted_irq_lines_from_badge(msg.badge) != 0 {
        Event::Notification
    } else if hosted_ingress_binding(msg.badge).is_some_and(|binding|
        crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_is_current(
            binding, local().reply_main_slot.load(Ordering::Relaxed)))
    {
        Event::SelectedChild
    } else {
        Event::Unrelated
    }
}

/// The root's ordinary Call deferrals, applied to an unexecuted Call that arrived while a turn
/// is parked (#420, #382), and the held parent's own selected Receive child (#382 S2). Every
/// other Call runs, as the ordinary loop would run it.
pub(super) unsafe fn parked_turn_call(
    msg: &Message,
    turn: nt_driver_start::ParkedTurn,
) -> nt_driver_start::ParkedTurnCall {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let win32k_busy = runtime::is_win32k_native_call(msg.mi, msg.m0)
        && component_shared_publication_is_busy();
    let reply = local().reply_main_slot.load(Ordering::Relaxed);
    let held_receive_child = runtime::receive_child_pending()
        && hosted_ingress_binding(msg.badge)
            .is_some_and(|binding| runtime::receive_child_is_current(binding, reply));
    nt_driver_start::parked_turn_call(
        turn, win32k_busy, crate::writable_fs::volume_owner::owns_volume(), held_receive_child,
    )
}

/// How a parked wait leaves.
pub(super) enum ParkOutcome {
    Turn(Turn),
    /// The current Call is unrelated to what the root is parked on and runs now (#382). The
    /// caller admits it as the ordinary loop would; the parked owner keeps its Reply, banks
    /// and lane.
    Admit,
}

/// A `Retained` settlement is an owner waiting on its own native completion (for example a hook
/// File pump behind the lazy checkpoint's physical command). Local work with no completion is
/// never `Retained`. It is never a loop exit: the root waits for its next event with the
/// retained owner and any AddDevice turn kept. Only a proven `Blocked` settlement may exit.
pub(super) unsafe fn wait_retained_settlement(
    msg: &mut Message,
    ingress: &mut Ingress,
    nt_handler: &mut ExecNtHandler,
    exit: &mut LoopExit,
    root_event_consumed: &mut bool,
) -> ParkOutcome {
    // The retained owner's progress so far is not a wake; only what follows is (#382).
    ingress.parked_turns.observe_park();
    trace_retained_settlement_wait(
        ingress.parked_turns.add_device().is_some(),
        crate::driver_launch::scheduler_service_epoch(),
    );
    trace_retained_add_device_owner(nt_handler, ingress.parked_turns.add_device());
    if let Some(turn) = ingress.parked_turns.add_device() {
        // A Call delivered meanwhile runs under the AddDevice turn's policy (#420), as in the
        // turn's own pass. Returning it to its row would not hold it: the next receive would
        // deliver it again and the root would never block (#382).
        use crate::spawn_hosts::shared_ingress::owner::runtime::{
            current_unexecuted_hosted_delivery, defer_hosted_delivery,
            CurrentUnexecutedHostedDelivery as Delivery,
        };
        let reply = local().reply_main_slot.load(Ordering::Relaxed);
        // A rescan's or a consumed event's message is not a current delivery.
        let delivery = if *root_event_consumed { Delivery::None }
            else { current_unexecuted_hosted_delivery(reply, msg.badge) };
        match delivery {
            Delivery::Exact => {
                if ParkedRootAddDevicePermit::retained(turn, nt_handler).is_none() {
                    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    exit.stop_ssn = 0;
                    exit.record(b"retained-add-device-parent");
                    return ParkOutcome::Turn(Turn::Exit);
                }
                match parked_turn_call(msg, nt_driver_start::ParkedTurn::AddDevice) {
                    nt_driver_start::ParkedTurnCall::Admit =>
                        return ParkOutcome::Admit,
                    // The root's own deferrals hold the row until their gate clears.
                    nt_driver_start::ParkedTurnCall::Defer => {
                        if defer_hosted_delivery(reply, msg.badge).is_err() {
                            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                            exit.stop_ssn = 0;
                            exit.record(b"retained-add-device-ingress-defer");
                            return ParkOutcome::Turn(Turn::Exit);
                        }
                        *root_event_consumed = true;
                    }
                }
            }
            Delivery::ChangedReply | Delivery::Refused => {
                exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                exit.stop_ssn = 0;
                exit.record(b"retained-add-device-ingress-owner");
                return ParkOutcome::Turn(Turn::Exit);
            }
            Delivery::None => {}
        }
    } else {
        // A held settlement owner (a File pump or a CONNECT pump) owns only its own row, not the
        // root's ingress. The Call delivered meanwhile runs or returns to its row under that
        // owner's policy (#382 S2); another receive over it would replace that physical delivery.
        use crate::spawn_hosts::shared_ingress::owner::runtime::{
            current_unexecuted_hosted_delivery, defer_hosted_delivery_for_held_owner,
            delivered_call_left_untouched, witness_delivered_badge,
            CurrentUnexecutedHostedDelivery as Delivery,
        };
        let reply = local().reply_main_slot.load(Ordering::Relaxed);
        // A rescan's or a consumed event's message is not a current delivery.
        let delivery = if *root_event_consumed { Delivery::None }
            else { current_unexecuted_hosted_delivery(reply, msg.badge) };
        match delivery {
            Delivery::Exact => {
                // A Retained settlement names its held owner; none is a refusal, not a receive.
                let Some(permit) = ParkedRootHeldOwnerPermit::retained() else {
                    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    exit.stop_ssn = 0;
                    exit.record(b"retained-settlement-owner");
                    return ParkOutcome::Turn(Turn::Exit);
                };
                match parked_turn_call(msg, permit.owner()) {
                    nt_driver_start::ParkedTurnCall::Admit =>
                        return ParkOutcome::Admit,
                    nt_driver_start::ParkedTurnCall::Defer => {
                        let witness = witness_delivered_badge(msg.badge);
                        if defer_hosted_delivery_for_held_owner(reply, msg.badge, &permit).is_err() {
                            // #382 S4e: only a Call the refusal provably left untouched is
                            // rejected; the held owner keeps settling.
                            let untouched = witness.is_some_and(|witness|
                                delivered_call_left_untouched(&witness));
                            trace_handback_refusal(b"retained-settlement-ingress-defer",
                                msg.badge, untouched);
                            if untouched {
                                return ParkOutcome::Turn(
                                    reject_hosted_ingress(ingress, nt_handler, exit, msg));
                            }
                            exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                            exit.stop_ssn = 0;
                            exit.record(b"retained-settlement-ingress-defer");
                            return ParkOutcome::Turn(Turn::Exit);
                        }
                        *root_event_consumed = true;
                    }
                }
            }
            Delivery::None => {}
            Delivery::ChangedReply | Delivery::Refused => {
                // No handback was tried, so no untouched-Call proof exists: a missing,
                // unparkable, rebound or duplicated Call stays with its owner (#382 S4e).
                trace_ingress_owner_refusal(match delivery {
                    Delivery::ChangedReply => b"changed-reply",
                    _ => b"refused",
                });
                exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                exit.stop_ssn = 0;
                exit.record(b"retained-settlement-ingress-owner");
                return ParkOutcome::Turn(Turn::Exit);
            }
        }
        // The pass never reaches its own notification and storage steps while this owner is
        // held, and the owner may wait for exactly those (#1229).
        if !*root_event_consumed
            && (badge_has_delay_timer(msg.badge) || hosted_irq_lines_from_badge(msg.badge) != 0)
        {
            if service_held_owner_notification(msg.badge).is_err() {
                exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                exit.stop_ssn = 0;
                exit.record(b"retained-settlement-notification");
                return ParkOutcome::Turn(Turn::Exit);
            }
            *root_event_consumed = true;
        }
        if service_held_owner_storage(nt_handler) != 0 {
            note_settlement_work_left();
        }
    }
    if ingress.parked_turns.add_device().is_some()
        && !prepare_parked_add_device_receive(&mut ingress.parked_turns, nt_handler)
    {
        exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
        exit.stop_ssn = 0;
        exit.record(b"retained-add-device-receive-prepare");
        return ParkOutcome::Turn(Turn::Exit);
    }
    // `receive` drives any lane a resume path left running before it may wait.
    let fault_ep = ingress.fault_ep;
    let received = match receive(
        ingress, nt_handler, exit, fault_ep,
        || local().reply_main_slot.load(Ordering::Relaxed),
    ) {
        ControlFlow::Continue(message) => message,
        ControlFlow::Break(turn) => return ParkOutcome::Turn(turn),
    };
    (msg.badge, msg.mi, msg.m0, msg.m1, msg.m2, msg.m3) = received;
    ParkOutcome::Turn(Turn::Next)
}
