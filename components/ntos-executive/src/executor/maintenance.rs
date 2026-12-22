//! Between-event maintenance of the service loop (issue #382, loop hoist).
//!
//! Everything a turn does before it admits an event: the root-turn fences, restoration of a
//! retained receive boundary, queued-callback and AddDevice root turns, IRQ, timer and
//! redrive passes, the progress watchdog and durability. It yields the ingress binding the
//! turn admitted, if any, and the captured native request.
//!
//! The text is the loop's, moved verbatim: an exit from the service loop is now a
//! `Break(Turn::Exit)`, the end of a turn a `Break(Turn::Next)`, and the flow macros are
//! direct calls.

use super::loop_flow::*;
use super::loop_receive::receive;
use super::*;
use crate::executor::local;

/// What maintenance hands to admission.
pub(super) type Maintained =
    (Option<HostedThreadRuntime>, Option<nt_syscall_abi::NativeSyscallRequest>);

// TCG device setup can spend more than 45 seconds between finite publication
// milestones. Keep this diagnostic window finite while the installer frontier
// is investigated; the outer boot harness bounds the whole run to one hour.
pub(crate) const BOOT_MILESTONE_STALL_BUDGET_100NS: u64 = 180 * 10_000_000;

/// Run the current Call a parked turn let through (#420, #382), exactly as the ordinary loop
/// admits one. The parked parent keeps its own Reply, banks and lane.
unsafe fn admit_parked_turn_call(
    lp: &mut LoopState<'_>,
    request: Option<nt_syscall_abi::NativeSyscallRequest>,
    turn: nt_driver_start::ParkedTurn,
) -> ControlFlow<Turn, Maintained> {
    let ingress = match lp.handler.admit_hosted_thread_ingress(lp.msg.badge) {
        Ok(runtime) => Some(runtime),
        Err(_) => return ControlFlow::Break(lp.reject_hosted_ingress()),
    };
    lp.handler.loop_ctx = lp.handler.loop_ctx.map(|ctx| ctx.checkpoint_live());
    if turn == nt_driver_start::ParkedTurn::QueuedCallback {
        note_queued_callback_turn_admission(&lp.ingress.parked_turns);
    }
    ControlFlow::Continue((ingress, request))
}

/// The stop a settlement that cannot park records, named for the owner whose settlement it
/// is (#382 S2). A queued callback's awaited child or restore without its exact selector
/// permit has lost its identity; every other stop is a Blocked settlement.
fn unsettled_stop(owner: nt_driver_start::ParkedTurn, settlement: ConnectPumpSettlement) -> &'static [u8] {
    use nt_driver_start::ParkedTurn as Owner;
    use ConnectPumpSettlement as S;
    match (owner, settlement) {
        (Owner::QueuedCallback, S::AwaitingLocalChild | S::RetryableRestore) =>
            b"queued-callback-owner",
        (Owner::QueuedCallback, _) => b"queued-callback-unsettled",
        (Owner::FilePump, _) => b"file-pump-unsettled",
        (Owner::ConnectPump, _) => b"connect-pump-unsettled",
        (Owner::AddDevice, _) => b"add-device-unsettled",
    }
}

/// A settlement found a broken root invariant: the loop stops under the fault's own name, after
/// the site's bounded receipt (#382 S3a).
fn settlement_fault(
    exit: &mut LoopExit,
    fault: crate::driver_launch::SettlementFault,
) -> ControlFlow<Turn, Maintained> {
    exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
    exit.stop_ssn = 0;
    exit.record(fault.reason());
    ControlFlow::Break(Turn::Exit)
}

/// A root settlement that did not settle (#382 S2). A retained owner, or an awaited local child
/// or retryable restore, still holds its Reply and waits for its next root event, so the pass
/// parks on that event and lets through only a Call the held owner admits. A queued callback
/// parks its own under its exact selector permit; a File or CONNECT pump's own parks as a held
/// owner, whose receive compares the child decision's inputs (#382 S3d). No later provider
/// enters in this pass. `owner` names the settlement; a refusal stops the loop under that
/// owner's reason.
#[track_caller]
unsafe fn park_unsettled(
    lp: &mut LoopState<'_>,
    root_event_consumed: &mut bool,
    request: Option<nt_syscall_abi::NativeSyscallRequest>,
    settlement: ConnectPumpSettlement,
    owner: nt_driver_start::ParkedTurn,
) -> ControlFlow<Turn, Maintained> {
    let nt_handler = &mut *lp.handler;
    let park = match settlement {
        ConnectPumpSettlement::Settled => unreachable!("a settled pass never parks"),
        ConnectPumpSettlement::Retained => wait_retained_settlement(
            &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, root_event_consumed, false,
        ),
        // The queued callback that owns it parks it under its exact selector permit.
        ConnectPumpSettlement::AwaitingLocalChild | ConnectPumpSettlement::RetryableRestore
            if ParkedRootQueuedCallbackPermit::retained().is_some() =>
            park_queued_callback_root_receive(
                &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, root_event_consumed, false,
            ),
        // A pump's own holds only its own row: it waits as a held owner.
        ConnectPumpSettlement::AwaitingLocalChild | ConnectPumpSettlement::RetryableRestore
            if owner.parks_own_child() =>
            wait_retained_settlement(
                &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, root_event_consumed, false,
            ),
        ConnectPumpSettlement::AwaitingLocalChild | ConnectPumpSettlement::RetryableRestore
        | ConnectPumpSettlement::Blocked => {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(unsettled_stop(owner, settlement));
            return ControlFlow::Break(Turn::Exit);
        }
        ConnectPumpSettlement::Fault(fault) => return settlement_fault(&mut lp.exit, fault),
    };
    match park {
        QueuedCallbackPark::Retry => unreachable!("a pass-level park never retries"),
        QueuedCallbackPark::Turn(turn) => ControlFlow::Break(turn),
        QueuedCallbackPark::Admit(turn) => admit_parked_turn_call(lp, request, turn),
    }
}

/// The independently received hosted Call (if any) must retain its exact
/// root delivery while the selected File owner advances. A physical timer
/// notification or a rescan carries no such Call.
#[inline(never)]
unsafe fn settle_file_entry_receive_owner(
    badge: u64, consumed: bool,
) -> Result<ConnectPumpSettlement, &'static [u8]> {
    use crate::spawn_hosts::shared_ingress::owner::runtime::{
        current_unexecuted_hosted_delivery, delivered_call_left_untouched,
        witness_delivered_badge, CurrentUnexecutedHostedDelivery as Delivery,
    };
    let witness = if consumed {
        None
    } else {
        let reply = local().reply_main_slot.load(Ordering::Relaxed);
        match current_unexecuted_hosted_delivery(reply, badge) {
            Delivery::Exact => Some(witness_delivered_badge(badge)
                .ok_or(b"file-entry-call-witness" as &'static [u8])?),
            Delivery::None => None,
            Delivery::ChangedReply | Delivery::Refused => return Err(b"file-entry-call-owner"),
        }
    };
    let settlement = crate::ipc_message::preserving_received(|| settle_suspended_file_pumps());
    if witness.as_ref().is_some_and(|witness| !delivered_call_left_untouched(witness)) {
        return Err(b"file-entry-call-changed");
    }
    Ok(settlement)
}

/// `rescan` is a no-message selection pass for a parked turn whose poll found nothing (#382):
/// `lp.msg` still holds the previous turn's event, which is treated as consumed throughout.
#[inline(never)]
pub(super) unsafe fn maintain(
    lp: &mut LoopState<'_>,
    rescan: bool,
) -> ControlFlow<Turn, Maintained> {
    let mut nt_handler = &mut *lp.handler;
    let nt_dispatcher = lp.dispatcher;
    let fault_ep = lp.ingress.fault_ep;
    let procs = &mut *lp.procs.procs;
    let pfilled = &mut *lp.procs.pfilled;
    let exe_images = &mut *lp.images.exe_images;
    let exe_image_catalog = &mut *lp.images.exe_image_catalog;
    let hosted_loaded_images = &mut *lp.images.hosted_loaded_images;
    let hosted_loaded_images_ptr = lp.images.hosted_loaded_images_ptr;
    let reg = &mut *lp.images.reg;
    let ntdll = lp.images.ntdll;
    // A File-owned receive is an explicit one-use receipt. ACK only the
    // physical notification before any ordinary root provider redrive, and
    // keep a changed or uncertain receipt fenced.
    let file_entry_event = if lp.ingress.parked_turns.file_entry_receive_pending() {
        if lp.ingress.receive_boundary.is_some()
            || crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
        {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"file-entry-receive-child-conflict");
            return ControlFlow::Break(Turn::Exit);
        }
        let badge = lp.msg.badge;
        let event = match crate::ipc_message::preserving_received(||
            service_parked_file_entry_notification(&mut lp.ingress.parked_turns, badge, rescan))
        {
            Ok(event) => event,
            Err(status) => {
                lp.exit.stop = status.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(b"file-entry-receive-fenced");
                return ControlFlow::Break(Turn::Exit);
            }
        };
        if event.is_none() || crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"file-entry-receive-owner-changed");
            return ControlFlow::Break(Turn::Exit);
        }
        event
    } else { None };
    // The claimed Receive Parent must restore before any other root work can enter a provider.
    // Its notification-only wait retains every other maintenance receipt for the next turn.
    if lp.ingress.receive_boundary.is_none() && file_entry_event.is_none() {
        // The previous turn's receive is still in the root IPC buffer, and its native tail is
        // captured only below. Restores, alias retries, spawn redrives and teardowns can all invoke
        // capabilities on this TCB (a kept dispatch's resume really receives), so they run with that
        // message preserved (#420, #427).
        crate::ipc_message::preserving_received(|| {
            // Restores no continuation kept are root-owned (#333); retry them before admitting work.
            drain_root_restores();
            let queued_callback_fences_providers = parked_turn_snapshot().queued_callback_exclusive
                || crate::driver_launch::unsettled_queued_callback();
            // A dependent service has already parked its Reply before publishing a queued worker.
            // Start at most one worker here, on the outer root turn, after old root restores and
            // before a new event is admitted. A selected child must settle before this startup pump.
            if !queued_callback_fences_providers
                && !parked_turn_snapshot().add_device_exclusive
                && !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
            {
                crate::driver_launch::hosted_provider_export_lane::drain_queued_startups();
            }
            #[cfg(not(feature = "mup-provider-kernel-only"))]
            if !queued_callback_fences_providers {
                service_primary_alias_retry(&mut nt_handler, &mut lp.ingress.primary_alias_activation);
            }
            if !queued_callback_fences_providers {
                hosted_spawn_uncertainty::redrive(&mut nt_handler);
                // An exit callback still running in its provider continues here, at a root
                // boundary, as does a ticket no earlier turn could enter (#420).
                crate::process_terminal_receipt::drain_hosted_process_exit_notifications(&mut *nt_handler);
                // Driver ZwTerminateProcess already applied Ps policy; reclaim its mechanisms here.
                for (pi, identity) in crate::provider_process_termination::take() {
                    if nt_handler.capture_process_identity(pi as usize) == Some(identity) {
                        super::loop_process_termination::teardown_remote_process(
                            &mut *nt_handler, pi,
                        );
                    }
                }
            }
        });
    }
    crate::driver_launch::trace_pending_start_child_root_gate();
    // The previous iteration's event locals and borrows have ended. Restore before any
    // new maintenance or admission; refusal retains the boundary and cannot be replayed.
    if let Some(boundary) = lp.ingress.receive_boundary.take() {
        let previous_step = lp.ingress.receive_restore_step.take();
        if let Some(expected) = previous_step {
            let observed = boundary.parent.as_ref().and_then(|parent| {
                crate::spawn_hosts::shared_ingress::owner::runtime::nested::
                    claimed_receive_restore_step(parent.ticket(), boundary.key).ok()
            });
            if observed != Some(expected) {
                if let Some(parent) = boundary.parent.as_ref() {
                    let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::
                        quarantine_claimed_receive_parent(parent.ticket());
                }
                lp.ingress.receive_boundary = Some(boundary);
                clear_root_receive_restore_retry();
                lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(b"receive-parent-stage-changed");
                return ControlFlow::Break(Turn::Exit);
            }
        }
        match component_resume::run_receive(core::ptr::from_mut(&mut *nt_handler), boundary) {
            Ok(Some(retained)) => {
                // A physical no-effect refusal keeps every resource in the exact Parent row.
                // Validate that row before sleeping; a timer badge, not a tight root turn,
                // authorizes the next attempt at this already-Resuming frame.
                if retained.restore_pending {
                    let step = retained.parent.as_ref().and_then(|parent| {
                        crate::spawn_hosts::shared_ingress::owner::runtime::nested::
                            claimed_receive_restore_step(parent.ticket(), retained.key).ok()
                    });
                    let Some(step) = step else {
                        if let Some(parent) = retained.parent.as_ref() {
                            let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::
                                quarantine_claimed_receive_parent(parent.ticket());
                        }
                        lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                        lp.exit.stop_ssn = 0;
                        lp.exit.record(b"receive-parent-stage-fenced");
                        clear_root_receive_restore_retry();
                        return ControlFlow::Break(Turn::Exit);
                    };
                    trace_receive_restore_stage(previous_step, step);
                    lp.ingress.receive_restore_step = Some(step);
                } else {
                    lp.ingress.receive_restore_step = None;
                }
                lp.ingress.receive_boundary = Some(retained);
                if !prepare_parked_receive_restore_retry() {
                    if let Some(parent) = lp.ingress.receive_boundary.as_ref()
                        .and_then(|boundary| boundary.parent.as_ref())
                    {
                        let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::
                            quarantine_claimed_receive_parent(parent.ticket());
                    }
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"receive-retry-shot-unavailable");
                    clear_root_receive_restore_retry();
                    return ControlFlow::Break(Turn::Exit);
                }
                let received = match receive_parked_receive_restore_notification() {
                    Ok(received) => received,
                    Err(_) => {
                        if let Some(parent) = lp.ingress.receive_boundary.as_ref()
                            .and_then(|boundary| boundary.parent.as_ref())
                        {
                            let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::
                                quarantine_claimed_receive_parent(parent.ticket());
                        }
                        lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                        lp.exit.stop_ssn = 0;
                        lp.exit.record(b"receive-notification-unavailable");
                        clear_root_receive_restore_retry();
                        return ControlFlow::Break(Turn::Exit);
                    }
                };
                if service_parked_receive_restore_notification(received).is_err() {
                    if let Some(parent) = lp.ingress.receive_boundary.as_ref()
                        .and_then(|boundary| boundary.parent.as_ref())
                    {
                        let _ = crate::spawn_hosts::shared_ingress::owner::runtime::nested::
                            quarantine_claimed_receive_parent(parent.ticket());
                    }
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"receive-notification-fenced");
                    clear_root_receive_restore_retry();
                    return ControlFlow::Break(Turn::Exit);
                }
                // The notification is consumed into the pending timer/IRQ ledgers. Do not
                // expose its badge to the ordinary event arm: restoration retries first, and
                // that arm would otherwise service the same receipt a second time.
                return ControlFlow::Break(Turn::Next);
            }
            Err(()) => {
                clear_root_receive_restore_retry();
                lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(b"receive-restore-fenced");
                return ControlFlow::Break(Turn::Exit);
            }
            Ok(None) => {
                clear_root_receive_restore_retry();
                lp.ingress.receive_restore_step = None;
            }
        }
        if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
            // Only after the exact Parent has physically restored may providers run. Drain
            // latched IRQs before blocking for another endpoint event; the IRQ handler ACK
            // lives inside this dispatch, while the timer tick was already ACKed at receipt.
            let _ = driver_launch::drain_pending_hosted_irqs();
            let ticks = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
            if ticks != 0 {
                PUMP_TIMER_TICKS_DRAINED.fetch_add(ticks, Ordering::Relaxed);
                delay_timer_interrupt(&mut nt_handler);
            }
        }
        let restored_outer = !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending();
        if restored_outer {
            component_resume::run_outer(core::ptr::from_mut(&mut *nt_handler));
        }
        // The gate runs before the receive preparation, as on every other receive, so the
        // preparation sees what the gate settled (#382).
        super::loop_receive::drive_running_lane(&mut lp.ingress, nt_handler, &mut lp.exit)?;
        if restored_outer {
            let restored_fail = |exit: &mut LoopExit, receipt: &'static [u8]| {
                exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                exit.stop_ssn = 0;
                exit.record(receipt);
                ControlFlow::Break(Turn::Exit)
            };
            let add_device = parked_turn_snapshot().add_device_exclusive;
            let queued_fence = if add_device || !parked_turn_snapshot().queued_callback_exclusive {
                super::loop_receive::QueuedFenceReceive::Ordinary
            } else {
                match super::loop_receive::settle_queued_fence_before_receive(&mut lp.ingress) {
                    Ok(queued_fence) => queued_fence,
                    Err(reason) => return restored_fail(&mut lp.exit, reason),
                }
            };
            if add_device {
                if !prepare_parked_add_device_receive(&mut lp.ingress.parked_turns, nt_handler) {
                    return restored_fail(&mut lp.exit, b"restored-add-device-receive");
                }
            } else if queued_fence == super::loop_receive::QueuedFenceReceive::Parked {
                if !prepare_parked_queued_callback_receive(&mut lp.ingress.parked_turns, nt_handler) {
                    return restored_fail(&mut lp.exit, b"restored-queued-callback-receive");
                }
            } else if queued_fence == super::loop_receive::QueuedFenceReceive::Ordinary {
                if !prepare_service_receive(&mut nt_handler) {
                    return restored_fail(&mut lp.exit, b"restored-queued-work-poll");
                }
            } else if !prepare_parked_retained_receive(&mut lp.ingress.parked_turns, nt_handler) {
                return restored_fail(&mut lp.exit, b"restored-retained-receive");
            }
        }
        let blocking = super::loop_receive::parked_receive_blocks(&mut lp.ingress, nt_handler);
        let received = crate::executive_ingress::receive_waiting(
            local().reply_main_slot.load(Ordering::Relaxed), blocking, crate::executive_ingress::ReceiveScope::Isolated);
        let received = match received {
            crate::executive_ingress::ReceiveOutcome::Empty => return ControlFlow::Break(Turn::Rescan),
            crate::executive_ingress::ReceiveOutcome::Message(received) => {
                lp.ingress.receive_page_progress.clear();
                lp.ingress.receive_page_holder_ingress.clear();
                received
            }
            crate::executive_ingress::ReceiveOutcome::RetainedFailure(_)
            | crate::executive_ingress::ReceiveOutcome::AutonomousContained
            | crate::executive_ingress::ReceiveOutcome::RetainedZwWaitReady(_)
            | crate::executive_ingress::ReceiveOutcome::AutonomousRootRetained(_) => {
                lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(b"restored-ingress-retained");
                return ControlFlow::Break(Turn::Exit);
            }
            crate::executive_ingress::ReceiveOutcome::PageBusy(blocker) => {
                return ControlFlow::Break(super::loop_receive::page_busy_turn(
                    &mut lp.ingress, nt_handler, &mut lp.exit, blocker));
            }
            crate::executive_ingress::ReceiveOutcome::OuterBoundary(_) => {
                panic!("completed Receive cannot issue another settlement boundary")
            }
        };
        (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
    }
    // Receive ownership is captured before any deferred provider, timer, or driver work can
    // reuse the root TCB's IPC buffer. Fast MRs are already value locals; keep native tail
    // arguments as values too, instead of reading the live buffer after maintenance.
    let native_ingress_request = nt_syscall_abi::NativeSyscallRequest::capture(
        lp.msg.mi,
        [lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3],
        |index| unsafe { get_recv_mr(index) },
    );
    // Checkpoint the previous admitted process before canonical callback completion.
    nt_handler.loop_ctx = nt_handler.loop_ctx.map(|ctx| ctx.checkpoint_live());
    if file_entry_event.is_none() && lp.ingress.receive_boundary.is_none()
        && !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
        && lp.ingress.parked_turns.add_device().is_none()
        && !parked_turn_snapshot().add_device_exclusive
    {
        // A parked queued-callback turn admits the NtCallbackReturn Call itself (#382), so it
        // no longer holds back the same return deferred earlier.
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        drain_deferred_user_callback_returns(&mut nt_handler, None, procs, pfilled);
    }
    #[cfg(feature = "executor-processor-number-route")]
    if file_entry_event.is_none() {
        let _ = unsafe { crate::spawn_hosts::shared_ingress::owner::runtime
            ::reconcile_prepared_processor_query() };
        let owner = NATIVE_WORKER_PROBE_OWNER.load(Ordering::Acquire);
        if !owner.is_null() {
            crate::ipc_message::preserving_received(|| unsafe {
                (&mut *owner).reconcile_active_processor_number(&mut nt_handler);
            });
            let mut after = None;
            while let Some(ticket) = unsafe { crate::spawn_hosts::shared_ingress::owner::runtime
                ::next_deferred_processor_query_after(after) }
            {
                after = Some(ticket);
                // A newer selected Call has its own Reply. Preserve its IPC buffer while
                // one ready parked row makes one exact private worker attempt. A busy
                // older placement does not starve later independent callers.
                let attempted = crate::ipc_message::preserving_received(|| unsafe {
                    (&mut *owner).drive_deferred_processor_number(&mut nt_handler, ticket, false)
                });
                if attempted { break; }
            }
        }
    }
    // Top level only: at most one due CALLS timer enters the slot-2 worker per turn. The
    // newer delivered Call keeps its selected Reply and IPC buffer throughout. A park whose
    // selector change committed without activation is finished first, on a detached selector.
    // A settled or activated row lets a termination that refused on it retry.
    #[cfg(feature = "executor-processor-number-route")]
    if file_entry_event.is_none() {
        let activated = crate::ipc_message::preserving_received(|| unsafe {
            crate::spawn_hosts::shared_ingress::owner::runtime::reconcile_committed_timer_park()
        });
        if let Ok(Some(id)) = activated {
            crate::ipc_message::preserving_received(|| unsafe {
                reconcile_timer_caller_termination(&mut nt_handler, id.caller());
            });
        }
        let owner = NATIVE_WORKER_PROBE_OWNER.load(Ordering::Acquire);
        if !owner.is_null() {
            let settled = crate::ipc_message::preserving_received(|| unsafe {
                let owner = &mut *owner;
                owner.reconcile_active_timer_call(&mut nt_handler);
                if let Some(id) = crate::spawn_hosts::shared_ingress::owner::runtime
                    ::next_parked_timer_due_after(None, crate::nt_time_snapshot())
                {
                    let _ = owner.drive_due_timer_call(&mut nt_handler, id);
                }
                owner.timer_settled.take()
            });
            if let Some(caller) = settled {
                crate::ipc_message::preserving_received(|| unsafe {
                    reconcile_timer_caller_termination(&mut nt_handler, caller);
                });
            }
        }
    }
    // A selected child is serviced before unrelated work can enter the held provider or
    // change its attachment. Its ordinary fault handler still performs fresh admission.
    let ingress;
    if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
    // The batch cursor owns an entered AddDevice Reply. Run only its selected child,
    // settle any inner CONNECT, then resume that same batch before general redrives.
    // The sealed child step is deposited before any subsequent batch borrow.
    let mut root_event_consumed = rescan || file_entry_event == Some(true);
    // A consumed parked notification would otherwise reach the rearm/receive
    // boundary before the ordinary File pass below. Settle the selected File
    // owner here, before any AddDevice or unrelated provider admission.
    if file_entry_event.is_some() {
        match settle_file_entry_receive_owner(lp.msg.badge, root_event_consumed) {
            Ok(ConnectPumpSettlement::Settled) => {}
            Ok(other) => return park_unsettled(
                lp, &mut root_event_consumed, native_ingress_request, other,
                nt_driver_start::ParkedTurn::FilePump,
            ),
            Err(reason) => {
                lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(reason);
                return ControlFlow::Break(Turn::Exit);
            }
        }
    }
    let mut add_device_service_steps = 0;
    let mut add_device_scheduler_attempted = false;
    if !root_event_consumed && parked_turn_snapshot().queued_callback_exclusive
        && (badge_has_delay_timer(lp.msg.badge) || hosted_irq_lines_from_badge(lp.msg.badge) != 0)
    {
        if lp.ingress.parked_turns.queued_callback_top().is_none() {
            trace_queued_callback_notification_refusal(
                b"missing-turn", lp.ingress.parked_turns.queued_callbacks());
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"queued-callback-missing-turn");
            return ControlFlow::Break(Turn::Exit);
        }
        let Some(selector) = queued_callback_notification_owner(&mut lp.ingress.parked_turns) else {
            trace_queued_callback_notification_refusal(
                b"witness-mismatch", lp.ingress.parked_turns.queued_callbacks());
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"queued-callback-witness-mismatch");
            return ControlFlow::Break(Turn::Exit);
        };
        let consumed_before = root_event_consumed;
        // The turn has no deadline: the notification is serviced and the pass continues.
        if service_parked_queued_callback_notification(lp.msg.badge).is_err() {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"queued-callback-notification");
            return ControlFlow::Break(Turn::Exit);
        }
        let Some(permit) = lp.ingress.parked_turns
            .refresh_queued_callback_after_notification(selector)
        else {
            trace_queued_callback_notification_refusal(
                b"owner-changed", lp.ingress.parked_turns.queued_callbacks());
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"queued-callback-arrival-owner-changed");
            return ControlFlow::Break(Turn::Exit);
        };
        if !crate::driver_launch::record_queued_callback_notification(permit.0) {
            trace_queued_callback_notification_refusal(
                b"credit-refused", lp.ingress.parked_turns.queued_callbacks());
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"queued-callback-arrival-credit-refused");
            return ControlFlow::Break(Turn::Exit);
        }
        root_event_consumed = true;
        crate::driver_launch::trace_pre_serviced_queued_notification(
            permit.0, lp.msg.badge, rescan, consumed_before, root_event_consumed);
    }
    if lp.ingress.parked_turns.add_device().is_some() && !root_event_consumed {
        if badge_has_delay_timer(lp.msg.badge) || hosted_irq_lines_from_badge(lp.msg.badge) != 0 {
            if let Err(status) = service_parked_add_device_notification(lp.msg.badge) {
                lp.exit.stop = status.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(b"add-device-notification");
                return ControlFlow::Break(Turn::Exit);
            }
            root_event_consumed = true;
        }
    }
    let mut start_child_steps = 0;
    'queued_callback_settlement: loop {
        if lp.ingress.parked_turns.add_device().is_none() {
            lp.ingress.root_start_prerequisite = None;
        }
        // A callback reached by the preceding AddDevice child owns a nested physical
        // Reply. Settle it before running another AddDevice child or resuming the batch.
        // Passive work may enter a provider and retain a physical callback Reply. Only
        // this root boundary can hand that owner to the callback settlement below.
        // The drain claims no entry on a lane whose callback row still owns the root, and
        // yields entirely while any callback is unsettled (#382): the queued turn needs no
        // gate of its own here.
        crate::driver_launch::trace_queued_callback_drain_gate(
            lp.ingress.parked_turns.add_device().is_some(),
        );
        if lp.ingress.parked_turns.add_device().is_none() {
            let queued_admission = {
                let _message = crate::ipc_message::SavedMessageBuffer::capture();
                crate::driver_launch::drain_hosted_queued_callbacks_at_root()
            };
            if let Err(refusal) = queued_admission {
                match refusal.kind {
                    crate::driver_launch::QueuedDrainRefusalKind::Capacity => {
                        lp.exit.stop = refusal.status as u32 as u64;
                        lp.exit.stop_ssn = 0;
                        lp.exit.record(b"queued-callback-admission");
                        return ControlFlow::Break(Turn::Exit);
                    }
                    // The refused entry failed its instance; its queue row stays retained
                    // and every other instance keeps draining.
                    crate::driver_launch::QueuedDrainRefusalKind::InstanceFaulted =>
                        refusal.trace_instance_faulted(),
                }
            }
        }
        let callback_settlement = {
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            settle_queued_callbacks()
        };
        match callback_settlement {
            ConnectPumpSettlement::Settled => {
                if !settle_parked_queued_callback_turn(&mut lp.ingress.parked_turns) {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"queued-callback-settle");
                    return ControlFlow::Break(Turn::Exit);
                }
            }
            ConnectPumpSettlement::AwaitingLocalChild => {
                if lp.ingress.parked_turns.add_device().is_none() {
                    match park_queued_callback_root_receive(
                        &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, &mut root_event_consumed, true,
                    ) {
                        QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                        QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                        QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                            lp, native_ingress_request, turn),
                    };
                }
                lp.ingress.parked_turns.observe_park();
                if !prepare_parked_add_device_receive(&mut lp.ingress.parked_turns, nt_handler) {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"add-device-child-receive");
                    return ControlFlow::Break(Turn::Exit);
                }
                let received = receive(
                    &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
                )?;
                (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
                return ControlFlow::Break(Turn::Next);
            }
            ConnectPumpSettlement::RetryableRestore => {
                match park_queued_callback_root_receive(
                    &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, &mut root_event_consumed, true,
                ) {
                    QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                    QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                    QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                        lp, native_ingress_request, turn),
                };
            }
            // Retained waits for the next root event; only Blocked exits.
            ConnectPumpSettlement::Retained => {
                match wait_retained_settlement(
                    &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, &mut root_event_consumed, true,
                ) {
                    QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                    QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                    QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                        lp, native_ingress_request, turn),
                };
            }
            // An uncertain child quarantines its own queue row and settles (#628). Blocked
            // remains only for a queue or File owner whose exact identity no longer holds.
            ConnectPumpSettlement::Blocked => {
                lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(b"queued-callback-blocked");
                return ControlFlow::Break(Turn::Exit);
            }
            ConnectPumpSettlement::Fault(fault) => return settlement_fault(&mut lp.exit, fault),
        }
        // A retained START may have a ready File child even while a different AddDevice
        // row is ready. Run that child at the flat root before entering a new AddDevice
        // provider, which can park this turn before the later maintenance pass (#494).
        let local_add_device = lp.ingress.parked_turns.add_device().map(|turn| match turn {
            RootAddDeviceOwner::DriverStart(owner) => (1, owner),
            RootAddDeviceOwner::PnpRebalance(owner) => (2, owner),
        });
        let add_device_exclusive = parked_turn_snapshot().add_device_exclusive;
        let queued_callback_exclusive = parked_turn_snapshot().queued_callback_exclusive;
        let queued_callback_unsettled = crate::driver_launch::unsettled_queued_callback();
        let generic_file_unsettled = crate::driver_launch::generic_file_pump_unsettled_after(0);
        let hook_source_unsettled = crate::driver_launch::hook_source_unsettled();
        crate::driver_launch::trace_start_child_selector_gate(
            start_child_steps, local_add_device, add_device_exclusive,
            queued_callback_exclusive, queued_callback_unsettled,
            generic_file_unsettled, hook_source_unsettled,
        );
        // A certified no-entry AddDevice child may have transferred its receipt
        // to one retained START. Its later child yields remain eligible under this
        // exact parked turn; the ordinary newest-START selector stays fenced.
        let exact_start_work = lp.ingress.root_start_prerequisite.as_ref().and_then(|chain| {
            let turn = lp.ingress.parked_turns.add_device()?;
            let exact = ParkedRootAddDevicePermit::retained(turn, &*nt_handler).is_some();
            let epoch = crate::driver_launch::hosted_admission_epoch();
            let (ticket, route) = chain.selected_start();
            let candidate = crate::driver_launch::exact_start_prerequisite_candidate(ticket, route, epoch);
            let starts: &[nt_driver_start::StartChildCandidate] = candidate.as_ref()
                .map(core::slice::from_ref).unwrap_or(&[]);
            match chain.select_next_child(turn, turn, exact, epoch, starts) {
                selected @ (nt_driver_start::AddDeviceStartPrerequisite::DriveExactStart { .. }
                    | nt_driver_start::AddDeviceStartPrerequisite::DriveExactStartParent { .. }) =>
                    Some(selected),
                nt_driver_start::AddDeviceStartPrerequisite::AwaitLaneIdle => None,
            }
        });
        if start_child_steps < 64
            && !queued_callback_exclusive
            && !queued_callback_unsettled
            && !generic_file_unsettled
            && !hook_source_unsettled
        {
            let (ran_start_child, exact_start_returned) = {
                let _message = crate::ipc_message::SavedMessageBuffer::capture();
                if let Some(selected) = exact_start_work {
                    let turn = lp.ingress.parked_turns.add_device()
                        .expect("retained START has a parked AddDevice turn");
                    let progress = match selected {
                        nt_driver_start::AddDeviceStartPrerequisite::DriveExactStart { ticket, route } =>
                            crate::driver_launch::run_one_exact_start_prerequisite_child_step(
                                ticket, route,
                                || ParkedRootAddDevicePermit::retained(turn, &*nt_handler).is_some(),
                            ),
                        nt_driver_start::AddDeviceStartPrerequisite::DriveExactStartParent { ticket, route } =>
                            crate::driver_launch::run_one_exact_start_prerequisite_parent_step(
                                ticket, route,
                                || ParkedRootAddDevicePermit::retained(turn, &*nt_handler).is_some(),
                            ),
                        nt_driver_start::AddDeviceStartPrerequisite::AwaitLaneIdle => unreachable!(),
                    };
                    (
                        progress != crate::driver_launch::ExactStartPrerequisiteProgress::Blocked,
                        progress == crate::driver_launch::ExactStartPrerequisiteProgress::Returned,
                    )
                } else if local_add_device.is_none() && !add_device_exclusive {
                    (crate::driver_launch::run_one_pending_start_child_step(), false)
                } else {
                    (false, false)
                }
            };
            if exact_start_returned {
                lp.ingress.root_start_prerequisite = None;
            }
            if ran_start_child {
                start_child_steps += 1;
                match settle_queued_callbacks() {
                    ConnectPumpSettlement::Settled => {
                        if !settle_parked_queued_callback_turn(&mut lp.ingress.parked_turns) {
                            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                            lp.exit.stop_ssn = 0;
                            lp.exit.record(b"start-child-callback-settle");
                            return ControlFlow::Break(Turn::Exit);
                        }
                    }
                    ConnectPumpSettlement::AwaitingLocalChild
                    | ConnectPumpSettlement::RetryableRestore => {
                        match park_queued_callback_root_receive(
                            &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit,
                            &mut root_event_consumed, true,
                        ) {
                            QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                            QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                            QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                                lp, native_ingress_request, turn),
                        }
                    }
                    ConnectPumpSettlement::Retained => {
                        match wait_retained_settlement(
                            &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit,
                            &mut root_event_consumed, true,
                        ) {
                            QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                            QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                            QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                                lp, native_ingress_request, turn),
                        }
                    }
                    ConnectPumpSettlement::Blocked => {
                        lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                        lp.exit.stop_ssn = 0;
                        lp.exit.record(b"start-child-callback-blocked");
                        return ControlFlow::Break(Turn::Exit);
                    }
                    ConnectPumpSettlement::Fault(fault) => return settlement_fault(&mut lp.exit, fault),
                }
                match settle_suspended_file_pumps() {
                    ConnectPumpSettlement::Settled => continue 'queued_callback_settlement,
                    ConnectPumpSettlement::AwaitingLocalChild
                    | ConnectPumpSettlement::RetryableRestore => {
                        match wait_retained_settlement(
                            &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit,
                            &mut root_event_consumed, true,
                        ) {
                            QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                            QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                            QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                                lp, native_ingress_request, turn),
                        }
                    }
                    ConnectPumpSettlement::Retained => {
                        match wait_retained_settlement(
                            &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit,
                            &mut root_event_consumed, true,
                        ) {
                            QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                            QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                            QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                                lp, native_ingress_request, turn),
                        }
                    }
                    ConnectPumpSettlement::Blocked => {
                        lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                        lp.exit.stop_ssn = 0;
                        lp.exit.record(b"start-child-file-blocked");
                        return ControlFlow::Break(Turn::Exit);
                    }
                    ConnectPumpSettlement::Fault(fault) => return settlement_fault(&mut lp.exit, fault),
                }
            }
        }
        // A finite root pass cannot admit another AddDevice while ready START children
        // may remain. Continue ordinary maintenance; the parked turn's next receive polls, so a
        // pending Call runs before the next slice and an empty poll runs that slice (#382).
        if start_child_steps == 64 {
            if lp.ingress.parked_turns.add_device().is_some() {
                lp.ingress.parked_turns.note_budget_remaining();
            }
            break 'queued_callback_settlement;
        }
        // The prior START child deposit can make its kept parent retryable. Resume that
        // parent before a fresh AddDevice parks this root turn; a real return wakes the
        // ordinary I/O redrive below, where its exact ticket is collected once (#494).
        if local_add_device.is_none()
            && !add_device_exclusive
            && !queued_callback_exclusive
            && !queued_callback_unsettled
            && !generic_file_unsettled
            && !hook_source_unsettled
            && crate::driver_launch::pending_start_parent_retryable()
        {
            // A parent resume can expose another nested child after the prior selector
            // pass. Recheck it within this turn's finite budget before yielding (#494).
            let _ = crate::driver_launch::drive_kept_pumps();
            if start_child_steps < 64 && crate::driver_launch::pending_start_child_ready() {
                continue 'queued_callback_settlement;
            }
            // A zero return can also leave an exact parent kept after a no-effect restore
            // refusal. Yield this root pass rather than admitting AddDevice over it.
            break 'queued_callback_settlement;
        }
        // A hung AddDevice holds every PnP device action (#382 S4f): no AddDevice child
        // step and no new AddDevice. Non-PnP maintenance continues below.
        if nt_handler.pnp_freeze.is_some() {
            break 'queued_callback_settlement;
        }
        let selected = {
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            run_one_pending_add_device_child_step(nt_handler as *mut _)
        };
        let Some(ParkedAddDeviceStep {
            owner: reservation, ran_child, refused_prerequisite,
        }) =
            selected else {
            if let Some(owner) = lp.ingress.parked_turns.add_device() {
                // No step is selected only when no batch is in the AddDevice wait stage, so
                // the turn's owner cannot still be parked here. If its exact batch is gone,
                // root has lost its own bookkeeping.
                if !root_add_device_owner_exact_present(&nt_handler, owner) {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"add-device-owner-absent");
                    return ControlFlow::Break(Turn::Exit);
                }
                match release_root_add_device_turn(&mut lp.ingress.parked_turns, owner) {
                    Ok(()) => { lp.ingress.root_start_prerequisite = None; }
                    Err(reason) => {
                        lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                        lp.exit.stop_ssn = 0;
                        lp.exit.record(reason);
                        return ControlFlow::Break(Turn::Exit);
                    }
                }
                break;
            }
            // Ordinary redrives may reach Ready, but only this flat root phase may
            // enter AddDevice. Admit one exact row and recheck it before other work.
            let selection = ready_flat_root_add_device(&nt_handler);
            if lp.ingress.add_device_selection_evidence.report(selection) {
                trace_flat_root_add_device_selection(&nt_handler, selection);
            }
            // A row awaiting its bus PDO is not admitted or retried here: only another
            // row's relations can report that PDO.
            let nt_driver_start::AddDeviceSelection::Selected { owner: ready, .. } =
                selection else { break };
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            redrive_flat_root_add_device_selected(&mut nt_handler, ready);
            if root_add_device_still_parked(&nt_handler, ready) {
                lp.ingress.root_start_prerequisite = None;
                lp.ingress.parked_turns.install_add_device(ready);
                continue;
            }
            break;
        };
        if lp.ingress.parked_turns.add_device().is_none() {
            lp.ingress.root_start_prerequisite = None;
            lp.ingress.parked_turns.install_add_device(reservation);
        }
        if lp.ingress.parked_turns.add_device() != Some(reservation) {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"add-device-reservation-changed");
            return ControlFlow::Break(Turn::Exit);
        }
        if let Some(refusal) = refused_prerequisite {
            let turn = lp.ingress.parked_turns.add_device().expect("parked AddDevice turn");
            match resume_add_device_start_prerequisite(
                turn, nt_handler as *const _, reservation, refusal,
                &mut lp.ingress.root_start_prerequisite,
            ) {
                // Only the matching START ticket was resumed. The AddDevice batch still
                // waits on its original lane epoch; take a new root selection shot.
                Ok(true) => continue 'queued_callback_settlement,
                Ok(false) => {}
                // Nothing selectable yet: the batch keeps the refusal for its next drive.
                Err(refusal) => retain_root_add_device_refusal(
                    nt_handler as *mut _, reservation, refusal),
            }
        }
        let mut awaiting_connect_child = false;
        let still_parked = {
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            match settle_queued_callbacks() {
                ConnectPumpSettlement::Settled => {}
                ConnectPumpSettlement::AwaitingLocalChild => {
                    awaiting_connect_child = true;
                }
                ConnectPumpSettlement::RetryableRestore => {
                    match park_queued_callback_root_receive(
                        &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, &mut root_event_consumed, true,
                    ) {
                        QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                        QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                        QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                            lp, native_ingress_request, turn),
                    };
                }
                // Retained waits for the next root event; only Blocked exits.
                ConnectPumpSettlement::Retained => {
                    match wait_retained_settlement(
                        &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, &mut root_event_consumed, true,
                    ) {
                        QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                        QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                        QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                            lp, native_ingress_request, turn),
                    };
                }
                ConnectPumpSettlement::Blocked => {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"add-device-connect-blocked");
                    return ControlFlow::Break(Turn::Exit);
                }
                ConnectPumpSettlement::Fault(fault) => return settlement_fault(&mut lp.exit, fault),
            }
            match if awaiting_connect_child {
                ConnectPumpSettlement::AwaitingLocalChild
            } else {
                // The selected AddDevice may be waiting for a detached CONNECT whose
                // provider has just completed. Import that exact completion before
                // resuming the parent; this exclusive root path skips ordinary redrives.
                crate::driver_launch::redrive_entered_hosted_connect_completions();
                settle_suspended_connect_pumps()
            } {
                ConnectPumpSettlement::Settled => {
                    redrive_flat_root_add_device_selected(&mut nt_handler, reservation);
                    root_add_device_still_parked(&nt_handler, reservation)
                }
                ConnectPumpSettlement::AwaitingLocalChild => {
                    // The exact CONNECT pump has its sealed empty child observation.
                    // Keep both parents and their Replies parked until an input of that
                    // decision changes (#652).
                    awaiting_connect_child = true;
                    true
                }
                ConnectPumpSettlement::RetryableRestore => {
                    match park_queued_callback_root_receive(
                        &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, &mut root_event_consumed, true,
                    ) {
                        QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                        QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                        QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                            lp, native_ingress_request, turn),
                    };
                }
                // Retained waits for the next root event; only Blocked exits.
                ConnectPumpSettlement::Retained => {
                    match wait_retained_settlement(
                        &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit, &mut root_event_consumed, true,
                    ) {
                        QueuedCallbackPark::Retry => continue 'queued_callback_settlement,
                        QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                        QueuedCallbackPark::Admit(turn) => return admit_parked_turn_call(
                            lp, native_ingress_request, turn),
                    };
                }
                ConnectPumpSettlement::Blocked => {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"add-device-connect-blocked");
                    return ControlFlow::Break(Turn::Exit);
                }
                ConnectPumpSettlement::Fault(fault) => return settlement_fault(&mut lp.exit, fault),
            }
        };
        trace_connect_add_device_boundary(3, u64::from(still_parked)
            | (u64::from(awaiting_connect_child) << 1)
            | (u64::from(ran_child) << 2));
        let add_device_decision = root_add_device_disposition(&nt_handler, reservation);
        if !awaiting_connect_child && matches!(add_device_decision,
            Some((nt_driver_start::ParkedAddDeviceDisposition::AwaitRootSchedulerService, _)))
        {
            // The batch and its Reply stay parked. Complete the member's owed scheduler
            // service here, after the batch drive released its borrows.
            if add_device_service_steps == 8 {
                lp.ingress.parked_turns.note_budget_remaining();
            } else {
                let _message = crate::ipc_message::SavedMessageBuffer::capture();
                let sample = {
                    let scope = crate::driver_launch::ComponentSchedulerScope::enter();
                    scope.service_irq_yield(0).ok()
                };
                let provider_progress = sample.is_some()
                    && crate::spawn_hosts::service_parked_provider_progress();
                let worked = provider_progress || sample.is_some_and(|sample| !sample.is_empty());
                let advanced = nt_component_suspension::queued_callback_service_epoch_advances(
                    sample.is_some(), false, worked, !add_device_scheduler_attempted,
                );
                add_device_scheduler_attempted = true;
                add_device_service_steps += 1;
                if advanced {
                    crate::driver_launch::note_root_scheduler_service();
                    continue 'queued_callback_settlement;
                }
            }
        }
        // A member can retain its own RetryParent receive without owing scheduler
        // service. Its parked turn still excludes the ordinary storage owner.
        let holder_scope = crate::outer_native_io::BackgroundHolderScope::ParkedRetryParent;
        if still_parked && !awaiting_connect_child && matches!(add_device_decision,
            Some((nt_driver_start::ParkedAddDeviceDisposition::RetryParent, _)))
            && crate::driver_launch::mounted_native_background_holder_ready(holder_scope)
        {
            if add_device_service_steps == 8 {
                lp.ingress.parked_turns.note_budget_remaining();
            } else {
                add_device_service_steps += 1;
                // Only the independently authenticated reserve holder may progress.
                // This pass does not pay a member's scheduler debt or replay its parent.
                if crate::spawn_hosts::service_parked_background_holder(holder_scope) {
                    continue 'queued_callback_settlement;
                }
            }
        }
        trace_connect_add_device_boundary(5,
            add_device_decision.map_or(0, |(_, bits)| bits));
        trace_connect_add_device_boundary(6,
            crate::driver_launch::hosted_connect_root_probe_origin_bits());
        if !still_parked {
            if let Err(reason) =
                release_root_add_device_turn(&mut lp.ingress.parked_turns, reservation)
            {
                lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(reason);
                return ControlFlow::Break(Turn::Exit);
            }
            lp.ingress.root_start_prerequisite = None;
            break;
        }
        if !awaiting_connect_child && !ran_child {
            trace_add_device_failure_decision(&nt_handler, reservation,
                add_device_decision, lp.msg.badge,
                root_event_consumed, crate::driver_launch::hosted_connect_root_probe_origin_bits());
        }
        let turn_action = nt_driver_start::parked_add_device_turn_action(
            add_device_decision.map(|(disposition, _)| disposition));
        if !awaiting_connect_child && !ran_child
            && turn_action == nt_driver_start::ParkedAddDeviceTurnAction::FailDevnode
        {
            // The exact parent has an indeterminate or quarantined outcome. NT fails that
            // devnode and keeps enumerating (#420): its Reply, banks and its driver's rows stay
            // fenced in the batch, and the released turn lets the rest of boot proceed.
            match fail_parked_root_add_device(
                &mut nt_handler, &mut lp.ingress.parked_turns, reservation,
            ) {
                Ok(true) => {
                    lp.ingress.root_start_prerequisite = None;
                    break;
                }
                Ok(false) => {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"add-device-parent-retained");
                    return ControlFlow::Break(Turn::Exit);
                }
                Err(reason) => {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(reason);
                    return ControlFlow::Break(Turn::Exit);
                }
            }
        }
        if !awaiting_connect_child && !ran_child
            && turn_action == nt_driver_start::ParkedAddDeviceTurnAction::ReleaseHung
        {
            // The parent waits on a CONNECT quarantined for good (#382 S4f). Its devnode is
            // not failed; it stays parked with its Reply, PnP device actions stop, and the
            // released turn lets every non-PnP owner run again.
            match hang_parked_root_add_device(
                &mut nt_handler, &mut lp.ingress.parked_turns, reservation,
            ) {
                Ok(true) => {
                    lp.ingress.root_start_prerequisite = None;
                    break;
                }
                Ok(false) => {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"add-device-hang-unrecorded");
                    return ControlFlow::Break(Turn::Exit);
                }
                Err(reason) => {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(reason);
                    return ControlFlow::Break(Turn::Exit);
                }
            }
        }
        if ran_child && !awaiting_connect_child { continue }
        // A child no lane admitted reruns once a lane goes idle, and a CONNECT pump's empty
        // child observation once an input of that decision changes: the turn's wake record
        // sees that epoch advance (#382, #652).
        // The pass parks the AddDevice turn here; only later progress wakes it (#382).
        lp.ingress.parked_turns.observe_park();
        if !root_event_consumed && badge_has_delay_timer(lp.msg.badge)
            || !root_event_consumed && hosted_irq_lines_from_badge(lp.msg.badge) != 0
        {
            if let Err(status) = service_parked_add_device_notification(lp.msg.badge) {
                lp.exit.stop = status.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record(b"add-device-notification");
                return ControlFlow::Break(Turn::Exit);
            }
            root_event_consumed = true;
            continue;
        }
        if !root_event_consumed && lp.msg.badge != DELAY_TIMER_BADGE
            && hosted_irq_lines_from_badge(lp.msg.badge) == 0
        {
            // NT serialises only this devnode's enumeration (#420). Any other lane's Call,
            // the child's target driver's included, runs now: the parked parent keeps its own
            // Reply, banks and lane. Only the root's ordinary Call deferrals apply.
            match parked_turn_call(&lp.msg, nt_driver_start::ParkedTurn::AddDevice) {
                nt_driver_start::ParkedTurnCall::Admit => return admit_parked_turn_call(
                    lp, native_ingress_request, nt_driver_start::ParkedTurn::AddDevice),
                // Its ingress row delivers it again once that gate clears.
                nt_driver_start::ParkedTurnCall::Defer =>
                    crate::spawn_hosts::shared_ingress::owner::runtime::defer_hosted_delivery(
                        local().reply_main_slot.load(Ordering::Relaxed), lp.msg.badge,
                    ).expect("unexecuted Call retains its exact ingress owner"),
            }
        }
        let prepared = prepare_parked_add_device_receive(&mut lp.ingress.parked_turns, nt_handler);
        trace_connect_add_device_boundary(4, u64::from(prepared));
        if !prepared {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"add-device-receive-prepare");
            return ControlFlow::Break(Turn::Exit);
        }
        let received = receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
        )?;
        (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
        return ControlFlow::Break(Turn::Next);
    }
    // A nested provider can select a Receive child after the early guard was sampled.
    // Import that exact child before any ordinary provider redrive in this event.
    if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {
        if root_event_consumed && !parked_turn_snapshot().add_device_exclusive
            && !parked_turn_snapshot().queued_callback_exclusive
            && !delay_timer_rearm(&nt_handler).owner_available()
        {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"receive-child-timer-owner");
            return ControlFlow::Break(Turn::Exit);
        }
        if badge_has_delay_timer(lp.msg.badge) || hosted_irq_lines_from_badge(lp.msg.badge) != 0 {
            if !root_event_consumed {
                let notification = if parked_turn_snapshot().queued_callback_exclusive {
                    service_parked_queued_callback_notification(lp.msg.badge)
                } else {
                    service_parked_add_device_notification(lp.msg.badge)
                };
                if let Err(status) = notification {
                    lp.exit.stop = status.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"receive-child-notification");
                    return ControlFlow::Break(Turn::Exit);
                }
            }
        } else if !root_event_consumed {
            let reply = local().reply_main_slot.load(Ordering::Relaxed);
            let selected_callback_child = parked_turn_snapshot().queued_callback_exclusive
                && hosted_ingress_binding(lp.msg.badge).is_some_and(|binding|
                    crate::spawn_hosts::shared_ingress::owner::runtime::
                        receive_child_is_current(binding, reply));
            if selected_callback_child {
                let Some(permit) = ParkedRootQueuedCallbackPermit::retained() else {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"queued-callback-child-owner");
                    return ControlFlow::Break(Turn::Exit);
                };
                if crate::spawn_hosts::shared_ingress::owner::runtime::
                    defer_hosted_delivery_for_queued_callback(reply, lp.msg.badge, &permit).is_err()
                {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"queued-callback-child-defer");
                    return ControlFlow::Break(Turn::Exit);
                }
            } else {
                crate::spawn_hosts::shared_ingress::owner::runtime::defer_hosted_delivery(
                    reply, lp.msg.badge,
                ).expect("selected Receive child retains the unexecuted current Call");
            }
        }
        let received = receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
        )?;
        (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
        return ControlFlow::Break(Turn::Next);
    }
    // A START the AddDevice turn deferred is due once the turn is released (#658). Redrive it
    // now: the event that ended the turn may be the last one before an idle receive.
    if take_deferred_start_wake(&lp.ingress.parked_turns) {
        let _ = pump_hosted_io_and_redrive_driver_starts(
            driver_launch::drain_hosted_driver_dpcs(),
            &mut nt_handler,
        );
    }
    if root_event_consumed {
        // The parked ACK-only timer deliberately retained unrelated due owners. The
        // AddDevice bank has now settled, so restore their ordinary shared one-shot before
        // waiting for the next real ingress. A failed arm cannot be treated as an idle wait.
        if !delay_timer_rearm(&nt_handler).owner_available() {
            lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
            lp.exit.stop_ssn = 0;
            lp.exit.record(b"timer-rearm");
            return ControlFlow::Break(Turn::Exit);
        }
        let received = receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
        )?;
        (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
        return ControlFlow::Break(Turn::Next);
    }
    // Bound notifications do not bind the offered Reply and use a separate badge namespace.
    crate::provider_bugcheck::stop_if_pending();
    // Retry outside registry/runtime borrows, including when the next ingress is excluded.
    // Failure retains the exact alias and all memory/backing-release exclusions.
    if let Err(status) = crate::temporary_frame_alias::drain() {
        print_str(b"[temporary-frame-alias] retained cleanup status=0x");
        print_hex(status);
        print_str(b"\n");
    }
    crate::hosted_private_allocation_prefix::retry_pending(&*nt_handler);
    crate::client_frame_cleanup::retry_pending(&*nt_handler);
    crate::pagefile_retirement::retry_pending(&*nt_handler);
    // CM retries run only between hosted events, never inside a timer callback or nested pump.
    crate::cm_key_ownership::retry_cleanup(|| monotonic_time_100ns());
    crate::cm_snapshot_ownership::retry_cleanup(|| monotonic_time_100ns());
    let alpc_reply_committed;
    {
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        // Rows whose copy or ACK waits on a kept pump that has returned run in this pass (#420).
        crate::completion_retry::begin_pass();
        crate::native_alpc_create_work::redrive(&mut nt_handler);
        crate::native_alpc_close_work::redrive(&mut nt_handler);
        crate::native_alpc_disconnect_work::redrive(&mut nt_handler);
        crate::native_alpc_connect_accept_work::redrive(&mut nt_handler);
        crate::native_srm_command_work::redrive(&mut nt_handler);
        alpc_reply_committed =
            crate::native_alpc_send_receive_work::redrive(&mut nt_handler);
        crate::registry_mutation_work::redrive(&mut nt_handler);
        crate::mutable_hive_mutation_work::redrive(&mut nt_handler);
        crate::section_metadata_work::redrive(&mut nt_handler);
        crate::process_image_snapshot_work::redrive(&mut nt_handler, ntdll, fault_ep, procs, exe_images, &*exe_image_catalog,
            hosted_loaded_images_ptr);
        crate::section_pagein_work::redrive(&mut nt_handler);
        crate::provider_section_map_work::redrive(&mut nt_handler);
        let _ = crate::provider_section_map_broker::redrive(&mut nt_handler);
        crate::native_image_pagein_work::redrive(&mut nt_handler, &nt_dispatcher);
        crate::vm_lock_pagein_work::redrive(&mut nt_handler);
        crate::vm_copy_work::redrive(&mut nt_handler);
        crate::service_sec_image::section_writeback_work::redrive(&mut nt_handler);
        crate::service_sec_image::section_extend_work::redrive(&mut nt_handler);
        crate::provider_section_broker::redrive(nt_handler as *mut _);
        crate::win32k_glue::image_loader::redrive_quarantined();
        crate::gdi_routed_image_work::redrive(&mut nt_handler);
        crate::hosted_kernel_win32k_source_armed::redrive();
        crate::provider_win32k_subject::redrive_assigns();
        crate::service_sec_image::redrive_win32k_file_object_device_name();
        crate::service_sec_image::redrive_win32k_process_query(&*nt_handler);
        crate::provider_directory_broker::redrive(nt_handler as *mut _);
        crate::provider_mm_section_objects::redrive(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_driver_io_create_file(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_query_path_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_internal_control_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_buffered_control_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_scsi_forward(nt_handler as *mut _);
        // Observe the retained source immediately after its first provider poll. Later
        // redrives can enter another provider before finalize_service_loop_state runs.
        if crate::driver_launch::hosted_scsi_receive_boundary_probe_due() {
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            crate::driver_launch::trace_hosted_scsi_receive_boundary();
        }
        crate::driver_launch::redrive_hosted_write_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_read_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_flush_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_query_information_forward(nt_handler as *mut _);
        crate::completion_retry::end_pass();
        trace_connect_root_checkpoint(0, None);
        crate::driver_launch::redrive_hosted_connect_forward();
        trace_connect_root_checkpoint(1, None);
        // A port CONNECT may have yielded while its provider parent remained physically
        // parked. Its File frames have ended here. Run one selected child per flat pass,
        // then resume only that exact retained pump before another provider can enter.
        let connect_settlement = settle_suspended_connect_pumps();
        trace_connect_root_checkpoint(2, Some(&connect_settlement));
        // A retained, awaited or retrying port parent still owns its Reply: no later provider
        // enters while it is held, and the pass parks on its next event. Only Blocked stops.
        match connect_settlement {
            ConnectPumpSettlement::Settled => {}
            other => return park_unsettled(
                lp, &mut root_event_consumed, native_ingress_request, other,
                nt_driver_start::ParkedTurn::ConnectPump,
            ),
        }
        // A work-queue callback can outlive its invoking provider frame. Reconcile
        // its exact Reply before a fresh Hook source may enter native code.
        let queue_settlement = settle_queued_callbacks();
        trace_connect_root_checkpoint(3, Some(&queue_settlement));
        match queue_settlement {
            ConnectPumpSettlement::Settled => {
                if !settle_parked_queued_callback_turn(&mut lp.ingress.parked_turns) {
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"queued-callback-settle");
                    return ControlFlow::Break(Turn::Exit);
                }
            }
            other => return park_unsettled(
                lp, &mut root_event_consumed, native_ingress_request, other,
                nt_driver_start::ParkedTurn::QueuedCallback,
            ),
        }
        trace_connect_root_checkpoint(4, None);
        crate::driver_launch::redrive_hosted_hook_forward();
        trace_connect_root_checkpoint(5, None);
        if crate::driver_launch::hook_redrive_exit_probe() {
            trace_hook_root_boundary(0);
            crate::driver_launch::clear_hook_redrive_exit_probe();
        }
        if crate::driver_launch::hosted_hook_port_waiting() {
            trace_hook_root_boundary(1);
        }
        let hook_pump_settlement = {
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            if crate::driver_launch::hosted_hook_port_waiting() {
                trace_hook_root_boundary(2);
            }
            settle_suspended_file_pumps()
        };
        // The exact Hook File owner still holds a physical Reply. Do not enter the next
        // unrelated provider or publish a synthetic Hook completion: park on its next event.
        match hook_pump_settlement {
            ConnectPumpSettlement::Settled => {}
            other => return park_unsettled(
                lp, &mut root_event_consumed, native_ingress_request, other,
                nt_driver_start::ParkedTurn::FilePump,
            ),
        }
        crate::driver_launch::redrive_hosted_lower_pnp_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_lower_file_forward(nt_handler as *mut _);
        crate::driver_launch::redrive_accepted_pdo_provider_retirement();
        crate::driver_launch::redrive_hosted_driver_zw_fs_control_file(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_driver_zw_write_file(nt_handler as *mut _);
        crate::driver_launch::redrive_hosted_driver_zw_read_query_file(nt_handler as *mut _);
        #[cfg(feature = "source-irp-integration")]
        crate::win32k_glue::source_irp_integration::redrive(nt_handler as *mut _);
        crate::hosted_routed_file_close_work::redrive(&mut nt_handler);
        crate::driver_launch::hosted_consumer_file_objects::redrive();
        crate::driver_launch::win32k_file_owners::redrive();
        crate::provider_file_wait::redrive(&mut nt_handler);
        crate::current_apc::redrive(&mut nt_handler);
        crate::current_apc::redrive_terminated_runtimes(&mut nt_handler);
        crate::object_wait_reply::redrive(&mut nt_handler);
        crate::object_wait_reply::redrive_terminated_runtimes(&mut nt_handler);
        crate::service_sec_image::kernel_provider_activation::redrive_ps_callouts(&mut nt_handler);
        inline_file_retirement::redrive(&mut nt_handler);
        // A provider may clear the shared publication fence in this pass. Retry the
        // exact parked first-thread Reply after settlement, before receiving again.
        crate::exec_handler::initial_thread_creation::redrive_retry_no_effect(&mut nt_handler);
    }
    if alpc_reply_committed.is_some() {
        let _ = lpc_component_reply_commit_drain(&mut nt_handler);
    }
    if crate::writable_fs::volume_owner::owns_volume()
        && lp.msg.badge != DELAY_TIMER_BADGE
        && hosted_irq_lines_from_badge(lp.msg.badge) == 0
    {
        crate::spawn_hosts::shared_ingress::owner::runtime::defer_hosted_delivery(
            local().reply_main_slot.load(Ordering::Relaxed), lp.msg.badge,
        ).expect("unexecuted hosted delivery retains its physical ingress owner");
        let received = receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
        )?;
        lp.msg.badge = received.0;
        lp.msg.mi = received.1;
        lp.msg.m0 = received.2;
        lp.msg.m1 = received.3;
        lp.msg.m2 = received.4;
        lp.msg.m3 = received.5;
        return ControlFlow::Break(Turn::Next);
    }
    if lp.msg.badge != DELAY_TIMER_BADGE
        && hosted_irq_lines_from_badge(lp.msg.badge) == 0
        && !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()
        && crate::spawn_hosts::shared_ingress::owner::runtime::is_win32k_native_call(lp.msg.mi, lp.msg.m0)
        && component_shared_publication_is_busy()
    {
        // Maintenance above may have selected a returned Receive owner after this Call was
        // imported. Move the still-unexecuted original Call and Reply back to its ingress
        // row before fault-frame or win32k shared-page staging can overwrite either owner.
        crate::spawn_hosts::shared_ingress::owner::runtime::defer_hosted_delivery(
            local().reply_main_slot.load(Ordering::Relaxed), lp.msg.badge,
        ).expect("busy win32k Call retains its original physical ingress owner");
        let received = receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
        )?;
        (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
        return ControlFlow::Break(Turn::Next);
    }
    ingress = if lp.msg.badge == DELAY_TIMER_BADGE || hosted_irq_lines_from_badge(lp.msg.badge) != 0 {
        None
    } else {
        match nt_handler.admit_hosted_thread_ingress(lp.msg.badge) {
            Ok(runtime) => Some(runtime),
            Err(_) => return ControlFlow::Break(lp.reject_hosted_ingress()),
        }
    };
    // Deferred work between events writes canonical tables, never the previous event's
    // reusable scratch counters. Flush late completion fills before selecting another owner.
    nt_handler.loop_ctx = nt_handler.loop_ctx.map(|ctx| ctx.checkpoint_live());
    // Hardware IRQs share the root TCB's bound notification with the HPET timer. Component
    // pumps only latch these bits; the root loop is the sole dispatcher and therefore the sole
    // owner of ISR ordering and handler acknowledgement.
    let current_irq_lines = driver_launch::latch_hosted_irq_badge(lp.msg.badge);
    let serviced_irq_lines = driver_launch::drain_pending_hosted_irqs();
    if current_irq_lines != 0 || serviced_irq_lines != 0 {
        // A hosted SCSI terminal can arrive during the IRQ/DPC drain, after the
        // ordinary source poll. Service its retained owner even when a deferred
        // IRQ is drained on a later timer or ordinary ingress badge.
        let _message = crate::ipc_message::SavedMessageBuffer::capture();
        let _ = driver_launch::redrive_irq_ready_hosted_scsi(nt_handler as *mut _);
    }
    if current_irq_lines != 0 {
        let has_delay_timer = badge_has_delay_timer(lp.msg.badge);
        if !has_delay_timer {
            // IRQ-owned DPCs can publish the exact native IRP terminal. Observe and
            // ACK it before sleeping; otherwise each sector waits for a timer wakeup.
            if driver_launch::mounted_native_physical_irp_pending() {
                if service_mounted_native_blocks_and_redrive_backends() != 0 {
                    let _ = driver_launch::pump_hosted_io_completions();
                    let _ = pending_file_io_redrive_all(&mut nt_handler);
                    let _ = file_cleanup_redrive_all(&mut nt_handler);
                }
            }
        }
        if has_delay_timer {
            lp.msg.badge = DELAY_TIMER_BADGE;
        } else {
            let irq_durable_status = finalize_service_loop_state(&mut nt_handler);
            if irq_durable_status != nt_fs::STATUS_SUCCESS {
                print_str(b"[service-loop] IRQ checkpoint failure=0x");
                print_hex(irq_durable_status);
                print_str(b"\n");
                lp.exit.stop = irq_durable_status as u64;
                lp.exit.record(b"irq-checkpoint");
                return ControlFlow::Break(Turn::Exit);
            }
            let received = receive(
                &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
            )?;
            lp.msg.badge = received.0;
            lp.msg.mi = received.1;
            lp.msg.m0 = received.2;
            lp.msg.m1 = received.3;
            lp.msg.m2 = received.4;
            lp.msg.m3 = received.5;
            return ControlFlow::Break(Turn::Next);
        }
    }
    // Taken first, so the wake is never left set behind a short-circuit (#420).
    let backend_pump_returned = driver_launch::take_backend_pump_return_wake();
    if backend_pump_returned
        || pending_driver_start_redrive_needed(&nt_handler)
        || driver_launch::hosted_driver_dpc_activation_pending()
        || driver_launch::hosted_acpi_pci_route_recovery_ready()
    {
        let _ = pump_hosted_io_and_redrive_driver_starts(
            driver_launch::drain_hosted_driver_dpcs(),
            &mut nt_handler,
        );
    }
    {
        let started = crate::disk_census_ticks();
        publish_kuser_clocks();
        crate::LOOP_KUSER_TICKS.fetch_add(
            crate::disk_census_ticks().wrapping_sub(started),
            Ordering::Relaxed,
        );
    }
    let overdue_timed_wakes = {
        let started = crate::disk_census_ticks();
        let drained = if lp.msg.badge == DELAY_TIMER_BADGE {
            0
        } else {
            delay_timer_drain_overdue_without_badge(&mut nt_handler)
        };
        crate::LOOP_DRAIN_TICKS.fetch_add(
            crate::disk_census_ticks().wrapping_sub(started),
            Ordering::Relaxed,
        );
        drained
    };
    if overdue_timed_wakes != 0 {
        let _ = pump_hosted_io_and_redrive_driver_starts(
            driver_launch::drain_hosted_driver_dpcs(),
            &mut nt_handler,
        );
        // Timer drains are scheduler bookkeeping, not forward progress by themselves. The
        // resumed waiter records a boot milestone if it publishes a new image/page or crosses a
        // shell frontier; counting the wake itself can keep boot alive forever on timeout churn.
        if ingress.is_none() && crate::WATCHDOG_TRIPPED.load(Ordering::Relaxed) != 0 {
            if watchdog_defer_if_hosted_work_can_run(b"overdue-timer") {
                lp.parks.wait_parked = wait_parked_owner_mask(&nt_handler);
            } else if crate::watchdog_confirm_trip() {
                print_str(b"[deadman] confirmed -> QUIESCE; run the gate\n");
                lp.exit.stop = lp.msg.m1;
                lp.exit.record(b"overdue-watchdog");
                return ControlFlow::Break(Turn::Exit);
            }
        }
    }
    // Progress-stall accounting: reset the wall-clock window on any epoch bump (real forward
    // progress); quiesce if no progress for BOOT_MILESTONE_STALL_BUDGET_100NS.
    {
        let quiesce_started = crate::disk_census_ticks();
        let ep = (lp.diag.progress_epoch)();
        let now = monotonic_time_100ns();
        {
            let slot = census_slot(lp.msg.badge);
            if lp.diag.census_prev_badge != usize::MAX {
                let elapsed = now.wrapping_sub(lp.diag.census_prev_t);
                BADGE_TIME_100NS[lp.diag.census_prev_badge].fetch_add(elapsed, Ordering::Relaxed);
            }
            BADGE_EVENTS[slot].fetch_add(1, Ordering::Relaxed);
            BADGE_LAST_T[slot].store(now, Ordering::Relaxed);
            lp.diag.census_prev_badge = slot;
            lp.diag.census_prev_t = now;
            crate::LOOP_QUIESCE_TICKS.fetch_add(
                crate::disk_census_ticks().wrapping_sub(quiesce_started),
                Ordering::Relaxed,
            );
            crate::sample_object_namespace_census(&nt_handler.obj_ns, now);
            crate::sample_retained_record_census(now);
            let census_before = CENSUS_PERIODIC_DUMPS.load(Ordering::Relaxed);
            census_tick_static(now);
            native_process_time_census::sample_after_census(&nt_handler);
            start_menu_latency_trace::outer_runtime_sample(&nt_handler);
            installer_child_span_census::maybe_sample_gap(&nt_handler, now);
            installer_child_span_census::print_census(&nt_handler);
            if CENSUS_PERIODIC_DUMPS.load(Ordering::Relaxed) != census_before {
                nt_handler.print_install_pipe_parent_wait_census(now);
            }
        }
        let verdict = lp.diag.milestones.observe(ep, crate::boot_progress_sealed(), now);
        if verdict == nt_hosted_runtime::MilestoneVerdict::Progressed {
            let _ = lp.diag.stall_deferrals.observe_progress(ep);
        } else if cfg!(not(feature = "mup-provider-kernel-only"))
            && ingress.is_none()
            && verdict == nt_hosted_runtime::MilestoneVerdict::Silent
        {
            let deferral =
                progress_stall_deferral_snapshot(&nt_handler, lp.parks.crash_parked, lp.parks.wait_parked);
            if deferral.is_some() && lp.diag.stall_deferrals.grant(ep, deferral.unwrap()) {
                let snapshot = deferral.unwrap();
                trace_progress_stall_deferral(snapshot, &nt_handler, lp.parks.crash_parked, lp.parks.wait_parked);
                lp.diag.milestones.extend(now);
            } else if nt_handler.grant_installer_inf_progress(ep, now, BOOT_MILESTONE_STALL_BUDGET_100NS) {
                print_str(b"[quiesce] deferring installer INF traversal grant=");
                print_u64(nt_handler.installer_inf_grants() as u64);
                print_str(b"/2\n");
                lp.diag.milestones.extend(now);
            } else {
                dump_lsa_readiness_quiesce(
                    &nt_handler,
                    &*hosted_loaded_images,
                    &reg,
                    ntdll,
                    procs,
                    pfilled,
                );
                dump_services_start_quiesce(
                    &nt_handler,
                    &*hosted_loaded_images,
                    &reg,
                    ntdll,
                    procs,
                    pfilled,
                );
                dump_interactive_shell_frontier_quiesce(
                    &nt_handler,
                    &*hosted_loaded_images,
                    &reg,
                    ntdll,
                    procs,
                    pfilled,
                );
                print_str(b"[quiesce] no boot milestone for ~180s wall-clock -> run gate\n");
                lp.exit.stop = lp.msg.m1;
                lp.exit.record(b"boot-milestone-stall");
                return ControlFlow::Break(Turn::Exit);
            }
        }
    }
    if ingress.is_none() && crate::WATCHDOG_TRIPPED.load(Ordering::Relaxed) != 0 {
        if watchdog_defer_if_hosted_work_can_run(b"service-loop-top") {
            lp.parks.wait_parked = wait_parked_owner_mask(&nt_handler);
        } else if crate::watchdog_confirm_trip() {
            dump_lsa_readiness_quiesce(
                &nt_handler,
                &*hosted_loaded_images,
                &reg,
                ntdll,
                procs,
                pfilled,
            );
            dump_services_start_quiesce(
                &nt_handler,
                &*hosted_loaded_images,
                &reg,
                ntdll,
                procs,
                pfilled,
            );
            dump_interactive_shell_frontier_quiesce(
                &nt_handler,
                &*hosted_loaded_images,
                &reg,
                ntdll,
                procs,
                pfilled,
            );
            print_str(b"[deadman] nested receive confirmed watchdog -> run gate\n");
            lp.exit.stop = lp.msg.m1;
            lp.exit.record(b"nested-receive-watchdog");
            return ControlFlow::Break(Turn::Exit);
        }
    }
    // TAIL WATCH — sample every hosted process' TEB tail on EVERY service-loop event, so the
    // good→bad transition is attributed to the event that preceded it rather than to whichever
    // observer happened to look next.
    for watch_pi in 1..5usize {
        crate::teb_tail_watch(watch_pi, 0, lp.msg.m0, lp.msg.badge);
    }
    // Arm once the genuine dialog pump has drained painted messages or the later evidence/token
    // path shows the interactive boot is live. A true silence after that point reports itself
    // instead of hanging in recv; no synthetic framebuffer marker participates in this trigger.
    if crate::EXEC_DEADMAN_WATCHDOG
        && crate::WATCHDOG_ARMED.load(Ordering::Relaxed) == 0
        && ((WINLOGON_DIALOG_MODAL_DRAINED.load(Ordering::Relaxed) != 0
            && WINLOGON_DIALOG_MODAL_PAINTS.load(Ordering::Relaxed) != 0)
            || WINLOGON_DIALOG_FB_VERIFIED.load(Ordering::Relaxed) != 0
            || WINLOGON_LOGON_TOKEN_QUERIES.load(Ordering::Relaxed) != 0)
    {
        crate::watchdog_arm(&nt_handler);
    }
    // ★ DRAIN timer ticks a COMPONENT PUMP absorbed. The HPET notification is bound to the root
    // TCB, so it can cancel ANY blocking recv the executive makes — including `pump_recv`'s,
    // which cannot service it (the timer route runs here). The pump latches it instead; this
    // runs the same `delay_timer_interrupt` the badge arm below would have, one dispatch later.
    // Multiple pump receives can absorb ticks before this loop top; service the coalesced timer
    // state once, but account for every delivery the pump deferred.
    let pump_ticks = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::Relaxed);
    if pump_ticks != 0 {
        PUMP_TIMER_TICKS_DRAINED.fetch_add(pump_ticks, Ordering::Relaxed);
        delay_timer_interrupt(&mut nt_handler);
        #[cfg(not(feature = "mup-provider-kernel-only"))]
        service_primary_alias_retry(&mut nt_handler, &mut lp.ingress.primary_alias_activation);
        let _ = pump_hosted_io_and_redrive_driver_starts(
            driver_launch::drain_hosted_driver_dpcs(),
            &mut nt_handler,
        );
    }
    if lp.msg.badge == DELAY_TIMER_BADGE {
        let timer_trace = DELAY_TIMER_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
        if timer_trace < 8 {
            print_str(b"[delay] TIMER-NOTIFICATION msginfo_label=");
            print_u64(lp.msg.mi >> 12);
            print_str(b" raw_m0=0x");
            print_hex_u64(lp.msg.m0);
            print_str(b"\n");
        }
        delay_timer_interrupt(&mut nt_handler);
        #[cfg(not(feature = "mup-provider-kernel-only"))]
        service_primary_alias_retry(&mut nt_handler, &mut lp.ingress.primary_alias_activation);
        let _ = pump_hosted_io_and_redrive_driver_starts(
            driver_launch::drain_hosted_driver_dpcs(),
            &mut nt_handler,
        );
        // ★ THE DEADMAN'S TEETH. `watchdog_on_tick` (inside `recv_full_r12`) has already
        // raised a candidate; this is where the boot confirms it against the hosted-thread
        // census, then quiesces and runs the gate. Long runnable user-mode stretches are
        // deferred and require another two fully silent periods before they can be considered
        // again.
        if crate::WATCHDOG_TRIPPED.load(Ordering::Relaxed) != 0 {
            if watchdog_defer_if_hosted_work_can_run(b"timer-badge") {
                lp.parks.wait_parked = wait_parked_owner_mask(&nt_handler);
            } else if crate::watchdog_confirm_trip() {
                print_str(b"[deadman] confirmed -> QUIESCE; run the gate\n");
                lp.exit.stop = lp.msg.m1;
                lp.exit.record(b"timer-watchdog");
                return ControlFlow::Break(Turn::Exit);
            }
        }
        // Consume the delivered timer before scheduling can program the next shot.
        component_resume::run_outer(core::ptr::from_mut(&mut *nt_handler));
        let timer_durable_status = finalize_service_loop_state(&mut nt_handler);
        if timer_durable_status != nt_fs::STATUS_SUCCESS {
            print_str(b"[service-loop] timer checkpoint failure=0x");
            print_hex(timer_durable_status);
            print_str(b"\n");
            lp.exit.stop = timer_durable_status as u64;
            lp.exit.record(b"timer-checkpoint");
            return ControlFlow::Break(Turn::Exit);
        }
        let received = receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
        )?;
        lp.msg.badge = received.0;
        lp.msg.mi = received.1;
        lp.msg.m0 = received.2;
        lp.msg.m1 = received.3;
        lp.msg.m2 = received.4;
        lp.msg.m3 = received.5;
        return ControlFlow::Break(Turn::Next);
    }
    // Complete durable publications and filesystem checkpoints before accepting the next
    // dispatch. Ordinary temporary ownership is reclaimed by Drop/free-list reuse, while
    // explicitly scoped scratch uses the allocator's independent transient lane.
    let durability_status = finalize_service_loop_state(&mut nt_handler);
    if durability_status != nt_fs::STATUS_SUCCESS {
        print_str(b"[service-loop] durability publication failed status=0x");
        print_hex(durability_status);
        print_str(b"\n");
        lp.exit.stop = durability_status as u64;
        lp.exit.record(b"durability-publication");
        return ControlFlow::Break(Turn::Exit);
    }
    // This delivery still owns its Reply and captured message. An outer resume can select
    // a different Receive child, so leave that work to a boundary without this ingress.
    } else if let Some(action) = crate::native_image_pagein_work::receive_child_root_action(
        &mut *nt_handler, nt_dispatcher, receive_child_root_event(&lp.msg),
    ) {
        // An owned page-in holds the child's Reply while its parent stays held. Only storage
        // completion and that exact row may run until the child's settlement boundary.
        use nt_user_host::receive_child_pagein::{ReceiveChildRootAction as Action,
            ReceiveChildRootEvent};
        use nt_user_host::receive_stop_receipt::{PageInIdentityStop, ReceiveStopReceipt};
        match action {
            Action::ServicePageIn => {
                if let Err(status) = crate::receive_child_pagein::service_notification(
                    &mut nt_handler, nt_dispatcher, lp.msg.badge,
                ) {
                    lp.exit.stop = status.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record(b"receive-child-pagein-notification");
                    return ControlFlow::Break(Turn::Exit);
                }
            }
            Action::DeferUnrelated => {
                crate::spawn_hosts::shared_ingress::owner::runtime::defer_hosted_delivery(
                    local().reply_main_slot.load(Ordering::Relaxed), lp.msg.badge,
                ).expect("unexecuted unrelated Call retains its exact ingress owner");
            }
            Action::RefuseIdentity(stop) => {
                // The child delivered again while its page-in still owns its Reply: neither
                // admissible nor returnable, and receiving would drop this delivery's Reply.
                lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                lp.exit.stop_ssn = 0;
                lp.exit.record_receive_stop(ReceiveStopReceipt::PageInIdentity(stop));
                return ControlFlow::Break(Turn::Exit);
            }
            // A retained page-in is an owner waiting on its own completion: return an unrelated
            // delivery to its ingress row, then wait for the next root event. Never an exit.
            Action::StopRetained => {
                let call = !badge_has_delay_timer(lp.msg.badge)
                    && hosted_irq_lines_from_badge(lp.msg.badge) == 0;
                if call
                    && crate::spawn_hosts::shared_ingress::owner::runtime::defer_hosted_delivery(
                        local().reply_main_slot.load(Ordering::Relaxed), lp.msg.badge,
                    ).is_err()
                {
                    // Only the retained child itself has no row to return to; receiving would
                    // drop its Reply. Any other refused return is named apart.
                    let stop = if receive_child_root_event(&lp.msg)
                        == ReceiveChildRootEvent::SelectedChild
                    {
                        PageInIdentityStop::RetainedChildRedelivered
                    } else {
                        PageInIdentityStop::UnrelatedDeferRefused
                    };
                    lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
                    lp.exit.stop_ssn = 0;
                    lp.exit.record_receive_stop(ReceiveStopReceipt::PageInIdentity(stop));
                    return ControlFlow::Break(Turn::Exit);
                }
                // A returned Call is consumed; no parked turn may admit it again.
                let mut root_event_consumed = call;
                match wait_retained_settlement(
                    &mut lp.msg, &mut lp.ingress, nt_handler, &mut lp.exit,
                    &mut root_event_consumed, false,
                ) {
                    QueuedCallbackPark::Retry | QueuedCallbackPark::Turn(Turn::Next) => {
                        return ControlFlow::Break(Turn::Next);
                    }
                    QueuedCallbackPark::Turn(turn) => return ControlFlow::Break(turn),
                    QueuedCallbackPark::Admit(_) => unreachable!("the returned Call was consumed"),
                }
            }
            Action::SettleFirst => unreachable!("receive_child_root_action settles first"),
        }
        let received = receive(
            &mut lp.ingress, nt_handler, &mut lp.exit, fault_ep, || local().reply_main_slot.load(Ordering::Relaxed),
        )?;
        (lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3) = received;
        return ControlFlow::Break(Turn::Next);
    } else {
        // Provider work above can select the child after this turn's event was received (#710).
        ingress = Some(lp.pending_receive_child_arrival(rescan)?);
    }
    ControlFlow::Continue((ingress, native_ingress_request))
}

