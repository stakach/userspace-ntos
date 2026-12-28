//! Root-loop delivery from the same owned endpoint used by nested provider pumps.

use crate::spawn_hosts::shared_ingress::owner::runtime;
use crate::*;
use nt_component_suspension::{IngressExecutionOwner, ReceivedMessage, ReplyBindingObservation};
use nt_user_host::receive_stop_receipt::{PageBoundaryStop, ReceiveRetention};
use nt_user_host::root_handoff_readmission::{HandoffAdmissionGate, HandoffRefusal};

// seL4 boot-cap slot for the executive's own TCB; used only as a live Reply-query probe.
pub(crate) const ROOT_THREAD_CAP: u64 = 1;

/// Only the ordinary outer executor receive can hand a contained autonomous exit back
/// to its no-message maintenance turn. Isolated and held receivers keep their own policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiveScope {
    Isolated,
    OrdinaryExecutor,
    /// An executor receive that holds a parked turn or a pending child.
    HeldExecutor,
    FileEntryZwWait(u64),
    QueuedZwWait(u64),
    QueuedFileEntryZwWait { claim: u64, file: u64, queued: Option<u64> },
}

impl ReceiveScope {
    /// Whether this receive's caller restores a Receive parent that waited for the page
    /// (#727). The others are nested in a restore or own a receipt they must consume first.
    fn restores_waiting_parent(self) -> bool {
        matches!(self, Self::OrdinaryExecutor | Self::HeldExecutor)
    }

    /// Whether this receive's caller answers an outcome without a message with a selection
    /// pass. The scoped waits do too, but only for their own exact wait.
    fn runs_selection_pass(self) -> bool {
        matches!(self, Self::OrdinaryExecutor | Self::HeldExecutor)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AutonomousServiceProgress {
    Idle,
    Progressed,
    RootContained,
    ParentRetained(runtime::nested::NestedRestoreTicket),
    ParentQuarantined(runtime::nested::NestedRestoreTicket),
    ParentAcquireRetained,
    /// The chain has no enclosing parent and waits in its owner table; root turns resume it.
    RootRetained,
    /// Such a chain is uncertain: it stays fenced and the root may not go on.
    RootFenced,
}

pub(crate) enum ReceiveOutcome {
    Message((u64, u64, u64, u64, u64, u64)),
    OuterBoundary(runtime::ReceiveSettlementBoundary),
    /// The child and parent remain retained while another exact dispatch owns the page.
    PageBusy(runtime::ReceivePageBlocker),
    /// The current Reply remains owned after a refused or uncertain release.
    RetainedFailure(ReceiveRetention),
    /// A stopped autonomous dispatch has retained its exact retirement owner and released
    /// root execution, or a chain with no enclosing parent waits for a kept service. Return once
    /// to ordinary maintenance without receiving a new message.
    AutonomousContained,
    /// A polling receive found no message (#382). Only a parked turn's poll yields it.
    Empty,
    /// The selected held owner's exact next Call (or late ACK) is now ready.
    /// No new root message was delivered and no provider was entered.
    RetainedZwWaitReady(ReceiveScope),
    /// A component Call was filed while a turn or settlement owner holds the root. That owner
    /// may have been waiting for it, and only a selection pass can run it (#1098).
    HeldRootCall,
}

/// What the retained page-busy boundary retry found. It never polls, so it has no message.
pub(crate) enum PageBusyRetry {
    PageBusy(runtime::ReceivePageBlocker),
    OuterBoundary(runtime::ReceiveSettlementBoundary),
    /// The child no longer owns the loop: its parent waits for the page or is quarantined.
    Contained,
    /// The child, parent and Reply stay retained; the stop names why.
    Retained(PageBoundaryStop),
}

pub(crate) enum HolderCallCapture {
    /// The shared ingress owns a new physical Call. The exact wait selector decides whether
    /// this was its next Call; foreign arrivals remain retained for their own owner.
    Captured,
    NotificationHandled,
    RetainedFailure,
}

/// The ACKed child has moved to the hosted ingress ledger while its root selector is parked.
/// A nonzero main selector belongs to another root event and cannot authorize holder ingress.
unsafe fn owns_parked_receive_child(key: runtime::ReceivePageBlocker) -> bool {
    runtime::receive_child_pending_exact(key)
        && runtime::owns_hosted_reply(key.child.reply())
        && REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0
}

/// Wait for one physical Call while the acknowledged Receive child retains the root Reply and
/// nested parent. This path cannot settle that child or deliver any other hosted syscall.
pub(crate) unsafe fn receive_page_holder_call(
    permit: nt_user_host::receive_page_progress::ReceivePageHolderIngressPermit,
) -> HolderCallCapture {
    use nt_user_host::receive_page_progress::ServiceWaitReadiness;
    let (child, wait) = permit.into_parts();
    if !owns_parked_receive_child(child) {
        return HolderCallCapture::RetainedFailure;
    }
    let current = runtime::service_wait_page_holder_witness(
        wait.route, wait.dispatch, wait.reply, wait.token,
    );
    if current.evidence.expected != wait
        || current.readiness != ServiceWaitReadiness::NextCallAbsent
        || runtime::hold_snapshot().running.is_some()
    {
        return HolderCallCapture::RetainedFailure;
    }
    // One second per physical acquisition, within a separate finite per-child time window.
    // The timer is a real wake from the shared endpoint, not evidence of provider completion.
    let deadline = monotonic_time_100ns().saturating_add(10_000_000);
    if !crate::receive_child_pagein::prepare_holder_call_receive(deadline) {
        return HolderCallCapture::RetainedFailure;
    }
    match runtime::receive(IngressExecutionOwner::Idle, ROOT_THREAD_CAP, true, false) {
        Ok(runtime::Arrival::Call { .. } | runtime::Arrival::Hosted) => HolderCallCapture::Captured,
        Ok(runtime::Arrival::Notification(message)) => {
            match crate::receive_child_pagein::service_holder_call_notification(message.badge()) {
                Ok(_) => HolderCallCapture::NotificationHandled,
                Err(_) => HolderCallCapture::RetainedFailure,
            }
        }
        Err(_) => HolderCallCapture::RetainedFailure,
    }
}

/// Resume only the retained child settlement at the next root turn. In particular, do not
/// release the old hosted Reply or issue another shared receive before the child is restored.
pub(crate) unsafe fn retry_page_busy_boundary(
    key: runtime::ReceivePageBlocker,
) -> PageBusyRetry {
    if !owns_parked_receive_child(key) {
        let refusal = parked_receive_child_refusal(key);
        trace_page_busy_retry_refusal(refusal);
        return PageBusyRetry::Retained(refusal);
    }
    match runtime::take_outer_boundary() {
        Ok(Some(boundary)) => PageBusyRetry::OuterBoundary(boundary),
        Err(runtime::OuterBoundaryError::PageBusy(blocker)) => PageBusyRetry::PageBusy(blocker),
        Err(runtime::OuterBoundaryError::Deferred(blocker)) => {
            print_str(b"[receive-page-busy-retry] refusal=deferred-holder-fence\n");
            PageBusyRetry::PageBusy(blocker)
        }
        Ok(None) if !runtime::receive_child_pending() => PageBusyRetry::Contained,
        Ok(None) => {
            trace_page_busy_retry_refusal(PageBoundaryStop::NoBoundary);
            PageBusyRetry::Retained(PageBoundaryStop::NoBoundary)
        }
        Err(runtime::OuterBoundaryError::Refused(refusal)) => {
            trace_boundary_refusal("[receive-page-busy-retry] refusal=boundary-error", refusal);
            PageBusyRetry::Retained(PageBoundaryStop::Boundary(refusal))
        }
    }
}

/// One named boundary refusal (#696): the refusing check and its underlying error.
fn trace_boundary_refusal(
    label: &str,
    refusal: nt_user_host::receive_boundary_refusal::ReceiveBoundaryRefusal,
) {
    use core::fmt::Write as _;
    let mut record = nt_printf::record::RecordBuffer::<192>::new();
    let _ = writeln!(record, "{label} check={:?} cause={:?}", refusal.check, refusal.cause);
    sel4_rt::print_record(record.bytes());
}

/// Which clause of `owns_parked_receive_child` refused (#675 site 39). Read-only, and called
/// only after that gate refused, so when the first two clauses hold the main slot is busy.
unsafe fn parked_receive_child_refusal(key: runtime::ReceivePageBlocker) -> PageBoundaryStop {
    if !runtime::receive_child_pending_exact(key) {
        PageBoundaryStop::ChildNotExact
    } else if !runtime::owns_hosted_reply(key.child.reply()) {
        PageBoundaryStop::ReplyNotOwned
    } else {
        PageBoundaryStop::ReplyMainSlotBusy
    }
}

/// `[receive-page-busy-retry] refusal=`: why a page-busy retry kept its child retained.
fn trace_page_busy_retry_refusal(refusal: PageBoundaryStop) {
    use core::fmt::Write as _;
    let mut record = nt_printf::record::RecordBuffer::<192>::new();
    let _ = writeln!(record, "[receive-page-busy-retry] refusal={refusal:?}");
    sel4_rt::print_record(record.bytes());
}

impl ReceiveOutcome {
    /// Bootstrap/isolated callers cannot own a parked hosted receive continuation.
    pub(crate) fn expect_message(self) -> (u64, u64, u64, u64, u64, u64) {
        match self {
            Self::Message(message) => message,
            Self::OuterBoundary(_) => {
                panic!("receive continuation requires the outer service boundary")
            }
            Self::PageBusy(_) => {
                panic!("page-blocked receive requires the outer service boundary")
            }
            Self::RetainedZwWaitReady(_) =>
                panic!("retained Zw wait requires the outer service boundary"),
            Self::Empty => panic!("only a parked turn's poll can find no message"),
            Self::HeldRootCall => panic!("a held root's Call requires the outer service boundary"),
            Self::AutonomousContained =>
                panic!("autonomous containment requires the outer executor"),
            Self::RetainedFailure(_) => {
                panic!("retained ingress requires the outer service boundary")
            }
        }
    }
}

pub(crate) unsafe fn handles(endpoint: u64) -> bool {
    runtime::endpoint() == Some(endpoint)
}

unsafe fn materialize(message: ReceivedMessage) -> (u64, u64, u64, u64, u64, u64) {
    crate::ipc_message::restore_received(&message);
    let [r0, r1, r2, r3] = message.registers();
    crate::hot_service_latency_census::ingress(message.badge());
    runtime::trace_query_value_call(
        b"ingress", message.badge(), REPLY_MAIN_SLOT.load(Ordering::Relaxed), r0,
        message.info() >> 12,
    );
    (message.badge(), message.info(), r0, r1, r2, r3)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum HostedReplyImport {
    Imported,
    RefusedNoEffect,
    /// A cap reached the pool but exact rollback could not be established.
    Retained,
}

/// Roll back only the exact cap inserted by this import. A failed clear is an owned effect,
/// never evidence that the incoming Call may be retried with another Reply slot.
unsafe fn rollback_hosted_reply_import(
    new_index: usize,
    reply: u64,
    old_main: u64,
) -> HostedReplyImport {
    if REPLY_MAIN_SLOT.load(Ordering::Relaxed) != old_main {
        return HostedReplyImport::Retained;
    }
    let pool = wait_reply_pool_mut();
    let Some(new_identity) = pool.at(new_index) else {
        return HostedReplyImport::Retained;
    };
    if new_identity.cap() != reply {
        return HostedReplyImport::Retained;
    }
    let old_identity = if old_main == 0 {
        None
    } else {
        let Some(identity) = pool.find_cap(old_main) else {
            return HostedReplyImport::Retained;
        };
        Some(identity)
    };
    match pool.clear(new_identity, old_identity) {
        Ok(()) => HostedReplyImport::RefusedNoEffect,
        Err(_) => HostedReplyImport::Retained,
    }
}

/// Install the Reply before the hosted row is marked delivered. The caller retains its full
/// ReceivedMessage and CALLS row on either refusal; only exact rollback proves no pool effect.
unsafe fn install_hosted_reply(reply: u64) -> HostedReplyImport {
    let reply_cptr = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    if wait_reply_pool_find_cap(reply).is_some() {
        return HostedReplyImport::RefusedNoEffect;
    }
    let old_index = if reply_cptr == 0 {
        None
    } else {
        let Some(index) = wait_reply_pool_find_cap(reply_cptr) else {
            return HostedReplyImport::RefusedNoEffect;
        };
        Some(index)
    };
    let _durable = crate::allocator::enter_durable();
    let Some(new_index) = wait_reply_pool_insert_cap(reply, true) else {
        return HostedReplyImport::RefusedNoEffect;
    };
    if REPLY_MAIN_SLOT.load(Ordering::Relaxed) != reply_cptr {
        return rollback_hosted_reply_import(new_index, reply, reply_cptr);
    }
    if let Some(old_index) = old_index {
        let pool = wait_reply_pool_mut();
        let Some(new_identity) = pool.at(new_index) else {
            return HostedReplyImport::Retained;
        };
        if new_identity.cap() != reply {
            return HostedReplyImport::Retained;
        }
        let Some(old_identity) = pool.at(old_index) else {
            return rollback_hosted_reply_import(new_index, reply, reply_cptr);
        };
        if pool.replace_main_after_free_observation(old_identity, new_identity).is_err() {
            return rollback_hosted_reply_import(new_index, reply, reply_cptr);
        }
    }
    REPLY_MAIN_SLOT.store(reply, Ordering::Relaxed);
    HostedReplyImport::Imported
}

/// Root-only. While it excludes, root receive admits no other Call, autonomous work or receive.
static mut HANDOFF_GATE: HandoffAdmissionGate<crate::HostedThreadRole> = HandoffAdmissionGate::new();

/// One serial record per gate transition; `detail` is the resolution or the refusal of proof.
fn trace_handoff(
    stage: &str, refusal: HandoffRefusal, detail: &dyn core::fmt::Debug,
    key: nt_user_host::root_handoff_readmission::HandoffKey<crate::HostedThreadRole>,
) {
    use core::fmt::Write;
    let binding = key.binding();
    let mut record = nt_printf::record::RecordBuffer::<256>::new();
    let _ = writeln!(record,
        "[ingress-handoff] {} refusal={:?} detail={:?} pi/pid/gen/tid/tcb={}/{}/{:?}/{}/{} reply/seq={}/{}",
        stage, refusal, detail, binding.pi, binding.process.pid, binding.process.generation,
        binding.tid, binding.tcb, key.admission().reply(), key.admission().admission_sequence());
    sel4_rt::print_record(record.bytes());
}

/// Exclude unrelated work for a refused hosted handoff, then re-admit it only for the exact
/// receipt CALLS issues after sealing that Call in its own row. Without that proof the gate
/// keeps excluding and the caller stops at its service boundary; the Call and Reply stay owned.
unsafe fn readmit_after_refused_handoff(
    refusal: runtime::HostedHandoffRefused,
    import_entry: Option<crate::root_reply_park::RootSelectorObservation>,
) -> bool {
    let Some((key, reason)) = refusal.selected else {
        use core::fmt::Write;
        let mut record = nt_printf::record::RecordBuffer::<128>::new();
        let _ = writeln!(record,
            "[ingress-handoff] unselected refusal error={:?}; root stays stopped", refusal.error);
        sel4_rt::print_record(record.bytes());
        return false;
    };
    let gate = &mut *core::ptr::addr_of_mut!(HANDOFF_GATE);
    let refused = match gate.refuse(key, reason) {
        Ok(refused) => refused,
        Err(error) => {
            trace_handoff("exclusion-retained", reason, &error, key);
            return false;
        }
    };
    let receipt = match runtime::quarantine_refused_handoff(refused, import_entry) {
        Ok(receipt) => receipt,
        Err((error, _refused)) => {
            // The gate keeps this exclusion; the token proves nothing without the seal.
            trace_handoff("exclusion-retained", reason, &error, key);
            return false;
        }
    };
    match gate.readmit(receipt) {
        Ok(resolution) => {
            trace_handoff("readmitted", reason, &resolution, key);
            // NT fails the refused system service rather than leaving its caller blocked.
            match runtime::fail_quarantined_native_call(key) {
                Ok(true) => trace_handoff("caller-failed", reason, &"STATUS_INSUFFICIENT_RESOURCES", key),
                Ok(false) => trace_handoff("caller-awaits-rundown", reason, &resolution, key),
                Err(error) => trace_handoff("caller-reply-retained", reason, &error, key),
            }
            true
        }
        Err((error, _receipt)) => {
            trace_handoff("exclusion-retained", reason, &error, key);
            false
        }
    }
}

/// This runs only at a root event boundary. Nested pumps enqueue hosted Calls without touching
/// REPLY_MAIN_SLOT, which may still be the Reply of their outer blocked syscall.
pub(crate) unsafe fn receive(reply_cptr: u64) -> ReceiveOutcome {
    receive_waiting(reply_cptr, true, ReceiveScope::Isolated)
}

/// Like `receive`; with `blocking` unset it polls the endpoint once, and an empty endpoint
/// yields `ReceiveOutcome::Empty` (#382).
pub(crate) unsafe fn receive_waiting(
    reply_cptr: u64, blocking: bool, scope: ReceiveScope,
) -> ReceiveOutcome {
    assert_eq!(
        reply_cptr,
        REPLY_MAIN_SLOT.load(Ordering::Relaxed),
        "shared root receive must own the current hosted Reply"
    );
    // An uncertain autonomous chain with no enclosing parent excludes every root import and
    // Receive.
    if crate::spawn_hosts::autonomous_root_chain_fenced() {
        return ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement);
    }
    if !(&*core::ptr::addr_of!(HANDOFF_GATE)).admits_unrelated_work() {
        print_str(b"[ingress-handoff] refused handoff still lacks proof; root stays excluded\n");
        return ReceiveOutcome::RetainedFailure(ReceiveRetention::HandoffExcluded);
    }
    match runtime::take_outer_boundary() {
        Ok(Some(boundary)) => return ReceiveOutcome::OuterBoundary(boundary),
        Ok(None) => {}
        Err(runtime::OuterBoundaryError::PageBusy(blocker)
            | runtime::OuterBoundaryError::Deferred(blocker)) =>
            return ReceiveOutcome::PageBusy(blocker),
        Err(runtime::OuterBoundaryError::Refused(refusal)) => {
            trace_boundary_refusal("[ingress-receive-error] child settlement retained", refusal);
            return ReceiveOutcome::RetainedFailure(ReceiveRetention::Boundary(refusal));
        }
    }
    if reply_cptr != 0 {
        if runtime::owns_hosted_reply(reply_cptr) {
            if runtime::release_hosted_reply(reply_cptr).is_err() {
                // A terminating caller may still own its physical Call even after the
                // semantic dispatch has ended. Keep that Reply unavailable and offer a
                // fresh slot to the next receive; never replay or replace its old Call.
                if !crate::root_reply_park::quarantine_current_hosted_reply() {
                    return ReceiveOutcome::RetainedFailure(
                        ReceiveRetention::ReleaseQuarantineRefused);
                }
            }
        } else {
            if crate::spawn_hosts::query_component_reply_binding(ROOT_THREAD_CAP, reply_cptr)
                != Ok(ReplyBindingObservation::Free)
            {
                return ReceiveOutcome::RetainedFailure(ReceiveRetention::ReplyNotFree);
            }
        }
    }
    loop {
        match runtime::take_outer_boundary() {
            Ok(Some(boundary)) => return ReceiveOutcome::OuterBoundary(boundary),
            Ok(None) => {}
            Err(runtime::OuterBoundaryError::PageBusy(blocker)
                | runtime::OuterBoundaryError::Deferred(blocker)) =>
                return ReceiveOutcome::PageBusy(blocker),
            Err(runtime::OuterBoundaryError::Refused(refusal)) => {
                trace_boundary_refusal(
                    "[ingress-receive-error] child settlement retained", refusal);
                return ReceiveOutcome::RetainedFailure(ReceiveRetention::Boundary(refusal));
            }
        }
        if scope.restores_waiting_parent() {
            match runtime::take_waiting_boundary() {
                Ok(Some(boundary)) => return ReceiveOutcome::OuterBoundary(boundary),
                // Only a refusal can be an error here: a busy page leaves the parent waiting.
                Ok(None) | Err(runtime::OuterBoundaryError::PageBusy(_)
                    | runtime::OuterBoundaryError::Deferred(_)) => {}
                Err(runtime::OuterBoundaryError::Refused(refusal)) => {
                    trace_boundary_refusal(
                        "[ingress-receive-error] waiting parent retained", refusal);
                    return ReceiveOutcome::RetainedFailure(ReceiveRetention::Boundary(refusal));
                }
            }
        }
        if matches!(scope, ReceiveScope::FileEntryZwWait(_) | ReceiveScope::QueuedZwWait(_)
                | ReceiveScope::QueuedFileEntryZwWait { .. }) {
            // A selected Receive child carries independent exact root custody.
            // A refused quarantine does not release it, even if this wait is ready.
            if runtime::receive_child_pending() {
                return ReceiveOutcome::RetainedFailure(ReceiveRetention::UnsettledChild);
            }
            match crate::driver_launch::retained_zw_wait_receive_ready(scope) {
                Ok(true) => return ReceiveOutcome::RetainedZwWaitReady(scope),
                Ok(false) => {}
                Err(()) => return ReceiveOutcome::RetainedFailure(ReceiveRetention::RetainedZwWait),
            }
        }
        let mut import_outcome = HostedReplyImport::RefusedNoEffect;
        let mut import_entry = None;
        let delivered = match runtime::take_hosted_with(|reply, _message| {
            if !runtime::receive_child_delivery_allowed(reply) {
                return runtime::RootReplyImportOutcome::RefusedNoEffect;
            }
            import_entry = Some(crate::root_reply_park::observe_root_selector());
            import_outcome = install_hosted_reply(reply);
            match import_outcome {
                HostedReplyImport::Imported => runtime::RootReplyImportOutcome::Imported,
                HostedReplyImport::RefusedNoEffect =>
                    runtime::RootReplyImportOutcome::RefusedNoEffect,
                HostedReplyImport::Retained => runtime::RootReplyImportOutcome::Retained,
            }
        }) {
            Ok(delivered) => delivered,
            Err(refusal) => {
                if import_outcome == HostedReplyImport::Retained {
                    print_str(b"[ingress-receive-error] Reply pool import retained\n");
                }
                // The hosted ingress row still owns the exact Call and Reply. Only its seal
                // and the gate's exact receipt may re-admit other work; it is never redelivered.
                print_str(b"[ingress-receive-error] hosted handoff retained\n");
                if readmit_after_refused_handoff(refusal, import_entry) {
                    continue;
                }
                return ReceiveOutcome::RetainedFailure(ReceiveRetention::HandoffRefused);
            }
        };
        if import_outcome == HostedReplyImport::Retained {
            return ReceiveOutcome::RetainedFailure(ReceiveRetention::ImportRetained);
        }
        if let Some((_reply, message)) = delivered {
            return ReceiveOutcome::Message(materialize(message));
        }
        // A page-in row owning the delivered child's Reply waits here for notifications only;
        // every hosted or component arrival stays retained in its own row until settlement.
        // Any other pending child can be served only by its own settlement, and nothing here
        // will produce it (for example, its ACK was refused and its Reply quarantined). Stop
        // with a receipt rather than wait behind it or replace it. This stop is temporary
        // until #727's quarantined receive-settlement state can contain the child instead.
        if runtime::receive_child_pending()
            && !crate::native_image_pagein_work::owns_receive_child()
        {
            if let Some(child) = runtime::pending_receive_child() {
                print_str(b"[receive-child-unsettled] pi/tid=");
                print_u64(child.pi as u64);
                print_str(b"/");
                print_u64(child.tid);
                print_str(b" completion=");
                print_str(child.completion);
                print_str(b" slot=");
                print_u64(reply_cptr);
                print_str(b"\n");
            }
            return ReceiveOutcome::RetainedFailure(ReceiveRetention::UnsettledChild);
        }
        // The snapshot journal owns the mounted volume through COMMIT and its terminal ACK.
        // Autonomous Calls stay retained and unadmitted while that ownership is live and while a
        // held Receive parent awaits its child. A parked turn or a held settlement owner does not
        // stop them: it may be waiting for that very thread (#1316).
        let turns = crate::service_sec_image::parked_turn_snapshot();
        let root_held = turns.add_device_exclusive || turns.queued_callback_exclusive
            || crate::service_sec_image::held_settlement_owner().is_some();
        if !runtime::receive_child_pending()
            && !crate::writable_fs::volume_owner::owns_volume()
        {
            if root_held {
                match runtime::service_autonomous() {
                    // What the thread did may let the held owner go on.
                    Ok(AutonomousServiceProgress::Progressed) if scope.runs_selection_pass() =>
                        return ReceiveOutcome::HeldRootCall,
                    Ok(AutonomousServiceProgress::Progressed) => continue,
                    Ok(AutonomousServiceProgress::Idle) => {}
                    Ok(AutonomousServiceProgress::RootRetained) if scope.runs_selection_pass() =>
                        return ReceiveOutcome::AutonomousContained,
                    Ok(AutonomousServiceProgress::RootRetained) => {
                        crate::service_sec_image::rearm_registered_active_delay_timer();
                        continue;
                    }
                    _ => return ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement),
                }
            } else if scope == ReceiveScope::OrdinaryExecutor {
                match runtime::service_autonomous_at_root() {
                    Ok(AutonomousServiceProgress::Progressed) => continue,
                    Ok(AutonomousServiceProgress::Idle) => {}
                    Ok(AutonomousServiceProgress::RootContained
                        | AutonomousServiceProgress::RootRetained) =>
                        return ReceiveOutcome::AutonomousContained,
                    _ => return ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement),
                }
            } else {
                match runtime::service_autonomous() {
                    Ok(AutonomousServiceProgress::Progressed) => continue,
                    Ok(AutonomousServiceProgress::Idle) => {}
                    Ok(AutonomousServiceProgress::RootRetained) if scope.runs_selection_pass() =>
                        return ReceiveOutcome::AutonomousContained,
                    // This caller takes a message, not a turn. The chain's deadline wakes it.
                    Ok(AutonomousServiceProgress::RootRetained) => {
                        crate::service_sec_image::rearm_registered_active_delay_timer();
                        continue;
                    }
                    _ => return ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement),
                }
            }
        }
        runtime::trace_ifeo_root_receive();
        crate::driver_launch::trace_primary_wait_before_root_idle();
        let arrival = match runtime::receive(IngressExecutionOwner::Idle, ROOT_THREAD_CAP, blocking, false) {
            Ok(arrival) => arrival,
            Err(error) => {
                print_str(b"[ingress-receive-error] root kind=");
                let kind: &[u8] = match error {
                    runtime::Error::Receive => b"receive\n",
                    runtime::Error::Retain => b"retain\n",
                    runtime::Error::UnknownPeer => b"unknown-peer\n",
                    runtime::Error::Protocol => b"protocol\n",
                    _ => b"other\n",
                };
                print_str(kind);
                if let Some(running) = runtime::hold_snapshot().running {
                    print_str(b"[ingress-receive-error] running lane/gen/route/kind=");
                    print_u64(running.lane.index as u64);
                    print_str(b"/");
                    print_u64(running.lane.generation);
                    print_str(b"/");
                    print_u64(running.route.map_or(0, |route| route.badge()));
                    print_str(b"/");
                    let source_kind: &[u8] = match running.physical.map(|source| source.kind) {
                        Some(runtime::PhysicalSourceKind::SystemThread { .. }) => b"system-thread\n",
                        Some(runtime::PhysicalSourceKind::DispatchWorker { .. }) => b"dispatch-worker\n",
                        Some(runtime::PhysicalSourceKind::Primary) => b"primary\n",
                        _ => b"other\n",
                    };
                    print_str(source_kind);
                }
                // Receive/classification failed before a new Call was admitted to a handler.
                // The receiver still owns any incomplete physical arrival; the outer loop
                // must stop rather than replace it or make an uncertain effect again.
                return ReceiveOutcome::RetainedFailure(ReceiveRetention::ReceiveError);
            }
        };
        match arrival {
            // An empty poll proved NoCall with a free Reply and carries no badge or label.
            runtime::Arrival::Notification(message)
                if !blocking && message.badge() == 0 && message.info() == 0 =>
                return ReceiveOutcome::Empty,
            runtime::Arrival::Notification(message) => {
                return ReceiveOutcome::Message(materialize(message))
            }
            // The scoped waits test their own readiness above. Any other held owner learns of
            // its Call from a selection pass: one pass for each arrival, so this cannot spin.
            runtime::Arrival::Call { .. } if root_held && scope.runs_selection_pass() =>
                return ReceiveOutcome::HeldRootCall,
            runtime::Arrival::Hosted | runtime::Arrival::Call { .. } => {}
        }
    }
}

/// Gate both ordinary root containment and its later finite retirement retry. A parked
/// parent or another executor must retain its own continuation and cannot use this path.
pub(crate) unsafe fn ordinary_autonomous_retirement_scope() -> bool {
    let parked = crate::service_sec_image::parked_turn_snapshot();
    crate::executor::root_scheduling_witness().is_some()
        && (&*core::ptr::addr_of!(HANDOFF_GATE)).admits_unrelated_work()
        && !crate::service_sec_image::component_execution_is_busy()
        && !runtime::receive_child_pending()
        && runtime::autonomous_root_execution_clear()
        && !crate::spawn_hosts::autonomous_root_chain_fenced()
        && !crate::writable_fs::volume_owner::owns_volume()
        && !parked.add_device_exclusive
        && !parked.queued_callback_exclusive
        && crate::service_sec_image::held_settlement_owner().is_none()
}

pub(crate) unsafe fn reply_receive(
    reply_cptr: u64,
    info: u64,
    r0: u64,
    r1: u64,
    r2: u64,
    r3: u64,
) -> ReceiveOutcome {
    reply_receive_waiting(reply_cptr, info, r0, r1, r2, r3, true, ReceiveScope::Isolated)
}

/// `reply_receive`, then `receive_waiting`.
pub(crate) unsafe fn reply_receive_waiting(
    reply_cptr: u64,
    info: u64,
    r0: u64,
    r1: u64,
    r2: u64,
    r3: u64,
    blocking: bool,
    scope: ReceiveScope,
) -> ReceiveOutcome {
    let delivered = client_reply_on(reply_cptr, info, r0, r1, r2, r3);
    receive_after_reply(reply_cptr, delivered, blocking, scope)
}

/// The observer receives a typed Reply result immediately after the native
/// operation and before receive admission. It cannot authorize a Reply; callers
/// must match any new acknowledgment to their own exact admission key.
pub(crate) unsafe fn reply_receive_observed(
    reply_cptr: u64,
    info: u64,
    r0: u64,
    r1: u64,
    r2: u64,
    r3: u64,
    on_send: impl FnOnce(crate::ClientReplyTimingObservation),
    blocking: bool,
    scope: ReceiveScope,
) -> ReceiveOutcome {
    // One-way acknowledged reply separates outgoing ownership from receive admission. The
    // unified receiver retains arrivals between these operations, including hosted reentry.
    let observation = client_reply_on_observed(reply_cptr, info, r0, r1, r2, r3);
    on_send(observation);
    receive_after_reply(reply_cptr, observation.delivered(), blocking, scope)
}

#[inline(always)]
unsafe fn receive_after_reply(reply_cptr: u64, delivered: bool, blocking: bool, scope: ReceiveScope) -> ReceiveOutcome {
    if !delivered {
        // The retained hosted Call still owns its exact Reply after a refused or
        // indeterminate send. Quarantine that pool slot before accepting another Call;
        // never replay the old send. A non-hosted Reply has no such proved owner.
        if runtime::owns_hosted_reply(reply_cptr)
            && REPLY_MAIN_SLOT.load(Ordering::Relaxed) == reply_cptr
            && crate::root_reply_park::quarantine_current_hosted_reply()
        {
            // A selected Receive child whose ACK was not delivered can never settle: its Reply
            // is out of the slot now, so quarantine its settlement with its parked parent and
            // stop letting it own the loop (#727 7d). A child that refuses stays selected and
            // the receive below stops under its own receipt.
            if let Ok(Some(cause)) = runtime::quarantine_unacknowledged_receive_child(reply_cptr) {
                print_str(b"[receive-child-quarantine] reply=");
                print_u64(reply_cptr);
                print_str(b" cause=");
                print_str(cause.name());
                print_str(b"\n");
            }
            let retry_scope = match scope {
                ReceiveScope::FileEntryZwWait(_) | ReceiveScope::QueuedZwWait(_)
                | ReceiveScope::QueuedFileEntryZwWait { .. } => scope,
                // Still an executor receive, but not one that may contain an autonomous exit.
                ReceiveScope::OrdinaryExecutor | ReceiveScope::HeldExecutor =>
                    ReceiveScope::HeldExecutor,
                ReceiveScope::Isolated => ReceiveScope::Isolated,
            };
            return receive_waiting(0, blocking, retry_scope);
        }
        return ReceiveOutcome::RetainedFailure(ReceiveRetention::UndeliveredReply);
    }
    receive_waiting(REPLY_MAIN_SLOT.load(Ordering::Relaxed), blocking, scope)
}
