//! Private production route for due CALLS timers on the slot-2 timer worker.
//!
//! The worker never parks. Each due CALLS row enters one private Call that names its published
//! ticket. Root retains the row's hosted Reply and table job through that Call, the checked
//! terminal and the next-receive proof, and only then sends the hosted Reply, at most once.

use super::*;
use super::private_transport;
use super::timer_worker::{clear_ticket_after_checked_due, clear_ticket_no_effect, publish_ticket};
use nt_component_suspension::{
    ExecutorFaultBinding, ExecutorResume, ExecutorRun, ExecutorState,
    ExecutorYield, HostedIngressClaim, IngressReplyObservation,
    LiveHostedReplySettlementObservation, LiveJobId, LiveJobNoEffect, LiveJobSettlement,
    LiveNormalTerminal, RootReplySlotState, RootReplySlotTable, ReplyBindingObservation,
};
use nt_user_host::deferred_timer_call::TimerCallId;
use nt_user_host::timer_worker_protocol::{
    PublishedTimerTicket, TIMER_DONE_REPLY_INFO, TIMER_DUE_REQUEST_INFO,
};
use crate::spawn_hosts::shared_ingress::owner::runtime::{
    bind_timer_due, deferred_timer_ticket, finish_acknowledged_deferred_timer_reply,
    finish_deferred_timer, reoffer_timer_due_no_effect, reply_deferred_timer, Error as CallsError,
};
use core::sync::atomic::Ordering;

type TimerId = TimerCallId<HostedThreadRole>;

/// Receipts are bounded per probe; a FAIL line is always printed once per retained owner.
const TIMER_ROUTE_RECEIPT_LIMIT: u64 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TimerRoutePhase {
    /// The table proved the job never entered; its receipt waits for the CALLS reoffer.
    NoEffectPending,
    /// The private Call entered. Without a checked terminal there is no Reply and no replay.
    Entered,
    /// Terminal and next receive are checked; the hosted Reply is sent at most once.
    Accepted,
    /// The table refused a pre-Call rollback. The run is retained; nothing is retried.
    Retained,
}

/// Root's owner for one due timer job. Each field is retained through refusal so a later turn
/// can finish only the exact step that was refused.
pub(super) struct TimerCallOwner {
    phase: TimerRoutePhase,
    id: TimerId,
    job: Option<LiveJobId>,
    /// Published to the worker; cleared only by a no-effect proof or the checked next receive.
    ticket: Option<PublishedTimerTicket>,
    no_effect: Option<LiveJobNoEffect>,
    run: Option<ExecutorRun>,
    refused_terminal: Option<LiveNormalTerminal>,
    refused_settlement: Option<LiveHostedReplySettlementObservation>,
    settlement: Option<LiveJobSettlement>,
    reply_attempted: bool,
    /// The status the delay returns with, once its Reply is attempted.
    status: u32,
    hosted_reply_acknowledged: bool,
    // The supervisor Reply identity named by the fault binding lives in this table.
    _fault_replies: RootReplySlotTable,
}

fn trace_timer_fail(reason: &[u8], id: TimerId) {
    crate::print_str(b"[delay-route] FAIL ");
    crate::print_str(reason);
    crate::print_str(b" pi=");
    crate::print_u64(id.caller().pi as u64);
    crate::print_str(b" tid=");
    crate::print_u64(id.caller().tid);
    crate::print_str(b"\n");
}

impl NativeWorkerProbe {
    /// Enter one due CALLS timer on the exact slot-2 worker. Returns whether a table run was
    /// borrowed. A preflight refusal leaves the row Parked; a refusal before the private Call
    /// restores it to Waiting through the table's no-effect receipt.
    pub(crate) unsafe fn drive_due_timer_call(
        &mut self,
        nt_handler: &mut ExecNtHandler,
        id: TimerId,
    ) -> bool {
        if self.timer_call.is_some() || self.root.is_none() {
            return false;
        }
        let caller = id.caller();
        let Some(runtime) = nt_handler.thread_runtime.executable_by_tid(caller.tid)
            .filter(|runtime| runtime.binding() == caller
                && runtime.mechanism.sched_context == id.placement().sched_context)
        else { return false; };
        let worker = &self.timer;
        let Some(executor) = worker.executor else { return false; };
        if self.table.state(executor) != Ok(ExecutorState::Idle) {
            return false;
        }
        let (Some(identity), Some(anchor), Some(tcb), Some(endpoint), Some(reply),
            Some(private_reply), Some(endpoint_claim), Some(entry_args)) = (
                worker.identity, worker.anchor, worker.tcb.as_ref(), worker.endpoint.as_ref(),
                worker.reply.as_ref(), worker.private_reply, worker.ingress_claim.as_ref(),
                worker.entry_args.as_ref(),
        ) else { return false; };
        let (tcb, endpoint, reply) = (tcb.value(), endpoint.value(), reply.value());
        let Some(supervisor_cap) = self.timer_supervisor.as_ref()
            .and_then(|supervisor| supervisor.fault_reply())
        else { return false; };
        let Ok(mut fault_replies) = RootReplySlotTable::new(1) else { return false; };
        let Ok(supervisor_reply) = fault_replies.insert_used(supervisor_cap) else { return false; };
        let hosted_reply = id.reply();
        if unsafe { wait_reply_pool_ref().state(hosted_reply) } != Ok(RootReplySlotState::Used)
            || crate::spawn_hosts::query_component_reply_binding(caller.tcb, hosted_reply.cap())
                != Ok(ReplyBindingObservation::BoundToTarget)
            || unsafe { sel4_rt::reply_binding::query_exact_offer(tcb, reply, endpoint) } != Ok(true)
        { return false; }
        let Ok(claim) = self.locals.physical_claim_for(anchor, identity, executor) else {
            return false;
        };
        let Some(binding) = (unsafe { ExecutorFaultBinding::from_native(
            executor, &claim, private_reply, supervisor_reply,
        ) }) else { return false; };
        let Some(ingress) = (unsafe { HostedIngressClaim::after_checked_native_ingress(
            runtime.pi, runtime.process, runtime.tid, runtime.badge, runtime.tcb,
            runtime.mechanism.sched_context, hosted_reply,
        ) }) else { return false; };

        let Ok(owner) = try_box(TimerCallOwner {
            phase: TimerRoutePhase::NoEffectPending, id, job: None, ticket: None,
            no_effect: None, run: None, refused_terminal: None, refused_settlement: None,
            settlement: None, reply_attempted: false, status: 0, hosted_reply_acknowledged: false,
            _fault_replies: fault_replies,
        }, b"timer-call-owner") else { return false; };

        // Never plain Unrouted: an idle processor worker must not take a timer job.
        let token = self.root.take().expect("checked root token");
        let run = match self.table.resume(token, ExecutorResume::UnroutedTo(executor)) {
            Ok(run) => run,
            Err((_, token)) => {
                self.root = Some(token);
                return false;
            }
        };
        self.timer_call = Some(owner);
        if self.table.bind_fault(&run, binding).is_err() {
            match self.table.accept_yield(run, ExecutorYield::Idle) {
                Ok(token) => {
                    self.root = Some(token);
                    self.timer_call = None;
                }
                Err((_, run)) => self.retain_run(run, b"fault-bind-unwind"),
            }
            return true;
        }
        let job = match unsafe { self.table.bind_live_job(
            &run, wait_reply_pool_ref(), hosted_reply, endpoint_claim, ingress,
        ) } {
            Ok(job) => job,
            Err(_) => {
                let rebound = unsafe { ExecutorFaultBinding::from_native(
                    executor, &claim, private_reply, supervisor_reply,
                ) };
                match rebound {
                    Some(binding) => match unsafe {
                        self.table.abort_fault_binding_before_native(run, binding)
                    } {
                        Ok(token) => {
                            self.root = Some(token);
                            self.timer_call = None;
                        }
                        Err((_, run, _)) => self.retain_run(run, b"job-bind-unwind"),
                    },
                    None => self.retain_run(run, b"job-bind-rebind"),
                }
                return true;
            }
        };
        let owner = self.timer_call.as_mut().expect("owner");
        owner.job = Some(job);
        owner.run = Some(run);

        // The table job is bound first, so a CALLS refusal here has a no-effect receipt.
        let claimed = match unsafe { bind_timer_due(id, job, crate::nt_time_snapshot()) } {
            Ok(()) => true,
            // No claim entered; the CALLS row is still Parked and Waiting.
            Err(CallsError::Admission) => false,
            Err(_) => true,
        };
        if !claimed {
            unsafe { self.abort_timer_before_call(false) };
            return true;
        }
        let Some(ticket) = (unsafe { deferred_timer_ticket(id, job) }) else {
            unsafe { self.abort_timer_before_call(true) };
            return true;
        };
        if !publish_ticket(entry_args, ticket) {
            unsafe { self.abort_timer_before_call(true) };
            return true;
        }
        self.timer_call.as_mut().expect("owner").ticket = Some(ticket);
        let run = self.timer_call.as_ref().and_then(|owner| owner.run.as_ref()).expect("run");
        if self.table.mark_live_job_call_entered(run, job, unsafe { wait_reply_pool_ref() },
            hosted_reply, endpoint_claim).is_err()
        {
            unsafe { self.abort_timer_before_call(true) };
            return true;
        }
        self.timer_call.as_mut().expect("owner").phase = TimerRoutePhase::Entered;

        let returned = private_transport::call(endpoint, reply, TIMER_DUE_REQUEST_INFO, job.nonce());
        let (_exact, terminal) = unsafe { private_transport::checked_normal_terminal(
            executor, job, endpoint_claim, private_reply, tcb, reply, endpoint,
            returned, TIMER_DONE_REPLY_INFO,
        ) };
        let Some(terminal) = terminal else {
            trace_timer_fail(b"terminal-unavailable", id);
            return true;
        };
        let run = self.timer_call.as_mut().expect("owner").run.take().expect("run");
        match self.table.accept_live_terminal(run, terminal) {
            Ok((token, _status)) => self.root = Some(token),
            Err((_, run, terminal)) => {
                let owner = self.timer_call.as_mut().expect("owner");
                owner.run = Some(run);
                owner.refused_terminal = Some(terminal);
                trace_timer_fail(b"terminal-refused", id);
                return true;
            }
        }
        // The accepted terminal carries the checked next-receive proof for this worker.
        if !unsafe { clear_ticket_after_checked_due(entry_args, ticket) } {
            trace_timer_fail(b"ticket-clear", id);
            return true;
        }
        let owner = self.timer_call.as_mut().expect("owner");
        owner.ticket = None;
        owner.phase = TimerRoutePhase::Accepted;
        unsafe { self.send_and_settle_timer_reply(nt_handler) };
        true
    }

    /// Retry only what a refusal left: the CALLS reoffer of a held no-effect receipt, or the
    /// hosted Reply acknowledgement and settlement. Never re-enters the worker or resends.
    pub(crate) unsafe fn reconcile_active_timer_call(&mut self, nt_handler: &mut ExecNtHandler) {
        match self.timer_call.as_ref().map(|owner| owner.phase) {
            Some(TimerRoutePhase::NoEffectPending) => unsafe { self.reoffer_held_no_effect() },
            Some(TimerRoutePhase::Accepted) => unsafe { self.send_and_settle_timer_reply(nt_handler) },
            Some(TimerRoutePhase::Entered | TimerRoutePhase::Retained) | None => {}
        }
    }

    /// The table refused a rollback. Keep its run, and with it root's token, in the owner.
    fn retain_run(&mut self, run: ExecutorRun, reason: &[u8]) {
        let Some(owner) = self.timer_call.as_mut() else { return; };
        trace_timer_fail(reason, owner.id);
        owner.run = Some(run);
        owner.phase = TimerRoutePhase::Retained;
    }

    /// Undo a bound job before the private Call. `claimed` is whether CALLS entered a claim
    /// that now needs the table's no-effect receipt to return to Waiting.
    unsafe fn abort_timer_before_call(&mut self, claimed: bool) {
        let Some(owner) = self.timer_call.as_mut() else { return; };
        let id = owner.id;
        let Some(job) = owner.job else { return; };
        let Some(run) = owner.run.take() else { return; };
        let Some(endpoint_claim) = self.timer.ingress_claim.as_ref() else {
            owner.run = Some(run);
            owner.phase = TimerRoutePhase::Retained;
            trace_timer_fail(b"abort-endpoint-missing", id);
            return;
        };
        let receipt = match unsafe { self.table.abort_live_job_before_native(
            run, job, wait_reply_pool_ref(), id.reply(), endpoint_claim,
        ) } {
            Ok((token, receipt)) => {
                self.root = Some(token);
                receipt
            }
            Err((_, run)) => {
                let owner = self.timer_call.as_mut().expect("owner");
                owner.run = Some(run);
                owner.phase = TimerRoutePhase::Retained;
                trace_timer_fail(b"abort-refused", id);
                return;
            }
        };
        let owner = self.timer_call.as_mut().expect("owner");
        if let Some(ticket) = owner.ticket {
            let cleared = self.timer.entry_args.as_ref()
                .is_some_and(|args| unsafe { clear_ticket_no_effect(args, ticket) });
            if !cleared {
                owner.no_effect = Some(receipt);
                owner.phase = TimerRoutePhase::Retained;
                trace_timer_fail(b"ticket-no-effect", id);
                return;
            }
            owner.ticket = None;
        }
        if !claimed {
            // CALLS never entered a claim; the receipt has nothing left to restore.
            let _ = receipt;
            self.timer_call = None;
            return;
        }
        owner.no_effect = Some(receipt);
        owner.phase = TimerRoutePhase::NoEffectPending;
        unsafe { self.reoffer_held_no_effect() };
    }

    /// Return the row to Waiting from Claimed or unreplied Due. A refusal keeps the receipt.
    unsafe fn reoffer_held_no_effect(&mut self) {
        let Some(owner) = self.timer_call.as_mut() else { return; };
        let Some(receipt) = owner.no_effect.take() else { return; };
        match unsafe { reoffer_timer_due_no_effect(owner.id, receipt) } {
            Ok(()) => self.timer_call = None,
            Err((_, receipt)) => owner.no_effect = Some(receipt),
        }
    }

    /// Send the delay's result once, then settle. Later turns only observe and settle.
    unsafe fn send_and_settle_timer_reply(&mut self, nt_handler: &mut ExecNtHandler) {
        let Some(executor) = self.timer.executor else { return; };
        let Some(owner) = self.timer_call.as_mut() else { return; };
        if owner.phase != TimerRoutePhase::Accepted { return; }
        let (id, Some(job)) = (owner.id, owner.job) else { return; };
        if !owner.reply_attempted {
            owner.reply_attempted = true;
            let result = unsafe { crate::delay_apc::complete(nt_handler, id.caller()) };
            owner.status = result.status();
            owner.hosted_reply_acknowledged =
                unsafe { reply_deferred_timer(id, job, result) }.is_ok();
        }
        if !owner.hosted_reply_acknowledged {
            if !matches!(unsafe { finish_acknowledged_deferred_timer_reply(id, job) }, Ok(true)) {
                return;
            }
            owner.hosted_reply_acknowledged = true;
        }
        if owner.settlement.is_none() {
            let observation = match owner.refused_settlement.take() {
                Some(observation) => observation,
                None => {
                    let Some(observation) = (unsafe {
                        LiveHostedReplySettlementObservation::after_checked_native_completion(
                            wait_reply_pool_ref(), id.reply(), IngressReplyObservation::Acknowledged)
                    }) else { return; };
                    observation
                }
            };
            let Some(root) = self.root.as_ref() else {
                owner.refused_settlement = Some(observation);
                return;
            };
            match self.table.observe_live_hosted_reply_settlement(root, executor, job, observation) {
                Ok(settlement) => owner.settlement = Some(settlement),
                Err((_, observation)) => {
                    owner.refused_settlement = Some(observation);
                    return;
                }
            }
        }
        let status = owner.status;
        let settlement = owner.settlement.take().expect("checked settlement");
        let waiter = match unsafe { finish_deferred_timer(id, settlement) } {
            Ok(waiter) => waiter,
            Err((_, settlement)) => {
                owner.settlement = Some(settlement);
                return;
            }
        };
        let caller = id.caller();
        crate::thread_wait_state_clear_badge_ready(nt_handler, caller.badge);
        crate::DELAY_WOKEN_COUNT.fetch_add(1, Ordering::Relaxed);
        let now = crate::nt_time_snapshot();
        let latency = crate::delay_route_census::observe_settled(
            waiter.deadline.monotonic_target(now).unwrap_or(now.monotonic_100ns),
            now.monotonic_100ns,
        );
        crate::trace_subsystem_delay_settlement(waiter, id.admission_sequence(), now.monotonic_100ns);
        // A termination that refused on this row retries once maintenance sees it settled.
        self.timer_settled = Some(caller);
        if self.timer_route_receipts < TIMER_ROUTE_RECEIPT_LIMIT {
            self.timer_route_receipts += 1;
            crate::print_str(b"[delay-route] pi=");
            crate::print_u64(caller.pi as u64);
            crate::print_str(b" pid=");
            crate::print_u64(caller.process.pid as u64);
            crate::print_str(b" tid=");
            crate::print_u64(caller.tid);
            crate::print_str(b" badge=");
            crate::print_u64(caller.badge);
            crate::print_str(b" seq=");
            crate::print_u64(id.admission_sequence());
            crate::print_str(b" status=");
            crate::print_hex(status);
            crate::print_str(b" latency_100ns=");
            crate::print_u64(latency);
            crate::print_str(b"\n");
        }
        self.timer_call = None;
    }
}
