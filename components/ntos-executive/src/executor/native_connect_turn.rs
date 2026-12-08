//! The recorded CONNECT pump step as a root turn on a driver-turn pool member (#382 step 2c).
//!
//! Root lends the member the step. When the pump reaches its provider's physical receive, the
//! member parks: it posts the receive in its turn cell and answers root's Call with `PARKED`.
//! Root accepts the park, then performs that exact receive itself: only root's TCB has the
//! executive's bound notification, and root sees each arrival first. An executive event is
//! handled on root under its witness, as the pump handled it on root before, and only its
//! remainder reaches the pump; a pump-owned arrival is delivered whole. Root then resumes the
//! member on the same wait. This is a stack and control step, not concurrency yet: root drives
//! one turn from its request to its terminal and runs nothing else meanwhile.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

use nt_component_suspension::{
    arrival_owner, executive_remainder, ArrivalOwner, ExactPassiveReceiveProof, ExecutiveEventSeen,
    ExecutorFaultBinding, ExecutorResume, ExecutorRun, ExecutorWait, ExecutorYield,
    IngressExecutionOwner,
    NoBatchDrive, ParkedArrivalKind, ReceivedMessage, RootReplySlotTable, RootTurn, RunToken, TurnJobId,
    TurnMailbox, TurnNesting, TurnParked, TurnTerminal,
};
use nt_component_suspension::peer_registry::PeerRoute;

use crate::driver_launch::{PortConnectPumpProgress, PortConnectPumpSelector};
use crate::executor::local;
use crate::spawn_hosts::shared_ingress::owner::runtime;

use super::{private_transport, NativeWorkerProbe, ProbeFailure, WorkerEntryArgs};

/// Root's CONNECT step request, the member's park, root's resume and the member's terminal.
pub(super) const CONNECT_REQUEST_INFO: u64 = (0x384 << 12) | 5;
const CONNECT_PARKED_INFO: u64 = 6;
const CONNECT_RESUME_INFO: u64 = (0x384 << 12) | 7;
pub(super) const CONNECT_DONE_INFO: u64 = 8;

/// The receive a parked pump asks root to perform: exactly the arguments it would have
/// passed to the shared ingress itself, and the route it waits on.
pub(crate) struct ParkedReceive {
    pub(crate) route: PeerRoute,
    pub(crate) execution: IngressExecutionOwner,
    pub(crate) probe_tcb: u64,
    pub(crate) blocking: bool,
    pub(crate) trace_enclosed: bool,
}

/// What root resumes a parked pump with.
pub(crate) enum ParkedReceiveOutcome {
    /// A pump-owned arrival, or the receive's failure, delivered whole.
    Pump(Result<runtime::Arrival, runtime::Error>),
    /// A root-owned executive event root has already handled. The pump keeps its own
    /// bookkeeping for the message and acts only on the remainder.
    Executive { message: ReceivedMessage, seen: Option<ExecutiveEventSeen> },
}

/// One member's turn cell. Root writes it only while the member is blocked in its receive,
/// and the member only while root is blocked in its Call: the private Call and its Reply are
/// the only handoff, each side's write precedes the IPC that wakes the other, and the kernel
/// IPC orders it. Every access names the turn's nonce, so a stale step cannot take another
/// turn's value.
pub(super) struct ConnectTurnCell {
    nonce: AtomicU64,
    selector: UnsafeCell<Option<PortConnectPumpSelector>>,
    progress: UnsafeCell<Option<PortConnectPumpProgress>>,
    receives: UnsafeCell<TurnMailbox<ParkedReceive, ParkedReceiveOutcome>>,
}

// SAFETY: see the type: strict handoff through the member's private Call means no two
// executors ever access a cell at once.
unsafe impl Sync for ConnectTurnCell {}

impl ConnectTurnCell {
    pub(super) const fn new() -> Self {
        Self {
            nonce: AtomicU64::new(0),
            selector: UnsafeCell::new(None),
            progress: UnsafeCell::new(None),
            receives: UnsafeCell::new(TurnMailbox::new()),
        }
    }

    /// Root, before its request Call: the step this turn runs. Refused while another turn's
    /// selector or result is still held.
    unsafe fn post_selector(&self, nonce: u64, selector: PortConnectPumpSelector) -> bool {
        let (held, done) = unsafe { (&mut *self.selector.get(), &*self.progress.get()) };
        if held.is_some() || done.is_some() {
            return false;
        }
        *held = Some(selector);
        self.nonce.store(nonce, Ordering::Relaxed);
        true
    }

    /// The member, on the request: the selector of exactly this turn.
    unsafe fn take_selector(&self, nonce: u64) -> Option<PortConnectPumpSelector> {
        if self.nonce.load(Ordering::Relaxed) != nonce {
            return None;
        }
        unsafe { (*self.selector.get()).take() }
    }

    /// The member, before its terminal Reply: the step's result.
    unsafe fn post_progress(&self, nonce: u64, progress: PortConnectPumpProgress) -> bool {
        let done = unsafe { &mut *self.progress.get() };
        if self.nonce.load(Ordering::Relaxed) != nonce || done.is_some() {
            return false;
        }
        *done = Some(progress);
        true
    }

    /// Root, after the exact terminal: the step's result.
    unsafe fn take_progress(&self, nonce: u64) -> Option<PortConnectPumpProgress> {
        if self.nonce.load(Ordering::Relaxed) != nonce {
            return None;
        }
        unsafe { (*self.progress.get()).take() }
    }

    unsafe fn receives(&self) -> &mut TurnMailbox<ParkedReceive, ParkedReceiveOutcome> {
        unsafe { &mut *self.receives.get() }
    }

    /// Root, after the exact park: the receive it performs for the member.
    unsafe fn take_receive(&self, nonce: u64) -> Option<ParkedReceive> {
        unsafe { self.receives() }.take_request(nonce).ok()
    }

    /// Root, before its resume Call: what the member's receive returns. A refusal hands the
    /// outcome back: it holds an arrival root has already consumed.
    unsafe fn post_outcome(
        &self,
        nonce: u64,
        outcome: ParkedReceiveOutcome,
    ) -> Result<(), ParkedReceiveOutcome> {
        unsafe { self.receives() }.post_response(nonce, outcome).map_err(|(_, outcome)| outcome)
    }
}

/// A member parked on a CONNECT turn that root could not resume (#382 S3c). The member keeps
/// its pump and private Reply on its wait, and nothing resumes or replays it. The arrival root
/// consumed for it is never dropped: it stays here when its post was refused, and in the
/// member's cell once posted. The record only owns: no path reads it back to resume the member.
#[allow(dead_code)]
pub(crate) struct QuarantinedConnectMember {
    pub(super) slot: usize,
    pub(super) job: TurnJobId,
    pub(super) wait: ExecutorWait,
    pub(super) unposted: Option<ParkedReceiveOutcome>,
}

/// The member: run exactly the recorded pump step with this turn's park point published, and
/// post its result. Any other request shape is a protocol violation.
pub(super) unsafe fn run_member_connect_turn(args: &WorkerEntryArgs, nonce: u64) {
    let cell = &args.connect_turn;
    let Some(selector) = (unsafe { cell.take_selector(nonce) }) else {
        unsafe { core::arch::asm!("ud2", options(noreturn)) }
    };
    local().turn_park.store(args as *const WorkerEntryArgs as *mut (), Ordering::Release);
    let progress = unsafe { crate::driver_launch::redrive_recorded_connect_pump(selector) };
    local().turn_park.store(core::ptr::null_mut(), Ordering::Release);
    if !unsafe { cell.post_progress(nonce, progress) } {
        unsafe { core::arch::asm!("ud2", options(noreturn)) }
    }
}

/// The pump's physical receive point. On a member running a root turn, park: post the
/// receive, answer root's Call, and return what root resumes with. On root, hand the request
/// back for root's own native receive.
///
/// # Safety
/// Called only from the pump's receive, with no borrow of the shared ingress held.
pub(crate) unsafe fn park_receive(
    request: ParkedReceive,
) -> Result<ParkedReceiveOutcome, ParkedReceive> {
    let args = local().turn_park.load(Ordering::Acquire) as *const WorkerEntryArgs;
    if args.is_null() {
        return Err(request);
    }
    // SAFETY: the worker loop published its own retained entry arguments for this turn.
    let args = unsafe { &*args };
    if !matches!(request.execution, IngressExecutionOwner::Dispatch(_)) {
        // A park waits on one exact dispatch. Nothing else can be routed back to it.
        crate::print_str(b"[executor-turn] park-without-dispatch\n");
        return Ok(ParkedReceiveOutcome::Pump(Err(runtime::Error::Receive)));
    }
    let cell = &args.connect_turn;
    let nonce = cell.nonce.load(Ordering::Relaxed);
    if unsafe { cell.receives() }.post_request(nonce, request).is_err() {
        unsafe { core::arch::asm!("ud2", options(noreturn)) }
    }
    let (info, next, _) = private_transport::reply_receive_turn(
        args.endpoint, args.reply, CONNECT_PARKED_INFO, 0, nonce,
    );
    if info != CONNECT_RESUME_INFO || next != nonce {
        unsafe { core::arch::asm!("ud2", options(noreturn)) }
    }
    match unsafe { cell.receives() }.take_response(nonce) {
        Ok(outcome) => Ok(outcome),
        Err(_) => unsafe { core::arch::asm!("ud2", options(noreturn)) },
    }
}

/// Root performs a parked pump's receive and classifies the arrival by its single owner.
unsafe fn receive_for_parked(request: &ParkedReceive) -> ParkedReceiveOutcome {
    let arrival = unsafe {
        runtime::receive(request.execution, request.probe_tcb,
            request.blocking, request.trace_enclosed)
    };
    let kind = match &arrival {
        Err(_) => return ParkedReceiveOutcome::Pump(arrival),
        Ok(runtime::Arrival::Hosted) => ParkedArrivalKind::HostedCompletion,
        Ok(runtime::Arrival::Call { .. }) => ParkedArrivalKind::Call,
        Ok(runtime::Arrival::Notification(message)) =>
            ParkedArrivalKind::of_notification(message.badge(), message.info()),
    };
    match arrival_owner(kind) {
        ArrivalOwner::PumpOwned => ParkedReceiveOutcome::Pump(arrival),
        ArrivalOwner::RootOwned => {
            let Ok(runtime::Arrival::Notification(message)) = arrival else {
                // Only a notification is ever root-owned.
                crate::print_str(b"[executor-turn] classification-mismatch kind=arrival\n");
                return ParkedReceiveOutcome::Pump(Err(runtime::Error::Receive));
            };
            crate::census_tick_static(crate::monotonic_time_100ns());
            let handled = unsafe {
                crate::spawn_hosts::pump_handle_executive_event_badge(message.badge())
            };
            let seen = executive_remainder(kind);
            let expected = seen.map_or((false, false, false),
                |seen| (seen.timer || seen.irq, seen.timer, seen.irq));
            if handled != expected {
                crate::print_str(b"[executor-turn] classification-mismatch badge=");
                crate::print_hex_u64(message.badge());
                crate::print_str(b"\n");
                return ParkedReceiveOutcome::Pump(Err(runtime::Error::Receive));
            }
            ParkedReceiveOutcome::Executive { message, seen }
        }
    }
}

const CONNECT_RECEIPT_LIMIT: u64 = 64;

/// The exact identities of one member, read once per turn.
struct Member {
    index: usize,
    tcb: u64,
    endpoint: u64,
    reply: u64,
    private_reply: nt_component_suspension::RootReplyIdentity,
    supervisor_reply: nt_component_suspension::RootReplyIdentity,
    anchor: super::ExecutorLocalAnchor,
    identity: super::TcbIdentity,
}

impl NativeWorkerProbe {
    /// Run one recorded CONNECT pump step as a root turn on an admitted pool member, serving
    /// each of its parks until its exact terminal. A refusal before the request leaves the
    /// step unrun; any later inexact or uncertain answer keeps the run with the member, never
    /// yielded or retried.
    ///
    /// # Safety
    /// Root is the sole accessor of this published owner and holds the run token.
    pub(crate) unsafe fn run_connect_pump_turn(
        &mut self,
        selector: PortConnectPumpSelector,
    ) -> Result<PortConnectPumpProgress, ProbeFailure> {
        let _root = crate::service_sec_image::require_root(b"connect-pump-turn");
        let token = self.take_connect_root_token()?;
        let run = match self.driver_turn_pool.admit(&mut self.table, token, TurnNesting::TopLevel) {
            Ok(run) => run,
            Err((_, token)) => {
                self.root = Some(token);
                return Err(ProbeFailure::at(b"connect-admit", 0));
            }
        };
        // Until the private Call is entered the step has not run: each refusal unwinds the
        // run exactly and the run token returns to root (#382 S3c).
        let member = match self.connect_member(&run) {
            Ok(member) => member,
            Err(failure) => return self.unwind_connect_run(run, failure),
        };
        let at = |stage| ProbeFailure::at(stage, member.index as u64);
        let binding = match self.connect_fault_binding(&run, &member) {
            Ok(binding) => binding,
            Err(failure) => return self.unwind_connect_run(run, failure),
        };
        if self.table.bind_fault(&run, binding).is_err() {
            return self.unwind_connect_run(run, at(b"connect-bind-fault"));
        }
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.unwind_connect_fault(run, &member, at(b"connect-endpoint-claim"));
        };
        let job = match self.table.bind_turn_job(&run, endpoint_claim, RootTurn::ConnectPump) {
            Ok(job) => job,
            Err(_) => return self.unwind_connect_fault(run, &member, at(b"connect-bind-turn")),
        };
        let cell = match self.connect_cell(member.index) {
            Ok(cell) => cell,
            Err(failure) => return self.unwind_connect_job(run, &member, job, None, failure),
        };
        if !unsafe { (*cell).post_selector(job.nonce(), selector) } {
            return self.unwind_connect_job(run, &member, job, None, at(b"connect-selector"));
        }
        if self.table.mark_turn_call_entered(&run, job, endpoint_claim).is_err() {
            return self.unwind_connect_job(
                run, &member, job, Some(cell), at(b"connect-call-entry"));
        }
        let mut returned = private_transport::call_turn(
            member.endpoint, member.reply, CONNECT_REQUEST_INFO, job.nonce(), [0, 0],
        );
        let mut run = run;
        loop {
            let (info, result, echoed) = returned;
            if info == CONNECT_PARKED_INFO {
                (run, returned) = unsafe {
                    self.settle_connect_park(run, &member, job, (info, result, echoed))?
                };
                continue;
            }
            return unsafe { self.settle_connect_terminal(run, &member, job, (info, result, echoed)) };
        }
    }

    /// The member of an admitted run, with its supervisor binding for this turn.
    fn connect_member(&mut self, run: &ExecutorRun) -> Result<Member, ProbeFailure> {
        let executor = run.executor();
        let index = self.driver_turns.iter()
            .position(|worker| worker.executor == Some(executor))
            .ok_or(ProbeFailure::at(b"connect-member", 0))?;
        let at = |stage| ProbeFailure::at(stage, index as u64);
        let worker = &self.driver_turns[index];
        let identity = worker.identity.ok_or(at(b"connect-identity"))?;
        let anchor = worker.anchor.ok_or(at(b"connect-anchor"))?;
        let tcb = worker.tcb.as_ref().ok_or(at(b"connect-tcb"))?.value();
        let endpoint = worker.endpoint.as_ref().ok_or(at(b"connect-endpoint"))?.value();
        let reply = worker.reply.as_ref().ok_or(at(b"connect-reply"))?.value();
        let private_reply = worker.private_reply.ok_or(at(b"connect-private-reply"))?;
        let supervisor_cap = worker.supervisor.as_ref()
            .and_then(|supervisor| supervisor.fault_reply())
            .ok_or(at(b"connect-supervisor"))?;
        // As for the census: the binding names the supervisor's Reply in a table the member's
        // owner retains for as long as the binding can be reported.
        let mut fault_replies =
            RootReplySlotTable::new(1).map_err(|_| at(b"connect-fault-table"))?;
        let supervisor_reply = fault_replies.insert_used(supervisor_cap)
            .map_err(|_| at(b"connect-supervisor-reply"))?;
        self.driver_turns[index].turn_fault_replies = Some(fault_replies);
        Ok(Member { index, tcb, endpoint, reply, private_reply, supervisor_reply, anchor, identity })
    }

    /// A fresh supervisor binding for each Call of the turn: a park ends the previous one.
    fn connect_fault_binding(
        &self,
        run: &ExecutorRun,
        member: &Member,
    ) -> Result<ExecutorFaultBinding, ProbeFailure> {
        let at = |stage| ProbeFailure::at(stage, member.index as u64);
        let executor = run.executor();
        let claim = self.locals.physical_claim_for(member.anchor, member.identity, executor)
            .map_err(|_| at(b"connect-physical-claim"))?;
        unsafe {
            ExecutorFaultBinding::from_native(
                executor, &claim, member.private_reply, member.supervisor_reply,
            )
        }
        .ok_or(at(b"connect-fault-binding"))
    }

    fn connect_cell(&self, index: usize) -> Result<*const ConnectTurnCell, ProbeFailure> {
        self.driver_turns[index].entry_args.as_deref()
            .map(|args| &args.connect_turn as *const ConnectTurnCell)
            .ok_or(ProbeFailure::at(b"connect-cell", index as u64))
    }

    /// Accept one exact park, perform its receive on root, and resume the member on the same
    /// wait with the classified outcome. Returns the resumed run and the member's next answer.
    unsafe fn settle_connect_park(
        &mut self,
        run: ExecutorRun,
        member: &Member,
        job: TurnJobId,
        (info, result, echoed): (u64, u64, u64),
    ) -> Result<(ExecutorRun, (u64, u64, u64)), ProbeFailure> {
        let at = |stage| ProbeFailure::at(stage, member.index as u64);
        let exact = private_transport::checked_reoffer(
            info, result, echoed, CONNECT_PARKED_INFO, job.nonce(),
            member.tcb, member.reply, member.endpoint,
        );
        if !exact {
            return self.retain_connect_run(run, at(b"connect-park-uncertain"));
        }
        let cell = match self.connect_cell(member.index) {
            Ok(cell) => cell,
            Err(failure) => return self.retain_connect_run(run, failure),
        };
        let request = match unsafe { (*cell).take_receive(job.nonce()) } {
            Some(request) => request,
            None => return self.retain_connect_run(run, at(b"connect-park-request")),
        };
        let IngressExecutionOwner::Dispatch(dispatch) = request.execution else {
            return self.retain_connect_run(run, at(b"connect-park-owner"));
        };
        let Some(wait) = ExecutorWait::new(request.route, dispatch) else {
            return self.retain_connect_run(run, at(b"connect-park-wait"));
        };
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.retain_connect_run(run, at(b"connect-endpoint-claim"));
        };
        // SAFETY: the START batch drive takes root's witness before its guard
        // (`require_root(b"start-batch-drive")`), so no drive guard is ever live on a member.
        let parked = unsafe {
            ExactPassiveReceiveProof::after_checked_query(run.executor(), endpoint_claim, member.private_reply)
        }
        .and_then(|rearm| unsafe {
            TurnParked::acknowledged(job, wait, member.private_reply, rearm, NoBatchDrive::attest())
        });
        let Some(parked) = parked else {
            return self.retain_connect_run(run, at(b"connect-park"));
        };
        // Own the record that keeps this member's arrival before root consumes one for it, so
        // a refused handoff below can always retain it.
        if self.quarantined_connect_members.try_reserve(1).is_err() {
            return self.retain_connect_run(run, at(b"connect-quarantine-reserve"));
        }
        let token = match self.table.accept_turn_parked(run, parked) {
            Ok(token) => token,
            Err((_, run, _parked)) =>
                return self.retain_connect_run(run, at(b"connect-park-refused")),
        };
        self.connect_receipt(member.index, b"parked");
        let outcome = unsafe { receive_for_parked(&request) };
        if let Err(outcome) = unsafe { (*cell).post_outcome(job.nonce(), outcome) } {
            return self.quarantine_parked_member(
                member, job, wait, token, Some(outcome), at(b"connect-outcome"));
        }
        let run = match self.table.resume(token, ExecutorResume::Routed(wait)) {
            Ok(run) => run,
            // The posted arrival stays in the parked member's cell.
            Err((_, token)) =>
                return self.quarantine_parked_member(
                    member, job, wait, token, None, at(b"connect-resume")),
        };
        let binding = match self.connect_fault_binding(&run, member) {
            Ok(binding) => binding,
            Err(failure) => return self.retain_connect_run(run, failure),
        };
        if self.table.bind_fault(&run, binding).is_err() {
            return self.retain_connect_run(run, at(b"connect-rebind-fault"));
        }
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.retain_connect_run(run, at(b"connect-endpoint-claim"));
        };
        if self.table.mark_turn_call_entered(&run, job, endpoint_claim).is_err() {
            return self.retain_connect_run(run, at(b"connect-resume-entry"));
        }
        let returned = private_transport::call_turn(
            member.endpoint, member.reply, CONNECT_RESUME_INFO, job.nonce(), [0, 0],
        );
        Ok((run, returned))
    }

    /// Accept the exact terminal and take the step's result.
    unsafe fn settle_connect_terminal(
        &mut self,
        run: ExecutorRun,
        member: &Member,
        job: TurnJobId,
        (info, result, echoed): (u64, u64, u64),
    ) -> Result<PortConnectPumpProgress, ProbeFailure> {
        let at = |stage| ProbeFailure::at(stage, member.index as u64);
        let exact = private_transport::checked_reoffer(
            info, result, echoed, CONNECT_DONE_INFO, job.nonce(),
            member.tcb, member.reply, member.endpoint,
        );
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.retain_connect_run(run, at(b"connect-endpoint-claim"));
        };
        let private_reply = member.private_reply;
        let terminal = if exact {
            unsafe { ExactPassiveReceiveProof::after_checked_query(run.executor(), endpoint_claim, private_reply) }
                .and_then(|rearm| unsafe {
                    TurnTerminal::acknowledged(job, result, private_reply, rearm)
                })
        } else {
            unsafe { TurnTerminal::uncertain(job, private_reply) }
        };
        let Some(terminal) = terminal else {
            return self.retain_connect_run(run, ProbeFailure::at(b"connect-terminal", info));
        };
        match self.table.accept_turn_terminal(run, terminal) {
            Ok((token, _)) => self.root = Some(token),
            Err((_, run, _terminal)) =>
                return self.retain_connect_run(run, ProbeFailure::at(b"connect-terminal", info)),
        }
        let cell = self.connect_cell(member.index)?;
        let progress = unsafe { (*cell).take_progress(job.nonce()) }
            .ok_or(at(b"connect-progress"))?;
        self.connect_receipt(member.index, b"terminal");
        unsafe { self.report_stack_high_water(member.index) };
        Ok(progress)
    }

    /// A bounded `[executor-turn] slot/turn=<index>/connect/<what>` receipt.
    fn connect_receipt(&mut self, index: usize, what: &[u8]) {
        if self.connect_receipts >= CONNECT_RECEIPT_LIMIT {
            return;
        }
        self.connect_receipts += 1;
        crate::print_str(b"[executor-turn] slot/turn=");
        crate::print_u64(index as u64);
        crate::print_str(b"/connect/");
        crate::print_str(what);
        crate::print_str(b"\n");
    }

    /// Root's run token for a new turn. While a member holds the run of a turn that could not
    /// end exactly, the stop names that, not a missing token.
    fn take_connect_root_token(&mut self) -> Result<RunToken, ProbeFailure> {
        if let Some(token) = self.root.take() {
            return Ok(token);
        }
        Err(match self.retained_driver_turn_run.as_ref() {
            Some(run) => ProbeFailure::at(b"connect-run-retained", run.executor().index() as u64),
            None => ProbeFailure::at(b"connect-root-token", 0),
        })
    }

    /// Unwind an admitted run with nothing bound: the member goes back Idle and root takes the
    /// run token. A refused unwind keeps the run with the member.
    fn unwind_connect_run<T>(&mut self, run: ExecutorRun, failure: ProbeFailure) -> Result<T, ProbeFailure> {
        match self.table.accept_yield(run, ExecutorYield::Idle) {
            Ok(token) => {
                self.root = Some(token);
                Err(failure)
            }
            Err((_, run)) => self.retain_connect_run(run, failure),
        }
    }

    /// Unwind a run whose fault binding is recorded but whose turn is not, before any Call.
    fn unwind_connect_fault<T>(
        &mut self,
        run: ExecutorRun,
        member: &Member,
        failure: ProbeFailure,
    ) -> Result<T, ProbeFailure> {
        let Ok(binding) = self.connect_fault_binding(&run, member) else {
            return self.retain_connect_run(run, failure);
        };
        // SAFETY: no private Call was invoked for this run.
        match unsafe { self.table.abort_fault_binding_before_native(run, binding) } {
            Ok(token) => {
                self.root = Some(token);
                Err(failure)
            }
            Err((_, run, _)) => self.retain_connect_run(run, failure),
        }
    }

    /// Unwind a bound turn before its private Call entered the kernel. A selector already
    /// posted is taken back first, so the next turn's post finds the cell free.
    fn unwind_connect_job<T>(
        &mut self,
        run: ExecutorRun,
        member: &Member,
        job: TurnJobId,
        posted: Option<*const ConnectTurnCell>,
        failure: ProbeFailure,
    ) -> Result<T, ProbeFailure> {
        if let Some(cell) = posted {
            // SAFETY: the member has not been Called for this turn, so root alone holds the cell.
            if unsafe { (*cell).take_selector(job.nonce()) }.is_none() {
                return self.retain_connect_run(run, failure);
            }
        }
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.retain_connect_run(run, failure);
        };
        // SAFETY: mark_turn_call_entered refused or was never reached: no Call was invoked.
        match unsafe { self.table.abort_turn_job_before_native(run, job, endpoint_claim) } {
            Ok(token) => {
                self.root = Some(token);
                Err(failure)
            }
            Err((_, run)) => self.retain_connect_run(run, failure),
        }
    }

    /// A parked member root cannot resume keeps its pump, its private Reply on its wait, and the
    /// arrival root consumed for it: `unposted` when its post was refused, its cell otherwise
    /// (#382 S3c). The member is parked, not running, so the run token returns to root; nothing
    /// resumes or replays the member. Storage was reserved before the arrival was consumed.
    fn quarantine_parked_member<T>(
        &mut self,
        member: &Member,
        job: TurnJobId,
        wait: ExecutorWait,
        token: RunToken,
        unposted: Option<ParkedReceiveOutcome>,
        failure: ProbeFailure,
    ) -> Result<T, ProbeFailure> {
        self.root = Some(token);
        let arrival: &[u8] = if unposted.is_some() { b"retained" } else { b"in-cell" };
        self.quarantined_connect_members.push(QuarantinedConnectMember {
            slot: member.index, job, wait, unposted,
        });
        static COUNT: AtomicU64 = AtomicU64::new(0);
        if COUNT.fetch_add(1, Ordering::Relaxed) < 8 {
            crate::print_str(b"[executor-turn-quarantine] slot=");
            crate::print_u64(member.index as u64);
            crate::print_str(b" turn=connect job=");
            crate::print_u64(job.nonce());
            crate::print_str(b" stage=");
            crate::print_str(failure.stage);
            crate::print_str(b" arrival=");
            crate::print_str(arrival);
            crate::print_str(b"\n");
        }
        Err(failure)
    }

    /// A CONNECT turn that could not end exactly keeps its run with the member: it holds the
    /// run token, so no other executor runs until root reconciles it.
    fn retain_connect_run<T>(
        &mut self,
        run: ExecutorRun,
        failure: ProbeFailure,
    ) -> Result<T, ProbeFailure> {
        self.retained_driver_turn_run = Some(run);
        Err(failure)
    }
}
