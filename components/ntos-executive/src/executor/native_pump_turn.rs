//! A pump step as a root turn on a driver-turn pool member (#382 step 2c, T1).
//!
//! Root lends the member one pump step, named by a `PumpTurnSelector`. When the pump reaches its
//! provider's physical receive, the member parks: it posts the receive in its turn cell and
//! answers root's Call with `PARKED`. Root accepts the park, then performs that exact receive
//! itself: only root's TCB has the executive's bound notification, and root sees each arrival
//! first. An executive event is handled on root under its witness, as the pump handled it on
//! root before, and only its remainder reaches the pump; a pump-owned arrival is delivered whole.
//! Root then resumes the member on the same wait. This is a stack and control step, not
//! concurrency yet: root drives one turn from its request to its terminal and runs nothing else
//! meanwhile. Every turn kind shares this cell, park protocol and terminal; a new kind is a
//! selector variant with its progress. The recorded CONNECT step is the first kind.
//! Each park and resume goes through root's parked-run table (#382 T2), which retains the
//! member with its run while it waits; CONNECT still ends inside the one root call.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

use nt_component_suspension::{
    arrival_owner, executive_remainder, ArrivalOwner, ExactPassiveReceiveProof, ExecutiveEventSeen,
    ExecutorFaultBinding, ExecutorRun, ExecutorWait, ExecutorYield,
    IngressExecutionOwner,
    NoBatchDrive, ParkedArrivalKind, ReceivedMessage, RootReplySlotTable, RootTurn, RunToken, TurnJobId,
    TurnMailbox, TurnNesting, TurnParked, TurnTerminal,
};
use nt_component_suspension::peer_registry::PeerRoute;

use crate::driver_launch::{
    PortConnectPumpProgress, PortConnectPumpSelector, ProviderPumpStep, ProviderPumpStepResult,
};
use crate::executor::local;
use crate::spawn_hosts::shared_ingress::owner::runtime;

use super::{private_transport, NativeWorkerProbe, ProbeFailure, WorkerEntryArgs};

/// Root's pump-turn request, the member's park, root's resume and the member's terminal.
pub(super) const PUMP_TURN_REQUEST_INFO: u64 = (0x384 << 12) | 5;
const PUMP_TURN_PARKED_INFO: u64 = 6;
const PUMP_TURN_RESUME_INFO: u64 = (0x384 << 12) | 7;
pub(super) const PUMP_TURN_DONE_INFO: u64 = 8;

/// The pump step one root turn runs on its member.
pub(crate) enum PumpTurnSelector {
    /// The recorded CONNECT pump step (#382 step 2c).
    ConnectPump(PortConnectPumpSelector),
    /// One queued callback's provider step, with the pump it owns (#382 T3).
    QueuedCallback(ProviderPumpStep),
    /// One resumed AddDevice provider step. Root owns the AddDevice transaction.
    AddDevice(ProviderPumpStep),
}

impl PumpTurnSelector {
    pub(crate) fn turn(&self) -> RootTurn {
        match self {
            Self::ConnectPump(_) => RootTurn::ConnectPump,
            Self::QueuedCallback(_) => RootTurn::QueuedCallback,
            Self::AddDevice(_) => RootTurn::AddDevice,
        }
    }
}

/// The result of the pump step a turn ran, of the selector's own kind.
pub(crate) enum PumpTurnProgress {
    ConnectPump(PortConnectPumpProgress),
    QueuedCallback(ProviderPumpStepResult),
    AddDevice(ProviderPumpStepResult),
}

impl PumpTurnProgress {
    pub(crate) fn turn(&self) -> RootTurn {
        match self {
            Self::ConnectPump(_) => RootTurn::ConnectPump,
            Self::QueuedCallback(_) => RootTurn::QueuedCallback,
            Self::AddDevice(_) => RootTurn::AddDevice,
        }
    }
}

/// Why a pump turn ended without its step's result.
pub(crate) enum PumpTurnError {
    /// The member was never Called: the step did not run and its selector comes back whole.
    /// `no_member` names the one refusal a member's release can lift: no admissible member.
    Unrun { selector: PumpTurnSelector, failure: ProbeFailure, no_member: bool },
    /// The step was handed to the member. What it owns stays with the member or in its cell,
    /// and the run is kept; nothing is replayed.
    Lost(ProbeFailure),
}

impl PumpTurnError {
    pub(crate) fn failure(&self) -> ProbeFailure {
        match self {
            Self::Unrun { failure, .. } | Self::Lost(failure) => *failure,
        }
    }
}

/// The member-release epoch a parked turn's wake record compares: root's count of members an
/// exact terminal released back to idle (#382 T3).
pub(crate) fn member_release_epoch() -> u64 {
    local().member_releases.load(Ordering::Acquire)
}

/// Whether this executor is a driver-turn member running a root turn (#382 C'). Its worker loop
/// publishes the turn's entry arguments only for the turn's duration.
pub(crate) fn on_turn_member() -> bool {
    !local().turn_park.load(Ordering::Acquire).is_null()
}

/// The turn's name in receipts.
fn turn_name(turn: RootTurn) -> &'static [u8] {
    match turn {
        RootTurn::ConnectPump => b"connect",
        RootTurn::QueuedCallback => b"queued-callback",
        RootTurn::AddDevice => b"add-device",
        RootTurn::StateCensus => b"census",
    }
}

/// The receive a parked pump asks root to perform: exactly the arguments it would have
/// passed to the shared ingress itself, and the route it waits on.
pub(crate) struct ParkedReceive {
    pub(crate) route: PeerRoute,
    pub(crate) execution: IngressExecutionOwner,
    pub(crate) probe_tcb: u64,
    pub(crate) blocking: bool,
    pub(crate) trace_enclosed: bool,
    /// The receiving pump's channel, named in a refused park's receipt.
    pub(crate) kind: crate::spawn_hosts::ReqKind,
    pub(crate) child_work: bool,
}

/// What root resumes a parked pump with.
pub(crate) enum ParkedReceiveOutcome {
    /// A pump-owned arrival, or the receive's failure, delivered whole.
    Pump(Result<runtime::Arrival, runtime::Error>),
    /// A root-owned executive event root has already handled. The pump keeps its own
    /// bookkeeping for the message and acts only on the remainder.
    Executive { message: ReceivedMessage, seen: Option<ExecutiveEventSeen> },
}

/// A member parked on its pump's receive: root's parked-run table holds its run and root holds
/// the run token. Only root performs the posted receive, and only `resume_pump_park` consumes
/// this record.
struct ParkedPumpTurn {
    index: usize,
    job: TurnJobId,
    turn: RootTurn,
    wait: ExecutorWait,
    cell: *const PumpTurnCell,
    request: ParkedReceive,
}

/// Where a turn stands after its member answers.
enum PumpTurnStep {
    Parked(ParkedPumpTurn),
    Done(PumpTurnProgress),
}

/// One member's turn cell. Root writes it only while the member is blocked in its receive,
/// and the member only while root is blocked in its Call: the private Call and its Reply are
/// the only handoff, each side's write precedes the IPC that wakes the other, and the kernel
/// IPC orders it. Every access names the turn's nonce, so a stale step cannot take another
/// turn's value.
pub(super) struct PumpTurnCell {
    nonce: AtomicU64,
    selector: UnsafeCell<Option<PumpTurnSelector>>,
    progress: UnsafeCell<Option<PumpTurnProgress>>,
    receives: UnsafeCell<TurnMailbox<ParkedReceive, ParkedReceiveOutcome>>,
}

// SAFETY: see the type: strict handoff through the member's private Call means no two
// executors ever access a cell at once.
unsafe impl Sync for PumpTurnCell {}

impl PumpTurnCell {
    pub(super) const fn new() -> Self {
        Self {
            nonce: AtomicU64::new(0),
            selector: UnsafeCell::new(None),
            progress: UnsafeCell::new(None),
            receives: UnsafeCell::new(TurnMailbox::new()),
        }
    }

    /// Root, before its request Call: the step this turn runs. Refused while another turn's
    /// selector or result is still held; a refusal hands the selector back.
    unsafe fn post_selector(
        &self,
        nonce: u64,
        selector: PumpTurnSelector,
    ) -> Result<(), PumpTurnSelector> {
        let (held, done) = unsafe { (&mut *self.selector.get(), &*self.progress.get()) };
        if held.is_some() || done.is_some() {
            return Err(selector);
        }
        *held = Some(selector);
        self.nonce.store(nonce, Ordering::Relaxed);
        Ok(())
    }

    /// The member, on the request: the selector of exactly this turn.
    unsafe fn take_selector(&self, nonce: u64) -> Option<PumpTurnSelector> {
        if self.nonce.load(Ordering::Relaxed) != nonce {
            return None;
        }
        unsafe { (*self.selector.get()).take() }
    }

    /// The member, before its terminal Reply: the step's result.
    unsafe fn post_progress(&self, nonce: u64, progress: PumpTurnProgress) -> bool {
        let done = unsafe { &mut *self.progress.get() };
        if self.nonce.load(Ordering::Relaxed) != nonce || done.is_some() {
            return false;
        }
        *done = Some(progress);
        true
    }

    /// Root, after the exact terminal: the step's result.
    unsafe fn take_progress(&self, nonce: u64) -> Option<PumpTurnProgress> {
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

/// A member parked on a pump turn that root could not resume (#382 S3c). The member keeps
/// its pump and private Reply on its wait, and nothing resumes or replays it. The arrival root
/// consumed for it is never dropped: it stays here when its post was refused, and in the
/// member's cell once posted. The record only owns: no path reads it back to resume the member.
#[allow(dead_code)]
pub(crate) struct QuarantinedTurnMember {
    pub(super) slot: usize,
    pub(super) turn: RootTurn,
    pub(super) job: TurnJobId,
    pub(super) wait: ExecutorWait,
    pub(super) unposted: Option<ParkedReceiveOutcome>,
}

/// The member: run exactly the posted pump step with this turn's park point published, and
/// post its result. Any other request shape is a protocol violation.
pub(super) unsafe fn run_member_pump_turn(args: &WorkerEntryArgs, nonce: u64) {
    let cell = &args.pump_turn;
    let Some(selector) = (unsafe { cell.take_selector(nonce) }) else {
        unsafe { core::arch::asm!("ud2", options(noreturn)) }
    };
    local().turn_park.store(args as *const WorkerEntryArgs as *mut (), Ordering::Release);
    let progress = match selector {
        PumpTurnSelector::ConnectPump(selector) => PumpTurnProgress::ConnectPump(unsafe {
            crate::driver_launch::redrive_recorded_connect_pump(selector)
        }),
        PumpTurnSelector::QueuedCallback(step) => PumpTurnProgress::QueuedCallback(unsafe {
            crate::driver_launch::run_provider_pump_step(step)
        }),
        PumpTurnSelector::AddDevice(step) => PumpTurnProgress::AddDevice(unsafe {
            crate::driver_launch::run_provider_pump_step(step)
        }),
    };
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
    // A park waits on one exact dispatch. A driver-turn member never serves root traffic
    // (#382 T3 C'): an idle receive (no lane executing) would take whatever root receives next,
    // so it is refused here, blocking or not, before any post or Reply. A startup receive
    // names no dispatch either, so nothing could be routed back to it.
    if ExecutorWait::for_receive(request.route, request.execution).is_none() {
        if request.execution == IngressExecutionOwner::Idle {
            crate::spawn_hosts::trace_member_idle_park_refused(
                request.kind, request.child_work, request.route);
        } else {
            crate::print_str(b"[executor-turn] park-without-wait\n");
        }
        return Ok(ParkedReceiveOutcome::Pump(Err(runtime::Error::Receive)));
    }
    let cell = &args.pump_turn;
    let nonce = cell.nonce.load(Ordering::Relaxed);
    if unsafe { cell.receives() }.post_request(nonce, request).is_err() {
        unsafe { core::arch::asm!("ud2", options(noreturn)) }
    }
    let (info, next, _) = private_transport::reply_receive_turn(
        args.endpoint, args.reply, PUMP_TURN_PARKED_INFO, 0, nonce,
    );
    if info != PUMP_TURN_RESUME_INFO || next != nonce {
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

const TURN_RECEIPT_LIMIT: u64 = 64;

/// The exact identities of one member, read once per turn. While the turn is parked, root's
/// parked-run table retains them with the run (#382 T2).
pub(crate) struct TurnMember {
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
    /// Run one recorded CONNECT pump step as a root turn on an admitted pool member.
    ///
    /// # Safety
    /// Root is the sole accessor of this published owner and holds the run token.
    pub(crate) unsafe fn run_connect_pump_turn(
        &mut self,
        selector: PortConnectPumpSelector,
    ) -> Result<PortConnectPumpProgress, ProbeFailure> {
        let _root = crate::service_sec_image::require_root(b"connect-pump-turn");
        // The CONNECT selector only names its recorded row: an unrun one owns nothing.
        match unsafe { self.run_pump_turn(PumpTurnSelector::ConnectPump(selector)) } {
            Ok(PumpTurnProgress::ConnectPump(progress)) => Ok(progress),
            Ok(_) => Err(ProbeFailure::at(b"turn-progress-kind", 0)),
            Err(error) => Err(error.failure()),
        }
    }

    /// Run one queued callback's provider step as a root turn on an admitted pool member
    /// (#382 T3). An unrun step comes back whole in the error, with the pump it owns.
    ///
    /// # Safety
    /// Root is the sole accessor of this published owner and holds the run token.
    pub(crate) unsafe fn run_queued_callback_turn(
        &mut self,
        step: ProviderPumpStep,
    ) -> Result<ProviderPumpStepResult, PumpTurnError> {
        let _root = crate::service_sec_image::require_root(b"queued-callback-turn");
        match unsafe { self.run_pump_turn(PumpTurnSelector::QueuedCallback(step)) }? {
            PumpTurnProgress::QueuedCallback(result) => Ok(result),
            // `settle_pump_terminal` checked the kind against the posted selector.
            _ => Err(PumpTurnError::Lost(ProbeFailure::at(b"turn-progress-kind", 0))),
        }
    }

    /// Run one AddDevice provider step on an admitted pool member.
    ///
    /// # Safety
    /// Root is the sole accessor of this published owner and holds the run token.
    pub(crate) unsafe fn run_add_device_turn(
        &mut self,
        step: ProviderPumpStep,
    ) -> Result<ProviderPumpStepResult, PumpTurnError> {
        let _root = crate::service_sec_image::require_root(b"add-device-turn");
        match unsafe { self.run_pump_turn(PumpTurnSelector::AddDevice(step)) }? {
            PumpTurnProgress::AddDevice(result) => Ok(result),
            _ => Err(PumpTurnError::Lost(ProbeFailure::at(b"turn-progress-kind", 0))),
        }
    }

    /// Run one pump step as a root turn on an admitted pool member, serving each of its parks
    /// until its exact terminal. A refusal before the request leaves the step unrun and hands its
    /// selector back; any later inexact or uncertain answer keeps the run with the member, never
    /// yielded or retried.
    ///
    /// # Safety
    /// Root is the sole accessor of this published owner and holds the run token.
    pub(crate) unsafe fn run_pump_turn(
        &mut self,
        selector: PumpTurnSelector,
    ) -> Result<PumpTurnProgress, PumpTurnError> {
        let _root = crate::service_sec_image::require_root(b"pump-turn");
        let turn = selector.turn();
        let unrun = |selector, failure, no_member| PumpTurnError::Unrun { selector, failure, no_member };
        let token = match self.take_turn_root_token() {
            Ok(token) => token,
            Err(failure) => return Err(unrun(selector, failure, false)),
        };
        let run = match self.driver_turn_pool.admit(&mut self.table, token, TurnNesting::TopLevel) {
            Ok(run) => run,
            Err((error, token)) => {
                self.root = Some(token);
                let no_member = error == nt_component_suspension::ExecutorError::NoIdleExecutor;
                return Err(unrun(selector, ProbeFailure::at(b"turn-admit", 0), no_member));
            }
        };
        // Until the private Call is entered the step has not run: each refusal unwinds the
        // run exactly, the run token returns to root, and the selector comes back (#382 S3c).
        let member = match self.turn_member(&run) {
            Ok(member) => member,
            Err(failure) => {
                self.unwind_turn_run(run);
                return Err(unrun(selector, failure, false));
            }
        };
        let at = |stage| ProbeFailure::at(stage, member.index as u64);
        let binding = match self.turn_fault_binding(&run, &member) {
            Ok(binding) => binding,
            Err(failure) => {
                self.unwind_turn_run(run);
                return Err(unrun(selector, failure, false));
            }
        };
        if self.table.bind_fault(&run, binding).is_err() {
            self.unwind_turn_run(run);
            return Err(unrun(selector, at(b"turn-bind-fault"), false));
        }
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            self.unwind_turn_fault(run, &member);
            return Err(unrun(selector, at(b"turn-endpoint-claim"), false));
        };
        let job = match self.table.bind_turn_job(&run, endpoint_claim, turn) {
            Ok(job) => job,
            Err(_) => {
                self.unwind_turn_fault(run, &member);
                return Err(unrun(selector, at(b"turn-bind-turn"), false));
            }
        };
        let cell = match self.turn_cell(member.index) {
            Ok(cell) => cell,
            Err(failure) => {
                self.unwind_turn_job(run, &member, job, None);
                return Err(unrun(selector, failure, false));
            }
        };
        if let Err(selector) = unsafe { (*cell).post_selector(job.nonce(), selector) } {
            self.unwind_turn_job(run, &member, job, None);
            return Err(unrun(selector, at(b"turn-selector"), false));
        }
        if self.table.mark_turn_call_entered(&run, job, endpoint_claim).is_err() {
            return Err(match self.unwind_turn_job(run, &member, job, Some(cell)) {
                Some(selector) => unrun(selector, at(b"turn-call-entry"), false),
                // The posted selector stays in the member's cell with the kept run.
                None => PumpTurnError::Lost(at(b"turn-call-entry")),
            });
        }
        let mut returned = private_transport::call_turn(
            member.endpoint, member.reply, PUMP_TURN_REQUEST_INFO, job.nonce(), [0, 0],
        );
        let (mut run, mut member) = (run, member);
        loop {
            let (info, result, echoed) = returned;
            let parked = match unsafe {
                self.advance_pump_turn(run, member, job, turn, (info, result, echoed))
            }
            .map_err(PumpTurnError::Lost)?
            {
                PumpTurnStep::Done(progress) => return Ok(progress),
                PumpTurnStep::Parked(parked) => parked,
            };
            let outcome = unsafe { receive_for_parked(&parked.request) };
            (run, member, returned) = unsafe { self.resume_pump_park(parked, outcome) }
                .map_err(PumpTurnError::Lost)?;
        }
    }

    /// The member of an admitted run, with its supervisor binding for this turn.
    fn turn_member(&mut self, run: &ExecutorRun) -> Result<TurnMember, ProbeFailure> {
        let executor = run.executor();
        let index = self.driver_turns.iter()
            .position(|worker| worker.executor == Some(executor))
            .ok_or(ProbeFailure::at(b"turn-member", 0))?;
        let at = |stage| ProbeFailure::at(stage, index as u64);
        let worker = &self.driver_turns[index];
        let identity = worker.identity.ok_or(at(b"turn-identity"))?;
        let anchor = worker.anchor.ok_or(at(b"turn-anchor"))?;
        let tcb = worker.tcb.as_ref().ok_or(at(b"turn-tcb"))?.value();
        let endpoint = worker.endpoint.as_ref().ok_or(at(b"turn-endpoint"))?.value();
        let reply = worker.reply.as_ref().ok_or(at(b"turn-reply"))?.value();
        let private_reply = worker.private_reply.ok_or(at(b"turn-private-reply"))?;
        let supervisor_cap = worker.supervisor.as_ref()
            .and_then(|supervisor| supervisor.fault_reply())
            .ok_or(at(b"turn-supervisor"))?;
        // As for the census: the binding names the supervisor's Reply in a table the member's
        // owner retains for as long as the binding can be reported.
        let mut fault_replies =
            RootReplySlotTable::new(1).map_err(|_| at(b"turn-fault-table"))?;
        let supervisor_reply = fault_replies.insert_used(supervisor_cap)
            .map_err(|_| at(b"turn-supervisor-reply"))?;
        self.driver_turns[index].turn_fault_replies = Some(fault_replies);
        Ok(TurnMember { index, tcb, endpoint, reply, private_reply, supervisor_reply, anchor, identity })
    }

    /// A fresh supervisor binding for each Call of the turn: a park ends the previous one.
    fn turn_fault_binding(
        &self,
        run: &ExecutorRun,
        member: &TurnMember,
    ) -> Result<ExecutorFaultBinding, ProbeFailure> {
        let at = |stage| ProbeFailure::at(stage, member.index as u64);
        let executor = run.executor();
        let claim = self.locals.physical_claim_for(member.anchor, member.identity, executor)
            .map_err(|_| at(b"turn-physical-claim"))?;
        unsafe {
            ExecutorFaultBinding::from_native(
                executor, &claim, member.private_reply, member.supervisor_reply,
            )
        }
        .ok_or(at(b"turn-fault-binding"))
    }

    fn turn_cell(&self, index: usize) -> Result<*const PumpTurnCell, ProbeFailure> {
        self.driver_turns[index].entry_args.as_deref()
            .map(|args| &args.pump_turn as *const PumpTurnCell)
            .ok_or(ProbeFailure::at(b"turn-cell", index as u64))
    }

    /// Accept one exact park into root's parked-run table. The member stays parked on its wait
    /// with its posted receive, and root takes back its run token: nothing runs on the member
    /// until root resumes it with that receive's outcome.
    unsafe fn accept_pump_park(
        &mut self,
        run: ExecutorRun,
        member: TurnMember,
        job: TurnJobId,
        turn: RootTurn,
        (info, result, echoed): (u64, u64, u64),
    ) -> Result<ParkedPumpTurn, ProbeFailure> {
        let index = member.index;
        let at = |stage| ProbeFailure::at(stage, index as u64);
        let exact = private_transport::checked_reoffer(
            info, result, echoed, PUMP_TURN_PARKED_INFO, job.nonce(),
            member.tcb, member.reply, member.endpoint,
        );
        if !exact {
            return self.retain_turn_run(run, at(b"turn-park-uncertain"));
        }
        let cell = match self.turn_cell(member.index) {
            Ok(cell) => cell,
            Err(failure) => return self.retain_turn_run(run, failure),
        };
        let request = match unsafe { (*cell).take_receive(job.nonce()) } {
            Some(request) => request,
            None => return self.retain_turn_run(run, at(b"turn-park-request")),
        };
        let Some(wait) = ExecutorWait::for_receive(request.route, request.execution) else {
            return self.retain_turn_run(run, at(b"turn-park-wait"));
        };
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.retain_turn_run(run, at(b"turn-endpoint-claim"));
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
            return self.retain_turn_run(run, at(b"turn-park"));
        };
        // Own the record that keeps this member's arrival before root consumes one for it, so
        // a refused handoff below can always retain it.
        if self.quarantined_turn_members.try_reserve(1).is_err() {
            return self.retain_turn_run(run, at(b"turn-quarantine-reserve"));
        }
        // The parked run outlives this park: root's table retains the member with it (#382 T2).
        let token = match self.parked_turn_runs.accept(&mut self.table, run, parked, member) {
            Ok(token) => token,
            Err((_, run, _parked, _member)) =>
                return self.retain_turn_run(run, at(b"turn-park-refused")),
        };
        self.root = Some(token);
        self.turn_receipt(index, turn, b"parked");
        Ok(ParkedPumpTurn { index, job, turn, wait, cell, request })
    }

    /// Resume a parked member on its same wait with the outcome of the receive it posted.
    /// Returns the resumed run, the member the table retained while it was parked, and the
    /// member's next answer.
    #[allow(clippy::type_complexity)]
    unsafe fn resume_pump_park(
        &mut self,
        parked: ParkedPumpTurn,
        outcome: ParkedReceiveOutcome,
    ) -> Result<(ExecutorRun, TurnMember, (u64, u64, u64)), ProbeFailure> {
        let ParkedPumpTurn { index, job, turn, wait, cell, request: _ } = parked;
        let at = |stage| ProbeFailure::at(stage, index as u64);
        let token = self.root.take();
        if let Err(outcome) = unsafe { (*cell).post_outcome(job.nonce(), outcome) } {
            return self.quarantine_parked_member(
                index, job, turn, wait, token, Some(outcome), at(b"turn-outcome"));
        }
        let Some(token) = token else {
            // The posted arrival stays in the parked member's cell.
            return self.quarantine_parked_member(
                index, job, turn, wait, None, None, at(b"turn-root-token"));
        };
        let (run, parked) = match self.parked_turn_runs.resume(&mut self.table, token, wait) {
            Ok(resumed) => resumed,
            // The posted arrival stays in the parked member's cell.
            Err((_, token)) =>
                return self.quarantine_parked_member(
                    index, job, turn, wait, Some(token), None, at(b"turn-resume")),
        };
        if parked.job() != job {
            return self.retain_turn_run(run, at(b"turn-resume-job"));
        }
        let member = parked.into_context();
        let binding = match self.turn_fault_binding(&run, &member) {
            Ok(binding) => binding,
            Err(failure) => return self.retain_turn_run(run, failure),
        };
        if self.table.bind_fault(&run, binding).is_err() {
            return self.retain_turn_run(run, at(b"turn-rebind-fault"));
        }
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.retain_turn_run(run, at(b"turn-endpoint-claim"));
        };
        if self.table.mark_turn_call_entered(&run, job, endpoint_claim).is_err() {
            return self.retain_turn_run(run, at(b"turn-resume-entry"));
        }
        let returned = private_transport::call_turn(
            member.endpoint, member.reply, PUMP_TURN_RESUME_INFO, job.nonce(), [0, 0],
        );
        Ok((run, member, returned))
    }

    /// Classify the member's answer: a park leaves the member parked in root's table, anything
    /// else must be the turn's exact terminal.
    unsafe fn advance_pump_turn(
        &mut self,
        run: ExecutorRun,
        member: TurnMember,
        job: TurnJobId,
        turn: RootTurn,
        returned: (u64, u64, u64),
    ) -> Result<PumpTurnStep, ProbeFailure> {
        if returned.0 == PUMP_TURN_PARKED_INFO {
            return unsafe { self.accept_pump_park(run, member, job, turn, returned) }
                .map(PumpTurnStep::Parked);
        }
        unsafe { self.settle_pump_terminal(run, &member, job, turn, returned) }
            .map(PumpTurnStep::Done)
    }

    /// Accept the exact terminal and take the step's result, which must be of the posted kind.
    unsafe fn settle_pump_terminal(
        &mut self,
        run: ExecutorRun,
        member: &TurnMember,
        job: TurnJobId,
        turn: RootTurn,
        (info, result, echoed): (u64, u64, u64),
    ) -> Result<PumpTurnProgress, ProbeFailure> {
        let at = |stage| ProbeFailure::at(stage, member.index as u64);
        let exact = private_transport::checked_reoffer(
            info, result, echoed, PUMP_TURN_DONE_INFO, job.nonce(),
            member.tcb, member.reply, member.endpoint,
        );
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            return self.retain_turn_run(run, at(b"turn-endpoint-claim"));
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
            return self.retain_turn_run(run, ProbeFailure::at(b"turn-terminal", info));
        };
        match self.table.accept_turn_terminal(run, terminal) {
            Ok((token, _)) => {
                self.root = Some(token);
                // The member is idle again: a turn waiting for one may now be admitted.
                local().member_releases.fetch_add(1, Ordering::Release);
            }
            Err((_, run, _terminal)) =>
                return self.retain_turn_run(run, ProbeFailure::at(b"turn-terminal", info)),
        }
        let cell = self.turn_cell(member.index)?;
        let progress = unsafe { (*cell).take_progress(job.nonce()) }
            .ok_or(at(b"turn-progress"))?;
        if progress.turn() != turn {
            return Err(at(b"turn-progress-kind"));
        }
        self.turn_receipt(member.index, turn, b"terminal");
        unsafe { self.report_stack_high_water(member.index) };
        Ok(progress)
    }

    /// A bounded `[executor-turn] slot/turn=<index>/<turn>/<what>` receipt.
    fn turn_receipt(&mut self, index: usize, turn: RootTurn, what: &[u8]) {
        // Earlier CONNECT and callback traffic can exhaust the shared trace budget
        // before the first AddDevice resumes during boot.
        if turn == RootTurn::AddDevice {
            static ADD_DEVICE_RECEIPTS: AtomicU64 = AtomicU64::new(0);
            if ADD_DEVICE_RECEIPTS.fetch_add(1, Ordering::Relaxed) >= 16 {
                return;
            }
        } else {
            if self.turn_receipts >= TURN_RECEIPT_LIMIT {
                return;
            }
            self.turn_receipts += 1;
        }
        crate::print_str(b"[executor-turn] slot/turn=");
        crate::print_u64(index as u64);
        crate::print_str(b"/");
        crate::print_str(turn_name(turn));
        crate::print_str(b"/");
        crate::print_str(what);
        crate::print_str(b"\n");
    }

    /// Root's run token for a new turn. While a member holds the run of a turn that could not
    /// end exactly, the stop names that, not a missing token.
    fn take_turn_root_token(&mut self) -> Result<RunToken, ProbeFailure> {
        if let Some(token) = self.root.take() {
            return Ok(token);
        }
        Err(match self.retained_driver_turn_run.as_ref() {
            Some(run) => ProbeFailure::at(b"turn-run-retained", run.executor().index() as u64),
            None => ProbeFailure::at(b"turn-root-token", 0),
        })
    }

    /// Unwind an admitted run with nothing bound: the member goes back Idle and root takes the
    /// run token. A refused unwind keeps the run with the member.
    fn unwind_turn_run(&mut self, run: ExecutorRun) {
        match self.table.accept_yield(run, ExecutorYield::Idle) {
            Ok(token) => self.root = Some(token),
            Err((_, run)) => self.keep_turn_run(run),
        }
    }

    /// Unwind a run whose fault binding is recorded but whose turn is not, before any Call.
    fn unwind_turn_fault(&mut self, run: ExecutorRun, member: &TurnMember) {
        let Ok(binding) = self.turn_fault_binding(&run, member) else {
            return self.keep_turn_run(run);
        };
        // SAFETY: no private Call was invoked for this run.
        match unsafe { self.table.abort_fault_binding_before_native(run, binding) } {
            Ok(token) => self.root = Some(token),
            Err((_, run, _)) => self.keep_turn_run(run),
        }
    }

    /// Unwind a bound turn before its private Call entered the kernel. A selector already
    /// posted is taken back first and returned, so the next turn's post finds the cell free and
    /// the unrun step is never dropped. `None` only when it could not be taken back: it then
    /// stays in the cell with the kept run.
    fn unwind_turn_job(
        &mut self,
        run: ExecutorRun,
        member: &TurnMember,
        job: TurnJobId,
        posted: Option<*const PumpTurnCell>,
    ) -> Option<PumpTurnSelector> {
        let taken = match posted {
            // SAFETY: the member has not been Called for this turn, so root alone holds the cell.
            Some(cell) => match unsafe { (*cell).take_selector(job.nonce()) } {
                Some(selector) => Some(selector),
                None => {
                    self.keep_turn_run(run);
                    return None;
                }
            },
            None => None,
        };
        let Some(endpoint_claim) = self.driver_turns[member.index].ingress_claim.as_ref() else {
            self.keep_turn_run(run);
            return taken;
        };
        // SAFETY: mark_turn_call_entered refused or was never reached: no Call was invoked.
        match unsafe { self.table.abort_turn_job_before_native(run, job, endpoint_claim) } {
            Ok(token) => self.root = Some(token),
            Err((_, run)) => self.keep_turn_run(run),
        }
        taken
    }

    /// A parked member root cannot resume keeps its pump, its private Reply on its wait, and the
    /// arrival root consumed for it: `unposted` when its post was refused, its cell otherwise
    /// (#382 S3c). The member is parked, not running, so the run token returns to root; nothing
    /// resumes or replays the member. Storage was reserved before the arrival was consumed.
    fn quarantine_parked_member<T>(
        &mut self,
        slot: usize,
        job: TurnJobId,
        turn: RootTurn,
        wait: ExecutorWait,
        token: Option<RunToken>,
        unposted: Option<ParkedReceiveOutcome>,
        failure: ProbeFailure,
    ) -> Result<T, ProbeFailure> {
        if let Some(token) = token {
            self.root = Some(token);
        }
        // Its parked run stays in root's table, where every arrival for it is refused.
        let tracked: &[u8] = match self.parked_turn_runs.quarantine(wait) {
            Ok(()) => b"",
            Err(_) => b" run=untracked",
        };
        let arrival: &[u8] = if unposted.is_some() { b"retained" } else { b"in-cell" };
        self.quarantined_turn_members.push(QuarantinedTurnMember {
            slot, turn, job, wait, unposted,
        });
        self.turn_quarantine_receipts += 1;
        if self.turn_quarantine_receipts <= 8 {
            crate::print_str(b"[executor-turn-quarantine] slot=");
            crate::print_u64(slot as u64);
            crate::print_str(b" turn=");
            crate::print_str(turn_name(turn));
            crate::print_str(b" job=");
            crate::print_u64(job.nonce());
            crate::print_str(b" stage=");
            crate::print_str(failure.stage);
            crate::print_str(b" arrival=");
            crate::print_str(arrival);
            crate::print_str(tracked);
            crate::print_str(b"\n");
        }
        Err(failure)
    }

    /// A pump turn that could not end exactly keeps its run with the member: it holds the
    /// run token, so no other executor runs until root reconciles it.
    fn retain_turn_run<T>(
        &mut self,
        run: ExecutorRun,
        failure: ProbeFailure,
    ) -> Result<T, ProbeFailure> {
        self.keep_turn_run(run);
        Err(failure)
    }

    fn keep_turn_run(&mut self, run: ExecutorRun) {
        self.retained_driver_turn_run = Some(run);
    }
}
