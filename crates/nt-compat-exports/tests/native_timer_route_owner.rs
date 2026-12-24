//! Execute the native due-timer worker route against an ordered log of stubbed effects.
//! The route's own body decides order, retention and the at-most-once hosted Reply.

use std::process::Command;

const ROUTE: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_timer_route.rs");

fn item(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("native route item");
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated native route item");
}

fn statement(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("native route statement");
    let end = start + source[start..].find(';').expect("statement end");
    source[start..=end].to_owned()
}

const STUBS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;
static TEST_LOCK: Mutex<()> = Mutex::new(());
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
static OUT: Mutex<String> = Mutex::new(String::new());
fn log(event: impl Into<String>) { LOG.lock().unwrap().push(event.into()); }

// Knobs.
static BIND_DUE: AtomicU8 = AtomicU8::new(0); // 0 Ok, 1 Admission, 2 Retain
static MARK_OK: AtomicBool = AtomicBool::new(true);
static CALL_EXACT: AtomicBool = AtomicBool::new(true);
static REOFFER_OK: AtomicBool = AtomicBool::new(true);
// Observable state.
static TICKET_NONCE: AtomicU64 = AtomicU64::new(0);
static ROW: AtomicU8 = AtomicU8::new(0); // 0 Waiting, 1 Claimed, 2 Due, 3 Gone
static DELAY_WOKEN_COUNT: AtomicU64 = AtomicU64::new(0);

fn print_str(bytes: &[u8]) { OUT.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap()); }
fn print_hex(value: u32) { OUT.lock().unwrap().push_str(&format!("0x{value:08x}")); }
fn print_u64(value: u64) { OUT.lock().unwrap().push_str(&value.to_string()); }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProcessIdentity { pid: u32 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding { pi: usize, process: ProcessIdentity, tid: u64, badge: u64, tcb: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Placement { sched_context: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RootReplyIdentity(u64);
impl RootReplyIdentity { fn cap(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TimerId;
const CALLER: Binding = Binding {
    pi: 3, process: ProcessIdentity { pid: 42 }, tid: 10, badge: 7, tcb: 8,
};
impl TimerId {
    fn caller(self) -> Binding { CALLER }
    fn placement(self) -> Placement { Placement { sched_context: 9 } }
    fn reply(self) -> RootReplyIdentity { RootReplyIdentity(19) }
    fn admission_sequence(self) -> u64 { 23 }
}

#[derive(Clone, Copy)]
struct Mechanism { sched_context: u64 }
#[derive(Clone, Copy)]
struct Runtime { pi: usize, process: ProcessIdentity, tid: u64, badge: u64, tcb: u64, mechanism: Mechanism }
impl Runtime { fn binding(&self) -> Binding { CALLER } }
struct RuntimeTable;
impl RuntimeTable {
    fn executable_by_tid(&self, tid: u64) -> Option<Runtime> {
        (tid == CALLER.tid).then_some(Runtime { pi: 3, process: CALLER.process, tid: 10,
            badge: 7, tcb: 8, mechanism: Mechanism { sched_context: 9 } })
    }
}
struct ExecNtHandler { thread_runtime: RuntimeTable, ready_badges: Vec<u64> }
fn thread_wait_state_clear_badge_ready(handler: &mut ExecNtHandler, badge: u64) {
    log("badge-ready");
    handler.ready_badges.push(badge);
}
#[derive(Clone, Copy)]
struct TimeSnapshot { monotonic_100ns: u64 }
fn nt_time_snapshot() -> TimeSnapshot { TimeSnapshot { monotonic_100ns: 100 } }
#[derive(Clone, Copy)]
struct Deadline(u64);
impl Deadline {
    fn monotonic_target(self, _: TimeSnapshot) -> Option<u64> { Some(self.0) }
}
struct Waiter { deadline: Deadline }
fn trace_subsystem_delay_settlement(_: Waiter, admission: u64, _: u64) {
    log(format!("csrss-sample:{admission}"));
}
mod delay_route_census {
    pub fn observe_settled(deadline: u64, now: u64) -> u64 {
        crate::log(format!("latency:{}", now - deadline));
        now - deadline
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExecutorHandle(u32);
const TIMER_EXECUTOR: ExecutorHandle = ExecutorHandle(2);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecutorState { Idle, Running }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecutorResume { Unrouted, UnroutedTo(ExecutorHandle) }
enum ExecutorYield { Idle }
#[derive(Debug)]
struct RunToken;
#[derive(Debug)]
struct ExecutorRun { executor: ExecutorHandle }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LiveJobId(u64);
impl LiveJobId { fn nonce(self) -> u64 { self.0 } }
const JOB: LiveJobId = LiveJobId(77);
#[derive(Debug)]
struct LiveJobNoEffect(LiveJobId);
#[derive(Debug)]
struct LiveJobSettlement(LiveJobId);
#[derive(Debug)]
struct LiveNormalTerminal { exact: bool }
#[derive(Debug)]
struct LiveHostedReplySettlementObservation;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IngressReplyObservation { Acknowledged }
impl LiveHostedReplySettlementObservation {
    unsafe fn after_checked_native_completion(_: &RootReplySlotTable, _: RootReplyIdentity,
        _: IngressReplyObservation) -> Option<Self> { Some(Self) }
}
struct ExecutorFaultBinding;
impl ExecutorFaultBinding {
    unsafe fn from_native(_: ExecutorHandle, _: &u64, _: RootReplyIdentity, _: RootReplyIdentity)
        -> Option<Self> { Some(Self) }
}
struct HostedIngressClaim;
impl HostedIngressClaim {
    unsafe fn after_checked_native_ingress(_: usize, _: ProcessIdentity, _: u64, _: u64, _: u64,
        _: u64, _: RootReplyIdentity) -> Option<Self> { Some(Self) }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootReplySlotState { Used }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyBindingObservation { BoundToTarget }
struct RootReplySlotTable;
impl RootReplySlotTable {
    fn new(_: usize) -> Result<Self, ()> { Ok(Self) }
    fn insert_used(&mut self, cap: u64) -> Result<RootReplyIdentity, ()> { Ok(RootReplyIdentity(cap)) }
    fn state(&self, _: RootReplyIdentity) -> Result<RootReplySlotState, ()> { Ok(RootReplySlotState::Used) }
}
static POOL: RootReplySlotTable = RootReplySlotTable;
unsafe fn wait_reply_pool_ref() -> &'static RootReplySlotTable { &POOL }
mod spawn_hosts {
    pub fn query_component_reply_binding(_: u64, _: u64) -> Result<super::ReplyBindingObservation, ()> {
        Ok(super::ReplyBindingObservation::BoundToTarget)
    }
}
mod sel4_rt {
    pub mod reply_binding {
        pub unsafe fn query_exact_offer(_: u64, _: u64, _: u64) -> Result<bool, ()> { Ok(true) }
    }
}
fn try_box<T>(value: T, _: &[u8]) -> Result<Box<T>, ()> { Ok(Box::new(value)) }

struct Table { state: ExecutorState }
impl Table {
    fn state(&self, _: ExecutorHandle) -> Result<ExecutorState, ()> { Ok(self.state) }
    fn resume(&mut self, _: RunToken, cause: ExecutorResume) -> Result<ExecutorRun, ((), RunToken)> {
        log(format!("resume:{cause:?}"));
        let executor = match cause {
            ExecutorResume::UnroutedTo(executor) => executor,
            // A plain Unrouted resume would select the first idle worker, the processor one.
            ExecutorResume::Unrouted => ExecutorHandle(1),
        };
        self.state = ExecutorState::Running;
        Ok(ExecutorRun { executor })
    }
    fn bind_fault(&mut self, _: &ExecutorRun, binding: ExecutorFaultBinding)
        -> Result<(), ((), ExecutorFaultBinding)> { log("bind-fault"); Ok(()) }
    fn accept_yield(&mut self, run: ExecutorRun, _: ExecutorYield) -> Result<RunToken, ((), ExecutorRun)> {
        log("yield"); Ok(RunToken)
    }
    unsafe fn abort_fault_binding_before_native(&mut self, run: ExecutorRun, binding: ExecutorFaultBinding)
        -> Result<RunToken, ((), ExecutorRun, ExecutorFaultBinding)> { log("abort-fault"); Ok(RunToken) }
    fn bind_live_job(&mut self, run: &ExecutorRun, _: &RootReplySlotTable, _: RootReplyIdentity,
        _: &u64, _: HostedIngressClaim) -> Result<LiveJobId, ((), HostedIngressClaim)> {
        log(format!("bind-job:{:?}", run.executor));
        Ok(JOB)
    }
    fn mark_live_job_call_entered(&mut self, _: &ExecutorRun, _: LiveJobId, _: &RootReplySlotTable,
        _: RootReplyIdentity, _: &u64) -> Result<(), ()> {
        if MARK_OK.load(Ordering::Relaxed) { log("mark-entered"); Ok(()) }
        else { log("mark-refused"); Err(()) }
    }
    unsafe fn abort_live_job_before_native(&mut self, run: ExecutorRun, job: LiveJobId,
        _: &RootReplySlotTable, _: RootReplyIdentity, _: &u64)
        -> Result<(RunToken, LiveJobNoEffect), ((), ExecutorRun)> {
        log("abort-job");
        self.state = ExecutorState::Idle;
        Ok((RunToken, LiveJobNoEffect(job)))
    }
    fn accept_live_terminal(&mut self, run: ExecutorRun, terminal: LiveNormalTerminal)
        -> Result<(RunToken, u32), ((), ExecutorRun, LiveNormalTerminal)> {
        if terminal.exact { log("accept-terminal"); Ok((RunToken, 0)) }
        else { log("terminal-quarantined"); Err(((), run, terminal)) }
    }
    fn observe_live_hosted_reply_settlement(&mut self, _: &RunToken, _: ExecutorHandle, job: LiveJobId,
        _: LiveHostedReplySettlementObservation)
        -> Result<LiveJobSettlement, ((), LiveHostedReplySettlementObservation)> {
        log("settlement"); self.state = ExecutorState::Idle; Ok(LiveJobSettlement(job))
    }
}
struct Locals;
impl Locals {
    fn physical_claim_for(&self, _: u64, _: u64, _: ExecutorHandle) -> Result<u64, ()> { Ok(1) }
}
struct Cap(u64);
impl Cap { fn value(&self) -> u64 { self.0 } }
struct WorkerEntryArgs;
struct Worker {
    executor: Option<ExecutorHandle>, identity: Option<u64>, anchor: Option<u64>,
    tcb: Option<Cap>, endpoint: Option<Cap>, reply: Option<Cap>,
    private_reply: Option<RootReplyIdentity>, ingress_claim: Option<u64>,
    entry_args: Option<Box<WorkerEntryArgs>>,
}
struct Supervisor;
impl Supervisor { fn fault_reply(&self) -> Option<u64> { Some(0x44) } }
struct NativeWorkerProbe {
    table: Table, root: Option<RunToken>, locals: Locals, timer: Worker,
    timer_supervisor: Option<Box<Supervisor>>, timer_call: Option<Box<TimerCallOwner>>,
    timer_route_receipts: u64,
    timer_settled: Option<Binding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PublishedTimerTicket(u64);
const TIMER_DUE_REQUEST_INFO: u64 = (0x385 << 12) | 1;
const TIMER_DONE_REPLY_INFO: u64 = 2;
fn publish_ticket(_: &WorkerEntryArgs, ticket: PublishedTimerTicket) -> bool {
    log("publish");
    TICKET_NONCE.compare_exchange(0, ticket.0, Ordering::AcqRel, Ordering::Acquire).is_ok()
}
unsafe fn clear_ticket_after_checked_due(_: &WorkerEntryArgs, ticket: PublishedTimerTicket) -> bool {
    log("clear-after-due");
    TICKET_NONCE.compare_exchange(ticket.0, 0, Ordering::AcqRel, Ordering::Acquire).is_ok()
}
unsafe fn clear_ticket_no_effect(_: &WorkerEntryArgs, ticket: PublishedTimerTicket) -> bool {
    log("clear-no-effect");
    TICKET_NONCE.compare_exchange(ticket.0, 0, Ordering::AcqRel, Ordering::Acquire).is_ok()
}
mod private_transport {
    use super::*;
    pub fn call(_: u64, _: u64, info: u64, nonce: u64) -> (u64, u64, u64) {
        log(format!("call:published={}", TICKET_NONCE.load(Ordering::Acquire) == nonce));
        assert_eq!(info, TIMER_DUE_REQUEST_INFO);
        if CALL_EXACT.load(Ordering::Relaxed) { (TIMER_DONE_REPLY_INFO, 0, nonce) } else { (0, 0, 0) }
    }
    pub unsafe fn checked_normal_terminal(_: ExecutorHandle, job: LiveJobId, _: &u64,
        _: RootReplyIdentity, _: u64, _: u64, _: u64, returned: (u64, u64, u64), expected: u64)
        -> (bool, Option<LiveNormalTerminal>) {
        let exact = returned.0 == expected && returned.2 == job.nonce();
        (exact, Some(LiveNormalTerminal { exact }))
    }
}

#[derive(Debug)]
enum CallsError { Admission, Retain }
unsafe fn bind_timer_due(_: TimerId, job: LiveJobId, _: TimeSnapshot) -> Result<(), CallsError> {
    log("bind-due");
    match BIND_DUE.load(Ordering::Relaxed) {
        0 => { ROW.store(2, Ordering::Relaxed); Ok(()) }
        1 => Err(CallsError::Admission),
        _ => { ROW.store(1, Ordering::Relaxed); Err(CallsError::Retain) }
    }
}
unsafe fn deferred_timer_ticket(_: TimerId, job: LiveJobId) -> Option<PublishedTimerTicket> {
    (ROW.load(Ordering::Relaxed) == 2).then_some(PublishedTimerTicket(job.nonce()))
}
/// The status the interrupted or expired delay returns with.
static RESULT: AtomicU64 = AtomicU64::new(0);
#[derive(Clone, Copy)]
struct TimerReturn(u32);
impl TimerReturn { fn status(self) -> u32 { self.0 } }
mod delay_apc {
    use super::*;
    pub unsafe fn complete(_: &mut ExecNtHandler, caller: Binding) -> TimerReturn {
        assert_eq!(caller, CALLER);
        log("complete");
        TimerReturn(RESULT.load(Ordering::Relaxed) as u32)
    }
}
unsafe fn reply_deferred_timer(_: TimerId, _: LiveJobId, result: TimerReturn)
    -> Result<(), CallsError> {
    assert_eq!(u64::from(result.0), RESULT.load(Ordering::Relaxed));
    log("hosted-reply"); Ok(())
}
unsafe fn finish_acknowledged_deferred_timer_reply(_: TimerId, _: LiveJobId) -> Result<bool, CallsError> {
    Ok(true)
}
unsafe fn finish_deferred_timer(_: TimerId, settlement: LiveJobSettlement)
    -> Result<Waiter, (CallsError, LiveJobSettlement)> {
    log("finish-timer"); ROW.store(3, Ordering::Relaxed); Ok(Waiter { deadline: Deadline(60) })
}
unsafe fn reoffer_timer_due_no_effect(_: TimerId, receipt: LiveJobNoEffect)
    -> Result<(), (CallsError, LiveJobNoEffect)> {
    log("reoffer");
    if REOFFER_OK.load(Ordering::Relaxed) { ROW.store(0, Ordering::Relaxed); Ok(()) }
    else { Err((CallsError::Retain, receipt)) }
}
"#;

const TESTS: &str = r#"
fn reset() -> (NativeWorkerProbe, ExecNtHandler) {
    LOG.lock().unwrap().clear();
    OUT.lock().unwrap().clear();
    BIND_DUE.store(0, Ordering::Relaxed);
    MARK_OK.store(true, Ordering::Relaxed);
    CALL_EXACT.store(true, Ordering::Relaxed);
    REOFFER_OK.store(true, Ordering::Relaxed);
    TICKET_NONCE.store(0, Ordering::Relaxed);
    ROW.store(0, Ordering::Relaxed);
    DELAY_WOKEN_COUNT.store(0, Ordering::Relaxed);
    let worker = Worker {
        executor: Some(TIMER_EXECUTOR), identity: Some(1), anchor: Some(1),
        tcb: Some(Cap(0x20)), endpoint: Some(Cap(0x21)), reply: Some(Cap(0x22)),
        private_reply: Some(RootReplyIdentity(0x22)), ingress_claim: Some(1),
        entry_args: Some(Box::new(WorkerEntryArgs)),
    };
    (NativeWorkerProbe {
        table: Table { state: ExecutorState::Idle }, root: Some(RunToken), locals: Locals,
        timer: worker, timer_supervisor: Some(Box::new(Supervisor)), timer_call: None,
        timer_route_receipts: 0, timer_settled: None,
    }, ExecNtHandler { thread_runtime: RuntimeTable, ready_badges: Vec::new() })
}
fn events() -> Vec<String> { LOG.lock().unwrap().clone() }
fn position(name: &str) -> usize {
    events().iter().position(|event| event == name)
        .unwrap_or_else(|| panic!("missing {name} in {:?}", events()))
}
fn lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn success_runs_bind_call_terminal_next_receive_reply_settle_in_order() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    assert!(unsafe { probe.drive_due_timer_call(&mut handler, TimerId) });
    assert_eq!(events(), [
        "resume:UnroutedTo(ExecutorHandle(2))", "bind-fault", "bind-job:ExecutorHandle(2)",
        "bind-due", "publish", "mark-entered", "call:published=true", "accept-terminal",
        "clear-after-due", "complete", "hosted-reply", "settlement", "finish-timer", "badge-ready",
        "latency:40", "csrss-sample:23",
    ]);
    assert_eq!(probe.timer_settled, Some(CALLER),
        "a settled row hands its caller to the termination retry");
    assert!(probe.timer_call.is_none());
    assert!(probe.root.is_some());
    assert_eq!(TICKET_NONCE.load(Ordering::Relaxed), 0);
    assert_eq!(DELAY_WOKEN_COUNT.load(Ordering::Relaxed), 1);
    assert_eq!(handler.ready_badges, [7]);
    assert_eq!(OUT.lock().unwrap().as_str(),
        "[delay-route] pi=3 pid=42 tid=10 badge=7 seq=23 status=0x00000000 latency_100ns=40\n");
}
#[test]
fn an_interrupted_delay_reports_its_real_status() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    RESULT.store(0xC0, Ordering::Relaxed);
    let driven = unsafe { probe.drive_due_timer_call(&mut handler, TimerId) };
    RESULT.store(0, Ordering::Relaxed);
    assert!(driven);
    assert!(OUT.lock().unwrap().contains(" status=0x000000c0 "));
}

#[test]
fn resume_names_the_timer_executor_never_plain_unrouted() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    unsafe { probe.drive_due_timer_call(&mut handler, TimerId) };
    assert_eq!(events()[0], "resume:UnroutedTo(ExecutorHandle(2))");
    assert_eq!(events()[2], "bind-job:ExecutorHandle(2)");
}

#[test]
fn no_hosted_reply_before_the_terminal_is_accepted() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    unsafe { probe.drive_due_timer_call(&mut handler, TimerId) };
    assert!(position("accept-terminal") < position("hosted-reply"));
    assert!(position("clear-after-due") < position("hosted-reply"));
}

#[test]
fn inexact_terminal_keeps_owner_and_ticket_without_reply_or_replay() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    CALL_EXACT.store(false, Ordering::Relaxed);
    assert!(unsafe { probe.drive_due_timer_call(&mut handler, TimerId) });
    assert!(events().contains(&"terminal-quarantined".to_string()));
    assert!(!events().iter().any(|event| event == "hosted-reply" || event.starts_with("clear")));
    assert!(probe.timer_call.is_some(), "the entered owner is retained");
    assert_eq!(TICKET_NONCE.load(Ordering::Relaxed), JOB.nonce(), "the ticket stays published");
    assert!(probe.root.is_none(), "the quarantined run keeps root's token");
    assert!(OUT.lock().unwrap().contains("[delay-route] FAIL terminal-refused"));
    LOG.lock().unwrap().clear();
    CALL_EXACT.store(true, Ordering::Relaxed);
    unsafe { probe.reconcile_active_timer_call(&mut handler) };
    assert!(!unsafe { probe.drive_due_timer_call(&mut handler, TimerId) });
    assert!(events().is_empty(), "no Call replay and no Reply: {:?}", events());
}

#[test]
fn refusal_before_call_restores_waiting_and_clears_ticket_as_no_effect() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    MARK_OK.store(false, Ordering::Relaxed);
    assert!(unsafe { probe.drive_due_timer_call(&mut handler, TimerId) });
    assert_eq!(&events()[4..], ["publish", "mark-refused", "abort-job", "clear-no-effect", "reoffer"]);
    assert_eq!(ROW.load(Ordering::Relaxed), 0, "the row is Waiting again");
    assert_eq!(TICKET_NONCE.load(Ordering::Relaxed), 0);
    assert!(probe.timer_call.is_none());
    assert!(probe.root.is_some());
    assert!(!events().iter().any(|event| event.starts_with("call") || event == "hosted-reply"));
}

#[test]
fn refusal_without_a_claim_aborts_the_job_without_reoffer() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    BIND_DUE.store(1, Ordering::Relaxed);
    assert!(unsafe { probe.drive_due_timer_call(&mut handler, TimerId) });
    assert_eq!(&events()[3..], ["bind-due", "abort-job"]);
    assert!(probe.timer_call.is_none());
    assert!(probe.root.is_some());
}

#[test]
fn refused_reoffer_is_retained_and_retried_next_turn() {
    let _lock = lock();
    let (mut probe, mut handler) = reset();
    BIND_DUE.store(2, Ordering::Relaxed);
    REOFFER_OK.store(false, Ordering::Relaxed);
    assert!(unsafe { probe.drive_due_timer_call(&mut handler, TimerId) });
    assert_eq!(&events()[3..], ["bind-due", "abort-job", "reoffer"]);
    assert!(probe.timer_call.is_some(), "the receipt stays with the owner");
    assert_eq!(ROW.load(Ordering::Relaxed), 1);
    assert!(!unsafe { probe.drive_due_timer_call(&mut handler, TimerId) },
        "no new job while a receipt is held");
    LOG.lock().unwrap().clear();
    REOFFER_OK.store(true, Ordering::Relaxed);
    unsafe { probe.reconcile_active_timer_call(&mut handler) };
    assert_eq!(events(), ["reoffer"]);
    assert_eq!(ROW.load(Ordering::Relaxed), 0);
    assert!(probe.timer_call.is_none());
}
"#;

#[test]
fn native_timer_route_retains_exact_owner_across_worker_effects() {
    let mut source = String::from(STUBS);
    source.push_str(&statement(ROUTE, "const TIMER_ROUTE_RECEIPT_LIMIT"));
    source.push('\n');
    source.push_str("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n");
    for declaration in [
        "enum TimerRoutePhase {",
        "pub(super) struct TimerCallOwner {",
        "fn trace_timer_fail(",
        "impl NativeWorkerProbe {",
    ] {
        source.push_str(&item(ROUTE, declaration).replace("pub(super) ", "").replace("crate::", ""));
        source.push('\n');
    }
    source.push_str(TESTS);
    let directory =
        std::env::temp_dir().join(format!("nt-native-timer-route-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("timer_route.rs");
    let binary = directory.join("timer_route_tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native timer route fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native timer route fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
