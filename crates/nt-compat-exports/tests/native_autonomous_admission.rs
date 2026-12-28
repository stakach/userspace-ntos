//! #709: real retained Reply pool and production autonomous selector/adapter.
//! Physical binding, parent pause and pump effects are fixture boundaries.
use std::{path::Path, process::Command};

const RUNTIME: &str = include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
const SERVICES: &str = include_str!("../../../components/ntos-executive/src/component_ingress_services.rs");
const AUTO_OWNER: &str = include_str!("../../../components/ntos-executive/src/autonomous_continuation.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const ROOT_RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const EXECUTOR_RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const MAINTENANCE: &str = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
fn body(source: &str, marker: &str) -> String {
    let start = source.find(marker).expect(marker);
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 { return source[start..=open + offset].to_owned(); }
            }
            _ => {}
        }
    }
    panic!("unterminated function {marker}");
}
fn rustc(args: &[&str], input: &Path) {
    let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"]).args(args).arg(input).output().unwrap();
    assert!(output.status.success(), "fixture compile failed:\n{}", String::from_utf8_lossy(&output.stderr));
}
#[test]
fn native_autonomous_admission_preserves_calls_and_parent() {
    let dir = std::env::temp_dir().join(format!("ntos-709-autonomous-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    // Entire actual suspension crate, including its only external type's actual source.
    let types = dir.join("libnt_types.rlib");
    rustc(&["--crate-type=rlib", "--crate-name=nt_types", "-o", types.to_str().unwrap()],
        &crates.join("nt-types/src/process_identity.rs"));
    let suspension = dir.join("libnt_component_suspension.rlib");
    rustc(&["--crate-type=rlib", "--crate-name=nt_component_suspension", "--extern",
        &format!("nt_types={}", types.display()), "-o", suspension.to_str().unwrap()],
        &crates.join("nt-component-suspension/src/lib.rs"));
    let runtime = ["pub(crate) enum ProtocolStartFailure {", "impl ProtocolStartFailure {",
        "fn classify_protocol_start_failure<Q>(", "pub(crate) unsafe fn start_autonomous(",
        "pub(crate) unsafe fn admit(", "pub(crate) unsafe fn next_message(",
        "pub(crate) unsafe fn note_autonomous_attempt(", "pub(crate) unsafe fn next_autonomous(",
        "pub(crate) unsafe fn service_autonomous(",
        "pub(crate) unsafe fn service_autonomous_at_root(",
        "pub(crate) unsafe fn autonomous_root_execution_clear(",
        "pub(crate) unsafe fn dispatch(", "pub(crate) unsafe fn current_reply(",
        "pub(crate) unsafe fn running_lane(",
        "pub(crate) unsafe fn local_admission_readiness(", "pub(crate) unsafe fn ready_for_admission("]
        .map(|marker| body(RUNTIME, marker)).join("\n");
    let services = ["pub(crate) unsafe fn resume_service(", "unsafe fn resume_service_identified(",
        "pub(crate) unsafe fn resume_service_exact(", "pub(crate) unsafe fn finish_autonomous(",
        "pub(crate) unsafe fn acknowledged_service_wait_identity(",
        "pub(crate) unsafe fn autonomous_acknowledged_wait_identity("]
        .map(|marker| body(SERVICES, marker)).join("\n");
    let pump = ["pub(super) unsafe fn service_autonomous(", "pub(super) unsafe fn service_autonomous_at_root(",
        "unsafe fn service_autonomous_scoped(", "unsafe fn autonomous_result_finished(", "fn autonomous_result_retained("].map(|marker| body(PUMP, marker)).join("\n");
    let scope = body(ROOT_RECEIVE, "pub(crate) unsafe fn ordinary_autonomous_retirement_scope(");
    let receive_scope = body(ROOT_RECEIVE, "impl ReceiveScope {");
    let settle = body(EXECUTOR_RECEIVE, "fn settle(");
    let rescan = body(MAINTENANCE, "if root_event_consumed {");
    let cursor = RUNTIME.lines().find(|line| line.starts_with("static mut LAST_AUTONOMOUS_ATTEMPT:")).unwrap();
    let root_start = ROOT_RECEIVE.find("// The snapshot journal owns the mounted volume through").unwrap();
    let root = &ROOT_RECEIVE[root_start..];
    let root = &root[root.find("let turns = crate::service_sec_image::parked_turn_snapshot();").unwrap()..root.find("runtime::trace_ifeo_root_receive();").unwrap()];
    let auto_owner = AUTO_OWNER.lines().filter(|line| !line.starts_with("//!"))
        .collect::<Vec<_>>().join("\n");
    let source = format!("{SUPPORT}\n{cursor}\nmod runtime {{ use super::*; pub(super) use super::Error; {RUNTIME_SUPPORT}\n#[derive(Debug)]\n{runtime}\n{services} }}\nmod pump {{ use super::*; mod autonomous_continuation {{ {auto_owner}
    pub(crate) unsafe fn reset_fixture() {{ ROWS.clear(); PUBLISHED=None; PENDING.store(false, Ordering::Release); }} }}
    pub(crate) use autonomous_continuation::*; {pump} }}\n{receive_scope}\n{scope}\n{settle}\nunsafe fn root_autonomous_receive_boundary(scope: ReceiveScope) -> ReceiveOutcome {{ loop {{ {root} return ReceiveOutcome::Empty; }} }}\nunsafe fn no_message_maintenance(root_event_consumed: bool, lp: &mut LoopState, nt_handler: &mut ExecNtHandler) -> ControlFlow<Turn, ()> {{ let (fault_ep, rescan) = (20, true); {rescan} ControlFlow::Continue(()) }}\n{CASES}");
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    rustc(&["--test", "--extern", &format!("nt_component_suspension={}", suspension.display()),
        "-L", &format!("dependency={}",dir.display()), "-o", binary.to_str().unwrap()], &input);
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(), "autonomous fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn refusal_does_not_repeat_the_off_member_receive_selection() {
    let start = PUMP.find("let autonomous = {").unwrap();
    let end = start + PUMP[start..].find("let timer_irq_stage").unwrap();
    let selected = &PUMP[start..end];
    let progressed = selected.find("if progressed {").expect("actual progress gate");
    let retry = selected.find("continue;").expect("progress retry");
    assert!(progressed < retry);
    assert_eq!(selected.matches("continue;").count(), 1);
    assert!(selected[progressed..].trim_start().starts_with("if progressed {"));
}

#[test]
fn off_member_autonomous_receive_retention_is_not_unwrapped() {
    let start = PUMP.find("let autonomous = {").unwrap();
    let end = start + PUMP[start..].find("let timer_irq_stage").unwrap();
    let selected = &PUMP[start..end];
    assert!(!selected.contains(".expect(\"autonomous failure retains"),
        "an exact retained failure must return a typed held-parent outcome before Receive");
}

const SUPPORT: &str = r#"
extern crate alloc;
use nt_component_suspension::*;
use nt_component_suspension::peer_registry::{PeerRegistry, PeerRoute};
use std::ops::ControlFlow;
type Lanes = ComponentSuspensionLanes<(), (), ()>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error { Initialization, PhysicalIdentity, UnknownPeer, Startup, Admission, Retirement, Protocol, Receive, Capacity }
struct Owner { receiver: Option<IngressReceiver<ReceivedMessage>>,
    replacements: Option<IngressReplyPool<ReceivedMessage>>, peers: Option<PeerRegistry>,
    installations: Vec<PeerInstallation> }
static mut OWNER: Option<Owner> = None;
static mut LANES: Option<Lanes> = None;
static mut TERMINATIONS: usize = 0;
static mut TERMINATED_ROUTES: Vec<PeerRoute> = Vec::new();
// The real autonomous adapter is under test. Inject an already-entered nested
// receive outcome at its component_pump_loop boundary; all lane, dispatch and
// retained Reply data below come from the actual suspension crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NestedPumpMode { RestorePending, Quarantined }
static mut NESTED_PUMP_MODE: Option<NestedPumpMode> = None;
// Another chain's parent is parked, with no owner that holds the root's receive.
static mut OTHER_PARENT: bool = false;
// The service of the inner parent has not settled: a restore is a no-effect refusal.
static mut SERVICE_PENDING: bool = false;
static mut LEFT_ORDER: usize = 0;
static mut SEH_BUSY: bool = false;
static mut TIMER_REARMS: usize = 0;
static mut INNER_PARENT: Option<runtime::nested::Parent> = None;
static mut INNER_TICKET: Option<runtime::nested::NestedRestoreTicket> = None;
static mut SEH_RETAINED: Option<(PeerRoute, LaneDispatchIdentity, u64)> = None;
static mut PUMP_ENTRIES: usize = 0;
static mut RESUMED_RECEIVES: usize = 0;
static mut ADOPT_DURING_PUMP: bool = false;
static mut PRE_ADOPTION_REPLY: u64 = 0;
static mut RESTORES: usize = 0;
static mut PARKS: usize = 0;
static mut ENTERED_FAILURE: bool = false;
static mut TERMINATION_RETAINED: bool = false;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopMode { AckExact, AckAlreadyExcluded, UncertainExact, UncertainNoRunning, AckForeign }
static mut STOP_MODE: Option<StopMode> = None;
static mut STOP_EFFECTS: Vec<(PeerRoute, u64)> = Vec::new();
static mut STOPPED_TRANSPORT: Option<StoppedAutonomousTransport> = None;
static mut ROOT_MEMBER: bool = false;
static mut HELD_PARENT: bool = false;
static mut POST_HELD: bool = false;
static mut POST_SELECTOR_CHANGE: bool = false;
static mut ROOT_SELECTOR: u64 = 1;
static mut ROOT_CONTAINMENT_ATTEMPTS: usize = 0;
static mut RECEIVES: usize = 0;
static mut DROPPED_UNRESTORED_PARENTS: usize = 0;
static mut REFUSED_ADMISSION: Option<(PeerRoute, u64)> = None;
static mut ADMISSION_ATTEMPTS: Vec<PeerRoute> = Vec::new();
static mut ADMISSION_REFUSALS: Vec<AdmissionRefusal> = Vec::new();
static mut NATIVE_PEERS: Vec<NativePeer> = Vec::new();
#[derive(Clone, Copy, PartialEq, Eq)]
enum PhysicalSourceKind { Primary, SystemThread { id: u64 } }
#[derive(Clone, Copy)]
struct PhysicalSource { kind: PhysicalSourceKind, tcb: u64, pml4: u64 }
const CT_FAULT: u64 = 6;
static mut START_QUERY: Result<ReplyBindingObservation, u8> = Ok(ReplyBindingObservation::Free);
static mut START_QUERIES: Vec<(u64,u64)> = Vec::new();
static mut RESUME_STATUS: u64 = 0;
static mut COMMIT_RESULT: Result<(),u32> = Ok(());
static mut COMMITS: usize = 0;
static mut RESUMES: Vec<(u64,usize)> = Vec::new();
unsafe fn tcb_resume_r(tcb: u64) -> u64 {
    RESUMES.push((tcb,COMMITS));
    RESUME_STATUS
}
struct NativePeer { route: Option<PeerRoute>, physical: PhysicalSource,
    admission_fence: PeerAdmissionFence, quarantined: bool }
unsafe fn installation_phase(route: PeerRoute) -> PeerInstallationPhase {
    owner().installations.iter().find(|inst| inst.route() == route).unwrap().phase()
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitPhase { Acknowledged, Resumed, Finished, CompletedAcknowledged }
#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitKind { Service, RetainedSemantic }
struct Wait { route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64,
    phase: WaitPhase, kind: WaitKind, semantic_retired: bool }
static mut WAITS: Vec<Wait> = Vec::new();
unsafe fn owner() -> &'static mut Owner { (&mut *core::ptr::addr_of_mut!(OWNER)).as_mut().unwrap() }
unsafe fn lanes() -> &'static mut Lanes { (&mut *core::ptr::addr_of_mut!(LANES)).as_mut().unwrap() }
unsafe fn resolve(route: PeerRoute, _: bool) -> Option<PhysicalSource> {
    (&*core::ptr::addr_of!(NATIVE_PEERS)).iter().find(|p| p.route == Some(route)).map(|p|p.physical)
}
unsafe fn physical_source(route: PeerRoute) -> Result<PhysicalSource, Error> {
    resolve(route, false).ok_or(Error::PhysicalIdentity)
}
unsafe fn wait_exact(route: PeerRoute, dispatch: LaneDispatchIdentity, reply: u64, token: u64)
    -> Option<&'static mut Wait> {
    (&mut *core::ptr::addr_of_mut!(WAITS)).iter_mut().find(|w| w.route == route &&
        w.dispatch == dispatch && w.reply == reply && w.token == token)
}
fn trace_service_wait_owner(_: &[u8], _: &Wait, _: Option<()>) {}
fn trace_ps_create_event(_: &[u8], _: PeerRoute, _: u64, _: u64) {}
fn autonomous_failure_diag(_: PeerRoute, _: &[u8]) {}
fn pump_wall_state_diag(_: &PumpChannel, _: PumpLoopOutcome) {}
fn free(_: u64) -> Result<ReplyBindingObservation, u8> { Ok(ReplyBindingObservation::Free) }
fn bound(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> { Ok(ReplyBindingObservation::BoundToTarget) }
#[derive(Clone, Copy)]
struct PumpChannel { route: PeerRoute, reply_cap: u64 }
// Exact root scheduling/selector/held-owner witnesses are controlled fixture boundaries.
// The real ordinary scope, root receive gate, executor settle and consumed rescan branch run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiveScope { Isolated, OrdinaryExecutor, HeldExecutor, FileEntryZwWait(u64), QueuedZwWait(u64), QueuedFileEntryZwWait { claim:u64, file:u64, queued:Option<u64> } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutonomousServiceProgress { Idle, Progressed, RootContained, ParentRetained(runtime::nested::NestedRestoreTicket), ParentQuarantined(runtime::nested::NestedRestoreTicket), ParentAcquireRetained, RootRetained, RootFenced }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiveOutcome {
    Empty, RetainedFailure(ReceiveRetention), AutonomousContained,
    Message(Received), OuterBoundary(()), PageBusy(()), RetainedZwWaitReady(ReceiveScope), HeldRootCall,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiveRetention { AutonomousRetirement }
impl ReceiveRetention { fn name(self)->&'static [u8] { b"autonomous-retirement" } }
fn print_str(_: &[u8]) {}
mod executive_ingress {
    pub(crate) use super::{AutonomousServiceProgress, ordinary_autonomous_retirement_scope, ReceiveOutcome};
}
mod executor {
    pub fn root_scheduling_witness() -> Option<()> { unsafe { (!super::ROOT_MEMBER).then_some(()) } }
}
struct HandoffGate;
impl HandoffGate { fn admits_unrelated_work(&self) -> bool { true } }
static mut HANDOFF_GATE: HandoffGate = HandoffGate;
mod root_reply_park {
    pub type RootSelectorObservation = u64;
    pub unsafe fn observe_root_selector() -> u64 { super::ROOT_SELECTOR }
}
type Received = (u64,u64,u64,u64,u64,u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Turn { Rescan, Next, Exit }
#[derive(Default)] struct Gate;
impl Gate { fn clear(&mut self) {} }
#[derive(Default)] struct ParkedTurns;
impl ParkedTurns {
    unsafe fn retained_zw_wait_receipt_exact(&self, _: ReceiveScope) -> bool { false }
}
#[derive(Default)] struct Ingress {
    parked_turns: ParkedTurns,
    receive_page_progress: Gate, receive_page_holder_ingress: Gate,
    pending_page_busy: Option<()>, receive_boundary: Option<()>,
}
struct ExecNtHandler;
#[derive(Default)] struct LoopExit { stop: u64, stop_ssn: u64, receipt: Option<&'static [u8]> }
impl LoopExit { fn record(&mut self, receipt: &'static [u8]) { self.receipt = Some(receipt); } }
struct Msg { badge:u64, mi:u64, m0:u64, m1:u64, m2:u64, m3:u64 }
struct LoopState { ingress: Ingress, exit: LoopExit, msg: Msg }
mod component_resume {
    pub fn trace_hook_root_receive_outcome(_: &super::ReceiveOutcome) {}
}
mod nt_status {
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(-1);
        pub fn raw(self) -> i32 { self.0 }
    }
}
unsafe fn page_busy_turn(_: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: ()) -> Turn { unreachable!() }
struct TimerArm;
impl TimerArm { fn owner_available(&self) -> bool { true } }
fn delay_timer_rearm(_: &ExecNtHandler) -> TimerArm { TimerArm }
unsafe fn run_due_component_pass(_: &mut ExecNtHandler, _: &mut LoopExit) -> ControlFlow<Turn> { ControlFlow::Continue(()) }
struct Local { reply_main_slot: std::sync::atomic::AtomicU64 }
fn local() -> &'static Local {
    static LOCAL: Local = Local { reply_main_slot: std::sync::atomic::AtomicU64::new(0) };
    &LOCAL
}
use std::sync::atomic::{Ordering, AtomicBool, AtomicU64};
unsafe fn receive(_: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _:u64,
                 reply: impl FnOnce()->u64) -> ControlFlow<Turn, Received> {
    assert_eq!(reply(), 0);
    RECEIVES += 1;
    ControlFlow::Continue((101,102,103,104,105,106))
}
mod writable_fs { pub mod volume_owner { pub fn owns_volume() -> bool { false } } }
struct PumpMessage;
impl PumpMessage { fn from_received(_: ReceivedMessage) -> Self { Self } }
#[derive(Clone, Copy, Default)]
struct PumpLoopOutcome { callback_suspended: bool, provider_wait_suspended: bool,
    lpc_wait_suspended: bool, completed: bool, reply_cap: u64,
    nested_restore_yield: Option<runtime::nested::NestedRestoreTicket>,
    nested_restore_quarantined: Option<runtime::nested::NestedRestoreTicket>,
    nested_restore_seh_retained: bool, nested_child_work: Option<()>,
    provider_wait_capture_refusal: Option<()>, scheduler_yielded: bool,
    service_wait_yield: Option<()>, maintenance_yield: Option<()>,
    gui_copyout_reply: Option<()>, gui_copyout_pending: Option<()> }
impl PumpLoopOutcome { fn receive_yield(&self)->Option<()> { None } fn provider_wait_suspended(&self)->bool { self.provider_wait_suspended } }
type PumpResult = PumpLoopOutcome;
fn pump_result_from_outcome_scoped(_: &PumpChannel, mut result: PumpLoopOutcome, reply:u64, autonomous_owner:bool)->PumpResult { assert!(autonomous_owner); result.reply_cap=reply; result }
#[derive(Clone,Copy)] enum NestedParentRestoreOutcome { Restored, Retryable, Quarantined }
#[derive(Clone,Copy)] enum ReceiveContinueError { BusyNoEffect, Refused(u32) }
static mut CLOCK_100NS:u64=1;
fn monotonic_time_100ns()->u64 { unsafe { CLOCK_100NS } }
mod allocator { pub fn enter_durable() {} }
mod nt_time {
    use super::*;
    pub struct CoalescedRetryWake { deadline:AtomicU64, notified:AtomicBool }
    impl CoalescedRetryWake {
        pub const fn new()->Self { Self{deadline:AtomicU64::new(0),notified:AtomicBool::new(false)} }
        pub fn publish(&self, deadline:u64) { self.deadline.store(deadline,Ordering::Release); self.notified.store(false,Ordering::Release); }
        pub fn next_deadline(&self, pending:bool)->Option<u64> { (pending&&!self.notified.load(Ordering::Acquire)).then(||self.deadline.load(Ordering::Acquire)) }
        pub fn due_for_outer_with_clock(&self,pending:bool,clock:impl FnOnce()->u64)->bool { pending && clock()>=self.deadline.load(Ordering::Acquire) }
        pub fn wake_due(&self,now:u64,pending:bool)->bool { pending && now>=self.deadline.load(Ordering::Acquire) && !self.notified.swap(true,Ordering::AcqRel) }
    }
}
unsafe fn component_pump_restore_nested_parent(ch:&PumpChannel,result:&PumpResult)->Result<NestedParentRestoreOutcome,u32> {
    let ticket=result.nested_restore_yield.ok_or(1u32)?;
    assert!(runtime::nested::ticket_matches_channel(ticket,ch.route,result.reply_cap));
    if SERVICE_PENDING { return Ok(NestedParentRestoreOutcome::Retryable); }
    let mut parent=INNER_PARENT.take();
    assert_eq!(parent.as_ref().map(runtime::nested::Parent::ticket),Some(ticket));
    runtime::nested::restore(&mut parent).map_err(|_|1u32)?;
    Ok(NestedParentRestoreOutcome::Restored)
}
unsafe fn component_pump_continue_autonomous_restore_receive(ch:&PumpChannel,result:&PumpResult)->Result<PumpResult,ReceiveContinueError> {
    let dispatch=runtime::dispatch(ch.route).unwrap();
    assert_eq!(lanes().running(),Some(ch.route.identity().lane));
    assert_eq!(runtime::current_reply(ch.route),Ok(result.reply_cap));
    assert_eq!(ch.reply_cap,result.reply_cap,
        "the retained channel must carry the adopted Reply, not its entry Reply");
    assert_eq!(SEH_RETAINED,Some((ch.route,dispatch,result.reply_cap)));
    RESUMED_RECEIVES+=1;
    owner().receiver.as_mut().unwrap().reply_stored(ch.route,dispatch,lanes(),bound,
        |_|IngressReplyObservation::Acknowledged).unwrap();
    runtime::finish_autonomous(ch.route).unwrap();
    Ok(PumpResult{completed:true,reply_cap:result.reply_cap,..Default::default()})
}
mod nt_user_host { pub mod component_pump {
    pub struct ComponentPumpAccounting;
    impl ComponentPumpAccounting { pub fn new(_: bool) -> Self { Self } }
} }
mod driver_client_fault {
    pub unsafe fn enter_unknown() {}
    pub unsafe fn leave(_: &super::PumpChannel) {}
}
mod hosted_seh_pump {
    use super::*;
    pub struct SehPump { retained: bool }
    impl SehPump {
        pub fn retained(&self) -> bool { self.retained }
        pub fn mark_retained(&mut self) { self.retained = true; }
    }
    pub struct SehLease { pub pump: SehPump, route: PeerRoute, dispatch: LaneDispatchIdentity }
    impl SehLease {
        pub fn claim(ch: &PumpChannel, reply: u64, _: bool) -> Option<Self> {
            unsafe {
                if runtime::current_reply(ch.route).ok()? != reply { return None; }
                let dispatch = runtime::dispatch(ch.route).ok()?;
                Some(Self { pump: SehPump { retained: false }, route: ch.route, dispatch })
            }
        }
        pub fn busy(_: PeerRoute, _: LaneDispatchIdentity, _: u64) -> bool { unsafe { SEH_BUSY } }
        pub fn finish(&mut self, ch: &PumpChannel, reply: u64, _: bool) -> bool {
            unsafe {
                if self.pump.retained() {
                    assert_eq!(ch.route, self.route);
                    // Mirror only the exact retained exception ownership at this native boundary.
                    // Actual SehLease::finish retains an active pump even for a fenced wall.
                    SEH_RETAINED = Some((self.route, self.dispatch, reply));
                }
                true
            }
        }
    }
}
unsafe fn component_pump_loop(ch: &PumpChannel, _: PumpMessage, reply: &mut u64,
    _: nt_user_host::component_pump::ComponentPumpAccounting,
    seh: &mut hosted_seh_pump::SehPump, _: bool) -> PumpLoopOutcome {
    PUMP_ENTRIES += 1;
    if let Some(mode) = NESTED_PUMP_MODE {
        // The enclosing autonomous worker has itself parked inside its receive.
        // The inner row already owns the exact worker dispatch and Reply. The
        // inner child has returned a typed nested outcome, not a terminal wall.
        assert_eq!(lanes().running(), Some(ch.route.identity().lane));
        if ADOPT_DURING_PUMP {
            // Same real retained Call/Reply handoff as production interim adoption: ACK old
            // Call, capture and retain new physical Call, then adopt its bound Reply under
            // the unchanged dispatch epoch before entering the inner physical park.
            let dispatch=runtime::dispatch(ch.route).unwrap();
            let old=*reply;
            PRE_ADOPTION_REPLY=old;
            let state=owner();
            let receiver=state.receiver.as_mut().unwrap();
            receiver.reply_stored(ch.route,dispatch,lanes(),bound,
                |_|IngressReplyObservation::Acknowledged).unwrap();
            let incoming=receiver.reply();
            assert_ne!(incoming,old);
            receiver.begin_receive_for_owner(lanes(),IngressExecutionOwner::Dispatch(dispatch)).unwrap();
            receiver.capture(ReceivedMessage::new(ch.route.badge(),1,[303,0,0,0],
                IpcBufferSnapshot::capture(|_|0))).ok().unwrap();
            receiver.resolve(IngressReceiveDisposition::Call).ok().unwrap();
            let pool=state.replacements.as_mut().unwrap();
            pool.insert(ComponentIngress::new(20,45).unwrap(),receiver,lanes(),free).ok().unwrap();
            pool.retain(receiver,lanes(),state.peers.as_mut().unwrap(),ch.route.badge(),free,bound).unwrap();
            let mut displaced=None;
            receiver.adopt_interim_call(ch.route,dispatch,incoming,lanes(),state.peers.as_mut().unwrap(),
                &mut displaced, |_,candidate| Ok::<_,u8>(if candidate==old {
                    ReplyBindingObservation::Free
                } else {
                    assert_eq!(candidate,incoming);
                    ReplyBindingObservation::BoundToTarget
                })).unwrap();
            pool.insert(displaced.unwrap(),receiver,lanes(),free).ok().unwrap();
            *reply=incoming;
            assert_eq!(runtime::dispatch(ch.route),Ok(dispatch));
            assert_eq!(runtime::current_reply(ch.route),Ok(incoming));
        }
        let inner = runtime::nested::park_current().unwrap().unwrap();
        let ticket = inner.ticket();
        assert_eq!(ticket.reply, *reply);
        assert_eq!(ticket.dispatch, runtime::dispatch(ch.route).unwrap());
        runtime::nested::set_phase(ticket, if mode==NestedPumpMode::RestorePending {2}else{3});
        INNER_TICKET = Some(ticket);
        INNER_PARENT = Some(inner);
        seh.mark_retained();
        return PumpLoopOutcome { callback_suspended: false, provider_wait_suspended: false,
            lpc_wait_suspended: false, completed: false,
            nested_restore_yield: (mode == NestedPumpMode::RestorePending).then_some(ticket),
            nested_restore_quarantined: (mode == NestedPumpMode::Quarantined).then_some(ticket),
            nested_restore_seh_retained: mode == NestedPumpMode::RestorePending, ..Default::default() };
    }
    let successful = !ENTERED_FAILURE;
    if successful {
        owner().receiver.as_mut().unwrap().reply_stored(ch.route, runtime::dispatch(ch.route).unwrap(),
            lanes(), bound, |_| IngressReplyObservation::Acknowledged).unwrap();
        runtime::finish_autonomous(ch.route).unwrap();
    }
    PumpLoopOutcome { callback_suspended: false, provider_wait_suspended: false,
        lpc_wait_suspended: false, completed: successful, nested_restore_yield: None,
        nested_restore_quarantined: None, nested_restore_seh_retained: false, ..Default::default() }
}
mod ipc_message { pub fn preserving_received<R>(run: impl FnOnce() -> R) -> R { run() } pub struct SavedMessageBuffer; impl SavedMessageBuffer { pub fn capture() -> Self { Self } } }
mod service_sec_image {
    use super::*;
    pub unsafe fn component_execution_lane_is_idle(lane: LaneHandle) -> bool { lanes().phase(lane) == Ok(LanePhase::Idle) }
    pub struct Snapshot { pub add_device_exclusive: bool, pub queued_callback_exclusive: bool }
    pub fn parked_turn_snapshot() -> Snapshot { Snapshot { add_device_exclusive: false, queued_callback_exclusive: false } }
    pub unsafe fn component_execution_is_busy() -> bool { lanes().execution_busy() }
    pub unsafe fn rearm_registered_active_delay_timer() { TIMER_REARMS += 1; }
    pub fn held_settlement_owner() -> Option<()> { unsafe { HELD_PARENT.then_some(()) } }
}
mod driver_launch {
    use super::*;
    pub unsafe fn autonomous_pump_channel(route: PeerRoute) -> Option<PumpChannel> {
        Some(PumpChannel { route, reply_cap: runtime::current_reply(route).ok()? })
    }
    pub enum HeldAutonomousRetirement { SharedRetired, Retryable(runtime::AutonomousRetirementKey), Quarantined(runtime::AutonomousRetirementKey), RefusedNoEffect }
    pub unsafe fn terminate_failed_autonomous_service_held(route:PeerRoute,_:runtime::nested::NestedRestoreTicket)->HeldAutonomousRetirement {
        match terminate_failed_autonomous_service_scoped(route,false) {
            AutonomousRetirementOutcome::SharedRetired=>HeldAutonomousRetirement::SharedRetired,
            _=>HeldAutonomousRetirement::Quarantined(runtime::AutonomousRetirementKey{route}),
        }
    }
    pub unsafe fn retry_held_autonomous_retirement(key:runtime::AutonomousRetirementKey,_:runtime::nested::NestedRestoreTicket)->HeldAutonomousRetirement {HeldAutonomousRetirement::Quarantined(key)}
    pub enum AutonomousRetirementOutcome { SharedRetired, RootContained, Retained }
    pub unsafe fn terminate_failed_autonomous_service_scoped(
        route: PeerRoute, root_containment: bool,
    ) -> AutonomousRetirementOutcome {
        use AutonomousRetirementOutcome::*;
        TERMINATIONS += 1;
        TERMINATED_ROUTES.push(route);
        if root_containment { ROOT_CONTAINMENT_ATTEMPTS += 1; }
        if let Some(mode) = STOP_MODE {
            // Real installation retirement ledger. Only the synchronous native Stop
            // invocation itself is the fixture boundary, including unresolved return.
            let requested = route;
            let stopping = if mode == StopMode::AckForeign {
                owner().installations.iter().find(|inst| inst.route() != requested).unwrap().route()
            } else { requested };
            let row = (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS)).iter_mut()
                .find(|row| row.route == Some(stopping)).unwrap();
            let state = owner();
            let peers = state.peers.as_mut().unwrap();
            let installation = state.installations.iter_mut()
                .find(|inst| inst.route() == stopping).unwrap();
            row.admission_fence.attempt_retirement(|| installation.begin_retirement(
                peers, stopping.identity().domain, stopping.identity().domain_generation, lanes(),
            )).unwrap();
            row.quarantined = true;
            let acknowledged = !matches!(mode, StopMode::UncertainExact | StopMode::UncertainNoRunning);
            let stop = installation.retire_effect(peers, lanes(), |effect| {
                assert_eq!(effect, PeerRetirementEffect::StopExecutor(stopping.identity().executor));
                STOP_EFFECTS.push((stopping, stopping.identity().executor));
                if acknowledged { Ok(()) } else { Err(9u8) }
            });
            assert_eq!(stop.is_ok(), acknowledged);
            if mode == StopMode::AckAlreadyExcluded && root_containment {
                let dispatch = lanes().active_dispatch_identity(requested.identity().lane).unwrap().unwrap();
                let reply = lanes().binding(requested.identity().lane).unwrap().reply_object;
                STOPPED_TRANSPORT = Some(installation.quarantine_stopped_autonomous_dispatch(
                    peers, lanes(), dispatch, reply).unwrap());
            }
            if mode == StopMode::UncertainNoRunning {
                // An unrelated already-parked execution witness does not prove native Stop.
                let reply = lanes().binding(requested.identity().lane).unwrap().reply_object;
                lanes().suspend_running(requested.identity().lane, reply, 999).unwrap();
            }
            if root_containment && acknowledged && stopping == requested {
                if STOPPED_TRANSPORT.is_none() {
                    let dispatch = lanes().active_dispatch_identity(requested.identity().lane).unwrap().unwrap();
                    let reply = lanes().binding(requested.identity().lane).unwrap().reply_object;
                    STOPPED_TRANSPORT = Some(installation.quarantine_stopped_autonomous_dispatch(
                        peers, lanes(), dispatch, reply).unwrap());
                }
                assert!(!lanes().execution_busy());
                if POST_HELD { HELD_PARENT = true; }
                if POST_SELECTOR_CHANGE { ROOT_SELECTOR += 1; }
                return RootContained;
            }
            return Retained; // Shared Call/Reply retirement remains incomplete in every mode.
        }
        // Physical containment sink, no fabricated successful ACK.
        if lanes().running() == Some(route.identity().lane) {
            lanes().suspend_running(route.identity().lane, runtime::current_reply(route).unwrap(), 999).unwrap();
        }
        if TERMINATION_RETAINED {
            // Exact physical stop is an explicit sink. The Call/Reply and native
            // semantic retirement are still retained, and cannot be re-admitted.
            (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS)).iter_mut()
                .find(|row| row.route == Some(route)).unwrap().quarantined = true;
            return Retained;
        }
        SharedRetired
    }
}
mod spawn_hosts {
    use super::*;
    pub(crate) use crate::pump::{autonomous_continuation_parent_current, autonomous_continuation_parent_due, redrive_autonomous_continuation, redrive_autonomous_roots, autonomous_root_chain_fenced, autonomous_continuation_due, autonomous_continuation_wake_due};
    pub fn query_component_reply_binding(tcb: u64, reply: u64) -> Result<ReplyBindingObservation, u8> {
        unsafe { START_QUERIES.push((tcb,reply)); START_QUERY }
    }
    pub mod shared_pump { use super::*;
        pub unsafe fn service_autonomous(route: PeerRoute) -> Result<AutonomousServiceProgress, Error> { crate::pump::service_autonomous(route) }
        pub unsafe fn service_autonomous_at_root(route: PeerRoute) -> Result<AutonomousServiceProgress, Error> {
            crate::pump::service_autonomous_at_root(route)
        }
    }
}
"#;
const RUNTIME_SUPPORT: &str = r#"
    pub fn receive_child_pending() -> bool { false }
    pub unsafe fn running_lane_holds_short_lock() -> bool { false }
    pub unsafe fn running_lane_may_not_pause() -> bool { false }
    pub fn channel_route(channel:&PumpChannel)->Result<Option<PeerRoute>,Error>{Ok(Some(channel.route))}
    // The actual pool determines typed refusal; only binding queries are simulated.
    pub unsafe fn admit_named(route: PeerRoute) -> Result<LaneDispatchIdentity, Option<AdmissionRefusal>> {
        let state = owner();
        let old = lanes().binding(route.identity().lane).unwrap().reply_object;
        (&mut *core::ptr::addr_of_mut!(ADMISSION_ATTEMPTS)).push(route);
        state.replacements.as_mut().unwrap().admit(state.receiver.as_mut().unwrap(), route,
            lanes(), state.peers.as_ref().unwrap(), 1, 2,
            |_, reply| {
                if REFUSED_ADMISSION == Some((route, reply)) { return Err(0xeeu8); }
                Ok::<_,u8>(if reply == old { ReplyBindingObservation::Free }
                    else { ReplyBindingObservation::BoundToTarget })
            }).map_err(|e| {
                let refusal = e.refusal();
                (&mut *core::ptr::addr_of_mut!(ADMISSION_REFUSALS)).push(refusal);
                Some(refusal)
            })
    }
    pub unsafe fn stored_current_message(route: PeerRoute) -> Result<ReceivedMessage, Error> {
        let reply = current_reply(route)?;
        owner().receiver.as_ref().unwrap().stored_message(route, reply).cloned().map_err(|_| Error::Receive)
    }
    #[derive(Clone,Copy)] pub struct AutonomousRetirementKey { pub route:PeerRoute }
    pub unsafe fn held_autonomous_retirement_next_deadline(_:AutonomousRetirementKey,_:nested::NestedRestoreTicket)->Option<u64>{None}
    pub unsafe fn held_autonomous_retirement_due(_:AutonomousRetirementKey,_:nested::NestedRestoreTicket)->bool{false}
    pub mod nested {
        use super::*;
        static mut PHASES: Vec<(NestedRestoreTicket,u8)> = Vec::new();
        static mut LOST_PARENT_PROOF: Option<NestedRestoreTicket> = None;
        pub unsafe fn lose_parent_proof(ticket:NestedRestoreTicket){LOST_PARENT_PROOF=Some(ticket);}
        static mut READY: Vec<Parent> = Vec::new();
        pub unsafe fn reset_fixture(){READY.clear(); PHASES.clear(); LOST_PARENT_PROOF=None;}
        pub unsafe fn any_retained_parent() -> bool { HELD_PARENT || OTHER_PARENT || !PHASES.is_empty() }
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct NestedRestoreTicket { pub lane: LaneHandle, pub reply: u64,
            pub dispatch: LaneDispatchIdentity, route:Option<PeerRoute> }
        impl NestedRestoreTicket { pub fn identity(&self)->Self{*self} pub fn route(&self)->PeerRoute{self.route.unwrap()} pub fn dispatch(&self)->LaneDispatchIdentity{self.dispatch} }
        pub struct Parent { lane: LaneHandle, reply: u64, dispatch: LaneDispatchIdentity, route:Option<PeerRoute>, restored: bool }
        pub type ParkedParentHandle=Parent;
        impl Parent {
            pub fn ticket(&self) -> NestedRestoreTicket {
                NestedRestoreTicket { lane: self.lane, reply: self.reply, dispatch: self.dispatch, route:self.route }
            }
        }
        impl Drop for Parent { fn drop(&mut self) { if !self.restored { unsafe { DROPPED_UNRESTORED_PARENTS += 1; } } } }
        pub enum ServiceParkOutcome { NoRunningLane, Parked(Parent), RefusedNoEffect(Error), Retained(Error) }
        pub unsafe fn park_current_service()->ServiceParkOutcome { match park_current(){Ok(Some(parent))=>ServiceParkOutcome::Parked(parent),Ok(None)=>ServiceParkOutcome::NoRunningLane,Err(error)=>ServiceParkOutcome::Retained(error)} }
        pub unsafe fn park_current() -> Result<Option<Parent>, Error> {
            let Some(lane) = lanes().running() else { return Ok(None) };
            let reply = lanes().binding(lane).unwrap().reply_object;
            let dispatch = lanes().active_dispatch_identity(lane).unwrap().unwrap();
            let route=lanes().peer_route(lane).ok().flatten();
            lanes().suspend_running(lane, reply, 55).unwrap();
            PARKS += 1;
            let parent=Parent { lane, reply, dispatch, route, restored: false };
            PHASES.push((parent.ticket(),0));
            Ok(Some(parent))
        }
        pub unsafe fn phase(ticket:NestedRestoreTicket)->Option<u8>{PHASES.iter().find(|row|row.0==ticket).map(|row|row.1)}
        pub unsafe fn set_phase(ticket:NestedRestoreTicket,phase:u8){PHASES.iter_mut().find(|row|row.0==ticket).unwrap().1=phase;}
        pub unsafe fn retained_autonomous_parent(ticket:NestedRestoreTicket)->bool{LOST_PARENT_PROOF!=Some(ticket)&&matches!(phase(ticket),Some(0|1))}
        pub unsafe fn held_autonomous_parent(ticket:NestedRestoreTicket)->bool{retained_autonomous_parent(ticket) && PHASES.last().is_some_and(|row|row.0==ticket)}
        pub unsafe fn await_service(handle:&Parent)->Result<(),Error>{if phase(handle.ticket())!=Some(0){return Err(Error::Admission)}set_phase(handle.ticket(),1);Ok(())}
        pub unsafe fn quarantine_held_autonomous_parent(handle:&Parent)->Result<(),Error>{set_phase(handle.ticket(),3);Ok(())}
        pub unsafe fn finish_autonomous_service_await(handle:Parent)->Result<NestedRestoreTicket,Parent>{let ticket=handle.ticket(); if phase(ticket)!=Some(1){return Err(handle)} set_phase(ticket,2);READY.push(handle);Ok(ticket)}
        pub unsafe fn retained_autonomous_park_failure(_:PeerRoute,_:LaneDispatchIdentity,_:u64)->Option<NestedRestoreTicket>{None}
        pub unsafe fn restore_in_order(ticket: NestedRestoreTicket) -> bool { pending_ticket(ticket) }
        pub unsafe fn restore_ready_ticket(ticket:NestedRestoreTicket)->bool{!SERVICE_PENDING&&phase(ticket)==Some(2)}
        pub unsafe fn leave_restore_order(ticket:NestedRestoreTicket)->Result<(),Error>{if !pending_ticket(ticket){return Err(Error::Admission)}LEFT_ORDER+=1;Ok(())}
        pub unsafe fn pending_ticket(ticket:NestedRestoreTicket)->bool{matches!(phase(ticket),Some(1|2))}
        pub unsafe fn ticket_matches_channel(ticket:NestedRestoreTicket,route:PeerRoute,reply:u64)->bool{pending_ticket(ticket)&&ticket.route==Some(route)&&ticket.reply==reply&&runtime::dispatch(route)==Ok(ticket.dispatch)}
        pub fn claim_refused(parent:&mut Option<Parent>)->Option<NestedRestoreTicket>{unsafe{let parent=parent.take()?;let ticket=parent.ticket();READY.push(parent);Some(ticket)}}
        pub unsafe fn restore(parent: &mut Option<Parent>) -> Result<(), Error> {
            if let Some(mut parent) = parent.take() {
                assert_eq!(lanes().active_dispatch_identity(parent.lane), Ok(Some(parent.dispatch)));
                lanes().resume_external(parent.lane, parent.reply, 55).unwrap();
                lanes().retire_external_running(parent.lane, parent.reply, 55).unwrap();
                PHASES.retain(|row|row.0!=parent.ticket());
                parent.restored = true;
                RESTORES += 1;
            }
            Ok(())
        }
        pub unsafe fn restore_ready(ticket:NestedRestoreTicket)->Result<(),Error>{let index=READY.iter().position(|parent|parent.ticket()==ticket).ok_or(Error::Admission)?;let mut parent=Some(READY.remove(index));restore(&mut parent)}
    }
"#;

const CASES: &str = r#"
struct Scenario { blocked: PeerRoute, other: PeerRoute, old_dispatch: LaneDispatchIdentity,
    old_reply: u64, next_reply: u64, parent: LaneHandle, parent_dispatch: LaneDispatchIdentity }
unsafe fn stage_route(executor: u64, reply: u64) -> PeerRoute {
    let route = stopped_route(executor,reply);
    runtime::start_autonomous(route,executor+200,1,|| Ok(())).unwrap();
    route
}
unsafe fn stopped_route(executor: u64, reply: u64) -> PeerRoute {
    let peers = owner().peers.as_mut().unwrap();
    let binding = LaneBinding { executor_id: executor, receive_endpoint: 20, reply_object: reply };
    let (_, registration) = lanes().allocate_shared_staged(peers, 1, 2, binding).unwrap();
    // Same installation sequence used by peer_retirement_tests; native cap effects are sinks.
    let mut installation = PeerInstallation::new(registration, executor + 100).ok().unwrap();
    installation.install(|_, _| Ok::<_, u8>(())).unwrap();
    let route = installation.publish(peers, 1, 2, lanes()).unwrap();
    installation.export(peers, 1, 2, lanes(),
        PeerCapabilityDestination { cnode: executor + 200, slot: 6 }, |_, _| Ok::<_, u8>(())).unwrap();
    installation.bind_space(executor + 300, |_| Ok::<_, u8>(())).unwrap();
    owner().installations.push(installation);
    (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS)).push(NativePeer { route: Some(route),
        physical: PhysicalSource { kind: PhysicalSourceKind::SystemThread { id: executor },
            tcb: executor, pml4: executor + 300 },
        admission_fence: PeerAdmissionFence::new(), quarantined: false });
    route
}
unsafe fn queue(route: PeerRoute, value: u64) -> u64 {
    let state = owner();
    let receiver = state.receiver.as_mut().unwrap();
    let reply = receiver.reply();
    receiver.begin_receive(lanes()).unwrap();
    assert!(receiver.capture(ReceivedMessage::new(route.badge(), 1, [value,0,0,0], IpcBufferSnapshot::capture(|_|0))).is_ok());
    receiver.resolve(IngressReceiveDisposition::Call).unwrap();
    state.replacements.as_mut().unwrap().retain(receiver, lanes(), state.peers.as_mut().unwrap(),
        route.badge(), free, bound).unwrap();
    reply
}
unsafe fn reset_routes() {
    START_QUERY = Ok(ReplyBindingObservation::Free);
    START_QUERIES.clear();
    RESUME_STATUS = 0;
    RESUMES.clear();
    COMMITS=0;
    COMMIT_RESULT=Ok(());
    pump::reset_fixture(); runtime::nested::reset_fixture();
    CLOCK_100NS=1; RESUMED_RECEIVES=0; ADOPT_DURING_PUMP=false; PRE_ADOPTION_REPLY=0;
    OWNER = Some(Owner { receiver: Some(IngressReceiver::new(20, 40, 6).unwrap()),
        replacements: Some(IngressReplyPool::new(20, 6).unwrap()), peers: Some(PeerRegistry::new(20, 2)),
        installations: Vec::new() });
    LANES = Some(Lanes::new(3, 4));
    NATIVE_PEERS = Vec::new(); WAITS = Vec::new(); TERMINATIONS=0; PUMP_ENTRIES=0; RESTORES=0; PARKS=0; ENTERED_FAILURE=false;
    REFUSED_ADMISSION = None; ADMISSION_ATTEMPTS = Vec::new(); ADMISSION_REFUSALS = Vec::new();
    // A completed fixture can discard its synthetic inner physical hold only after assertions.
    // This reset occurs before the next scenario's counters and ownership are observed.
    if let Some(inner) = INNER_PARENT.take() { drop(inner); }
    TERMINATION_RETAINED=false; DROPPED_UNRESTORED_PARENTS=0;
    TERMINATED_ROUTES=Vec::new(); NESTED_PUMP_MODE=None; INNER_TICKET=None; SEH_RETAINED=None;
    STOP_MODE=None; STOP_EFFECTS=Vec::new(); STOPPED_TRANSPORT=None;
    OTHER_PARENT=false; SERVICE_PENDING=false; LEFT_ORDER=0; SEH_BUSY=false; TIMER_REARMS=0;
    ROOT_MEMBER=false; HELD_PARENT=false; POST_HELD=false; POST_SELECTOR_CHANGE=false;
    ROOT_SELECTOR=1; ROOT_CONTAINMENT_ATTEMPTS=0; RECEIVES=0;
    LAST_AUTONOMOUS_ATTEMPT = None;
}
unsafe fn scenario(acknowledged: bool, second_ready: bool) -> Scenario {
    reset_routes();
    let blocked = stage_route(10, 30);
    let other = stage_route(11, 31);
    for reply in [41,42,43] {
        let state = owner();
        state.replacements.as_mut().unwrap().insert(ComponentIngress::new(20, reply).unwrap(),
            state.receiver.as_ref().unwrap(), lanes(), free).ok().unwrap();
    }
    let old_reply = queue(blocked, 100);
    let old_dispatch = runtime::admit(blocked).unwrap();
    if acknowledged {
        owner().receiver.as_mut().unwrap().reply_stored(blocked, old_dispatch, lanes(), bound,
            |_|IngressReplyObservation::Acknowledged).unwrap();
        (&mut *core::ptr::addr_of_mut!(WAITS)).push(Wait { route: blocked, dispatch: old_dispatch,
            reply: old_reply, token: 7, phase: WaitPhase::Acknowledged, kind: WaitKind::Service,
            semantic_retired: false });
    }
    lanes().suspend_running(blocked.identity().lane, old_reply, 7).unwrap();
    let next_reply = queue(blocked, 101);
    if second_ready { queue(other, 202); }
    let parent = lanes().allocate(LaneBinding { executor_id: 12, receive_endpoint:21, reply_object: 32 }).unwrap();
    lanes().begin_dispatch(parent, 32).unwrap();
    let parent_dispatch = lanes().active_dispatch_identity(parent).unwrap().unwrap();
    Scenario { blocked, other, old_dispatch, old_reply, next_reply, parent, parent_dispatch }
}
unsafe fn start_worker(route: PeerRoute, cnode: u64, sc: u64)
    -> Result<(),runtime::ProtocolStartFailure> {
    runtime::start_autonomous(route,cnode,sc,|| {
        assert_eq!(START_QUERIES,[(10,30)]);
        assert!(RESUMES.is_empty());
        COMMITS+=1;
        COMMIT_RESULT
    })
}
unsafe fn assert_start_phase(route: PeerRoute, installation: PeerInstallationPhase, lane: LanePhase) {
    assert_eq!(installation_phase(route),installation);
    let handle=route.identity().lane;
    assert_eq!(lanes().phase(handle),Ok(lane));
    assert_eq!(lanes().binding(handle).unwrap().reply_object,30);
    let expected=if lane==LanePhase::Staged { Err(LaneError::InvalidPhase) } else { Ok(None) };
    assert_eq!(lanes().active_dispatch_identity(handle),expected);
    assert_eq!(lanes().running(),None);
}
#[test]
fn native_start_identity_and_space_refusals_do_not_enter_resume() { unsafe {
    reset_routes();
    let route=stopped_route(10,30);
    let source=NATIVE_PEERS.pop().unwrap();
    let stale=start_worker(route,210,1).unwrap_err();
    NATIVE_PEERS.push(source);
    let missing_sc=start_worker(route,210,0).unwrap_err();
    NATIVE_PEERS[0].physical.kind=PhysicalSourceKind::Primary;
    let wrong_kind=start_worker(route,210,1).unwrap_err();
    NATIVE_PEERS[0].physical.kind=PhysicalSourceKind::SystemThread { id: 10 };
    let binding=start_worker(route,211,1).unwrap_err();
    let installation=owner().installations.pop().unwrap();
    let missing_peer=start_worker(route,210,1).unwrap_err();
    owner().installations.push(installation);
    assert!(START_QUERIES.is_empty() && RESUMES.is_empty() && COMMITS==0);
    assert_start_phase(route,PeerInstallationPhase::SpaceBound,LanePhase::Staged);
    for error in [stale,missing_sc,wrong_kind] {
        assert!(matches!(error, runtime::ProtocolStartFailure::NoEffect(Error::PhysicalIdentity)));
    }
    assert!(matches!(binding, runtime::ProtocolStartFailure::NoEffect(Error::Startup)));
    assert!(matches!(missing_peer, runtime::ProtocolStartFailure::NoEffect(Error::UnknownPeer)));
} }
#[test]
fn native_start_busy_or_failed_binding_query_preserves_staged_owner() { unsafe {
    for result in [Err(17),Ok(ReplyBindingObservation::BoundToTarget),
                   Ok(ReplyBindingObservation::BoundElsewhere),Ok(ReplyBindingObservation::Offered)] {
        reset_routes();
        let route=stopped_route(10,30);
        START_QUERY=result;
        let error=start_worker(route,210,1).unwrap_err();
        assert_eq!(START_QUERIES,[(10,30)]);
        assert!(RESUMES.is_empty() && COMMITS==0);
        assert_start_phase(route,PeerInstallationPhase::SpaceBound,LanePhase::Staged);
        assert!(matches!(error, runtime::ProtocolStartFailure::NoEffect(Error::Startup)));
    }
} }
#[test]
fn native_start_refused_commit_preserves_staged_owner_and_exact_status() { unsafe {
    reset_routes();
    let route=stopped_route(10,30);
    COMMIT_RESULT=Err(0xc0000008);
    let result=start_worker(route,210,1);
    assert_eq!(START_QUERIES,[(10,30)]);
    assert!(RESUMES.is_empty(),"a refused publication must never enter Resume");
    assert_eq!(COMMITS,1);
    assert_start_phase(route,PeerInstallationPhase::SpaceBound,LanePhase::Staged);
    assert!(matches!(result, Err(runtime::ProtocolStartFailure::CommitRefused(0xc0000008))));
} }
#[test]
fn native_start_uncertain_resume_preserves_status_and_cannot_replay() { unsafe {
    reset_routes();
    let route=stopped_route(10,30);
    RESUME_STATUS=123;
    let error=start_worker(route,210,1).unwrap_err();
    assert_start_phase(route,PeerInstallationPhase::Resuming,LanePhase::Staged);
    RESUME_STATUS=0;
    let retry=start_worker(route,210,1).unwrap_err();
    assert_start_phase(route,PeerInstallationPhase::Resuming,LanePhase::Staged);
    assert_eq!(START_QUERIES,[(10,30)]);
    assert_eq!(RESUMES,[(10,1)]);
    assert_eq!(COMMITS,1);
    assert!(matches!(error, runtime::ProtocolStartFailure::ResumeUncertain(123)));
    assert!(matches!(retry, runtime::ProtocolStartFailure::NoEffect(Error::Startup)));
} }
#[test]
fn native_start_acknowledges_exactly_one_resume_without_creating_a_dispatch() { unsafe {
    reset_routes();
    let route=stopped_route(10,30);
    start_worker(route,210,1).unwrap();
    let retry=start_worker(route,210,1).unwrap_err();
    assert_start_phase(route,PeerInstallationPhase::ResumeAcknowledged,LanePhase::Idle);
    assert_eq!(START_QUERIES,[(10,30)]);
    assert_eq!(RESUMES,[(10,1)]);
    assert_eq!(COMMITS,1);
    assert!(matches!(retry, runtime::ProtocolStartFailure::NoEffect(Error::Startup)));
} }
unsafe fn assert_parent(s: &Scenario) {
    assert_eq!(lanes().running(), Some(s.parent));
    assert_eq!(lanes().active_dispatch_identity(s.parent), Ok(Some(s.parent_dispatch)));
    assert_eq!(lanes().binding(s.parent).unwrap().reply_object, 32);
    assert_eq!(lanes().external_top(s.parent), Ok(None));
}
unsafe fn assert_preserved(s: &Scenario) {
    assert_parent(s);
    assert_eq!(lanes().active_dispatch_identity(s.blocked.identity().lane), Ok(Some(s.old_dispatch)));
    assert_eq!(lanes().external_top(s.blocked.identity().lane), Ok(Some(7)));
    assert_eq!(lanes().binding(s.blocked.identity().lane).unwrap().reply_object, s.old_reply);
    let (reply, message) = runtime::next_message(s.blocked).unwrap().unwrap();
    assert_eq!((reply, message.word(0)), (s.next_reply, Some(101)));
    assert!(owner().receiver.as_ref().unwrap().excludes_reply(s.old_reply));
}
#[test]
fn selector_skips_busy_lane_and_selects_second_retained_call() { unsafe {
    let s = scenario(false, true);
    assert_eq!(runtime::local_admission_readiness(s.blocked), Ok(Err(AdmissionRefusal::LaneNotIdle)));
    assert_eq!(runtime::local_admission_readiness(s.other), Ok(Ok(())));
    assert_eq!(runtime::next_autonomous().unwrap(), Some(s.other));
    assert_preserved(&s);
} }
#[test]
fn physically_refused_first_idle_peer_does_not_starve_second_ready_peer() { unsafe {
    let s = scenario(true, true);
    // Retire the first peer's exact previous ACK so both Calls are locally admissible.
    let mut parent = runtime::nested::park_current().unwrap();
    assert!(runtime::resume_service_exact(s.blocked, s.old_dispatch, s.old_reply, 7).unwrap());
    runtime::nested::restore(&mut parent).unwrap();
    PARKS = 0; RESTORES = 0;
    ADMISSION_ATTEMPTS = Vec::new(); ADMISSION_REFUSALS = Vec::new();
    let blocked_lane = s.blocked.identity().lane;
    let other_lane = s.other.identity().lane;
    let canonical_reply = runtime::current_reply(s.blocked).unwrap();
    let (other_reply, message) = runtime::next_message(s.other).unwrap().unwrap();
    assert_eq!(message.word(0), Some(202));
    // The live native query for the exact retained incoming Reply refuses repeatedly.
    // Actual ReplyAdmissionError categorizes it, and the real pool never takes the Call.
    REFUSED_ADMISSION = Some((s.blocked, s.next_reply));
    for route in [s.blocked, s.other] {
        assert_eq!(runtime::local_admission_readiness(route), Ok(Ok(())));
    }
    let pool_len = owner().replacements.as_ref().unwrap().len();
    assert_eq!(runtime::service_autonomous(), Ok(AutonomousServiceProgress::Idle));
    assert_eq!(&*core::ptr::addr_of!(ADMISSION_ATTEMPTS), &[s.blocked]);
    assert_eq!(&*core::ptr::addr_of!(ADMISSION_REFUSALS), &[AdmissionRefusal::BindingQueryFailed]);
    assert_eq!(owner().replacements.as_ref().unwrap().len(), pool_len);
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES), (0,0,1,1));
    assert_parent(&s);
    assert_eq!(runtime::current_reply(s.blocked), Ok(canonical_reply));
    assert_eq!(lanes().active_dispatch_identity(blocked_lane), Ok(None));
    assert_eq!(runtime::next_message(s.blocked).unwrap().unwrap().0, s.next_reply);
    assert_eq!(runtime::next_message(s.other).unwrap().unwrap().0, other_reply);

    // The next bounded scheduler selection must reach the independent second Call.
    let progressed = runtime::service_autonomous().unwrap() == AutonomousServiceProgress::Progressed;
    assert!(progressed, "a certified physical refusal cannot monopolize autonomous selection");
    assert_eq!(&*core::ptr::addr_of!(ADMISSION_ATTEMPTS), &[s.blocked, s.other]);
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES), (0,1,2,2));
    assert_parent(&s);
    assert_eq!(lanes().phase(other_lane), Ok(LanePhase::Idle));
    assert!(runtime::next_message(s.other).unwrap().is_none());
    assert_eq!(lanes().active_dispatch_identity(blocked_lane), Ok(None));
    assert_eq!(runtime::current_reply(s.blocked), Ok(canonical_reply));
    let (reply, message) = runtime::next_message(s.blocked).unwrap().unwrap();
    assert_eq!((reply, message.word(0)), (s.next_reply, Some(101)));

    // Round-robin must leave the original retained Call retryable, including a sole peer.
    assert_eq!(runtime::service_autonomous(), Ok(AutonomousServiceProgress::Idle));
    assert_eq!(&*core::ptr::addr_of!(ADMISSION_REFUSALS),
        &[AdmissionRefusal::BindingQueryFailed, AdmissionRefusal::BindingQueryFailed]);
    assert_parent(&s);
    REFUSED_ADMISSION = None;
    assert_eq!(runtime::service_autonomous(), Ok(AutonomousServiceProgress::Progressed));
    assert_eq!(&*core::ptr::addr_of!(ADMISSION_ATTEMPTS), &[s.blocked, s.other, s.blocked, s.blocked]);
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES), (0,2,4,4));
    assert_parent(&s);
    assert_eq!(lanes().phase(blocked_lane), Ok(LanePhase::Idle));
    assert!(runtime::next_message(s.blocked).unwrap().is_none());
} }
#[test]
fn removed_last_attempt_falls_back_without_changing_the_retained_peer() { unsafe {
    let s = scenario(true, true);
    // The direct (off-member) pump records the same exact cursor as the root adapter.
    assert_eq!(pump::service_autonomous(s.other), Ok(AutonomousServiceProgress::Progressed));
    assert_eq!(LAST_AUTONOMOUS_ATTEMPT, Some(s.other));
    assert!(runtime::next_message(s.other).unwrap().is_none());
    assert_parent(&s);
    // Model only the peer-list removal after terminal retirement; no pending Call is removed.
    (&mut *core::ptr::addr_of_mut!(NATIVE_PEERS)).retain(|row| row.route != Some(s.other));
    assert_eq!(runtime::next_autonomous().unwrap(), Some(s.blocked));
    assert_eq!(runtime::next_autonomous().unwrap(), Some(s.blocked), "selection is read-only");
    assert_eq!(LAST_AUTONOMOUS_ATTEMPT, Some(s.other));
    assert_preserved(&s);
    assert_eq!(runtime::service_autonomous(), Ok(AutonomousServiceProgress::Progressed));
    assert_eq!(LAST_AUTONOMOUS_ATTEMPT, Some(s.blocked));
    assert_eq!((PUMP_ENTRIES, TERMINATIONS, PARKS, RESTORES), (2,0,2,2));
    assert_parent(&s);
} }
#[test]
fn busy_only_is_not_progress_or_root_spin() { unsafe {
    let s = scenario(false, false);
    assert_eq!(runtime::next_autonomous().unwrap(), None);
    assert_eq!(runtime::service_autonomous(), Ok(AutonomousServiceProgress::Idle));
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES), (0,0,0,0));
    assert_preserved(&s);
} }
#[test]
fn direct_race_refusal_restores_exact_parent_without_terminating() { unsafe {
    let s = scenario(false, false);
    assert_eq!(pump::service_autonomous(s.blocked), Ok(AutonomousServiceProgress::Idle));
    assert_preserved(&s);
    assert_eq!(PARKS, RESTORES);
    assert_eq!((TERMINATIONS, PUMP_ENTRIES), (0,0), "no-effect refusal cannot terminate a worker");
} }
#[test]
fn acknowledged_wait_before_admit_remains_selectable() { unsafe {
    let s = scenario(true, true);
    assert_eq!(runtime::local_admission_readiness(s.blocked), Ok(Err(AdmissionRefusal::LaneNotIdle)));
    assert_eq!(runtime::acknowledged_service_wait_identity(s.blocked, s.old_dispatch), Ok(Some((s.old_reply,7))));
    assert_eq!(runtime::next_autonomous().unwrap(), Some(s.blocked));
    assert_eq!(runtime::service_autonomous(), Ok(AutonomousServiceProgress::Progressed));
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES),(0,1,1,1));
    assert_eq!(lanes().phase(s.blocked.identity().lane), Ok(LanePhase::Idle));
    assert!(runtime::next_message(s.blocked).unwrap().is_none());
    assert_parent(&s);
} }
#[test]
fn stale_acknowledged_epoch_cannot_authorize_a_new_call() { unsafe {
    let s = scenario(false, true);
    (&mut *core::ptr::addr_of_mut!(WAITS)).push(Wait { route: s.blocked,
        dispatch: s.parent_dispatch, reply: s.old_reply, token: 7,
        phase: WaitPhase::Acknowledged, kind: WaitKind::Service, semantic_retired: false });
    assert_eq!(runtime::next_autonomous().unwrap(), Some(s.other));
    assert_eq!(pump::service_autonomous(s.blocked), Ok(AutonomousServiceProgress::Idle));
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES), (0,0,1,1));
    assert_preserved(&s);
} }
#[test]
fn prior_exact_ack_retirement_counts_as_progress_when_next_admission_refuses() { unsafe {
    let s = scenario(true, false);
    let state = owner();
    let pool = state.replacements.as_mut().unwrap();
    let mut cap = 60;
    while pool.len() < pool.capacity() {
        pool.insert(ComponentIngress::new(20, cap).unwrap(), state.receiver.as_ref().unwrap(),
            lanes(), free).ok().unwrap();
        cap += 1;
    }
    assert_eq!(pump::service_autonomous(s.blocked), Ok(AutonomousServiceProgress::Progressed));
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES),(0,0,1,1));
    assert_eq!(lanes().phase(s.blocked.identity().lane), Ok(LanePhase::Idle));
    assert_eq!(runtime::next_message(s.blocked).unwrap().unwrap().0, s.next_reply);
    assert_parent(&s);
} }
#[test]
fn running_resumed_wait_is_owned_by_its_existing_retry() { unsafe {
    let s = scenario(true, false);
    lanes().finish_dispatch(s.parent, 32).unwrap();
    let lane = s.blocked.identity().lane;
    lanes().resume_external(lane, s.old_reply, 7).unwrap();
    lanes().retire_external_running(lane, s.old_reply, 7).unwrap();
    wait_exact(s.blocked,s.old_dispatch,s.old_reply,7).unwrap().phase=WaitPhase::Resumed;
    assert_eq!(runtime::next_autonomous().unwrap(), None);
    assert_eq!(pump::service_autonomous(s.blocked), Ok(AutonomousServiceProgress::Idle));
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES), (0,0,0,0));
    assert_eq!(lanes().running(), Some(lane));
    assert_eq!(lanes().active_dispatch_identity(lane), Ok(Some(s.old_dispatch)));
    assert_eq!(runtime::next_message(s.blocked).unwrap().unwrap().0, s.next_reply);
} }
#[test]
fn idle_other_executes_and_entered_failure_containment_is_preserved() { unsafe {
    let s = scenario(false, true);
    ENTERED_FAILURE = true;
    assert_eq!(pump::service_autonomous(s.other), Ok(AutonomousServiceProgress::Progressed));
    assert_eq!((TERMINATIONS, PUMP_ENTRIES, PARKS, RESTORES),(1,1,1,1));
    assert_preserved(&s);
    assert_eq!(DROPPED_UNRESTORED_PARENTS,0);
} }
#[test]
fn typed_inner_restore_does_not_retire_the_enclosing_autonomous_worker() { unsafe {
    for mode in [NestedPumpMode::RestorePending, NestedPumpMode::Quarantined] {
        let s = scenario(false, true);
        NESTED_PUMP_MODE = Some(mode);
        // If implementation incorrectly invokes retirement, retain the Call rather than hide
        // the bug by granting synthetic completion in the terminal sink.
        TERMINATION_RETAINED = true;
        let result = std::panic::catch_unwind(|| pump::service_autonomous(s.other));
        assert!(result.is_ok(), "typed inner restore must retain the entered outer continuation");
        let progress=result.unwrap().unwrap();
        let outer=match (mode,progress) {
            (NestedPumpMode::RestorePending,AutonomousServiceProgress::ParentRetained(ticket))=>ticket,
            (NestedPumpMode::Quarantined,AutonomousServiceProgress::ParentQuarantined(ticket))=>ticket,
            _=>panic!("unexpected nested progress: {progress:?}"),
        };
        assert_eq!(outer.lane,s.parent);
        let inner = INNER_TICKET.expect("entered exact nested restore");
        assert_eq!(inner.lane, s.other.identity().lane);
        assert_eq!(runtime::dispatch(s.other), Ok(inner.dispatch));
        assert_eq!(runtime::current_reply(s.other), Ok(inner.reply));
        assert_eq!(SEH_RETAINED, Some((s.other, inner.dispatch, inner.reply)));
        assert_eq!(&*core::ptr::addr_of!(TERMINATED_ROUTES), &[],
            "a typed held-child continuation must not Stop the enclosing autonomous worker");
        assert_eq!((PUMP_ENTRIES, PARKS, RESTORES), (1,2,0));
        assert_eq!(lanes().active_dispatch_identity(s.parent), Ok(Some(s.parent_dispatch)));
        assert_eq!(lanes().binding(s.parent).unwrap().reply_object,32);
        assert_eq!(lanes().external_top(s.parent), Ok(Some(55)));
        assert_eq!(lanes().external_top(inner.lane), Ok(Some(55)));
        assert_eq!(lanes().running(), None);
        assert_eq!(owner().receiver.as_ref().unwrap().stored_reply_acknowledged(
            s.other, inner.dispatch, inner.reply), Ok(false));
        assert_eq!(installation_phase(s.other), PeerInstallationPhase::ResumeAcknowledged);
        assert_eq!(DROPPED_UNRESTORED_PARENTS,0,
            "the enclosing continuation still owes its own original parent restore");
        if mode == NestedPumpMode::RestorePending {
            assert!(pump::autonomous_continuation_parent_due(outer));
            // The parent's owner may take one step per root turn: the lane must not run on (#1264).
            assert!(pump::redrive_autonomous_continuation(Some(outer)));
            assert_eq!((RESTORES,RESUMED_RECEIVES),(1,1));
            assert_eq!(runtime::running_lane(), None);
            assert_eq!(runtime::nested::phase(outer),Some(2));
            assert!(!pump::autonomous_continuation_parent_due(outer));
            runtime::nested::restore_ready(outer).unwrap();
            assert_parent(&s);
            assert_eq!((TERMINATIONS,PUMP_ENTRIES,RESTORES),(0,1,2));
        } else {
            assert!(!pump::autonomous_continuation_parent_due(outer));
            assert!(!pump::redrive_autonomous_continuation(Some(outer)));
            assert_eq!((RESTORES,RESUMED_RECEIVES),(0,0));
        }
    }
} }
#[test]
fn continued_autonomous_channel_uses_actual_adopted_reply() { unsafe {
    let s=scenario(false,true);
    NESTED_PUMP_MODE=Some(NestedPumpMode::RestorePending);
    ADOPT_DURING_PUMP=true;
    let AutonomousServiceProgress::ParentRetained(outer)=pump::service_autonomous(s.other).unwrap() else {panic!("expected exact retained parent")};
    let inner=INNER_TICKET.unwrap();
    assert_ne!(inner.reply,PRE_ADOPTION_REPLY);
    assert_eq!(runtime::current_reply(s.other),Ok(inner.reply));
    assert!(pump::redrive_autonomous_continuation(Some(outer)));
    assert_eq!((RESTORES,RESUMED_RECEIVES,TERMINATIONS),(1,1,0));
    runtime::nested::restore_ready(outer).unwrap();
    assert_parent(&s);
} }
#[test]
fn lost_canonical_parent_proof_fences_owned_service_await() { unsafe {
    let s=scenario(false,true);
    NESTED_PUMP_MODE=Some(NestedPumpMode::RestorePending);
    let AutonomousServiceProgress::ParentRetained(outer)=pump::service_autonomous(s.other).unwrap() else {panic!("expected exact retained parent")};
    assert!(pump::autonomous_continuation_parent_current(outer));
    runtime::nested::lose_parent_proof(outer);
    assert!(runtime::nested::pending_ticket(outer), "legacy ServiceAwait row remains observable");
    assert!(!pump::autonomous_continuation_parent_current(outer));
    assert!(pump::autonomous_continuation_parent_fenced(outer),
        "the exact continuation still owns the lost parent proof; generic restore is forbidden");
    assert!(!pump::redrive_autonomous_continuation(Some(outer)));
    assert_eq!((RESTORES,RESUMED_RECEIVES,TERMINATIONS),(0,0,0));
} }
#[test]
fn refused_autonomous_wall_retirement_retains_the_exact_parked_parent() { unsafe {
    let s = scenario(false, true);
    ENTERED_FAILURE = true;
    TERMINATION_RETAINED = true;
    let result = pump::service_autonomous(s.other);
    assert!(matches!(result,Ok(AutonomousServiceProgress::ParentQuarantined(_))), "unfinished child retains exact parent");
    assert_eq!((TERMINATIONS,PUMP_ENTRIES,PARKS,RESTORES),(1,1,1,0));
    let lane=s.other.identity().lane;
    let reply=lanes().binding(lane).unwrap().reply_object;
    let dispatch=lanes().active_dispatch_identity(lane).unwrap().unwrap();
    assert_eq!(owner().receiver.as_ref().unwrap().stored_reply_acknowledged(s.other,dispatch,reply),Ok(false));
    assert_eq!(lanes().active_dispatch_identity(s.parent),Ok(Some(s.parent_dispatch)));
    assert_eq!(lanes().running(),None);
    assert_eq!(DROPPED_UNRESTORED_PARENTS,0,
        "a still-Parked parent is not transferred to root by Drop; retain the exact handle");
} }
#[test]
fn root_no_held_acknowledged_stop_may_release_only_the_exact_execution_witness() { unsafe {
    for mode in [StopMode::AckExact, StopMode::AckAlreadyExcluded] {
        let s = scenario(false, true);
        lanes().finish_dispatch(s.parent,32).unwrap();
        ENTERED_FAILURE=true;
        STOP_MODE=Some(mode);
        let result=std::panic::catch_unwind(||root_autonomous_receive_boundary(ReceiveScope::OrdinaryExecutor));
        assert!(result.is_ok(), "a proven stopped and excluded root-origin route is recoverable");
        let outcome = result.unwrap();
        assert_eq!(outcome, ReceiveOutcome::AutonomousContained,
            "the actual root gate returns containment once, before another Receive");
        assert_eq!(ROOT_CONTAINMENT_ATTEMPTS, 1);
        assert!(STOPPED_TRANSPORT.is_some());
        let mut lp = LoopState {
            ingress: Ingress::default(), exit: LoopExit::default(),
            msg: Msg { badge: 1, mi: 2, m0: 3, m1: 4, m2: 5, m3: 6 },
        };
        let mut handler = ExecNtHandler;
        assert_eq!(settle(&mut lp.ingress, &mut handler, &mut lp.exit, outcome),
                   ControlFlow::Break(Turn::Rescan));
        assert_eq!(RECEIVES, 0);
        assert_eq!(no_message_maintenance(true, &mut lp, &mut handler), ControlFlow::Break(Turn::Next));
        assert_eq!(RECEIVES, 1);
        assert_eq!((lp.msg.badge, lp.msg.mi, lp.msg.m0, lp.msg.m1, lp.msg.m2, lp.msg.m3),
                   (101,102,103,104,105,106));
        assert_eq!(lp.exit.receipt, None);
        assert_eq!((&*core::ptr::addr_of!(STOP_EFFECTS)).as_slice(),
                   &[(s.other, s.other.identity().executor)]);
        assert_eq!(installation_phase(s.other),
                   PeerInstallationPhase::Retiring(PeerRetirementPhase::Stopped));
        assert!(!lanes().execution_busy());
        let lane=s.other.identity().lane;
        assert_eq!(lanes().phase(lane),Ok(LanePhase::Quarantined));
        let dispatch=lanes().active_dispatch_identity(lane).unwrap().unwrap();
        let reply=lanes().binding(lane).unwrap().reply_object;
        assert_eq!(owner().receiver.as_ref().unwrap().stored_reply_acknowledged(s.other,dispatch,reply),Ok(false));
        assert_eq!(owner().peers.as_ref().unwrap().resolve(s.other.badge()), None);
        assert_eq!((TERMINATIONS,PUMP_ENTRIES,PARKS,RESTORES),(1,1,0,0));
        assert_eq!(lanes().active_dispatch_identity(s.blocked.identity().lane),Ok(Some(s.old_dispatch)));
    }
} }
#[test]
fn root_no_held_uncertain_or_foreign_stop_never_allows_fresh_receive() { unsafe {
    for mode in [StopMode::UncertainExact, StopMode::UncertainNoRunning, StopMode::AckForeign] {
        let s = scenario(false, true);
        lanes().finish_dispatch(s.parent,32).unwrap();
        ENTERED_FAILURE=true;
        STOP_MODE=Some(mode);
        let result=std::panic::catch_unwind(||root_autonomous_receive_boundary(ReceiveScope::OrdinaryExecutor));
        assert!(result.is_ok(), "retained root-origin failure is a typed containment boundary");
        let outcome = result.unwrap();
        assert_eq!(outcome, ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement));
        assert!(STOPPED_TRANSPORT.is_none());
        let mut ingress = Ingress::default();
        let mut exit = LoopExit::default();
        assert_eq!(settle(&mut ingress, &mut ExecNtHandler, &mut exit, outcome),
                   ControlFlow::Break(Turn::Exit));
        assert_eq!(RECEIVES, 0);
        let stopped=if mode==StopMode::AckForeign {s.blocked} else {s.other};
        assert_eq!((&*core::ptr::addr_of!(STOP_EFFECTS)).as_slice(),
                   &[(stopped, stopped.identity().executor)]);
        assert_eq!(installation_phase(stopped), PeerInstallationPhase::Retiring(
            if mode==StopMode::AckForeign {PeerRetirementPhase::Stopped} else {PeerRetirementPhase::Stopping}));
        let lane=s.other.identity().lane;
        let dispatch=lanes().active_dispatch_identity(lane).unwrap().unwrap();
        let reply=lanes().binding(lane).unwrap().reply_object;
        assert_eq!(owner().receiver.as_ref().unwrap().stored_reply_acknowledged(s.other,dispatch,reply),Ok(false));
        assert_eq!(lanes().running(), if mode==StopMode::UncertainNoRunning {None} else {Some(lane)});
        assert_eq!((TERMINATIONS,PUMP_ENTRIES,PARKS,RESTORES),(1,1,0,0));
    }
} }
#[test]
fn ordinary_containment_requires_same_root_selector_and_scope_after_stop() { unsafe {
    for change_selector in [false, true] {
        let s = scenario(false, true);
        lanes().finish_dispatch(s.parent,32).unwrap();
        ENTERED_FAILURE = true;
        STOP_MODE = Some(StopMode::AckExact);
        POST_HELD = !change_selector;
        POST_SELECTOR_CHANGE = change_selector;
        assert_eq!(root_autonomous_receive_boundary(ReceiveScope::OrdinaryExecutor),
                   ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement));
        assert!(STOPPED_TRANSPORT.is_some());
        assert_eq!(ROOT_CONTAINMENT_ATTEMPTS, 1);
        assert_eq!(RECEIVES, 0);
    }
} }
#[test]
fn isolated_and_nonroot_paths_do_not_authorize_root_containment() { unsafe {
    for isolated in [false,true] {
        let s = scenario(false, true);
        lanes().finish_dispatch(s.parent,32).unwrap();
        ENTERED_FAILURE = true;
        STOP_MODE = Some(StopMode::AckExact);
        ROOT_MEMBER = !isolated;
        let scope = if isolated { ReceiveScope::Isolated } else { ReceiveScope::OrdinaryExecutor };
        let result = std::panic::catch_unwind(||root_autonomous_receive_boundary(scope));
        assert_eq!(result.unwrap(), ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement));
        assert_eq!(ROOT_CONTAINMENT_ATTEMPTS, 0);
        assert!(STOPPED_TRANSPORT.is_none());
        assert_eq!(RECEIVES, 0);
    }
} }
#[test]
fn root_chain_waits_for_its_service_while_another_parent_is_parked() { unsafe {
    let s = scenario(false, true);
    lanes().finish_dispatch(s.parent,32).unwrap();
    NESTED_PUMP_MODE = Some(NestedPumpMode::RestorePending);
    OTHER_PARENT = true;
    SERVICE_PENDING = true;
    assert_eq!(root_autonomous_receive_boundary(ReceiveScope::OrdinaryExecutor),
        ReceiveOutcome::AutonomousContained,
        "the root goes on with an ordinary turn while the thread waits for its service");
    assert_eq!((TERMINATIONS,PUMP_ENTRIES,PARKS,RESTORES),(0,1,1,0));
    assert_eq!(LEFT_ORDER, 1, "older parents need not wait for this chain");
    assert!(!pump::autonomous_root_chain_fenced());
    // Refused without effect: one try, then not before the next deadline.
    assert_eq!(pump::redrive_autonomous_roots(), 0);
    assert_eq!(pump::redrive_autonomous_roots(), 0);
    assert!(!pump::autonomous_root_chain_fenced());
    assert_eq!((RESTORES,RESUMED_RECEIVES), (0,0));
    // The thread's lane is held, so the root may enter other providers meanwhile.
    assert_eq!(runtime::running_lane(), None);
    // The service settled: the next root turn restores and receives, before any deadline.
    SERVICE_PENDING = false;
    SEH_BUSY = true;
    assert_eq!(pump::redrive_autonomous_roots(), 0);
    assert_eq!(runtime::running_lane(), None, "refused before the lane could run");
    SEH_BUSY = false;
    assert_eq!(pump::redrive_autonomous_roots(), 1);
    assert_eq!((RESTORES,RESUMED_RECEIVES,TERMINATIONS), (1,1,0));
    assert_eq!(runtime::running_lane(), None);
    assert_eq!(pump::redrive_autonomous_roots(), 0);
    assert_eq!((RESTORES,RESUMED_RECEIVES), (1,1), "one entered chain, one completion");
} }
#[test]
fn root_chain_from_a_receive_without_a_turn_arms_its_deadline() { unsafe {
    for (scope, outcome, rearms) in [(ReceiveScope::Isolated, ReceiveOutcome::Empty, 1),
        (ReceiveScope::HeldExecutor, ReceiveOutcome::AutonomousContained, 0)] {
        let s = scenario(false, true);
        lanes().finish_dispatch(s.parent,32).unwrap();
        NESTED_PUMP_MODE = Some(NestedPumpMode::RestorePending);
        SERVICE_PENDING = true;
        assert_eq!(root_autonomous_receive_boundary(scope), outcome);
        assert_eq!((TIMER_REARMS,TERMINATIONS,PUMP_ENTRIES), (rearms,0,1));
    }
} }
#[test]
fn uncertain_root_chain_stops_the_root() { unsafe {
    let s = scenario(false, true);
    lanes().finish_dispatch(s.parent,32).unwrap();
    NESTED_PUMP_MODE = Some(NestedPumpMode::Quarantined);
    assert_eq!(root_autonomous_receive_boundary(ReceiveScope::OrdinaryExecutor),
        ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement));
    assert!(pump::autonomous_root_chain_fenced());
    assert_eq!(pump::redrive_autonomous_roots(), 0);
    assert_eq!((RESTORES,RESUMED_RECEIVES,LEFT_ORDER), (0,0,0));
} }
#[test]
fn retained_autonomous_wall_at_the_root_is_not_a_panic_or_receive() { unsafe {
    let s = scenario(false, true);
    lanes().finish_dispatch(s.parent,32).unwrap();
    ENTERED_FAILURE=true;
    TERMINATION_RETAINED=true;
    let result=std::panic::catch_unwind(||root_autonomous_receive_boundary(ReceiveScope::OrdinaryExecutor));
    assert!(result.is_ok(), "actual root receive gate must contain the retained retirement");
    assert!(matches!(result.unwrap(),ReceiveOutcome::RetainedFailure(_)),
        "no new Receive is safe while the exact entered retirement is retained");
    assert_eq!((TERMINATIONS,PUMP_ENTRIES,PARKS,RESTORES),(1,1,0,0));
} }
"#;
