//! #382 step C, KVM 47771957594: the root exited `queued-callback-reply-receive` (DEVICE_BUSY)
//! after a parked queued-callback turn admitted a Call. Before the Call's reply-receive, the
//! running-lane gate drove `settle_queued_callbacks`, which advanced the callback past the
//! parkable action the turn was parked on: a recorded child step, a retired claim, a newer claim.
//! The receive preparation treated that progress as a failure.
//!
//! The rule: a queued-callback turn parks the root only on a parkable action. Anything else is
//! root work, settled once before the receive exactly as maintenance would, never an exit. Only
//! a proven `Blocked` settlement or a changed owner exits.
//!
//! Compile the production receive preparation with the gate, the queue owner and the turn owner
//! mocked.

use std::process::Command;

const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");

/// The production items the fixture compiles, from their declaration to their closing brace.
const ITEMS: &[&str] = &[
    "enum QueuedSettlement",
    "unsafe fn settle_queued_callbacks_before_receive(",
    "enum QueuedFenceReceive",
    "unsafe fn settle_queued_fence_before_receive(",
    "unsafe fn prepare_receive(",
    "pub(super) unsafe fn receive(",
];

fn item(declaration: &str) -> String {
    let start = RECEIVE.find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}` in receive.rs"));
    let start = RECEIVE[..start].rfind("\n\n").map_or(0, |at| at + 2);
    let end = RECEIVE[start..].find("\n}\n").expect("end of item") + start + 3;
    RECEIVE[start..end].replace("pub(super) ", "pub(crate) ")
}

#[test]
fn queued_turn_progress_is_settled_before_the_receive_not_an_exit() {
    let items: String = ITEMS.iter().map(|declaration| item(declaration) + "\n").collect();
    let maintenance = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
    let restored = maintenance.split_once("let restored_outer =").expect("restored receive").1;
    let restored = restored.split_once("\n    }\n    // Receive ownership").expect("restored block end").0;
    let restored = restored.replace("super::loop_receive::", "");
    let fixture = format!("{SUPPORT}\n{items}\nunsafe fn restored_receive(lp: &mut RestoreLoop, mut nt_handler: &mut ExecNtHandler) -> ControlFlow<Turn, ()> {{ let fault_ep=1; let restored_outer ={restored} ControlFlow::Continue(()) }}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-queued-turn-receive-progress-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "queued turn receive fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "queued turn receive regression:\n{}{}",
        stdout, String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("test result: ok. 16 passed"), "every case ran:\n{stdout}");
}

const SUPPORT: &str = r#"
use std::ops::ControlFlow;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Next, Exit, Rescan }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiveScope { Isolated, OrdinaryExecutor, HeldExecutor, FileEntryZwWait(u64), QueuedZwWait(u64), QueuedFileEntryZwWait { claim:u64, file:u64, queued:Option<u64> } }

/// What the queue owner selects for the root now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    /// The parked turn's own claim needs its child: parkable.
    NeedsChild,
    /// The turn's child step is recorded: the root must resume it.
    RecordedStep,
    /// The turn's claim retired: its turn must end.
    Retired,
    /// A newer claim needs its child and has no turn yet.
    Newer,
    /// A File pump newer than the turn's claim is unsettled and waits on its own native
    /// completion. (A refused terminal ACK has no completion; it quarantines, #652.)
    InnerFilePending,
    /// The turn's child yielded and the root owes it a restore retry: parkable.
    RetryRestore,
    /// The retried restore resumed the turn's child, which took a scheduler yield: it still
    /// owns the running dispatch, and the root owes it the next turn, not an idle receive.
    ChildYielded,
}

/// No settlement fault arises in this fixture (#382 S3a).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SettlementFault {}
impl SettlementFault {
    const fn reason(self) -> &'static [u8] { match self {} }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectPumpSettlement { Settled, AwaitingLocalChild, RetryableRestore, Retained, Blocked, Fault(SettlementFault) }

struct State {
    pagein: bool,
    fence: bool,
    turns: usize,
    action: Action,
    script: Vec<(Action, ConnectPumpSettlement)>,
    effects: Vec<&'static str>,
}
static STATE: Mutex<State> = Mutex::new(State {
    pagein: false, fence: false, turns: 0, action: Action::NeedsChild, script: Vec::new(), effects: Vec::new(),
});
fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|poison| poison.into_inner())
}
fn effect(name: &'static str) { state().effects.push(name); }
static FILE_ENTRY_SCOPE: Mutex<Option<bool>>=Mutex::new(None);
static QUEUED_ZW_SCOPE: Mutex<Option<ReceiveScope>>=Mutex::new(None);
static RETAINED_READY: Mutex<bool>=Mutex::new(false);
static LAST_SCOPE: Mutex<Option<ReceiveScope>>=Mutex::new(None);
unsafe fn prepare_parked_file_entry_receive(_: &mut ParkedTurns, _: &ExecNtHandler)->Option<bool> {
    let selected=*FILE_ENTRY_SCOPE.lock().unwrap();
    if selected.is_some(){effect("file-entry-arm");}
    selected
}


#[derive(Default)] struct ParkedTurns;
impl ParkedTurns {
    fn file_entry_receive_pending(&self)->bool { false }
    fn file_entry_receive_token(&self)->Option<u64> {
        (*FILE_ENTRY_SCOPE.lock().unwrap()==Some(true)).then_some(73)
    }
    unsafe fn queued_zw_wait_receive_scope(&self)->Result<Option<ReceiveScope>,()> { Ok(*QUEUED_ZW_SCOPE.lock().unwrap()) }
    /// The wake record (#382 step D) is not under test: a parked receive may block.
    unsafe fn receive_blocks(&mut self) -> bool { true }
    unsafe fn observe_park(&mut self) { effect("observe-park"); }
}
#[derive(Default)] struct Gate;
impl Gate { fn clear(&mut self) {} }
#[derive(Default)] struct Ingress { parked_turns: ParkedTurns, receive_page_progress: Gate, receive_page_holder_ingress: Gate }
#[derive(Default)] struct Msg { badge:u64,mi:u64,m0:u64,m1:u64,m2:u64,m3:u64 }
#[derive(Default)] struct RestoreLoop { ingress:Ingress, exit:LoopExit, msg:Msg }
type Received = (u64,u64,u64,u64,u64,u64);
use std::sync::atomic::{AtomicU64, Ordering};
struct Local { reply_main_slot: AtomicU64 }
static LOCAL: Local = Local { reply_main_slot:AtomicU64::new(0) };
fn local()->&'static Local { &LOCAL }
mod component_resume {
    pub fn run_outer(_: *mut super::ExecNtHandler) { super::effect("outer"); }
    pub fn pass_due_now(_: *mut super::ExecNtHandler) -> bool { false }
}
mod executive_ingress {
    use super::*;
    pub(crate) use super::ReceiveScope;
    pub enum ReceiveOutcome { Empty, HeldRootCall, Message(Received), RetainedFailure(()),
        AutonomousContained, RetainedZwWaitReady(ReceiveScope), AutonomousRootRetained(()),
        PageBusy(()), OuterBoundary(()) }
    pub fn handles(_:u64)->bool{true}
    pub unsafe fn receive_waiting(_:u64,_:bool,scope:ReceiveScope)->ReceiveOutcome{
        *LAST_SCOPE.lock().unwrap()=Some(scope);
        effect("physical-receive");
        if *RETAINED_READY.lock().unwrap()
            && matches!(scope,ReceiveScope::FileEntryZwWait(_) | ReceiveScope::QueuedZwWait(_)
                | ReceiveScope::QueuedFileEntryZwWait{..})
        { ReceiveOutcome::RetainedZwWaitReady(scope) }
        else{ReceiveOutcome::Message((7,8,9,10,11,12))}
    }
}
fn settle(_: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit,
    outcome:executive_ingress::ReceiveOutcome)->ControlFlow<Turn,Received>{
    match outcome{
        executive_ingress::ReceiveOutcome::Message(m)=>ControlFlow::Continue(m),
        executive_ingress::ReceiveOutcome::RetainedZwWaitReady(_)=>ControlFlow::Break(Turn::Rescan),
        _=>ControlFlow::Break(Turn::Exit),
    }
}
unsafe fn page_busy_turn(_: &mut Ingress,_:&mut ExecNtHandler,_:&mut LoopExit,_:())->Turn{Turn::Exit}

struct ExecNtHandler;
#[derive(Default)]
struct LoopExit { stop: u64, stop_ssn: u64, reason: Option<&'static [u8]> }
impl LoopExit {
    fn record(&mut self, reason: &'static [u8]) { self.reason = Some(reason); }
    fn record_receive_stop(&mut self, _: nt_user_host::receive_stop_receipt::ReceiveStopReceipt) {
        panic!("no Receive child page-in")
    }
}
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; pub fn raw(self) -> i32 { 0x80000011u32 as i32 } }
}

struct Snapshot { add_device_exclusive: bool, queued_callback_exclusive: bool }
fn parked_turn_snapshot() -> Snapshot {
    Snapshot { add_device_exclusive: false, queued_callback_exclusive: state().fence }
}
unsafe fn drive_running_lane(_: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit)
    -> ControlFlow<Turn, ()>
{
    effect("gate");
    ControlFlow::Continue(())
}
unsafe fn prepare_parked_add_device_receive(_: &mut ParkedTurns, _: &ExecNtHandler) -> bool {
    panic!("no AddDevice")
}
/// Production refuses any turn not parked on its own parkable action.
unsafe fn queued_callback_turn_can_park(_: &ParkedTurns) -> bool {
    let state = state();
    state.turns != 0 && matches!(state.action, Action::NeedsChild | Action::RetryRestore)
}
mod nt_driver_start {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ParkedWait { ChildCall, RestoreRetry }
}
unsafe fn queued_callback_turn_wait(_: &ParkedTurns) -> Option<nt_driver_start::ParkedWait> {
    let state = state();
    if state.turns == 0 { return None; }
    match state.action {
        Action::NeedsChild => Some(nt_driver_start::ParkedWait::ChildCall),
        Action::RetryRestore => Some(nt_driver_start::ParkedWait::RestoreRetry),
        _ => None,
    }
}
unsafe fn prepare_parked_queued_callback_receive(turns: &mut ParkedTurns, _: &ExecNtHandler) -> bool {
    effect("prepare-queued");
    queued_callback_turn_can_park(turns)
}
/// A retained owner's receive still arms the root's polled owners (#656).
unsafe fn prepare_parked_retained_receive(_: &mut ParkedTurns, _: &ExecNtHandler) -> bool {
    effect("prepare-retained");
    true
}
unsafe fn prepare_service_receive(_: &mut ExecNtHandler) -> bool {
    effect("service-receive");
    true
}
/// The ready-now decision (#656) is tested by `native_parked_turn_owner`.
unsafe fn parked_receive_blocks(ingress: &mut Ingress, _: &ExecNtHandler) -> bool {
    ingress.parked_turns.receive_blocks()
}
unsafe fn settle_queued_callbacks() -> ConnectPumpSettlement {
    effect("settle");
    let mut state = state();
    let (action, settlement) = state.script.remove(0);
    state.action = action;
    settlement
}
struct ParkedRootQueuedCallbackPermit;
impl ParkedRootQueuedCallbackPermit {
    fn retained() -> Option<Self> {
        matches!(state().action,
            Action::NeedsChild | Action::Newer | Action::RetryRestore | Action::ChildYielded)
            .then_some(Self)
    }
}
/// Production asks the lane owner whether the yielded child still owns the running dispatch.
unsafe fn queued_child_yield_owns_dispatch(_: &ParkedRootQueuedCallbackPermit) -> bool {
    effect("child-yield");
    state().action == Action::ChildYielded
}
unsafe fn ensure_queued_callback_root_turn(_: &mut ParkedTurns, _: &ParkedRootQueuedCallbackPermit) -> bool {
    effect("ensure");
    let mut state = state();
    if state.action == Action::Newer {
        state.turns += 1;
        state.action = Action::NeedsChild;
    }
    true
}
unsafe fn settle_parked_queued_callback_turn(_: &mut ParkedTurns) -> bool {
    effect("settle-turn");
    let mut state = state();
    if state.action == Action::Retired {
        state.turns -= 1;
        state.fence = false;
    }
    true
}
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer {
        pub fn capture() -> Self { crate::effect("capture"); Self }
    }
}
mod native_image_pagein_work { pub fn owns_receive_child() -> bool { crate::state().pagein } }
mod receive_child_pagein {
    pub fn prepare_receive() -> Result<(), ()> { crate::effect("pagein-shot"); Ok(()) }
}
mod nt_user_host { pub mod receive_stop_receipt {
    pub enum ReceiveStopReceipt { PageInShot(()) }
}}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub fn receive_child_pending() -> bool { crate::state().pagein }
}}}}
"#;

const CASES: &str = r#"
static TEST_LOCK: Mutex<()> = Mutex::new(());

/// One receive preparation for a parked queued turn, for both the plain and reply paths.
fn prepare(
    action: Action,
    script: &[(Action, ConnectPumpSettlement)],
) -> [(ControlFlow<Turn, (bool, ReceiveScope)>, Option<&'static [u8]>, Vec<&'static str>); 2] {
    [false, true].map(|reply| {
        {
            let mut state = state();
            state.pagein = false;
            state.fence = true;
            state.turns = 1;
            state.action = action;
            state.script = script.to_vec();
            state.effects.clear();
        }
        let mut ingress = Ingress::default();
        let mut exit = LoopExit::default();
        let flow = unsafe { prepare_receive(&mut ingress, &mut ExecNtHandler, &mut exit, reply) };
        assert!(state().script.is_empty(), "every scripted settlement ran");
        let effects = std::mem::take(&mut state().effects);
        if let ControlFlow::Continue((_, scope)) = &flow {
            let expected = if effects.contains(&"service-receive") {
                ReceiveScope::OrdinaryExecutor
            } else {
                // A parked turn's receive is still the executor's own (#727 7e).
                ReceiveScope::HeldExecutor
            };
            assert_eq!(*scope, expected);
        }
        (flow, exit.reason, effects)
    })
}

fn proceeds(flow: &ControlFlow<Turn, (bool, ReceiveScope)>) -> bool { matches!(flow, ControlFlow::Continue(_)) }

// #780. The selected child has already parked its Reply with the page-in row. The
// callback needs the child and the storage timer must wake it before any callback retry.
#[test]
fn owned_pagein_arms_its_shot_with_the_callback_still_parked() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let mut ingress = Ingress::default();
    let mut exit = LoopExit::default();
    for action in [Action::NeedsChild, Action::RetryRestore] {
        {
            let mut state = state();
            state.fence = true;
            state.turns = 1;
            state.action = action;
            state.pagein = true;
            state.script.clear();
            state.effects.clear();
        }
        let flow = unsafe { prepare_receive(&mut ingress, &mut ExecNtHandler, &mut exit, false) };
        assert_eq!(flow, ControlFlow::Continue((true, ReceiveScope::Isolated)));
        assert_eq!(state().effects, ["gate", "pagein-shot"]);
        state().pagein = false;
    }
}

#[test]
fn exact_nonqueued_file_entry_wait_receives_in_scoped_hold() {
    let _guard=TEST_LOCK.lock().unwrap_or_else(|poison|poison.into_inner());
    {
        let mut s=state();s.pagein=false;s.fence=false;s.turns=0;s.effects.clear();
    }
    let mut ingress=Ingress::default();
    let mut exit=LoopExit::default();
    *FILE_ENTRY_SCOPE.lock().unwrap()=Some(true);
    let ready=unsafe{prepare_receive(&mut ingress,&mut ExecNtHandler,&mut exit,false)};
    *FILE_ENTRY_SCOPE.lock().unwrap()=None;
    assert_eq!(ready,ControlFlow::Continue((true,ReceiveScope::FileEntryZwWait(73))),
        "a retained File entry parent must not fall through ordinary root receive");
    assert_eq!(state().effects,["gate","file-entry-arm"]);
}
#[test]
fn stale_held_file_receipt_cannot_fall_through_ordinary_receive() {
    let _guard=TEST_LOCK.lock().unwrap_or_else(|poison|poison.into_inner());
    {
        let mut s=state();s.pagein=false;s.fence=false;s.turns=0;s.effects.clear();
    }
    let mut ingress=Ingress::default();
    let mut exit=LoopExit::default();
    *FILE_ENTRY_SCOPE.lock().unwrap()=Some(false);
    let ready=unsafe{prepare_receive(&mut ingress,&mut ExecNtHandler,&mut exit,false)};
    *FILE_ENTRY_SCOPE.lock().unwrap()=None;
    assert_eq!(ready,ControlFlow::Break(Turn::Exit),"a refused exact hold cannot authorize ordinary receive");
    assert_eq!(state().effects,["gate","file-entry-arm"]);
}
fn restored_case(file:Option<bool>,queued:Option<ReceiveScope>,ready:bool,child:bool)
    -> (ControlFlow<Turn,()>,Option<ReceiveScope>,u64,Vec<&'static str>)
{
    let _guard=TEST_LOCK.lock().unwrap_or_else(|poison|poison.into_inner());
    {
        let mut s=state();
        s.pagein=child;s.fence=queued.is_some();s.turns=usize::from(queued.is_some());
        s.action=Action::InnerFilePending;s.script.clear();s.effects.clear();
        if queued.is_some(){s.script.push((Action::InnerFilePending,ConnectPumpSettlement::Retained));}
    }
    *FILE_ENTRY_SCOPE.lock().unwrap()=file;
    *QUEUED_ZW_SCOPE.lock().unwrap()=queued;
    *RETAINED_READY.lock().unwrap()=ready;
    *LAST_SCOPE.lock().unwrap()=None;
    let mut lp=RestoreLoop::default();
    let flow=unsafe{restored_receive(&mut lp,&mut ExecNtHandler)};
    let scope=*LAST_SCOPE.lock().unwrap();
    *FILE_ENTRY_SCOPE.lock().unwrap()=None;
    *QUEUED_ZW_SCOPE.lock().unwrap()=None;
    *RETAINED_READY.lock().unwrap()=false;
    state().pagein=false;
    let effects=state().effects.clone();
    (flow,scope,lp.msg.badge,effects)
}
#[test]
fn restored_outer_file_successor_keeps_exact_receipt(){
    let (flow,scope,_,effects)=restored_case(Some(true),None,true,false);
    assert_eq!(scope,Some(ReceiveScope::FileEntryZwWait(73)));
    assert_eq!(flow,ControlFlow::Break(Turn::Rescan));
    assert_eq!(effects,["outer","gate","file-entry-arm","physical-receive"]);
}
#[test]
fn restored_outer_queued_child_keeps_exact_dual_scope(){
    let expected=ReceiveScope::QueuedFileEntryZwWait{claim:9,file:73,queued:Some(74)};
    let (flow,scope,_,effects)=restored_case(None,Some(expected),true,false);
    assert_eq!(scope,Some(expected));
    assert_eq!(flow,ControlFlow::Break(Turn::Rescan));
    assert!(effects.contains(&"prepare-retained"));
    assert!(!effects.contains(&"service-receive"));
}
#[test]
fn restored_outer_refused_file_scope_must_not_receive(){
    let (flow,scope,_,_)=restored_case(Some(false),None,true,false);
    assert_eq!(scope,None);
    assert_eq!(flow,ControlFlow::Break(Turn::Exit));
}
#[test]
fn restored_outer_fresh_file_message_starts_new_maintenance(){
    let (flow,scope,badge,_)=restored_case(Some(true),None,false,false);
    assert_eq!(scope,Some(ReceiveScope::FileEntryZwWait(73)));
    assert_eq!(badge,7);
    assert_eq!(flow,ControlFlow::Break(Turn::Next),
        "new File-owned event must consume its receipt at the next maintenance entry");
}
#[test]
fn unresolved_receive_child_keeps_existing_isolated_boundary(){
    let (flow,scope,badge,effects)=restored_case(Some(true),None,true,true);
    assert_eq!(scope,Some(ReceiveScope::Isolated));
    assert_eq!(badge,7);
    assert_eq!(flow,ControlFlow::Continue(()));
    assert_eq!(effects,["gate","physical-receive"]);
}

#[test]
fn a_parkable_turn_parks_without_settling() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    for (flow, reason, effects) in prepare(Action::NeedsChild, &[]) {
        assert!(proceeds(&flow) && reason.is_none());
        assert_eq!(effects, ["gate", "prepare-queued"]);
    }
}

#[test]
fn a_recorded_step_the_gate_left_is_resumed_before_the_receive_and_the_turn_parks_again() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let script = [(Action::NeedsChild, ConnectPumpSettlement::AwaitingLocalChild)];
    for (flow, reason, effects) in prepare(Action::RecordedStep, &script) {
        assert!(proceeds(&flow) && reason.is_none(),
            "progress the gate made is not a receive failure: {:?}",
            reason.map(|reason| String::from_utf8_lossy(reason).into_owned()));
        assert_eq!(effects, ["gate", "capture", "settle", "ensure", "observe-park", "prepare-queued"]);
    }
}

#[test]
fn a_retired_claim_ends_its_turn_and_takes_the_ordinary_receive() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let script = [(Action::Retired, ConnectPumpSettlement::Settled)];
    for (flow, reason, effects) in prepare(Action::Retired, &script) {
        assert!(proceeds(&flow) && reason.is_none());
        assert_eq!(effects, ["gate", "capture", "settle", "settle-turn", "observe-park", "service-receive"]);
    }
}

#[test]
fn a_newer_claim_gets_its_own_turn_before_the_receive() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let script = [(Action::Newer, ConnectPumpSettlement::AwaitingLocalChild)];
    for (flow, reason, effects) in prepare(Action::Newer, &script) {
        assert!(proceeds(&flow) && reason.is_none());
        assert_eq!(effects, ["gate", "capture", "settle", "ensure", "observe-park", "prepare-queued"]);
    }
}

#[test]
fn a_retained_owner_receives_for_its_own_completion_once() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let script = [(Action::InnerFilePending, ConnectPumpSettlement::Retained)];
    for (flow, reason, effects) in prepare(Action::InnerFilePending, &script) {
        assert!(proceeds(&flow) && reason.is_none());
        assert_eq!(effects,
            ["gate", "capture", "settle", "settle-turn", "observe-park", "prepare-retained"],
            "one settlement, then the receive its native completion wakes; no spin");
    }
}

/// KVM 47788636284: a queued callback's child yielded for scheduler work and the turn parked
/// on its restore retry. What refuses that retry (another lane's execution, a projection hold,
/// a newer nested ticket, a service wait not yet ready) is root state, released only while the
/// root handles an event; no epoch covers all of it. The parked turn must retry once after
/// every root event, before it blocks again, or every thread stays parked.
#[test]
fn a_turn_parked_on_a_restore_retry_retries_it_after_each_root_event() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    // The hold remains: the retry is refused once and the turn parks again, no spin.
    let script = [(Action::RetryRestore, ConnectPumpSettlement::RetryableRestore)];
    for (flow, reason, effects) in prepare(Action::RetryRestore, &script) {
        assert!(proceeds(&flow) && reason.is_none());
        assert_eq!(effects, ["gate", "capture", "settle", "child-yield", "ensure", "observe-park",
            "prepare-queued"]);
    }
    // The hold was released: the retry restores and the turn parks on the child it now needs.
    let script = [(Action::NeedsChild, ConnectPumpSettlement::AwaitingLocalChild)];
    for (flow, reason, effects) in prepare(Action::RetryRestore, &script) {
        assert!(proceeds(&flow) && reason.is_none());
        assert_eq!(effects, ["gate", "capture", "settle", "ensure", "observe-park", "prepare-queued"]);
    }
}

/// KVM 47946597912: the root's receive preparation retried a parked turn's restore, which
/// resumed its child on lane 20; the child yielded with that lane still running, and the root
/// went on to its idle receive: `ownership-ingress-execution-busy`, a retained-ingress exit.
/// Maintenance gives such a child its next turn in the same settlement; so must the receive.
#[test]
fn a_child_that_yielded_with_its_lane_running_is_resumed_before_any_receive() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let script = [
        (Action::ChildYielded, ConnectPumpSettlement::RetryableRestore),
        (Action::NeedsChild, ConnectPumpSettlement::AwaitingLocalChild),
    ];
    for (flow, reason, effects) in prepare(Action::RetryRestore, &script) {
        assert!(proceeds(&flow) && reason.is_none());
        assert_eq!(effects, ["gate", "capture", "settle", "child-yield", "capture", "settle",
            "ensure", "observe-park", "prepare-queued"],
            "the yielded child runs again before the turn parks; the receive never sees its lane");
    }
}

#[test]
fn only_a_blocked_settlement_exits() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let script = [(Action::RecordedStep, ConnectPumpSettlement::Blocked)];
    for (flow, reason, _) in prepare(Action::RecordedStep, &script) {
        assert!(matches!(flow, ControlFlow::Break(Turn::Exit)));
        assert_eq!(reason, Some(&b"queued-callback-blocked"[..]));
    }
}
"#;

/// The restored-outer receive in maintenance shares the same fence preparation, after its gate.
#[test]
fn the_restored_receive_settles_queued_progress_after_its_gate() {
    let maintenance =
        include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
    let restored = maintenance.split_once("let restored_outer =").expect("restored receive").1;
    let outer = restored.find("super::loop_receive::receive(").expect("outer receive");
    let next = restored.find("return ControlFlow::Break(Turn::Next)").expect("fresh event turn");
    let isolated_gate = restored.find("drive_running_lane(").expect("unresolved child gate");
    let isolated_receive = restored.find("crate::executive_ingress::receive_waiting(").expect("isolated receive");
    assert!(outer < next && next < isolated_gate && isolated_gate < isolated_receive);
    let preparation = item("unsafe fn prepare_receive(");
    let gate = preparation.find("drive_running_lane(").expect("gate");
    let settle = preparation.find("settle_queued_fence_before_receive(").expect("fence settlement");
    assert!(gate < settle);
    let receive = item("pub(super) unsafe fn receive(");
    assert!(receive.find("prepare_receive(").unwrap() < receive.find("receive_waiting(").unwrap());
    assert!(receive.contains("settle(ingress, nt_handler, exit"),
        "the restored outer turn shares the ordinary exact owner receipt settlement");
}
