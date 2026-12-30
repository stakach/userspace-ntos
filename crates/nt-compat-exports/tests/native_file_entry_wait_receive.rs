//! The root's receive preparation. A retained File entry's Zw wait receives under its own exact
//! scope, a refused one never falls through to the ordinary receive, and an owned Receive child
//! page-in arms its shot first. The restored outer receive in maintenance shares all of it.
//!
//! Compile the production receive preparation with the gate, the File owner and the turn owner
//! mocked.

use std::process::Command;

const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");

/// The production items the fixture compiles, from their declaration to their closing brace.
const ITEMS: &[&str] = &[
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
fn a_retained_file_entry_wait_receives_under_its_exact_scope() {
    let items: String = ITEMS.iter().map(|declaration| item(declaration) + "\n").collect();
    let maintenance = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
    let restored = maintenance.split_once("let restored_outer =").expect("restored receive").1;
    let restored = restored.split_once("\n    }\n    // Receive ownership").expect("restored block end").0;
    let restored = restored.replace("super::loop_receive::", "");
    let fixture = format!("{SUPPORT}\n{items}\nunsafe fn restored_receive(lp: &mut RestoreLoop, mut nt_handler: &mut ExecNtHandler) -> ControlFlow<Turn, ()> {{ let fault_ep=1; let restored_outer ={restored} ControlFlow::Continue(()) }}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-file-entry-wait-receive-{}-{}",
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
    assert!(compiled.status.success(), "file entry receive fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "file entry receive regression:\n{}{}",
        stdout, String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("test result: ok. 8 passed"), "every case ran:\n{stdout}");
}

const SUPPORT: &str = r#"
use std::ops::ControlFlow;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Next, Exit, Rescan }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiveScope { Isolated, OrdinaryExecutor, HeldExecutor, FileEntryZwWait(u64) }

struct State { pagein: bool, effects: Vec<&'static str> }
static STATE: Mutex<State> = Mutex::new(State { pagein: false, effects: Vec::new() });
fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|poison| poison.into_inner())
}
fn effect(name: &'static str) { state().effects.push(name); }
static FILE_ENTRY_SCOPE: Mutex<Option<bool>>=Mutex::new(None);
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
    /// The wake record (#382 step D) is not under test: a parked receive may block.
    unsafe fn receive_blocks(&mut self) -> bool { true }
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
mod completion_retry { pub fn take_receive_poll() -> bool { false } }
mod executive_ingress {
    use super::*;
    pub(crate) use super::ReceiveScope;
    pub enum ReceiveOutcome { Empty, SelectionDue, Message(Received), RetainedFailure(()),
        AutonomousContained, RetainedZwWaitReady(ReceiveScope),
        PageBusy(()), OuterBoundary(()) }
    pub fn handles(_:u64)->bool{true}
    pub unsafe fn receive_waiting(_:u64,_:bool,scope:ReceiveScope)->ReceiveOutcome{
        *LAST_SCOPE.lock().unwrap()=Some(scope);
        effect("physical-receive");
        if *RETAINED_READY.lock().unwrap()
            && matches!(scope,ReceiveScope::FileEntryZwWait(_))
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

struct Snapshot { add_device_exclusive: bool }
fn parked_turn_snapshot() -> Snapshot {
    Snapshot { add_device_exclusive: false }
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
unsafe fn prepare_service_receive(_: &mut ExecNtHandler) -> bool {
    effect("service-receive");
    true
}
/// The ready-now decision (#656) is tested by `native_parked_turn_owner`.
unsafe fn parked_receive_blocks(ingress: &mut Ingress, _: &ExecNtHandler) -> bool {
    ingress.parked_turns.receive_blocks()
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

// #780. The selected child has already parked its Reply with the page-in row. The storage
// timer must wake it, so the receive arms its shot before it blocks.
#[test]
fn owned_pagein_arms_its_shot_before_an_isolated_receive() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    { let mut state = state(); state.pagein = true; state.effects.clear(); }
    let flow = unsafe { prepare_receive(
        &mut Ingress::default(), &mut ExecNtHandler, &mut LoopExit::default(), false) };
    state().pagein = false;
    assert_eq!(flow, ControlFlow::Continue((true, ReceiveScope::Isolated)));
    assert_eq!(state().effects, ["gate", "pagein-shot"]);
}

#[test]
fn nothing_held_takes_the_ordinary_receive() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    state().effects.clear();
    let flow = unsafe { prepare_receive(
        &mut Ingress::default(), &mut ExecNtHandler, &mut LoopExit::default(), false) };
    assert_eq!(flow, ControlFlow::Continue((true, ReceiveScope::OrdinaryExecutor)));
    assert_eq!(state().effects, ["gate", "service-receive"]);
}

#[test]
fn exact_file_entry_wait_receives_in_scoped_hold() {
    let _guard=TEST_LOCK.lock().unwrap_or_else(|poison|poison.into_inner());
    {
        let mut s=state();s.pagein=false;s.effects.clear();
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
        let mut s=state();s.pagein=false;s.effects.clear();
    }
    let mut ingress=Ingress::default();
    let mut exit=LoopExit::default();
    *FILE_ENTRY_SCOPE.lock().unwrap()=Some(false);
    let ready=unsafe{prepare_receive(&mut ingress,&mut ExecNtHandler,&mut exit,false)};
    *FILE_ENTRY_SCOPE.lock().unwrap()=None;
    assert_eq!(ready,ControlFlow::Break(Turn::Exit),"a refused exact hold cannot authorize ordinary receive");
    assert_eq!(state().effects,["gate","file-entry-arm"]);
}
fn restored_case(file:Option<bool>,ready:bool,child:bool)
    -> (ControlFlow<Turn,()>,Option<ReceiveScope>,u64,Vec<&'static str>)
{
    let _guard=TEST_LOCK.lock().unwrap_or_else(|poison|poison.into_inner());
    {
        let mut s=state();
        s.pagein=child;s.effects.clear();
    }
    *FILE_ENTRY_SCOPE.lock().unwrap()=file;
    *RETAINED_READY.lock().unwrap()=ready;
    *LAST_SCOPE.lock().unwrap()=None;
    let mut lp=RestoreLoop::default();
    let flow=unsafe{restored_receive(&mut lp,&mut ExecNtHandler)};
    let scope=*LAST_SCOPE.lock().unwrap();
    *FILE_ENTRY_SCOPE.lock().unwrap()=None;
    *RETAINED_READY.lock().unwrap()=false;
    state().pagein=false;
    let effects=state().effects.clone();
    (flow,scope,lp.msg.badge,effects)
}
#[test]
fn restored_outer_file_successor_keeps_exact_receipt(){
    let (flow,scope,_,effects)=restored_case(Some(true),true,false);
    assert_eq!(scope,Some(ReceiveScope::FileEntryZwWait(73)));
    assert_eq!(flow,ControlFlow::Break(Turn::Rescan));
    assert_eq!(effects,["outer","gate","file-entry-arm","physical-receive"]);
}
#[test]
fn restored_outer_refused_file_scope_must_not_receive(){
    let (flow,scope,_,_)=restored_case(Some(false),true,false);
    assert_eq!(scope,None);
    assert_eq!(flow,ControlFlow::Break(Turn::Exit));
}
#[test]
fn restored_outer_fresh_file_message_starts_new_maintenance(){
    let (flow,scope,badge,_)=restored_case(Some(true),false,false);
    assert_eq!(scope,Some(ReceiveScope::FileEntryZwWait(73)));
    assert_eq!(badge,7);
    assert_eq!(flow,ControlFlow::Break(Turn::Next),
        "new File-owned event must consume its receipt at the next maintenance entry");
}
#[test]
fn unresolved_receive_child_keeps_existing_isolated_boundary(){
    let (flow,scope,badge,effects)=restored_case(Some(true),true,true);
    assert_eq!(scope,Some(ReceiveScope::Isolated));
    assert_eq!(badge,7);
    assert_eq!(flow,ControlFlow::Continue(()));
    assert_eq!(effects,["gate","physical-receive"]);
}
"#;

/// The restored-outer receive in maintenance shares the same preparation.
#[test]
fn the_restored_receive_shares_the_ordinary_preparation() {
    let maintenance =
        include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
    let restored = maintenance.split_once("let restored_outer =").expect("restored receive").1;
    let outer = restored.find("super::loop_receive::receive(").expect("outer receive");
    let next = restored.find("return ControlFlow::Break(Turn::Next)").expect("fresh event turn");
    let isolated_gate = restored.find("drive_running_lane(").expect("unresolved child gate");
    let isolated_receive = restored.find("crate::executive_ingress::receive_waiting(").expect("isolated receive");
    assert!(outer < next && next < isolated_gate && isolated_gate < isolated_receive);
    let receive = item("pub(super) unsafe fn receive(");
    assert!(receive.find("prepare_receive(").unwrap() < receive.find("receive_waiting(").unwrap());
    assert!(receive.contains("settle(ingress, nt_handler, exit"),
        "the restored outer turn shares the ordinary exact owner receipt settlement");
}
