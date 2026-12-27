//! A retained AddDevice hook File wait must not replace an already delivered,
//! unexecuted NtQueryValueKey Call. The AddDevice turn admits it, as it admits any unrelated
//! Call (#420, #382): returning it to its row would only have it delivered again at the next
//! receive, and the root would spin. Only the root's own deferrals return it before receiving.
//! Compile the production wait body with only its physical receive and ingress-owner effects
//! mocked.

use std::process::Command;

const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");

#[test]
fn retained_add_device_wait_returns_exact_unexecuted_query_before_receive() {
    let start = FLOW.find("pub(super) unsafe fn wait_retained_settlement(")
        .expect("retained AddDevice wait body");
    let end = FLOW[start..].find("\n}").expect("end of retained wait body") + start + 2;
    let body = FLOW[start..end].replacen("pub(super) unsafe fn", "unsafe fn", 1);
    let fixture = format!("{SUPPORT}\n{body}\n{CASES}").replace(
        "state().lock().unwrap()",
        "state().lock().unwrap_or_else(|poison| poison.into_inner())",
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-retained-add-device-query-{}-{}",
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
    assert!(compiled.status.success(), "native retained wait fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native retained wait regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::ops::ControlFlow;
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};

const QUERY_BADGE: u64 = 47;
const QUERY_REPLY: u64 = 79087;
const QUERY_SEQUENCE: u64 = 157954;
const QUERY_SSN: u64 = 185;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Next, Exit }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueuedCallbackPark { Retry, Turn(Turn), Admit(nt_driver_start::ParkedTurn) }
struct Message { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64 }
struct ParkedTurns { add_device: Option<()> }
impl ParkedTurns {
    fn add_device(&self) -> Option<&()> { self.add_device.as_ref() }
    fn queued_callbacks(&self) -> &[()] { &[] }
    fn queued_callback_top(&self) -> Option<u64> { None }
    fn observe_park(&mut self) {}
}
struct Ingress { parked_turns: ParkedTurns, fault_ep: u64 }
struct ExecNtHandler;
struct ParkedRootAddDevicePermit;
impl ParkedRootAddDevicePermit {
    fn retained(_: &(), _: &ExecNtHandler) -> Option<Self> {
        state().lock().unwrap().permit_live.then_some(Self)
    }
}
struct LoopExit { stop: u64, stop_ssn: u64, reason: Option<&'static [u8]> }
impl LoopExit { fn record(&mut self, reason: &'static [u8]) { self.reason = Some(reason); } }
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; pub fn raw(self) -> i32 { 0xc00000e8u32 as i32 } }
}

#[derive(Default)]
struct State {
    delivered_unexecuted: bool,
    acknowledged: bool,
    expected_badge: u64,
    expected_reply: u64,
    expected_sequence: u64,
    refused: bool,
    permit_live: bool,
    deferred: bool,
    deferred_sequence: Option<u64>,
    receives: u64,
    received_before_defer: bool,
    root_deferral: bool,
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> &'static Mutex<State> { STATE.get_or_init(|| Mutex::new(State::default())) }
fn reset(pending: bool, acknowledged: bool) {
    *state().lock().unwrap() = State {
        delivered_unexecuted: pending, acknowledged,
        permit_live: true,
        expected_badge: QUERY_BADGE, expected_reply: QUERY_REPLY,
        expected_sequence: QUERY_SEQUENCE, ..State::default()
    };
    LOCAL.reply_main_slot.store(QUERY_REPLY, Ordering::Relaxed);
}
struct Local { reply_main_slot: AtomicU64 }
static LOCAL: Local = Local { reply_main_slot: AtomicU64::new(QUERY_REPLY) };
fn local() -> &'static Local { &LOCAL }

fn badge_has_delay_timer(_: u64) -> bool { panic!("AddDevice owns this wait") }
fn hosted_irq_lines_from_badge(_: u64) -> u64 { panic!("AddDevice owns this wait") }
fn service_parked_queued_callback_notification(_: u64) -> Result<(), ()> {
    panic!("AddDevice owns this wait")
}
unsafe fn service_held_owner_storage(_: &mut ExecNtHandler) -> u64 {
    panic!("AddDevice owns this wait")
}
fn note_settlement_work_left() { panic!("AddDevice owns this wait") }
fn trace_retained_settlement_wait(_: bool, _: bool, _: bool, _: bool, _: u64) {}
fn trace_retained_add_device_owner(_: &ExecNtHandler, _: Option<&()>) {}
fn queued_callback_turn_can_park(_: &ParkedTurns) -> bool { false }
unsafe fn park_queued_callback_root_receive(
    _: &mut Message, _: &mut Ingress, _: &mut ExecNtHandler,
    _: &mut LoopExit, _: &mut bool, _: bool,
) -> QueuedCallbackPark { panic!("AddDevice owns this wait") }
fn prepare_parked_add_device_receive(_: &mut ParkedTurns, _: &ExecNtHandler) -> bool { true }
mod driver_launch {
    pub(crate) unsafe fn unsettled_queued_callback() -> bool { panic!("AddDevice owns this wait") }
    pub(crate) unsafe fn queued_callback_awaits_root_service(_: u64) -> bool {
        panic!("AddDevice owns this wait")
    }
    pub(crate) fn scheduler_service_epoch() -> u64 { 0 }
}
struct ParkedRootQueuedCallbackPermit(u64);
impl ParkedRootQueuedCallbackPermit {
    fn retained() -> Option<Self> { panic!("this test has no queued callback") }
}
fn service_parked_queued_callback_scheduler(
    _: &ParkedRootQueuedCallbackPermit, _: bool,
) -> Result<bool, ()> {
    panic!("this test has no queued callback")
}
struct ParkedRootHeldOwnerPermit;
impl ParkedRootHeldOwnerPermit {
    unsafe fn retained() -> Option<Self> { panic!("AddDevice owns this wait") }
    fn owner(&self) -> nt_driver_start::ParkedTurn { panic!("AddDevice owns this wait") }
}
mod nt_driver_start {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ParkedTurn { AddDevice, QueuedCallback }
    pub enum ParkedTurnCall { Admit, Defer }
}
/// The root's own deferrals (win32k publication busy, volume journal) are the policy's.
unsafe fn parked_turn_call(_: &Message, turn: nt_driver_start::ParkedTurn) -> nt_driver_start::ParkedTurnCall {
    assert_eq!(turn, nt_driver_start::ParkedTurn::AddDevice);
    if state().lock().unwrap().root_deferral {
        nt_driver_start::ParkedTurnCall::Defer
    } else {
        nt_driver_start::ParkedTurnCall::Admit
    }
}

pub(crate) mod runtime {
    pub(crate) unsafe fn defer_hosted_delivery_for_held_owner(
        _: u64, _: u64, _: &crate::ParkedRootHeldOwnerPermit,
    ) -> Result<(), ()> { panic!("AddDevice owns this wait") }
    pub(crate) unsafe fn defer_hosted_delivery(reply: u64, badge: u64) -> Result<(), ()> {
        let mut state = crate::state().lock().unwrap();
        if !state.delivered_unexecuted || state.acknowledged
            || reply != state.expected_reply || badge != state.expected_badge
        { return Err(()); }
        state.deferred = true;
        state.deferred_sequence = Some(state.expected_sequence);
        state.delivered_unexecuted = false;
        crate::LOCAL.reply_main_slot.store(0, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    pub(crate) struct DeliveredCallWitness;
    pub(crate) unsafe fn witness_delivered_badge(_: u64) -> Option<DeliveredCallWitness> { None }
    pub(crate) unsafe fn delivered_call_left_untouched(_: &DeliveredCallWitness) -> bool {
        panic!("AddDevice owns this wait")
    }
    pub(crate) enum CurrentUnexecutedHostedDelivery { None, Exact, ChangedReply, Refused }
    pub(crate) unsafe fn current_unexecuted_hosted_delivery(
        reply: u64, badge: u64,
    ) -> CurrentUnexecutedHostedDelivery {
        let state = crate::state().lock().unwrap();
        if !state.delivered_unexecuted || state.acknowledged || badge != state.expected_badge {
            CurrentUnexecutedHostedDelivery::None
        } else if state.refused {
            CurrentUnexecutedHostedDelivery::Refused
        } else if reply == state.expected_reply {
            CurrentUnexecutedHostedDelivery::Exact
        } else {
            CurrentUnexecutedHostedDelivery::ChangedReply
        }
    }
}
mod spawn_hosts {
    pub(crate) mod shared_ingress {
        pub(crate) mod owner { pub(crate) use crate::runtime; }
    }
}

fn trace_handback_refusal(_: &[u8], _: u64, _: bool) {}
fn trace_ingress_owner_refusal(_: &[u8]) {}
unsafe fn reject_hosted_ingress(
    _: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: &mut Message,
) -> Turn {
    panic!("AddDevice owns this wait")
}
unsafe fn receive(
    _: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: u64,
    reply: impl FnOnce() -> u64,
) -> ControlFlow<Turn, (u64, u64, u64, u64, u64, u64)> {
    let reply = reply();
    let mut state = state().lock().unwrap();
    state.receives += 1;
    if state.delivered_unexecuted && !state.deferred {
        state.received_before_defer = true;
    }
    assert_eq!(reply, LOCAL.reply_main_slot.load(Ordering::Relaxed));
    ControlFlow::Continue((99, 2 << 12, 0, 0, 0, 0))
}
"#;

const CASES: &str = r#"
fn row() -> (Message, Ingress, ExecNtHandler, LoopExit, bool) {
    (Message { badge: QUERY_BADGE, mi: (7 << 12) | 8, m0: QUERY_SSN,
        m1: 0, m2: 0, m3: 0 },
     Ingress { parked_turns: ParkedTurns { add_device: Some(()) }, fault_ep: 10 },
     ExecNtHandler, LoopExit { stop: 0, stop_ssn: 0, reason: None }, false)
}

#[test]
fn delivered_query_runs_under_the_add_device_turn() {
    reset(true, false);
    let (mut msg, mut ingress, mut handler, mut exit, mut consumed) = row();
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut handler, &mut exit, &mut consumed, true,
    ) };
    let state = state().lock().unwrap();
    assert_eq!(state.deferred_sequence, None,
        "a Call returned to its row is delivered again by the next receive: the root spins");
    assert_eq!(state.receives, 0, "root receive may not replace the unexecuted Call");
    assert!(state.delivered_unexecuted && !consumed);
    assert_eq!(result, QueuedCallbackPark::Admit(nt_driver_start::ParkedTurn::AddDevice));
}

#[test]
fn a_root_deferral_returns_the_query_to_its_owner_before_receive() {
    reset(true, false);
    state().lock().unwrap().root_deferral = true;
    let (mut msg, mut ingress, mut handler, mut exit, mut consumed) = row();
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut handler, &mut exit, &mut consumed, true,
    ) };
    let state = state().lock().unwrap();
    assert_eq!(state.deferred_sequence, Some(QUERY_SEQUENCE),
        "the original QueryValueKey Call/Reply must be returned to its ingress row");
    assert!(!state.received_before_defer,
        "root receive may not replace an unexecuted Call before ownership transfer");
    assert_eq!(state.receives, 1);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
}

#[test]
fn acknowledged_call_has_no_unexecuted_owner_to_return() {
    reset(false, true);
    let (mut msg, mut ingress, mut handler, mut exit, mut consumed) = row();
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut handler, &mut exit, &mut consumed, true,
    ) };
    let state = state().lock().unwrap();
    assert_eq!(state.deferred_sequence, None);
    assert_eq!(state.receives, 1);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Next));
}

#[test]
fn changed_reply_cannot_authorize_replacement_receive() {
    reset(true, false);
    LOCAL.reply_main_slot.store(QUERY_REPLY + 1, Ordering::Relaxed);
    let (mut msg, mut ingress, mut handler, mut exit, mut consumed) = row();
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut handler, &mut exit, &mut consumed, true,
    ) };
    let state = state().lock().unwrap();
    assert_eq!(state.deferred_sequence, None);
    assert_eq!(state.receives, 0, "a changed Reply cannot replace the unexecuted Call");
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Exit));
}

#[test]
fn uncertain_call_cannot_authorize_replacement_receive() {
    reset(true, false);
    state().lock().unwrap().refused = true;
    let (mut msg, mut ingress, mut handler, mut exit, mut consumed) = row();
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut handler, &mut exit, &mut consumed, true,
    ) };
    let state = state().lock().unwrap();
    assert_eq!(state.receives, 0);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Exit));
}

#[test]
fn stale_add_device_parent_cannot_defer_or_receive() {
    reset(true, false);
    state().lock().unwrap().permit_live = false;
    let (mut msg, mut ingress, mut handler, mut exit, mut consumed) = row();
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut handler, &mut exit, &mut consumed, true,
    ) };
    let state = state().lock().unwrap();
    assert_eq!(state.deferred_sequence, None);
    assert_eq!(state.receives, 0);
    assert_eq!(result, QueuedCallbackPark::Turn(Turn::Exit));
}
"#;
