//! #382: a `Retained` settlement parks the root in its next receive. A Call delivered meanwhile
//! must not be replaced by that receive: it runs, or returns to its row. The root defers only
//! what it defers for every Call (a win32k Call while the shared publication is busy, any Call
//! while the registry journal owns the volume).
//!
//! Under a parked AddDevice turn a Call returned to its row would be delivered again by the very
//! next receive, and the root would spin without blocking.
//!
//! #382 S2: a `Retained` CONNECT or File pump holds the root the same way. Its Call delivered
//! meanwhile runs, or returns to its row under the held owner's permit when it is that owner's
//! own selected Receive child. The root received over it instead, which quarantined the
//! unrelated Call's Reply. A Retained wait that names no held owner is a refusal, not a receive.
//!
//! Compile the production `wait_retained_settlement` and its Call policy helper with only the
//! physical receive, ingress-owner and turn-owner effects mocked.

use std::process::Command;

const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const POLICY: &str = include_str!("../../nt-driver-start/src/parked_turn_call.rs");

/// One top-level function, from its declaration to its closing brace at column zero.
fn function(declaration: &str) -> String {
    let start = FLOW.find(declaration).unwrap_or_else(|| panic!("`{declaration}` in flow.rs"));
    let end = FLOW[start..].find("\n}\n").expect("end of function") + start + 3;
    FLOW[start..end].replacen("pub(super) unsafe fn", "unsafe fn", 1)
}

#[test]
fn a_retained_wait_admits_unrelated_calls_and_keeps_the_root_deferrals() {
    let policy: String = POLICY.lines().filter(|line| !line.starts_with("//!"))
        .map(|line| format!("{line}\n")).collect();
    let fixture = format!(
        "{SUPPORT}\nmod nt_driver_start {{\n{policy}\n}}\n{}\n{}\n{CASES}",
        function("pub(super) unsafe fn parked_turn_call("),
        function("pub(super) unsafe fn wait_retained_settlement("),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-retained-settlement-wait-{}-{}",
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
    assert!(compiled.status.success(), "retained settlement wait fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "retained settlement wait regression:\n{}{}",
        stdout, String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("test result: ok. 14 passed"), "every case ran:\n{stdout}");
}


const SUPPORT: &str = r#"
use std::ops::ControlFlow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const CALL_BADGE: u64 = 47;
const CHILD_BADGE: u64 = 48;
const TIMER_BADGE: u64 = 1 << 63;
const CALL_REPLY: u64 = 79087;
const NATIVE_LABEL: u64 = 0x30;
const WIN32K_BASE: u64 = 0x1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Next, Exit }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParkOutcome { Turn(Turn), Admit }
use nt_driver_start::ParkedTurn;
struct Message { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64 }
struct ParkedTurns;
impl ParkedTurns {
    fn add_device(&self) -> Option<&()> { state().add_device.then_some(&()) }
    /// The wake record's park snapshot (#382 step D), counted apart from the effects.
    fn observe_park(&mut self) { state().parks += 1; }
}
struct Ingress { parked_turns: ParkedTurns, fault_ep: u64 }
struct ExecNtHandler;
struct LoopExit { stop: u64, stop_ssn: u64, reason: Option<&'static [u8]> }
impl LoopExit { fn record(&mut self, reason: &'static [u8]) { self.reason = Some(reason); } }
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; pub fn raw(self) -> i32 { 0xc00000e8u32 as i32 } }
}
/// The innermost held settlement owner.
struct ParkedRootHeldOwnerPermit(ParkedTurn);
impl ParkedRootHeldOwnerPermit {
    unsafe fn retained() -> Option<Self> {
        state().held.map(Self)
    }
    fn owner(&self) -> ParkedTurn { self.0 }
}

#[derive(Default)]
struct State {
    effects: Vec<&'static str>,
    win32k_busy: bool,
    owns_volume: bool,
    child_selected: bool,
    delivery: u8,
    add_device: bool,
    parks: u32,
    held: Option<ParkedTurn>,
    held_defer_refused: bool,
    untouched: bool,
    notification_ok: bool,
    /// Whether the held owner's storage work moves on its next pass (once), and its passes.
    storage_moves: bool,
    storage_passes: u32,
    work_left: bool,
}
static STATE: Mutex<State> = Mutex::new(State {
    effects: Vec::new(), win32k_busy: false, owns_volume: false, child_selected: false,
    delivery: 1, add_device: false, parks: 0, held: None, held_defer_refused: false,
    untouched: false, notification_ok: true, storage_moves: false, storage_passes: 0,
    work_left: false,
});
fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|poison| poison.into_inner())
}
fn effect(name: &'static str) { state().effects.push(name); }
fn effects() -> Vec<&'static str> { state().effects.clone() }

struct Local { reply_main_slot: AtomicU64 }
static LOCAL: Local = Local { reply_main_slot: AtomicU64::new(CALL_REPLY) };
fn local() -> &'static Local { &LOCAL }

fn badge_has_delay_timer(badge: u64) -> bool { badge == TIMER_BADGE }
fn hosted_irq_lines_from_badge(_: u64) -> u64 { 0 }
fn service_held_owner_notification(_: u64) -> Result<(), ()> {
    effect("notification");
    if state().notification_ok { Ok(()) } else { Err(()) }
}
unsafe fn service_held_owner_storage(_: &mut ExecNtHandler) -> u64 {
    let mut state = state();
    assert!(!state.effects.contains(&"receive"), "the storage work comes before the receive");
    state.storage_passes += 1;
    u64::from(std::mem::take(&mut state.storage_moves))
}
fn note_settlement_work_left() { state().work_left = true; }
fn hosted_ingress_binding(badge: u64) -> Option<u64> { Some(badge) }
fn trace_retained_settlement_wait(_: bool, _: u64) {}
fn trace_retained_add_device_owner(_: &ExecNtHandler, _: Option<&()>) {}
fn prepare_parked_add_device_receive(_: &mut ParkedTurns, _: &ExecNtHandler) -> bool {
    assert!(state().add_device); effect("prepare-add-device"); true
}
struct ParkedRootAddDevicePermit;
impl ParkedRootAddDevicePermit {
    fn retained(_: &(), _: &ExecNtHandler) -> Option<Self> {
        assert!(state().add_device); Some(Self)
    }
}
unsafe fn component_shared_publication_is_busy() -> bool { state().win32k_busy }

mod writable_fs {
    pub mod volume_owner { pub fn owns_volume() -> bool { crate::state().owns_volume } }
}
mod driver_launch {
    pub fn scheduler_service_epoch() -> u64 { 0 }
}
pub(crate) mod runtime {
    pub(crate) fn receive_child_pending() -> bool { crate::state().child_selected }
    pub(crate) fn receive_child_is_current(binding: u64, _: u64) -> bool {
        binding == crate::CHILD_BADGE
    }
    pub(crate) fn is_win32k_native_call(info: u64, ssn: u64) -> bool {
        (info >> 12) == crate::NATIVE_LABEL && ssn >= crate::WIN32K_BASE
    }
    pub(crate) unsafe fn defer_hosted_delivery(reply: u64, _: u64) -> Result<(), ()> {
        assert_eq!(reply, crate::CALL_REPLY);
        crate::effect("defer"); Ok(())
    }
    pub(crate) enum CurrentUnexecutedHostedDelivery { None, Exact, ChangedReply, Refused }
    pub(crate) unsafe fn current_unexecuted_hosted_delivery(
        _: u64, _: u64,
    ) -> CurrentUnexecutedHostedDelivery {
        match crate::state().delivery {
            0 => CurrentUnexecutedHostedDelivery::None,
            1 => CurrentUnexecutedHostedDelivery::Exact,
            2 => CurrentUnexecutedHostedDelivery::ChangedReply,
            _ => CurrentUnexecutedHostedDelivery::Refused,
        }
    }
    pub(crate) struct DeliveredCallWitness;
    pub(crate) unsafe fn witness_delivered_badge(_: u64) -> Option<DeliveredCallWitness> {
        Some(DeliveredCallWitness)
    }
    pub(crate) unsafe fn delivered_call_left_untouched(_: &DeliveredCallWitness) -> bool {
        crate::effect("untouched?");
        crate::state().untouched
    }
    pub(crate) unsafe fn defer_hosted_delivery_for_held_owner(
        reply: u64, _: u64, permit: &crate::ParkedRootHeldOwnerPermit,
    ) -> Result<(), ()> {
        assert_eq!(reply, crate::CALL_REPLY);
        if crate::state().held_defer_refused {
            crate::effect("defer-held-refused");
            return Err(());
        }
        crate::effect(match permit.owner() {
            crate::ParkedTurn::ConnectPump => "defer-held-connect",
            crate::ParkedTurn::FilePump => "defer-held-file",
            crate::ParkedTurn::AddDevice => unreachable!("an AddDevice turn parks on its own"),
        });
        Ok(())
    }
}
mod spawn_hosts {
    pub(crate) mod shared_ingress {
        pub(crate) mod owner { pub(crate) use crate::runtime; }
    }
}

fn trace_handback_refusal(_: &[u8], _: u64, _: bool) {}
fn trace_ingress_owner_refusal(cause: &[u8]) {
    effect(if cause == b"changed-reply" { "owner-changed-reply" } else { "owner-refused" });
}
unsafe fn reject_hosted_ingress(
    _: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: &mut Message,
) -> Turn {
    effect("reject");
    Turn::Next
}
unsafe fn receive(
    _: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: u64,
    _: impl FnOnce() -> u64,
) -> ControlFlow<Turn, (u64, u64, u64, u64, u64, u64)> {
    effect("receive");
    ControlFlow::Continue((99, 0, 0, 0, 0, 0))
}
"#;

const CASES: &str = r#"
type Outcome = (ParkOutcome, bool, Option<&'static [u8]>, Vec<&'static str>);
const NATIVE: u64 = NATIVE_LABEL << 12;

/// A File pump holds the root unless a case says otherwise.
fn reset(win32k_busy: bool, owns_volume: bool, child_selected: bool) {
    *state() = State {
        win32k_busy, owns_volume, child_selected, delivery: 1,
        held: Some(ParkedTurn::FilePump), notification_ok: true, ..State::default()
    };
}
fn wait_for(badge: u64, m0: u64, mut consumed: bool) -> Outcome {
    { let mut state = state(); state.effects.clear(); state.parks = 0; }
    let mi = if badge == TIMER_BADGE { 0 } else { NATIVE };
    let mut msg = Message { badge, mi, m0, m1: 0, m2: 0, m3: 0 };
    let mut ingress = Ingress { parked_turns: ParkedTurns, fault_ep: 10 };
    let mut exit = LoopExit { stop: 0, stop_ssn: 0, reason: None };
    let result = unsafe { wait_retained_settlement(
        &mut msg, &mut ingress, &mut ExecNtHandler, &mut exit, &mut consumed,
    ) };
    (result, consumed, exit.reason, effects())
}
/// `consumed`: the pass already consumed its event, or is a rescan with no event (#382).
fn wait_after(delivery: u8, consumed: bool) -> Outcome {
    state().delivery = delivery;
    wait_for(CALL_BADGE, 4, consumed)
}
fn wait(delivery: u8) -> Outcome { wait_after(delivery, false) }
fn wait_on_timer(consumed: bool) -> Outcome {
    state().delivery = 0;
    wait_for(TIMER_BADGE, 0, consumed)
}
/// Wait on a Retained CONNECT or File pump with no AddDevice turn (#382 S2).
fn wait_held(held: ParkedTurn, badge: u64, child_selected: bool) -> Outcome {
    reset(false, false, child_selected);
    state().held = Some(held);
    wait_for(badge, 4, false)
}

#[test]
fn a_win32k_call_with_a_busy_publication_returns_to_its_row() {
    reset(true, false, false);
    let (result, consumed, reason, effects) = wait_for(CALL_BADGE, WIN32K_BASE + 1, false);
    assert_eq!((result, consumed, reason), (ParkOutcome::Turn(Turn::Next), true, None));
    assert_eq!(effects, ["defer-held-file", "receive"]);
    // An ordinary Call still runs while the publication is busy.
    let (result, _, _, effects) = wait(1);
    assert_eq!((result, effects), (ParkOutcome::Admit, Vec::new()));
}

#[test]
fn a_retained_wait_returns_a_deferred_call_before_receiving() {
    reset(false, true, false);
    let (result, consumed, reason, effects) = wait(1);
    assert_eq!((result, consumed, reason), (ParkOutcome::Turn(Turn::Next), true, None));
    assert_eq!(effects, ["defer-held-file", "receive"]);
}

#[test]
fn a_retained_wait_cannot_receive_over_an_inexact_delivery() {
    reset(false, false, false);
    for delivery in [2, 3] {
        let (result, _, reason, effects) = wait(delivery);
        assert_eq!(result, ParkOutcome::Turn(Turn::Exit));
        assert_eq!(reason, Some(&b"retained-settlement-ingress-owner"[..]));
        assert_eq!(effects.len(), 1, "only the sub-cause is recorded: {effects:?}");
    }
    // With nothing delivered, the wait is the plain receive.
    assert_eq!(wait(0).3, ["receive"]);
    state().held = None;
    assert_eq!(wait(0).3, ["receive"]);
}

/// #1229: the held owner may wait for a disk read that no other event starts.
#[test]
fn a_retained_wait_runs_the_storage_work_its_owner_waits_for() {
    for moves in [false, true] {
        reset(false, false, false);
        { let mut state = state();
          state.storage_moves = moves; state.storage_passes = 0; state.work_left = false; }
        let (result, _, reason, effects) = wait(0);
        assert_eq!((result, reason), (ParkOutcome::Turn(Turn::Next), None));
        assert_eq!(effects, ["receive"]);
        let seen = { let state = state(); (state.storage_passes, state.work_left) };
        assert_eq!(seen, (1, moves),
            "work that moved may have finished the wait: the receive must not block");
    }
}

/// #1229: the interrupt that ends that read arrives in this wait, and nobody else handles it.
#[test]
fn a_retained_wait_handles_its_own_notification_once() {
    for (consumed, expected) in [(false, vec!["notification", "receive"]), (true, vec!["receive"])] {
        reset(false, false, false);
        let (result, consumed, reason, effects) = wait_on_timer(consumed);
        assert_eq!((result, consumed, reason), (ParkOutcome::Turn(Turn::Next), true, None));
        assert_eq!(effects, expected);
    }
}

#[test]
fn a_retained_wait_stops_when_its_notification_cannot_be_acknowledged() {
    reset(false, false, false);
    state().notification_ok = false;
    let (result, _, reason, effects) = wait_on_timer(false);
    assert_eq!((result, reason), (ParkOutcome::Turn(Turn::Exit),
        Some(&b"retained-settlement-notification"[..])));
    assert_eq!(effects, ["notification"]);
}

/// A Retained wait over a delivered Call with no held owner to answer for it is a refusal: a
/// receive there would replace the delivered Call and quarantine its Reply.
#[test]
fn a_retained_wait_with_no_held_owner_never_receives_over_a_delivered_call() {
    reset(false, false, false);
    state().held = None;
    let (result, consumed, reason, effects) = wait(1);
    assert_eq!(effects, Vec::<&str>::new(), "the root received over the delivered Call");
    assert_eq!(result, ParkOutcome::Turn(Turn::Exit));
    assert_eq!((consumed, reason), (false, Some(&b"retained-settlement-owner"[..])));
}

#[test]
fn a_held_connect_or_file_pump_admits_an_unrelated_call_delivered_meanwhile() {
    for held in [ParkedTurn::ConnectPump, ParkedTurn::FilePump] {
        let (result, consumed, reason, effects) = wait_held(held, CALL_BADGE, false);
        assert_eq!(effects, Vec::<&str>::new(),
            "{held:?}: the root received over the unrelated Call instead of running it");
        assert_eq!((result, consumed, reason), (ParkOutcome::Admit, false, None));
    }
}

#[test]
fn a_held_connect_or_file_pump_returns_its_own_receive_child_to_its_row() {
    for (held, defer) in [
        (ParkedTurn::ConnectPump, "defer-held-connect"),
        (ParkedTurn::FilePump, "defer-held-file"),
    ] {
        let (result, consumed, reason, effects) = wait_held(held, CHILD_BADGE, true);
        assert_eq!(effects, [defer, "receive"],
            "{held:?}: its settlement's own Receive child was admitted as a fresh Call");
        assert_eq!((result, consumed, reason), (ParkOutcome::Turn(Turn::Next), true, None));
    }
}

/// #382 S4e: a refused handback of a Call that provably stayed untouched rejects that one
/// Call; a refusal with any partial effect still stops under its reason.
#[test]
fn a_refused_held_owner_handback_rejects_only_an_untouched_call() {
    for (untouched, expected, reason) in [
        (true, vec!["defer-held-connect-refused", "untouched?", "reject"], None),
        (false, vec!["defer-held-connect-refused", "untouched?"],
            Some(&b"retained-settlement-ingress-defer"[..])),
    ] {
        reset(false, false, true);
        {
            let mut state = state();
            state.held = Some(ParkedTurn::ConnectPump);
            state.held_defer_refused = true;
            state.untouched = untouched;
        }
        let (result, _, stop, effects) = wait_for(CHILD_BADGE, 4, false);
        let effects: Vec<&str> = effects.into_iter()
            .map(|effect| if effect == "defer-held-refused" { "defer-held-connect-refused" } else { effect })
            .collect();
        assert_eq!(effects, expected, "untouched={untouched}");
        assert_eq!(stop, reason, "untouched={untouched}");
        let turn = if untouched { Turn::Next } else { Turn::Exit };
        assert_eq!(result, ParkOutcome::Turn(turn));
    }
}

#[test]
fn a_retained_wait_names_why_an_inexact_delivery_stops() {
    reset(false, false, false);
    for (delivery, cause) in [(2, "owner-changed-reply"), (3, "owner-refused")] {
        let (_, _, reason, effects) = wait(delivery);
        assert_eq!(reason, Some(&b"retained-settlement-ingress-owner"[..]));
        assert_eq!(effects, [cause], "the stop names its sub-cause");
    }
}

#[test]
fn a_retained_wait_under_add_device_admits_the_call_instead_of_redelivering_it() {
    reset(false, false, false);
    state().add_device = true;
    let (result, consumed, reason, effects) = wait(1);
    assert_eq!(effects, Vec::<&str>::new(),
        "the Call went back to its row, whose next receive redelivers it: the root spins");
    assert_eq!((result, consumed, reason), (ParkOutcome::Admit, false, None));
    // Nothing delivered: the turn's plain parked receive.
    assert_eq!(wait(0).3, ["prepare-add-device", "receive"]);
}

#[test]
fn a_retained_wait_under_add_device_keeps_the_root_deferrals() {
    reset(false, true, false);
    state().add_device = true;
    let (result, consumed, reason, effects) = wait(1);
    assert_eq!(effects, ["defer", "prepare-add-device", "receive"]);
    assert_eq!((result, consumed, reason), (ParkOutcome::Turn(Turn::Next), true, None));
}

#[test]
fn a_rescan_settlement_wait_parks_once_and_receives_without_redelivery() {
    // The step C spin path under step D: a rescan pass has no event, so the stale message is
    // not a delivery to admit or defer. The wait snapshots its park and receives once.
    for add_device in [true, false] {
        reset(false, false, false);
        state().add_device = add_device;
        let (result, consumed, reason, effects) = wait_after(1, true);
        assert_eq!((result, consumed, reason), (ParkOutcome::Turn(Turn::Next), true, None));
        let expected: &[&str] = if add_device { &["prepare-add-device", "receive"] } else { &["receive"] };
        assert_eq!(effects, expected);
        assert_eq!(state().parks, 1, "the wait parks its turn exactly once before the receive");
    }
}
"#;
