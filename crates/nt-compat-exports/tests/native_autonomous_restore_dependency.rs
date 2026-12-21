//! Execute the real owner-side scheduler restore selection with controlled autonomous
//! leaf and physical restore effects. The physical owner table itself has separate tests.
use std::process::Command;

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const STEPS: &str = include_str!("../../nt-component-suspension/src/scheduler_yield_restore.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const BODY: &str = include_str!("../../../components/ntos-executive/src/executor/body.rs");

fn function(source: &str, signature: &str) -> String {
    let begin = source.find(signature).expect(signature);
    let end = source[begin..].find("\n}\n").expect(signature) + begin + 2;
    source[begin..end].to_owned()
}

#[test]
fn exact_autonomous_dependency_settles_before_the_parent_restore() {
    let mut fixture = format!("mod nt_component_suspension {{ {} }}\n{SUPPORT}\n",
        STEPS.split("\n#[cfg(test)]").next().unwrap());
    for signature in ["fn autonomous_parent_waiting(", "unsafe fn redrive_autonomous_restore_dependency(",
        "pub(crate) unsafe fn retry_scheduler_yield_restore("] {
        fixture.push_str(&function(SCHEDULER, signature));
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("ntos-autonomous-restore-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    let result = compiled.status.success()
        .then(|| Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _ = std::fs::remove_dir_all(directory);
    assert!(compiled.status.success(), "restore dependency fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "restore dependency fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn parentless_autonomous_owner_precedes_event_admission_and_only_waits_on_notifications() {
    let serve = function(BODY, "unsafe fn serve(");
    assert!(serve.find("drive_root_autonomous_continuation(lp)").unwrap() <
        serve.find("loop_admission::admit(").unwrap());
    let drive = function(RECEIVE, "pub(super) unsafe fn drive_root_autonomous_continuation(");
    let settled = drive.find("Progress::Settled =>").unwrap();
    let pending = drive.find("Progress::Pending =>").unwrap();
    assert!(drive[settled..pending].contains("ordinary_autonomous_retirement_scope()"));
    assert!(drive[settled..pending].contains("receive(&mut lp.ingress"));
    assert!(drive[settled..pending].contains("(lp.msg.badge, lp.msg.mi, lp.msg.m0"));
    assert!(drive[pending..].contains("autonomous_root_continuation_wait_permitted(owner.ticket)"));
    assert!(drive[pending..].contains("autonomous_continuation_next_deadline_for_root(owner.ticket)"));
    assert!(drive[pending..].contains("receive_parked_receive_restore_notification()"));
    assert!(drive[pending..].contains("DELAY_TIMER_SOURCE_AUTONOMOUS_CONTINUATION"));
    assert!(drive[pending..].contains("ack_parked_autonomous_continuation_timer()"));
    assert!(!drive[pending..].contains("receive(&mut lp.ingress"));
}

const SUPPORT: &str = r#"
use std::cell::Cell;
use nt_component_suspension::SchedulerYieldStep as Step;
type SchedulerYieldStep = Step<u64>;
const PARENT: u64 = 71;
const FOREIGN: u64 = 72;
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase { Future, Due, RestoreReady, Fenced, Retired }
#[derive(Clone, Copy)]
struct State { phase: Phase, terminal: bool, leaf_attempts: u64, restore_attempts: u64, native_restores: u64 }
thread_local! {
    static STATE: Cell<State> = const { Cell::new(State { phase: Phase::Future,
        terminal: false, leaf_attempts: 0, restore_attempts: 0, native_restores: 0 }) };
}
fn reset(phase: Phase, terminal: bool) {
    STATE.set(State { phase, terminal, leaf_attempts: 0, restore_attempts: 0, native_restores: 0 });
}
fn update(f: impl FnOnce(&mut State)) { let mut state = STATE.get(); f(&mut state); STATE.set(state); }
mod spawn_hosts {
    use super::*;
    pub fn autonomous_continuation_parent_fenced(ticket: u64) -> bool {
        ticket == PARENT && STATE.get().phase == Phase::Fenced
    }
    pub fn autonomous_continuation_parent_current(ticket: u64) -> bool {
        ticket == PARENT && matches!(STATE.get().phase, Phase::Future | Phase::Due)
    }
    pub fn autonomous_continuation_parent_due(ticket: u64) -> bool {
        ticket == PARENT && STATE.get().phase == Phase::Due
    }
    pub fn redrive_autonomous_continuation(parent: Option<u64>) -> bool {
        assert_eq!(parent, Some(PARENT));
        assert!(autonomous_continuation_parent_due(PARENT));
        update(|state| {
            state.leaf_attempts += 1;
            state.phase = if state.terminal { Phase::RestoreReady } else { Phase::Future };
        });
        true
    }
    pub mod shared_ingress { pub mod owner { pub mod runtime { pub mod nested {
        use crate::*;
        pub type NestedRestoreTicket = u64;
        pub fn restore_ready_ticket(ticket: u64) -> bool {
            ticket == PARENT && STATE.get().phase == Phase::RestoreReady
        }
        pub fn pending_ticket(ticket: u64) -> bool {
            // A failed canonical quarantine can leave the held physical ServiceAwait row
            // present even though its exact autonomous owner is permanently fenced.
            ticket == PARENT && matches!(STATE.get().phase, Phase::Future | Phase::Due | Phase::RestoreReady | Phase::Fenced)
        }
        pub fn restore_pending_ticket(ticket: u64) -> Result<(), ()> {
            update(|state| state.restore_attempts += 1);
            if !restore_ready_ticket(ticket) { return Err(()); }
            update(|state| { state.native_restores += 1; state.phase = Phase::Retired; });
            Ok(())
        }
    }}}}
}
"#;

const CASES: &str = r#"
#[test]
fn future_exact_child_neither_restores_nor_redrives() { unsafe {
    reset(Phase::Future, true);
    assert!(autonomous_parent_waiting(Some(PARENT)));
    assert_eq!(retry_scheduler_yield_restore(Step::Restore(PARENT)), Step::Restore(PARENT));
    assert_eq!(STATE.get().leaf_attempts, 0);
    assert_eq!(STATE.get().restore_attempts, 0);
    assert_eq!(STATE.get().native_restores, 0);
}}
#[test]
fn due_nonterminal_child_preserves_the_parent_and_its_next_deadline() { unsafe {
    reset(Phase::Due, false);
    assert!(!autonomous_parent_waiting(Some(PARENT)));
    assert_eq!(retry_scheduler_yield_restore(Step::Restore(PARENT)), Step::Restore(PARENT));
    assert!(autonomous_parent_waiting(Some(PARENT)));
    assert_eq!(STATE.get().leaf_attempts, 1);
    assert_eq!(STATE.get().restore_attempts, 0);
    assert_eq!(STATE.get().native_restores, 0);
}}
#[test]
fn exact_child_terminal_allows_one_real_restore() { unsafe {
    reset(Phase::Due, true);
    let step = retry_scheduler_yield_restore(Step::Restore(PARENT));
    assert_eq!(step, Step::Receive);
    assert_eq!(retry_scheduler_yield_restore(step), Step::Receive);
    assert_eq!(STATE.get().leaf_attempts, 1);
    assert_eq!(STATE.get().restore_attempts, 1);
    assert_eq!(STATE.get().native_restores, 1);
}}
#[test]
fn stale_foreign_and_fenced_tickets_never_authorize_leaf_or_restore() { unsafe {
    reset(Phase::Due, true);
    assert!(!autonomous_parent_waiting(Some(FOREIGN)));
    assert_eq!(retry_scheduler_yield_restore(Step::Restore(FOREIGN)), Step::Quarantined(FOREIGN));
    reset(Phase::Fenced, true);
    assert_eq!(retry_scheduler_yield_restore(Step::Restore(PARENT)), Step::Quarantined(PARENT));
    assert_eq!(STATE.get().leaf_attempts, 0);
    assert_eq!(STATE.get().restore_attempts, 0);
    assert_eq!(STATE.get().native_restores, 0);
}}
#[test]
fn ordinary_restore_keeps_its_existing_path() { unsafe {
    reset(Phase::RestoreReady, false);
    assert_eq!(retry_scheduler_yield_restore(Step::Restore(PARENT)), Step::Receive);
    assert_eq!(STATE.get().leaf_attempts, 0);
    assert_eq!(STATE.get().restore_attempts, 1);
    assert_eq!(STATE.get().native_restores, 1);
}}
"#;

#[test]
fn actual_root_continuation_owns_only_its_exact_notification_or_settlement_turn() {
    let fixture = format!("{ROOT_SUPPORT}\n{}\n{ROOT_CASES}",
        function(RECEIVE, "pub(super) unsafe fn drive_root_autonomous_continuation(")
            .replace("pub(super) ", ""));
    // Keep the production owner proof required in the fixture. The test runs actual native
    // continuation drive/settlement policy, with explicit receipt and transport sinks.
    assert!(fixture.contains("autonomous_root_continuation_current(owner.ticket)"));
    let directory = std::env::temp_dir().join(format!("ntos-autonomous-root-turn-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    let result = compiled.status.success()
        .then(|| Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _ = std::fs::remove_dir_all(directory);
    assert!(compiled.status.success(), "root continuation fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "root continuation fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const ROOT_SUPPORT: &str = r#"
use std::cell::Cell;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use spawn_hosts::AutonomousRootContinuationProgress as Progress;
const TICKET: u64 = 27;
const OTHER: u64 = 91;
const SELECTOR: u64 = 43;
const NOW: u64 = 100;
const FUTURE: u64 = 140;
const DELAY_TIMER_SOURCE_AUTONOMOUS_CONTINUATION: u64 = 73;
const TIMER: u64 = 16;
const IRQ: u64 = 8;
const COMPOSITE_SEND_ERROR_BADGE: u64 = u64::MAX;
static DELAY_TIMER_TICKS_PENDING: AtomicU64 = AtomicU64::new(0);
#[derive(Clone, Copy)]
struct Scenario {
    ticket: u64, selector: u64, root: bool, child_pending: bool, volume: bool,
    parked: bool, held: bool, busy: bool, wait_permitted: bool,
    progress: Progress, changing_selector: bool, ordinary_scope: bool,
    deadline: Option<u64>, notification: u64, timer_ok: bool, ack_ok: bool,
}
const BASE: Scenario = Scenario { ticket: TICKET, selector: SELECTOR, root: true,
    child_pending: false, volume: false, parked: false, held: false,
    busy: false, wait_permitted: true, progress: Progress::Pending,
    changing_selector: false, ordinary_scope: true, deadline: Some(FUTURE),
    notification: TIMER | IRQ, timer_ok: true, ack_ok: true };
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Events { redrives: u64, saves: u64, arms: u64, notification_waits: u64,
    latches: u64, acks: u64, receives: u64 }
thread_local! {
    static SCENARIO: Cell<Scenario> = const { Cell::new(BASE) };
    static EVENTS: Cell<Events> = Cell::new(Events::default());
}
fn change(f: impl FnOnce(&mut Scenario)) { let mut s = SCENARIO.get(); f(&mut s); SCENARIO.set(s); }
fn event(f: impl FnOnce(&mut Events)) { let mut e = EVENTS.get(); f(&mut e); EVENTS.set(e); }
fn reset(s: Scenario) {
    SCENARIO.set(s);
    EVENTS.set(Events::default());
    DELAY_TIMER_TICKS_PENDING.store(0, Ordering::Relaxed);
}
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; pub fn raw(self) -> i32 { 0x80000011u32 as i32 } }
}
mod spawn_hosts {
    use super::*;
    #[derive(Clone, Copy)]
    pub enum AutonomousRootContinuationProgress { Settled, Progressed, Pending, Fenced }
    pub fn autonomous_root_continuation_current(ticket: u64) -> bool {
        let s = SCENARIO.get();
        ticket == s.ticket && ticket == TICKET && s.selector == SELECTOR
    }
    pub fn autonomous_root_continuation_wait_permitted(ticket: u64) -> bool {
        autonomous_root_continuation_current(ticket) && SCENARIO.get().wait_permitted
    }
    pub fn autonomous_continuation_next_deadline_for_root(ticket: u64) -> Option<u64> {
        assert!(autonomous_root_continuation_current(ticket));
        SCENARIO.get().deadline
    }
    pub fn redrive_autonomous_root(ticket: u64) -> AutonomousRootContinuationProgress {
        assert!(autonomous_root_continuation_current(ticket));
        event(|e| e.redrives += 1);
        let s = SCENARIO.get();
        if s.changing_selector { change(|s| s.selector = SELECTOR + 1); }
        if matches!(s.progress, Progress::Settled) { change(|s| s.ticket = OTHER); }
        s.progress
    }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        pub fn receive_child_pending() -> bool { crate::SCENARIO.get().child_pending }
    }}}
}
mod executor {
    pub fn root_scheduling_witness() -> Option<()> { crate::SCENARIO.get().root.then_some(()) }
    pub fn local() -> &'static crate::Local { crate::local() }
}
mod root_reply_park { pub fn observe_root_selector() -> u64 { crate::SCENARIO.get().selector } }
mod writable_fs { pub mod volume_owner { pub fn owns_volume() -> bool { crate::SCENARIO.get().volume } } }
mod executive_ingress { pub fn ordinary_autonomous_retirement_scope() -> bool { crate::SCENARIO.get().ordinary_scope } }
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { crate::event(|e| e.saves += 1); Self } }
}
mod driver_launch {
    pub fn latch_hosted_irq_badge(badge: u64) -> bool {
        assert_eq!(badge, crate::SCENARIO.get().notification);
        crate::event(|e| e.latches += 1); true
    }
}
struct Parked { add_device_exclusive: bool, queued_callback_exclusive: bool }
fn parked_turn_snapshot() -> Parked { Parked { add_device_exclusive: SCENARIO.get().parked, queued_callback_exclusive: false } }
fn held_settlement_owner() -> Option<()> { SCENARIO.get().held.then_some(()) }
fn component_execution_is_busy() -> bool { SCENARIO.get().busy }
fn monotonic_time_100ns() -> u64 { NOW }
fn delay_timer_program(deadline: u64, source: u64) -> bool {
    assert_eq!(Some(deadline), SCENARIO.get().deadline);
    assert_eq!(source, DELAY_TIMER_SOURCE_AUTONOMOUS_CONTINUATION);
    event(|e| e.arms += 1); SCENARIO.get().timer_ok
}
fn receive_parked_receive_restore_notification() -> Result<u64, ()> {
    event(|e| e.notification_waits += 1); Ok(SCENARIO.get().notification)
}
fn badge_has_delay_timer(badge: u64) -> bool { badge & TIMER != 0 }
fn hosted_irq_lines_from_badge(badge: u64) -> u64 { badge & IRQ }
fn ack_parked_autonomous_continuation_timer() -> Result<(), ()> {
    event(|e| e.acks += 1); SCENARIO.get().ack_ok.then_some(()).ok_or(())
}
struct Local { reply_main_slot: AtomicU64 }
static LOCAL: Local = Local { reply_main_slot: AtomicU64::new(55) };
fn local() -> &'static Local { &LOCAL }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RootAutonomousContinuation { ticket: u64, selector: u64 }
struct Ingress { autonomous_root_continuation: Option<RootAutonomousContinuation>, fault_ep: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn { Next, Exit }
#[derive(Default)] struct LoopExit { stop: u64, stop_ssn: u64, reason: &'static [u8] }
impl LoopExit { fn record(&mut self, reason: &'static [u8]) { self.reason = reason; } }
struct Msg { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64 }
impl Msg { fn values(&self) -> (u64,u64,u64,u64,u64,u64) { (self.badge,self.mi,self.m0,self.m1,self.m2,self.m3) } }
const STALE: (u64,u64,u64,u64,u64,u64) = (1,2,3,4,5,6);
const FRESH: (u64,u64,u64,u64,u64,u64) = (41,42,43,44,45,46);
struct ExecNtHandler;
struct LoopState<'a> { ingress: Ingress, handler: &'a mut ExecNtHandler, exit: LoopExit, msg: Msg }
fn make(handler: &mut ExecNtHandler) -> LoopState<'_> {
    LoopState { ingress: Ingress { autonomous_root_continuation: Some(RootAutonomousContinuation {
        ticket: TICKET, selector: SELECTOR }), fault_ep: 7 }, handler, exit: LoopExit::default(),
        msg: Msg { badge:1,mi:2,m0:3,m1:4,m2:5,m3:6 } }
}
fn receive(ingress: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit,
    ep: u64, reply: impl FnOnce() -> u64) -> ControlFlow<Turn,(u64,u64,u64,u64,u64,u64)> {
    assert_eq!(ep, 7);
    assert_eq!(reply(), 55);
    assert!(ingress.autonomous_root_continuation.is_none());
    assert!(SCENARIO.get().ordinary_scope);
    assert_eq!(SCENARIO.get().ticket, OTHER);
    event(|e| e.receives += 1);
    ControlFlow::Continue(FRESH)
}
"#;

const ROOT_CASES: &str = r#"
#[test]
fn pending_owns_only_its_exact_notification_timer() { unsafe {
    reset(BASE);
    let mut handler = ExecNtHandler;
    let mut lp = make(&mut handler);
    assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Next);
    assert_eq!(lp.msg.values(), STALE);
    assert_eq!(lp.ingress.autonomous_root_continuation.unwrap().ticket, TICKET);
    assert_eq!(EVENTS.get(), Events { redrives:1, saves:1, arms:1, notification_waits:1,
        latches:1, acks:1, receives:0 });
    assert_eq!(DELAY_TIMER_TICKS_PENDING.load(Ordering::Relaxed), 1);
}}
#[test]
fn exact_running_leaf_may_wait_but_foreign_or_uncertain_execution_may_not() { unsafe {
    reset(Scenario { busy: true, wait_permitted: true, ..BASE });
    let mut handler = ExecNtHandler;
    let mut lp = make(&mut handler);
    assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Next);
    assert_eq!(EVENTS.get().notification_waits, 1);
    assert_eq!(EVENTS.get().receives, 0);
    reset(Scenario { busy: true, wait_permitted: false, ..BASE });
    let mut lp = make(&mut handler);
    assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Exit);
    assert_eq!(lp.exit.reason, b"autonomous-root-execution-not-excluded");
    assert_eq!(EVENTS.get(), Events { redrives:1, saves:1, ..Events::default() });
    assert!(lp.ingress.autonomous_root_continuation.is_some());
}}
#[test]
fn progressed_stays_in_exact_turn_until_settled_and_fresh_message() { unsafe {
    reset(Scenario { progress: Progress::Progressed, ..BASE });
    let mut handler = ExecNtHandler;
    let mut lp = make(&mut handler);
    assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Next);
    assert_eq!(lp.msg.values(), STALE);
    assert!(lp.ingress.autonomous_root_continuation.is_some());
    assert_eq!(EVENTS.get(), Events { redrives:1, saves:1, ..Events::default() });
    change(|s| s.progress = Progress::Settled);
    assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Next);
    assert_eq!(lp.msg.values(), FRESH);
    assert!(lp.ingress.autonomous_root_continuation.is_none());
    assert_eq!(EVENTS.get(), Events { redrives:2, saves:2, receives:1, ..Events::default() });
    assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Exit);
    assert_eq!(EVENTS.get().receives, 1);
}}
#[test]
fn foreign_owner_or_root_scope_never_redrives_or_receives() { unsafe {
    for scenario in [Scenario { ticket: OTHER, ..BASE }, Scenario { selector: SELECTOR + 1, ..BASE },
        Scenario { root:false, ..BASE }, Scenario { child_pending:true, ..BASE },
        Scenario { volume:true, ..BASE }, Scenario { parked:true, ..BASE }, Scenario { held:true, ..BASE }] {
        reset(scenario);
        let mut handler = ExecNtHandler;
        let mut lp = make(&mut handler);
        assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Exit);
        assert_eq!(lp.exit.reason, b"autonomous-root-owner");
        assert!(lp.ingress.autonomous_root_continuation.is_some());
        assert_eq!(lp.msg.values(), STALE);
        assert_eq!(EVENTS.get(), Events::default());
    }
}}
#[test]
fn stationary_fenced_changed_selector_and_unsettled_scope_preserve_owner() { unsafe {
    for (scenario, reason) in [
        (Scenario { deadline:Some(NOW), ..BASE }, &b"autonomous-root-retry-stationary"[..]),
        (Scenario { progress:Progress::Fenced, ..BASE }, &b"autonomous-root-retirement-fenced"[..]),
        (Scenario { changing_selector:true, ..BASE }, &b"autonomous-root-selector-changed"[..]),
        (Scenario { progress:Progress::Settled, ordinary_scope:false, ..BASE }, &b"autonomous-root-settlement-retained"[..]),
        (Scenario { deadline:None, ..BASE }, &b"autonomous-root-retry-unavailable"[..]),
    ] {
        reset(scenario);
        let mut handler = ExecNtHandler;
        let mut lp = make(&mut handler);
        assert_eq!(drive_root_autonomous_continuation(&mut lp), Turn::Exit);
        assert_eq!(lp.exit.reason, reason);
        assert_eq!(lp.msg.values(), STALE);
        assert!(lp.ingress.autonomous_root_continuation.is_some());
        assert_eq!(EVENTS.get(), Events { redrives:1, saves:1, ..Events::default() });
    }
}}
"#;
