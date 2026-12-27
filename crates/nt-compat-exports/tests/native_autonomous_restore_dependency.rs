//! Execute the real owner-side scheduler restore selection with controlled autonomous
//! leaf and physical restore effects. The physical owner table itself has separate tests.
use std::process::Command;

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const STEPS: &str = include_str!("../../nt-component-suspension/src/scheduler_yield_restore.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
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

/// The service a parentless chain waits for is a kept pump, and only ordinary root turns drive
/// those: the chain is resumed after them, and no root turn belongs to it alone (#1250).
#[test]
fn a_parentless_chain_resumes_after_the_kept_pumps_of_an_ordinary_root_turn() {
    let drain = function(SERVICE, "pub(crate) unsafe fn drain_root_restores(");
    let kept = drain.find("drive_kept_pumps()").unwrap();
    let resumed = drain.find("redrive_autonomous_roots()").unwrap();
    assert!(kept < resumed);
    assert!(drain[resumed..].contains("resumed != 0"), "progress reaches the root waiter");
    assert!(!function(BODY, "unsafe fn serve(").contains("autonomous"));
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
