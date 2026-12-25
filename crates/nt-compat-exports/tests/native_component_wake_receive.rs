//! #1091: a component wake that is due now must not wait for the hardware timer, whose shortest
//! shot is 1 ms. The ordinary receive polls for it, and the no-message turn that follows runs its
//! pass. Compile the live gate and pass with the real `ResumeWake`; clocks and gates are models.

use std::process::Command;

const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const MAINTAIN: &str = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const WAKE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../nt-component-suspension/src/resume_wake.rs");

/// One top-level function's text, from its declaration to its closing brace.
fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n}\n").expect("end of function") + start + 3;
    &source[start..end]
}

#[test]
fn a_due_component_wake_is_polled_for_and_runs_without_a_timer() {
    let fixture = format!("#[path = {WAKE:?}] mod resume_wake;\n{SUPPORT}\nmod live {{ use super::*;\n{}\n{}\n}}\nuse live::*;\n{CASES}",
        function(RESUME, "pub(super) unsafe fn pass_due_now("),
        function(RESUME, "pub(super) unsafe fn run_due_pass("));
    let directory = std::env::temp_dir().join(format!("nt-component-wake-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, executable) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, fixture).unwrap();
    let build = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"]).arg(&input).arg("-o").arg(&executable)
        .output().unwrap();
    let run = build.status.success().then(|| Command::new(&executable).output().unwrap());
    let _ = std::fs::remove_dir_all(directory);
    assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
    let run = run.unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
}

/// Only a receive that nothing holds may poll for the pass: a held root's next turn is its owner's.
#[test]
fn only_the_ordinary_receive_polls_and_only_a_no_message_turn_runs_the_pass() {
    let prepare = function(RECEIVE, "unsafe fn prepare_receive(");
    let decision = prepare.find("parked_receive_blocks(ingress, nt_handler)").unwrap();
    let due = prepare.find("scope == ReceiveScope::OrdinaryExecutor").unwrap();
    assert!(prepare[due..].contains("component_resume::pass_due_now("));
    assert!(decision < due, "the parked-turn decision consumes its own wake first");
    let consumed = MAINTAIN.find("    if root_event_consumed {\n").unwrap();
    let branch = &MAINTAIN[consumed..consumed + MAINTAIN[consumed..].find("\n    }\n").unwrap()];
    let run = branch.find("if rescan { run_due_component_pass(nt_handler, &mut lp.exit)?; }").unwrap();
    let rearm = branch.find("delay_timer_rearm(&nt_handler)").unwrap();
    assert!(run < rearm && rearm < branch.find("receive(\n").unwrap());
    let pass = function(MAINTAIN, "unsafe fn run_due_component_pass(");
    assert!(pass.find("component_resume::run_due_pass(").unwrap()
        < pass.find("finalize_service_loop_state(").unwrap());
}

const SUPPORT: &str = r#"
use resume_wake::ResumeWake;
struct ExecNtHandler { pm: () }
static mut WAKE: ResumeWake = match ResumeWake::new(10, 160) { Ok(wake) => wake, Err(_) => panic!() };
static mut NOW: u64 = 100;
static mut GATED: bool = false;
static mut BUSY: bool = false;
static mut STOPPED: bool = false;
/// What each pass does: whether it is claimed, leaves work, and progressed.
static mut CLAIMS: bool = true;
static mut WORK: u32 = 0;
static mut PASSES: u32 = 0;
fn monotonic_time_100ns() -> u64 { unsafe { NOW } }
unsafe fn outer_entry_gated(_: *mut ExecNtHandler) -> bool { GATED }
fn component_execution_is_busy() -> bool { unsafe { BUSY } }
mod kernel_provider_activation {
    pub unsafe fn has_stopped_wait_work(_: &()) -> bool { crate::STOPPED }
}
unsafe fn run_outer(_: *mut ExecNtHandler) {
    if !CLAIMS { return; }
    let wake = &mut *core::ptr::addr_of_mut!(WAKE);
    let Some(mut pass) = wake.begin_pass(NOW).unwrap() else { return };
    PASSES += 1;
    WORK -= 1;
    wake.finish_pass(&mut pass, NOW, WORK != 0, true).unwrap();
}
"#;

const CASES: &str = r#"
fn main() { unsafe {
    let mut handler = ExecNtHandler { pm: () };
    let h = core::ptr::addr_of_mut!(handler);
    let wake = &mut *core::ptr::addr_of_mut!(WAKE);
    assert!(!pass_due_now(h) && !run_due_pass(h), "no work");
    wake.reconcile(true, NOW);
    // The steps of one operation run in no-message turns while the clock stands still.
    WORK = 6;
    let mut turns = 0;
    while pass_due_now(h) { assert!(run_due_pass(h)); turns += 1; assert!(turns < 50, "spin"); }
    assert_eq!((turns, PASSES, WORK), (6, 6, 0));
    // Endless work still lets the root block after a bounded number of turns.
    NOW = 1_000; WORK = u32::MAX;
    wake.reconcile(true, NOW);
    turns = 0;
    while pass_due_now(h) { assert!(run_due_pass(h)); turns += 1; assert!(turns < 50, "spin"); }
    assert!(wake.next_deadline() == Some(NOW + 10));
    // A pass that cannot run is not polled for, and keeps its deadline.
    NOW += 10;
    for gate in 0..2 {
        GATED = gate == 0; BUSY = gate == 1;
        assert!(!pass_due_now(h) && !run_due_pass(h));
        assert_eq!(wake.next_deadline(), Some(NOW));
        GATED = false; BUSY = false;
    }
    BUSY = true; STOPPED = true;
    assert!(pass_due_now(h), "a stopped wait may publish while its lane is busy");
    BUSY = false; STOPPED = false;
    // A due wake whose pass never claims it backs off instead of spinning.
    CLAIMS = false;
    assert!(run_due_pass(h));
    assert!(!pass_due_now(h));
} }
"#;
