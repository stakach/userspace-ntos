//! An owner that waits for a lower driver must see it as ready exactly when the dispatcher would
//! admit the request: on the primary lane, or on a worker while the primary only waits (#1184).

use std::process::Command;

const LANES: &str =
    include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");
const LOWER_CONTROL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_lower_control_work.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let tail = &source[from..];
    &tail[..tail.find(end).unwrap_or_else(|| panic!("missing {end}")) + end.len()]
}

#[test]
fn lower_control_waits_by_the_dispatchers_own_rule() {
    let ready = between(LOWER_CONTROL, "unsafe fn provider_ready(&self)", "\n    }\n");
    assert!(ready.contains("hosted_class_irp_lane::admits_new_irp(self.provider_index)"));
    assert!(!ready.contains("ready_for_admission"));
}

#[test]
fn a_waiting_primary_with_a_usable_worker_admits_a_new_irp() {
    let rule = between(LANES, "pub(super) unsafe fn admits_new_irp(", "\n}\n");
    let source = FIXTURE.replace("/* RULE */", rule.trim_start_matches("pub(super) "));
    let directory = std::env::temp_dir().join(format!("nt-new-irp-admission-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
}

const FIXTURE: &str = r#"
mod nt_hosted_runtime {
    #[derive(Clone, Copy)]
    pub enum WorkerLaneRequest { NewIrp }
    #[derive(Clone, Copy)]
    pub enum WorkerLaneDecision { Existing(u64), Construct, Busy }
}
use nt_hosted_runtime::WorkerLaneDecision::*;

struct State {
    primary: Option<Result<bool, ()>>,
    waits: bool,
    under_child: bool,
    worker: nt_hosted_runtime::WorkerLaneDecision,
}
static mut STATE: State = State { primary: None, waits: false, under_child: false, worker: Busy };
fn state() -> &'static State { unsafe { &*core::ptr::addr_of!(STATE) } }

mod hosted_ingress_sources {
    pub fn primary_route(_: usize) -> Option<u8> { super::state().primary.map(|_| 1) }
}
mod runtime {
    pub unsafe fn ready_for_admission(_: u8) -> Result<bool, ()> { super::state().primary.unwrap() }
    pub unsafe fn primary_dispatch_divertible(_: u8) -> bool { super::state().waits }
}
unsafe fn nested_primary_uses_worker(_: usize) -> bool { state().under_child }
unsafe fn worker_decision(_: usize, _: nt_hosted_runtime::WorkerLaneRequest)
    -> nt_hosted_runtime::WorkerLaneDecision { state().worker }

/* RULE */

fn admits(state: State) -> bool {
    unsafe { STATE = state; admits_new_irp(17) }
}
const BUSY: Option<Result<bool, ()>> = Some(Ok(false));

#[test]
fn an_idle_or_unknown_primary_is_asked() {
    for primary in [None, Some(Ok(true)), Some(Err(()))] {
        assert!(admits(State { primary, waits: false, under_child: false, worker: Busy }));
    }
}

#[test]
fn a_waiting_primary_needs_a_worker_that_exists_or_can_start() {
    for (worker, expected) in [(Existing(1), true), (Construct, true), (Busy, false)] {
        assert_eq!(admits(State { primary: BUSY, waits: true, under_child: false, worker }), expected);
    }
}

#[test]
fn a_primary_that_runs_is_not_passed_by() {
    assert!(!admits(State { primary: BUSY, waits: false, under_child: false, worker: Existing(1) }));
}

#[test]
fn a_primary_under_a_nested_child_follows_its_own_rule() {
    assert!(admits(State { primary: BUSY, waits: false, under_child: true, worker: Busy }));
}
"#;
