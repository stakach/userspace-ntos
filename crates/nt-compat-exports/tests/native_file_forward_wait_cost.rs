//! A forwarded request can wait for a peer for the whole life of the system: a socket's receive
//! does (#1181). Root asks "can this row go on?" at every pump of every driver, so for such a row
//! that question must not poll the drivers or validate the source again.

use std::process::Command;

const WORK: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_forward_work.rs");

fn method<'a>(marker: &str) -> &'a str {
    let start = WORK.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let end = start + WORK[start..].find("\n    }\n").expect("method end") + 7;
    &WORK[start..end]
}

struct Directory(std::path::PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_waiting_forward_costs_no_poll_and_no_validation() {
    let methods = [
        "    fn outstanding(&self)", "    unsafe fn terminal_known(&self)",
        "    unsafe fn completion_lane_ready(&self)", "    unsafe fn ready_for_nested_step(&self)",
    ].map(method).concat();
    let directory = Directory(
        std::env::temp_dir().join(format!("ntos-forward-wait-cost-{}", std::process::id())));
    std::fs::create_dir_all(&directory.0).unwrap();
    let (input, binary) = (directory.0.join("fixture.rs"), directory.0.join("fixture"));
    std::fs::write(&input, format!("{SUPPORT}\nimpl Work {{\n{methods}\n}}\n{CASES}")).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(built.status.success(), "fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "waiting forward regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::cell::Cell;
const STATUS_PENDING: u32 = 0x103;
mod hosted_file_owners {
    /// A kept pump stands for itself here: whether it can be collected.
    pub fn kept_pump_ready(kept: bool) -> bool { kept }
}
thread_local! {
    static POLLS: Cell<usize> = const { Cell::new(0) };
    static VALIDATIONS: Cell<usize> = const { Cell::new(0) };
    static FINISHED: Cell<bool> = const { Cell::new(false) };
    static LANE: Cell<bool> = const { Cell::new(true) };
}
#[derive(Clone, Copy)]
struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
// The exact lookup polls every driver first; the hint only looks.
fn completed_irp_exact(_: u64) -> Option<()> {
    POLLS.set(POLLS.get() + 1);
    FINISHED.get().then_some(())
}
unsafe fn nested_file_irp_completion_ready_exact(_: u64) -> bool { FINISHED.get() }
struct Ack { reply_entered: bool }
#[derive(Default)]
struct Origin { token: u64, reply_entered: bool }
impl Origin {
    fn inline_held(&self) -> bool { false }
    fn stopped(&self) -> bool { false }
    fn may_discard(&self) -> bool { false }
    fn pending(&self) -> bool { true }
    fn armed(&self) -> bool { true }
    fn completed(&self) -> bool { false }
    fn held(&self) -> bool { false }
    fn preparation_uncertain(&self) -> bool { false }
    unsafe fn terminal_ready(&self, _: ()) -> bool { LANE.get() }
}
struct Source;
impl Source {
    fn completion_command(&self, _: u64) -> Result<(), ()> {
        VALIDATIONS.set(VALIDATIONS.get() + 1);
        Ok(())
    }
    fn completion_finished(&self) -> bool { false }
}
struct Work {
    origin: Origin, source: Source, ack: Option<Ack>, source_released: bool, cancel_due: bool,
    cancel_requested: bool, entered: bool, terminal: Option<()>, canonical_irp: Option<IrpId>,
    initial_status: Option<i32>, kept_pump: Option<bool>,
}
impl Work { fn provider_dispatch_ready(&self) -> bool { true } }
"#;

const CASES: &str = r#"
fn waiting() -> Work {
    Work { origin: Origin::default(), source: Source, ack: None, source_released: false,
        cancel_due: false, cancel_requested: false, entered: true, terminal: None,
        canonical_irp: Some(IrpId(7)), initial_status: Some(STATUS_PENDING as i32),
        kept_pump: None }
}

#[test]
fn waiting_is_cheap_and_the_answer_wakes_it() {
    let row = waiting();
    for _ in 0..1000 { assert!(!unsafe { row.ready_for_nested_step() }); }
    assert_eq!((POLLS.get(), VALIDATIONS.get()), (0, 0));
    FINISHED.set(true);
    assert!(unsafe { row.ready_for_nested_step() });
    LANE.set(false);
    assert!(!unsafe { row.ready_for_nested_step() });
}

#[test]
fn a_known_terminal_and_a_cancel_need_no_answer() {
    let mut row = waiting();
    row.cancel_due = true;
    assert!(unsafe { row.ready_for_nested_step() });
    row.cancel_requested = true;
    assert!(!unsafe { row.ready_for_nested_step() });
    row.terminal = Some(());
    assert!(unsafe { row.ready_for_nested_step() });
}
"#;
