//! #1316, KVM 52214489393: kbdclass's AddDevice waited for its port CONNECT, i8042prt answered
//! that CONNECT from a work item on a thread of its own, and the item's HOOK request left a File
//! pump of kbdclass at the root. The class driver's half of the HOOK had completed, but the pass
//! of the parked AddDevice settled no File pump, so nothing resumed it.
//!
//! Compile the production settlement of a parked AddDevice against a scripted chain.

use std::process::Command;

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

const NAME: &str = "unsafe fn settle_parked_add_device_children()";

const WORLD: &str = r#"
use std::cell::{Cell, RefCell};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectPumpSettlement {
    Settled, AwaitingLocalChild, RetryableRestore, Retained, Blocked, Fault(u32),
}
use ConnectPumpSettlement::*;
thread_local! {
    static FILES: Cell<ConnectPumpSettlement> = const { Cell::new(Settled) };
    static HOOK_ANSWERED: Cell<bool> = const { Cell::new(false) };
    static CONNECTED: Cell<bool> = const { Cell::new(false) };
    static STEPS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}
fn step(name: &'static str) { STEPS.with(|steps| steps.borrow_mut().push(name)); }
mod driver_launch {
    pub unsafe fn redrive_hosted_hook_forward() { super::step("hook"); }
    pub unsafe fn redrive_entered_hosted_connect_completions() { super::step("completions"); }
}
/// The HOOK's File pump is runnable; its return answers the HOOK.
unsafe fn settle_suspended_file_pumps() -> ConnectPumpSettlement {
    step("files");
    if FILES.with(Cell::get) == Settled { HOOK_ANSWERED.with(|done| done.set(true)); }
    FILES.with(Cell::get)
}
unsafe fn settle_suspended_connect_pumps() -> ConnectPumpSettlement {
    step("connects");
    CONNECTED.with(|done| done.set(HOOK_ANSWERED.with(Cell::get)));
    Settled
}
fn run(files: ConnectPumpSettlement) -> (ConnectPumpSettlement, Vec<&'static str>) {
    FILES.with(|state| state.set(files));
    HOOK_ANSWERED.with(|done| done.set(false));
    STEPS.with(|steps| steps.borrow_mut().clear());
    let settlement = unsafe { settle_parked_add_device_children() };
    (settlement, STEPS.with(|steps| steps.borrow().clone()))
}
"#;

const CASES: &str = r#"
#[test]
fn the_hook_a_driver_thread_sent_is_settled_before_its_connect() {
    let (settlement, steps) = run(Settled);
    assert_eq!(settlement, Settled);
    assert!(CONNECTED.with(Cell::get), "the CONNECT the AddDevice waits for");
    assert_eq!(steps, ["hook", "files", "completions", "connects"]);
}
#[test]
fn a_waiting_file_pump_keeps_its_row_and_does_not_stop_the_add_device() {
    for files in [Retained, AwaitingLocalChild, RetryableRestore] {
        let (settlement, steps) = run(files);
        assert_eq!(settlement, Settled, "{files:?}");
        assert_eq!(steps.last(), Some(&"connects"), "{files:?}");
    }
}
#[test]
fn a_file_pump_without_an_owner_stops_the_pass() {
    for files in [Blocked, Fault(7)] {
        let (settlement, steps) = run(files);
        assert_eq!(settlement, files);
        assert_eq!(steps, ["hook", "files"]);
    }
}
"#;

#[test]
fn a_parked_add_device_settles_the_file_pumps_it_may_wait_for() {
    let start = SERVICE.find(NAME).expect("the settlement of a parked AddDevice");
    let end = start + SERVICE[start..].find("\n}\n").unwrap() + 3;
    let directory = std::env::temp_dir().join(format!("nt-parked-add-device-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&source, format!("{WORLD}{}{CASES}", &SERVICE[start..end])).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings", "-o"])
        .arg(&binary).arg(&source).output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));

    let decision = MAINTENANCE.find("let add_device_decision = root_add_device_disposition(")
        .expect("the parked AddDevice's decision");
    let pass = MAINTENANCE[..decision].rfind("let still_parked = {").expect("its settlement");
    assert!(MAINTENANCE[pass..decision].contains("settle_parked_add_device_children"));
}
