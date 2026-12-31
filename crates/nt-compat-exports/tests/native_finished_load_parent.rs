//! Root's own pending load gets the result of a load that finished while the lane it interrupted
//! is still parked, and that lane runs again (#1453).

mod compiled_module;

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

const SUPPORT: &str = r#"
pub mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct NtStatus(pub i32);
}
#[derive(Debug, PartialEq)] pub struct DriverComponent(pub u64);
pub mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime { pub mod nested {
    use std::cell::{Cell, RefCell};
    thread_local! {
        pub static REFUSE: Cell<bool> = const { Cell::new(false) };
        pub static LOG: RefCell<Vec<(&'static str, u64)>> = const { RefCell::new(Vec::new()) };
    }
    fn log(what: &'static str, lane: u64) { LOG.with(|log| log.borrow_mut().push((what, lane))); }
    pub fn taken() -> Vec<(&'static str, u64)> { LOG.with(|log| log.take()) }
    #[derive(Debug)] pub struct ParkedParentHandle(pub u64, pub bool);
    /// The production rule: the root gets a dropped lane only after its restore was refused.
    impl Drop for ParkedParentHandle {
        fn drop(&mut self) { log(if self.1 { "root retries" } else { "lost" }, self.0); }
    }
    pub unsafe fn restore(handle: &mut Option<ParkedParentHandle>) -> Result<(), ()> {
        if REFUSE.with(Cell::get) { handle.as_mut().unwrap().1 = true; return Err(()); }
        let lane = handle.take().unwrap();
        log("runs", lane.0);
        std::mem::forget(lane);
        Ok(())
    }
}}}}}
pub struct Kept { pub wall: bool }
impl Kept { pub fn is_wall(&self) -> bool { self.wall } }
pub struct PendingDriverLoad { pub kept: Kept, pub end: Box<dyn FnOnce() -> module::DriverLoad> }
impl PendingDriverLoad { pub unsafe fn fence_once(self) -> module::DriverLoad { (self.end)() } }
pub struct PendingDriverLoadRoot(pub Box<dyn FnOnce() -> module::DriverLoad>);
impl PendingDriverLoadRoot { pub unsafe fn resume(self) -> module::DriverLoad { (self.0)() } }
pub struct PendingDriverLoadReinit(pub Box<dyn FnOnce() -> module::DriverLoad>);
impl PendingDriverLoadReinit { pub unsafe fn resume(self) -> module::DriverLoad { (self.0)() } }
pub enum DriverUnload { Done(Result<(), nt_status::NtStatus>), RootTurn(Unload), Stopping(Unload), Kept(Unload) }
pub struct Unload { pub kept: Kept }
impl Unload {
    pub unsafe fn resume(self) -> DriverUnload { unreachable!() }
    pub unsafe fn stop(self) -> DriverUnload { unreachable!() }
    pub unsafe fn fence_once(self) -> DriverUnload { unreachable!() }
}
"#;

const CASES: &str = r#"
use module::*;
use spawn_hosts::shared_ingress::owner::runtime::nested::{taken, ParkedParentHandle, REFUSE};

fn finished(result: Result<DriverComponent, nt_status::NtStatus>) -> DriverLoad {
    DriverLoad::TerminalWithParent(PendingDriverLoadTerminal { result, parent: ParkedParentHandle(64, false) })
}
fn polled(operation: PendingDriverOperation) -> Result<DriverComponent, nt_status::NtStatus> {
    match unsafe { operation.poll() } {
        DriverOperationProgress::LoadDone(result) => result,
        _ => panic!("the load is still pending"),
    }
}

#[test]
fn a_load_that_finished_at_once_is_reported_and_its_lane_runs() {
    let Err(result) = (unsafe { PendingDriverOperation::try_load(finished(Ok(DriverComponent(34)))) })
        else { panic!("a finished load was filed as pending") };
    assert_eq!(result, Ok(DriverComponent(34)));
    assert_eq!(taken(), [("runs", 64)]);
}

#[test]
fn a_load_that_finishes_later_is_reported_and_its_lane_runs() {
    let failed = nt_status::NtStatus(-7);
    for load in [
        DriverLoad::RootTurn(PendingDriverLoadRoot(Box::new(move || finished(Err(failed))))),
        DriverLoad::Pending(PendingDriverLoadReinit(Box::new(move || finished(Err(failed))))),
        DriverLoad::Kept(PendingDriverLoad { kept: Kept { wall: false }, end: Box::new(move || finished(Err(failed))) }),
    ] {
        let Ok(operation) = (unsafe { PendingDriverOperation::try_load(load) }) else { panic!() };
        assert_eq!(polled(operation), Err(failed));
        assert_eq!(taken(), [("runs", 64)]);
    }
}

#[test]
fn a_refused_restore_stays_with_the_root() {
    REFUSE.with(|refuse| refuse.set(true));
    let Err(result) = (unsafe { PendingDriverOperation::try_load(finished(Ok(DriverComponent(34)))) })
        else { panic!("a finished load was filed as pending") };
    assert_eq!(result, Ok(DriverComponent(34)));
    assert_eq!(taken(), [("root retries", 64)]);
}

#[test]
fn a_walled_load_stays_pending() {
    let load = DriverLoad::Kept(PendingDriverLoad { kept: Kept { wall: true }, end: Box::new(|| unreachable!()) });
    let Ok(operation) = (unsafe { PendingDriverOperation::try_load(load) }) else { panic!() };
    assert!(matches!(unsafe { operation.poll() },
        DriverOperationProgress::Pending(PendingDriverOperation::Load(DriverLoad::Kept(_)))));
}
"#;

fn between(from: &str, to: &str) -> &'static str {
    let start = LAUNCH.find(from).unwrap();
    &LAUNCH[start..start + LAUNCH[start..].find(to).unwrap()]
}

#[test]
fn a_finished_load_gives_the_parked_lane_back() {
    let module = [
        "use super::*;\n",
        between("/// How a driver load ended for its caller.", "#[must_use = \"retain the root DriverEntry pump"),
        between("#[must_use = \"register the true result with its parked source Reply\"]", "impl PendingDriverLoadRoot {"),
    ]
    .concat()
    .replace("    result: Result", "    pub result: Result")
    .replace("    parent: crate", "    pub parent: crate");
    compiled_module::run("finished-load-parent", &[], SUPPORT, &module, CASES);
}
