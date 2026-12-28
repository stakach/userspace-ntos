//! A File that outlives its last handle does not keep the thread that closed it (#1055).

use std::cell::RefCell;

#[path = "../../../components/ntos-executive/src/lifecycle_closer.rs"]
mod lifecycle_closer;

const SYSTEM: u32 = 4;
const CLOSER: u32 = 700;

#[derive(Clone, Copy)]
pub struct NativeHandleCaller(u32);
impl NativeHandleCaller { fn original_thread(self) -> u32 { self.0 } }

#[derive(Clone, Copy)]
#[allow(dead_code)]
pub enum FileState { Open, CleanupPending, CleanupComplete, ClosePending }
#[derive(Clone, Copy)]
pub struct File { state: FileState }

/// Counts the references each thread owes, as the process manager does.
#[derive(Default)]
pub struct ProcessManager { held: Vec<u32>, refuse: bool }
pub struct Requestor(u32);
impl Requestor {
    fn release(&mut self, pm: &mut ProcessManager) -> Result<(), u32> {
        let held = pm.held.iter().position(|tid| *tid == self.0).expect("released twice");
        pm.held.remove(held);
        Ok(())
    }
}
impl ProcessManager {
    fn reference_native_requestor(&mut self, caller: NativeHandleCaller) -> Result<Requestor, u32> {
        if self.refuse { return Err(0xc000_009a); }
        self.held.push(caller.0);
        Ok(Requestor(caller.0))
    }
}

pub struct Row {
    file_id: u64,
    caller: NativeHandleCaller,
    requestor: Requestor,
    payload: Option<()>,
    executing: bool,
}
pub struct Manager(Option<File>);
impl Manager { fn file(&self, _: u64) -> Option<File> { self.0 } }

thread_local! {
    static ROWS: RefCell<&'static mut Vec<Row>> = RefCell::new(Box::leak(Box::default()));
    static MANAGER: RefCell<&'static mut Manager> = RefCell::new(Box::leak(Box::new(Manager(None))));
    static PM: RefCell<ProcessManager> = RefCell::default();
}
fn rows() -> &'static mut Vec<Row> { ROWS.with_borrow_mut(|rows| unsafe { &mut *(*rows as *mut _) }) }
fn rows_mut() -> &'static mut Vec<Row> { rows() }
fn io_manager_mut() -> &'static mut Manager {
    MANAGER.with_borrow_mut(|manager| unsafe { &mut *(*manager as *mut _) })
}
unsafe fn with_provider_process_manager<R>(run: impl FnOnce(&mut ProcessManager) -> R) -> R {
    PM.with_borrow_mut(run)
}

fn closed_by(state: FileState) -> &'static mut Row {
    let caller = NativeHandleCaller(CLOSER);
    let requestor = PM.with_borrow_mut(|pm| pm.reference_native_requestor(caller)).ok().unwrap();
    io_manager_mut().0 = Some(File { state });
    rows().push(Row { file_id: 9, caller, requestor, payload: None, executing: false });
    &mut rows()[0]
}
fn held() -> Vec<u32> { PM.with_borrow(|pm| pm.held.clone()) }
fn run() { lifecycle_closer::release_closers(NativeHandleCaller(SYSTEM)); }

#[test]
fn the_system_thread_waits_for_close_in_place_of_the_closer() {
    for state in [FileState::CleanupComplete, FileState::ClosePending] {
        rows().clear();
        PM.with_borrow_mut(|pm| pm.held.clear());
        closed_by(state);
        run();
        assert_eq!(held(), [SYSTEM]);
        assert_eq!((rows()[0].caller.0, rows()[0].requestor.0), (SYSTEM, SYSTEM));
        run();
        assert_eq!(held(), [SYSTEM], "handed over once");
    }
}

#[test]
fn cleanup_still_belongs_to_the_closer() {
    closed_by(FileState::CleanupPending);
    run();
    assert_eq!(held(), [CLOSER]);
}

/// A prepared or running IRP names the thread it was built for.
#[test]
fn an_operation_in_progress_keeps_its_requestor() {
    closed_by(FileState::ClosePending).payload = Some(());
    run();
    assert_eq!(held(), [CLOSER]);
    rows()[0].payload = None;
    rows()[0].executing = true;
    run();
    assert_eq!(held(), [CLOSER]);
}

#[test]
fn a_refused_reference_leaves_the_row_as_it_is() {
    closed_by(FileState::CleanupComplete);
    PM.with_borrow_mut(|pm| pm.refuse = true);
    run();
    assert_eq!(held(), [CLOSER]);
    assert_eq!(rows()[0].caller.0, CLOSER);
}
