//! `NdisMSynchronizeWithInterrupt` in the miniport, and the lock a thread takes for it (#1444).

mod compiled_module;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_interrupt.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn body(name: &str) -> &'static str {
    let start = LAUNCH.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("{name}"));
    let end = LAUNCH[start..].find("\n}\n").unwrap();
    &LAUNCH[start..start + end]
}

#[test]
fn the_routine_runs_once_under_the_lock_of_the_interrupt() {
    compiled_module::run("ndis-interrupt", &[], SUPPORT, NATIVE, CASES);
}

/// Root does not start a DPC while a driver lock is counted, so the count has to cover the whole
/// time the lock is held.
#[test]
fn a_thread_with_an_interrupt_lock_holds_dpcs_back() {
    let take = body("take_interrupt_lock_for_thread");
    assert!(take.find("note_acquired()").unwrap() < take.find("call_on4(").unwrap());
    let give = body("give_interrupt_lock_for_thread");
    assert!(give.find("call_on4(").unwrap() < give.find("note_released(").unwrap());
    for (caller, shared) in [
        ("s_ke_acquire_interrupt_spin_lock", "take_interrupt_lock_for_thread("),
        ("s_ke_release_interrupt_spin_lock", "give_interrupt_lock_for_thread("),
    ] {
        assert!(body(caller).contains(shared), "{caller}");
        assert!(!body(caller).contains("call_on4("), "{caller}");
    }
}

#[test]
fn the_library_says_which_interrupt_it_is() {
    let lookup = body("library_interrupt_connection_for_thread_lock");
    assert!(lookup.contains("find_hosted_provider_miniport_interrupt_shadow("));
    let connection = body("interrupt_connection_of_shadow");
    assert!(connection.contains("shadow.provider_component_va"));
    assert!(!connection.contains("dependent_component_va"));
}

const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell};
pub use std::ptr::read_volatile;
pub const DISPATCH_LEVEL: u8 = 2;
pub const HOSTED_INTERRUPT_OP_ACQUIRE_LIBRARY_LOCK: u64 = 5;
pub const HOSTED_INTERRUPT_OP_RELEASE_LIBRARY_LOCK: u64 = 6;
thread_local! {
    static STEPS: RefCell<Vec<String>> = RefCell::new(Vec::new());
    static IRQL: Cell<u8> = Cell::new(0);
    static LANE: Cell<bool> = Cell::new(false);
}
fn step(text: String) { STEPS.with(|steps| steps.borrow_mut().push(text)); }
unsafe fn hosted_irq_lane_context() -> Option<()> { LANE.with(Cell::get).then_some(()) }
unsafe fn hosted_raise_irql(irql: u8) -> u8 {
    step(format!("raise {irql}"));
    IRQL.with(|current| current.replace(irql))
}
unsafe fn hosted_lower_irql(irql: u8) { step(format!("lower {irql}")); IRQL.with(|current| current.set(irql)); }
fn take_interrupt_lock_for_thread(operation: u64, _: u64, old: u8) { step(format!("take {operation} {old}")); }
fn give_interrupt_lock_for_thread(operation: u64, _: u64, old: u8) { step(format!("give {operation} {old}")); }
unsafe fn call_hosted_pe(target: u64, args: &[u64]) -> u64 {
    step(format!("call {target:x} {args:x?} at {}", IRQL.with(Cell::get)));
    0xffff_ff01
}
"#;

const CASES: &str = r#"
use module::*;
fn run(irql: u64, routine: u64) -> (u8, Vec<String>) {
    let interrupt = [0u64, 0, irql];
    let result = synchronize(interrupt.as_ptr() as u64, routine, 0xC0);
    (result, STEPS.with(|steps| steps.take()))
}

#[test]
fn a_thread_takes_the_lock() {
    IRQL.with(|irql| irql.set(2));
    assert_eq!(run(9, 0x40), (1, ["raise 9", "take 5 2", "call 40 [c0] at 9", "give 6 2", "lower 2"]
        .map(String::from).to_vec()));
}

#[test]
fn a_dpc_is_alone_already() {
    LANE.with(|lane| lane.set(true));
    IRQL.with(|irql| irql.set(2));
    assert_eq!(run(9, 0x40), (1, ["raise 9", "call 40 [c0] at 9", "lower 2"].map(String::from).to_vec()));
}

#[test]
fn nothing_runs_without_an_interrupt_or_a_routine() {
    assert_eq!(run(0, 0x40), (0, vec![]));
    assert_eq!(run(9, 0), (0, vec![]));
    assert_eq!(synchronize(0, 0x40, 0), 0);
}
"#;
