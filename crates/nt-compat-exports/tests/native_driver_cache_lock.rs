//! #1463: fastfat.sys asks `CcIsThereDirtyData` from its clean-volume timer's DPC. A mutex may
//! not be taken there, and the domain's interrupt lane stopped (KVM 52930146183).

mod compiled_module;

#[test]
fn the_cache_lock_works_at_dispatch_level() {
    let module = include_str!("../../../components/ntos-executive/src/hosted_driver_cache_lock.rs");
    compiled_module::run("cache_lock", &[], SUPPORT, module, CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
extern crate core;
pub const STATUS_SUCCESS: i32 = 0;
thread_local! {
    pub static IRQL: Cell<u8> = const { Cell::new(0) };
    pub static HELD: Cell<bool> = const { Cell::new(false) };
    pub static LOG: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    pub static AT_WAIT: Cell<Option<fn()>> = const { Cell::new(None) };
}
mod provider_bugcheck {
    pub unsafe fn report(code: u32, parameters: [u64; 4]) -> ! { panic!("stop {code:#x} {parameters:x?}") }
}
mod hosted_driver_spin_lock {
    use super::*;
    pub fn acquire_raise_to_dpc(_: u64) -> u8 {
        assert!(!HELD.replace(true), "taken twice");
        IRQL.replace(2)
    }
    pub fn release_restore_irql(_: u64, old: u8) {
        assert!(HELD.replace(false), "not held");
        IRQL.set(old);
    }
}
fn s_ke_initialize_event(_: u64, _: u32, _: u8) {}
fn s_ke_set_event(event: u64, _: i32, _: u8) -> i32 {
    assert!(HELD.get());
    unsafe { *(event as *mut u64) = 1 };
    LOG.with_borrow_mut(|log| log.push("set"));
    0
}
fn s_ke_wait_for_single_object(event: u64, _: u32, _: u8, _: u8, _: u64) -> i32 {
    assert!(!HELD.get() && IRQL.get() == 0, "a wait at a raised IRQL");
    if let Some(change) = AT_WAIT.take() { change(); }
    assert_eq!(unsafe { *(event as *const u64) }, 1, "nobody woke the waiter");
    STATUS_SUCCESS
}
"##;

const CASES: &str = r##"
static LOCK: module::CacheLock = module::CacheLock::new();

#[test]
fn it_is_taken_at_any_irql_up_to_dispatch() {
    let lock = module::CacheLock::new();
    for irql in [0, 1, 2] {
        IRQL.set(irql);
        lock.acquire();
        assert_eq!(IRQL.get(), 2);
        lock.release();
        assert_eq!(IRQL.get(), irql);
    }
}

#[test]
fn a_waiter_sleeps_without_the_lock_and_is_woken_once() {
    AT_WAIT.set(Some(|| { LOCK.acquire(); LOCK.notify(); LOCK.notify(); LOCK.release(); }));
    LOCK.acquire();
    LOCK.wait();
    assert!(HELD.get());
    LOCK.release();
    assert_eq!((IRQL.get(), LOG.take()), (0, vec!["set"]));
}
"##;
