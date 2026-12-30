//! Each driver's DMA records have their own lock, and a lane that finds it held waits like for any
//! other driver lock (#1406). One lock of the image, on which lanes spun, stopped KVM 52645420027:
//! the holder was a lane of another driver, waiting for root to answer a page fault.

use nt_kernel_exec::hosted_spin_wait::{self, Acquire};
use std::cell::RefCell;
use std::sync::atomic::AtomicU64;

const SH_DMA_RECORD_LOCK: u64 = 0x10;
const LANE: u64 = 0x1000;
const OTHER_LANE: u64 = 0x2000;

thread_local! {
    static LANE_NOW: RefCell<u64> = const { RefCell::new(LANE) };
    /// What the holder does once root runs, that is once the waiting lane has parked.
    static WHEN_PARKED: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// The executive's spin lock with its state machine; a park runs what root would then run.
mod hosted_driver_spin_lock {
    use super::*;
    fn word(lock: u64) -> &'static AtomicU64 {
        unsafe { &*(lock as *const AtomicU64) }
    }
    pub(super) fn acquire_word(lock: u64) {
        let lane = LANE_NOW.with_borrow(|lane| *lane);
        while let Acquire::Park { .. } = hosted_spin_wait::acquire(word(lock), lane).unwrap() {
            let run = WHEN_PARKED.take().expect("a lane waits for a lock that nobody will release");
            run();
        }
    }
    pub(super) fn release_word(lock: u64) {
        word(lock).store(0, std::sync::atomic::Ordering::Release);
    }
}

mod hosted_driver_spin_wait {
    pub(super) fn lane_token() -> u64 {
        super::LANE_NOW.with_borrow(|lane| *lane)
    }
}

#[path = "../../../components/ntos-executive/src/hosted_dma_record_lock.rs"]
mod hosted_dma_record_lock;
use hosted_dma_record_lock::HostedDmaAllocationGuard as Guard;

fn driver() -> Box<[u64; 8]> {
    Box::new([0; 8])
}

fn page(driver: &[u64; 8]) -> u64 {
    driver.as_ptr() as u64
}

#[test]
fn a_driver_does_not_wait_for_another_drivers_records() {
    let (first, second) = (driver(), driver());
    let _held = Guard::acquire_in(page(&first));
    LANE_NOW.set(OTHER_LANE);
    drop(Guard::acquire_in(page(&second)));
}

#[test]
fn a_waiting_lane_lets_root_run_and_then_has_the_lock() {
    let driver = driver();
    let shared = page(&driver);
    let held = Guard::acquire_in(shared);
    WHEN_PARKED.set(Some(Box::new(move || drop(held))));
    LANE_NOW.set(OTHER_LANE);
    let _waited = Guard::acquire_in(shared);
    LANE_NOW.set(LANE);
    assert!(Guard::try_acquire_in(shared).is_none());
}

#[test]
fn root_only_tries() {
    let driver = driver();
    let shared = page(&driver);
    let held = Guard::acquire_in(shared);
    LANE_NOW.set(OTHER_LANE);
    assert!(Guard::try_acquire_in(shared).is_none());
    drop(held);
    assert!(Guard::try_acquire_in(shared).is_some());
}

#[test]
fn the_lock_lies_beside_the_records_it_guards() {
    let source = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    assert!(source.contains("const SH_DMA_RECORD_LOCK: u64 = SH_SMALL_PAYLOADS + hosted_small_payloads::BYTES;"));
    assert!(source.contains("pub const SH_DMA_ALLOC_RECORDS: u64 = SH_DMA_RECORD_LOCK + 16;"));
    let count = source.split_once("unsafe fn dma_allocation_record_count_for_replay(").unwrap().1;
    assert!(count[..200].contains("HostedDmaAllocationGuard::try_acquire_in(sh)"));
}
