//! #1541: an address of win32k's pool or stacks means the same memory to another driver. Runs the
//! production module with recorded mappings.

#![allow(dead_code)]
extern crate alloc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_executive_layout::root::{PROVIDER_LARGE_POOL, PROVIDER_POOL, WIN32K_STACKS};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[path = "../../../components/ntos-executive/src/driver_win32k_pages.rs"]
mod driver_win32k_pages;

const FAULT: &str = include_str!("../../../components/ntos-executive/src/driver_client_fault.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");

const RW_NX: u64 = 3;
const POOL_FRAMES: u64 = 5_000;
const STACK_FRAMES: u64 = 9_000;
const STACK_PAGES: u64 = 32;
static WIN32K_POOL_FRAME_BASE: AtomicU64 = AtomicU64::new(POOL_FRAMES);

type HostedDomainIdentity = u64;
#[derive(Clone, Copy)]
struct DriverInstance {
    pml4: u64,
}
const DRIVER: DriverInstance = DriverInstance { pml4: 70 };
const OTHER: DriverInstance = DriverInstance { pml4: 71 };

#[derive(Default)]
struct World {
    copied: BTreeMap<u64, u64>,
    /// Capability to (address space, page, frame).
    mapped: BTreeMap<u64, (u64, u64, u64)>,
    slots: u64,
    no_slot: bool,
}
static WORLD: Mutex<Option<World>> = Mutex::new(None);
fn world<R>(run: impl FnOnce(&mut World) -> R) -> R {
    run(WORLD.lock().unwrap().get_or_insert_with(World::default))
}
fn sees(driver: DriverInstance, page: u64) -> Vec<u64> {
    world(|world| {
        let rows = world.mapped.values().filter(|row| (row.0, row.1) == (driver.pml4, page));
        rows.map(|row| row.2).collect()
    })
}

mod win32k_subsystem {
    pub const WIN32K_POOL_VADDR: u64 = super::PROVIDER_POOL.base;
    pub const WIN32K_POOL_FRAMES: u64 = super::PROVIDER_POOL.len / 0x1000;
}
mod win32k_glue {
    /// One lane. Its stack is followed by nothing.
    pub unsafe fn win32k_stack_frame(page: u64) -> Option<u64> {
        let index = page.checked_sub(super::WIN32K_STACKS.base)? / 0x1000;
        (index < super::STACK_PAGES).then_some(super::STACK_FRAMES + index)
    }
}
mod root_slot_recycle {
    pub unsafe fn publish_unretyped(_: u64) -> Result<(), ()> {
        Ok(())
    }
}
fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(inst.pml4 + 1_000)
}
fn matches_ps_provider_root(domain: HostedDomainIdentity, pml4: u64) -> bool {
    domain == pml4 + 1_000
}
unsafe fn ensure_paging(_: u64, _: u64, _: HostedDomainIdentity) -> bool {
    true
}
unsafe fn try_alloc_slot() -> Option<u64> {
    world(|world| {
        world.slots += 1;
        (!world.no_slot).then_some(world.slots)
    })
}
unsafe fn copy_cap_into_r(source: u64, slot: u64) -> u64 {
    world(|world| world.copied.insert(slot, source));
    0
}
unsafe fn page_map_r(cap: u64, page: u64, rights: u64, pml4: u64) -> u64 {
    assert_eq!(rights, RW_NX);
    world(|world| {
        let frame = world.copied[&cap];
        world.mapped.insert(cap, (pml4, page, frame));
    });
    0
}
unsafe fn page_unmap_r(cap: u64) -> u64 {
    world(|world| world.mapped.remove(&cap));
    0
}
unsafe fn cnode_delete_r(_: u64) -> u64 {
    0
}

fn access(driver: DriverInstance, address: u64) -> Result<(), u32> {
    let domain = instance_domain_identity(driver).unwrap();
    unsafe { driver_win32k_pages::grant_for_access(domain, driver.pml4, address) }
}

/// The module keeps one table, so this is one test.
#[test]
fn a_driver_uses_win32ks_own_pages() {
    let pool = PROVIDER_POOL.base + 0x3000;
    let stack = WIN32K_STACKS.base + 0x1f000;
    assert_eq!(access(DRIVER, pool + 0x123), Ok(()));
    assert_eq!(access(DRIVER, stack + 0xff8), Ok(()));
    assert_eq!(sees(DRIVER, pool), [POOL_FRAMES + 3]);
    assert_eq!(sees(DRIVER, stack), [STACK_FRAMES + 0x1f]);
    assert_eq!(sees(OTHER, stack), [], "only for the driver that used it");

    // A process body in the same page needs no second mapping.
    unsafe { driver_win32k_pages::grant(DRIVER, pool + 0xf00, 0x200) }.unwrap();
    assert_eq!(sees(DRIVER, pool), [POOL_FRAMES + 3]);
    assert_eq!(sees(DRIVER, pool + 0x1000), [POOL_FRAMES + 4]);

    // Nothing takes the place of a page that win32k does not have.
    for address in [stack + 0x1000, PROVIDER_LARGE_POOL.base, WIN32K_STACKS.end() - 8] {
        assert!(driver_win32k_pages::is_win32k_address(address));
        assert_eq!(access(DRIVER, address), Err(nt_process::STATUS_INVALID_HANDLE));
        assert_eq!(sees(DRIVER, address & !0xfff), []);
    }
    for address in [0x7ff_0000_0000, PROVIDER_POOL.base - 1, WIN32K_STACKS.end()] {
        assert!(!driver_win32k_pages::is_win32k_address(address));
    }

    // A shortage is over when there is a slot again.
    world(|world| world.no_slot = true);
    assert_eq!(access(OTHER, stack), Err(nt_process::STATUS_INSUFFICIENT_RESOURCES));
    world(|world| world.no_slot = false);
    assert_eq!(access(OTHER, stack), Ok(()));

    // An unloaded driver keeps nothing.
    unsafe { driver_win32k_pages::retire(DRIVER) }.unwrap();
    assert_eq!((sees(DRIVER, pool), sees(DRIVER, stack)), (Vec::new(), Vec::new()));
    assert_eq!(sees(OTHER, stack), [STACK_FRAMES + 0x1f]);
    assert_eq!(access(DRIVER, pool), Err(nt_process::STATUS_INVALID_HANDLE));
}

/// Above the user addresses the driver's own memory rules give it an empty page.
#[test]
fn win32ks_addresses_are_decided_before_the_drivers_own() {
    let service = &FAULT[FAULT.find("pub(super) unsafe fn service(").unwrap()..];
    let shared = service.find("share_win32k_page(ch.pml4, addr)").expect("shared");
    assert!(shared < service.find("is_driver_address(ch, page)").unwrap());
}

/// A page beside a lane's stack is none, and each lane has its own frames.
#[test]
fn a_stack_frame_belongs_to_the_lane_of_its_address() {
    let frame = &GLUE[GLUE.find("pub(crate) unsafe fn win32k_stack_frame(").unwrap()..];
    let frame = &frame[..frame.find("\n}").unwrap()];
    assert!(frame.contains("page >= lane.stack_base && page < lane.stack_base + lane.stack_frames * 0x1000"));
    assert!(frame.contains("base + (page - lane.stack_base) / 0x1000"));
}
