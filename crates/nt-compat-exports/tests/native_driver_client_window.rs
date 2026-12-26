//! #1180: a driver reaches the memory of the thread whose request it runs, and of no other. Runs
//! the production window with recorded mappings.

extern crate alloc;
use alloc::vec::Vec;
use nt_memory_manager::alias_transition::AliasTransitionIo;
use nt_memory_manager::retained_alias::AliasRetirementIo;
use nt_user_host::client_alias_window::WindowOwner;
use nt_user_host::process_identity::{ProcessGeneration, ProcessIdentity};
use nt_user_host::thread_alias_journal::ThreadAliasMapping as Mapping;
use std::cell::RefCell;
use std::collections::BTreeMap;

const PAGE: u64 = 0x1_4000_3000;
const DRIVER: u64 = 70;
const OTHER_DRIVER: u64 = 71;
const RW_NX: u64 = 3;

#[derive(Default)]
struct World {
    /// Capability to (address space, page, frame), as the hardware would see it.
    mapped: BTreeMap<u64, (u64, u64, u64)>,
    copied: BTreeMap<u64, u64>,
    next: u64,
    refuse_unmap: bool,
    excluded: Option<u64>,
}
thread_local! { static WORLD: RefCell<World> = RefCell::new(World::default()); }
fn world<R>(run: impl FnOnce(&mut World) -> R) -> R {
    WORLD.with(|world| run(&mut world.borrow_mut()))
}
/// The frame a driver finds at an address.
fn sees(driver: u64, page: u64) -> Option<u64> {
    world(|world| {
        let mut found = world.mapped.values().filter(|row| (row.0, row.1) == (driver, page));
        let frame = found.next().map(|row| row.2);
        assert!(found.next().is_none(), "one mapping for each address");
        frame
    })
}

struct Backend {
    page: u64,
    pml4: u64,
    source: u64,
}
fn checked(label: u64) -> Result<(), u32> {
    if label == 0 { Ok(()) } else { Err(label as u32) }
}
unsafe fn page_map_r(cap: u64, page: u64, _: u64, pml4: u64) -> u64 {
    assert_eq!(sees(pml4, page), None);
    world(|world| {
        let frame = world.copied[&cap];
        world.mapped.insert(cap, (pml4, page, frame));
    });
    0
}
impl AliasRetirementIo for Backend {
    fn unmap(&mut self, cap: u64) -> Result<(), u32> {
        world(|world| {
            if world.refuse_unmap {
                return Err(1);
            }
            world.mapped.remove(&cap);
            Ok(())
        })
    }
    fn delete(&mut self, cap: u64) -> Result<(), u32> {
        world(|world| world.copied.remove(&cap));
        Ok(())
    }
    fn recycle_slot(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
    fn recycle_unretyped_slot(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
}
impl AliasTransitionIo for Backend {
    fn copy(&mut self) -> (u64, u32) {
        world(|world| {
            world.next += 1;
            world.copied.insert(world.next, self.source);
            (world.next, 0)
        })
    }
    fn map(&mut self, _: u64, _: u64) -> Result<(), u32> {
        unreachable!("a driver has page tables of its own")
    }
}

mod allocator {
    pub fn enter_durable() {}
}
mod driver_launch {
    use nt_io_manager::{HostedDomainId, HostedDomainIdentity};
    pub fn hosted_domain_identity_for_pml4(pml4: u64) -> Option<HostedDomainIdentity> {
        Some(HostedDomainIdentity { domain_id: HostedDomainId::NULL, cookie: pml4 })
    }
    pub unsafe fn ensure_paging(_: u64, pml4: u64, domain: HostedDomainIdentity) -> bool {
        domain.cookie == pml4
    }
}
enum ClientPage {
    Missing,
    Mapped,
    Frame { cap: u64, rights: u64 },
}
/// Each process has its own frame at `PAGE`, and nothing at the next page.
mod client_page_source {
    use super::*;
    pub unsafe fn select(owner: WindowOwner, page: u64, _: bool, mapped: bool) -> Result<ClientPage, u32> {
        Ok(match (page == PAGE, mapped) {
            (false, _) => ClientPage::Missing,
            (true, true) => ClientPage::Mapped,
            (true, false) => ClientPage::Frame { cap: 100 + owner.pi as u64, rights: RW_NX },
        })
    }
}
fn hosted_thread_memory_access(_: u64, page: u64, _: u64) -> Result<(), u32> {
    if world(|world| world.excluded) == Some(page) { Err(0xC000_0005) } else { Ok(()) }
}
fn print_str(_: &[u8]) {}
fn print_hex_u64(_: u64) {}

#[allow(dead_code)]
#[path = "../../../components/ntos-executive/src/driver_client_window.rs"]
mod driver_window;

fn owner(pi: usize, vspace: u64) -> WindowOwner {
    let process = ProcessIdentity { pid: 4 * pi as u32, generation: ProcessGeneration::Hosted(1) };
    WindowOwner { pi, process, vspace }
}

// The window table is one static, so its uses are one test.
#[test]
fn a_driver_has_the_pages_of_one_caller_at_a_time() {
    unsafe {
        assert_eq!(driver_window::map(owner(8, DRIVER), PAGE, false), Ok(true));
        assert_eq!(sees(DRIVER, PAGE), Some(108));
        assert!(driver_window::is_mapped(owner(8, DRIVER), PAGE));
        assert!(!driver_window::is_mapped(owner(9, DRIVER), PAGE));
        assert_eq!(driver_window::map(owner(8, DRIVER), PAGE, false), Ok(true), "a repeated fault");

        // Another driver has a window of its own.
        assert_eq!(driver_window::map(owner(9, OTHER_DRIVER), PAGE, true), Ok(true));
        assert_eq!((sees(DRIVER, PAGE), sees(OTHER_DRIVER, PAGE)), (Some(108), Some(109)));

        // The next caller of the first driver takes over its window.
        assert_eq!(driver_window::map(owner(9, DRIVER), PAGE, false), Ok(true));
        assert_eq!(sees(DRIVER, PAGE), Some(109));

        assert_eq!(driver_window::map(owner(9, DRIVER), PAGE + 0x1000, false), Ok(false));

        // A lane that leaves takes nothing from the other driver.
        driver_window::clear(DRIVER);
        assert_eq!((sees(DRIVER, PAGE), sees(OTHER_DRIVER, PAGE)), (None, Some(109)));

        // The client's page changes: every driver loses it before that.
        assert_eq!(driver_window::map(owner(9, DRIVER), PAGE, false), Ok(true));
        driver_window::detach_page(8, PAGE).unwrap();
        assert_eq!(sees(DRIVER, PAGE), Some(109), "another process's page");
        driver_window::detach_page(9, PAGE).unwrap();
        assert_eq!((sees(DRIVER, PAGE), sees(OTHER_DRIVER, PAGE)), (None, None));

        // A thread's memory that is being torn down is not mapped again.
        world(|world| world.excluded = Some(PAGE));
        assert_eq!(driver_window::map(owner(9, DRIVER), PAGE, false), Err(0xC000_0005));
        world(|world| world.excluded = None);

        // A mapping that cannot be taken away stays known, and no other caller gets the window.
        assert_eq!(driver_window::map(owner(8, DRIVER), PAGE, false), Ok(true));
        world(|world| world.refuse_unmap = true);
        driver_window::clear(DRIVER);
        assert!(driver_window::map(owner(9, DRIVER), PAGE, false).is_err());
        assert!(driver_window::detach_process(8).is_err());
        world(|world| world.refuse_unmap = false);
        driver_window::detach_process(8).unwrap();
        driver_window::clear_all();
        assert_eq!(world(|world| (world.mapped.len(), world.copied.len())), (0, 0));
    }
}

const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const SHARED: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");

fn before(text: &str, first: &str, second: &str) -> bool {
    let first = text.find(first).unwrap_or_else(|| panic!("{first}"));
    first < text[first..].find(second).map(|at| first + at).unwrap_or(0)
}

/// The window is empty before a lane runs and after it stopped, so nested requests and requests
/// that follow a parked one never see another caller's page.
#[test]
fn every_entry_and_exit_of_a_driver_empties_its_window() {
    let enter = &PUMP[PUMP.find("unsafe fn component_pump_enter(").unwrap()..];
    assert!(before(enter, "driver_client_fault::enter(ch);", "pump_deliver_initial_request(ch,"));
    assert!(before(enter, "component_pump_loop(ch, first,", "driver_client_fault::leave(ch);"));
    let resumed = &PUMP[PUMP.find("unsafe fn component_pump_continue_receive_half_scoped(").unwrap()..];
    let resumed = &resumed[..resumed.find("unsafe fn component_pump_resume_user_callback(").unwrap()];
    assert!(before(resumed, "driver_client_fault::enter(ch);", "let first = if let Some(reply) = gui_reply"));
    assert!(before(resumed, "component_pump_loop(", "driver_client_fault::leave(ch);"));
    assert!(before(SHARED, "driver_client_fault::enter_unknown();", "runtime::resume_service_exact("));
    assert!(before(SHARED, "component_pump_loop(", "driver_client_fault::leave(&channel);"));
    let loops = PUMP.matches("component_pump_loop(").count() + SHARED.matches("component_pump_loop(").count();
    assert_eq!(loops, 4, "the definition and three uses");
}

/// The client's rules decide before the fault may become a zeroed page of the driver's own.
#[test]
fn a_driver_never_gets_an_empty_page_for_its_callers_address() {
    let pump = &PUMP[PUMP.find("unsafe fn component_pump_loop(").unwrap()..];
    assert!(before(pump, "driver_client_fault::service(ch,", "if !pump_service_vm_fault("));
    let fault = include_str!("../../../components/ntos-executive/src/driver_client_fault.rs");
    assert!(before(fault, "pagefile_work::provider_fault(", "driver_window::map("));
}
