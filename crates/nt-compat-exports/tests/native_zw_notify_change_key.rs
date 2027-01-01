//! #1463: `btrfs.sys` watches its registry key with a work item. Runs the production module: the
//! driver's request reaches root whole, and a change queues the item for that driver only.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_zw_notify_change_key.rs");

#[test]
fn a_change_of_the_key_queues_the_drivers_work_item() {
    compiled_module::run("zw-notify-change-key", &[], SUPPORT, MODULE, CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
use std::ptr::{read_unaligned, read_volatile, write_unaligned, write_volatile};

pub const STATUS_PENDING: i32 = 0x103;
pub const STATUS_ACCESS_VIOLATION: i32 = 0xc000_0005u32 as i32;
pub const STATUS_INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
pub const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
pub const STATUS_NOT_SUPPORTED: i32 = 0xc000_00bbu32 as i32;
pub const HOSTED_REGISTRY_ARG_DATA_OFF: u64 = 0x40;
pub const HOSTED_REGISTRY_OP_NOTIFY_CHANGE: u64 = 21;
pub const HOSTED_WORK_QUEUE_KIND_EX: u64 = 1;
mod nt_process {
    pub type ProcessId = u32;
    pub mod native_handle {
        #[derive(Clone, Copy)]
        pub struct NativeHandleCaller;
        pub enum NativeHandleScope { Table { owner: u32, handle: u32, kernel: bool }, CurrentProcess }
    }
}
use nt_process::native_handle::{NativeHandleCaller, NativeHandleScope};
pub struct Processes;
impl Processes {
    pub fn decode_native_handle(&self, _: NativeHandleCaller, value: u64) -> Result<NativeHandleScope, u32> {
        if value == u64::MAX { return Ok(NativeHandleScope::CurrentProcess); }
        Ok(NativeHandleScope::Table { owner: 4, handle: value as u32 & 0x7fff_ffff, kernel: true })
    }
}
pub fn with_provider_process_manager<R>(run: impl FnOnce(&mut Processes) -> R) -> R { run(&mut Processes) }
pub struct DriverExportRegistry;
impl DriverExportRegistry { pub fn bind(&mut self, _: &str, _: u64) {} }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostedDomainIdentity(pub u64);
#[derive(Clone, Copy)]
pub struct DriverInstance { pub faulted: bool, pub exec_shared_va: u64, pub domain: u64 }
pub fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(HostedDomainIdentity(inst.domain))
}
pub struct Path;
impl Path { pub fn as_str(&self) -> &str { r"\Registry\Machine\Test" } }
pub struct Target;
impl Target { pub fn path(&self) -> Path { Path } }
pub struct Slot { pub target: Target }
pub unsafe fn driver_registry_handle_slot(_: NativeHandleCaller, handle: u64, access: u32) -> Result<Slot, i32> {
    assert_eq!(access, 0x10, "KEY_NOTIFY");
    if handle == 0x8000_0010 { Ok(Slot { target: Target }) } else { Err(STATUS_INVALID_HANDLE) }
}

thread_local! {
    pub static PAGE: u64 = Box::leak(vec![0u64; 64].into_boxed_slice()).as_ptr() as u64;
    pub static STACK: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
    pub static INSTANCE: Cell<Option<DriverInstance>> = const { Cell::new(None) };
    pub static EARLY: Cell<bool> = const { Cell::new(false) };
    pub static LOCKED: Cell<bool> = const { Cell::new(false) };
    pub static QUEUED: RefCell<Vec<[u64; 6]>> = const { RefCell::new(Vec::new()) };
    pub static POLLS: Cell<u32> = const { Cell::new(0) };
    pub static WATCHES: RefCell<Vec<((u32, u64), u32, bool, module::DriverKeyWatcher)>> =
        const { RefCell::new(Vec::new()) };
}
pub struct Handler;
impl Handler {
    pub unsafe fn watch_key_for_driver(&mut self, body: (u32, u64), path: &str, filter: u32,
        tree: bool, watcher: module::DriverKeyWatcher) -> u32 {
        assert_eq!(path, r"\Registry\Machine\Test");
        WATCHES.with_borrow_mut(|watches| watches.push((body, filter, tree, watcher)));
        STATUS_PENDING as u32
    }
}
pub fn driver_registry_live_handler() -> Result<&'static mut Handler, i32> {
    if EARLY.get() { Err(0xc000_00a3u32 as i32) } else { Ok(Box::leak(Box::new(Handler))) }
}
pub mod registry_mutation_work {
    pub unsafe fn queue_driver_watch(body: (u32, u64), path: &str, filter: u32, tree: bool,
        watcher: crate::module::DriverKeyWatcher) -> u32 {
        assert!(crate::EARLY.get());
        crate::Handler.watch_key_for_driver(body, path, filter, tree, watcher)
    }
}
pub struct Guard;
impl Drop for Guard { fn drop(&mut self) { LOCKED.set(false) } }
pub fn component_device_reply_lock() -> Guard { assert!(!LOCKED.replace(true)); Guard }
pub fn current_component_stack() -> Option<std::ops::Range<u64>> { let (from, to) = STACK.get(); Some(from..to) }
pub mod hosted_lane_window { pub fn component_arg() -> u64 { crate::PAGE.with(|page| *page) } }
pub unsafe fn hosted_registry_broker_call(op: u64, a1: u64, a2: u64, a3: u64) -> (i32, u64, u64) {
    assert!(LOCKED.get(), "the argument page is this call's");
    assert_eq!(op, HOSTED_REGISTRY_OP_NOTIFY_CHANGE);
    let inst = INSTANCE.get().unwrap();
    (module::service((3, inst), NativeHandleCaller, hosted_lane_window::component_arg(), a1, a2, a3), 0, 0)
}
pub fn instance(index: usize) -> Option<DriverInstance> { assert_eq!(index, 3); INSTANCE.get() }
pub fn component_to_exec_va_for_instance(_: usize, _: DriverInstance, va: u64, _: u64) -> Option<u64> { Some(va) }
pub unsafe fn publish_work_item(shared: u64, kind: u64, item: u64, routine: u64, a: u64, b: u64) -> bool {
    QUEUED.with_borrow_mut(|queued| queued.push([shared, kind, item, routine, a, b]));
    true
}
pub fn monotonic_time_100ns() -> u64 { 5 }
pub mod timer_deadline {
    pub fn expedite_queued_work_receive_poll(now: u64) { assert_eq!(now, 5); crate::POLLS.set(crate::POLLS.get() + 1); }
}
"##;

const CASES: &str = r##"
use module::*;
const KEY: u64 = 0x8000_0010;
const LIVE: DriverInstance = DriverInstance { faulted: false, exec_shared_va: 0x9000, domain: 7 };

struct Driver { item: [u64; 4], iosb: [u64; 2] }
impl Driver {
    fn new() -> Box<Self> {
        INSTANCE.set(Some(LIVE));
        Box::new(Self { item: [0, 0, 0x1234, 0x5678], iosb: [u64::MAX; 2] })
    }
    fn item(&self) -> u64 { self.item.as_ptr() as u64 }
    fn iosb(&mut self) -> u64 { self.iosb.as_mut_ptr() as u64 }
    fn watch(&mut self, key: u64, event: u64, item: u64, asynchronous: u8) -> i32 {
        let iosb = self.iosb();
        unsafe { notify_change_key(key, event, item, 1, iosb, 4, 1, 0, 0, asynchronous) }
    }
}

#[test]
fn the_item_is_queued_once_the_key_changes() {
    let mut driver = Driver::new();
    let item = driver.item();
    assert_eq!(driver.watch(KEY, 0, item, 1), STATUS_PENDING);
    assert_eq!(driver.iosb[0] as u32, 0x103);
    assert!(QUEUED.take().is_empty(), "nothing changed yet");
    let (body, filter, tree, watcher) = WATCHES.take().pop().unwrap();
    assert_eq!((body, filter, tree), ((4, 0x10), 4, true), "the body a close names");
    // The driver may use its item again; what was asked for stays.
    driver.item = [0; 4];
    unsafe { watcher.deliver(0x10c) };
    assert_eq!(driver.iosb, [0x10c, 0]);
    assert_eq!(QUEUED.take(), [[0x9000, 1, item, 0x1234, 0x5678, 0]]);
    assert_eq!(POLLS.get(), 1, "root comes back for the item");
}

#[test]
fn a_watch_from_before_the_handler_is_kept_for_it() {
    EARLY.set(true);
    let mut driver = Driver::new();
    let item = driver.item();
    assert_eq!(driver.watch(KEY, 0, item, 1), STATUS_PENDING);
    let (body, filter, tree, watcher) = WATCHES.take().pop().unwrap();
    assert_eq!((body, filter, tree), ((4, 0x10), 4, true));
    unsafe { watcher.deliver(0x10c) };
    assert_eq!(QUEUED.take().len(), 1);
}

#[test]
fn a_status_block_on_the_callers_stack_is_not_written_later() {
    let mut driver = Driver::new();
    let (item, iosb) = (driver.item(), driver.iosb());
    STACK.set((iosb, iosb + 16));
    assert_eq!(driver.watch(KEY, 0, item, 1), STATUS_PENDING);
    driver.iosb = [0x55; 2];
    unsafe { WATCHES.take().pop().unwrap().3.deliver(0x10c) };
    assert_eq!(driver.iosb, [0x55; 2]);
    assert_eq!(QUEUED.take().len(), 1);
}

#[test]
fn another_driver_in_the_same_place_gets_nothing() {
    for later in [
        None,
        Some(DriverInstance { domain: 8, ..LIVE }),
        Some(DriverInstance { faulted: true, ..LIVE }),
        Some(DriverInstance { exec_shared_va: 0, ..LIVE }),
    ] {
        let mut driver = Driver::new();
        let item = driver.item();
        assert_eq!(driver.watch(KEY, 0, item, 1), STATUS_PENDING);
        INSTANCE.set(later);
        unsafe { WATCHES.take().pop().unwrap().3.deliver(0x10c) };
        assert_eq!(driver.iosb[0] as u32, 0x103);
        assert!(QUEUED.take().is_empty());
    }
}

#[test]
fn what_cannot_be_kept_is_refused() {
    let mut driver = Driver::new();
    let item = driver.item();
    assert_eq!(driver.watch(KEY, 0x20, item, 1), STATUS_NOT_SUPPORTED);
    assert_eq!(driver.watch(KEY, 0, item, 0), STATUS_NOT_SUPPORTED);
    assert_eq!(driver.watch(KEY, 0, 0, 1), STATUS_NOT_SUPPORTED);
    assert_eq!(driver.watch(0x8000_0014, 0, item, 1), STATUS_INVALID_HANDLE);
    driver.item[2] = 0;
    assert_eq!(driver.watch(KEY, 0, item, 1), STATUS_INVALID_PARAMETER, "no routine");
    assert_eq!(unsafe { notify_change_key(KEY, 0, item, 1, 0, 4, 1, 0, 0, 1) }, STATUS_ACCESS_VIOLATION);
    assert!(WATCHES.take().is_empty());
}
"##;
