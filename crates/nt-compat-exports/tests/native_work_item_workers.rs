//! #1316: a driver may wait, in a dispatch routine or in a work item, for another of its own work
//! items. Compiles the production worker module, the ring and the worker policy, and runs the
//! worker loop on real threads against a serialized root.

const WORKERS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_work_item_workers.rs");

#[test]
fn work_items_run_beside_the_driver() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../");
    let source = format!(
        "extern crate alloc;\n\
         mod nt_hosted_runtime {{ #[path = \"{root}nt-hosted-runtime/src/work_item_workers.rs\"]\n\
         pub mod work_item_workers; }}\n\
         #[path = \"{root}nt-component-suspension/src/hosted_work_queue_admission.rs\"]\n\
         mod admission;\n\
         mod hosted_work_item_workers {{\n{}\n}}\n{SUPPORT}\n{CASES}",
        WORKERS.replace("//!", "//").replace("extern \"win64\"", "extern \"C\""),
    );
    let directory = std::env::temp_dir().join(format!("nt-work-item-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(
        ran.status.success(),
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
}

const SUPPORT: &str = r##"
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::cell::Cell;
use std::sync::{mpsc, Condvar, Mutex};
use std::time::Duration;

const STATUS_SUCCESS: i32 = 0;
const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;
const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;
const PASSIVE_LEVEL: u8 = 0;
const FSD_DATA_VADDR: u64 = 0x1000;
const FSD_DATA_WORK_ITEM_EVENT_OFF: u64 = 0;
const SH_WORK_QUEUE_DROPS: u64 = 0;
const SH_WORK_QUEUE_DRAINED: u64 = 8;
const SH_WORK_QUEUE_ENTRY_KIND: u64 = 0;
const SH_WORK_QUEUE_ENTRY_WORK_ITEM: u64 = 8;
const SH_WORK_QUEUE_ENTRY_ROUTINE: u64 = 16;
const SH_WORK_QUEUE_ENTRY_ARG0: u64 = 24;
const SH_WORK_QUEUE_ENTRY_ARG1: u64 = 32;
const HOSTED_WORK_QUEUE_KIND_EX: u64 = 1;
const HOSTED_WORK_QUEUE_KIND_IO: u64 = 2;
const RING: usize = 8;

type Ring = admission::HostedWorkQueueAdmission<RING>;
type Vec<T> = alloc::vec::Vec<T>;
use hosted_work_item_workers as workers;

static SHARED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static SLOTS: [[AtomicU64; 5]; RING] = [const { [const { AtomicU64::new(0) }; 5] }; RING];
static ADMISSION: std::sync::OnceLock<Ring> = std::sync::OnceLock::new();
unsafe fn hosted_work_queue_admission(_: u64) -> &'static Ring { ADMISSION.get_or_init(Ring::new) }
unsafe fn hosted_work_queue_slot(_: u64, sequence: u64) -> u64 {
    SLOTS[sequence as usize % RING].as_ptr() as u64
}

/// Root serves one request at a time.
static ROOT: Mutex<()> = Mutex::new(());
static EVENT: Mutex<bool> = Mutex::new(false);
static EVENT_SET: Condvar = Condvar::new();
static ENTRY: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicUsize = AtomicUsize::new(0);
static FAULTED: AtomicBool = AtomicBool::new(false);
static NDIS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
thread_local! {
    static THREAD: Cell<u64> = const { Cell::new(0) };
    static INTERRUPT: Cell<bool> = const { Cell::new(false) };
}

#[derive(Clone, Copy, PartialEq)] struct HostedDomainIdentity;
#[derive(Clone, Copy)] struct DriverInstance { faulted: bool, exec_shared_va: u64 }
fn instance(index: usize) -> Option<DriverInstance> {
    (index == 0).then(|| DriverInstance {
        faulted: FAULTED.load(Ordering::SeqCst), exec_shared_va: SHARED.as_ptr() as u64 })
}
fn instance_ref(index: usize) -> Option<&'static DriverInstance> {
    instance(index).map(|record| &*Box::leak(Box::new(record)))
}
unsafe fn driver_instances() -> Option<&'static Vec<()>> {
    static ROWS: std::sync::OnceLock<Vec<()>> = std::sync::OnceLock::new();
    Some(ROWS.get_or_init(|| vec![()]))
}
fn instance_domain_identity(_: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(HostedDomainIdentity)
}
fn register_instance_ready(_: usize, ready: bool) { FAULTED.store(!ready, Ordering::SeqCst); }
fn print_instance_driver_name(_: usize) {}
fn print_str(_: &[u8]) {} fn print_u64(_: u64) {} fn print_hex(_: u32) {}
fn component_to_exec_va_for_instance(_: usize, _: DriverInstance, va: u64, _: u64) -> Option<u64> {
    Some(va)
}
mod kevent {
    pub enum EventKind { Synchronization }
    pub unsafe fn init_kevent(_: *mut u8, _: EventKind, _: bool) {}
    pub unsafe fn kevent_set(_: *mut u8) -> bool {
        *super::EVENT.lock().unwrap() = true;
        super::EVENT_SET.notify_one();
        false
    }
}
fn wake_hosted_driver_waiters_for_instance(_: usize, _: &[u8]) -> u64 { 0 }
fn s_ke_wait_for_single_object(_: u64, _: u32, _: u8, _: u8, _: u64) -> i32 {
    let mut set = EVENT_SET.wait_while(EVENT.lock().unwrap(), |set| !*set).unwrap();
    *set = false;
    STATUS_SUCCESS
}

mod nt_component_suspension { pub mod peer_registry { #[derive(Clone, Copy)]
    pub struct PeerRoute(pub u64); impl PeerRoute { pub fn badge(self) -> u64 { self.0 } } } }
use nt_component_suspension::peer_registry::PeerRoute;
#[derive(Clone, Copy)]
struct HostedDriverThreadRuntime { handle: u64, construction: usize, cnode: u64, sched_context: u64 }
unsafe fn build_hosted_driver_thread(_: usize, _: DriverInstance, _: HostedDomainIdentity,
    entry: u64, _: u64, _: u64) -> Result<HostedDriverThreadRuntime, i32> {
    ENTRY.store(entry, Ordering::SeqCst);
    let handle = STARTED.fetch_add(1, Ordering::SeqCst) as u64 + 1;
    Ok(HostedDriverThreadRuntime { handle, construction: 0, cnode: 0, sched_context: 0 })
}
unsafe fn enroll_hosted_driver_thread(row: HostedDriverThreadRuntime) -> Result<PeerRoute, i32> {
    Ok(PeerRoute(row.handle))
}
mod hosted_thread_resources {
    pub unsafe fn internal_system_target() -> Result<u64, u32> { Ok(0) }
    pub unsafe fn cancel_unstarted(_: usize) {}
}
mod hosted_ingress_sources { pub fn primary_route(_: usize) -> Option<()> { Some(()) } }
struct Table;
impl Table { fn get(&self, thread: u64) -> Option<Thread> {
    (!ENDED.lock().unwrap().contains(&thread)).then_some(Thread { exit_status: None })
} }
static ENDED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
struct Thread { exit_status: Option<i32> }
static mut HOSTED_DRIVER_THREAD_TABLES: Option<[Table; 1]> = Some([Table]);
static HOSTED_DRIVER_SYSTEM_THREAD_SPAWNS: AtomicU64 = AtomicU64::new(0);

mod spawn_hosts {
    pub struct PumpChannel;
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        pub enum ProtocolStartFailure { ResumeUncertain(u64) }
        pub unsafe fn start_autonomous(route: crate::PeerRoute, _: u64, _: u64,
            commit: impl FnOnce() -> Result<(), u32>) -> Result<(), ProtocolStartFailure> {
            commit().unwrap();
            let entry: extern "C" fn(u64) = core::mem::transmute(
                crate::ENTRY.load(crate::Ordering::SeqCst) as usize);
            std::thread::spawn(move || {
                crate::THREAD.set(route.badge());
                entry(0);
                crate::ENDED.lock().unwrap().push(route.badge());
            });
            Ok(())
        }
    } } }
}
mod allocator { pub struct Durable; pub fn enter_durable() -> Durable { Durable } }
mod provider_bugcheck { pub unsafe fn report(code: u32, _: [u64; 4]) -> ! { panic!("{code:x}") } }
fn instance_for_pump_channel(_: &spawn_hosts::PumpChannel, _: u64)
    -> Option<(usize, DriverInstance)> { instance(0).map(|inst| (0, inst)) }
struct Caller { runtime: Option<HostedDriverThreadRuntime> }
fn hosted_driver_caller(_: usize, _: DriverInstance, badge: u64) -> Option<Caller> {
    Some(Caller { runtime: (badge != 0).then_some(HostedDriverThreadRuntime {
        handle: badge, construction: 0, cnode: 0, sched_context: 0 }) })
}

unsafe fn hosted_irq_lane_context() -> Option<()> { INTERRUPT.get().then_some(()) }
unsafe fn hosted_current_irql() -> u8 { PASSIVE_LEVEL }
unsafe fn call_on4_raw(info: u64, operation: u64, _: u64, _: u64, _: u64)
    -> (u64, u64, u64, u64, u64) {
    assert_eq!(info, (workers::LABEL << 12) | 4);
    let _root = ROOT.lock().unwrap();
    let (status, words) = workers::service(&spawn_hosts::PumpChannel, 0, THREAD.get(), operation);
    (4, status as u32 as u64, words[0], words[1], words[2])
}
unsafe fn call_hosted_pe(routine: u64, arguments: &[u64]) -> u64 {
    core::mem::transmute::<usize, fn(u64, u64)>(routine as usize)(arguments[0], arguments[1]);
    0
}

#[derive(Clone, Copy)] struct HostedProviderNdisWorkItemDispatch;
unsafe fn begin_hosted_provider_ndis_work_item_dispatch(_: usize, work_item: u64, _: u64)
    -> Result<Option<HostedProviderNdisWorkItemDispatch>, i32> {
    if work_item != 77 { return Ok(None); }
    NDIS.lock().unwrap().push("begin");
    Ok(Some(HostedProviderNdisWorkItemDispatch))
}
unsafe fn complete_hosted_provider_ndis_work_item_dispatch(
    _: HostedProviderNdisWorkItemDispatch) -> bool {
    NDIS.lock().unwrap().push("complete");
    true
}
unsafe fn mark_hosted_provider_ndis_work_item_dispatch_indeterminate(
    _: HostedProviderNdisWorkItemDispatch) { panic!("indeterminate") }
"##;

const CASES: &str = r##"
fn queue(kind: u64, work_item: u64, routine: fn(u64, u64), arg0: u64, arg1: u64) {
    unsafe {
        let ring = hosted_work_queue_admission(0);
        let reservation = ring.reserve().unwrap();
        let slot = &SLOTS[reservation.sequence() as usize % RING];
        for (cell, value) in slot.iter().zip([kind, work_item, routine as usize as u64, arg0, arg1]) {
            cell.store(value, Ordering::SeqCst);
        }
        ring.publish(reservation).unwrap();
        workers::queued();
    }
}
fn sender(sender: &mpsc::Sender<u64>) -> u64 { sender as *const _ as u64 }
/// The test may end as soon as it has the value, so the worker sends through a sender of its own.
fn tell(to: u64, value: u64) {
    let own = unsafe { (*(to as *const mpsc::Sender<u64>)).clone() };
    own.send(value).unwrap();
}
const LONG: Duration = Duration::from_secs(20);

#[test]
fn a_dispatch_routine_waits_for_its_own_work_item() {
    // This thread is the driver's dispatch lane: it does not return before the item ran.
    let (done, ran) = mpsc::channel();
    queue(HOSTED_WORK_QUEUE_KIND_IO, 1, tell, sender(&done), 5);
    assert_eq!(ran.recv_timeout(LONG), Ok(5));
}

static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
fn wait_for_the_gate(to: u64, value: u64) {
    drop(GATE.1.wait_while(GATE.0.lock().unwrap(), |open| !*open).unwrap());
    tell(to, value);
}
fn open_the_gate(to: u64, value: u64) {
    *GATE.0.lock().unwrap() = true;
    GATE.1.notify_all();
    tell(to, value);
}

#[test]
fn a_work_item_waits_for_a_later_one() {
    let (done, ran) = mpsc::channel();
    queue(HOSTED_WORK_QUEUE_KIND_IO, 1, wait_for_the_gate, sender(&done), 1);
    queue(HOSTED_WORK_QUEUE_KIND_IO, 2, open_the_gate, sender(&done), 2);
    let mut both = [ran.recv_timeout(LONG).unwrap(), ran.recv_timeout(LONG).unwrap()];
    both.sort();
    assert_eq!(both, [1, 2]);
    // Two workers are enough from now on, for more items than the ring holds.
    let started = STARTED.load(Ordering::SeqCst);
    for value in 0..40 {
        queue(HOSTED_WORK_QUEUE_KIND_IO, 3, tell, sender(&done), value);
        assert_eq!(ran.recv_timeout(LONG), Ok(value));
    }
    assert!(STARTED.load(Ordering::SeqCst) <= started + 1);
}

#[test]
fn root_finds_what_an_interrupt_lane_queued() {
    let (done, ran) = mpsc::channel();
    INTERRUPT.set(true);
    queue(HOSTED_WORK_QUEUE_KIND_IO, 1, tell, sender(&done), 9);
    INTERRUPT.set(false);
    { let _root = ROOT.lock().unwrap(); unsafe { workers::provide_workers() } }
    assert_eq!(ran.recv_timeout(LONG), Ok(9));
}

#[test]
fn an_ndis_item_is_settled_after_its_routine_returned() {
    let (done, ran) = mpsc::channel();
    fn routine(to: u64, _: u64) { NDIS.lock().unwrap().push("routine"); tell(to, 0); }
    queue(HOSTED_WORK_QUEUE_KIND_EX, 77, routine, sender(&done), 0);
    ran.recv_timeout(LONG).unwrap();
    // The worker's next request settles it.
    for _ in 0..2000 {
        if NDIS.lock().unwrap().len() == 3 { break; }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*NDIS.lock().unwrap(), ["begin", "routine", "complete"]);
}

#[test]
fn only_a_worker_is_given_an_item() {
    let _root = ROOT.lock().unwrap();
    let (status, _) = unsafe { workers::service(&spawn_hosts::PumpChannel, 0, 0, 2) };
    assert_eq!(status, STATUS_ACCESS_DENIED);
    let (status, _) = unsafe { workers::service(&spawn_hosts::PumpChannel, 0, 4000, 2) };
    assert_eq!(status, STATUS_ACCESS_DENIED);
}

/// Root asks until the workers have ended, as it does for a pending unload.
fn unload() -> bool {
    for _ in 0..2000 {
        let ended = { let _root = ROOT.lock().unwrap();
            unsafe { workers::stop(0, HostedDomainIdentity) } };
        if ended { return true; }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

#[test]
fn y_an_unload_ends_every_worker_after_the_items() {
    let (done, ran) = mpsc::channel();
    *GATE.0.lock().unwrap() = false;
    queue(HOSTED_WORK_QUEUE_KIND_IO, 1, wait_for_the_gate, sender(&done), 1);
    INTERRUPT.set(true);
    queue(HOSTED_WORK_QUEUE_KIND_IO, 2, tell, sender(&done), 2);
    INTERRUPT.set(false);
    { let _root = ROOT.lock().unwrap();
        assert!(!unsafe { workers::stop(0, HostedDomainIdentity) }, "an item still runs"); }
    assert_eq!(ran.recv_timeout(LONG), Ok(2), "an item queued before the unload runs");
    open_the_gate(sender(&done), 3);
    assert!(unload());
    let mut last = [ran.recv().unwrap(), ran.recv().unwrap()];
    last.sort();
    assert_eq!(last, [1, 3]);
    assert_eq!(ENDED.lock().unwrap().len(), STARTED.load(Ordering::SeqCst));
    assert!(unload(), "a driver without workers has nothing to end");
}

#[test]
fn z_a_failed_driver_gets_no_worker() {
    let (done, ran) = mpsc::channel();
    FAULTED.store(true, Ordering::SeqCst);
    queue(HOSTED_WORK_QUEUE_KIND_IO, 1, tell, sender(&done), 1);
    assert!(ran.recv_timeout(Duration::from_millis(200)).is_err());
}
"##;
