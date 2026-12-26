//! #1212: a work item for a driver that cannot take a call now stays in the driver's own queue.
//! Before, it was claimed first, and the pump's refusal failed the whole driver.
//!
//! The fixture compiles the production per-driver drain and the refusal module.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const REFUSAL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_work_queue_refusal.rs");

fn item<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    &source[at..at + source[at..].find("\n}\n").expect("end of item") + 3]
}

#[test]
fn an_entry_waits_for_its_driver_and_then_runs_once() {
    let drain = item(LAUNCH, "unsafe fn drain_hosted_work_queue_for_instance(");
    let source = format!(
        "{SUPPORT}\nmod hosted_work_queue_refusal {{\n{}\n}}\nuse hosted_work_queue_refusal::*;\n\
         {drain}\n{CASES}", REFUSAL.replace("//!", "//"));
    let directory = std::env::temp_dir().join(format!("nt-queued-busy-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r##"
#![allow(static_mut_refs)]
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};
const STATUS_DEVICE_NOT_READY: i32 = -1;
const STATUS_INSUFFICIENT_RESOURCES: i32 = -2;
const STATUS_UNSUCCESSFUL: i32 = -3;
const STATUS_DEVICE_BUSY: i32 = 0x8000_0011u32 as i32;
const PASSIVE_LEVEL: u8 = 0;
const SH_HOSTED_CURRENT_IRQL: u64 = 0;
const SH_WORK_QUEUE_DROPS: u64 = 8;
const SH_WORK_QUEUE_DRAINED: u64 = 16;
const SH_WORK_QUEUE_CAPACITY: u64 = 4;
const SH_WORK_QUEUE_ENTRY_KIND: u64 = 0;
const SH_WORK_QUEUE_ENTRY_WORK_ITEM: u64 = 8;
const SH_WORK_QUEUE_ENTRY_ROUTINE: u64 = 16;
const SH_WORK_QUEUE_ENTRY_ARG0: u64 = 24;
const SH_WORK_QUEUE_ENTRY_ARG1: u64 = 32;
const HOSTED_WORK_QUEUE_KIND_EX: u64 = 1;
const HOSTED_WORK_QUEUE_KIND_IO: u64 = 2;
fn print_str(_: &[u8]) {} fn print_u64(_: u64) {} fn print_hex_u64(_: u64) {}
fn print_instance_driver_name(_: usize) {}
mod nt_process { pub mod native_handle { #[derive(Clone, Copy)] pub struct NativeHandleCaller; } }
mod nt_component_suspension {
    pub enum QueuedCallbackLaneAdmission { Admit, SettleFirst, Fenced }
}
#[derive(Clone, Copy)] struct DriverInstance { exec_shared_va: u64 }
#[derive(Debug, PartialEq)] enum HostedWorkQueueDrainProgress { Drained(u64), Suspended }
struct ExecVaWindow { code_va: u64 }
impl ExecVaWindow { fn try_for_instance(_: usize) -> Option<Self> { Some(Self { code_va: 1 }) } }

static mut SHARED: [u64; 3] = [0; 3];
static mut RING: [[u64; 5]; 4] = [[0; 5]; 4];
static mut HEAD: u64 = 0;
static mut TAIL: u64 = 0;
static mut FREE: bool = true;
static mut READY: bool = true;
static mut CLAIMED: bool = false;
static mut RAN: Vec<u64> = Vec::new();

/// The pump admits a call exactly when the lane is free.
unsafe fn driver_primary_busy(_: usize) -> bool { !FREE }
fn register_instance_ready(_: usize, ready: bool) { unsafe { READY = ready } }

#[derive(Clone, Copy)] struct Ready(u64);
impl Ready { fn sequence(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] struct Admission;
unsafe fn hosted_work_queue_admission(_: u64) -> Admission { Admission }
impl Admission {
    fn peek_ready(&self) -> Option<Ready> { unsafe { (HEAD < TAIL).then_some(Ready(HEAD)) } }
    fn claim_ready(&self) -> Option<Ready> {
        let ready = self.peek_ready(); unsafe { HEAD += 1 }; ready
    }
    fn cursors(&self) -> Self { *self }
    fn dequeued(&self) -> u64 { unsafe { HEAD } }
    fn reserved(&self) -> u64 { unsafe { TAIL } }
}
unsafe fn hosted_work_queue_slot(_: u64, sequence: u64) -> u64 {
    RING[(sequence % 4) as usize].as_mut_ptr() as u64
}
mod hosted_file_owners { pub fn generic_file_owner_high_water() -> u64 { 0 } }
mod component_scheduler { pub struct HostedPumpRestore; }
mod hosted_work_queue_owner {
    use super::*;
    #[derive(Clone, Copy)] pub struct QueueEntryKey;
    impl QueueEntryKey { pub fn new(_: DriverInstance, _: u64, _: u64) -> Self { Self } }
    #[derive(Clone, Copy)] pub struct QueueEntry {
        pub kind: u64, pub work_item: u64, pub routine: u64, pub arg0: u64, pub arg1: u64 }
    #[derive(PartialEq)] pub enum RetainedCallback { Parked }
    pub unsafe fn lane_admission(_: usize) -> nt_component_suspension::QueuedCallbackLaneAdmission {
        nt_component_suspension::QueuedCallbackLaneAdmission::Admit }
    pub unsafe fn claim(_: usize, _: QueueEntryKey, _: QueueEntry, _: u64) -> bool {
        assert!(!CLAIMED); CLAIMED = true; true }
    pub unsafe fn discard_unclaimed(_: usize, _: QueueEntryKey) -> bool { CLAIMED = false; true }
    pub unsafe fn record_admission(_: usize, _: QueueEntryKey, _: Ready) -> bool { true }
    pub unsafe fn abort_before_enter(_: usize, _: QueueEntryKey) -> bool { CLAIMED = false; true }
    pub unsafe fn record_ndis(_: usize, _: QueueEntryKey, _: Option<Ndis>) -> bool { true }
    pub unsafe fn enter(_: usize, _: QueueEntryKey) -> Option<()> { Some(()) }
    pub unsafe fn acknowledge_return(_: usize, _: QueueEntryKey) -> bool { CLAIMED = false; true }
    pub unsafe fn retain_pump(_: usize, _: QueueEntryKey, _: component_scheduler::HostedPumpRestore)
        -> Option<RetainedCallback> { None }
}
#[derive(Clone, Copy)] struct Ndis;
unsafe fn begin_hosted_provider_ndis_work_item_dispatch(_: usize, _: u64, _: u64)
    -> Result<Option<Ndis>, i32> { Ok(None) }
unsafe fn mark_hosted_provider_ndis_work_item_dispatch_indeterminate(_: Ndis) {}
unsafe fn complete_hosted_provider_ndis_work_item_dispatch(_: Ndis) -> bool { true }
enum HostedComponentDispatchError { Kept(u64), Status(i32), Wall(u64) }
enum QueuedComponentTargetProgress {
    Returned(Result<u64, HostedComponentDispatchError>), Suspended(component_scheduler::HostedPumpRestore) }
unsafe fn dispatch_queued_component_target(_: usize, _: DriverInstance, _: u64, target: u64,
    _: [u64; 4], _: nt_process::native_handle::NativeHandleCaller) -> QueuedComponentTargetProgress
{
    if !FREE {
        return QueuedComponentTargetProgress::Returned(
            Err(HostedComponentDispatchError::Status(STATUS_DEVICE_BUSY)));
    }
    RAN.push(target);
    // An odd routine leaves its driver busy for a while.
    FREE = target % 2 == 0;
    QueuedComponentTargetProgress::Returned(Ok(0))
}
unsafe fn trace_hosted_work_queue_wall(_: usize, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64) {}
unsafe fn trace_hosted_work_queue_capacity(_: usize, _: u64, _: u64, _: u64, _: u64) {}
"##;

const CASES: &str = r##"
unsafe fn publish(routine: u64) {
    RING[(TAIL % 4) as usize] = [HOSTED_WORK_QUEUE_KIND_IO, 9, routine, 0, 0];
    TAIL += 1;
}
unsafe fn drain() -> Result<HostedWorkQueueDrainProgress, QueuedDrainRefusal> {
    let inst = DriverInstance { exec_shared_va: SHARED.as_mut_ptr() as u64 };
    drain_hosted_work_queue_for_instance(3, inst, nt_process::native_handle::NativeHandleCaller, false)
}
#[test]
fn a_busy_driver_keeps_its_entries_and_its_health() { unsafe {
    use HostedWorkQueueDrainProgress::Drained;
    write_volatile(SHARED.as_mut_ptr() as *mut u8, 2);
    FREE = false;
    publish(101); publish(200);
    for _ in 0..3 {
        assert_eq!(drain(), Ok(Drained(0)));
        assert!(READY && !CLAIMED && RAN.is_empty() && HEAD == 0, "nothing was claimed");
    }
    FREE = true;
    assert_eq!(drain(), Ok(Drained(1)), "the first callback left its driver busy");
    assert_eq!((RAN.as_slice(), HEAD), (&[101][..], 1));
    FREE = true;
    assert_eq!(drain(), Ok(Drained(1)));
    assert_eq!(drain(), Ok(Drained(0)));
    assert_eq!(RAN, [101, 200], "each runs once, in order");
    assert!(READY && !CLAIMED);
    assert_eq!(read_volatile(SHARED.as_ptr() as *const u8), 2, "the driver's IRQL is restored");
} }
"##;
