//! A published page read makes its exact retained worker eligible before fallback.

use std::process::Command;

#[test]
fn published_data_read_runs_before_its_retry_deadline() {
    let source = include_str!("../../../components/ntos-executive/src/section_pagein_work.rs");
    let deadline = source
        .split_once("pub(crate) fn next_deadline(")
        .unwrap()
        .1
        .split_once("\nfn diagnostic_probe(")
        .unwrap()
        .0;
    let probe = source
        .split_once("unsafe fn published_irp(")
        .unwrap()
        .1
        .split_once("\npub(crate) unsafe fn redrive(")
        .unwrap()
        .0;
    let redrive = source
        .split_once("pub(crate) unsafe fn redrive(")
        .unwrap()
        .1
        .split_once("        EXECUTING_INDEX.store(")
        .unwrap()
        .0;
    let schedule = source
        .rsplit_once("\n    let now = monotonic_time_100ns();")
        .unwrap()
        .1;
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let prepare = service
        .split_once("unsafe fn prepare_service_receive(")
        .unwrap()
        .1
        .split_once("\n/// CONNECT and HOOK")
        .unwrap()
        .0;
    let fixture = format!(
        "{SUPPORT}\npub(crate) fn next_deadline({deadline}\nunsafe fn published_irp({probe}\n\
        pub(crate) unsafe fn redrive({redrive}\n{DRIVE}\n    let now = monotonic_time_100ns();{schedule}\n\
        unsafe fn prepare_service_receive({prepare}\n{CASE}"
    );
    let directory =
        std::env::temp_dir().join(format!("nt-section-pagein-wake-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "fixture compilation:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(
        result.status.success(),
        "native redrive:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

/// A page of a mapped file takes about seven steps. A system call or win32k that needs the page
/// waited for the 100 ms fallback before each of them; only a page fault ran through (#620).
#[test]
fn every_purpose_runs_on_while_its_steps_make_progress() {
    let source = include_str!("../../../components/ntos-executive/src/section_pagein_work.rs");
    let redrive = source.split_once("pub(crate) unsafe fn redrive(").unwrap().1;
    let drive = redrive.split_once("|handler| {").unwrap().1
        .split_once(".unwrap_or_else(").unwrap().0;
    assert!(drive.contains("LocalDriveBudget::new(LOCAL_STEPS).drive_while_local("));
    assert!(!drive.contains("Purpose::") && !drive.contains("is_fault"), "{drive}");
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(1_000_000);
static PUBLISHED_READ_WAKE: AtomicBool = AtomicBool::new(false);
const RETRY_DELAY: u64 = 1_000_000;
static CLOCK: AtomicU64 = AtomicU64::new(50_000);
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static LOOKUPS: AtomicU64 = AtomicU64::new(0);
static NESTED_SUBMISSION: AtomicU64 = AtomicU64::new(0);
static HELD_OWNER: AtomicBool = AtomicBool::new(false);
static mut WORK: Vec<Option<Work>> = Vec::new();
static mut DRIVEN: Vec<u64> = Vec::new();
static mut PUBLISHED: Option<IrpId> = None;
fn monotonic_time_100ns() -> u64 { CLOCK.load(Ordering::Relaxed) }
mod allocator { pub fn enter_durable() {} }
mod completion_retry { pub fn row_deadline(deadline: u64) -> u64 { deadline } }
#[derive(Clone, Copy, PartialEq, Eq)] struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
type PendingSectionPageReadId = u64;
#[derive(Clone, Copy)] enum Purpose { Fault, NonFault }
enum Phase { Pending(IrpId), QueryPending(IrpId) }
struct ExecNtHandler;
struct Work {
    phase: Phase, purpose: Purpose, tid: u64, read_id: Option<u64>, ready_probe: Option<IrpId>,
    section: u64, lease: u64, page_index: u64,
}
struct Reads;
impl Reads {
    fn bound_key_if(&self, id: u64, section: u64, lease: u64, page: u64) -> Option<u64> {
        (section == 1 && lease == 2 && page == 3).then_some(id)
    }
}
static mut READS: Reads = Reads;
mod driver_launch {
    use super::*;
    pub struct Io;
    impl Io {
        pub fn completed_irp(&self, irp: IrpId) -> Option<()> {
            LOOKUPS.fetch_add(1, Ordering::Relaxed);
            (unsafe { PUBLISHED } == Some(irp)).then_some(())
        }
    }
    pub fn io_manager_mut() -> Io { Io }
}
fn work(id: u64, lease: u64) -> Work {
    Work { phase: Phase::Pending(IrpId(id)), purpose: Purpose::Fault, tid: id + lease,
        read_id: Some(id), ready_probe: None, section: 1, lease, page_index: 3 }
}
mod section_metadata_work { pub unsafe fn refresh_published_header_wake() {} }
mod component_call_rundown { pub unsafe fn redrive_before_receive(_: &mut crate::ExecNtHandler) -> bool { false } }
mod pagefile_work { pub unsafe fn refresh_completed_wake() {} }
mod process_image_snapshot_work { pub unsafe fn refresh_published_read_wake() {} }
mod native_image_pagein_work { pub unsafe fn refresh_published_read_wake() {} }
mod object_answer_wake { pub unsafe fn collect_before_receive() {} }
mod section_pagein_work { pub(crate) use super::refresh_published_read_wake; }
// The MAP wake has its own independently extracted fixture.
mod provider_section_map_work { pub unsafe fn refresh_published_read_wake() {} }
// Committed registry report readiness has its own extracted fixture.
unsafe fn request_committed_report_poll_at_ordinary_receive() {}
mod component_resume {
    use super::*;
    pub enum ReceivePreparation { Ready, PendingDelivery }
    pub fn prepare_receive(_: &mut ExecNtHandler) -> ReceivePreparation {
        if DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire) == 0 {
            ReceivePreparation::Ready
        } else {
            ReceivePreparation::PendingDelivery
        }
    }
}
static DELAY_TIMER_TICKS_PENDING: AtomicU64 = AtomicU64::new(0);
static PUMP_TIMER_TICKS_DRAINED: AtomicU64 = AtomicU64::new(0);
static ARMED_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);
fn delay_timer_interrupt(_: &mut ExecNtHandler) {}
enum ReceiveArm { Idle }
fn arm_root_receive(_: &mut ExecNtHandler, _: ReceiveArm) -> bool {
    ARMED_DEADLINE.store(next_deadline().unwrap_or(u64::MAX), Ordering::Release);
    true
}
mod service_sec_image {
    use super::*;
    pub struct ParkedTurns {
        pub add_device_exclusive: bool,
    }
    pub fn parked_turn_snapshot() -> ParkedTurns {
        ParkedTurns { add_device_exclusive: false }
    }
    pub fn held_settlement_owner() -> Option<()> {
        HELD_OWNER.load(Ordering::Acquire).then_some(())
    }
}
// No autonomous retirement is pending in this independent wake fixture.
mod executive_ingress {
    pub fn ordinary_autonomous_retirement_scope() -> bool { unreachable!() }
}
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { unreachable!() } }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub fn autonomous_retirement_due() -> bool { false }
    pub unsafe fn redrive_autonomous_retirements() -> usize { unreachable!() }
    pub fn receive_child_pending() -> bool { false }
}}}}
"#;

const DRIVE: &str = r#"
        (&mut *core::ptr::addr_of_mut!(DRIVEN)).push(work.tid);
        // A provider can submit a fresh row while advance holds this row outside WORK.
        let nested_at = NESTED_SUBMISSION.swap(0, Ordering::AcqRel);
        if nested_at != 0 {
            NEXT.store(nested_at, Ordering::Release);
        }
        // Model a refused caller context: the work remains in its exact pending phase.
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
    }
"#;

const CASE: &str = r#"
fn main() {
    unsafe {
        let mut query = work(7, 2);
        query.phase = Phase::QueryPending(IrpId(7));
        query.tid = 50;
        let mut nonfault = work(7, 2);
        nonfault.purpose = Purpose::NonFault;
        nonfault.tid = 51;
        let mut stale_read = work(7, 2);
        stale_read.read_id = Some(70);
        stale_read.tid = 52;
        *core::ptr::addr_of_mut!(WORK) = vec![
            Some(work(7, 2)), Some(work(8, 2)), Some(work(7, 99)), Some(query),
            Some(nonfault), Some(stale_read),
        ];
        let mut handler = ExecNtHandler;
        PUBLISHED = Some(IrpId(7 + (1 << 32)));
        redrive(&mut handler);
        assert!((&*core::ptr::addr_of!(DRIVEN)).is_empty());
        PUBLISHED = Some(IrpId(7));
        redrive(&mut handler);
        assert_eq!(&*core::ptr::addr_of!(DRIVEN), &[9, 50, 51],
            "the exact terminal wakes a fault, a size query and a system call's page alike");
        assert_eq!(NEXT.load(Ordering::Acquire), 1_000_000, "early work preserves fallback");
        redrive(&mut handler);
        assert_eq!(&*core::ptr::addr_of!(DRIVEN), &[9, 50, 51], "a refused probe must not spin");

        // A different completion publishes between maintenance and ordinary Receive.
        PUBLISHED = Some(IrpId(8));
        let lookups = LOOKUPS.load(Ordering::Relaxed);
        assert_eq!(next_deadline(), Some(1_000_000));
        assert_eq!(wake_due(50_000), 0);
        assert_eq!(LOOKUPS.load(Ordering::Relaxed), lookups, "timer reads never borrow the manager");
        HELD_OWNER.store(true, Ordering::Release);
        assert!(prepare_service_receive(&mut handler));
        redrive(&mut handler);
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), 1_000_000);
        assert_eq!(LOOKUPS.load(Ordering::Relaxed), lookups, "the held owner keeps the manager");
        HELD_OWNER.store(false, Ordering::Release);
        DELAY_TIMER_TICKS_PENDING.store(1, Ordering::Release);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(PUMP_TIMER_TICKS_DRAINED.load(Ordering::Relaxed), 1);
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), 0, "arm the exact late wake");
        assert_eq!(&*core::ptr::addr_of!(DRIVEN), &[9, 50, 51], "Receive prep does not run the worker");
        assert_eq!(wake_due(50_000), 1);

        NESTED_SUBMISSION.store(60_000, Ordering::Release);
        redrive(&mut handler);
        assert_eq!(&*core::ptr::addr_of!(DRIVEN), &[9, 50, 51, 10]);
        assert_eq!(next_deadline(), Some(60_000), "keep a nested submission's earlier deadline");
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), 60_000, "a consumed wake does not rearm");
        CLOCK.store(60_000, Ordering::Relaxed);
        redrive(&mut handler);
        assert_eq!(&*core::ptr::addr_of!(DRIVEN), &[9, 50, 51, 10, 9, 10, 106, 50, 51, 52],
            "timer fallback still drives all retained rows");
    }
}
"#;
