//! A published Section MAP read has its own exact root wake, even when a
//! speculative native READY hint was already tried. Exercise the actual native
//! selection and ordinary receive preparation against controlled owner rows.

use std::process::Command;

#[test]
fn map_publication_wakes_exact_read_before_fallback() {
    let source = include_str!("../../../components/ntos-executive/src/provider_section_map_work.rs");
    let deadline = source
        .split_once("pub(crate) fn next_deadline(")
        .unwrap().1
        .split_once("\n/// Read-only receipt")
        .unwrap().0;
    // Include the actual readiness, selection and retry scheduling functions.
    // Only advance is modeled: no guest or physical backend is entered.
    let drive = source.split_once("pub(crate) fn wake_due(").unwrap().1;
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let prepare = service
        .split_once("unsafe fn prepare_service_receive(")
        .unwrap().1
        .split_once("\n/// CONNECT and HOOK")
        .unwrap().0;
    let refresh_module = if source.contains("fn refresh_published_read_wake(") {
        "mod provider_section_map_work { pub(crate) use super::refresh_published_read_wake; }"
    } else {
        ""
    };
    let fixture = format!(
        "{SUPPORT}\npub(crate) fn next_deadline({deadline}\npub(crate) fn wake_due({drive}\n\
         {refresh_module}\nunsafe fn prepare_service_receive({prepare}\n{CASES}"
    );
    let directory = std::env::temp_dir().join(format!("nt-section-map-wake-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "fixture compilation:\n{}", String::from_utf8_lossy(&built.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(result.status.success(), "native Section MAP wake:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static EXECUTING: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(FALLBACK);
static PUBLISHED_READ_WAKE: AtomicBool = AtomicBool::new(false);
const RETRY_DELAY: u64 = 1_000_000;
const FALLBACK: u64 = 1_000_000;
const EARLY: u64 = 50_000;
static CLOCK: AtomicU64 = AtomicU64::new(EARLY);
static LOOKUPS: AtomicU64 = AtomicU64::new(0);
static NATIVE_LOOKUPS: AtomicU64 = AtomicU64::new(0);
static HELD_OWNER: AtomicBool = AtomicBool::new(false);
static ADD_DEVICE: AtomicBool = AtomicBool::new(false);
static QUEUED_CALLBACK: AtomicBool = AtomicBool::new(false);
static RECEIVE_CHILD: AtomicBool = AtomicBool::new(false);
static CONSUME: AtomicBool = AtomicBool::new(false);
static mut WORK: Vec<Option<Work>> = Vec::new();
static mut DRIVEN: Vec<u64> = Vec::new();
static mut PUBLISHED: Option<IrpId> = None;
static mut NATIVE_READY: Option<IrpId> = None;
fn monotonic_time_100ns() -> u64 { CLOCK.load(Ordering::Relaxed) }
mod allocator { pub fn enter_durable() {} }
mod completion_retry { pub fn row_deadline(deadline: u64) -> u64 { deadline } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)] struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
type PendingSectionPageReadId = u64;
const READ_A: u64 = 0x1_0000_0001;
const READ_B: u64 = 0x1_0000_0002;
const READ_NEW: u64 = 0x2_0000_0001;
const IRP_A: IrpId = IrpId(0x100_0000_0007);
const IRP_B: IrpId = IrpId(0x100_0000_0008);
const IRP_NEW: IrpId = IrpId(0x200_0000_0007);
const SECTION: u64 = 0x1_0000_0100;
const LEASE: u64 = 0x1_0000_0200;
const PAGE: usize = 3;
#[derive(Clone, Copy)] struct Prepared { section: u64 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase { ReadPending(IrpId), QueryPending(IrpId), ReplyEntered, Indeterminate, Done }
enum SectionMapPhase { PendingReadWait, PendingQueryWait, ReplyAckWait, Unattributed }
struct ExecNtHandler;
struct Work {
    phase: Phase, token: u64, retry_at: u64, read: Option<PendingSectionPageReadId>,
    ready_probe: Option<PendingSectionPageReadId>,
    published_probe: Option<PendingSectionPageReadId>,
    prepared: Option<Prepared>, lease: Option<u64>, page: usize,
}
impl Work { fn sample_enter(&mut self, _: SectionMapPhase) {} }
struct Reads;
impl Reads {
    fn bound_key_if(&self, read: u64, section: u64, lease: u64, page: u64) -> Option<u64> {
        if section != SECTION || lease != LEASE || page != PAGE as u64 { return None; }
        match read {
            READ_A => Some(IRP_A.raw()),
            READ_B => Some(IRP_B.raw()),
            READ_NEW => Some(IRP_NEW.raw()),
            _ => None,
        }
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
    pub unsafe fn nested_file_irp_completion_ready_exact(irp: u64) -> bool {
        NATIVE_LOOKUPS.fetch_add(1, Ordering::Relaxed);
        PUBLISHED == Some(IrpId(irp)) || NATIVE_READY == Some(IrpId(irp))
    }
}
fn work(token: u64, read: u64, irp: IrpId) -> Work {
    Work { token, phase: Phase::ReadPending(irp), retry_at: FALLBACK,
        read: Some(read), ready_probe: None, published_probe: None,
        prepared: Some(Prepared { section: SECTION }), lease: Some(LEASE), page: PAGE }
}
unsafe fn advance(_: &mut ExecNtHandler, work: &mut Work) {
    (&mut *core::ptr::addr_of_mut!(DRIVEN)).push(work.token);
    // Model one successful or one no-progress native owner attempt. The actual
    // copyout/ACK state machine is unchanged and is deliberately outside this fixture.
    if let Phase::ReadPending(irp) = work.phase {
        if CONSUME.load(Ordering::Acquire) && PUBLISHED == Some(irp) {
            PUBLISHED = None;
            work.phase = Phase::Done;
        }
    }
}
mod section_metadata_work { pub unsafe fn refresh_published_header_wake() {} }
mod pagefile_work { pub unsafe fn refresh_completed_wake() {} }
mod process_image_snapshot_work { pub unsafe fn refresh_published_read_wake() {} }
mod native_image_pagein_work { pub unsafe fn refresh_published_read_wake() {} }
mod object_answer_wake { pub unsafe fn collect_before_receive() {} }
mod section_pagein_work { pub unsafe fn refresh_published_read_wake() {} }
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
// Registry reports belong to a separate ordinary root receive regression.
unsafe fn request_committed_report_poll_at_ordinary_receive() {}
enum ReceiveArm { Idle }
fn arm_root_receive(_: &mut ExecNtHandler, _: ReceiveArm) -> bool {
    ARMED_DEADLINE.store(next_deadline().unwrap_or(u64::MAX), Ordering::Release);
    true
}
mod service_sec_image {
    use super::*;
    pub struct ParkedTurns {
        pub add_device_exclusive: bool, pub queued_callback_exclusive: bool,
    }
    pub fn parked_turn_snapshot() -> ParkedTurns {
        ParkedTurns { add_device_exclusive: ADD_DEVICE.load(Ordering::Acquire),
            queued_callback_exclusive: QUEUED_CALLBACK.load(Ordering::Acquire) }
    }
    pub fn held_settlement_owner() -> Option<()> { HELD_OWNER.load(Ordering::Acquire).then_some(()) }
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
    pub fn receive_child_pending() -> bool { super::super::super::super::RECEIVE_CHILD.load(super::super::super::super::Ordering::Acquire) }
}}}}
unsafe fn reset(rows: Vec<Option<Work>>) {
    *core::ptr::addr_of_mut!(WORK) = rows;
    (&mut *core::ptr::addr_of_mut!(DRIVEN)).clear();
    PUBLISHED = None;
    NATIVE_READY = None;
    NEXT.store(FALLBACK, Ordering::Release);
    CLOCK.store(EARLY, Ordering::Release);
    LOOKUPS.store(0, Ordering::Release);
    NATIVE_LOOKUPS.store(0, Ordering::Release);
    DELAY_TIMER_TICKS_PENDING.store(0, Ordering::Release);
    PUMP_TIMER_TICKS_DRAINED.store(0, Ordering::Release);
    ARMED_DEADLINE.store(u64::MAX, Ordering::Release);
    for flag in [&EXECUTING, &PUBLISHED_READ_WAKE, &HELD_OWNER, &ADD_DEVICE,
        &QUEUED_CALLBACK, &RECEIVE_CHILD, &CONSUME] { flag.store(false, Ordering::Release); }
}
unsafe fn driven() -> Vec<u64> { (&*core::ptr::addr_of!(DRIVEN)).clone() }
fn lookups() -> (u64, u64) {
    (LOOKUPS.load(Ordering::Relaxed), NATIVE_LOOKUPS.load(Ordering::Relaxed))
}
"#;

const CASES: &str = r#"
#[test]
fn late_canonical_publication_arms_exact_root_wake_after_map_maintenance() {
    unsafe {
        reset(vec![Some(work(1, READ_A, IRP_A)), Some(work(2, READ_B, IRP_B))]);
        let mut handler = ExecNtHandler;
        redrive(&mut handler);
        assert!(driven().is_empty(), "neither row was ready during maintenance");
        // Another root operation publishes the exact completion after the MAP pass.
        PUBLISHED = Some(IRP_A);
        let before = lookups();
        assert_eq!(next_deadline(), Some(FALLBACK));
        assert_eq!(wake_due(EARLY), 0);
        assert_eq!(lookups(), before, "timer snapshot must not borrow manager");
        DELAY_TIMER_TICKS_PENDING.store(1, Ordering::Release);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(PUMP_TIMER_TICKS_DRAINED.load(Ordering::Relaxed), 1);
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), 0, "an exact late publication needs a root wake before fallback");
        assert_eq!(wake_due(EARLY), 1);
        assert!(driven().is_empty(), "Receive preparation observes, never enters a MAP worker");
        CONSUME.store(true, Ordering::Release);
        redrive(&mut handler);
        assert_eq!(driven(), vec![1], "only the exact read receives the early turn");
        assert_eq!(next_deadline(), Some(FALLBACK), "preserve the unrelated pending row's deadline");
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), FALLBACK);
        redrive(&mut handler);
        assert_eq!(driven(), vec![1], "the retired owner cannot replay");
    }
}

#[test]
fn canonical_publication_is_independent_of_a_spent_native_ready_hint() {
    unsafe {
        reset(vec![Some(work(1, READ_A, IRP_A)), Some(work(2, READ_B, IRP_B))]);
        let mut handler = ExecNtHandler;
        NATIVE_READY = Some(IRP_A);
        redrive(&mut handler);
        assert_eq!(driven(), vec![1], "the native READY hint gets its existing early attempt");
        assert_eq!(PUBLISHED, None, "that attempt has not published a canonical terminal");
        redrive(&mut handler);
        assert_eq!(driven(), vec![1], "a speculative READY hint must not spin");
        // The exact canonical result is now published by a different manager pump.
        NATIVE_READY = None;
        PUBLISHED = Some(IRP_A);
        redrive(&mut handler);
        assert_eq!(driven(), vec![1, 1], "one canonical publication receives its own early attempt despite the spent hint");
        // Deliberately model an uncertain/no-progress consumer. Do not spin on an
        // unchanged publication, and do not advance the different pending read.
        redrive(&mut handler);
        assert_eq!(driven(), vec![1, 1]);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), FALLBACK);
        CLOCK.store(FALLBACK, Ordering::Release);
        redrive(&mut handler);
        assert_eq!(driven(), vec![1, 1, 2], "ordinary due rows still run");
        CLOCK.store(EARLY + RETRY_DELAY, Ordering::Release);
        redrive(&mut handler);
        assert_eq!(driven(), vec![1, 1, 2, 1], "the original read retains its normal bounded retry");
    }
}

#[test]
fn root_receive_cannot_look_up_foreign_or_stale_read_owners() {
    unsafe {
        let mut wrong_section = work(1, READ_A, IRP_A);
        wrong_section.prepared = Some(Prepared { section: SECTION + (1 << 32) });
        let mut wrong_lease = work(2, READ_A, IRP_A);
        wrong_lease.lease = Some(LEASE + (1 << 32));
        let mut wrong_page = work(3, READ_A, IRP_A);
        wrong_page.page += 1;
        let mut stale_read = work(4, READ_A, IRP_A);
        stale_read.read = Some(READ_A + (2 << 32));
        let mut query = work(5, READ_A, IRP_A);
        query.phase = Phase::QueryPending(IRP_A);
        // The new read generation belongs to IRP_NEW, not the old generation.
        let wrong_irp = work(6, READ_NEW, IRP_A);
        reset(vec![Some(wrong_section), Some(wrong_lease), Some(wrong_page),
            Some(stale_read), Some(query), Some(wrong_irp), Some(work(7, READ_B, IRP_B))]);
        let mut handler = ExecNtHandler;
        PUBLISHED = Some(IRP_A);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), FALLBACK);
        redrive(&mut handler);
        assert!(driven().is_empty());
        reset(vec![Some(work(8, READ_A, IRP_A))]);
        PUBLISHED = Some(IRP_NEW);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), FALLBACK);
        redrive(&mut handler);
        assert!(driven().is_empty(), "same slot with a stale IRP generation cannot wake the row");
    }
}

#[test]
fn root_receive_never_borrows_manager_while_foreign_owner_holds_it() {
    unsafe {
        reset(vec![Some(work(1, READ_A, IRP_A))]);
        PUBLISHED = Some(IRP_A);
        let mut handler = ExecNtHandler;
        for held in [&HELD_OWNER, &ADD_DEVICE, &QUEUED_CALLBACK, &RECEIVE_CHILD, &EXECUTING] {
            held.store(true, Ordering::Release);
            let before = lookups();
            assert!(prepare_service_receive(&mut handler));
            assert_eq!(lookups(), before, "a foreign/active owner forbids the read-only manager peek");
            assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), FALLBACK);
            assert!(driven().is_empty());
            held.store(false, Ordering::Release);
        }
    }
}

#[test]
fn exact_new_read_generation_gets_one_new_publication_attempt() {
    unsafe {
        let mut reused = work(1, READ_NEW, IRP_NEW);
        reused.ready_probe = Some(READ_A);
        reused.published_probe = Some(READ_A);
        reset(vec![Some(reused)]);
        let mut handler = ExecNtHandler;
        PUBLISHED = Some(IRP_NEW);
        redrive(&mut handler);
        assert_eq!(driven(), vec![1], "a previous read incarnation cannot spend this wake");
        redrive(&mut handler);
        assert_eq!(driven(), vec![1], "an unchanged publication gets only one early attempt");
    }
}
"#;
