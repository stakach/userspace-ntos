//! #1070: an image page-in goes on when its read finishes or its last step made progress, not
//! at the next retry.
//!
//! The production pass runs here against a disk that answers each read after 5 ms and a clock
//! that moves only to the next event.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/native_image_pagein_work.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn between<'a>(start: &str, end: &str) -> &'a str {
    let at = SOURCE.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let rest = &SOURCE[at..];
    &rest[..rest.find(end).unwrap_or_else(|| panic!("missing {end}"))]
}

#[test]
fn the_receive_boundary_looks_for_a_finished_page_read() {
    let at = SERVICE.find("unsafe fn prepare_service_receive(").unwrap();
    let prepare = &SERVICE[at..];
    let prepare = &prepare[..prepare.find("\n}\n").unwrap()];
    let wake = prepare
        .find("crate::native_image_pagein_work::refresh_published_read_wake();")
        .expect("the ordinary receive announces a finished page read");
    assert!(wake < prepare.find("return arm_root_receive(").unwrap(), "before the timer is armed");
}

#[test]
fn an_image_page_is_resolved_at_disk_speed() {
    let drive = concat!(env!("CARGO_MANIFEST_DIR"), "/../nt-memory-manager/src/local_pagein_drive.rs");
    let fixture = format!(
        "#[path = {drive:?}] mod local_pagein_drive;\n{SUPPORT}\n{}\n{}\n{}\n{CASE}",
        between("pub(crate) fn next_deadline()", "fn diagnostic_probe("),
        between("pub(crate) unsafe fn redrive(", "/// Drive only the Receive child's row"),
        &SOURCE[SOURCE.find("unsafe fn redrive_rows(").unwrap()..],
    );
    let directory =
        std::env::temp_dir().join(format!("nt-image-pagein-wake-{}", std::process::id()));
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
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let result = Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use local_pagein_drive::{DriveDecision, DriveStep, LocalDriveBudget};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
const RETRY_DELAY: u64 = 1_000_000;
const LOCAL_FAULT_STEPS: usize = 16;
const LOCAL_SYSCALL_STEPS: usize = 1;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(0);
static ADMISSIONS: AtomicU64 = AtomicU64::new(0);
static EXECUTING_INDEX: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static EXECUTING_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_CALLER_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static mut EXECUTING_SOURCE: Option<(u64, u32, Phase)> = None;
static mut EXECUTING_PROBE: Option<()> = None;
static CLOCK: AtomicU64 = AtomicU64::new(0);
static FOREIGN: AtomicBool = AtomicBool::new(false);
static mut WORK: Vec<Option<Work>> = Vec::new();
/// Each read in flight and when the disk answers it.
static mut DISK: Vec<(u64, u64)> = Vec::new();
static PUBLISHED_PAGE: AtomicBool = AtomicBool::new(false);
fn monotonic_time_100ns() -> u64 { CLOCK.load(Ordering::Relaxed) }
struct ExecNtHandler;
struct NativeSyscallDispatcher;
mod allocator { pub fn enter_durable() {} }
mod completion_retry { pub fn row_deadline(deadline: u64) -> u64 { deadline } }
mod nt_io_manager { #[derive(Clone, Copy)] pub struct IrpId(pub u64); }
mod driver_launch {
    use super::*;
    pub struct Io;
    impl Io {
        pub fn completed_irp(&self, irp: nt_io_manager::IrpId) -> Option<()> {
            assert!(!FOREIGN.load(Ordering::Relaxed), "a foreign frame owns the manager");
            finished(irp.0).then_some(())
        }
    }
    pub fn io_manager_mut() -> Io { Io }
}
fn finished(key: u64) -> bool {
    unsafe { (&*core::ptr::addr_of!(DISK)).iter() }
        .any(|(id, at)| *id == key && monotonic_time_100ns() >= *at)
}
mod service_sec_image {
    use super::*;
    pub struct ParkedTurns { pub add_device_exclusive: bool, pub queued_callback_exclusive: bool }
    pub fn parked_turn_snapshot() -> ParkedTurns {
        ParkedTurns { add_device_exclusive: FOREIGN.load(Ordering::Relaxed), queued_callback_exclusive: false }
    }
    pub fn held_settlement_owner() -> Option<()> { None }
    pub fn with_pagein_caller_target_context<T>(
        handler: &mut ExecNtHandler, _: usize, _: usize, _: u64, _: u64, _: u64, _: u64, _: u64,
        _: bool, _: u32, run: impl FnOnce(&mut ExecNtHandler) -> T,
    ) -> Option<T> { Some(run(handler)) }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub fn receive_child_pending() -> bool { false }
}}}}
#[derive(Clone, Copy)]
enum Phase { AwaitSource, Read, Publish, MapPage, ScanSyscall, DispatchSyscall, ReplyReady,
    ReadyError, ReplyEntered, ReplySent, Cancel, Cancelled, Indeterminate }
#[derive(Clone, Copy)]
struct Service;
impl Service { fn number(self) -> u32 { 0 } }
#[derive(Clone, Copy)]
struct Call { resume_ip: u64, sp: u64, flags: u64, native_call_transport: bool, service: Service }
#[derive(Clone, Copy)]
struct Coordinator;
impl Coordinator { fn caller_pi(self, pi: usize) -> usize { pi } }
#[derive(Clone, Copy)]
enum Purpose { Fault, ReceiveChild, SyscallCopy(Call),
    Coordinated { coordinator: Coordinator, service_number: u32 },
    SyscallRetry { caller_pi: usize, status: u32 } }
impl Purpose { fn is_fault(self) -> bool { matches!(self, Self::Fault | Self::ReceiveChild) } }
#[derive(Clone, Copy)]
struct Area;
impl Area { fn area(self) -> u64 { 1 } }
#[derive(Clone, Copy)]
struct View { view: Area }
/// One 4 KB span: dispatch, terminal, copy, acknowledge.
struct ImageRead { key: Option<u64>, stage: usize }
impl ImageRead { fn pending_key(&self) -> Option<u64> { self.key } }
struct Work {
    pi: usize, tid: u64, badge: u64, view: View, rva: u32, purpose: Purpose, phase: Phase,
    phase_entered_at_100ns: u64, pending_irp_since_100ns: Option<u64>, drive_progress: bool,
    read: Option<ImageRead>, announced_read: Option<u64>,
}
fn row(tid: u64, purpose: Purpose, phase: Phase) -> Work {
    Work { pi: 1, tid, badge: 0, view: View { view: Area }, rva: 0, purpose, phase,
        phase_entered_at_100ns: 0, pending_irp_since_100ns: None, drive_progress: false,
        read: matches!(phase, Phase::Read).then_some(ImageRead { key: None, stage: 0 }),
        announced_read: None }
}
fn diagnostic_probe(_: &Work, _: bool) -> Option<()> { None }
fn trace_receive_child_step(_: &Work, _: bool, _: bool) {}
unsafe fn runs_with_receive_child(_: &Work) -> bool { false }
unsafe fn caller_gone(_: &ExecNtHandler, _: &Work) -> bool { false }
unsafe fn advance_read(_: &mut Work, _: bool) {}
unsafe fn finish_completed_row(index: usize, work: Work, done: bool, _: &mut ExecNtHandler) {
    if !done { (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work); }
    EXECUTING_TID.store(0, Ordering::Release);
}
unsafe fn advance(_: &mut ExecNtHandler, _: &NativeSyscallDispatcher, work: &mut Work) -> bool {
    match work.phase {
        Phase::AwaitSource => if PUBLISHED_PAGE.load(Ordering::Relaxed) { work.phase = Phase::MapPage; },
        Phase::Read => {
            let read = work.read.as_mut().unwrap();
            match read.key {
                None if read.stage == 0 => {
                    read.key = Some(work.tid);
                    (&mut *core::ptr::addr_of_mut!(DISK)).push((work.tid, monotonic_time_100ns() + 50_000));
                }
                Some(key) if read.stage == 0 && !finished(key) => {}
                Some(_) if read.stage < 2 => { read.stage += 1; work.drive_progress = true; }
                Some(_) => { read.key = None; read.stage = 3; work.drive_progress = true; }
                None => { work.read = None; work.phase = Phase::Publish; }
            }
        }
        Phase::Publish => { PUBLISHED_PAGE.store(true, Ordering::Relaxed); work.phase = Phase::MapPage; }
        Phase::MapPage => work.phase = Phase::ReplyReady,
        Phase::ReplyReady => { work.phase = Phase::ReplyEntered; return true; }
        _ => unreachable!(),
    }
    false
}
"#;

const CASE: &str = r#"
/// Run the root over `rows` until all have replied; the time it took in ms.
unsafe fn resolve(rows: Vec<Work>) -> u64 {
    *core::ptr::addr_of_mut!(WORK) = rows.into_iter().map(Some).collect();
    (&mut *core::ptr::addr_of_mut!(DISK)).clear();
    PUBLISHED_PAGE.store(false, Ordering::Relaxed);
    let started = monotonic_time_100ns();
    NEXT.store(started, Ordering::Release);
    for _ in 0..200 {
        refresh_published_read_wake();
        let now = monotonic_time_100ns();
        let Some(deadline) = next_deadline() else { return (now - started) / 10_000; };
        let disk = (&*core::ptr::addr_of!(DISK)).iter().map(|(_, at)| *at)
            .filter(|at| *at > now).min().unwrap_or(u64::MAX);
        CLOCK.store(deadline.min(disk).max(now), Ordering::Relaxed);
        if wake_due(monotonic_time_100ns()) != 0 {
            redrive(&mut ExecNtHandler, &NativeSyscallDispatcher);
        }
    }
    panic!("the page was never resolved");
}
fn main() { unsafe {
    let call = Call { resume_ip: 0, sp: 0, flags: 0, native_call_transport: false, service: Service };
    for (name, purpose) in [
        ("fault", Purpose::Fault),
        ("syscall output", Purpose::SyscallCopy(call)),
        ("syscall input", Purpose::SyscallRetry { caller_pi: 1, status: 0 }),
        ("coordinated", Purpose::Coordinated { coordinator: Coordinator, service_number: 0 }),
    ] {
        let took = resolve(vec![row(10, purpose, Phase::Read)]);
        assert!(took <= 6, "{name}: one 5 ms read took {took} ms");
    }
    let took = resolve(vec![row(20, Purpose::Fault, Phase::AwaitSource), row(21, Purpose::Fault, Phase::Read)]);
    assert!(took <= 6, "a shared page's second waiter took {took} ms");

    // A finished read is announced once. A row that cannot take it up is left to its retry.
    let mut stuck = row(30, Purpose::Fault, Phase::Read);
    stuck.read = Some(ImageRead { key: Some(30), stage: 0 });
    *core::ptr::addr_of_mut!(WORK) = vec![Some(stuck)];
    *core::ptr::addr_of_mut!(DISK) = vec![(30, 0)];
    let retry = monotonic_time_100ns() + RETRY_DELAY;
    NEXT.store(retry, Ordering::Release);
    FOREIGN.store(true, Ordering::Relaxed);
    refresh_published_read_wake();
    assert_eq!(next_deadline(), Some(retry), "nobody looked while a foreign frame ran");
    FOREIGN.store(false, Ordering::Relaxed);
    refresh_published_read_wake();
    assert_eq!(next_deadline(), Some(monotonic_time_100ns()));
    NEXT.store(retry, Ordering::Release);
    refresh_published_read_wake();
    assert_eq!(next_deadline(), Some(retry), "announced twice");
}}
"#;
