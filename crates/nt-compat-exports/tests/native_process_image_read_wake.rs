//! #1068: a process image read is taken up when the disk answers, not at the next retry.
//!
//! The production deadline, wake and redrive code runs here against a disk that answers each
//! read after 5 ms and a clock that moves only to the next event.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/process_image_snapshot_work.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn between<'a>(start: &str, end: &str) -> &'a str {
    let at = SOURCE.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let rest = &SOURCE[at..];
    &rest[..rest.find(end).unwrap_or_else(|| panic!("missing {end}"))]
}

#[test]
fn the_receive_boundary_looks_for_a_finished_image_read() {
    let at = SERVICE.find("unsafe fn prepare_service_receive(").unwrap();
    let prepare = &SERVICE[at..];
    let prepare = &prepare[..prepare.find("\n}\n").unwrap()];
    let wake = prepare
        .find("crate::process_image_snapshot_work::refresh_published_read_wake();")
        .expect("the ordinary receive announces a finished image read");
    assert!(wake < prepare.find("return arm_root_receive(").unwrap(), "before the timer is armed");
}

#[test]
fn an_image_is_read_at_disk_speed() {
    let pass = concat!(env!("CARGO_MANIFEST_DIR"), "/../nt-hosted-runtime/src/redrive_pass.rs");
    let retry = concat!(env!("CARGO_MANIFEST_DIR"), "/../nt-time/src/deferred_work.rs");
    let fixture = format!(
        "#[path = {pass:?}] mod nt_hosted_runtime;\n#[path = {retry:?}] mod nt_time;\n{SUPPORT}\n{}\n{}\n{CASE}",
        between("fn has_work() -> bool", "/// Periodic read-only census"),
        between("pub(crate) fn wake_due(", "unsafe fn advance("),
    );
    let directory = std::env::temp_dir().join(format!("nt-image-read-wake-{}", std::process::id()));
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
const RETRY_DELAY: u64 = 1_000_000;
const TURN_STEPS: usize = 8;
const HOSTED_PROCESS_IMAGE_CAP: usize = 1;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);
static EXECUTING_INDEX: AtomicU64 = AtomicU64::new(u64::MAX);
static EXECUTING_TID: AtomicU64 = AtomicU64::new(0);
static EXECUTING_PI: AtomicU64 = AtomicU64::new(u64::MAX);
static CLOCK: AtomicU64 = AtomicU64::new(0);
static FOREIGN: AtomicBool = AtomicBool::new(false);
static mut WORK: Vec<Option<Work>> = Vec::new();
/// The read in flight and when the disk answers it.
static mut DISK: Option<(u64, u64)> = None;
fn monotonic_time_100ns() -> u64 { CLOCK.load(Ordering::Relaxed) }
struct ExecNtHandler;
struct ProcExec;
struct HostedLoadedImageTable;
mod nt_pe_loader { pub struct PeFile; }
mod nt_exe_image { pub struct ImageTable<const N: usize>; pub struct OwnedHostedImageCatalog<const N: usize>; }
mod allocator { pub fn enter_durable() {} }
mod completion_retry { pub fn due() -> bool { false } }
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
    unsafe { DISK }.is_some_and(|(id, at)| id == key && monotonic_time_100ns() >= at)
}
mod service_sec_image {
    use super::*;
    pub struct ParkedTurns { pub add_device_exclusive: bool, pub queued_callback_exclusive: bool }
    pub fn parked_turn_snapshot() -> ParkedTurns {
        ParkedTurns { add_device_exclusive: FOREIGN.load(Ordering::Relaxed), queued_callback_exclusive: false }
    }
    pub fn held_settlement_owner() -> Option<()> { None }
    pub fn with_section_metadata_context<T>(
        handler: &mut ExecNtHandler, _: usize, _: u64, _: u64, _: u64, _: u64, _: u64, _: bool, _: u32,
        run: impl FnOnce(&mut ExecNtHandler) -> T,
    ) -> Option<T> { Some(run(handler)) }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub fn receive_child_pending() -> bool { false }
}}}}
enum Phase { Read, Spawn, Quarantined }
/// 32 KB windows, copied 4 KB at a time and then acknowledged.
struct ImageRead { windows: u64, key: Option<u64>, copied: usize, next_key: u64 }
impl ImageRead { fn pending_key(&self) -> Option<u64> { self.key } }
struct Work {
    pi: usize, tid: u64, badge: u64, resume_ip: u64, sp: u64, flags: u64,
    native_call_transport: bool, service_number: u32,
    read: Option<ImageRead>, phase: Phase, announced_read: Option<u64>,
}
fn image(windows: u64) -> Work {
    Work { pi: 1, tid: 4, badge: 0, resume_ip: 0, sp: 0, flags: 0, native_call_transport: false,
        service_number: 0, phase: Phase::Read, announced_read: None,
        read: Some(ImageRead { windows, key: None, copied: 0, next_key: 1 }) }
}
unsafe fn advance(_: &mut ExecNtHandler, work: &mut Work, _: (u64, &nt_pe_loader::PeFile), _: u64,
    _: &mut [ProcExec], _: &mut nt_exe_image::ImageTable<1>,
    _: &nt_exe_image::OwnedHostedImageCatalog<1>, _: *mut HostedLoadedImageTable) -> Step
{
    let read = work.read.as_mut().unwrap();
    if read.windows == 0 { return Step::Done; }
    let Some(key) = read.key else {
        read.key = Some(read.next_key);
        DISK = Some((read.next_key, monotonic_time_100ns() + 50_000));
        read.next_key += 1;
        return Step::Progress;
    };
    if !finished(key) { return Step::Wait; }
    if read.copied < 8 { read.copied += 1; return Step::Progress; }
    (read.key, read.copied) = (None, 0);
    read.windows -= 1;
    Step::Progress
}
"#;

const CASE: &str = r#"
unsafe fn turn() -> bool {
    redrive(&mut ExecNtHandler, (0, &nt_pe_loader::PeFile), 0, &mut [],
        &mut nt_exe_image::ImageTable, &nt_exe_image::OwnedHostedImageCatalog, core::ptr::null_mut())
}
/// The root: look for finished reads, sleep until the next event, run what is due.
unsafe fn run_until_read(limit: usize) -> usize {
    for turns in 0..limit {
        if !has_queued_work() { return turns; }
        refresh_published_read_wake();
        let now = monotonic_time_100ns();
        let disk = DISK.map(|(_, at)| at).filter(|at| *at > now).unwrap_or(u64::MAX);
        let next = next_deadline().unwrap_or(u64::MAX).min(disk);
        assert_ne!(next, u64::MAX, "nothing would ever wake the owner");
        CLOCK.store(next.max(now), Ordering::Relaxed);
        if wake_due(monotonic_time_100ns()) != 0 { turn(); }
    }
    panic!("the image was not read in {limit} root turns");
}
fn main() { unsafe {
    *core::ptr::addr_of_mut!(WORK) = vec![Some(image(50))];
    WAKE.publish(0);
    run_until_read(400);
    let elapsed_ms = monotonic_time_100ns() / 10_000;
    assert!(elapsed_ms <= 50 * 5 + 10, "50 reads of 5 ms took {elapsed_ms} ms");

    // A finished read is announced once. An owner that cannot take it up yet is left to its
    // retry deadline, so the timer never fires for it in a loop.
    *core::ptr::addr_of_mut!(WORK) = vec![Some(image(1))];
    WAKE.publish(monotonic_time_100ns());
    turn();
    CLOCK.fetch_add(50_000, Ordering::Relaxed);
    FOREIGN.store(true, Ordering::Relaxed);
    refresh_published_read_wake();
    assert_eq!(wake_due(monotonic_time_100ns()), 0, "nobody looked while a foreign frame ran");
    FOREIGN.store(false, Ordering::Relaxed);
    refresh_published_read_wake();
    assert_eq!(wake_due(monotonic_time_100ns()), 1);
    refresh_published_read_wake();
    assert_eq!(wake_due(monotonic_time_100ns()), 0, "announced twice");
    assert!(due_for_outer_with_clock(monotonic_time_100ns), "still due for the outer loop");
}}
"#;
