//! Execute the native queued-startup transition with an injected first runtime reservation
//! failure. No provider-worker resource has been acquired at this boundary.

use std::process::Command;

const LANE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_provider_export_lane.rs"
);
const THREADS: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_thread_resources.rs"
);

fn braced_item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native item");
    let open = start + source[start..].find('{').expect("native item body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("complete native item");
}

fn construction_before_first_worker_effect() -> String {
    let start = LANE.find("unsafe fn construct(").expect("native constructor");
    let first_effect = start + LANE[start..]
        .find("let slot = allocate_hosted_driver_component_slot(provider)")
        .expect("first provider-worker effect");
    format!(
        "{}\n    WORKER_EFFECTS.fetch_add(1, Ordering::Relaxed);\n\
         if LATER_FAILURE.load(Ordering::Relaxed) {{\n\
             Err(STATUS_INSUFFICIENT_RESOURCES as u32)\n\
         }} else {{ Ok(Startup::Ready) }}\n}}",
        &LANE[start..first_effect]
    )
}

fn retained_refusal_readmission() -> &'static str {
    let prepare = braced_item(LANE, "unsafe fn prepare(");
    let marker = "if let Some(index) = chosen(provider, caller, owner, publication) {";
    let retained = prepare.find(marker).expect("retained exact startup row") + marker.len();
    let first_branch = &prepare[retained..];
    braced_item(first_branch, "if ")
}

fn fixture_source() -> String {
    let phase = braced_item(LANE, "enum Phase {");
    let drain = braced_item(LANE, "pub(crate) unsafe fn drain_queued_startups()");
    let finish = braced_item(LANE, "unsafe fn finish_startup(");
    let construct = construction_before_first_worker_effect();
    let target = braced_item(THREADS, "pub(super) unsafe fn internal_system_target(");
    let readmit = retained_refusal_readmission();
    format!(
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n{phase}\n\
         mod hosted_thread_resources {{ use super::*;\n{target}\n}}\n\
         {MOCKS}\n{drain}\n{finish}\n{construct}\n\
         unsafe fn readmit_exact_row() -> Result<(), nt_status::NtStatus> {{\n\
             let index = 0;\n{readmit}\n    Ok(())\n}}\n{CASES}"
    )
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn first_runtime_reservation_refuses_without_worker_effect_and_keeps_exact_status() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-provider-startup-reserve-{}-{:?}",
        std::process::id(),
        std::thread::current().id(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native startup fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let output = Command::new(&binary).output().unwrap();
    assert!(output.status.success(), "native startup reservation behavior:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;
const STARTUP_RESTORE_RETRY_100NS: u64 = 1;
const ORDINAL: u64 = 1;
static RESERVATION_FAILS: AtomicBool = AtomicBool::new(true);
static HAS_SYSTEM_TARGET: AtomicBool = AtomicBool::new(true);
static TARGET_LOOKUPS: AtomicUsize = AtomicUsize::new(0);
static LATER_FAILURE: AtomicBool = AtomicBool::new(false);
static RESERVATIONS: AtomicUsize = AtomicUsize::new(0);
static WORKER_EFFECTS: AtomicUsize = AtomicUsize::new(0);
static LAST_QUEUED_STARTUP: AtomicUsize = AtomicUsize::new(usize::MAX);

mod nt_process {
    pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
    pub struct InitialSystemIdentity;
}
mod service_sec_image {
    use super::*;
    pub struct ProcessManager;
    impl ProcessManager {
        pub fn initial_system_identity(&self) -> Option<nt_process::InitialSystemIdentity> {
            TARGET_LOOKUPS.fetch_add(1, Ordering::Relaxed);
            HAS_SYSTEM_TARGET.load(Ordering::Relaxed).then_some(nt_process::InitialSystemIdentity)
        }
    }
    pub fn with_provider_process_manager<T>(f: impl FnOnce(&mut ProcessManager) -> T) -> T {
        f(&mut ProcessManager)
    }
}
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x8000_0011_u32 as i32);
        pub const DEVICE_NOT_CONNECTED: Self = Self(0xC000_009D_u32 as i32);
    }
}
#[derive(Clone, Copy)]
enum Startup { Ready, Pending }
#[derive(Clone, Copy)]
struct DriverInstance { pml4: u64, faulted: bool }
#[derive(Clone, Copy)]
struct Caller;
impl Caller {
    fn owns(self, _: usize, _: usize) -> bool { true }
    fn library(self, provider: usize) -> usize { provider }
}
struct Lane {
    provider: usize, caller: Caller, owner: usize, publication: u64,
    domain: u64, pml4: u64, ordinal: u64, phase: Phase,
    startup_yield: Option<component_scheduler::PendingSchedulerYield>,
}
static mut LANES: Vec<Lane> = Vec::new();
struct MockRuntimes;
impl MockRuntimes {
    fn try_reserve(&mut self, _: usize) -> Result<(), ()> {
        RESERVATIONS.fetch_add(1, Ordering::Relaxed);
        if RESERVATION_FAILS.load(Ordering::Relaxed) { Err(()) } else { Ok(()) }
    }
}
static mut RUNTIMES: MockRuntimes = MockRuntimes;
unsafe fn hosted_driver_thread_runtimes_mut() -> &'static mut MockRuntimes {
    &mut *core::ptr::addr_of_mut!(RUNTIMES)
}
struct Wake;
struct Attempt;
impl Wake {
    fn begin_redrive_with_clock(&self, has_pending: bool, clock: fn() -> u64)
        -> Option<(Attempt, u64)> {
        has_pending.then(|| (Attempt, clock()))
    }
}
impl Attempt { fn retry_at(self, _: u64) -> Result<(), ()> { Ok(()) } }
static QUEUED_STARTUP_WAKE: Wake = Wake;
fn monotonic_time_100ns() -> u64 { 0 }
fn has_pending_queued_startup() -> bool { true }
#[derive(Clone, Copy, Eq, PartialEq)]
enum PendingLaneReadiness { Ready, Absent }
fn next_ready_pending_lane(
    len: usize, after: Option<usize>, mut readiness: impl FnMut(usize) -> PendingLaneReadiness,
) -> Option<usize> {
    (0..len).cycle().skip(after.map_or(0, |index| (index + 1) % len))
        .take(len).find(|&index| readiness(index) == PendingLaneReadiness::Ready)
}
fn instance(_: usize) -> Option<DriverInstance> {
    Some(DriverInstance { pml4: 2, faulted: false })
}
fn instance_domain_identity(_: DriverInstance) -> Option<u64> { Some(3) }
fn is_current(index: usize) -> bool { index == 0 }
struct Singleton { instance: usize }
fn find_hosted_provider_singleton_by_cookie(_: u64) -> Option<((), Singleton)> {
    Some(((), Singleton { instance: 1 }))
}
mod nt_hosted_runtime {
    pub fn hosted_provider_worker_admissible(_: bool, _: bool, _: bool) -> bool { true }
}
mod hosted_ingress_sources {
    pub fn primary_route(_: usize) -> Option<u64> { Some(4) }
}
mod component_scheduler {
    #[derive(Clone, Copy)]
    pub struct PendingSchedulerYield;
    impl PendingSchedulerYield { pub fn retryable(&self) -> bool { true } }
    pub struct HostedPumpRestore;
    pub fn resume_scheduler_yield(_: PendingSchedulerYield) -> HostedPumpRestore {
        HostedPumpRestore
    }
}
fn run_startup(_: usize, slice: impl FnOnce() -> Result<Startup, u32>)
    -> Result<Startup, u32> { slice() }
fn settle_startup(_: usize, _: component_scheduler::HostedPumpRestore)
    -> Result<Startup, u32> { Ok(Startup::Ready) }
fn print_str(_: &[u8]) {}
"#;

const CASES: &str = r#"
fn reset() {
    unsafe {
        *core::ptr::addr_of_mut!(LANES) = vec![Lane {
            provider: 1, caller: Caller, owner: 1, publication: 1,
            domain: 3, pml4: 2, ordinal: ORDINAL, phase: Phase::Queued,
            startup_yield: None,
        }];
    }
    LAST_QUEUED_STARTUP.store(usize::MAX, Ordering::Relaxed);
    RESERVATIONS.store(0, Ordering::Relaxed);
    HAS_SYSTEM_TARGET.store(true, Ordering::Relaxed);
    TARGET_LOOKUPS.store(0, Ordering::Relaxed);
    WORKER_EFFECTS.store(0, Ordering::Relaxed);
}
fn main() {
    reset();
    RESERVATION_FAILS.store(true, Ordering::Relaxed);
    LATER_FAILURE.store(false, Ordering::Relaxed);
    unsafe {
        assert_eq!(drain_queued_startups(), 1);
        assert_eq!(RESERVATIONS.load(Ordering::Relaxed), 1);
        assert_eq!(TARGET_LOOKUPS.load(Ordering::Relaxed), 0);
        assert_eq!(WORKER_EFFECTS.load(Ordering::Relaxed), 0);
        let phase = format!("{:?}", (&*core::ptr::addr_of!(LANES))[0].phase);
        assert!(phase.starts_with("RefusedNoEffect"), "pre-effect failure became {phase}");
        assert_eq!(readmit_exact_row().unwrap_err().0, STATUS_INSUFFICIENT_RESOURCES);
        assert_eq!(drain_queued_startups(), 0, "refused row redrove a worker");
        assert_eq!(RESERVATIONS.load(Ordering::Relaxed), 1);
    }

    reset();
    RESERVATION_FAILS.store(false, Ordering::Relaxed);
    HAS_SYSTEM_TARGET.store(false, Ordering::Relaxed);
    unsafe {
        let result = construct(0, instance(1).unwrap());
        assert_eq!(result.err(), Some(nt_process::STATUS_INVALID_HANDLE));
        assert_eq!(TARGET_LOOKUPS.load(Ordering::Relaxed), 1);
        assert_eq!(WORKER_EFFECTS.load(Ordering::Relaxed), 0);
    }

    reset();
    LATER_FAILURE.store(true, Ordering::Relaxed);
    unsafe {
        assert_eq!(drain_queued_startups(), 1);
        assert_eq!(RESERVATIONS.load(Ordering::Relaxed), 1);
        assert_eq!(TARGET_LOOKUPS.load(Ordering::Relaxed), 1);
        assert_eq!(WORKER_EFFECTS.load(Ordering::Relaxed), 1);
        assert_eq!(format!("{:?}", (&*core::ptr::addr_of!(LANES))[0].phase), "Uncertain",
            "same-status later failure must remain fenced");
    }
}
"#;
