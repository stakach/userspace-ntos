//! SYSTEM has one writer at a time (#1348). A nested wait has no process context, and yet a
//! driver's write that it waits for may itself wait for a process's write.

use std::process::Command;

const WORK: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
const SCHEDULE: &str = include_str!("../../nt-config-client/src/mutation_retry_schedule.rs");

/// The item that starts with `start`, up to its closing brace in the first column.
fn item<'a>(source: &'a str, start: &str) -> &'a str {
    let at = source.find(start).unwrap_or_else(|| panic!("missing: {start}"));
    let end = source[at..].find("\n}\n").expect("end of item") + 2;
    &source[at..at + end]
}

#[test]
fn a_nested_wait_finishes_the_process_write_that_a_driver_waits_for() {
    let mut fixture = String::from(MODEL);
    fixture.push_str("mod nt_config_client { pub mod mutation_retry_schedule {\n");
    fixture.push_str(&SCHEDULE[..SCHEDULE.find("#[cfg(test)]").unwrap()].replace("//!", "//"));
    fixture.push_str("}}\n");
    for start in [
        "impl Work {",
        "fn select_ready_mutation(",
        "fn earliest_mutation_retry(",
        "unsafe fn wake_writer_waiters(",
        "pub(crate) unsafe fn redrive_provider(",
        "unsafe fn redrive_inner(",
    ] {
        fixture.push_str(item(WORK, start));
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir()
        .join(format!("nt-registry-writer-progress-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stdout));
}

/// Everything before the end of a write runs without the process: `advance` may name the
/// context only in the steps that `Work::runs` keeps for a pass that has it.
#[test]
fn only_the_last_steps_of_a_write_use_the_process_context() {
    let advance = item(WORK, "unsafe fn advance(");
    let publish = item(WORK, "impl Work {");
    let last = advance.find("        Phase::Complete => {").expect("the last steps");
    let before = &advance[advance.find("match &mut work.phase {").unwrap()..last];
    assert!(!before.contains("context.as_ref().unwrap()"));
    assert!(!before.contains("context.as_mut().unwrap()"));
    // The handle of a new key goes to its process there; a driver's needs no context.
    let open = &before[before.find("Phase::Open => {").unwrap()..];
    assert!(open.contains("work.opened = Some(target)"));
    assert!(advance[last..].contains("work.opened.take()"));
    for phase in ["Complete", "ReadyReply", "ReplyEntered", "ReplySent", "RevokeReply",
        "RetypeReply", "ReconcileRuntime"] {
        assert!(publish.contains(&format!("Phase::{phase}")), "{phase}");
    }
}

/// The same waits serve the disk writes of either kind of row.
#[test]
fn a_nested_wait_serves_the_storage_of_every_write() {
    for selector in ["fn pending_header_recheck(", "fn pending_native_wal_io("] {
        assert!(!item(WORK, selector).contains("Caller::Provider"), "{selector}");
    }
}

const MODEL: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
mod nt_status {
    #[derive(Clone, Copy)] pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x8000_0011u32 as i32);
        pub fn raw(self) -> i32 { self.0 }
    }
}
mod allocator { pub fn enter_durable() {} }
const RETRY_DELAY: u64 = 10_000_000;
static PENDING: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static CURSOR: AtomicU64 = AtomicU64::new(0);
static EXECUTING_INDEX: AtomicU64 = AtomicU64::new(u64::MAX);
static mut EXECUTING: Option<u64> = None;
static mut WORK: Vec<Option<Work>> = Vec::new();
static NOW: AtomicU64 = AtomicU64::new(100);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }

struct ExecNtHandler;
type HostedContext<'a> = Option<&'a mut ExecNtHandler>;
enum Caller { Hosted(()), Provider(()) }
impl Caller { fn logical(&self) -> Option<u64> { None } }
#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    Begin(()), Prepare, Commit, Acknowledge, Complete, ReadyReply, ReplyEntered, ReplySent,
    RevokeReply, RetypeReply, ReconcileRuntime,
}
struct Work {
    id: u64, caller: Caller, phase: Phase,
    last_refusal: Option<(&'static str, u32)>, refusal_count: u64, retry_at: u64,
}
fn phase_name(phase: &Phase) -> &'static str {
    match phase { Phase::Begin(_) => "begin", _ => "other" }
}
fn phase_progress_fingerprint(phase: &Phase) -> Phase { *phase }
#[derive(Clone, Copy)] enum AdmitRetrySubstage { None }
fn trace_hosted_reply(_: &Work, _: &'static str, _: u32) {}
fn trace_interface_retry(_: &Work, _: i32, _: AdmitRetrySubstage) {}
fn trace_existing_provider_retry(_: &Work, _: i32, _: AdmitRetrySubstage) {}
fn retire_system_commit(_: u64) {}

/// The writer lease: the id of the write that holds it.
static LEASE: AtomicU64 = AtomicU64::new(0);
static REPLIED: AtomicU64 = AtomicU64::new(0);

unsafe fn advance(
    context: &mut HostedContext<'_>, work: &mut Work, _: &mut AdmitRetrySubstage,
) -> Result<bool, i32> {
    work.phase = match work.phase {
        Phase::Begin(_) => {
            if LEASE.compare_exchange(0, work.id, Ordering::Relaxed, Ordering::Relaxed).is_err() {
                return Err(nt_status::NtStatus::DEVICE_BUSY.raw());
            }
            Phase::Prepare
        }
        Phase::Prepare => Phase::Commit,
        Phase::Commit => Phase::Acknowledge,
        Phase::Acknowledge => {
            assert_eq!(LEASE.swap(0, Ordering::Relaxed), work.id);
            Phase::Complete
        }
        Phase::Complete => {
            if matches!(work.caller, Caller::Hosted(_)) {
                context.as_mut().expect("the reply needs its process");
            }
            REPLIED.fetch_or(1 << work.id, Ordering::Relaxed);
            return Ok(true);
        }
        _ => unreachable!(),
    };
    Ok(false)
}
"#;

const CASES: &str = r#"
unsafe fn redrive(handler: &mut ExecNtHandler) { redrive_inner(Some(handler), None); }

unsafe fn start(rows: Vec<Work>) {
    LEASE.store(0, Ordering::Relaxed);
    REPLIED.store(0, Ordering::Relaxed);
    NOW.store(100, Ordering::Relaxed);
    NEXT.store(0, Ordering::Relaxed);
    CURSOR.store(0, Ordering::Relaxed);
    PENDING.store(rows.len() as u64, Ordering::Relaxed);
    *std::ptr::addr_of_mut!(WORK) = rows.into_iter().map(Some).collect();
}
fn write(id: u64, caller: Caller, phase: Phase) -> Work {
    Work { id, caller, phase, last_refusal: None, refusal_count: 0, retry_at: 0 }
}

#[test]
fn a_driver_write_gets_the_lease_that_a_process_write_holds() {
    unsafe {
        for first in [0, 1] {
            start(vec![
                write(1, Caller::Hosted(()), Phase::Prepare),
                write(2, Caller::Provider(()), Phase::Begin(())),
            ]);
            LEASE.store(1, Ordering::Relaxed);
            CURSOR.store(first, Ordering::Relaxed);
            // No time passes: the driver's write is woken, not left to its retry delay.
            for _ in 0..6 { redrive_provider(); }
            assert_eq!(REPLIED.load(Ordering::Relaxed), 1 << 2, "only the driver has its answer");
            assert_eq!(LEASE.load(Ordering::Relaxed), 0);
            // The process gets its answer from the next pass that has its context.
            redrive(&mut ExecNtHandler);
            assert_eq!(REPLIED.load(Ordering::Relaxed), 1 << 1 | 1 << 2);
            assert_eq!(PENDING.load(Ordering::Relaxed), 0);
        }
    }
}

#[test]
fn a_finished_process_write_is_no_progress_without_its_process() {
    unsafe {
        start(vec![write(1, Caller::Hosted(()), Phase::Complete)]);
        assert!(!redrive_provider());
        assert_eq!(REPLIED.load(Ordering::Relaxed), 0);
        assert!((&*std::ptr::addr_of!(WORK))[0].is_some());
    }
}

#[test]
fn a_waiting_process_write_is_woken_by_the_release_of_the_lease() {
    unsafe {
        start(vec![
            write(1, Caller::Hosted(()), Phase::Prepare),
            write(2, Caller::Hosted(()), Phase::Begin(())),
        ]);
        LEASE.store(1, Ordering::Relaxed);
        CURSOR.store(1, Ordering::Relaxed);
        for _ in 0..6 { redrive_provider(); }
        let rows = &*std::ptr::addr_of!(WORK);
        assert!(rows.iter().flatten().all(|work| work.phase == Phase::Complete));
        redrive(&mut ExecNtHandler);
        redrive(&mut ExecNtHandler);
        assert_eq!(REPLIED.load(Ordering::Relaxed), 1 << 1 | 1 << 2);
    }
}
"#;
