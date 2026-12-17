//! Exercise the native class worker transition when peer startup refuses before resume.

use std::{path::PathBuf, process::Command};

#[test]
fn native_bootstrap_busy_retains_preparing_row_before_resume() {
    let source_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/hosted_class_irp_lane.rs");
    let source = std::fs::read_to_string(source_path).unwrap();
    let startup = between(
        &source,
        "enum Startup {",
        "\n#[derive(Clone, Copy)]\n#[repr(u8)]",
    );
    let finish = between(
        &source,
        "unsafe fn finish_startup(",
        "\n/// Own the startup pump's outcome:",
    );

    // Both old and new implementations have these stable surrounding anchors. Do not search
    // for `BootstrapBusy` or the new retry function as the RED criterion.
    let construct = between(
        &source,
        "unsafe fn construct(index:",
        "\nunsafe fn channel(",
    );
    let bootstrap_stage = construct
        .find("stage = StartupFailureStage::Bootstrap;")
        .unwrap();
    let bootstrap_begin = construct[bootstrap_stage..]
        .find("        let startup =")
        .unwrap()
        + bootstrap_stage;
    let bootstrap_end = construct[bootstrap_begin..]
        .find("        stage = StartupFailureStage::Caller;")
        .unwrap()
        + bootstrap_begin;
    let bootstrap = &construct[bootstrap_begin..bootstrap_end];

    let fixture =
        format!("{SUPPORT}\n{startup}\n{finish}\n{WRAP_START}{bootstrap}{WRAP_END}\n{CASES}");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("nt-class-bootstrap-{}-{nonce}", std::process::id(),));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    if !compiled.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        panic!(
            "fixture compile: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
    }
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(dir);
    assert!(
        run.status.success(),
        "fixture behavior: {}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

fn between<'a>(source: &'a str, begin: &str, end: &str) -> &'a str {
    let start = source.find(begin).unwrap();
    let stop = source[start..].find(end).unwrap() + start;
    &source[start..stop]
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
const STATUS_INVALID_HANDLE: i32 = 0xC0000008u32 as i32;
static BUSY: AtomicBool = AtomicBool::new(true);
static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
static RESUMES: AtomicUsize = AtomicUsize::new(0);
#[derive(Clone, Copy, PartialEq, Eq, Debug)] enum Phase { Preparing, Ready, Uncertain }
#[derive(Clone, Copy, PartialEq, Eq, Debug)] enum StartupFailureStage { None, Bootstrap }
struct Lane { instance: usize, domain: u64, ordinal: u64, tcb: u64, reply_cap: u64,
    phase: Phase, bootstrap_busy: bool, startup_failure_stage: StartupFailureStage,
    startup_dispatch: Option<u64>, startup_yield: Option<()> }
static mut LANES: Vec<Lane> = Vec::new();
mod nt_status { #[derive(Debug, PartialEq, Eq)] pub struct NtStatus(pub i32);
    impl NtStatus { pub const DEVICE_BUSY: Self = Self(0x80000011u32 as i32); } }
mod component_scheduler { pub struct PendingSchedulerYield;
    impl PendingSchedulerYield { pub fn retryable(_: &()) -> bool { true } } }
mod hosted_file_owners { pub fn lane_freed(_: usize, _: u64) {} }
fn trace_startup_return(_: &Lane, _: u32) {}
struct Spawn { cnode: u64, sched_context: u64 }
mod runtime {
    use super::*;
    pub enum BootstrapStartFailure { Busy, Other(()) }
    pub fn start_bootstrap(_: u64, _: u64, _: u64) -> Result<u64, ()> {
        ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        if BUSY.load(Ordering::Relaxed) { Err(()) }
        else { RESUMES.fetch_add(1, Ordering::Relaxed); Ok(99) }
    }
    pub fn start_bootstrap_classified(_: u64, _: u64, _: u64)
        -> Result<u64, BootstrapStartFailure> {
        ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        if BUSY.load(Ordering::Relaxed) { Err(BootstrapStartFailure::Busy) }
        else { RESUMES.fetch_add(1, Ordering::Relaxed); Ok(99) }
    }
}
"#;

const WRAP_START: &str = r#"
unsafe fn bootstrap_slice(index: usize, route: u64, spawn: Spawn) -> Result<Startup, u32> {
    let mut stage = StartupFailureStage::Bootstrap;
    let _ = stage;
"#;
const WRAP_END: &str = r#"
    let _ = stage;
    Ok(Startup::Pending)
}
"#;
const CASES: &str = r#"
#[test]
fn typed_busy_keeps_exact_row_without_native_resume() {
    unsafe {
        LANES = vec![Lane { instance: 7, domain: 8, ordinal: 0x8000_0000_0000_0001,
            tcb: 41, reply_cap: 42, phase: Phase::Preparing, bootstrap_busy: false,
            startup_failure_stage: StartupFailureStage::None, startup_dispatch: None,
            startup_yield: None }];
        let result = bootstrap_slice(0, 55, Spawn { cnode: 56, sched_context: 57 });
        let settled = finish_startup(0, result);
        let row = &(&*core::ptr::addr_of!(LANES))[0];
        assert_eq!(row.phase, Phase::Preparing);
        assert_eq!(settled, Err(nt_status::NtStatus::DEVICE_BUSY));
        assert!(row.bootstrap_busy);
        assert!(row.startup_dispatch.is_none());
        assert_eq!((row.ordinal, row.tcb, row.reply_cap),
            (0x8000_0000_0000_0001, 41, 42));
        assert_eq!(RESUMES.load(Ordering::Relaxed), 0);
        assert_eq!(ATTEMPTS.load(Ordering::Relaxed), 1);
    }
}
"#;
