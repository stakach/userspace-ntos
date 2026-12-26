//! #592: execute the native kept-service retry boundary with a scripted child.
//! The copied receipt distinguishes an own wake from a child that was actually retried.

use std::process::Command;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");

#[test]
fn kept_service_retry_receipt_preserves_the_owner_and_try_count() {
    let start = SOURCE.find("unsafe fn retry(pump: HostedPumpRestore)")
        .expect("production kept-service retry");
    let end = SOURCE[start..].find("\n/// X's pump is about to reply")
        .expect("following intercept") + start;
    let retry = &SOURCE[start..end];
    let drive = SOURCE.split_once("unsafe fn drive_kept_pumps()")
        .expect("native kept-service drive").1;
    assert!(retry.contains("retry_with_reason(pump).0"));
    assert!(drive.contains("let (progress, reason) = retry_with_reason(pump)"));
    assert!(drive.contains("retry_reason = reason"));
    assert!(drive.contains("u64::from(settled.is_some()), retry_reason"));
    assert!(drive.contains("if n > 32 && !n.is_power_of_two()"));
    assert!(drive.contains("print_str(b\" retry-reason=\")"));

    let fixture = format!("{SUPPORT}\n{retry}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-kept-service-retry-{}", std::process::id(),
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _cleanup = Cleanup(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native kept-service fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native kept-service retry receipt:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};
static CHILD_RETRIES: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedPumpRestore {
    OwnWake, ReadyWait, ChildPending, ChildStillPending, ChildFinishes, Fenced,
    Restored(u64), Unattributed(u64),
}
impl HostedPumpRestore {
    fn awaiting_own_wake(&self) -> bool { matches!(self, Self::OwnWake) }
    fn retryable_continuation(&self) -> bool {
        matches!(self, Self::ReadyWait | Self::ChildPending | Self::ChildStillPending | Self::ChildFinishes)
    }
}
#[derive(Debug, Eq, PartialEq)]
enum PumpProgress<P, R> { Unfinished(P), Finished(R), Fenced(P) }
mod spawn_hosts { pub type PumpResult = u64; }
mod component_scheduler {
    use super::*;
    pub fn retry_child_work(pump: HostedPumpRestore) -> HostedPumpRestore {
        CHILD_RETRIES.fetch_add(1, Ordering::Relaxed);
        match pump {
            HostedPumpRestore::ChildPending => HostedPumpRestore::ChildStillPending,
            HostedPumpRestore::ReadyWait => HostedPumpRestore::OwnWake,
            HostedPumpRestore::ChildFinishes => HostedPumpRestore::Restored(71),
            _ => panic!("unexpected child retry"),
        }
    }
}
"#;

const CASES: &str = r#"
#[test]
fn own_wake_does_not_try_child() {
    CHILD_RETRIES.store(0, Ordering::Relaxed);
    let (progress, reason) = unsafe { retry_with_reason(HostedPumpRestore::OwnWake) };
    assert_eq!(reason, 1);
    assert_eq!(progress, PumpProgress::Unfinished(HostedPumpRestore::OwnWake));
    assert_eq!(CHILD_RETRIES.load(Ordering::Relaxed), 0);
}
#[test]
fn child_unfinished_is_one_real_retry() {
    CHILD_RETRIES.store(0, Ordering::Relaxed);
    let (progress, reason) = unsafe { retry_with_reason(HostedPumpRestore::ChildPending) };
    assert_eq!(reason, 2);
    assert_eq!(progress, PumpProgress::Unfinished(HostedPumpRestore::ChildStillPending));
    assert_eq!(CHILD_RETRIES.load(Ordering::Relaxed), 1);
}
#[test]
fn a_resumed_pump_that_parks_in_its_next_wait_stays_owned() {
    CHILD_RETRIES.store(0, Ordering::Relaxed);
    let (progress, reason) = unsafe { retry_with_reason(HostedPumpRestore::ReadyWait) };
    assert_eq!(progress, PumpProgress::Unfinished(HostedPumpRestore::OwnWake),
        "a new wait is not an uncertain effect");
    assert_eq!(reason, 2);
    assert_eq!(CHILD_RETRIES.load(Ordering::Relaxed), 1);
}
#[test]
fn completed_child_has_no_unfinished_reason() {
    CHILD_RETRIES.store(0, Ordering::Relaxed);
    let (progress, reason) = unsafe { retry_with_reason(HostedPumpRestore::ChildFinishes) };
    assert_eq!(reason, 0);
    assert_eq!(progress, PumpProgress::Finished(71));
    assert_eq!(CHILD_RETRIES.load(Ordering::Relaxed), 1);
}
#[test]
fn fenced_child_is_never_retried() {
    CHILD_RETRIES.store(0, Ordering::Relaxed);
    let (progress, reason) = unsafe { retry_with_reason(HostedPumpRestore::Fenced) };
    assert_eq!(reason, 0);
    assert_eq!(progress, PumpProgress::Fenced(HostedPumpRestore::Fenced));
    assert_eq!(CHILD_RETRIES.load(Ordering::Relaxed), 0);
}
"#;
