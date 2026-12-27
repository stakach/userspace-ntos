//! #1254: a finished forward keeps its File row until the provider has acknowledged the IRP. A
//! row whose acknowledgement cannot start (its driver stopped, or its retry time has not come)
//! refuses without entering anything. A nested pass must count that as a refusal; otherwise it
//! fences the innocent callback that asked for the pass.
//!
//! Compiles the native admission step with small row doubles and drives the real pass.

use std::process::Command;

const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const REDRIVE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../nt-component-suspension/src/nested_child_redrive.rs"
);

#[test]
fn an_acknowledgement_refused_before_entry_leaves_the_nested_caller_waiting() {
    let start = OWNERS.find("fn admit_acknowledgement(").expect("native admission step");
    let end = OWNERS[start..].find("\n}\n").unwrap() + start + 3;
    let fixture = format!(
        "#[path = {REDRIVE:?}]\nmod redrive;\n{SUPPORT}\n{}\n{CASES}",
        &OWNERS[start..end],
    );
    let directory = std::env::temp_dir()
        .join(format!("nt-acknowledgement-refusal-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
use redrive::{nested_rows_pass, AdmissionCounts, NestedChildRedrive};

mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct NtStatus(pub u32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x80000011);
        pub const UNSUCCESSFUL: Self = Self(0xc0000001);
    }
}
use nt_status::NtStatus;

struct Row { blocked: Option<NtStatus>, retry_after: u64 }
static mut ROW: Row = Row { blocked: None, retry_after: 0 };
static ADMISSION_REFUSALS: AtomicU64 = AtomicU64::new(0);
fn row(_: u64) -> &'static mut Row { unsafe { &mut *core::ptr::addr_of_mut!(ROW) } }
fn monotonic_time_100ns() -> u64 { 100 }
fn ensure_completion(id: u64) -> Result<(), NtStatus> {
    row(id).blocked.map_or(Ok(()), Err)
}
fn counts() -> AdmissionCounts {
    AdmissionCounts { refusals: ADMISSION_REFUSALS.load(Ordering::Acquire), admitted: 0 }
}
/// A nested pass over one row whose only remaining step is its acknowledgement.
fn pass(blocked: Option<NtStatus>, retry_after: u64) -> (Result<(), NtStatus>, Option<NestedChildRedrive>) {
    *row(0) = Row { blocked, retry_after };
    let mut admitted = Ok(());
    let (_, pass) = nested_rows_pass(1, counts, || { admitted = admit_acknowledgement(0); false });
    (admitted, pass)
}
"#;

const CASES: &str = r#"
#[test]
fn a_row_blocked_by_its_stopped_driver_is_waiting() {
    assert_eq!(pass(Some(NtStatus::UNSUCCESSFUL), 0),
        (Err(NtStatus::UNSUCCESSFUL), Some(NestedChildRedrive::Waiting)));
}

#[test]
fn a_row_before_its_retry_time_is_waiting() {
    assert_eq!(pass(None, 101),
        (Err(NtStatus::DEVICE_BUSY), Some(NestedChildRedrive::Waiting)));
}

#[test]
fn an_admitted_acknowledgement_without_progress_stays_uncertain() {
    assert_eq!(pass(None, 100), (Ok(()), Some(NestedChildRedrive::Uncertain)));
}
"#;
