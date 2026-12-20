//! #494: a PDO projection refused before entry cannot fault an existing START owner.
//!
//! Compile the actual projection-control terminal and the actual PumpResult refusal
//! constructor. Stub only unrelated payload types and native effect boundaries.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const STATUS: &str = include_str!("../../nt-status/src/lib.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0usize;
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
    panic!("unterminated {marker}");
}

fn statement<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let end = start + source[start..].find(';').expect("statement boundary");
    &source[start..=end]
}

struct FixtureDirectory(std::path::PathBuf);
impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn actual_projection_finisher_preserves_no_entry_receipt_and_existing_backend() {
    let mut fixture = String::from(SUPPORT);
    fixture.push_str("\nmod nt_status {\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct NtStatus(pub i32);\nimpl NtStatus {\n");
    for name in ["SUCCESS", "DEVICE_BUSY", "UNSUCCESSFUL", "ACCESS_DENIED"] {
        let marker = format!("    {name} =");
        let value = statement(STATUS, &marker)
            .split_once('=')
            .expect("status value")
            .1
            .trim_end_matches(';')
            .trim();
        fixture.push_str(&format!("pub const {name}: Self = Self({value} as i32);\n"));
    }
    for declaration in ["pub const fn raw(", "pub const fn is_success(", "pub const fn to_result("] {
        fixture.push_str(item(STATUS, declaration));
        fixture.push('\n');
    }
    fixture.push_str("}\n}\nmod spawn_hosts {\nuse super::*;\n#[derive(Clone, Copy)]\n");
    fixture.push_str(item(PUMP, "pub(crate) struct PumpResult {"));
    fixture.push_str("\nimpl PumpResult {\n");
    fixture.push_str(item(PUMP, "pub(crate) fn refused(status: i32, reply_cap: u64)"));
    fixture.push_str("\n}\n}\n");
    fixture.push_str(statement(DRIVER, "pub const SH_REQ_INFO:"));
    fixture.push('\n');
    fixture.push_str(item(DRIVER, "unsafe fn finish_device_projection_control("));
    fixture.push('\n');
    fixture.push_str(CASES);

    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-projection-no-entry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "projection fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "projection no-entry regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

// The live receipt was a lower i8042prt lane25 projection admission refusal. All
// unrelated PumpResult fields remain their real constructor values, with inert
// types for payloads that this production terminal does not consume.
mod nt_user_callback {
    pub type DispatchReturnReceipt = ();
    pub type DispatchReturn = ();
}
mod nt_user_host { pub mod component_pump {
    #[derive(Clone, Copy)]
    pub struct ComponentPumpAccounting;
    impl ComponentPumpAccounting { pub fn new(_: bool) -> Self { Self } }
} }
mod win32k_glue {
    pub type ServiceWaitYield = ();
    pub type RootMaintenanceYield = ();
}
mod shared_ingress { pub mod owner { pub mod runtime { pub mod nested {
    pub type NestedRestoreTicket = ();
} } } }
#[derive(Clone, Copy)]
enum PumpExclusivePayload { None }
type ProviderWaitCaptureRefusal = ();
type NestedChildWorkState = ();
type GuiCopyoutReply = ();
type GuiCopyoutPending = ();

const INSTANCE: usize = 16;
const REPLY: u64 = 82324;
const SHARED: u64 = 0x1000;
const OUTPUT: u64 = 0x1000e802340;
static READY_CHANGES: AtomicU64 = AtomicU64::new(0);
static SHARED_READS: AtomicU64 = AtomicU64::new(0);

fn register_instance_ready(index: usize, ready: bool) {
    assert_eq!(index, INSTANCE, "actual fault target must be the exact lower instance");
    assert!(!ready, "only the entered wall is a fault boundary");
    READY_CHANGES.fetch_add(1, Ordering::SeqCst);
}
unsafe fn read_volatile(ptr: *const u64) -> u64 {
    assert_eq!(ptr as u64, SHARED + SH_REQ_INFO, "read only the actual shared output");
    SHARED_READS.fetch_add(1, Ordering::SeqCst);
    OUTPUT
}
fn reset() {
    READY_CHANGES.store(0, Ordering::SeqCst);
    SHARED_READS.store(0, Ordering::SeqCst);
}
fn assert_effects(ready_changes: u64, shared_reads: u64) {
    assert_eq!(READY_CHANGES.load(Ordering::SeqCst), ready_changes,
        "a no-entry projection cannot fault the existing lower START backend");
    assert_eq!(SHARED_READS.load(Ordering::SeqCst), shared_reads,
        "a nonexistent or failed projection cannot publish a shared output");
}
"#;

const CASES: &str = r#"
use nt_status::NtStatus;
use spawn_hosts::PumpResult;

#[test]
fn preentry_refusal_preserves_exact_status_without_faulting_the_backend() {
    reset();
    let refusal = PumpResult::refused(NtStatus::DEVICE_BUSY.raw(), REPLY);
    assert!(!refusal.completed && refusal.refused_before_entry);
    assert_eq!(refusal.reply_cap, REPLY);
    let result = unsafe { finish_device_projection_control(INSTANCE, SHARED, refusal) };
    assert_effects(0, 0);
    assert_eq!(result, Err(NtStatus::DEVICE_BUSY));
}

#[test]
fn entered_wall_faults_exact_backend_without_shared_output() {
    reset();
    let mut wall = PumpResult::refused(NtStatus::UNSUCCESSFUL.raw(), REPLY);
    wall.refused_before_entry = false;
    let result = unsafe { finish_device_projection_control(INSTANCE, SHARED, wall) };
    assert_effects(1, 0);
    assert_eq!(result, Err(NtStatus::UNSUCCESSFUL));
}

#[test]
fn completed_success_reads_output_once_and_keeps_backend_ready() {
    reset();
    let mut terminal = PumpResult::refused(NtStatus::SUCCESS.raw(), REPLY);
    terminal.refused_before_entry = false;
    terminal.completed = true;
    let result = unsafe { finish_device_projection_control(INSTANCE, SHARED, terminal) };
    assert_effects(0, 1);
    assert_eq!(result, Ok(OUTPUT));
}

#[test]
fn completed_failure_preserves_status_without_fault_or_output() {
    reset();
    let mut terminal = PumpResult::refused(NtStatus::ACCESS_DENIED.raw(), REPLY);
    terminal.refused_before_entry = false;
    terminal.completed = true;
    let result = unsafe { finish_device_projection_control(INSTANCE, SHARED, terminal) };
    assert_effects(0, 0);
    assert_eq!(result, Err(NtStatus::ACCESS_DENIED));
}
"#;
