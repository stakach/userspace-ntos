//! A lower-PnP provider that refuses dispatch before entry retains its prepared
//! Work and Reply. A repeated busy observation cannot become an uncertain child
//! effect merely because the native progress snapshot stayed unchanged.

use std::process::Command;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_lower_pnp_work.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_repeated_not_entered_busy_is_waiting_with_its_owner_retained() {
    let no_entry = NATIVE
        .split("LowerPnpForwardResult::NotEntered { error, prepared } => {")
        .nth(1)
        .expect("typed provider no-entry branch")
        .split("LowerPnpForwardResult::Rejected")
        .next()
        .unwrap();
    assert!(no_entry.contains("self.no_entry_busy_this_attempt = true;"));
    assert_eq!(
        NATIVE
            .matches("self.no_entry_busy_this_attempt = true;")
            .count(),
        1,
        "only the typed provider no-entry branch may issue this receipt"
    );
    let start = NATIVE
        .find("unsafe fn redrive_one(")
        .expect("native lower-PnP redrive");
    let end = NATIVE[start..]
        .find("\npub(super) unsafe fn redrive(")
        .unwrap()
        + start;
    let native = &NATIVE[start..end];
    syn::parse_file(native).expect("complete native lower-PnP redrive");

    let fixture = format!("{SUPPORT}\nmod native {{ use super::*; {native} {RUNNER} }}");
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-lower-pnp-not-entered-busy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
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
    assert!(
        compiled.status.success(),
        "native fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "native no-entry regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

mod allocator { pub fn enter_durable() {} }
struct ExecNtHandler;
mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum NestedChildRedrive { Progressed, Waiting, Uncertain }
}
const STATUS_DEVICE_BUSY_LOCAL: i32 = 0x8000_0011u32 as i32;
struct Source;
impl Source { fn source_irp_address(&self) -> u64 { 61 } }
struct Work {
    source_instance: usize,
    source: Source,
    prepared: Option<()>,
    initial_status: Option<i32>,
    retained: Option<()>,
    terminal: Option<()>,
    reply_entered: bool,
    source_released: bool,
    cancel_requested: bool,
    no_entry_busy_this_attempt: bool,
    attempt_returns_not_entered_busy: bool,
}
impl Work {
    unsafe fn ready_for_nested_step(&self) -> bool { true }
    fn nested_progress_state(&self) -> (Option<i32>, bool, bool, bool, bool) {
        (self.initial_status, self.prepared.is_some(), self.retained.is_some(),
            self.terminal.is_some(), self.reply_entered)
    }
    unsafe fn worker_progress_state(&self) -> Option<u64> { Some(73) }
    unsafe fn advance(&mut self, _: *mut ExecNtHandler, _: usize) -> bool {
        // Only the current typed NotEntered result may set this receipt.
        self.no_entry_busy_this_attempt = self.attempt_returns_not_entered_busy;
        false
    }
}
static CURSOR: AtomicU64 = AtomicU64::new(0);
static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<(usize, usize, u64)> = Vec::new();
"#;

const RUNNER: &str = r#"
fn work(no_entry: bool) -> Work {
    Work {
        source_instance: 7, source: Source, prepared: Some(()),
        initial_status: Some(STATUS_DEVICE_BUSY_LOCAL), retained: None, terminal: None,
        reply_entered: false, source_released: false, cancel_requested: false,
        no_entry_busy_this_attempt: false,
        attempt_returns_not_entered_busy: no_entry,
    }
}

#[test]
fn repeated_not_entered_busy_is_waiting() {
    unsafe {
        WORK.push(Some(work(true)));
        let outcome = redrive_one(std::ptr::null_mut(), true);
        assert_eq!(outcome, nt_component_suspension::NestedChildRedrive::Waiting);
        let owner = WORK[0].as_ref().expect("exact Work retained");
        assert!(owner.prepared.is_some() && !owner.reply_entered);
        assert!(owner.retained.is_none() && owner.terminal.is_none());
        assert!(EXECUTING.is_empty());
        WORK.clear();
    }
}

#[test]
fn unchanged_prepared_row_without_current_no_entry_receipt_is_uncertain() {
    unsafe {
        let mut owner = work(false);
        owner.no_entry_busy_this_attempt = true; // stale receipt must be reset.
        WORK.push(Some(owner));
        let outcome = redrive_one(std::ptr::null_mut(), true);
        assert_eq!(outcome, nt_component_suspension::NestedChildRedrive::Uncertain);
        assert!(WORK[0].as_ref().unwrap().prepared.is_some());
        WORK.clear();
    }
}

#[test]
fn entered_or_reply_effect_cannot_be_recast_as_waiting() {
    unsafe {
        let mut owner = work(true);
        owner.retained = Some(());
        WORK.push(Some(owner));
        assert_eq!(redrive_one(std::ptr::null_mut(), true),
            nt_component_suspension::NestedChildRedrive::Uncertain);
        WORK.clear();

        let mut owner = work(true);
        owner.reply_entered = true;
        WORK.push(Some(owner));
        assert_eq!(redrive_one(std::ptr::null_mut(), true),
            nt_component_suspension::NestedChildRedrive::Uncertain);
        WORK.clear();

        let mut owner = work(true);
        owner.initial_status = Some(0xc000_000du32 as i32);
        WORK.push(Some(owner));
        assert_eq!(redrive_one(std::ptr::null_mut(), true),
            nt_component_suspension::NestedChildRedrive::Uncertain);
        WORK.clear();
    }
}
"#;
