//! Boot 46781520121 kept E1000 START ticket 15 as a nonretryable ChildWorkPending
//! while its lower PnP source wait was ACKed, had a terminal, and held the next Call.
//! The only child-restore reason trace was limited to an unrelated connect flow, so
//! the saved parent's failure phase and physical identity could not be established.

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn non_connect_start_restore_refusal_records_its_exact_parent_identity() {
    // Compile and execute the production trace gate. The boot's connect-only trace
    // had already gone quiet, so a missing record must fail before any guessed fix.
    let trace = SCHEDULER
        .split_once("fn trace_connect_child_restore(")
        .expect("native child restore trace")
        .1
        .split_once("\nfn trace_connect_child_result(")
        .expect("end of child restore trace")
        .0;
    let fixture = format!(
        "{SUPPORT}\nfn trace_connect_child_restore({trace}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-start-child-restore-diagnostic-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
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
        "native child restore diagnostic fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "E1000 START restore diagnostic regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

const SUPPORT: &str = r#"
use std::sync::{atomic::{AtomicU64, Ordering}, Mutex};

static TRACE: Mutex<String> = Mutex::new(String::new());
fn print_str(bytes: &[u8]) { TRACE.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap()); }
fn print_u64(value: u64) { TRACE.lock().unwrap().push_str(&value.to_string()); }
fn print_hex64(value: u64) { TRACE.lock().unwrap().push_str(&format!("{value:#x}")); }
mod driver_launch {
    pub fn hosted_connect_pending_reply_published() -> bool { false }
}

#[derive(Clone, Copy)]
enum PendingReceiveMode { ChildWork, NestedRestore, SchedulerYield, SchedulerServiced }
struct PumpResult { reply_cap: u64 }
#[derive(Clone, Copy)]
struct Route(u64);
impl Route { fn badge(self) -> u64 { self.0 } }
struct Channel { reply_cap: u64, ingress_route: Option<Route>, tcb: u64 }
#[derive(Clone, Copy)]
struct Lane { index: u32, generation: u64 }
#[derive(Clone, Copy)]
struct Dispatch { epoch: u64, lane: Lane }
impl Dispatch {
    fn epoch(self) -> u64 { self.epoch }
    fn lane(self) -> Lane { self.lane }
}
#[derive(Clone, Copy)]
struct Ticket { index: usize, generation: u64 }
impl Ticket { fn trace_selector(self) -> (usize, u64) { (self.index, self.generation) } }
struct Parent { ticket: Ticket }
impl Parent { fn ticket(&self) -> Ticket { self.ticket } }
struct PendingChildWorkRestore {
    mode: PendingReceiveMode,
    inner_restored: bool,
    outer_restored: bool,
    retryable: bool,
    result: PumpResult,
    channel: Channel,
    dispatch: Dispatch,
    inner_ticket: Option<Ticket>,
    parent: Option<Parent>,
}
"#;

const CASES: &str = r#"
#[test]
fn start_child_refusal_is_visible_without_a_connect_owner() {
    let pending = PendingChildWorkRestore {
        mode: PendingReceiveMode::NestedRestore,
        inner_restored: false,
        outer_restored: false,
        retryable: false,
        // Synthetic selectors avoid implying that the boot log identified the parent.
        result: PumpResult { reply_cap: 123456 },
        channel: Channel { reply_cap: 123456, ingress_route: Some(Route(1234)), tcb: 5678 },
        dispatch: Dispatch { epoch: 987, lane: Lane { index: 3, generation: 4 } },
        inner_ticket: Some(Ticket { index: 23, generation: 8 }),
        parent: Some(Parent { ticket: Ticket { index: 37, generation: 9 } }),
    };
    trace_connect_child_restore(1, &pending);
    let trace = TRACE.lock().unwrap().clone();
    assert!(trace.contains("reason/mode/inner/outer/retry"),
        "the exact refusal phase must be observable for a non-connect START");
    assert!(trace.contains("123456") || trace.contains("0x1e240"),
        "the saved canonical Reply must be in the trace: {trace}");
    assert!(trace.contains("/1234/5678/987/3/4/23/8/37/9"),
        "route, TCB, dispatch and both physical ticket selectors must disambiguate this wait: {trace}");
}
"#;
