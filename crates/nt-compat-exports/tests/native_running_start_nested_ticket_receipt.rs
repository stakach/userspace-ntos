//! #592: an ordinary kbdclass START retained the exact running lane after a
//! successful ticket redrive, but the CONNECT-only restore trace omitted its
//! nested-ticket phase. Execute the native receipt independently of CONNECT.

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn running_start_receipt_names_the_owed_nested_restore_without_connect() {
    let receipt = SCHEDULER
        .split_once("pub(crate) fn trace_running_start_nested_ticket(")
        .expect("native running START nested-ticket receipt")
        .1
        .split_once("\n    pub(crate) fn deferred_running_lane(")
        .expect("end of receipt")
        .0;
    let start = DRIVER
        .split_once("unsafe fn trace_running_start_resume_refusal(")
        .expect("exact START refusal trace")
        .1
        .split_once("\n    /// Resume the receive half")
        .expect("end of exact START refusal trace")
        .0;
    assert!(start.contains("self.major != IRP_MJ_PNP")
        && start.contains("IRP_MN_START_DEVICE")
        && start.contains("let running = runtime::running_lane();")
        && start.contains("if n > 16 && !n.is_power_of_two()")
        && start.contains("pump.trace_running_start_nested_ticket(n, self.canonical_irp_id)"),
        "only a sampled START may emit the receipt, and it names the lane that runs instead");

    let fixture = format!(
        "{SUPPORT}\nimpl HostedPumpRestore {{\n    pub(crate) fn trace_running_start_nested_ticket({receipt}\n}}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-running-start-ticket-receipt-{}-{}",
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
    assert!(compiled.status.success(), "receipt fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "running START receipt regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::Mutex;
static TRACE: Mutex<String> = Mutex::new(String::new());
fn print_str(bytes: &[u8]) { TRACE.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap()); }
fn print_u64(value: u64) { TRACE.lock().unwrap().push_str(&value.to_string()); }

#[derive(Clone, Copy)]
struct Route(u64);
impl Route { fn badge(self) -> u64 { self.0 } }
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
struct PumpResult { reply_cap: u64 }
struct Channel { ingress_route: Option<Route>, reply_cap: u64 }
struct PendingChildWorkRestore {
    root_service_debt: bool,
    inner_restored: bool,
    outer_restored: bool,
    retryable: bool,
    inner_ticket: Option<Ticket>,
    parent: Option<Parent>,
    result: PumpResult,
    channel: Channel,
    dispatch: Dispatch,
}
impl PendingChildWorkRestore {
    fn awaits_root_service(&self) -> bool { self.root_service_debt }
}
enum HostedPumpRestore { ChildWorkPending(PendingChildWorkRestore), Restored }
"#;

const CASES: &str = r#"
fn pending() -> PendingChildWorkRestore {
    PendingChildWorkRestore {
        root_service_debt: false, inner_restored: false, outer_restored: false,
        retryable: true,
        inner_ticket: Some(Ticket { index: 27, generation: 3 }),
        parent: Some(Parent { ticket: Ticket { index: 31, generation: 4 } }),
        result: PumpResult { reply_cap: 81891 },
        channel: Channel { ingress_route: Some(Route(1152921504606847019)), reply_cap: 81891 },
        dispatch: Dispatch { epoch: 1765, lane: Lane { index: 39, generation: 1 } },
    }
}
fn take_trace() -> String { std::mem::take(&mut *TRACE.lock().unwrap()) }

#[test]
fn three_owed_phases_name_the_exact_ticket_and_reply() {
    let mut root_pending = pending();
    root_pending.root_service_debt = true;
    HostedPumpRestore::ChildWorkPending(root_pending).trace_running_start_nested_ticket(1, 10995116277765);
    let receipt = take_trace();
    assert!(receipt.contains("/1/0/0/1/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/"),
        "root service debt must precede ticket attempts: {receipt}");

    HostedPumpRestore::ChildWorkPending(pending()).trace_running_start_nested_ticket(2, 10995116277765);
    let receipt = take_trace();
    assert!(receipt.contains("/2/0/0/1/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/"),
        "inner restore refusal must be distinct: {receipt}");

    let mut outer_pending = pending();
    outer_pending.inner_restored = true;
    HostedPumpRestore::ChildWorkPending(outer_pending).trace_running_start_nested_ticket(3, 10995116277765);
    let receipt = take_trace();
    assert!(receipt.contains("/3/1/0/1/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/"),
        "outer restore refusal must be distinct: {receipt}");

    let mut restored = pending();
    restored.inner_restored = true;
    restored.outer_restored = true;
    HostedPumpRestore::ChildWorkPending(restored).trace_running_start_nested_ticket(4, 10995116277765);
    let receipt = take_trace();
    assert!(receipt.contains("/4/1/1/1/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/"),
        "post-restore pending work must remain a distinct phase: {receipt}");
}

#[test]
fn unrelated_pump_emits_no_nested_ticket_receipt() {
    HostedPumpRestore::Restored.trace_running_start_nested_ticket(4, 10995116277765);
    assert!(take_trace().is_empty());
}
"#;
