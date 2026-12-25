//! #592: distinguish retained AddDevice restore debt from a completed member
//! turn that remains pending. Execute the native receipt without a KVM boot.

use std::process::Command;

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const ADD_DEVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_add_device_continuation.rs");

struct FixtureDirectory(std::path::PathBuf);
impl Drop for FixtureDirectory {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[test]
fn add_device_child_pending_receipt_names_exact_phase_and_turn() {
    let method = SCHEDULER
        .split_once("    pub(crate) fn trace_add_device_child_pending(").expect("receipt method").1
        .split_once("\n    pub(super) fn child_work_identity(").expect("end of receipt method").0;
    let functions = SCHEDULER
        .split_once("fn trace_child_pending_reason(").expect("reason receipt").1
        .split_once("\nfn trace_connect_child_result(").expect("end of receipt functions").0;
    let turn = ADD_DEVICE
        .split_once("    pub(super) unsafe fn resume(mut self) -> AddDevicePumpProgress {").expect("AddDevice resume").1
        .split_once("\n    unsafe fn into_progress(").expect("end of AddDevice resume").0;
    let before = turn.find("step.pump.trace_add_device_child_pending(1)").expect("before member turn");
    let member = turn.find("run_add_device_step_turn(step)").expect("member turn");
    let after = turn.find("next.trace_add_device_child_pending(2)").expect("after successful member turn");
    assert!(before < member && member < after && turn[member..after].contains("StepTurn::Ran(Ok(next))"),
        "receipt must bracket a successful member turn without altering its result");
    let retry = SCHEDULER.split_once("unsafe fn resume_pending_child_work(").expect("retry function").1
        .split_once("\n/// Preserve the exact dispatch generation").expect("end of retry function").0;
    for reason in 1..=15 {
        assert!(retry.contains(&format!("trace_child_pending_reason({reason}, &pending)"))
            || reason == 13 && SCHEDULER.contains("trace_child_pending_reason(13, &pending)")
            || reason == 3 && retry.contains("restore_outer_parent(&mut pending)")
                && SCHEDULER.contains("trace_child_pending_reason(3, pending)")
            || (reason == 7 || reason == 8)
                && retry.contains("trace_child_pending_reason(if matches!(error,"),
            "retryable reason {reason} must remain at its branch");
    }
    let fixture = format!(
        "{SUPPORT}\nimpl HostedPumpRestore {{\n    pub(crate) fn trace_add_device_child_pending({method}\n}}\nfn trace_child_pending_reason({functions}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-add-device-child-pending-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "receipt fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "receipt fixture:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, atomic::{AtomicU64, Ordering}};
static TRACE: Mutex<String> = Mutex::new(String::new());
fn print_str(bytes: &[u8]) { TRACE.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap()); }
fn print_u64(value: u64) { TRACE.lock().unwrap().push_str(&value.to_string()); }
#[derive(Clone, Copy)] struct Route(u64);
impl Route { fn badge(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] struct Lane { index: u32, generation: u64 }
#[derive(Clone, Copy)] struct Dispatch { epoch: u64, lane: Lane }
impl Dispatch { fn epoch(self) -> u64 { self.epoch } fn lane(self) -> Lane { self.lane } }
#[derive(Clone, Copy)] struct Ticket { index: usize, generation: u64 }
impl Ticket { fn trace_selector(self) -> (usize, u64) { (self.index, self.generation) } }
struct Parent { ticket: Ticket }
impl Parent { fn ticket(&self) -> Ticket { self.ticket } }
struct ResultRow {
    reply_cap: u64, completed: bool, scheduler_yielded: bool,
    nested_child_work: Option<()>, nested_restore_yield: Option<()>, service_wait_yield: Option<()>,
}
struct Channel { ingress_route: Option<Route>, reply_cap: u64 }
#[derive(Clone, Copy)] struct DeferredRunningLane { route: Route, dispatch: Dispatch }
enum PendingReceiveMode { ChildWork, NestedRestore, SchedulerYield, SchedulerServiced }
struct PendingChildWorkRestore {
    mode: PendingReceiveMode, result: ResultRow, channel: Channel, dispatch: Dispatch,
    inner_ticket: Option<Ticket>, inner_restored: bool, parent: Option<Parent>,
    outer_restored: bool, retryable: bool, service_epoch: Option<u64>,
    deferred_running: Option<DeferredRunningLane>, root_service_debt: bool,
}
impl PendingChildWorkRestore { fn awaits_root_service(&self) -> bool { self.root_service_debt } }
enum HostedPumpRestore { ChildWorkPending(PendingChildWorkRestore), Restored }
"#;

const CASES: &str = r#"
fn pending() -> PendingChildWorkRestore {
    PendingChildWorkRestore {
        mode: PendingReceiveMode::ChildWork,
        result: ResultRow { reply_cap: 81891, completed: false, scheduler_yielded: false,
            nested_child_work: None, nested_restore_yield: None, service_wait_yield: None },
        channel: Channel { ingress_route: Some(Route(1152921504606847019)), reply_cap: 81891 },
        dispatch: Dispatch { epoch: 1765, lane: Lane { index: 39, generation: 1 } },
        inner_ticket: Some(Ticket { index: 27, generation: 3 }), inner_restored: false,
        parent: Some(Parent { ticket: Ticket { index: 31, generation: 4 } }), outer_restored: false,
        retryable: true, service_epoch: None, deferred_running: None, root_service_debt: false,
    }
}
fn take_trace() -> String { std::mem::take(&mut *TRACE.lock().unwrap()) }
#[test]
fn phases_modes_and_exact_identity() {
    let mut root = pending(); root.root_service_debt = true; root.service_epoch = Some(99);
    HostedPumpRestore::ChildWorkPending(root).trace_add_device_child_pending(1);
    let receipt = take_trace();
    assert!(receipt.contains("=1/1/0/1/0/0/0/1/99/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/"), "{receipt}");

    HostedPumpRestore::ChildWorkPending(pending()).trace_add_device_child_pending(1);
    let receipt = take_trace();
    assert!(receipt.contains("=2/1/0/2/0/0/0/1/0/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/"), "{receipt}");

    let mut outer = pending(); outer.inner_restored = true;
    HostedPumpRestore::ChildWorkPending(outer).trace_add_device_child_pending(2);
    let receipt = take_trace();
    assert!(receipt.contains("=1/2/0/3/0/1/0/1/0/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/"), "{receipt}");

    let mut entered = pending(); entered.inner_restored = true; entered.outer_restored = true;
    entered.mode = PendingReceiveMode::SchedulerServiced;
    entered.deferred_running = Some(DeferredRunningLane { route: Route(400),
        dispatch: Dispatch { epoch: 200, lane: Lane { index: 5, generation: 6 } } });
    entered.result.scheduler_yielded = true;
    HostedPumpRestore::ChildWorkPending(entered).trace_add_device_child_pending(2);
    let receipt = take_trace();
    assert!(receipt.contains("=2/2/0/4/3/1/1/1/0/1152921504606847019/1765/39/1/81891/81891/27/3/31/4/400/200/5/6/0/1/"), "{receipt}");

    let mut refusal = pending(); refusal.inner_restored = true; refusal.outer_restored = true;
    refusal.mode = PendingReceiveMode::SchedulerYield;
    trace_child_pending_reason(11, &refusal);
    let receipt = take_trace();
    assert!(receipt.contains("=1/3/11/4/2/1/1/1/0/1152921504606847019/1765/39/1/81891/"), "{receipt}");
    refusal.retryable = false;
    trace_child_pending_reason(11, &refusal);
    assert!(take_trace().is_empty(), "fenced child cannot claim a retryable reason");
    HostedPumpRestore::Restored.trace_add_device_child_pending(1);
    assert!(take_trace().is_empty(), "unrelated pump must not emit AddDevice receipt");
}
"#;
