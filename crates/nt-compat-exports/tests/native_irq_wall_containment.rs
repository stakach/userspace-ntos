//! Exercise the native IRQ wall exit and its broker's ownership boundary.

use std::process::Command;

#[test]
fn irq_wall_returns_only_with_a_root_owner_and_no_parked_parent() {
    let source = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
    let completion = "            .expect(\"authenticate IRQ arena-token completion\");\n    }\n";
    let start = source.find(completion).expect("IRQ dispatch completion") + completion.len();
    let end = source[start..]
        .find("    Ok(HostedIrqExchangeResult {")
        .map(|offset| start + offset)
        .expect("IRQ exchange result");
    let native = &source[start..end];
    let fixture = format!("{IRQ_SUPPORT}\n{native}\n    (wall, parent)\n}}\n{IRQ_CASES}");
    run_native_fixture(fixture);
}

#[test]
fn irq_wall_does_not_unwind_the_brokers_transaction_or_leases() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let dispatch = "    let result = session.drive_dispatch(0, dispatch);";
    let start = source.find(dispatch).expect("interrupt root dispatch");
    let end = source[start..]
        .find("    if matches!(&result, Ok(HostedIrqDispatchDrive::Parked)) {")
        .map(|offset| start + offset)
        .expect("interrupt parked dispatch branch");
    let native = &source[start..end];
    let fixture = format!("{IRQ_BROKER_SUPPORT}\n{native}\n    SERVICE_RELEASES.fetch_add(1, Ordering::SeqCst);\n    ARENA_FINISHES.fetch_add(1, Ordering::SeqCst);\n    OUTER_RELEASES.fetch_add(1, Ordering::SeqCst);\n    Ok(HostedIrqRootDispatchOutcome::Completed(result.unwrap()))\n}}\n{IRQ_BROKER_CASE}");
    run_native_fixture(fixture);
}

#[test]
fn dpc_wall_retains_the_entered_activation_before_normal_completion() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let dispatch = "    let result = session.drive_dispatch(0, dispatch);";
    let start = source.rfind(dispatch).expect("DPC root dispatch");
    let wall_exit = "        return Err(nt_status::NtStatus::UNSUCCESSFUL);\n    }\n";
    let end = source[start..]
        .find(wall_exit)
        .map(|offset| start + offset + wall_exit.len())
        .expect("DPC wall exit before retained retry and terminal completion");
    let native = &source[start..end];
    let fixture = format!("{DPC_SUPPORT}\n{native}\n    Ok(result.unwrap())\n}}\n{DPC_CASE}");
    run_native_fixture(fixture);
}

fn run_native_fixture(fixture: String) {
    let directory = std::env::temp_dir().join(format!(
        "nt-irq-wall-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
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
        "native IRQ wall fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "IRQ wall does not satisfy its ownership contract:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
}

const IRQ_SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
static STOP: AtomicU64 = AtomicU64::new(0);
static RESTORE: AtomicU64 = AtomicU64::new(0);
static NESTED_FENCE: AtomicU64 = AtomicU64::new(0);
static STOP_ERROR: AtomicU64 = AtomicU64::new(0);
struct Channel { reply_cap: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedIrqExchangeMessage { Wall, Ready }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IrqExchangeParent { Restored, RootQueued }
#[derive(Clone, Copy)]
struct Parent;
struct IrqExchangeWall { route: Route, dispatch: u64, execution_stopped: bool }
#[derive(Clone, Copy)]
struct Route;
impl Route {
    fn badge(self) -> u64 { 19 }
}
fn pump_suspend_walled_component(_: &Channel, _: u64) -> ! {
    NESTED_FENCE.fetch_add(1, Ordering::SeqCst);
    panic!("nested ownership stays fenced");
}
fn trace_pump_wall(_: &Channel, identity: u64, _: Route) -> Result<runtime::PhysicalSource, ()> {
    Ok(runtime::PhysicalSource { kind: runtime::PhysicalSourceKind::Interrupt(identity) })
}
fn print_str(_: &[u8]) {}
mod runtime {
    use super::*;
    #[derive(PartialEq, Eq)]
    pub enum PhysicalSourceKind { Interrupt(u64) }
    pub struct PhysicalSource { pub kind: PhysicalSourceKind }
    pub fn quarantine_wall_dispatch(route: Route, dispatch: u64, reply: u64) -> Result<(), ()> {
        assert_eq!((route.badge(), dispatch, reply), (19, 29, 39));
        STOP.fetch_add(1, Ordering::SeqCst);
        if STOP_ERROR.load(Ordering::SeqCst) == 0 { Ok(()) } else { Err(()) }
    }
    pub mod nested {
        use super::super::*;
        pub fn restore(parent: &mut Option<Parent>) -> Result<(), ()> {
            RESTORE.fetch_add(1, Ordering::SeqCst);
            *parent = None;
            Ok(())
        }
    }
}
fn drive_native_irq_exit(
    message: HostedIrqExchangeMessage,
    root_owned: bool,
    mut parent: Option<Parent>,
    physical_identity: u64,
) -> (Option<IrqExchangeWall>, IrqExchangeParent) {
    let ch = &Channel { reply_cap: 39 };
    let route = Route;
    let dispatch = 29;
    let outcome = physical_identity;
    let identity = 3;
    let expected_badge = 19;
"#;

const IRQ_CASES: &str = r#"
#[test]
fn both_stop_outcomes_keep_the_same_root_owner_without_restore() {
    for stop_error in [0, 1] {
        STOP_ERROR.store(stop_error, Ordering::SeqCst);
        STOP.store(0, Ordering::SeqCst);
        let (wall, _) = drive_native_irq_exit(HostedIrqExchangeMessage::Wall, true, None, 3);
        let wall = wall.unwrap();
        assert_eq!(wall.route.badge(), 19);
        assert_eq!(wall.dispatch, 29);
        assert_eq!(wall.execution_stopped, stop_error == 0);
        assert_eq!(RESTORE.load(Ordering::SeqCst), 0);
        assert_eq!(STOP.load(Ordering::SeqCst), 1);
    }
    STOP.store(0, Ordering::SeqCst);
    let (wall, _) = drive_native_irq_exit(HostedIrqExchangeMessage::Wall, true, None, 4);
    assert!(!wall.unwrap().execution_stopped);
    assert_eq!(STOP.load(Ordering::SeqCst), 0);
}

#[test]
fn unavailable_nested_owner_fences_before_parent_restore() {
    STOP.store(0, Ordering::SeqCst);
    RESTORE.store(0, Ordering::SeqCst);
    for (root_owned, parent) in [(false, None), (true, Some(Parent))] {
        let outcome = std::panic::catch_unwind(|| {
            drive_native_irq_exit(HostedIrqExchangeMessage::Wall, root_owned, parent, 3)
        });
        assert!(outcome.is_err());
    }
    assert_eq!(NESTED_FENCE.load(Ordering::SeqCst), 2);
    assert_eq!(STOP.load(Ordering::SeqCst), 0);
    assert_eq!(RESTORE.load(Ordering::SeqCst), 0);
    let (wall, parent) = drive_native_irq_exit(HostedIrqExchangeMessage::Ready, true, Some(Parent), 3);
    assert!(wall.is_none());
    assert_eq!(parent, IrqExchangeParent::Restored);
    assert_eq!(RESTORE.load(Ordering::SeqCst), 1);
}
"#;

const IRQ_BROKER_SUPPORT: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};
static ARENA_FINISHES: AtomicUsize = AtomicUsize::new(0);
static OUTER_RELEASES: AtomicUsize = AtomicUsize::new(0);
static SERVICE_RELEASES: AtomicUsize = AtomicUsize::new(0);
static RETAINED: AtomicUsize = AtomicUsize::new(0);
const STATUS_SUCCESS: i32 = 0;
#[derive(Debug)]
struct DispatchResult { faulted: bool, status: i32 }
enum HostedIrqRootDispatchOutcome { Completed(DispatchResult), Quarantined }
#[derive(Clone, Copy)]
struct Lease;
struct Session {
    wall: Option<bool>,
    service_locks: Vec<Lease>,
    outer_lock: Option<Lease>,
    call_frames: Vec<()>,
    lanes: Vec<()>,
}
impl Session {
    fn drive_dispatch(&mut self, _: usize, _: u64) -> Result<DispatchResult, i32> {
        if self.wall.is_some() { Err(-1) } else { Ok(DispatchResult { faulted: false, status: 0 }) }
    }
    fn record_fault(&self, _: u64, _: u64, _: nt_hosted_runtime::HostedIrqFaultKind,
        _: u64, _: u64, _: u64, _: [u64; 4]) {}
    fn quarantine_unacknowledged_class_callbacks(&mut self) -> bool { false }
    fn release_service_locks(&mut self) -> Result<(), i32> {
        SERVICE_RELEASES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
mod nt_hosted_runtime {
    pub enum HostedIrqFaultKind { WorkerFault, ServiceFault }
}
struct Tokens { service_routine_token: u64 }
struct Route { tokens: Tokens }
struct Grant { grant_id: u64 }
struct Connection { route: Route, interrupt_object: u64, grant: Grant }
struct Lane { identity: u64 }
struct Control;
impl Control {
    fn root_finish_transaction(&self, _: u64, _: u64) -> Result<(), i32> {
        ARENA_FINISHES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
struct Arena { control: Control }
fn arena_status(status: i32) -> i32 { status }
fn release_hosted_irq_actual_lock_lease(_: Lease) -> Result<(), i32> {
    OUTER_RELEASES.fetch_add(1, Ordering::SeqCst);
    Ok(())
}
fn retain_quarantined_session(session: Session, activation: Option<u64>) {
    assert!(session.wall.is_some());
    assert_eq!(session.lanes.len(), 1);
    assert_eq!(session.service_locks.len(), 1);
    assert!(session.outer_lock.is_some());
    assert_eq!(activation, None);
    RETAINED.fetch_add(1, Ordering::SeqCst);
}
fn drive_irq_native_broker(wall: Option<bool>) -> Result<HostedIrqRootDispatchOutcome, i32> {
    let mut session = Session {
        wall,
        lanes: vec![()],
        call_frames: vec![],
        outer_lock: Some(Lease),
        service_locks: vec![Lease],
    };
    let connection = Connection {
        route: Route { tokens: Tokens { service_routine_token: 1 } },
        interrupt_object: 2,
        grant: Grant { grant_id: 3 },
    };
    let lane = Lane { identity: 4 };
    let dispatch = 5;
    let transaction = 6;
    let arena = Arena { control: Control };
"#;

const IRQ_BROKER_CASE: &str = r#"
#[test]
fn incomplete_irq_keeps_arena_and_lock_leases() {
    for stopped in [false, true] {
        assert!(matches!(drive_irq_native_broker(Some(stopped)),
            Ok(HostedIrqRootDispatchOutcome::Quarantined)));
    }
    assert_eq!(RETAINED.load(Ordering::SeqCst), 2);
    assert_eq!(ARENA_FINISHES.load(Ordering::SeqCst), 0,
        "broker attempted to finish the still-owned arena transaction");
    assert_eq!(OUTER_RELEASES.load(Ordering::SeqCst), 0,
        "broker tried to release the still-owned outer ActualLock lease");
    assert_eq!(SERVICE_RELEASES.load(Ordering::SeqCst), 0,
        "broker tried to release still-owned service ActualLock leases");

    assert!(matches!(drive_irq_native_broker(None), Ok(HostedIrqRootDispatchOutcome::Completed(_))));
    assert_eq!(ARENA_FINISHES.load(Ordering::SeqCst), 1);
    assert_eq!(OUTER_RELEASES.load(Ordering::SeqCst), 1);
    assert_eq!(SERVICE_RELEASES.load(Ordering::SeqCst), 1);
}
"#;

const DPC_SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
static RETAINED: AtomicU64 = AtomicU64::new(0);
mod nt_status {
    #[derive(Debug, PartialEq, Eq)]
    pub struct NtStatus;
    impl NtStatus {
        pub const UNSUCCESSFUL: Self = Self;
    }
}
struct Session {
    wall: Option<()>,
}
impl Session {
    fn drive_dispatch(&mut self, lane: u64, token: u64) -> Result<u64, nt_status::NtStatus> {
        assert_eq!(lane, 0);
        if self.wall.is_some() { Err(nt_status::NtStatus::UNSUCCESSFUL) } else { Ok(token) }
    }
}
fn retain_quarantined_session(session: Session, activation: Option<u64>) {
    assert!(session.wall.is_some());
    RETAINED.store(activation.unwrap(), Ordering::SeqCst);
}
fn drive_dpc_native_broker(wall: Option<()>) -> Result<u64, nt_status::NtStatus> {
    let mut session = Session { wall };
    let dispatch = 29;
    let activation = 41;
"#;

const DPC_CASE: &str = r#"
#[test]
fn only_a_completed_dpc_reaches_normal_completion() {
    assert_eq!(drive_dpc_native_broker(None), Ok(29));
    assert_eq!(RETAINED.load(Ordering::SeqCst), 0);
    assert_eq!(drive_dpc_native_broker(Some(())), Err(nt_status::NtStatus::UNSUCCESSFUL));
    assert_eq!(RETAINED.load(Ordering::SeqCst), 41);
}
"#;
