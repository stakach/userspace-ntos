//! Execute the native port CONNECT selectors and retained receive continuation.
//! A running File pump that owes a scheduler service has no child receipt to claim.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_input_connect_dispatch.rs");

fn method(start: &str, end: &str) -> &'static str {
    let start_at = SOURCE.find(start).expect("native port CONNECT method");
    let end_at = SOURCE[start_at..].find(end).expect("native method boundary") + start_at;
    let method = &SOURCE[start_at..end_at];
    syn::parse_str::<syn::ImplItemFn>(method.trim()).expect("complete native method");
    method
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn port_connect_retry_without_child_drives_only_its_own_receive() {
    let child_selector = method(
        "    pub(super) fn suspended_pump_selector(",
        "    pub(super) fn claim_suspended_pump_step(",
    );
    let claim_child = method(
        "    pub(super) fn claim_suspended_pump_step(",
        "    /// The child has already run.",
    );
    let retain_child = method(
        "    pub(super) fn retain_child_step(",
        "    pub(super) fn recorded_pump_selector(",
    );
    let restore_selector = method(
        "    pub(super) fn restore_retryable_selector(",
        "    /// Consume no new root event here.",
    );
    let deferred_running = method(
        "    pub(super) fn deferred_running_lane(&self)",
        "    pub(super) fn suspended_pump_selector(",
    );
    let resume = method(
        "    pub(super) unsafe fn resume_pump_after_child(",
        "    pub(super) const fn source(",
    );
    let quarantine = method(
        "    pub(super) fn quarantine(",
        "    /// The exact pump a quarantine stopped, or",
    );
    let fixture = format!(
        "{SUPPORT}\nmod native {{ use super::*; impl PortLocalConnect {{\n{deferred_running}\n{child_selector}\n{claim_child}\n{retain_child}\n{restore_selector}\n{resume}\n{quarantine}\n}} }}\n{RUNNER}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-port-connect-no-child-{}-{}",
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
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native port CONNECT behavior:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

mod nt_io_manager {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct IrpId(pub u64);
}
use nt_io_manager::IrpId;
type ExternalFileIrpPumpKey = u64;
fn trace_port_connect_restore_selector(_: IrpId, _: u64, _: u64, _: bool) {}
mod service_sec_image { pub type NestedChildStep = u64; }
mod component_scheduler {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct DeferredRunningLane;
}

mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub i32);
}
use nt_status::NtStatus;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PortConnectPhase {
    Prepared, Entered, Rejected(NtStatus),
    PumpSuspended(IrpId, ExternalFileIrpPumpKey),
    PumpStepClaimed(IrpId, ExternalFileIrpPumpKey),
    PumpRestoreRetry(IrpId, ExternalFileIrpPumpKey),
    PumpQuarantined(ConnectQuarantineCause), AwaitingCompletion(IrpId), Terminal(NtStatus),
    Acknowledged,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectQuarantineCause {
    ChildStepRefused, ReturnShape, FileRowQuarantined, UnownedYield,
}
struct Buffers([u8; 16]);
impl Buffers { fn input(&self) -> &[u8] { &self.0 } }
enum DispatchResult {
    Returned { status: NtStatus, buffers: Buffers },
    Outstanding { irp_id: IrpId },
}
struct PortLocalConnect {
    phase: PortConnectPhase,
    child_steps: Vec<u64>,
    returned_input: Option<[u8; 16]>,
    retained_buffers: Option<Buffers>,
    unowned_yield: Option<()>,
    deferred_running: Option<component_scheduler::DeferredRunningLane>,
    quarantined_pump: Option<(IrpId, ExternalFileIrpPumpKey)>,
}
enum PortConnectPumpDrive {
    Returned(DispatchResult), Rejected(NtStatus),
    Yielded { irp_id: IrpId, key: ExternalFileIrpPumpKey },
    Retained, Blocked, QuarantineRefused, UnownedYield(()), UnownedReturned(()),
}
mod hosted_connect_live {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ConnectOrphanStage { ChildStep, Return }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ConnectPumpFault { SelectorDrift, QuarantineRefused, Orphaned(ConnectOrphanStage) }
}
use hosted_connect_live::{ConnectOrphanStage, ConnectPumpFault};
static RETAINED: AtomicUsize = AtomicUsize::new(0);
fn retain_orphan<T>(orphan: T) { RETAINED.fetch_add(1, Ordering::SeqCst); std::mem::forget(orphan) }
/// The File row's scripted resume outcome: 0 a receive, 1 a refused quarantine, 2 a return
/// whose row is gone, 3 a quarantine the row accepted.
static DRIVE: AtomicUsize = AtomicUsize::new(0);

const IRP: IrpId = IrpId(0x0000_0a00_0000_0002);
const KEY: u64 = 740;
static CHILD_READY: AtomicBool = AtomicBool::new(false);
static RETRYABLE: AtomicBool = AtomicBool::new(false);
static ROUTE_CURRENT: AtomicBool = AtomicBool::new(true);
static DEFERRED_RUNNING: AtomicBool = AtomicBool::new(false);
static CHILD_STEPS: AtomicUsize = AtomicUsize::new(0);
static RECEIVES: AtomicUsize = AtomicUsize::new(0);

mod hosted_file_owners {
    use super::*;
    pub(crate) use super::{DispatchResult, PortConnectPumpDrive};
    fn exact(irp: IrpId, key: u64) -> bool {
        irp == IRP && key == KEY && ROUTE_CURRENT.load(Ordering::SeqCst)
    }
    pub fn suspended_pump_child_ready(irp: IrpId, key: u64) -> bool {
        exact(irp, key) && CHILD_READY.load(Ordering::SeqCst)
    }
    pub fn suspended_pump_restore_retryable(irp: IrpId, key: u64) -> bool {
        exact(irp, key) && RETRYABLE.load(Ordering::SeqCst)
    }
    pub fn suspended_pump_deferred_running_lane(
        irp: IrpId, key: u64,
    ) -> Option<component_scheduler::DeferredRunningLane> {
        (exact(irp, key) && DEFERRED_RUNNING.load(Ordering::SeqCst))
            .then_some(component_scheduler::DeferredRunningLane)
    }
    pub fn record_suspended_pump_child_step(irp: IrpId, key: u64, step: u64)
        -> Result<(), u64>
    {
        if !exact(irp, key) { return Err(step) }
        CHILD_STEPS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    pub unsafe fn resume_suspended_port_connect_pump(irp: IrpId, key: u64)
        -> PortConnectPumpDrive
    {
        if !exact(irp, key) { return PortConnectPumpDrive::Blocked }
        match DRIVE.load(Ordering::SeqCst) {
            1 => return PortConnectPumpDrive::QuarantineRefused,
            2 => return PortConnectPumpDrive::UnownedReturned(()),
            3 => return PortConnectPumpDrive::Blocked,
            _ => {}
        }
        RECEIVES.fetch_add(1, Ordering::SeqCst);
        PortConnectPumpDrive::Returned(DispatchResult::Outstanding { irp_id: irp })
    }
}
"#;

const RUNNER: &str = r#"
fn port(phase: PortConnectPhase) -> PortLocalConnect {
    PortLocalConnect {
        phase, child_steps: Vec::new(), returned_input: None,
        retained_buffers: None, unowned_yield: None,
        deferred_running: None, quarantined_pump: None,
    }
}
fn reset(child_ready: bool, retryable: bool, route_current: bool) {
    CHILD_READY.store(child_ready, Ordering::SeqCst);
    RETRYABLE.store(retryable, Ordering::SeqCst);
    ROUTE_CURRENT.store(route_current, Ordering::SeqCst);
    DEFERRED_RUNNING.store(false, Ordering::SeqCst);
    CHILD_STEPS.store(0, Ordering::SeqCst);
    RECEIVES.store(0, Ordering::SeqCst);
    RETAINED.store(0, Ordering::SeqCst);
    DRIVE.store(0, Ordering::SeqCst);
}

#[test]
fn a_refused_file_quarantine_is_a_named_stop_never_ignored() {
    reset(false, true, true);
    DRIVE.store(1, Ordering::SeqCst);
    let mut port = port(PortConnectPhase::PumpRestoreRetry(IRP, KEY));
    assert_eq!(unsafe { port.resume_pump_after_child() },
        Err(ConnectPumpFault::QuarantineRefused));
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
}

#[test]
fn an_accepted_file_quarantine_quarantines_the_exact_pump() {
    reset(false, true, true);
    DRIVE.store(3, Ordering::SeqCst);
    let mut port = port(PortConnectPhase::PumpRestoreRetry(IRP, KEY));
    assert_eq!(unsafe { port.resume_pump_after_child() },
        Ok(PortConnectPhase::PumpQuarantined(ConnectQuarantineCause::FileRowQuarantined)));
    assert_eq!(port.quarantined_pump, Some((IRP, KEY)), "the stopped pump's identity is kept");
}

#[test]
fn a_return_whose_file_row_is_gone_is_an_orphan_kept_for_good() {
    reset(false, true, true);
    DRIVE.store(2, Ordering::SeqCst);
    let mut port = port(PortConnectPhase::PumpRestoreRetry(IRP, KEY));
    assert_eq!(unsafe { port.resume_pump_after_child() },
        Err(ConnectPumpFault::Orphaned(ConnectOrphanStage::Return)));
    assert_eq!(RETAINED.load(Ordering::SeqCst), 1, "the manager return is never dropped");
    assert_eq!(port.phase, PortConnectPhase::PumpRestoreRetry(IRP, KEY),
        "a broken invariant is not a quarantine");
}

#[test]
fn exact_retryable_suspended_connect_without_child_resumes_once() {
    reset(false, true, true);
    let mut port = port(PortConnectPhase::PumpSuspended(IRP, KEY));
    assert_eq!(port.suspended_pump_selector(), None, "no child may be claimed");
    assert_eq!(port.restore_retryable_selector(), Some((IRP, KEY)),
        "the retained scheduler yield itself owns the next receive");
    assert_eq!(unsafe { port.resume_pump_after_child() },
        Ok(PortConnectPhase::AwaitingCompletion(IRP)));
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 1);
    assert_eq!(CHILD_STEPS.load(Ordering::SeqCst), 0, "no synthetic child step");
}

#[test]
fn child_ready_uses_existing_one_step_selector() {
    reset(true, true, true);
    let mut port = port(PortConnectPhase::PumpSuspended(IRP, KEY));
    assert_eq!(port.restore_retryable_selector(), None);
    assert_eq!(port.claim_suspended_pump_step(), Some((IRP, KEY)));
    port.retain_child_step(42);
    assert_eq!(unsafe { port.resume_pump_after_child() },
        Ok(PortConnectPhase::AwaitingCompletion(IRP)));
    assert_eq!(CHILD_STEPS.load(Ordering::SeqCst), 1);
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 1);
}

#[test]
fn restore_retry_and_route_loss_revalidate_before_receive() {
    reset(false, true, true);
    let mut port = port(PortConnectPhase::PumpRestoreRetry(IRP, KEY));
    assert_eq!(port.restore_retryable_selector(), Some((IRP, KEY)));
    ROUTE_CURRENT.store(false, Ordering::SeqCst);
    assert_eq!(port.restore_retryable_selector(), None);
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
}

#[test]
fn wrong_key_phase_and_foreign_route_take_no_receive() {
    reset(false, true, true);
    for phase in [PortConnectPhase::Prepared,
        PortConnectPhase::PumpSuspended(IRP, KEY + 1),
        PortConnectPhase::PumpSuspended(IrpId(IRP.0 + 1), KEY)] {
        let mut port = port(phase);
        assert_eq!(port.restore_retryable_selector(), None);
        assert_eq!(unsafe { port.resume_pump_after_child() }, Ok(phase));
    }
    ROUTE_CURRENT.store(false, Ordering::SeqCst);
    let mut foreign = port(PortConnectPhase::PumpSuspended(IRP, KEY));
    assert_eq!(foreign.restore_retryable_selector(), None);
    assert_eq!(unsafe { foreign.resume_pump_after_child() }, Ok(foreign.phase));
    assert_eq!(RECEIVES.load(Ordering::SeqCst), 0);
    assert_eq!(CHILD_STEPS.load(Ordering::SeqCst), 0);
}

#[test]
fn deferred_running_witness_requires_current_restore_phase_and_exact_file_key() {
    reset(false, true, true);
    DEFERRED_RUNNING.store(true, Ordering::SeqCst);
    let mut port = port(PortConnectPhase::PumpRestoreRetry(IRP, KEY));
    port.deferred_running = Some(component_scheduler::DeferredRunningLane);
    assert_eq!(port.deferred_running_lane(), Some(component_scheduler::DeferredRunningLane));
    ROUTE_CURRENT.store(false, Ordering::SeqCst);
    assert_eq!(port.deferred_running_lane(), None, "route loss fences saved witness");
    ROUTE_CURRENT.store(true, Ordering::SeqCst);
    port.phase = PortConnectPhase::PumpStepClaimed(IRP, KEY);
    assert_eq!(port.deferred_running_lane(), None, "a later phase cannot reuse saved witness");
    port.phase = PortConnectPhase::PumpRestoreRetry(IRP, KEY + 1);
    assert_eq!(port.deferred_running_lane(), None, "a replacement key cannot use saved witness");
}
"#;
