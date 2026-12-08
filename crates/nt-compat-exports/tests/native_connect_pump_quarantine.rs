//! A port CONNECT Work row whose provider pump the root can never drive again is quarantined
//! for good: its detached IRP, native continuation and class source Reply stay in the row and
//! nothing completes synthetically (#382 S3c). Compile the production occupancy and row
//! predicates against controlled rows.

use std::process::Command;

const OCCUPANCY: &str =
    include_str!("../../../components/ntos-executive/src/hosted_connect_occupancy.rs");
const CONNECT: &str =
    include_str!("../../../components/ntos-executive/src/hosted_input_connect_dispatch.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn between(source: &'static str, start: &str, end: &str) -> &'static str {
    let tail = source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing {start}"))
        .1;
    tail.split_once(end)
        .unwrap_or_else(|| panic!("missing {end}"))
        .0
}

fn run_fixture(name: &str, source: String) {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{name} fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{name} regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

/// The production phase enum and its one occupancy map, with stub identities.
fn phase_source() -> String {
    let phase = between(
        CONNECT,
        "pub(super) enum PortConnectPhase {",
        "\n/// The matching source",
    );
    format!(
        "mod hosted_connect_occupancy {{\n{OCCUPANCY}\n}}\n\
         mod nt_io_manager {{ #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct IrpId(pub u64); }}\n\
         mod nt_status {{ #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct NtStatus(pub i32); }}\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ExternalFileIrpPumpKey(pub u64);\n\
         mod dispatch {{\nuse super::*;\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub(crate) enum PortConnectPhase {{{phase}\n}}\nuse dispatch::PortConnectPhase;\n"
    )
}

#[test]
fn every_phase_maps_to_one_pump_occupancy() {
    run_fixture(
        "connect-occupancy",
        format!("{}\n{OCCUPANCY_CASES}", phase_source()),
    );
}

const OCCUPANCY_CASES: &str = r#"
use hosted_connect_occupancy::ConnectPumpOccupancy as Occupancy;
const IRP: nt_io_manager::IrpId = nt_io_manager::IrpId(7);
const KEY: ExternalFileIrpPumpKey = ExternalFileIrpPumpKey(9);

#[test]
fn a_returned_or_unentered_row_holds_no_pump() {
    for phase in [
        PortConnectPhase::Prepared,
        PortConnectPhase::Entered,
        PortConnectPhase::Rejected(nt_status::NtStatus(-1)),
        PortConnectPhase::AwaitingCompletion(IRP),
        PortConnectPhase::Terminal(nt_status::NtStatus(0)),
        PortConnectPhase::Acknowledged,
    ] {
        assert_eq!(phase.occupancy(), Occupancy::Absent, "{phase:?}");
        assert!(!phase.occupancy().occupies_lane(), "{phase:?}");
        assert!(!phase.occupancy().owns_root(), "{phase:?}");
    }
}

#[test]
fn a_drivable_pump_occupies_its_lane_and_owns_the_root() {
    for (phase, occupancy) in [
        (PortConnectPhase::PumpSuspended(IRP, KEY), Occupancy::Suspended),
        (PortConnectPhase::PumpStepClaimed(IRP, KEY), Occupancy::Claimed),
        (PortConnectPhase::PumpRestoreRetry(IRP, KEY), Occupancy::RestoreRetry),
    ] {
        assert_eq!(phase.occupancy(), occupancy);
        assert!(occupancy.occupies_lane() && occupancy.owns_root(), "{occupancy:?}");
    }
}

#[test]
fn a_quarantined_pump_occupies_its_lane() {
    let occupancy =
        PortConnectPhase::PumpQuarantined(dispatch::ConnectQuarantineCause::ChildStepRefused)
            .occupancy();
    assert_eq!(occupancy, Occupancy::Quarantined);
    assert!(occupancy.occupies_lane(), "a quarantined parent is never a nested child");
    assert!(!occupancy.owns_root(),
        "a quarantined pump never settles, so it must not park the root on it");
}
"#;

const LIVE: &str = include_str!("../../../components/ntos-executive/src/hosted_connect_live.rs");

/// The production Work block causes and their one transition, against a stub row.
fn block_source() -> String {
    let block = between(LIVE, "\nenum WorkBlock {", "\nfn trace_work_blocked(");
    format!(
        "fn print_str(_: &[u8]) {{}}\nfn print_u64(_: u64) {{}}\nfn print_hex64(_: u64) {{}}\n\
         struct Source;\nimpl Source {{ fn source_irp_address(&self) -> u64 {{ 0x40 }} }}\n\
         struct Work {{ block: Option<WorkBlock>, source: Source, reverse_owner_id: u64 }}\n\
         fn trace_work_blocked(_: &Work, _: WorkBlock) {{}}\n\
         #[derive(Clone, Copy, Debug, Eq, PartialEq)]\nenum WorkBlock {{{block}\n"
    )
}

#[test]
fn a_source_arm_reconciles_only_an_unconfirmed_reply() {
    let tail = between(
        LIVE,
        "trace_connect_live(5, source_irp, token, status as u32 as u64);",
        "\n    Some((status, false))",
    );
    run_fixture(
        "connect-arm",
        format!(
            "{}\nfn arm_tail(work: &mut Work, status: i32) {{{tail}}}\n{ARM_CASES}",
            block_source()
        ),
    );
}

const ARM_CASES: &str = r#"
fn work(block: Option<WorkBlock>) -> Work {
    Work { block, source: Source, reverse_owner_id: 3 }
}

#[test]
fn an_armed_source_clears_its_unconfirmed_reply() {
    let mut row = work(Some(WorkBlock::ReplyUnconfirmed));
    arm_tail(&mut row, 0);
    assert_eq!(row.block, None);
}

#[test]
fn an_armed_source_never_clears_a_permanent_block() {
    for cause in [
        WorkBlock::PumpQuarantined,
        WorkBlock::SourceInvalid,
        WorkBlock::EntryRefused,
        WorkBlock::ProviderEntryRefused,
        WorkBlock::PreparationUncertain,
    ] {
        let mut row = work(Some(cause));
        arm_tail(&mut row, 0);
        assert_eq!(row.block, Some(cause), "a source arm must not resume a {cause:?} row");
    }
}

#[test]
fn a_refused_arm_leaves_the_block() {
    let mut row = work(Some(WorkBlock::ReplyUnconfirmed));
    arm_tail(&mut row, -1);
    assert_eq!(row.block, Some(WorkBlock::ReplyUnconfirmed));
}

#[test]
fn a_reply_unconfirmed_block_never_replaces_a_permanent_one() {
    let mut row = work(None);
    block_work(&mut row, WorkBlock::SourceInvalid);
    block_work(&mut row, WorkBlock::ReplyUnconfirmed);
    assert_eq!(row.block, Some(WorkBlock::SourceInvalid));
    let mut row = work(None);
    block_work(&mut row, WorkBlock::ReplyUnconfirmed);
    block_work(&mut row, WorkBlock::PumpQuarantined);
    assert_eq!(row.block, Some(WorkBlock::PumpQuarantined));
}
"#;

#[test]
fn a_connect_pump_quarantines_through_one_transition() {
    assert!(
        !CONNECT.contains("PumpBlocked"),
        "a stopped CONNECT pump is quarantined with a named cause, never blocked unnamed"
    );
    let writes = CONNECT
        .matches("self.phase = PortConnectPhase::PumpQuarantined(")
        .count();
    assert_eq!(
        writes, 1,
        "only PortLocalConnect::quarantine enters the quarantine"
    );
    let quarantine = between(CONNECT, "pub(super) fn quarantine(", "\n    }\n");
    assert!(quarantine.contains("self.phase = PortConnectPhase::PumpQuarantined(cause)"));
    let sites = CONNECT
        .matches("self.quarantine(ConnectQuarantineCause::")
        .count();
    assert_eq!(
        sites, 6,
        "every stopped pump names its cause at its own site"
    );

    let notes = LIVE.matches("note_connect_row_quarantined(").count();
    assert_eq!(notes, 2, "one definition and one call");
    let observe = between(
        LIVE,
        "fn observe_port_dispatch_result(",
        "\n#[derive(Clone, Copy, Eq, PartialEq)]\nenum RedriveMode",
    );
    assert!(
        observe.contains("note_connect_row_quarantined("),
        "the dispatch observation is the one Work-level record point"
    );
    let note = between(LIVE, "fn note_connect_row_quarantined(", "\n}\n");
    assert!(note.contains("CONNECT_ROWS_QUARANTINED.fetch_add(1"));
    assert!(note.contains("trace_connect_row_quarantine("));
    let receipt = between(LIVE, "fn trace_connect_row_quarantine(", "\n}\n");
    for field in [
        "[connect-row-quarantine] row=",
        " port-lane=",
        " dispatch=",
        " reply=",
        " cause=",
    ] {
        assert!(receipt.contains(field), "receipt field {field}");
    }
    assert!(receipt.contains(">= 32"), "the receipt is bounded");

    const PARKED: &str =
        include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
    let epochs = between(PARKED, "unsafe fn wake_epochs()", "\n}\n");
    assert!(
        epochs
            .contains("connect_quarantined: crate::driver_launch::connect_row_quarantine_epoch()"),
        "a parked turn must wake when a CONNECT row is quarantined"
    );
}

/// Stub rows for the production CONNECT child-step deposit and recorded-resume gate. A step
/// counts as kept only through `retain_orphan` or the exact row; a drop is a lost receipt.
const STEP_ROWS: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};
static DROPPED: AtomicUsize = AtomicUsize::new(0);
static RETAINED: AtomicUsize = AtomicUsize::new(0);
static FAULT_RECEIPTS: AtomicUsize = AtomicUsize::new(0);
mod service_sec_image {
    pub struct NestedChildStep(pub u64);
    impl Drop for NestedChildStep {
        fn drop(&mut self) { super::DROPPED.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
    }
}
mod nt_io_manager {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct IrpId(pub u64);
    pub mod detached_file_irp {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ExternalFileIrpPumpKey(pub u64);
    }
}
mod hosted_input_connect_dispatch {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PortConnectPhase {
        PumpStepClaimed(super::nt_io_manager::IrpId,
            super::nt_io_manager::detached_file_irp::ExternalFileIrpPumpKey),
        Prepared,
    }
}
use hosted_input_connect_dispatch::PortConnectPhase;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectOrphanStage { ChildStep, Return }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectPumpFault { SelectorDrift, QuarantineRefused, Orphaned(ConnectOrphanStage) }
#[derive(Debug, PartialEq, Eq)]
pub enum PortConnectPumpProgress { NoWork, Returned, Yielded, Retained, Blocked, Fault(ConnectPumpFault) }
#[derive(Clone, Copy)]
pub struct PortConnectPumpSelector {
    row_index: usize,
    reverse_owner_id: u64,
    source_irp: u64,
    irp_id: nt_io_manager::IrpId,
    key: nt_io_manager::detached_file_irp::ExternalFileIrpPumpKey,
}
struct Source(u64);
impl Source { fn source_irp_address(&self) -> u64 { self.0 } }
struct Port { phase: PortConnectPhase, steps: Vec<service_sec_image::NestedChildStep> }
impl Port {
    fn phase(&self) -> PortConnectPhase { self.phase }
    fn retain_child_step(&mut self, step: service_sec_image::NestedChildStep) { self.steps.push(step); }
}
struct Work { reverse_owner_id: u64, source: Source, port: Port }
static mut WORK: Vec<Option<Box<Work>>> = Vec::new();
fn rows() -> &'static mut Vec<Option<Box<Work>>> { unsafe { &mut *std::ptr::addr_of_mut!(WORK) } }
static mut ORPHANED_CONNECT_PUMP_STEPS:
    Vec<(PortConnectPumpSelector, service_sec_image::NestedChildStep)> = Vec::new();
fn retain_orphan<T>(orphan: T) { RETAINED.fetch_add(1, Ordering::SeqCst); std::mem::forget(orphan) }
fn connect_pump_fault(_: PortConnectPumpSelector, fault: ConnectPumpFault) -> PortConnectPumpProgress {
    FAULT_RECEIPTS.fetch_add(1, Ordering::SeqCst);
    PortConnectPumpProgress::Fault(fault)
}
fn connect_pump_orphaned<T>(selector: PortConnectPumpSelector, stage: ConnectOrphanStage, orphan: T)
    -> PortConnectPumpProgress
{
    let progress = connect_pump_fault(selector, ConnectPumpFault::Orphaned(stage));
    retain_orphan(orphan);
    progress
}
const IRP: nt_io_manager::IrpId = nt_io_manager::IrpId(0x0a00_0002);
const KEY: nt_io_manager::detached_file_irp::ExternalFileIrpPumpKey =
    nt_io_manager::detached_file_irp::ExternalFileIrpPumpKey(740);
fn selector() -> PortConnectPumpSelector {
    PortConnectPumpSelector { row_index: 0, reverse_owner_id: 5, source_irp: 0x40, irp_id: IRP, key: KEY }
}
fn reset(row: Option<Work>) {
    *rows() = vec![row.map(Box::new)];
    unsafe { (*std::ptr::addr_of_mut!(ORPHANED_CONNECT_PUMP_STEPS)).clear(); }
    DROPPED.store(0, Ordering::SeqCst);
    RETAINED.store(0, Ordering::SeqCst);
    FAULT_RECEIPTS.store(0, Ordering::SeqCst);
}
fn claimed(owner: u64) -> Work {
    Work { reverse_owner_id: owner, source: Source(0x40),
        port: Port { phase: PortConnectPhase::PumpStepClaimed(IRP, KEY), steps: Vec::new() } }
}
"#;

const STEP_CASES: &str = r#"
use service_sec_image::NestedChildStep;

#[test]
fn an_exact_claimed_row_takes_its_child_step() {
    reset(Some(claimed(5)));
    let progress = unsafe { record_suspended_connect_pump_child_step(selector(), NestedChildStep(1)) };
    assert_eq!(progress, PortConnectPumpProgress::Retained);
    assert_eq!(rows()[0].as_ref().unwrap().port.steps.len(), 1);
    assert_eq!(DROPPED.load(Ordering::SeqCst), 0);
}

#[test]
fn a_child_step_whose_row_is_gone_is_an_orphan_kept_for_good() {
    reset(None);
    let progress = unsafe { record_suspended_connect_pump_child_step(selector(), NestedChildStep(1)) };
    assert_eq!(progress, PortConnectPumpProgress::Fault(ConnectPumpFault::Orphaned(
        ConnectOrphanStage::ChildStep)), "a lost row is the root's broken invariant, by name");
    assert_eq!(RETAINED.load(Ordering::SeqCst), 1, "the already-run receipt is kept");
    assert_eq!(DROPPED.load(Ordering::SeqCst), 0, "the receipt is never dropped");
    assert_eq!(FAULT_RECEIPTS.load(Ordering::SeqCst), 1);
}

#[test]
fn a_child_step_for_a_drifted_row_is_a_selector_drift_kept_for_good() {
    for row in [claimed(6), Work { port: Port { phase: PortConnectPhase::Prepared, steps: Vec::new() },
        ..claimed(5) }]
    {
        reset(Some(row));
        let progress =
            unsafe { record_suspended_connect_pump_child_step(selector(), NestedChildStep(1)) };
        assert_eq!(progress, PortConnectPumpProgress::Fault(ConnectPumpFault::SelectorDrift));
        assert_eq!(RETAINED.load(Ordering::SeqCst), 1, "the already-run receipt is kept");
        assert_eq!(DROPPED.load(Ordering::SeqCst), 0);
        assert!(rows()[0].as_ref().unwrap().port.steps.is_empty(),
            "a different Work never takes another row's receipt");
    }
}

#[test]
fn a_recorded_resume_for_a_drifted_or_missing_row_is_a_selector_drift() {
    reset(None);
    assert_eq!(unsafe { recorded_gate(selector()) },
        PortConnectPumpProgress::Fault(ConnectPumpFault::SelectorDrift));
    reset(Some(claimed(6)));
    assert_eq!(unsafe { recorded_gate(selector()) },
        PortConnectPumpProgress::Fault(ConnectPumpFault::SelectorDrift));
    reset(Some(claimed(5)));
    assert_eq!(unsafe { recorded_gate(selector()) }, PortConnectPumpProgress::NoWork,
        "the exact row passes the gate to its resume");
}
"#;

#[test]
fn a_connect_child_step_without_its_exact_row_is_a_named_stop() {
    let record = between(
        LIVE,
        "pub(super) unsafe fn record_suspended_connect_pump_child_step(",
        "\n/// Resume only after",
    );
    let gate = between(
        LIVE,
        "pub(super) unsafe fn redrive_recorded_connect_pump(\n    selector: PortConnectPumpSelector,\n) -> PortConnectPumpProgress {",
        "\n    let phase",
    );
    run_fixture(
        "connect-child-step",
        format!(
            "{STEP_ROWS}\nunsafe fn record_suspended_connect_pump_child_step({record}\n\
             unsafe fn recorded_gate(selector: PortConnectPumpSelector) -> PortConnectPumpProgress {{\
             {gate}\nPortConnectPumpProgress::NoWork\n}}\n{STEP_CASES}"
        ),
    );
}

#[test]
fn no_connect_pump_orphan_list_exists() {
    assert!(
        !LIVE.contains("ORPHANED_CONNECT_PUMP_STEPS"),
        "an orphaned CONNECT step is a named stop, never hidden global state"
    );
    const OWNERS: &str =
        include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
    let resume = between(
        OWNERS,
        "fn resume_suspended_port_connect_pump(",
        "\n#[derive(Clone, Copy, PartialEq, Eq)]\npub(crate) struct GenericFilePumpSelector",
    );
    assert!(
        !resume.contains("let _ = quarantine_dispatch_pump"),
        "a refused File quarantine is a named stop, never ignored"
    );
}

/// Stub CONNECT rows for the production root and lane predicates.
fn connect_rows_source() -> String {
    let predicates = between(
        LIVE,
        "\npub(super) fn unsettled_suspended_connect_pump()",
        "\npub(crate) enum PortConnectPumpProgress",
    );
    format!(
        "{}\nmod live {{\nuse super::*;\nuse super::hosted_connect_occupancy::ConnectPumpOccupancy;\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct HostedDomainIdentity(pub u64);\n\
         pub struct Port {{ pub phase: PortConnectPhase }}\n\
         impl Port {{ pub fn phase(&self) -> PortConnectPhase {{ self.phase }} }}\n\
         pub struct Work {{ pub port: Port, pub port_storage_instance: usize,\n\
         pub port_storage_domain: HostedDomainIdentity,\n\
         pub quarantine: Option<ConnectRowQuarantine> }}\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct ConnectRowQuarantine {{ pub route: PeerRoute, pub dispatch: Dispatch,\n\
         pub reply: u64, pub cause: dispatch::ConnectQuarantineCause }}\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct PeerRoute(pub u64);\n\
         impl PeerRoute {{ pub fn endpoint(self) -> u64 {{ self.0 }} pub fn badge(self) -> u64 {{ 0 }} }}\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct Lane {{ pub index: u32, pub generation: u64 }}\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct Dispatch(pub u64);\n\
         impl Dispatch {{ pub fn lane(self) -> Lane {{ Lane {{ index: 0, generation: 0 }} }}\n\
         pub fn epoch(self) -> u64 {{ self.0 }} }}\n\
         pub mod nt_component_suspension {{ pub type LaneDispatchIdentity = super::Dispatch; }}\n\
         pub mod component_scheduler {{\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct ChildWorkPhysicalIdentity {{ pub route: super::PeerRoute,\n\
         pub dispatch: super::Dispatch, pub reply_cap: u64 }} }}\n\
         use std::sync::atomic::{{AtomicU64, Ordering}};\n\
         pub static TRACE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());\n\
         fn print_str(bytes: &[u8]) {{ TRACE.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap()) }}\n\
         fn print_u64(value: u64) {{ print_str(value.to_string().as_bytes()) }}\n\
         fn print_hex64(value: u64) {{ print_str(format!(\"{{value:#x}}\").as_bytes()) }}\n\
         pub static mut WORK: Vec<Option<Box<Work>>> = Vec::new();\n\
         pub fn rows() -> &'static mut Vec<Option<Box<Work>>> {{\n\
         unsafe {{ &mut *std::ptr::addr_of_mut!(WORK) }} }}\n\
         pub fn unsettled_suspended_connect_pump(){predicates}\n}}\nuse live::*;\n",
        phase_source()
    )
    .replace("pub(super) fn", "pub fn")
}

const ROOT_CASES: &str = r#"
use dispatch::ConnectQuarantineCause;
const IRP: nt_io_manager::IrpId = nt_io_manager::IrpId(7);
const KEY: ExternalFileIrpPumpKey = ExternalFileIrpPumpKey(9);
fn row(phase: PortConnectPhase, instance: usize, domain: u64) -> Option<Box<Work>> {
    Some(Box::new(Work { port: Port { phase }, port_storage_instance: instance,
        port_storage_domain: HostedDomainIdentity(domain),
        quarantine: matches!(phase, PortConnectPhase::PumpQuarantined(_)).then(|| witness(1, 2, 3)) }))
}
fn witness(route: u64, dispatch: u64, reply: u64) -> ConnectRowQuarantine {
    ConnectRowQuarantine { route: PeerRoute(route), dispatch: Dispatch(dispatch), reply,
        cause: ConnectQuarantineCause::FileRowQuarantined }
}
fn parent(route: u64, dispatch: u64, reply: u64) -> component_scheduler::ChildWorkPhysicalIdentity {
    component_scheduler::ChildWorkPhysicalIdentity {
        route: PeerRoute(route), dispatch: Dispatch(dispatch), reply_cap: reply }
}
fn occupies() -> bool {
    connect_occupancy_for(None) != ConnectOccupancy::Vacant
}
fn quarantined() -> PortConnectPhase {
    PortConnectPhase::PumpQuarantined(ConnectQuarantineCause::FileRowQuarantined)
}

#[test]
fn a_lone_quarantined_connect_row_leaves_the_root_settled() {
    *rows() = vec![row(quarantined(), 4, 40)];
    assert!(!unsafe { unsettled_suspended_connect_pump() },
        "a quarantined row the root can never drive must not park the root on it");
}

#[test]
fn a_quarantined_connect_row_still_occupies_and_fences_only_its_exact_port_lane() {
    *rows() = vec![row(quarantined(), 4, 40)];
    assert!(occupies(), "AddDevice still waits on the occupied row");
    assert!(port_lane_quarantined(4, HostedDomainIdentity(40)));
    assert!(!port_lane_quarantined(4, HostedDomainIdentity(41)), "exact domain only");
    assert!(!port_lane_quarantined(5, HostedDomainIdentity(40)), "exact lane only");
    *rows() = vec![row(PortConnectPhase::PumpSuspended(IRP, KEY), 4, 40)];
    assert!(occupies());
    assert!(!port_lane_quarantined(4, HostedDomainIdentity(40)),
        "a drivable pump owns the root instead of fencing its lane");
    *rows() = vec![row(PortConnectPhase::AwaitingCompletion(IRP), 4, 40)];
    assert!(!occupies());
}

#[test]
fn a_parked_parent_joins_a_quarantined_row_by_its_exact_call() {
    *rows() = vec![row(quarantined(), 4, 40)];
    let quarantined_join = |exact| ConnectOccupancy::Quarantined(QuarantinedConnect {
        row: 0, exact, cause: b"file-row-quarantined" });
    assert_eq!(connect_occupancy_for(Some(parent(1, 2, 3))), quarantined_join(true));
    for other in [parent(9, 2, 3), parent(1, 9, 3), parent(1, 2, 9)] {
        assert_eq!(connect_occupancy_for(Some(other)), quarantined_join(false),
            "route, dispatch and Reply must all match");
    }
    assert_eq!(connect_occupancy_for(None), quarantined_join(false));
}

#[test]
fn the_exact_quarantined_row_wins_and_a_drivable_row_wins_over_all() {
    let mut other = row(quarantined(), 5, 50);
    other.as_mut().unwrap().quarantine = Some(witness(7, 8, 9));
    *rows() = vec![row(quarantined(), 4, 40), None, other];
    assert_eq!(connect_occupancy_for(Some(parent(7, 8, 9))),
        ConnectOccupancy::Quarantined(QuarantinedConnect {
            row: 2, exact: true, cause: b"file-row-quarantined" }));
    rows().push(row(PortConnectPhase::PumpSuspended(IRP, KEY), 6, 60));
    assert_eq!(connect_occupancy_for(Some(parent(7, 8, 9))), ConnectOccupancy::Live);
}

#[test]
fn the_join_receipt_prints_both_identities_once_per_pair() {
    TRACE.lock().unwrap().clear();
    *rows() = vec![row(quarantined(), 4, 40)];
    for _ in 0..3 { connect_occupancy_for(Some(parent(1, 2, 3))); }
    let trace = TRACE.lock().unwrap().clone();
    assert_eq!(trace.matches("[connect-add-device-join] row=0 join=exact").count(), 1, "{trace}");
    assert!(trace.contains("row-reply=0x3") && trace.contains("parent-reply=0x3"), "{trace}");
}

#[test]
fn a_drivable_connect_row_still_owns_the_root_beside_a_quarantined_one() {
    *rows() = vec![row(quarantined(), 4, 40), None,
        row(PortConnectPhase::PumpSuspended(IRP, KEY), 5, 50)];
    assert!(unsafe { unsettled_suspended_connect_pump() });
}
"#;

#[test]
fn a_quarantined_connect_row_stops_owning_the_root() {
    run_fixture(
        "connect-root",
        format!("{}\n{ROOT_CASES}", connect_rows_source()),
    );
}

#[test]
fn a_quarantined_connect_row_is_progress_and_fences_only_its_port_lane() {
    const SERVICE: &str =
        include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let settle = between(
        SERVICE,
        "unsafe fn settle_suspended_connect_pumps_inner(",
        "\n/// Run every nested Hook File child",
    );
    assert_eq!(
        settle.matches("Progress::Quarantined => continue").count(),
        2,
        "a quarantined row left selection: both recorded resumes reselect without it"
    );
    assert!(
        settle.contains("Progress::Quarantined => {}"),
        "a quarantined retryable restore is progress, not a stop"
    );
    for (name, body) in [
        (
            "recorded",
            between(
                LIVE,
                "pub(super) unsafe fn redrive_recorded_connect_pump(",
                "\nunsafe fn observe_port_dispatch_result(",
            ),
        ),
        (
            "retryable",
            between(
                LIVE,
                "pub(super) unsafe fn redrive_retryable_connect_pump()",
                "\n/// Deposit the one-use child certificate",
            ),
        ),
    ] {
        assert!(
            body.contains("work.quarantine.is_some()")
                && body.contains("PortConnectPumpProgress::Quarantined"),
            "the {name} resume reports a quarantined row as such"
        );
    }

    const PNP: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
    assert_eq!(
        PNP.matches(".connect_occupancy()\n                        != driver_launch::ConnectOccupancy::Vacant")
            .count(),
        4,
        "AddDevice keeps waiting on every occupied CONNECT row, quarantined or not"
    );
    assert!(!PNP.contains("unsettled_suspended_connect_pump"));

    const LANE: &str =
        include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");
    let decision = between(
        LANE,
        "unsafe fn worker_decision(",
        "\npub(super) unsafe fn worker(",
    );
    let fence = decision
        .find("connect_port_lane_quarantined(instance_index, domain)")
        .expect("a NewIrp into a quarantined CONNECT's exact port lane is refused");
    assert!(decision[fence..].contains("WorkerLaneDecision::Busy"));
    const QUEUE: &str =
        include_str!("../../../components/ntos-executive/src/hosted_work_queue_owner.rs");
    let admission = between(QUEUE, "pub(super) unsafe fn lane_admission(", "\n}\n");
    assert!(
        admission.contains("connect_port_lane_quarantined(")
            && admission.contains("QueuedCallbackLaneAdmission::Fenced"),
        "a quarantined CONNECT fences its exact port lane's work queue"
    );
}

/// Stub class IRP lanes for the production `worker_decision` and the real worker selector.
const LANE_ROWS: &str = r#"
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Raw(pub u64);
impl Raw { pub fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedDomainIdentity { pub domain_id: Raw, pub cookie: u64 }
#[derive(Clone, Copy)]
pub struct DriverInstance { pub pml4: u64, pub domain: HostedDomainIdentity }
pub static mut INSTANCES: Vec<DriverInstance> = Vec::new();
unsafe fn instance(index: usize) -> Option<DriverInstance> {
    (&*std::ptr::addr_of!(INSTANCES)).get(index).copied()
}
fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(inst.domain)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerRoute(pub u64);
pub struct Lane {
    pub instance: usize, pub domain: HostedDomainIdentity, pub pml4: u64, pub ordinal: u64,
    pub route: Option<PeerRoute>, pub phase: Phase, pub current_irp: nt_hosted_runtime::WorkerIrpClaim,
}
pub static mut LANES: Vec<Lane> = Vec::new();
unsafe fn worker(_: usize, _: u64) -> Option<()> { Some(()) }
mod runtime {
    pub unsafe fn ready_for_admission(_: super::PeerRoute) -> Result<bool, ()> { Ok(true) }
}
pub static mut QUARANTINED: Option<(usize, HostedDomainIdentity)> = None;
mod driver_launch {
    pub fn connect_port_lane_quarantined(instance: usize, domain: super::HostedDomainIdentity)
        -> bool
    {
        unsafe { *std::ptr::addr_of!(super::QUARANTINED) == Some((instance, domain)) }
    }
}
"#;

const LANE_CASES: &str = r#"
use nt_hosted_runtime::{WorkerIrpClaim, WorkerLaneDecision, WorkerLaneRequest};
fn domain(id: u64, cookie: u64) -> HostedDomainIdentity {
    HostedDomainIdentity { domain_id: Raw(id), cookie }
}
/// Port lane 1 holds IRP 0x77 on a ready worker; lane 2 is another port instance.
unsafe fn reset() {
    *std::ptr::addr_of_mut!(INSTANCES) = vec![
        DriverInstance { pml4: 0x10, domain: domain(10, 1) },
        DriverInstance { pml4: 0x11, domain: domain(11, 1) },
        DriverInstance { pml4: 0x12, domain: domain(12, 1) },
    ];
    let mut claimed = WorkerIrpClaim::idle();
    assert!(claimed.enter(0x77));
    *std::ptr::addr_of_mut!(LANES) = vec![
        Lane { instance: 1, domain: domain(11, 1), pml4: 0x11, ordinal: 1,
            route: Some(PeerRoute(1)), phase: Phase::Ready, current_irp: claimed },
        Lane { instance: 1, domain: domain(11, 1), pml4: 0x11, ordinal: 2,
            route: Some(PeerRoute(2)), phase: Phase::Ready, current_irp: WorkerIrpClaim::idle() },
        Lane { instance: 2, domain: domain(12, 1), pml4: 0x12, ordinal: 3,
            route: Some(PeerRoute(3)), phase: Phase::Ready, current_irp: WorkerIrpClaim::idle() },
    ];
    *std::ptr::addr_of_mut!(QUARANTINED) = None;
}
const REQUESTS: [WorkerLaneRequest; 3] = [
    WorkerLaneRequest::NewIrp, WorkerLaneRequest::Control(0x77), WorkerLaneRequest::ForeignControl,
];

#[test]
fn an_unfenced_port_lane_admits_every_kind_of_entry() {
    unsafe {
        reset();
        assert_eq!(worker_decision(1, WorkerLaneRequest::NewIrp), WorkerLaneDecision::Existing(2));
        assert_eq!(worker_decision(1, WorkerLaneRequest::Control(0x77)),
            WorkerLaneDecision::Existing(1));
        assert_eq!(worker_decision(1, WorkerLaneRequest::ForeignControl),
            WorkerLaneDecision::Existing(2));
    }
}

#[test]
fn a_quarantined_port_lane_refuses_every_kind_of_entry() {
    unsafe {
        reset();
        *std::ptr::addr_of_mut!(QUARANTINED) = Some((1, domain(11, 1)));
        for request in REQUESTS {
            assert_eq!(worker_decision(1, request), WorkerLaneDecision::Busy,
                "{request:?} must not put a worker onto a quarantined CONNECT's port lane");
        }
        assert_eq!(worker_decision(2, WorkerLaneRequest::NewIrp), WorkerLaneDecision::Existing(3),
            "another port instance keeps running");
    }
}

#[test]
fn only_the_exact_domain_generation_is_fenced() {
    unsafe {
        reset();
        *std::ptr::addr_of_mut!(QUARANTINED) = Some((1, domain(11, 2)));
        assert_eq!(worker_decision(1, WorkerLaneRequest::NewIrp), WorkerLaneDecision::Existing(2));
        assert_eq!(worker_decision(1, WorkerLaneRequest::ForeignControl),
            WorkerLaneDecision::Existing(2));
    }
}
"#;

#[test]
fn a_quarantined_port_lane_is_fenced_against_every_worker_entry() {
    const RUNTIME: &str =
        include_str!("../../../crates/nt-hosted-runtime/src/ordinary_irp_lane.rs");
    const LANE: &str =
        include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");
    let selector = between(
        RUNTIME,
        "this lane, whose bank holds it, so the lane admits no other IRP until the claim is released:",
        "\n/// An ordinary IRP that no lane admitted",
    );
    let phase = between(
        LANE,
        "\nenum Phase {",
        "\n#[derive(Clone, Copy, Eq, PartialEq)]",
    );
    let decision = between(
        LANE,
        "\nfn worker_domain(",
        "\npub(super) unsafe fn worker(",
    );
    run_fixture(
        "connect-port-lane",
        format!(
            "mod nt_hosted_runtime {{\n//{selector}\n}}\n{LANE_ROWS}\n\
             #[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum Phase {{{phase}\n\
             fn worker_domain({decision}\n{LANE_CASES}"
        )
        .replace("crate::driver_launch::", "driver_launch::"),
    );
}
