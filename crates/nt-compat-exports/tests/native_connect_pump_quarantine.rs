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
    let occupancy = PortConnectPhase::PumpBlocked.occupancy();
    assert_eq!(occupancy, Occupancy::Quarantined);
    assert!(occupancy.occupies_lane(), "a quarantined parent is never a nested child");
    assert!(occupancy.owns_root());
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
