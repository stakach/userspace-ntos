//! A parked AddDevice hung on a quarantined CONNECT stops PnP, not the root (#382 S4f).
//!
//! NT runs every PnP device action on one worker. A hung AddDevice holds that worker: no
//! other enumeration, START, rebalance or removal runs, while every other thread keeps
//! running. The root used to keep its AddDevice turn parked on such a parent, and the turn
//! gated the deferred callback-return drain (a GUI thread's NtCallbackReturn) and the
//! queued work-item drain of every driver. Now the turn is released, the parent stays
//! parked with its Reply and its devnode as it is, and only PnP progress is frozen.
//!
//! The drain gates are compiled from maintenance against a parked-turn stub; the freeze and
//! release paths are pinned in source. The freeze is owned state on the batches' owner
//! (`pnp_freeze`), recorded once and read by every drive; there is no free global.

use std::process::Command;

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PNP: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
const RAW: &str = include_str!("../../../components/ntos-executive/src/hosted_raw_pdo_start.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let tail = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    tail.split_once(end).unwrap_or_else(|| panic!("missing {end}")).0
}

/// The callback-return drain's gate and the queued work-item drain's gate, as maintenance
/// writes them.
fn drain_gates() -> (String, String) {
    let callback = between(MAINTENANCE, "    if file_entry_event.is_none() && lp.ingress.receive_boundary.is_none()\n",
        "    {\n        // A parked queued-callback turn admits the NtCallbackReturn Call itself");
    assert!(MAINTENANCE.contains(&format!("{callback}    {{\n        // A parked queued-callback turn admits the NtCallbackReturn Call itself (#382), so it\n        // no longer holds back the same return deferred earlier.\n        let _message = crate::ipc_message::SavedMessageBuffer::capture();\n        drain_deferred_user_callback_returns(")),
        "the gate guards the deferred callback-return drain");
    let work = between(MAINTENANCE, "        crate::driver_launch::trace_queued_callback_drain_gate(\n            lp.ingress.parked_turns.add_device().is_some(),\n        );\n        if ",
        " {\n            let queued_admission = {");
    assert!(MAINTENANCE.contains(&format!("if {work} {{\n            let queued_admission = {{\n                let _message = crate::ipc_message::SavedMessageBuffer::capture();\n                crate::driver_launch::drain_hosted_queued_callbacks_at_root()")),
        "the gate guards the queued work-item drain");
    (format!("file_entry_event.is_none() && lp.ingress.receive_boundary.is_none()\n{callback}"), work.to_owned())
}

#[test]
fn both_drains_run_once_the_hung_turn_is_released_whatever_pnp_does() {
    let (callback, work) = drain_gates();
    for gate in [&callback, &work] {
        assert!(!gate.contains("pnp"), "PnP state never gates a non-PnP drain: {gate}");
    }
    let fixture = format!(r#"
pub struct Snapshot {{ pub add_device_exclusive: bool }}
static mut EXCLUSIVE: bool = false;
fn parked_turn_snapshot() -> Snapshot {{ Snapshot {{ add_device_exclusive: unsafe {{ EXCLUSIVE }} }} }}
pub struct Turns {{ pub owner: Option<u32> }}
impl Turns {{ pub fn add_device(&self) -> Option<u32> {{ self.owner }} }}
pub struct Ingress {{ pub receive_boundary: Option<u32>, pub parked_turns: Turns }}
pub struct Lp {{ pub ingress: Ingress }}
mod crate_paths {{ pub mod spawn_hosts {{ pub mod shared_ingress {{ pub mod owner {{ pub mod runtime {{
    pub fn receive_child_pending() -> bool {{ false }} }} }} }} }} }}
fn callback_drain_runs(lp: &Lp, file_entry_event: Option<bool>) -> bool {{ {callback} }}
fn work_drain_runs(lp: &Lp) -> bool {{ {work} }}
fn lp(owner: Option<u32>) -> Lp {{
    Lp {{ ingress: Ingress {{ receive_boundary: None, parked_turns: Turns {{ owner }} }} }}
}}
#[test]
fn a_parked_turn_holds_both_drains() {{
    unsafe {{ EXCLUSIVE = true; }}
    assert!(!callback_drain_runs(&lp(Some(5)), None), "GUI callback return held by the turn");
    assert!(!work_drain_runs(&lp(Some(5))), "driver work item held by the turn");
}}
#[test]
fn a_released_turn_frees_both_drains_while_pnp_stays_frozen() {{
    // hang_parked_root_add_device: the batch records the hang and PnP freezes; then
    // release_root_add_device_turn clears the turn and its exclusive fence.
    unsafe {{ EXCLUSIVE = false; }}
    assert!(callback_drain_runs(&lp(None), None), "the GUI callback return completes");
    assert!(work_drain_runs(&lp(None)), "another driver's work item completes");
    assert!(!callback_drain_runs(&lp(None), Some(true)), "exact File receive keeps its own settlement turn");
}}
"#).replace("crate::spawn_hosts", "crate_paths::spawn_hosts");
    let directory = std::env::temp_dir().join(format!(
        "nt-add-device-connect-hang-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "drain gate fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "drain gates:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

/// The hung parent's turn action releases the turn after recording the hang; it never fails
/// the devnode and never takes the parent out of its batch.
#[test]
fn a_hung_parent_is_recorded_then_its_turn_released() {
    let branch = between(MAINTENANCE,
        "&& turn_action == nt_driver_start::ParkedAddDeviceTurnAction::ReleaseHung\n        {",
        "\n        if ran_child && !awaiting_connect_child { continue }");
    assert!(branch.contains("hang_parked_root_add_device("));
    assert!(branch.contains("Ok(true) => {\n                    lp.ingress.root_start_prerequisite = None;\n                    break;"));
    assert!(branch.contains("lp.exit.record(b\"add-device-hang-unrecorded\")"));
    let hang = between(SERVICE, "unsafe fn hang_parked_root_add_device(", "\n}\n");
    assert!(hang.contains("hang_add_device_on_quarantined_connect()"));
    assert!(hang.ends_with("release_root_add_device_turn(current, owner).map(|()| true)"),
        "the turn is released only after the hang is recorded");
    for absent in ["fail_uncertain", "pnp_store_runtime_status", "CM_PROB", "UNCERTAIN_ADD_DEVICE"] {
        assert!(!hang.contains(absent), "a hung AddDevice does not fail its devnode: {absent}");
    }
    assert!(hang.contains("[pnp-add-device-awaits-connect] devnode="));
    assert!(hang.contains("    if handler.pnp_freeze.is_some() {\n        return Ok(false);\n    }"),
        "the worker is held once: a second hang is not recorded over the first");
    let recorded = between(hang, "let Some((service, devnode, connect)) = hung else { return Ok(false) };",
        "release_root_add_device_turn(");
    assert!(recorded.starts_with("\n    let freeze = handler.pnp_freeze\n        .insert(hosted_pnp_start::HungAddDevice { devnode, row: connect.row });"),
        "the owner records the hang before its receipt");
    assert!(recorded.contains("print_str(freeze.devnode.as_bytes());"),
        "the receipt names the devnode from the owner");
    assert!(recorded.contains("print_u64(freeze.row as u64);"));
    let record = between(PNP, "pub(crate) fn hang_add_device_on_quarantined_connect(\n        &mut self,\n    ) -> Option<(&str, driver_launch::QuarantinedConnect)> {\n        if self.fenced_add_device",
        "\n    }\n");
    assert!(!record.contains(".take()"), "the hung parent stays in its batch with its Reply");
    assert!(record.contains("self.connect_hung = Some(connect);\n        Some((&self.spec.devnodes[devnode_index].instance_id, connect))"),
        "the batch records its own hang and hands the devnode to the owner");
}

/// Every PnP batch drive stops first while frozen, and the root admits no AddDevice.
#[test]
fn a_frozen_pnp_queue_runs_no_device_action() {
    for (name, start, frozen) in [
        ("start", "flat_root_add_device_permit: bool) -> OwnedHostedPnpStartProgress {",
            "OwnedHostedPnpStartProgress::AwaitingCompletion"),
        ("rebalance", "flat_root_add_device_permit: bool) -> OwnedHostedPnpRebalanceProgress {",
            "OwnedHostedPnpRebalanceProgress::AwaitingCompletion"),
        ("removal", "unsafe fn drive_inner(&mut self, actions: PnpDeviceActions, pump_before_observe: bool)\n        -> OwnedHostedPnpRemovalProgress {",
            "OwnedHostedPnpRemovalProgress::AwaitingCompletion"),
    ] {
        let body = between(PNP, start, "loop {");
        assert!(body.contains(&format!("if actions.held() {{\n            return {frozen};")),
            "{name} drive checks the freeze before any effect");
    }
    let raw = between(RAW, "pub(crate) unsafe fn drive(\n        &mut self,\n        actions: crate::hosted_pnp_start::PnpDeviceActions,\n    ) -> RawPdoStartProgress<R> {",
        "let Some(stage) = self.stage.take()");
    assert!(raw.contains("if actions.held() && self.stage.is_some() {"));
    assert!(raw.contains("return RawPdoStartProgress::Awaiting;"));
    let phase = between(MAINTENANCE, "if nt_handler.pnp_freeze.is_some() {",
        "run_one_pending_add_device_child_step(nt_handler as *mut _)");
    assert!(phase.starts_with("\n            break 'queued_callback_settlement;\n        }"),
        "no AddDevice child step or new AddDevice while frozen");
}

/// One authority: the batches' owner holds the hang, it moves with the bootstrap batches into
/// the handler, the only write is where the hang is recorded, and a drive's view of it can be
/// made only from that owned state.
#[test]
fn the_pnp_freeze_is_owned_by_the_batches_owner() {
    assert!(!PNP.contains("static PNP_") && !PNP.contains("AtomicBool"),
        "no free global freezes PnP");
    assert!(PNP.contains("pub(crate) struct HungAddDevice {\n    pub(crate) devnode: alloc::string::String,\n    pub(crate) row: usize,\n}"));
    assert!(PNP.contains("pub(crate) struct PnpDeviceActions {\n    held: bool,\n}"),
        "the drive view has a private field");
    assert!(PNP.contains("pub(crate) fn of(pnp_freeze: &Option<HungAddDevice>) -> Self {\n        Self { held: pnp_freeze.is_some() }"),
        "and is made only from the owner's state");
    let handler = between(MAIN, "\nstruct ExecNtHandler {", "\n}\n");
    assert!(handler.contains("    pending_pnp_operations: nt_driver_start::PendingOperationTable<PendingPnpOperation>,\n"));
    assert!(handler.contains("    pnp_freeze: Option<HungAddDevice>,\n"));
    assert!(between(MAIN, "struct DriverStartBootstrap {", "\n}\n").contains("    pnp_freeze: Option<HungAddDevice>,"));
    assert!(HANDLER.contains("write_field!(pnp_freeze, driver_starts.pnp_freeze);"),
        "the bootstrap batches' freeze moves with them into the handler");
    for (name, source) in [("maintenance", MAINTENANCE), ("service", SERVICE), ("pnp", PNP),
        ("raw", RAW), ("main", MAIN), ("handler", HANDLER)]
    {
        assert!(!source.contains("pnp_freeze = "), "{name} assigns the freeze outside the record");
        let writes = source.matches(".pnp_freeze\n        .insert(").count();
        assert_eq!(writes, usize::from(name == "service"), "{name} writes the freeze");
    }
}
