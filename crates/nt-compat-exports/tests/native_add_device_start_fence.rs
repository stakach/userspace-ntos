//! #658: pin where the native root consults the parked AddDevice turn's START fence.
//!
//! KVM run 47825354837 hung before the desktop. Disk's AddDevice turn was parked when a Call
//! it admitted ran the syscall-tail pump (`pump_hosted_io_and_redrive_driver_starts`). That
//! pump's unselected redrive dispatched StartDevice for storahci, E1000 and bochsmp. Their
//! START children were fenced behind the turn, and its parent restore was refused on every
//! later pass. The policy itself is covered by `nt-driver-start` and by the parked-turn owner
//! fixture (`native_parked_turn_owner`). These cases pin the native wiring: each batch drive
//! enters its standing, every unentered START is admitted only through the owner's decision
//! before any effect, and the turn's release redrives what it deferred.

const START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const ADD_DEVICE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_add_device_continuation.rs");

/// The body of the item whose declaration starts with `declaration`, by brace matching.
fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let starts = source.match_indices(declaration).map(|(at, _)| at).collect::<Vec<_>>();
    assert_eq!(starts.len(), 1, "one `{declaration}`");
    let open = starts[0] + source[starts[0]..].find('{').expect("item body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[open..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated `{declaration}`");
}

fn at(text: &str, needle: &str) -> usize {
    text.find(needle).unwrap_or_else(|| panic!("missing `{needle}`"))
}

const START_DRIVE: &str = "unsafe fn drive_inner(&mut self, actions: PnpDeviceActions, \
    pump_before_observe: bool,\n        flat_root_add_device_permit: bool) -> OwnedHostedPnpStartProgress";

#[test]
fn every_start_batch_drive_enters_its_standing_toward_the_turn() {
    let drive = body(START, START_DRIVE);
    let standing = at(drive,
        "crate::service_sec_image::StartAdmissionDrive::enter(&root, flat_root_add_device_permit)");
    assert!(standing < at(drive, "let mut flat_root_add_device_permit"),
        "the standing is the drive's own permit, taken before the drive consumes it");
    // Only the flat-root AddDevice phase drives with the permit; the pump never does.
    assert!(START.contains("pub(crate) unsafe fn drive_after_completion_pump(&mut self, \
        actions: PnpDeviceActions)\n        -> OwnedHostedPnpStartProgress {\n        \
        self.drive_inner(actions, false, false)"));
    let redrive_all = body(SERVICE, "unsafe fn pending_driver_start_redrive_all(");
    assert!(redrive_all.contains("pending_driver_start_redrive_selected(nt_handler, None, false)"));
    let pump = body(SERVICE, "unsafe fn pump_hosted_io_and_redrive_driver_starts(");
    assert!(pump.contains("pending_driver_start_redrive_all(nt_handler)"));
}

#[test]
fn an_unentered_start_is_admitted_by_the_turn_owner_before_any_effect() {
    let decision = body(START, "fn start_waits_for_add_device_turn() -> bool");
    assert!(decision.contains("crate::service_sec_image::start_device_admission(&root)"));
    assert!(decision.contains("== nt_driver_start::StartDeviceAdmission::AfterAddDeviceTurn"));

    let fresh = body(START, "unsafe fn start_filtered_devnode(");
    let fence = at(fresh, "if start_waits_for_add_device_turn() {");
    assert!(fence < at(fresh, "return HostedPnpDevnodeProgress::GrantAdmissionPending"),
        "a deferred START keeps its plan and requirements in the grant admission row");
    assert!(fence < at(fresh, "validate_hosted_accepted_unidentified_bus_no_resources"));
    assert!(fence < at(fresh, "resource_plan.grant_admission()"));
    assert!(fence < at(fresh, "grant_prepared_hosted_devnode_resources("));

    // The retried grant decides before the boot controller's irreversible handoff.
    let drive = body(START, START_DRIVE);
    let retry = at(drive, "if let Some(pending) = self.pending_grant_admission.take() {");
    let retried = &drive[retry..];
    assert!(at(retried, "if start_waits_for_add_device_turn()")
        < at(retried, "begin_native_start_after_preload(receipt, lease)"));
    assert!(at(retried, "if start_waits_for_add_device_turn()")
        < at(retried, "start_filtered_devnode("));
}

#[test]
fn the_turn_release_redrives_the_deferred_start_before_an_idle_receive() {
    let wake = at(MAINTENANCE, "if take_deferred_start_wake(&lp.ingress.parked_turns) {");
    let after = &MAINTENANCE[wake..];
    assert!(at(after, "pump_hosted_io_and_redrive_driver_starts(") < at(after, "}"),
        "the wake redrives the pending batches");
    let consumed_receive = at(MAINTENANCE,
        "if root_event_consumed {\n        // The parked ACK-only timer");
    assert!(wake < consumed_receive,
        "a turn ended by a consumed event receives next; the deferred START must run first");
    let selected_child = at(MAINTENANCE,
        "if crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {\n        \
        if root_event_consumed");
    assert!(selected_child < wake, "a selected Receive child is imported before any redrive");
}

#[test]
fn a_refused_parent_restore_names_its_owner_on_every_change() {
    let receipt = body(ADD_DEVICE, "fn note_add_device_retry_refusal(");
    assert!(receipt.contains("[add-device-retry-refusal] owner="));
    assert!(!receipt.contains(">= "), "the receipt is printed on change, with no cap");
    let refusal = at(ADD_DEVICE, "AddDevicePumpProgress::RetainedRefusal(pump) => {");
    assert!(at(&ADD_DEVICE[refusal..], "pump.retry_refusal_owner().label()")
        < at(&ADD_DEVICE[refusal..], "refuse_restore_no_effects(key)"));
    assert!(ADD_DEVICE.contains("note_add_device_retry_refusal(b\"restore-phase\")"));
}
