//! One driver with several devices: a device whose AddDevice cannot enter yet waits, and a START
//! that a redrive settles early keeps its caller's Reply (#1153).

const PREPARATION: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_add_device_continuation/preparation.rs"
);
const START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn between<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    let rest = source.split_once(from).unwrap_or_else(|| panic!("missing {from}")).1;
    &rest[..rest.find(to).unwrap_or_else(|| panic!("missing {to}"))]
}

#[test]
fn a_busy_claim_before_entry_is_not_the_drivers_answer() {
    let prepare = between(PREPARATION, "unsafe fn start_typed_add_device(", "\n}\n");
    let claims = prepare.find("hosted_add_device_rollback::reserve(").unwrap();
    let bank = prepare.find("reserve_add_device_bank(").unwrap();
    assert!(prepare[claims..].contains(".map_err(PreparationRefusal::from_claim)"));
    assert!(prepare[bank..].contains("PreparationRefusal::from_claim(status)"));
    assert!(prepare.contains("Err(PreparationRefusal::Busy) => return Err(AddDeviceNotAdmitted)"));
}

#[test]
fn a_device_that_was_not_admitted_waits_and_is_not_counted_as_attempted() {
    let waits = between(START, "let Ok(add_device) = add_device else {", "\n    match add_device {");
    let returned = waits.find("return await_admission(").expect("the device waits");
    assert!(returned < waits.find("report.attempted += 1").expect("counted once it entered"));
    let wait = between(START, "unsafe fn await_admission(", "\n}\n");
    assert!(wait.contains(
        "release_context_lease() {\n        Ok(()) => HostedPnpDevnodeProgress::ResourceAdmissionPending"
    ));
}

#[test]
fn a_published_start_carries_its_callers_reply_identity() {
    assert!(HANDLER.contains("PendingDriverStartTransfer::ExistingSlot { slot, reply: caller }"));
    let transfer = between(SERVICE, "unsafe fn pending_driver_start_transfer(", "\n}\n");
    let existing = between(
        transfer, "PendingDriverStartTransfer::ExistingSlot {", "PendingDriverStartTransfer::Loading",
    );
    // The row may already have moved, so its slot must not be read again for the identity.
    assert!(existing.contains("StartPublishedOwner::Slot { index: slot, reply }"));
    assert!(!existing.contains("in_slot"));
}
