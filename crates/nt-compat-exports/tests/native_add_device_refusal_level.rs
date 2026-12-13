//! #758: a parked AddDevice keeps its no-entry refusal while it waits on that lane epoch,
//! and the root offers it to the current START candidates on every batch drive. An empty
//! selection hands it back to the batch instead of dropping it, so a START that becomes
//! retryable or child-ready later in the same epoch is still selected.
//!
//! nt-driver-start's RetainedRefusal tests cover the selection; this pins the native wiring.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT_MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const PNP_START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing {signature}"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("unclosed {signature}"))
        + start;
    &source[start..end]
}

#[test]
fn every_await_lane_idle_drive_offers_the_kept_refusal() {
    let drive = body(SERVICE, "unsafe fn run_one_pending_add_device_child_step(");
    for arm in drive.split("if action == AddDeviceChildAction::AwaitLaneIdle {").skip(1) {
        let arm = arm.split("let run = run_add_device_child(epoch);").next().unwrap();
        assert!(
            arm.contains("take_add_device_refusal()")
                && arm.contains("refused_prerequisite })"),
            "a waiting batch must offer its kept refusal on this drive",
        );
    }
    assert_eq!(
        drive.matches("if action == AddDeviceChildAction::AwaitLaneIdle {").count(),
        2,
        "both the driver-start and the rebalance batch wait on the lane epoch",
    );
    assert_eq!(drive.matches("retained_refusal(step, witness)").count(), 2);
}

#[test]
fn an_empty_selection_returns_the_refusal_to_its_batch() {
    let resume = body(SERVICE, "unsafe fn resume_add_device_start_prerequisite(");
    assert!(resume.contains("refusal.offer(turn, owner, exact_parked, epoch, &starts)"));
    assert!(resume.contains("if retained.is_some() { return Err(refusal); }"));
    assert!(resume.contains("RefusalOffer::Retain => return Err(refusal)"));
    assert!(
        resume.contains("crate::driver_launch::hosted_admission_epoch()"),
        "candidates are read at the current epoch, not the refusal's",
    );
    assert!(!resume.contains("AwaitLaneIdle => return false"));
    let root = ROOT_MAINTENANCE
        .split("if let Some(refusal) = refused_prerequisite {")
        .nth(1)
        .expect("root offers the refusal")
        .split("let mut awaiting_connect_child")
        .next()
        .unwrap();
    assert!(
        root.contains("Err(refusal) => retain_root_add_device_refusal("),
        "an unspent refusal goes back to its exact batch",
    );
    let retain = body(SERVICE, "unsafe fn retain_root_add_device_refusal(");
    assert!(retain.contains("pending.reservation == reservation"));
}

#[test]
fn the_batch_keeps_only_its_current_epochs_refusal() {
    let observe = body(PNP_START, "    pub(crate) fn observe_add_device_child_refused(&mut self, epoch: u64) {\n        let (wait, refusal)");
    assert!(observe.contains("*refusal.0 = None;"), "a new refusal epoch spends the old one");
    let retain = body(PNP_START, "    pub(crate) fn retain_add_device_refusal(\n        &mut self, refused: RetainedAddDeviceRefusal,\n    ) -> Result<(), RetainedAddDeviceRefusal> {\n        let (wait, refusal)");
    assert!(retain.contains("refusal.0.is_some()"));
    assert!(retain.contains(
        "wait.action(refused.epoch()) != nt_driver_start::AddDeviceChildAction::AwaitLaneIdle"
    ));
}

/// The refusal's storage is reserved before AddDevice is entered, where a refusal is still a
/// no-effect START failure; keeping a refusal later only writes into it and cannot fail.
#[test]
fn refusal_storage_is_reserved_before_add_device_is_entered() {
    let start = body(PNP_START, "unsafe fn start_one_devnode<H, C>(");
    let reserve = start
        .find("let refusal = match AddDeviceRefusalSlot::reserve() {")
        .expect("function AddDevice reserves its refusal slot");
    let enter = start
        .find("driver_launch::call_add_device_for_bus_pdo_progress(")
        .expect("function AddDevice entry");
    assert!(reserve < enter);
    let filter = body(PNP_START, "unsafe fn finish_upper_filter_driver_resolution(");
    let reserve = filter
        .find("let refusal = match AddDeviceRefusalSlot::reserve() {")
        .expect("upper-filter AddDevice reserves its refusal slot");
    let enter = filter
        .find("attach_hosted_class_upper_filters_progress(")
        .expect("upper-filter AddDevice entry");
    assert!(reserve < enter);
    let retain = body(PNP_START, "    pub(crate) fn retain_add_device_refusal(\n        &mut self, refused: RetainedAddDeviceRefusal,\n    ) -> Result<(), RetainedAddDeviceRefusal> {\n        let (wait, refusal)");
    assert!(retain.contains("*refusal.0 = Some(refused);"));
    let kept = body(SERVICE, "fn retained_refusal(");
    assert!(!kept.contains("alloc::alloc::alloc("), "keeping a refusal never allocates");
}
