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
    assert!(resume.contains("RefusalOffer::Retain(refusal) => return Err(refusal)"));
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
    assert!(observe.contains("*refusal = None;"), "a new refusal epoch spends the old one");
    let retain = body(PNP_START, "    pub(crate) fn retain_add_device_refusal(\n        &mut self, refused: RetainedAddDeviceRefusal,\n    ) -> Result<(), RetainedAddDeviceRefusal> {\n        let (wait, refusal)");
    assert!(retain.contains("refusal.is_some()"));
    assert!(retain.contains(
        "wait.action(refused.epoch()) != nt_driver_start::AddDeviceChildAction::AwaitLaneIdle"
    ));
}
