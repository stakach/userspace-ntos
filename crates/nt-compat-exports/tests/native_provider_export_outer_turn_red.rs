//! #382: provider worker construction must start on an outer executor turn.
//!
//! KVM 47002317136 reached the second provider export worker while serving a nested
//! caller. The root stack write at 0x10001946db8 crossed its 1 MiB guard; the matching
//! ELF resolves the faulting call to `delay_timer_drain_due_work` during inline worker
//! startup. A larger stack would only hide this recursive scheduler path.

const LANE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_provider_export_lane.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("native start boundary");
    let end = source[start..].find(end).expect("native end boundary") + start;
    &source[start..end]
}

#[test]
fn admission_queues_exact_worker_without_running_its_startup() {
    let admission = between(LANE, "pub(super) unsafe fn prepare(",
        "pub(crate) unsafe fn drain_queued_startups(");
    assert!(LANE.contains("Queued"), "the lane needs an explicit unentered queued phase");
    assert!(admission.contains("phase: Phase::Queued"),
        "admission must own the exact provider/dependent row before any native startup effect");
    assert!(!admission.contains("construct(index, inst)"),
        "admission cannot construct a worker under the dependent's nested stack");
    assert!(!admission.contains("resume_scheduler_yield(pending)"),
        "admission cannot resume a worker startup pump under the dependent's nested stack");
}

#[test]
fn executor_drives_queued_worker_after_root_restore_before_new_ingress() {
    let outer = between(MAINTENANCE,
        "crate::ipc_message::preserving_received(|| {", "crate::driver_launch::trace_pending_start_child_root_gate();");
    let restore = outer.find("drain_root_restores();").expect("restore prior root owners");
    let drive = outer.find("hosted_provider_export_lane::drain_queued_startups(")
        .expect("outer-turn provider startup drain");
    assert!(restore < drive,
        "queued worker startup must run after previous root restores settle");
    let drain = between(LANE, "pub(crate) unsafe fn drain_queued_startups(",
        "unsafe fn finish_startup(");
    assert!(drain.contains("construct(index, inst)"),
        "only the outer-turn drain may start a new provider worker");
    assert_eq!(LANE.matches("construct(index, inst)").count(), 1,
        "a second worker construction path could still recurse under nested admission");
    assert!(drain.contains("resume_scheduler_yield(pending)"),
        "a retained startup slice must also resume from the outer turn");
}
