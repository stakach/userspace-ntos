//! A kernel job can yield for a due timer while its lane is suspended on the job's own service
//! Call (#1063). Its runner must keep it, and leave a finished source terminal to it.

const ACTIVATION: &str = include_str!(
    "../../../components/ntos-executive/src/kernel_provider_activation.rs");
const RETRY: &str = include_str!(
    "../../../components/ntos-executive/src/kernel_provider_yield_retry.rs");
const IOCTL: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let source = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    source.split_once("\n}\n").expect("function end").0
}

#[test]
fn a_yield_that_awaits_its_own_service_goes_to_the_runner_before_any_receive() {
    let yields = body(ACTIVATION, "unsafe fn receive_driver_entry_yields(");
    assert!(!yields.contains("activations.validate("),
        "RED: a scheduler yield is refused unless the lane runs, which loses the callout");
    let begin = yields.find(".begin_receive_after_yield(caller)").unwrap();
    let retain = yields.find("if awaits_service ||").expect("RED: the suspended job has no owner");
    let receive = yields.find("component_pump_continue_receive_after_scheduler_service(").unwrap();
    assert!(begin < retain && retain < receive);
}

#[test]
fn the_retry_waits_for_the_source_result_before_it_takes_the_yield() {
    let resume = body(RETRY, "pub(super) unsafe fn resume(");
    let gate = resume.find("source_work::own_source_unfinished(caller)")
        .expect("RED: a retry would block the root on an IOCTL that only the root can finish");
    assert!(gate < resume.find("take_scheduler_yield(caller)").unwrap());
    assert!(resume[gate..].contains("WAKE.publish("), "the gated retry keeps its own wake");
}

#[test]
fn a_finished_terminal_is_left_to_the_job_that_awaits_it() {
    let ready = body(IOCTL, "unsafe fn generic_nested_work_ready(");
    let held = ready.find("work.held_for_kernel_job()")
        .expect("RED: a parked parent is quarantined for a ready row it may not move");
    assert!(held < ready.find("work.kernel_job_owner").unwrap());
    let redrive = body(IOCTL, "unsafe fn redrive_one(");
    assert!(redrive.contains("work.held_for_kernel_job()"));
}

/// #1165: such a job hung a boot, and the log only said that it had been retained.
#[test]
fn a_retained_yield_that_does_not_move_is_reported_without_its_owner() {
    assert!(body(RETRY, "pub(crate) unsafe fn next_deadline(").contains("held.heartbeat.next()"),
        "the report has its own wake");
    assert!(body(RETRY, "pub(crate) unsafe fn wake_due(").contains("report_stalled(now_100ns)"));
    let report = body(RETRY, "unsafe fn report_stalled(");
    for cause in ["uncertain-restore", "running-lane", "own-source", "undriven"] {
        assert!(report.contains(cause), "{cause}");
    }
    for effect in ["recipient_mut", "take_scheduler_yield", "WAKE.publish", "resume("] {
        assert!(!report.contains(effect), "a report changes nothing: {effect}");
    }
}

/// A receive can also stop because its lane is lent to a nested provider whose parent could not
/// be restored at once. That was classified as a wall: the exit callout of a win32k thread was
/// abandoned with the GUI lock held, and the desktop never came.
#[test]
fn a_stop_that_owes_a_nested_restore_goes_to_the_retry_owner() {
    let observe = body(ACTIVATION, "unsafe fn observe_driver_entry_pump(");
    assert!(observe.contains(
        "scheduler_yielded: result.scheduler_yielded || result.nested_restore_yield.is_some(),"),
        "RED: the stop is observed as a wall");
    let yields = body(ACTIVATION, "unsafe fn receive_driver_entry_yields(");
    let owed = yields.find("driver_launch::owed_nested_restore(&result)").expect("RED: no owed step");
    let admitted = yields.find("validate_restore_owed(").expect("RED: a lent lane is refused");
    let retain = yields.find("if awaits_service || owed.is_some() {").expect("RED: not retained");
    let receive = yields.find("component_pump_continue_nested_restore_receive(")
        .expect("RED: the deferred Reply behind the restore is never sent");
    assert!(owed < admitted && admitted < retain && retain < receive);

    // The receive after the restore needs its exception slot, so that is checked before the lane
    // runs again.
    let resume = body(RETRY, "pub(super) unsafe fn resume(");
    let slot = resume.find("nested_restore_receive_ready(&retained.previous)").expect("RED: slot");
    assert!(slot < resume.find("retry_scheduler_yield_restore(retained.step)").unwrap());
}
