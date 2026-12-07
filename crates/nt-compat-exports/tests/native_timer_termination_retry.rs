//! Termination never suspends a thread under an unsettled CALLS timer row, and the row's
//! owner drives the refused termination again once the row settles or activates.

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const ROUTE: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_timer_route.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source.split(start).nth(1).unwrap_or_else(|| panic!("missing {start}"))
        .split(end).next().unwrap()
}

#[test]
fn thread_termination_cancels_a_parked_timer_before_suspending() {
    let thread = between(MAIN, "unsafe fn terminate_hosted_thread_mechanism(",
        "unsafe fn terminate_hosted_process_mechanisms(");
    let cancel = thread.find("cancel_parked_timer_for_thread(tcb).is_err()").expect("timer cancel");
    let suspend = thread.find("tcb_suspend_r(tcb)").unwrap();
    assert!(cancel < suspend, "a parked timer is cancelled before the TCB is suspended");
    assert_eq!(thread.matches("has_deferred_processor_thread(tid)").count(),
        thread.matches("has_deferred_timer_thread(tid)").count(),
        "every processor gate has its timer twin");
    let process = between(MAIN, "unsafe fn terminate_hosted_process_mechanisms(",
        "unsafe fn teardown_job_terminated_processes(");
    let cancel = process.find("cancel_parked_timer_for_thread(tcb).is_err()").expect("timer cancel");
    let suspend = process.find("tcb_suspend_r(tcb)").unwrap();
    assert!(cancel < suspend);
    assert_eq!(process.matches("has_deferred_processor_thread(tid)").count(),
        process.matches("has_deferred_timer_thread(tid)").count());
    assert_eq!(process.matches("has_deferred_processor_process(").count(),
        process.matches("has_deferred_timer_process(").count());
}

#[test]
fn a_settled_or_activated_row_retries_the_refused_termination() {
    let settle = between(ROUTE, "let waiter = match unsafe { finish_deferred_timer(id, settlement) }",
        "self.timer_call = None;");
    assert!(settle.contains("self.timer_settled = Some(caller);"));
    let block = between(MAINTENANCE, "// Top level only: at most one due CALLS timer",
        "// A selected child is serviced");
    let activated = block.find("reconcile_committed_timer_park()").unwrap();
    let settled = block.find("owner.timer_settled.take()").unwrap();
    let retries: Vec<_> = block.match_indices("reconcile_timer_caller_termination(").collect();
    assert_eq!(retries.len(), 2);
    assert!(activated < retries[0].0 && settled < retries[1].0);
    let helper = between(MAIN, "pub(crate) unsafe fn reconcile_timer_caller_termination(",
        "unsafe fn terminate_hosted_thread_mechanism(");
    assert!(helper.contains("runtime.binding() == caller"),
        "the retry names the exact settled caller");
    assert!(helper.contains("hosted_termination::reconcile(handler, queue, logical)"),
        "only the retained termination owner decides; a live caller is untouched");
}

#[test]
fn an_unsettled_row_is_revisited_without_new_ingress() {
    // Every ordinary root Receive arms the queued-work poll, so maintenance revisits a
    // Due or Claimed row even when no Call or notification arrives for it.
    let prepare = between(SERVICE, "unsafe fn prepare_service_receive(",
        "unsafe fn redrive_nested_hosted_input_work(");
    assert!(prepare.contains("return delay_timer_arm_queued_work_receive_poll(queue, handler)"));
    let block = between(MAINTENANCE, "// Top level only: at most one due CALLS timer",
        "// A selected child is serviced");
    assert!(block.find("reconcile_active_timer_call(").unwrap()
        < block.find("next_parked_timer_due_after(").unwrap());
}
