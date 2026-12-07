//! NtDelayExecution has one owner: its CALLS timer row. No root Reply delay waiter is
//! inserted, woken or cancelled by the executive, and termination still cancels the CALLS
//! timer before suspending the thread.

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const CENSUS: &str = include_str!("../../../components/ntos-executive/src/delay_route_census.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source.split(start).nth(1).unwrap_or_else(|| panic!("missing {start}"))
        .split(end).next().unwrap()
}

#[test]
fn no_root_reply_delay_insert_due_or_cancel_path_remains() {
    for (name, source) in [("main.rs", MAIN), ("service_sec_image.rs", SERVICE)] {
        for removed in [
            "WaitOwner::RootReply",
            "fn delay_wake_due(",
            "delay_wake_due(handler",
            "fn delay_cancel_thread(",
            "delay_cancel_thread(delay_queue",
            "begin_root_due(",
            "checked_root_reply_due(",
            "checked_root_reply_cancel(",
            "oldest_root_thread_exact(",
        ] {
            assert!(!source.contains(removed), "{name} still has the root delay path: {removed}");
        }
    }
}

#[test]
fn no_root_delay_queue_is_threaded_through_the_executive() {
    for (name, source) in [("main.rs", MAIN), ("service_sec_image.rs", SERVICE)] {
        for removed in ["ServiceDelayQueue", "SERVICE_DELAY_DRAIN_QUEUE", "SERVICE_DELAY_QUEUE_WORK"] {
            assert!(!source.contains(removed), "{name} still threads the root delay queue: {removed}");
        }
    }
}

#[test]
fn nested_wake_census_is_gone() {
    assert!(!CENSUS.contains("NestedScope") && !CENSUS.contains("observe_woken"));
    assert!(!SERVICE.contains("delay_route_census::NestedScope"));
}

#[test]
fn termination_still_cancels_calls_timers_before_suspending() {
    let thread = between(MAIN, "unsafe fn terminate_hosted_thread_mechanism(",
        "unsafe fn terminate_hosted_process_mechanisms(");
    let process = between(MAIN, "unsafe fn terminate_hosted_process_mechanisms(",
        "unsafe fn teardown_job_terminated_processes(");
    for body in [thread, process] {
        let cancel = body.find("cancel_parked_timer_for_thread(tcb).is_err()")
            .expect("CALLS timer cancel");
        assert!(cancel < body.find("tcb_suspend_r(tcb)").unwrap());
        assert!(body.contains("has_deferred_timer_thread(tid)"));
    }
    assert!(process.contains("has_deferred_timer_process("));
}
