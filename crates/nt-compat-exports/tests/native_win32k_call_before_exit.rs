//! A thread ends after its win32k call, not during it (#1569).

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const RUNDOWN: &str =
    include_str!("../../../components/ntos-executive/src/component_call_rundown.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");
const GUI: &str =
    include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let tail = source.split(start).nth(1).unwrap_or_else(|| panic!("missing {start}"));
    tail.split(end).next().unwrap()
}

fn at(source: &str, text: &str) -> usize {
    source.find(text).unwrap_or_else(|| panic!("missing {text}"))
}

#[test]
fn neither_termination_stops_a_thread_during_its_call() {
    let thread = between(MAIN, "unsafe fn terminate_hosted_thread_mechanism(",
        "unsafe fn terminate_hosted_process_mechanisms(");
    let hold = at(thread, "component_call_rundown::hold(handler, tid)");
    for effect in ["cancel_parked_processor_for_thread(tcb)", "keyed_wait_pre_terminate_side(",
        "tcb_suspend_r(tcb)", "cancel_hosted_caller(tcb)", "release_hosted_thread_win32_context("]
    {
        assert!(hold < at(thread, effect), "{effect} comes before the call is asked about");
    }
    let process = between(MAIN, "unsafe fn terminate_hosted_process_mechanisms(",
        "unsafe fn teardown_job_terminated_processes(");
    let hold = at(process, "component_call_rundown::hold(handler, tid)");
    assert!(hold < at(process, "tcb_suspend_r(tcb)"));
    assert!(at(process, "if held {\n        return 0;") < at(process, "request_thread(handler, tid)"),
        "its other threads are stopped, and nothing is cancelled under the call");
}

#[test]
fn every_owner_of_an_ending_call_is_asked() {
    let running = between(RUNDOWN, "unsafe fn has_running_call(", "\n}\n");
    for owner in ["nested_restore_owner::has_client_call(tid)",
        "ordinary_gui_copyout_owner::has_client_call(tid)",
        "component_client_call_ends_by_itself(tid)"]
    {
        at(running, owner);
    }
    let nested = between(NESTED, "fn has_client_call(", "\n}\n");
    at(nested, "NestedRestorePhase::Quarantined");
    at(between(GUI, "fn has_client_call(", "\n}\n"), "!row.reply_gate.quarantined()");
}

#[test]
fn the_thread_ends_before_its_next_call_is_received() {
    let prepare = between(SERVICE, "unsafe fn prepare_service_receive(",
        "unsafe fn redrive_nested_hosted_input_work(");
    let delivered = at(prepare, "component_resume::prepare_receive(handler)");
    let ended = at(prepare, "component_call_rundown::redrive_before_receive(handler)");
    assert!(delivered < ended && ended < at(prepare, "arm_root_receive("));
    let redrive = between(RUNDOWN, "pub(crate) unsafe fn redrive_before_receive(", "\n}\n");
    assert!(at(redrive, ".remove(index)") < at(redrive, "hosted_termination::reconcile("),
        "a termination that holds the thread again records it again");
}
