//! CSRSS startup timing observes copied exact owners; it never grants a wake.

const ALPC: &str = include_str!("../../../components/ntos-executive/src/native_alpc_send_receive_work.rs");
const OBJECT: &str = include_str!("../../../components/ntos-executive/src/object_wait_reply.rs");
const DELAY: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const ROUTE: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_timer_route.rs");
const INGRESS: &str = include_str!("../../../components/ntos-executive/src/ingress_observation.rs");

#[test]
fn startup_waits_sample_captured_generations_without_new_wake_authority() {
    let alpc_begin = ALPC.split("pub(crate) unsafe fn begin(").nth(1).unwrap()
        .split("enum RingStep").next().unwrap();
    assert!(alpc_begin.contains("hosted_process_generation(pi)"));
    assert!(alpc_begin.contains("HostedProcessRole::Win32Subsystem"));
    assert!(alpc_begin.contains("StartupWaitObservation::new("));
    assert!(ALPC.contains("mark_selected(") && ALPC.contains("mark_replied("));
    assert!(ALPC.contains("CSRSS_WAIT_FINAL_LOGS.fetch_add(1")
        && INGRESS.contains("CSRSS_ALPC_SAMPLES.fetch_add(1"));

    let object_finish = OBJECT.split("unsafe fn finish(").nth(1).unwrap()
        .split("unsafe fn drive(").next().unwrap();
    assert!(object_finish.contains("validate_provider_logical_caller(record.caller)"));
    assert!(object_finish.contains("record.caller.process().generation"));
    assert!(object_finish.contains("record.caller.thread().generation()"));
    assert!(object_finish.contains("CSRSS_OBJECT_WAIT_SAMPLES.fetch_add(1"));

    let activation = DELAY.split("fn delay_wait_activation(").nth(1).unwrap()
        .split("unsafe fn delay_park(").next().unwrap();
    assert!(activation.contains("capture_thread_process_identity(pi, thread_id)")
        && activation.contains("handler.pm.thread_lifetime(")
        && activation.contains("lifetime.generation()")
        && activation.contains("WaitActivation"),
        "delay ownership needs captured process and thread generations");
    let delay_park = DELAY.split("unsafe fn delay_park(").nth(1).unwrap()
        .split("enum DelayParkTail").next().unwrap();
    for required in ["hosted_thread_pi_for_badge", "hosted_thread_tid_for_badge",
        "delay_wait_activation(handler, caller.pi, caller.tid)",
        "HostedProcessRole::Win32Subsystem"] {
        assert!(delay_park.contains(required), "delay park lacks exact {required}");
    }
    // The diagnostic travels with the CALLS timer row from its park.
    assert!(delay_park.find("let diagnostic =").unwrap()
        < delay_park.find("park_timer_call(caller.binding(), placement, reply, activation, deadline, diagnostic)").unwrap());
    // The timer route samples the settled CALLS row; it reports, never decides.
    assert!(ROUTE.contains("crate::trace_subsystem_delay_settlement(waiter, id.admission_sequence(), now.monotonic_100ns)"));
    let settle = ROUTE.split("let waiter = match unsafe { finish_deferred_timer(id, settlement) }")
        .nth(1).unwrap();
    assert!(settle.find("crate::thread_wait_state_clear_badge_ready").unwrap()
        < settle.find("crate::trace_subsystem_delay_settlement").unwrap(),
        "the sample follows the finished settlement");
    assert!(DELAY.contains("SAMPLES.fetch_add(1")
        && DELAY.contains("let Some(observation) = waiter.observation"));
}
