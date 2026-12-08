//! Boot 44594159275 exited `ingress-retained site=522`: the AddDevice CONNECT resume gate
//! (stages 40/8, 42/1, 20/259, 41/4) returned RetainedRefusal while primary lane 37 still ran
//! behind a scheduler-yielded child receive, and the root took its idle receive. The rule is
//! structural: the root's idle receive is never reached while any lane runs. Every executor
//! receive passes the running-lane gate, which drives the retained owners first.

const EXECUTOR: &[(&str, &str)] = &[
    ("admission.rs", include_str!("../../../components/ntos-executive/src/executor/admission.rs")),
    ("body.rs", include_str!("../../../components/ntos-executive/src/executor/body.rs")),
    ("exceptions.rs", include_str!("../../../components/ntos-executive/src/executor/exceptions.rs")),
    ("flow.rs", include_str!("../../../components/ntos-executive/src/executor/flow.rs")),
    ("local.rs", include_str!("../../../components/ntos-executive/src/executor/local.rs")),
    ("loop_state.rs", include_str!("../../../components/ntos-executive/src/executor/loop_state.rs")),
    ("maintenance.rs", include_str!("../../../components/ntos-executive/src/executor/maintenance.rs")),
    ("mod.rs", include_str!("../../../components/ntos-executive/src/executor/mod.rs")),
    ("native_call.rs", include_str!("../../../components/ntos-executive/src/executor/native_call.rs")),
    ("receive.rs", include_str!("../../../components/ntos-executive/src/executor/receive.rs")),
    ("syscall.rs", include_str!("../../../components/ntos-executive/src/executor/syscall.rs")),
    ("syscall_nt.rs", include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs")),
    ("syscall_tail.rs", include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs")),
    ("syscall_win32k.rs", include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs")),
    ("vm_fault.rs", include_str!("../../../components/ntos-executive/src/executor/vm_fault.rs")),
];

fn function_body<'a>(source: &'a str, signature: &str) -> &'a str {
    source.split_once(signature).expect(signature).1
        .split("\n}\n").next().expect("function end")
}

fn shared_prepare_gates_before_receive(source: &str) {
    let prepare = function_body(source, "unsafe fn prepare_receive(");
    let gate = prepare.find("drive_running_lane(ingress, nt_handler, exit)?;")
        .expect("running-lane gate in shared receive preparation");
    let receive_preparation = prepare.find("prepare_").expect("receive preparation");
    assert!(gate < receive_preparation,
        "running-lane gate must precede receive preparation");
}

/// Every direct native ingress receive in the executor is preceded by the running-lane gate,
/// either locally or through the shared reply preparation function.
#[test]
fn every_executor_ingress_receive_passes_the_running_lane_gate() {
    let mut sites = 0;
    for (file, text) in EXECUTOR {
        for (at, _) in text.match_indices("crate::executive_ingress::") {
            let call = &text[at..];
            if !(call.starts_with("crate::executive_ingress::receive(")
                || call.starts_with("crate::executive_ingress::receive_waiting(")
                || call.starts_with("crate::executive_ingress::reply_receive(")
                || call.starts_with("crate::executive_ingress::reply_receive_waiting(")
                || call.starts_with("crate::executive_ingress::reply_receive_observed("))
            {
                continue;
            }
            sites += 1;
            let function_start = text[..at].rfind("fn ").expect("enclosing function");
            let prefix = &text[function_start..at];
            assert!(prefix.contains("drive_running_lane(")
                || prefix.contains("prepare_receive(ingress, nt_handler, exit, "),
                "{file}: ingress receive at byte {at} bypasses the running-lane gate");
        }
    }
    assert_eq!(sites, 5, "enumerated executor ingress receive sites changed; review the gate");
    let receive = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
    shared_prepare_gates_before_receive(receive);
}

#[test]
fn the_gate_drives_owners_and_never_waits_on_a_running_lane() {
    let receive = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
    for entry in ["pub(super) unsafe fn receive(", "pub(super) unsafe fn reply_receive(",
        "pub(super) unsafe fn reply_receive_observed("] {
        let body = function_body(receive, entry);
        assert!(body.contains("prepare_receive(ingress, nt_handler, exit, "),
            "{entry}: every receive must share the running-lane preparation");
    }
    shared_prepare_gates_before_receive(receive);
    let entry = function_body(receive, "pub(super) unsafe fn drive_running_lane(");
    assert!(entry.contains("=> {\n            b\"idle-receive-running-lane\"\n        }")
        && entry.contains("ControlFlow::Break(reason) => reason,")
        && entry.contains("exit.record(reason);"),
        "an undriven lane, or a stop a gate pass proved, ends the root with its own reason");
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let gate = service.split("unsafe fn running_lane_gate(").nth(1).unwrap()
        .split("\nfn trace_running_lane_gate(").next().unwrap();
    assert!(gate.contains("drive_running_lane_before_idle_receive("));
    assert!(gate.contains("runtime::outer_boundary_ready()"));
    assert!(gate.contains("runtime::lane_receives"));
    assert!(gate.contains("redrive_flat_root_add_device_selected(handler, owner)"));
    let runtime = include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
    assert!(runtime.contains("if execution != IngressExecutionOwner::Idle {\n                    LANE_RECEIVES.fetch_add"));
}

/// Boot 46319175701 deposited BasicDisplay's START child, but its retained parent had not
/// returned. The root yielded with provider lane 15 still running and the idle-receive gate
/// drove callbacks and CONNECT only, then exited `idle-receive-running-lane`. A retained START
/// parent owns that lane's next receive, even when its first redrive completes no ticket.
#[test]
fn running_lane_gate_drives_retained_start_parent_before_idle_receive() {
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let gate = service.split("unsafe fn running_lane_gate(").nth(1).unwrap()
        .split("\nfn trace_running_lane_gate(").next().unwrap();
    let owner_pass = gate.split("|running| {").nth(1).expect("running-lane owner pass")
        .split("\n        },").next().expect("bounded owner pass");
    assert!(owner_pass.contains("crate::driver_launch::drive_kept_pumps()"),
        "the running-lane gate must give a retained START parent its own receive before idle receive");
    assert!(gate.contains("RunningLaneGate::Undriven"),
        "a parent that cannot advance its physical receive must still be reported as undriven");
}

/// KVM 47306290642 had no AddDevice turn, yet lane 39 still ran behind retained
/// START ticket 18. An unrelated CONNECT may refuse before the generic kept-pump
/// pass, so the root must account for an exact running START owner on that
/// early-return path before reporting the lane undriven.
#[test]
fn unsettled_connect_does_not_hide_an_exact_running_start_without_add_device() {
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let gate = service.split("unsafe fn running_lane_gate(").nth(1).unwrap()
        .split("\nfn trace_running_lane_gate(").next().unwrap();
    let owner_pass = gate.split("|running| {").nth(1).unwrap()
        .split("\n        },").next().unwrap();
    let connect_refusal = owner_pass.split("let (connect, deferred_running) = settle_suspended_connect_pumps_with_defer();")
        .nth(1).expect("typed CONNECT settlement gate")
        .split("// A retained START parent").next().unwrap();
    assert!(connect_refusal.contains("running_start_parent_candidates(")
        && connect_refusal.contains("run_one_exact_running_start_parent_step(")
        && connect_refusal.contains("select_running_start_after_cross_lane_defer(")
        && connect_refusal.contains("runtime::hold_snapshot().running.filter(")
        && connect_refusal.contains("current.dispatch == running.dispatch")
        && connect_refusal.contains("deferred_running.is_some_and(|owner| owner.matches_current(current))")
        && connect_refusal.contains("matches!(&connect, ConnectPumpSettlement::Retained)"),
        "RED: unrelated CONNECT refusal must not hide the exact physical START owner before idle receive");
}

#[test]
fn running_start_candidate_requires_exact_physical_identity_not_just_route() {
    let backend = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");
    let candidates = backend.split("pub(super) unsafe fn running_start_parent_candidates(")
        .nth(1).expect("exact running START candidate selector")
        .split("\n}").next().unwrap();
    assert!(candidates.contains("running_start_physical_matches(row, running, reply)"),
        "a route-matched ticket cannot become a runnable candidate without a physical match");
    let physical = backend.split("fn running_start_physical_matches(").nth(1)
        .expect("exact retained START physical match")
        .split("\n}").next().unwrap();
    for guard in ["physical.dispatch == dispatch", "physical.reply_cap == reply",
                  "physical.tcb == source.tcb", "physical.pml4 == source.pml4"] {
        assert!(physical.contains(guard),
            "route match cannot substitute for exact physical START authority: {guard}");
    }
}

#[test]
fn cross_lane_defer_witness_cannot_survive_a_new_attempt_or_foreign_dispatch() {
    let scheduler = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
    let deferred = scheduler.split("impl DeferredRunningLane {").nth(1)
        .expect("typed cross-lane witness").split("unsafe fn other_running_lane(").next().unwrap();
    for guard in ["running.route == Some(self.route)", "running.dispatch == Some(self.dispatch)",
                  "running.quarantined == Some(false)"] {
        assert!(deferred.contains(guard), "stale or quarantined running owner must refuse: {guard}");
    }
    let retry = scheduler.split("unsafe fn resume_pending_child_work(").nth(1)
        .expect("retained CONNECT receive retry").split("fn trace_").next().unwrap();
    assert!(retry.contains("pending.deferred_running = None;"),
        "a later retry must not inherit an earlier cross-lane defer witness");
    let port = include_str!("../../../components/ntos-executive/src/hosted_input_connect_dispatch.rs");
    let access = port.split("pub(super) fn deferred_running_lane(&self)").nth(1)
        .expect("exact retained CONNECT phase readback").split("pub(super) fn ").next().unwrap();
    assert!(access.contains("PortConnectPhase::PumpRestoreRetry(irp, key)")
        && access.contains("suspended_pump_deferred_running_lane(irp, key)"),
        "a stale CONNECT phase or File owner key cannot grant the running witness");
}

/// KVM 46697330017 had a parked Disk AddDevice turn and a different retained START
/// ticket on the exact running lane. The ordinary kept-pump pass is fenced under
/// AddDevice, so the gate needs an exact START owner pass before deciding to exit.
#[test]
fn parked_add_device_gate_drives_only_the_exact_running_start_owner() {
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let gate = service.split("unsafe fn running_lane_gate(").nth(1).unwrap()
        .split("\nfn trace_running_lane_gate(").next().unwrap();
    let owner_pass = gate.split("|running| {").nth(1).unwrap()
        .split("\n        },").next().unwrap();
    assert!(owner_pass.contains("drive_exact_running_start_parent("),
        "a parked AddDevice must not hide an exact retained START on the running lane");
    assert!(owner_pass.contains("root_add_device_disposition(handler, owner)"),
        "the AddDevice turn must use its exact retained owner's disposition");
    assert!(owner_pass.contains("ParkedAddDeviceDisposition::RetryParent"),
        "only an exact retryable AddDevice parent may be redriven");
    assert!(service.contains("nt_driver_start::select_running_lane_start_parent("),
        "the native adapter must select one exact route-matched START");
    let backend = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");
    assert!(backend.contains("child_work_identity"),
        "the selector must check the retained physical child-work dispatch and Reply");
}
