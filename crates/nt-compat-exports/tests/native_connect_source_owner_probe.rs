//! A stalled nested win32k source child must name its selected physical owner (#628).
//!
//! KVM 47615119686 printed only the aggregate source-ready bit and an uncertain CONNECT
//! quarantine. Those values cannot identify the exact retained source row or its effect state.

const DRIVER_LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SOURCES: [(&str, &str); 3] = [
    ("ioctl", include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs")),
    ("pnp", include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_pnp.rs")),
    ("fsd", include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_fsd.rs")),
];
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const CHILD: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn source_trace() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/hosted_win32k_source_nested_trace.rs");
    std::fs::read_to_string(path).unwrap_or_default()
}

fn observed_source_call() -> &'static str {
    let child = CHILD.split("pub(crate) unsafe fn drive_one_nested_file_child_step()")
        .nth(1).expect("nested child step")
        .split("\nstatic NESTED_UNCERTAIN_RUNNER_SITE:").next().unwrap();
    let start = child.find("redrive_nested_hosted_file_work_with_probe(")
        .expect("nested source redrive");
    let call = &child[start..];
    let end = call.find(");").expect("nested source redrive call");
    &call[..end + 2]
}

#[test]
fn nested_source_stall_names_the_selected_row_and_effect_state() {
    let source_trace = source_trace();
    assert!(DRIVER_LAUNCH.contains("mod hosted_win32k_source_nested_trace;"));
    assert!(!source_trace.is_empty(), "missing source owner witness module");
    for (kind, source) in SOURCES {
        let work = source
            .split("unsafe fn redrive_one(").nth(1).expect(kind)
            .split("\nfn capture_next_deadline_for(").next().unwrap_or(source);
        assert!(work.contains("record_nested_work_stall(probe, &work, index, before_flags, before_generation, before_token)"),
            "{kind} Work stall lacks exact owner");
        let capture = source
            .split("unsafe fn redrive_capture(").nth(1).expect(kind)
            .split("\npub(crate) unsafe fn redrive(").next().expect(kind);
        assert!(capture.contains("probe.record_capture(before_owner, nested_capture_owner"),
            "{kind} capture stall lacks exact owner");
        for field in ["route", "dispatch", "reply", "token", "source_generation"] {
            assert!(!source.contains(&format!("self.{field} = ")),
                "{kind} Work may mutate {field}; post-only route receipt needs pre identity");
        }
        assert!(source.contains("work.source_generation,"),
            "{kind} Work row must use the native source generation");
        assert!(source.contains("work.packet_generation,"),
            "{kind} Capture row must use the packet generation");
    }
    for field in ["row_generation", "row-generation", "route", "dispatch", "reply", "token",
        "route.endpoint()", "route.badge()", "route.domain_generation", "route.executor",
        "before_flags", "after.flags", "before_phase", "after.phase", "reason",
        "before_row_generation", "before_token", "identity-match(2-unavailable)"] {
        assert!(source_trace.contains(field), "source trace omits {field}");
    }
    assert!(!source_trace.contains("source-generation/"),
        "one label must not conflate Work source and Capture packet generations");
    assert!(source_trace.contains("hosted_connect_pending_reply_published"));
    assert!(source_trace.contains("[nested-source-owner]"));
    assert!(source_trace.contains("attempts: Vec<SourceNestedAttempt>"));
    assert!(source_trace.contains("try_reserve(1)"));
    assert!(source_trace.contains("witness-unavailable="));
    assert!(source_trace.contains("size_of::<SourceNestedAttemptProbe>() == 32"));
    assert!(source_trace.contains("self.attempted = true"));
    assert!(source_trace.contains("if !self.attempted || !super::hosted_connect_pending_reply_published()"));
    assert!(source_trace.contains("attempted-indeterminate/sequence"));
    assert!(source_trace.contains("trace_stall(sequence, *attempt)"));
    assert!(!source_trace.contains("static mut"), "source witness must live on the child stack");
    assert!(observed_source_call().contains("observe.then_some(&mut source_probe)"));
    assert!(CHILD.contains("source_probe.trace_indeterminate()"));
    assert!(CHILD.contains("NestedChildStep { outcome, source_witness_sequence }"));
    assert!(!CHILD.contains("NestedChildStep { outcome, source_probe }"),
        "heap witness must not enter the large resume frame");
}

#[test]
fn source_probe_collection_requires_an_observed_connect_parent() {
    let child = CHILD.split("pub(crate) unsafe fn drive_one_nested_file_child_step()").nth(1).unwrap()
        .split("\nstatic NESTED_UNCERTAIN_RUNNER_SITE:").next().unwrap();
    let observe = child.find("let observe = crate::driver_launch::hosted_connect_pending_reply_published()")
        .expect("exact CONNECT observation gate");
    let call = observed_source_call();
    assert!(call.contains("observe.then_some(&mut source_probe)"),
        "source receipt must retain the CONNECT observation gate");
    let runner = child.find(call)
        .expect("source receipt must not collect or allocate outside CONNECT observation");
    assert!(observe < runner);
    assert!(!child.contains("redrive_nested_hosted_file_work_with_probe(Some(&mut source_probe))"),
        "an unconditional probe can allocate before trace_indeterminate discards it");
}

#[test]
fn connect_quarantine_names_both_retained_parent_selectors() {
    let quarantine = SCHEDULER
        .split("fn trace_connect_child_quarantine(").nth(1).unwrap()
        .split("\npub(super) unsafe fn resume_child_work(").next().unwrap();
    for field in ["channel.ingress_route", "channel.tcb", "channel.reply_cap",
        "dispatch.epoch()", "dispatch.lane()", "parent", "yielded.parent",
        "trace_selector()"] {
        assert!(quarantine.contains(field), "quarantine receipt omits {field}");
    }
    let decision = SCHEDULER.split("fn child_step_quarantines(").nth(1).unwrap()
        .split("\npub(super) unsafe fn resume_child_work(").next().unwrap();
    let trace = decision.find("trace_connect_child_quarantine(1").unwrap();
    let source = decision.find("source_witness_sequence").unwrap();
    assert!(source < trace, "one-use step must carry the attempted source sequence");
    assert!(decision.contains("NestedChildStepDecision::Quarantine"),
        "CONNECT receipt requires the consumed quarantine decision");
    assert!(decision.contains("step.into_decision_with_witness()"));
    assert!(quarantine.contains("if source_witness_sequence == 0"),
        "earlier sampled stalls must not hide the exact CONNECT parent receipt");
    assert!(quarantine.contains("reason/source-witness-sequence"));
    let resume = SCHEDULER.split("pub(super) unsafe fn resume_child_work(").nth(1).unwrap();
    let decision_call = resume.find("child_step_quarantines(step,").unwrap();
    let fence = resume.find("quarantine_child_work_parent(ticket)").unwrap();
    assert!(decision_call < fence,
        "quarantine must consume the exact witness before fencing");
}
