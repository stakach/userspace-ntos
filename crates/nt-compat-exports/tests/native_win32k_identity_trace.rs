//! #680: the lane identity trace is read-only, bounded, and covers every identity switch.

const TRACE: &str = include_str!("../../../components/ntos-executive/src/win32k_identity_trace.rs");
const SUBSYSTEM: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{signature} end"));
    &source[start..start + end]
}

#[test]
fn the_trace_only_reads_and_is_bounded_except_for_mismatches() {
    for write in ["write_volatile", "write_unaligned", ".store("] {
        assert!(
            !TRACE.contains(write),
            "identity trace must not change state: {write}"
        );
    }
    assert!(TRACE.contains("const SAMPLES: u64 = 64;"));
    assert!(TRACE.contains("(mismatch || sample <= SAMPLES).then_some(sample)"));
}

#[test]
fn shared_resource_acquire_and_release_are_traced_with_the_running_dispatch() {
    let acquire = body(
        SUBSYSTEM,
        "extern \"win64\" fn s_ex_acquire_resource_shared_lite(",
    );
    assert!(acquire.contains("identity_trace::trace_shared_resource(b\"acquire-shared\""));
    let release = body(SUBSYSTEM, "extern \"win64\" fn s_ex_release_resource_lite(");
    let trace = release
        .find("trace_shared_resource(b\"release-shared\"")
        .expect("release trace");
    let released = release.find("release_with_handoff(").expect("release");
    assert!(
        trace < released,
        "the release is traced before a rejection can panic"
    );
    assert!(release.contains("!snapshot.exclusive"));
}

#[test]
fn every_restore_point_and_the_nested_install_trace_their_identity_switch() {
    for site in [
        "provider-wait-resume",
        "provider-wait-nested-return",
        "lpc-wait-resume",
        "lpc-wait-nested-return",
        "callback-resume",
        "callback-nested-return",
    ] {
        let at = SUBSYSTEM
            .find(&format!("trace_identity_switch(b\"{site}\""))
            .or_else(|| SUBSYSTEM.find(&format!("b\"{site}\", ")))
            .unwrap_or_else(|| panic!("{site} traced"));
        let before = &SUBSYSTEM[at.saturating_sub(400)..at];
        assert!(
            before.contains("restore"),
            "{site} traces after its restore"
        );
    }
    let dispatch = body(
        SUBSYSTEM,
        "unsafe fn win32k_dispatch(_req: &crate::spawn_hosts::DispatchReq)",
    );
    let parked = dispatch
        .find("let parked_dispatch = active_provider_stack_event_activation()")
        .expect("parked dispatch observed before this dispatch's activation");
    let begin = dispatch
        .find("begin_provider_stack_event_activation(")
        .unwrap();
    let selected = dispatch
        .find("select_request_client_context() else")
        .unwrap();
    let install = dispatch
        .find("trace_identity_switch(b\"nested-install\", parked_dispatch, thread_id)")
        .expect("nested install traced");
    assert!(parked < begin && selected < install);
}
