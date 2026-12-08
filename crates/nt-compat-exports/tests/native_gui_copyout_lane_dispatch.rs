//! #671: a retained GUI copyout row is fenced by the exact lane dispatch that produced it.
//! The Win32k dispatch id (`USER_CALLBACK_DISPATCH_IDS`) and the lane epoch
//! (`NEXT_DISPATCH_EPOCH`) come from independent counters, so comparing them would refuse
//! every retry of a genuine row and admit any row whose numbers happen to collide.

const OWNER: &str =
    include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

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
fn no_gui_copyout_fence_compares_a_lane_epoch_with_a_win32k_dispatch_id() {
    for (name, source) in [("owner", OWNER), ("service", SERVICE)] {
        let compact: String = source.split_whitespace().collect();
        for operator in ["!=", "=="] {
            assert!(
                !compact.contains(&format!("epoch(){operator}snapshot.dispatch.dispatch_id")),
                "{name} compares a lane epoch with a Win32k dispatch id",
            );
        }
    }
}

#[test]
fn a_row_records_the_exact_lane_dispatch_when_it_is_retained() {
    assert!(OWNER.contains("lane_dispatch: nt_component_suspension::LaneDispatchIdentity,"));
    let retain = body(OWNER, "unsafe fn retain(\n");
    assert!(retain.contains(".active_dispatch_identity(dispatch.lane)"));
    // A resumed row belongs to the frame's own dispatch, and a pending copyout to the same one.
    assert!(retain.contains("Origin::Resumed(resumed) if resumed.dispatch != lane_dispatch"));
    assert!(retain.contains("pending.dispatch != lane_dispatch"));
    assert!(retain.contains("lane_dispatch,"));
}

#[test]
fn every_retry_fences_on_the_recorded_lane_dispatch() {
    let reply = body(OWNER, "pub(crate) unsafe fn resume_capture_and_reply(");
    assert!(reply.contains(".is_dispatch_identity_active(lane_dispatch)"));
    let claim = reply.find("claim_gui_copyout_reply(").expect("claim");
    let fence = reply
        .find(".is_dispatch_identity_active(lane_dispatch)")
        .expect("fence");
    assert!(fence < claim, "the fence must precede the Reply claim");
    assert!(reply.contains("&snapshot.channel, &pump, lane_dispatch,"));

    let root = body(SERVICE, "unsafe fn ordinary_gui_copyout_is_running(");
    assert!(root.contains("ordinary_gui_copyout_owner::lane_dispatch(ticket)"));
    assert!(root.contains(".is_dispatch_identity_active(lane_dispatch)"));
}

const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");

/// KVM evidence: each retry names its origin and whether it reached its frame or root, and a
/// row fenced on a stale lane dispatch is named rather than silently quarantined.
#[test]
fn each_gui_copyout_retry_reports_its_outcome() {
    let hook = &RESUME[RESUME
        .find("if let Some(ticket) = win32k_glue::ordinary_gui_copyout_owner::next_retry()")
        .expect("retry hook")..];
    let hook = &hook[..hook.find("\n    }\n").unwrap()];
    assert!(hook.contains("trace_gui_copyout_retry(resumed, ticket.generation(), progressed);"));
    let trace = body(RESUME, "fn trace_gui_copyout_retry(");
    assert!(trace.contains("[gui-copyout-retry] origin="));
    assert!(trace.contains(" progressed="));
    assert!(trace.contains("resume_trace_sample(&GUI_COPYOUT_RETRY_TRACES[progressed as usize])"));

    let reply = body(OWNER, "pub(crate) unsafe fn resume_capture_and_reply(");
    let fence = reply
        .find(".is_dispatch_identity_active(lane_dispatch)")
        .expect("fence");
    let quarantine = reply[fence..].find("quarantine(ticket);").unwrap() + fence;
    assert!(reply[fence..quarantine].contains("trace_lane_dispatch_fence(ticket);"));
    assert!(OWNER.contains("[gui-copyout-retry] fence=lane-dispatch generation="));
}
