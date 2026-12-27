//! KVM 52167745846, boot 1 (#1295): a user callback returned to a win32k call, and the call's
//! lane was then lent to a nested provider that could not give it back at once. Every other
//! resume keeps that pause. The callback return had no case for it, so it stopped the lane for
//! good, and win32k could not add another lane while that one was being retired.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const OWNER: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");
const WAITS: &str =
    include_str!("../../../components/ntos-executive/src/service_callback_wait_retention.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("{signature} exists"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("function ends at column zero")]
}

fn in_order(name: &str, body: &str, steps: &[&str]) {
    let mut at = 0;
    for step in steps {
        let next = body[at..].find(step).unwrap_or_else(|| panic!("{name}: {step}"));
        at += next + step.len();
    }
}

#[test]
fn a_callback_resume_classifies_its_pause_once_and_reports_a_refusal() {
    let resume = body(GLUE, "unsafe fn resume_suspended_user_callback_component(");
    in_order("resume", resume, &[
        "let pause = pr.pause();",
        "callback_resume_keeps_pause(origin, pause)",
        "PumpPause::NestedRestore | PumpPause::NestedRestoreQuarantined",
        "USER_CALLBACK_YIELDED_CHANNEL), Some(channel)",
        "_ => kept,",
        "trace_callback_resume_refusal(",
        "retain_callback_resume_refusal(claim, channel, pr)",
    ]);
}

#[test]
fn a_returned_callback_hands_its_nested_restore_to_the_nested_owner() {
    let complete = body(GLUE, "pub(crate) unsafe fn complete_controlled_user_callback(");
    in_order("complete", complete, &[
        "component.nested_restore_yield.is_some() || component.nested_restore_quarantined.is_some()",
        "callback_token: Some(callback_token)",
        "outer_callback: None",
        "stage_returned_user_callback_context(",
        "CompletedUserCallback::NestedRestoreSuspended",
        "if !component.completed {",
    ]);
    let admit = body(WAITS, "impl RetainedCallbackWait {");
    assert!(admit.contains("nested_restore_owner::admit_callback_return("));
}

#[test]
fn the_nested_owner_gives_up_the_returned_token_only_with_the_real_result() {
    let admit = body(OWNER, "pub(super) unsafe fn admit_callback_return(");
    in_order("admit", admit, &[
        "pending.snapshot.callback_token != Some(token)",
        "external_top(lane) != Ok(Some(token))",
        "transfer.return_target(root_reply)",
        "reserve_capacity()",
        "retain_root(",
    ]);
    // Admission leaves the token on the lane; the wait or the terminal takes it.
    assert!(!admit.contains("retire_external"));
    let origin = body(OWNER, "fn wait_transfer_origin(");
    in_order("origin", origin, &["HostedReply::Callback { context, .. }",
        "NestedWaitTransfer::CallbackReturn("]);
    for terminal in ["unsafe fn retain_nested_callback_terminal(",
        "unsafe fn retain_nested_completed_terminal("]
    {
        assert!(body(OWNER, terminal).contains(
            "CallbackBelow::Returned(token) => lanes.retain_nested_restored_callback_return_owned("),
            "{terminal}");
    }
}
