//! #671: an ordinary GUI copyout paused by a Win32k dispatch that runs inside a user callback
//! is owned through that callback's exact live token, at Root admission, classification,
//! every repark and the terminal, instead of being refused as `ordinary-gui-origin`.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const OWNER: &str =
    include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");
const TERMINAL: &str = include_str!("../../../components/ntos-executive/src/component_terminal.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{signature} end"));
    &source[start..start + end]
}

fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn root_admission_accepts_only_the_exact_live_outer_callback() {
    let handoff = body(SERVICE, "unsafe fn admit_pending_win32k_dispatch(");
    let at = handoff
        .find("ordinary_gui_copyout_owner::next_unparked()")
        .expect("Root GUI arm");
    let arm = &handoff[at..at + handoff[at..].find("\n    }\n").unwrap()];
    assert!(!arm.contains("|| pending.callback_token.is_some()"));
    assert!(
        arm.contains(
            "gui_callback_transfer(&pending).admits(pending.client, pending.dispatch.lane)"
        )
    );
    assert!(arm.contains("root_reply_park::RootReplyPark::prepare_exact_hosted(root_reply)"));
    let transfer = body(SERVICE, "fn gui_callback_transfer(");
    assert!(
        transfer.contains("NestedWaitTransfer::InCallback { lane: snapshot.dispatch.lane, token }")
    );
}

#[test]
fn the_initial_thread_destination_keeps_its_refusal() {
    let initial = body(
        SERVICE,
        "pub(crate) unsafe fn admit_retained_initial_win32k_dispatch(",
    );
    assert!(initial.contains("if pending.callback_token.is_some() || pending.pump.reply_cap == 0"));
}

#[test]
fn a_root_row_inside_a_callback_classifies_and_reparks_as_nested() {
    let once = body(OWNER, "pub(crate) unsafe fn classify_once(");
    assert!(flat(once).contains("Origin::Root { .. } => row.snapshot.callback_token.is_some(),"));
    let admit = flat(body(SERVICE, "unsafe fn admit_gui_classified("));
    assert!(admit.contains(
        "service_wait_admit_with_transfer( next, gui.root_reply, gui_callback_transfer(snapshot), gui.destination, )"
    ));
    // A Receive is never yielded inside a callback; a tokened one is an impossible shape.
    assert!(admit.contains(
        "ProviderWaitPumpCompletion::ReceiveReparked(next) if next.yielded.owner == gui.owner && snapshot.callback_token.is_none() =>"
    ));
    let nested = flat(body(SERVICE, "unsafe fn transfer_gui_nested_restore("));
    assert!(nested.contains("nested_user_callback: snapshot.callback_token.is_some(),"));
    assert!(nested.contains(
        "outer_callback: snapshot.callback_token.map(|token| (snapshot.dispatch.lane, token)),"
    ));
}

#[test]
fn the_terminal_returns_through_the_outer_token_and_continues_first() {
    for signature in [
        "unsafe fn retain_gui_completed_terminal(",
        "unsafe fn retain_gui_callback_terminal(",
    ] {
        let retain = flat(body(SERVICE, signature));
        assert!(
            retain.contains("owner, ticket.generation(), snapshot.callback_token,"),
            "{signature}"
        );
    }
    let retire = flat(body(TERMINAL, "unsafe fn retire_acknowledged("));
    assert!(retire.contains(
        "if matches!(continuation.pending, PendingComponentDispatch::GuiCopyout(_)) && (!matches!(shared, Some((_, _, SharedReturn::Complete | SharedReturn::ContinueAndRepark(_) | SharedReturn::Repark(_))))"
    ));
}

/// KVM evidence: a GUI copyout admitted to the root inside a callback is the one new runtime
/// path, so each admission leaves a bounded receipt naming its lane, token and dispatch.
#[test]
fn a_tokened_root_gui_admission_leaves_a_bounded_receipt() {
    let handoff = body(SERVICE, "unsafe fn admit_pending_win32k_dispatch(");
    let park = handoff.find("trace_win32k_handoff_refusal(b\"ordinary-gui-root-park\");").unwrap();
    let receipt = handoff[park..]
        .find("trace_gui_copyout_nested_admit(&pending);")
        .expect("receipt after the successful park");
    assert!(handoff[park + receipt..].find("parked: true").is_some());
    let trace = body(SERVICE, "unsafe fn trace_gui_copyout_nested_admit(");
    assert!(trace.contains("let Some(token) = pending.callback_token else { return; };"));
    assert!(trace.contains("GUI_COPYOUT_NESTED_ADMIT_TRACES.fetch_add(1, Ordering::Relaxed) >= 64"));
    assert!(trace.contains("[gui-copyout-nested-admit] lane="));
    assert!(trace.contains(" token="));
    assert!(trace.contains(" dispatch="));
}
