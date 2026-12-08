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
fn the_initial_thread_destination_selects_only_its_own_target_row() {
    let initial = body(
        SERVICE,
        "pub(crate) unsafe fn admit_retained_initial_win32k_dispatch(",
    );
    // Another thread's unattached row must never receive this callout's source Reply.
    assert!(!initial.contains("ordinary_gui_copyout_owner::next_unparked()"));
    assert!(initial.contains("ordinary_gui_copyout_owner::next_unparked_for(origin)"));
    assert!(initial.contains("InitialGuiRow::OwnInCallback"));
    assert!(initial.contains("b\"initial-gui-callback-token\""));
    for refusal in [b"initial-gui-owner-absent".as_slice(), b"initial-gui-reply", b"initial-gui-attach"] {
        let name = core::str::from_utf8(refusal).unwrap();
        assert!(initial.contains(&format!("b\"{name}\"")), "{name}");
    }
    // The target's initial thread owns no callback: there is no outer token to park under.
    assert!(!initial.contains("prepare_exact_hosted"));
    // A foreign row never blocks; a missing own dispatch waits for one owner change.
    assert!(initial.contains("AwaitOwnDispatch"));
    let select = flat(body(OWNER, "pub(crate) unsafe fn next_unparked_for("));
    assert!(select.contains("initial_gui_row(origin, row.snapshot.client.logical_caller, row.snapshot.callback_token)"));
}

#[test]
fn the_gui_row_wake_epoch_advances_on_every_publish_and_settle() {
    let retain = body(OWNER, "unsafe fn retain(\n");
    assert!(retain.contains("advance_row_epoch()"));
    for settle in [
        "pub(crate) unsafe fn retire_terminal(",
        "pub(crate) unsafe fn retire_transferred_wait(",
        "pub(crate) unsafe fn retire_resumed(",
    ] {
        let settle_body = body(OWNER, settle);
        assert!(settle_body.contains("release_row(ticket)"), "{settle}");
        assert!(!settle_body.contains("[ticket.index] = None"), "{settle}");
    }
    assert!(body(OWNER, "unsafe fn release_row(").contains("advance_row_epoch()"));
    let creation = include_str!("../../../components/ntos-executive/src/initial_thread_creation.rs");
    let redrive = flat(body(creation, "pub(crate) unsafe fn redrive_retry_no_effect("));
    assert!(redrive.contains("win32k_glue::pending_owner_epoch()"));
    assert!(redrive.contains("RetainedInitialCalloutHandoff::AwaitOwnDispatch(epoch) => RetryPhase::AwaitingOwnDispatch(epoch)"));
    // The GUI owner and the pending wait slots share one wake epoch.
    let owner_epoch = body(OWNER, "fn advance_row_epoch(");
    assert!(owner_epoch.contains("advance_pending_owner_epoch()"));
}

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const PENDING: &str = include_str!("../../../components/ntos-executive/src/win32k_pending_dispatch.rs");

/// Receive, service, provider and LPC waits: the initial callout takes only its target
/// thread's pending wait, and every slot publication wakes a callout awaiting its own.
#[test]
fn each_pending_wait_kind_is_taken_only_for_the_target_thread() {
    let initial = body(
        SERVICE,
        "pub(crate) unsafe fn admit_retained_initial_win32k_dispatch(",
    );
    for (kind, take) in [
        ("Receive", "take_pending_receive_dispatch()"),
        ("ServiceWait", "take_pending_service_wait_dispatch()"),
        ("ProviderWait", "take_pending_provider_wait_dispatch()"),
        ("LpcWait", "take_pending_lpc_wait_dispatch()"),
    ] {
        let gated = format!("initial_owns_pending(origin, YieldKind::{kind}) .then(|| win32k_glue::{take}).flatten()");
        assert!(flat(initial).contains(&gated), "{kind}");
        assert_eq!(initial.matches(take).count(), 1, "{kind} is taken only through the gate");
    }
    let owns = flat(body(SERVICE, "unsafe fn initial_owns_pending("));
    assert!(owns.contains("win32k_glue::peek_pending_yield_client(kind)"));
    assert!(owns.contains("initial_target_caller(origin, client.logical_caller)"));
    let peek = body(PENDING, "pub(crate) unsafe fn peek_pending_yield_client(");
    assert!(peek.contains("PROVIDER_WAIT_LAST_PUMP_SUSPENDED.load(Ordering::Acquire) != 0"));
    assert!(peek.contains("LPC_WAIT_LAST_PUMP_SUSPENDED.load(Ordering::Acquire) != 0"));
    for slot in [
        "RECEIVE_PENDING_DISPATCH", "SERVICE_WAIT_PENDING_DISPATCH",
        "PROVIDER_WAIT_PENDING_DISPATCH", "LPC_WAIT_PENDING_DISPATCH",
    ] {
        let glue = flat(GLUE);
        let at = [
            format!("core::ptr::write(core::ptr::addr_of_mut!({slot})"),
            format!("core::ptr::write( core::ptr::addr_of_mut!({slot})"),
        ]
        .iter()
        .find_map(|write| glue.find(write.as_str()))
        .unwrap_or_else(|| panic!("{slot} writer"));
        let after = &glue[at..];
        let next = after.find("advance_pending_owner_epoch();").unwrap_or(usize::MAX);
        assert!(next < 1500, "{slot} publication advances the owner epoch");
    }
    for restore in [
        "pub(crate) unsafe fn restore_pending_receive_dispatch(",
        "pub(crate) unsafe fn restore_pending_service_wait_dispatch(",
        "pub(crate) unsafe fn restore_pending_provider_wait_dispatch(",
        "pub(crate) unsafe fn restore_pending_lpc_wait_dispatch(",
    ] {
        assert!(body(PENDING, restore).contains("advance_pending_owner_epoch();"), "{restore}");
    }
}

#[test]
fn the_root_gui_retry_trace_names_its_destination() {
    let resume = include_str!("../../../components/ntos-executive/src/component_resume.rs");
    assert!(resume.contains("b\"root-initial\""));
    assert!(resume.contains("b\"root-win32k\""));
    assert!(!resume.contains("b\"root\" }"));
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
