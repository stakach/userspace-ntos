//! A Win32 THREAD_EXIT refused because the shared win32k page was in use must be asked for
//! again (#1130). Nothing else calls the retirement a second time, so dropping the refusal
//! leaves an exited process with its windows on screen for the rest of the boot.

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const CALLOUT: &str =
    include_str!("../../../components/ntos-executive/src/kernel_provider_ps_callout.rs");

fn block<'a>(source: &'a str, start: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let body = &source[from..];
    let end = body.find("\n}\n").expect("top-level item ends");
    &body[..end]
}

#[test]
fn the_retirement_sends_thread_exit_through_the_retry_owner() {
    let release = block(MAIN, "unsafe fn release_hosted_thread_win32_context(");
    let thread = &release[release.find("= thread_win32 {").unwrap()..];
    let thread = &thread[..thread.find("= process_win32 {").unwrap()];
    assert!(thread.contains("exit_win32_thread("));
    assert!(!thread.contains("win32k_dispatch_ps_provider_command("));
}

#[test]
fn the_owner_reserves_before_it_dispatches_and_keeps_the_observation() {
    let exit = block(CALLOUT, "pub(crate) unsafe fn exit_win32_thread(");
    let prepare = exit.find(".prepare_thread(").expect("reserve the row");
    let dispatch = exit
        .find("win32k_dispatch_ps_provider_command_observed(")
        .expect("dispatch with its evidence");
    let observe = exit.find(".observe_thread_dispatch(").expect("classify the evidence");
    assert!(prepare < dispatch && dispatch < observe);
}

#[test]
fn the_service_loop_repeats_a_refused_thread_exit() {
    let redrive = block(CALLOUT, "pub(crate) unsafe fn redrive(");
    assert!(redrive.contains("redrive_refused_thread_exit(handler)"));
    let thread = block(CALLOUT, "unsafe fn redrive_refused_thread_exit(");
    for step in [
        "exact_thread_exit_caller(",
        "component_shared_publication_is_busy()",
        "reconcile_ps_exit_retirement(",
    ] {
        assert!(thread.contains(step), "{step}");
    }
}

/// Both exits classify a refusal by whether win32k was entered, so both must record it.
#[test]
fn both_exits_capture_their_entry_evidence() {
    let dispatch = block(GLUE, "pub(crate) unsafe fn win32k_dispatch_ps_provider_command_observed(");
    assert!(dispatch.contains("Some(&mut dispatch_context)"));
    assert!(!dispatch.contains(".then_some(&mut dispatch_context)"));
}
