//! Boot 2 returned no-effect Busy for Explorer's DPI call, then parked the
//! process as an unhandled syscall. A branch receipt must preserve the exact
//! pre-entry Call and Reply instead of turning that refusal into a guest fault.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const ARG: &str = include_str!("../../../components/ntos-executive/src/win32k_arg_capture.rs");
const PAGE: &str = include_str!("../../../components/ntos-executive/src/win32k_shared_page_authority.rs");

#[test]
fn native_preentry_busy_receipt_is_emitted_only_before_provider_publication() {
    let start = GLUE.find("unsafe fn win32k_dispatch_wide_observed_inner(").unwrap();
    let funnel = &GLUE[start..];
    let shared = funnel.find("if shared_busy {").unwrap();
    let reserve = funnel.find("match crate::win32k_shared_page_authority::reserve(page_reservation)").unwrap();
    let publication = funnel.find("REQUEST FILL").unwrap();
    assert!(shared < reserve && reserve < publication);
    assert!(funnel[shared..reserve].contains("Win32kPreEntryBusyStage::FreshPublication"));
    assert!(funnel[reserve..publication].contains("Win32kPreEntryBusyStage::PageReservation"));
    assert!(funnel[reserve..publication].contains("if parent_restored"),
        "uncertain displaced-parent restoration cannot authorize handback");

    let wrapper = &SERVICE[SERVICE.find("unsafe fn dispatch_win32k_for_client_with_completion_args(").unwrap()..];
    let wrapper = &wrapper[..wrapper.find("unsafe fn post_winlogon_second_sas_after_welcome_drain(").unwrap()];
    assert!(wrapper.contains("pre_entry_busy") && wrapper.contains("result.pre_entry_busy"));
    assert!(wrapper.find("result.pre_entry_busy").unwrap()
        < wrapper.find("sync_win32k_context_to_process_manager(").unwrap(),
        "a no-effect Busy must not be replaced by a context-sync failure");
}

#[test]
fn root_revalidates_exact_call_and_cancels_preentry_scopes_before_busy_handback() {
    let call = ROOT.find("let mut r = dispatch_win32k_for_client_with_completion_args(").unwrap();
    let wall = ROOT[call..].find("sc.handled = false; // dispatch wall").unwrap() + call;
    let after = &ROOT[call..wall];
    let typed = after.find("no_effect_busy_for(").expect("typed no-effect Busy proof");
    let defer = after.find("defer_hosted_win32k_delivery(").expect("original Call handback");
    assert!(typed < defer);
    assert!(after[defer..].contains("preentry_ticket")
        && after[..defer].contains("dispatch_entered")
        && after[..defer].contains("dispatch_context")
        && after[..defer].contains("arg_capture")
        && after[..defer].contains("root_page_reservation"),
        "the same Call/Reply must remain exact and all no-effect scopes must be cancelled");
    assert!(after[defer..].contains("receive("),
        "the root must continue after a verified handback, not park Explorer");
    assert!(after[..defer].contains("release_win32k_message_stage")
        && after[..defer].contains("release_win32k_paint_stage")
        && after[..defer].contains("win32k_bulk_mapping::settle(output, false, false)"));
    assert!(ARG.contains("pub(crate) fn cancel_no_effect(")
        && ARG.contains("transition(|pool| pool.cancel(held, owner))?"));
    assert!(PAGE.contains("pub(crate) fn cancel_no_effect(")
        && PAGE.contains("authority.cancel_reservation(expected, SharedPageReservationEffect::NoEffect)"));
}
