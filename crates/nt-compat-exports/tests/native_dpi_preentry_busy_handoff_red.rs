//! Boot 2 returned no-effect Busy for Explorer's DPI call, then parked the
//! process as an unhandled syscall. A branch receipt must preserve the exact
//! pre-entry Call and Reply instead of turning that refusal into a guest fault.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const ARG: &str = include_str!("../../../components/ntos-executive/src/win32k_arg_capture.rs");
const PAGE: &str = include_str!("../../../components/ntos-executive/src/win32k_shared_page_authority.rs");
const EXECUTOR_LOCAL: &str = include_str!("../../../components/ntos-executive/src/executor/local.rs");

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

#[test]
fn preentry_busy_receipt_is_sampled_without_losing_its_exact_fields() {
    let start = ROOT.find("fn trace_win32k_preentry_busy(")
        .expect("bounded native receipt helper");
    let end = ROOT[start..].find("#[inline(never)]").unwrap() + start;
    let helper = &ROOT[start..end];
    assert!(helper.contains("local().win32k_preentry_busy_receipts.fetch_add(1, Ordering::Relaxed)"));
    assert!(EXECUTOR_LOCAL.contains("win32k_preentry_busy_receipts: AtomicU64")
        && EXECUTOR_LOCAL.contains("win32k_preentry_busy_receipts: AtomicU64::new(0)"));
    assert!(helper.contains("count <= 8 || count.is_power_of_two()"));
    assert!(helper.contains("[w32k-preentry-busy] stage/dispatch/ssn/pi/pid/gen/tid/badge/cleared/attempted/returned="));
    for field in [
        "stage as u64", "owner.dispatch_id", "owner.request_ssn", "owner.client.pi",
        "owner.client.pid", "owner.client.generation", "owner.client.tid",
        "owner.client.badge", "u64::from(cleared)", "u64::from(returned.is_some())",
        "u64::from(returned == Some(true))",
    ] {
        assert!(helper.contains(field), "missing receipt field: {field}");
    }
    let call = ROOT.find("let mut r = dispatch_win32k_for_client_with_completion_args(").unwrap();
    let after = &ROOT[call..];
    assert!(after.find("defer_hosted_win32k_delivery(").unwrap()
        < after.find("trace_win32k_preentry_busy(").unwrap(),
        "the diagnostic must report the actual physical handback outcome");
}
