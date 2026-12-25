//! #670: a win32k service the provider refused before its handler must settle its caller.
//! KVM 47833852238 quarantined explorer's NtGdiGetTextExtentExW (0x11d9) because the refusal
//! carried no return receipt, so copyback saw a missing handler value and kept the call.

const OUTPUT: &str = include_str!("../../../components/ntos-executive/src/win32k_staged_output.rs");
const PROVIDER: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let (_, tail) = source.split_once(start).expect(start);
    tail.split_once(end).expect(end).0
}

#[test]
fn copyback_discards_a_never_entered_plan_before_the_handler_return_check() {
    let copyback = between(OUTPUT, "pub(crate) unsafe fn copy_back_completed(",
        "\n}\n");
    let not_entered = copyback.find("DispatchReturn::NotEntered(_)")
        .expect("a provider refusal before the handler is recognised");
    let discard = copyback[not_entered..].find("parked().discard(dispatch_id)")
        .map(|offset| not_entered + offset)
        .expect("its captured plan is discarded without a client write");
    let mismatch = copyback.find("trace_refusal(b\"return-mismatch\")")
        .expect("an unproven handler value is still refused");
    assert!(not_entered < discard && discard < mismatch);
    let quarantined = copyback.find("parked().is_quarantined(dispatch_id)").unwrap();
    assert!(quarantined < not_entered, "a quarantined plan stays uncertain");
}

#[test]
fn every_pre_handler_provider_refusal_publishes_a_not_entered_receipt() {
    let dispatch = between(PROVIDER, "unsafe fn dispatch_ssn(", "let ret = call(handler");
    assert!(!dispatch.contains("handler_return: None"));
    assert!(!PROVIDER.contains("without_handler("), "no refusal may omit its receipt");
    let refusals = dispatch.matches("Win32kSsnOutcome::not_entered(").count();
    // #673 folds the three stack-tail refusals into one ServiceArgumentTail admission.
    assert!(refusals >= 9, "dispatch_ssn refusals publish not-entered receipts: {refusals}");
    assert_eq!(dispatch.matches("return Win32kSsnOutcome::").count(), refusals,
        "every pre-handler return publishes a not-entered receipt");
}

/// #1045: a thread whose GUI conversion failed waited for ever, because this refusal had no receipt.
#[test]
fn a_refusal_before_the_service_dispatch_publishes_a_not_entered_receipt() {
    let dispatch = between(PROVIDER, "unsafe fn win32k_dispatch(", "let callback_flushes =");
    let (_, owned) = dispatch.split_once("select_request_client_context() else {").unwrap();
    // Without a client context there is no owner a receipt could name.
    let (_, owned) = owned.split_once("};").unwrap();
    let returns: Vec<_> = owned.lines().map(str::trim)
        .filter(|line| line.contains("return ") && !line.contains("return None") && !line.contains("return false"))
        .collect();
    assert_eq!(returns.len(), 4, "{returns:#?}");
    for line in returns {
        assert!(line.contains("refuse_win32k_dispatch("), "{line}");
        assert!(line.contains("authenticated_page_owner()"), "{line}");
    }
    let refuse = between(PROVIDER, "unsafe fn refuse_win32k_dispatch(", "\n}\n");
    let receipt = refuse.find("Win32kSsnOutcome::not_entered(").expect("not entered");
    assert!(receipt < refuse.find("publish_win32k_handler_return(").expect("published"));
}

/// NT5 `KiConvertToGuiThread` answers the call with STATUS_NO_MEMORY whatever the callout said.
#[test]
fn a_failed_gui_conversion_is_no_memory() {
    let dispatch = between(PROVIDER, "unsafe fn win32k_dispatch(", "let callback_flushes =");
    let (_, conversion) = dispatch.split_once("if !process_attached || !threadinfo_ready {").unwrap();
    assert!(conversion.split_once('}').unwrap().0.contains("STATUS_NO_MEMORY"));
}
