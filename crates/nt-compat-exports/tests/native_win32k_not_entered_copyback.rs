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
