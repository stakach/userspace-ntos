//! The pre-entry witness must come from the exact retained hosted Call and bound Reply.

const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const TICKET: &str = include_str!("../../nt-user-host/src/win32k_busy_handback.rs");
const HANDOFF: &str = include_str!("../../nt-user-host/src/root_handoff_readmission.rs");

fn body(name: &str) -> &str {
    let start = HOSTED.find(name).expect("native pre-entry boundary exists");
    let end = HOSTED[start..].find("\n}").expect("native boundary closes") + start;
    &HOSTED[start..end]
}

#[test]
fn witness_checks_original_call_and_physical_reply() {
    let exact = body("unsafe fn exact_delivered_win32k_preentry(");
    for required in [
        "REPLY_MAIN_SLOT.load", "row.delivered", "row.completion.is_some()",
        "row.released", "row.receive_settlement.is_some()", "row.root_ingress.is_some()",
        "call.can_park()", "call.message().badge()", "call.message().info()",
        "call.message().word(0) != Some(service_number)", "is_win32k_preentry_call",
        "call.admission_key()", "hosted_ingress_binding",
        "query_component_reply_binding", "ReplyBindingObservation::BoundToTarget",
    ] {
        assert!(exact.contains(required), "pre-entry witness missing {required}");
    }
    let classifier = body("fn is_win32k_preentry_call(");
    for required in [
        "label == 2", "label == nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL",
        "ssn >= crate::win32k_subsystem::WIN32K_SERVICE_BASE",
    ] {
        assert!(classifier.contains(required), "pre-entry classifier missing {required}");
    }
}

#[test]
fn witness_is_not_copyable_and_rechecks_same_admission() {
    let alias = HOSTED.find("pub(crate) type HostedWin32kPreentryTicket =")
        .expect("native pre-entry ticket alias exists");
    let alias = &HOSTED[alias..HOSTED[alias..].find(';').unwrap() + alias];
    assert!(alias.contains("win32k_busy_handback::Win32kBusyTicket<crate::HostedThreadRole>"));
    let ticket_start = TICKET.find("pub struct Win32kBusyTicket<R> {")
        .expect("pure exact-message ticket exists");
    let ticket = &TICKET[ticket_start..];
    assert!(ticket.contains("key: HandoffKey<R>"));
    assert!(!TICKET[..ticket_start].lines().last().unwrap_or_default().contains("Clone, Copy"),
        "the ticket is move-only even though its identity key is copyable");
    let key = &HANDOFF[HANDOFF.find("pub struct HandoffKey<R> {").unwrap()..];
    assert!(key.contains("admission: ExternalAdmissionKey"));
    assert!(key.contains("admission.executor() == binding.tcb"));
    assert!(key.contains("admission.admission_sequence() != 0"));
    let mint = body("pub(crate) unsafe fn mint_hosted_win32k_preentry_ticket(");
    let revalidate = body("pub(crate) unsafe fn revalidate_hosted_win32k_preentry_ticket(");
    assert!(mint.contains("exact_delivered_win32k_preentry("));
    assert!(mint.contains("HandoffKey::new(binding, admission)"));
    assert!(revalidate.contains("exact_delivered_win32k_preentry("));
    assert!(revalidate.contains("key != ticket.key()"));
    assert!(revalidate.contains("info != ticket.info()"));
    assert!(revalidate.contains("service_number != ticket.service_number()"));
}

#[test]
fn busy_deferral_requires_a_present_first_message_word() {
    let defer = body("unsafe fn defer_hosted_delivery_inner(");
    assert!(defer.contains("call.message().word(0)"),
        "a zero-word Call must not be classified from stale MR0");
    assert!(!defer.contains("call.message().registers()[0]"),
        "the busy classifier must use the received message length");
    assert!(defer.contains("if win32k.is_some() {")
        && defer.contains("is_win32k_preentry_call(call.message().info(), service_number)")
        && defer.contains("is_win32k_native_call(call.message().info(), service_number)"),
        "fault transport requires an exact ticket; ordinary busy deferral stays native-only");
}
