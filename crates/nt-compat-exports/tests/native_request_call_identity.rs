//! A native Call dispatches only on the request captured from that exact Call (#731).
//!
//! The predicate itself is `nt_syscall_abi::native_call_request_admitted`, tested in that
//! crate. Pin that root's syscall admission feeds it the delivered Call as its ingress row
//! retains it, never the live message registers alone.

const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const HOSTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

#[test]
fn syscall_admission_compares_the_request_with_the_delivered_row() {
    let admission = SYSCALL
        .split_once("if native_call_transport && crate::spawn_hosts::shared_ingress::owner::runtime::with_delivered_call_message(")
        .expect("native admission reads the delivered row")
        .1
        .split_once("return ControlFlow::Break(lp.reject_hosted_ingress());")
        .unwrap()
        .0;
    assert!(admission.contains("local().reply_main_slot.load(Ordering::Relaxed), lp.msg.badge,"));
    assert!(admission.contains("ev.native_ingress_request.as_ref(), call.info(), |index| call.word(index))"));
    assert!(admission.contains(") != Some(true) {"), "a missing or ambiguous row refuses");
    assert_eq!(SYSCALL.matches("native_call_request_admitted(").count(), 1);
    assert!(!SYSCALL.contains("request.word(0) != Some(raw_external_ssn)"));
}

#[test]
fn the_delivered_row_read_is_exact_and_has_no_effect() {
    let read = HOSTED
        .split_once("pub(crate) unsafe fn with_delivered_call_message<R>(")
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    assert!(read.contains("crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != reply"));
    assert!(read.contains(
        "row.binding.badge == badge && row.delivered && !row.released && row.completion.is_none()"));
    assert!(read.contains("if rows.next().is_some() {\n        return None;"), "two rows are ambiguous");
    assert!(read.contains(".filter(|call| call.reply() == reply)?"));
    assert!(!read.contains("&mut"), "the read changes no row");
}
