//! The live class-name proof must describe entered effects on one retained dispatch.

const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const OUTPUT: &str = include_str!("../../../components/ntos-executive/src/win32k_staged_output.rs");
const TERMINAL: &str = include_str!("../../../components/ntos-executive/src/component_terminal.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source.split_once(start).expect(start).1.split_once(end).expect(end).0
}

#[test]
fn park_receipt_requires_admitted_provider_wait_and_retained_class_plan() {
    let handoff = between(SERVICE, "unsafe fn admit_pending_win32k_dispatch(",
        "unsafe fn process_completed_user_callback_outer_dispatch(");
    assert!(handoff.contains("provider_wait_admitted"),
        "a generic parked/callback flag cannot prove the provider-wait path");
    let park = between(SYSCALL, "if dispatch_entered && (handoff.parked || callback_suspended) {",
        "if handoff.parked { sc.redirected_user_callback = true; }");
    assert!(park.contains("StagedOutput::ClassName")
        && park.contains("retain_parked(")
        && park.contains("context.dispatch_id, plan")
        && park.contains("provider_wait_admitted")
        && park.contains("class_output_receipt"),
        "park receipt must follow exact provider admission and successful plan retention");
}

#[test]
fn completion_receipts_use_authenticated_return_and_captured_bytes_before_settlement() {
    let output = between(OUTPUT, "pub(crate) unsafe fn class_output_capture_receipt(",
        "pub(crate) unsafe fn copy_back_completed(");
    assert!(output.contains("parked().inspect(dispatch_id)")
        && output.contains("StagedOutput::ClassName")
        && output.contains("ClassStringOutput::prepare")
        && output.contains("fnv1a64"),
        "capture receipt must hash validated retained bytes, including their UTF-16 NUL");
    let terminal = between(TERMINAL, "unsafe fn process_output(", "unsafe fn retire_reply(");
    let authentication = terminal.find("returned.completes(dispatch.status)")
        .expect("authenticated physical handler return");
    let capture = terminal.find("class_output_capture_receipt(")
        .expect("existing retained output snapshot");
    let settlement = terminal.find("process_completed_user_callback_outer_dispatch(")
        .expect("actual client copyback");
    let final_receipt = terminal.rfind("class_output_receipt(")
        .expect("settled copyback receipt");
    assert!(authentication < capture && capture < settlement && settlement < final_receipt,
        "capture and copyback receipts must follow their actual authority and effects");
    assert!(terminal.contains("CompletedEffect::Settled"),
        "a successful terminal alone does not prove caller output was written");
}

#[test]
fn reply_receipt_follows_the_positive_native_delivery_ack() {
    let drain = TERMINAL.split_once("pub(super) unsafe fn drain(").expect("terminal drain").1;
    let send = drain.find("reply_parked_syscall(reply_cap, payload.status)")
        .expect("physical Reply attempt");
    let acknowledged = send + drain[send..]
        .find(".record_terminal_stage(&mut attempt, reply_object, outcome)")
        .expect("one-shot terminal acknowledgement after Reply");
    let receipt = drain.rfind("class_output_receipt(")
        .expect("acknowledged class output Reply receipt");
    assert!(send < acknowledged && acknowledged < receipt,
        "a pre-send intent or provider completion is not a physical Reply acknowledgement");
    assert!(drain.contains("!continuation.return_target.is_abandoned()"),
        "abandoned callers never receive a native Reply");
}
