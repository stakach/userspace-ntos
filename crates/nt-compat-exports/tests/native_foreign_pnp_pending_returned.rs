//! A retained foreign PDO START can complete before its original IoCallDriver returns.
//! Its upper completion routine must still observe that the lower dispatch returned pending.

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn accepted_pending_foreign_start_marks_the_unwound_lower_frame() {
    let forward = SOURCE
        .split_once("if forwarded_minor == nt_pnp_abi::IRP_MN_START_DEVICE as u64")
        .expect("native START forwarding")
        .1;
    let foreign = forward
        .split_once("if foreign != 0 {")
        .expect("foreign PDO START path")
        .1
        .split_once("let (_, result, handled")
        .expect("root PDO fallback")
        .0;
    let accepted = foreign
        .find("if accepted == 0 {")
        .expect("admission refusal");
    let pending = foreign
        .find("if status as u32 == STATUS_PENDING {")
        .expect("an accepted pending lower dispatch must be recognized");
    let mark = foreign[pending..]
        .find("mark_forwarded_stack_pending_returned(next)")
        .map(|offset| offset + pending)
        .expect("the forwarded lower frame must retain pending before unwinding");
    let complete = foreign
        .find("complete_hosted_irp(irp)")
        .expect("source IRP unwind");
    let ack = foreign
        .find("let (ack_label, ack_status")
        .expect("lower completion ACK");
    assert!(accepted < pending && pending < mark && mark < complete && complete < ack);
    let helper = SOURCE
        .split_once("unsafe fn mark_forwarded_stack_pending_returned(next: u64) {")
        .expect("shared pending-returned stack helper")
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    assert!(helper.contains("next + WDM_X64_IO_STACK_CONTROL_OFFSET"));
    assert!(helper.contains("read_unaligned(control) | WDM_X64_SL_PENDING_RETURNED"));
    assert!(
        foreign[ack..].contains("return status as u32 as i32;"),
        "the original pending dispatch result remains distinct from terminal IoStatus"
    );
}
