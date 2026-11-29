//! A SEH lease refusal happens before physical GUI Reply; it must not consume that Reply.

const OWNER: &str = include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

#[test]
fn ordinary_gui_claims_seh_before_marking_reply_entered() {
    let begin = OWNER.find("pub(crate) unsafe fn resume_capture_and_reply(").unwrap();
    let end = OWNER[begin..].find("pub(crate) unsafe fn next_retry(").unwrap() + begin;
    let body = &OWNER[begin..end];
    let claim = body.find("claim_gui_copyout_reply(")
        .expect("claim the no-effect SEH lease before entering the Reply gate");
    let entered = body.find("row.reply_gate.begin_reply()")
        .expect("retain a one-shot Reply fence before the native Reply");
    let consume = body.find("component_pump_continue_claimed_gui_copyout_reply(")
        .expect("only the claimed lease may enter native Reply/receive");
    assert!(claim < entered && entered < consume);
    assert!(body.contains("GuiCopyoutClaimError::BusyNoEffect"));
    assert!(body.contains("settle_pump_page("));
    assert!(body.contains("row.page_restored = false"));
}
