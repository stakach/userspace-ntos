//! An ordinary GUI copyout can encounter the provider-pool lock while its physical Call is
//! bound to the Reply. The returned pump must be transferred to a durable owner before the
//! shared-page settlement and outer syscall return paths can run.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");

#[test]
fn ordinary_gui_pool_busy_retains_the_returned_pump_before_page_settlement() {
    let returned = GLUE.find("pr = match transfer_initial_standard_pump(")
        .expect("initial standard pump return handoff");
    let settlement = GLUE[returned..].find("settle_pump_page(dispatch, client, &pr, b\"funnel\")")
        .expect("initial pump page settlement") + returned;
    let handoff = &GLUE[returned..settlement];
    assert!(handoff.contains("gui_copyout_pending")
        && handoff.contains("retain_ordinary_gui_copyout"),
        "ordinary GUI Busy must transfer the original pump and Reply to a durable owner before page settlement");
    assert!(handoff.find("retain_ordinary_gui_copyout")
        .is_some_and(|retained| retained < handoff.find("settle_pump_page").unwrap_or(usize::MAX)),
        "the physical Reply owner must be recorded before the page can park");
}

#[test]
fn ordinary_gui_reply_waits_for_exact_page_and_never_recopies_after_entry() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");
    let source = std::fs::read_to_string(path)
        .expect("ordinary GUI copyout has a durable Pending/Ready owner");
    assert!(source.contains("effect_entered") && source.contains("gui_copyout_pending")
        && source.contains("resume_gui_copyout_capture"),
        "the original packet and Reply must survive Busy, while entered mapping cannot be retried");
    assert!(source.contains("capture_state != crate::spawn_hosts::GuiCopyoutCaptureState::BusyNoEffect")
        && source.contains("quarantine"),
        "an uncertain capture must retain and fence the original owner");
    let page = source.find("admit_exact_reply")
        .expect("exact physical shared-page authority before GUI Reply");
    let claim = source.find("claim_gui_copyout_reply")
        .expect("certify the SEH lease before entering the Reply gate");
    let entered = source.find("row.reply_gate.begin_reply()")
        .expect("fence the original Reply before entering the native continuation");
    let reply = source.find("component_pump_continue_claimed_gui_copyout_reply")
        .expect("one-use claimed GUI Reply and receive continuation");
    assert!(page < claim && claim < entered && entered < reply,
        "exact page, no-effect claim, and entered gate must precede physical Reply in order");
}
