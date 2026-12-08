//! A nested GUI Reply may reenter owner admission while its physical Reply remains retained.
//! The owner table is movable, so the native claim and Reply cannot hold a row borrow.

const OWNER: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");

#[test]
fn nested_gui_reply_fences_reentry_and_reacquires_its_row_after_native_effects() {
    let start = OWNER.find("while let Some(reply) = pump.gui_copyout_reply")
        .expect("nested GUI Reply loop");
    let end = OWNER[start..].find("unsafe fn record_nested_receive(")
        .expect("nested receive result") + start;
    let body = &OWNER[start..end];
    let fence = body.find("row.gui_copyout_in_flight = true;")
        .expect("one-shot fence before native claim");
    let claim = body.find("claim_gui_copyout_reply(")
        .expect("physical Reply claim");
    let record = body.find("row.quarantined_parent_pump = Some(pump);")
        .expect("durable original pump before native Reply");
    let reply = body.find("resume_nested_gui_copyout_reply(*pending, pump, claim)")
        .expect("native Reply and receive continuation");
    assert!(fence < claim && claim < record && record < reply);
    assert!(body.contains("row.gui_copyout_in_flight = false;"),
        "Busy or acknowledged continuation must release the in-flight fence");
    assert!(OWNER.contains("|| row.gui_copyout_in_flight"),
        "reentrant execution must refuse the same ticket before entering another effect");
}

#[test]
fn acknowledged_followup_reply_stays_durable_across_the_next_page_probe() {
    let start = OWNER.find("while let Some(reply) = pump.gui_copyout_reply")
        .expect("nested GUI Reply loop");
    let end = OWNER[start..].find("unsafe fn record_nested_receive(")
        .expect("nested receive result") + start;
    let body = &OWNER[start..end];
    let acknowledged = body.find("Ok(next) => {")
        .expect("acknowledged receive continues with a new pump");
    let followup = &body[acknowledged..];
    assert!(followup.contains("if pump.gui_copyout_reply.is_some() {")
        && followup.contains("row.pending_gui_copyout = Some(pump);"),
        "a second ready Reply must be retained before the next shared-page probe");
    assert!(followup.contains("row.gui_copyout_in_flight = true;"),
        "the first pass must fence reentry throughout its ready-Reply chain");
}

#[test]
fn nested_receive_retains_pump_before_final_page_capture() {
    let start = OWNER.find("let mut next = *pending;")
        .expect("final nested receive snapshot");
    let end = OWNER[start..].find("NestedRestorePassOutcome::ResultRetained")
        .expect("result retirement") + start;
    let body = &OWNER[start..end];
    let hold = body.find("row.quarantined_parent_pump = Some(pump);")
        .expect("entered pump must be durable before final page capture");
    let capture = body.find("try_capture_exact_shared_resume_snapshot(")
        .expect("final physical page capture");
    assert!(hold < capture);
}
