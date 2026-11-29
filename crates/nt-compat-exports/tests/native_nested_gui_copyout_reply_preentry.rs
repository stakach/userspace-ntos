//! Nested GUI Reply ownership must distinguish SEH admission refusal from Reply entry.
//! A certified no-effect claim refusal keeps the exact ready pump for a later page-safe retry.

const NESTED: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");

#[test]
fn nested_gui_reply_claims_seh_before_fencing_the_original_reply() {
    let path = NESTED.find("while let Some(reply) = pump.gui_copyout_reply")
        .expect("nested owner retains a ready GUI reply");
    let body = &NESTED[path..];
    let claim = body.find("claim_gui_copyout_reply(")
        .expect("nested owner claims SEH before a one-shot Reply");
    let fence = body.find("row.quarantined_parent_pump = Some(pump)")
        .expect("nested owner fences the Reply before native entry");
    assert!(claim < fence,
        "a no-effect SEH refusal must leave the ready Reply retryable in its retained row");
    assert!(body.contains("GuiCopyoutClaimError::BusyNoEffect")
        && body.contains("row.pending_gui_copyout = Some(pump)"),
        "nested BusyNoEffect must retain the same ready pump rather than quarantine it");
    assert!(RECEIVE.contains("component_pump_continue_claimed_gui_copyout_reply"),
        "nested Reply wrapper must consume the exact preclaimed SEH lease after page admission");
}
