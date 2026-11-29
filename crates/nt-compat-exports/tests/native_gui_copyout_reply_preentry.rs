//! A GUI Reply's SEH lease is claimed before the outer owner enters its one-use Reply gate.
//! A refused lease is a certified no-Reply result and keeps the original ready pump retryable.

const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const OWNER: &str = include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

#[test]
fn gui_reply_claims_seh_before_the_one_use_reply_gate() {
    let claim = PUMP.find("fn claim_gui_copyout_reply(")
        .expect("GUI continuation exposes a certified pre-entry SEH claim");
    let claimed = PUMP[claim..].find("SehLease::claim")
        .expect("GUI preflight reserves the exact SEH route before physical Reply");
    let continuation = PUMP.find("fn component_pump_continue_claimed_gui_copyout_reply(")
        .expect("GUI continuation consumes the preclaimed lease exactly once");
    assert!(claim + claimed < continuation,
        "SEH lease refusal must be known before the Reply continuation can enter");

    let owner_claim = OWNER.find("claim_gui_copyout_reply(")
        .expect("ordinary owner claims SEH before entering its Reply gate");
    let gate = OWNER[owner_claim..].find("reply_gate.begin_reply()")
        .expect("ordinary owner records Reply entry before the native send") + owner_claim;
    let native = OWNER[owner_claim..].find("component_pump_continue_claimed_gui_copyout_reply(")
        .expect("ordinary owner consumes the exact preclaimed lease") + owner_claim;
    assert!(owner_claim < gate && gate < native,
        "SEH refusal must keep the original Ready owner; an admitted Reply stays one-use");
}

#[test]
fn gui_reply_claim_and_continuation_keep_the_original_dispatch_generation() {
    let claim_start = PUMP.find("pub(crate) unsafe fn claim_gui_copyout_reply(").unwrap();
    let claim_end = PUMP[claim_start..].find("pub(crate) unsafe fn component_pump_continue_claimed_gui_copyout_reply(").unwrap() + claim_start;
    let claim = &PUMP[claim_start..claim_end];
    assert!(claim.contains("expected_dispatch: nt_component_suspension::LaneDispatchIdentity"));
    assert!(claim.contains("runtime::dispatch(route).ok() != Some(expected_dispatch)"));
    assert!(claim.contains("dispatch: expected_dispatch"));

    let continuation = &PUMP[claim_end..];
    let physical = continuation.find("component_pump_continue_receive_half_scoped(").unwrap();
    assert!(continuation[..physical].contains("runtime::dispatch(route).ok() != Some(claim.dispatch)"),
        "a replaced lane cannot inherit a retained GUI Reply after the SEH lease is claimed");
}
