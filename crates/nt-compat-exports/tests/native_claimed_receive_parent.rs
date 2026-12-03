//! #612: a selected Receive must keep its move-only page claim in the physical Parent row.
//! The pure owner tests exercise phase transitions; these checks bind them to native storage.

const NESTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const AUTHORITY: &str =
    include_str!("../../../components/ntos-executive/src/win32k_shared_page_authority.rs");

fn section<'a>(start: &str, end: &str) -> &'a str {
    let first = NESTED.find(start).expect("native start boundary");
    let last = NESTED[first..].find(end).expect("native end boundary") + first;
    &NESTED[first..last]
}

#[test]
fn physical_parent_owns_claim_and_preallocated_transfer_before_settlement() {
    let parent = section("struct Parent {", "/// Retained with the physical Reply");
    assert!(parent.contains("claimed_receive: Option<ClaimedReceiveOwner<ReceiveResources>>"));
    let install = section("fn install_receive_resources(", "/// Transfer the one-shot child receipt");
    assert!(install.contains("parent.claimed_receive = Some(ClaimedReceiveOwner::new(key, resources))"));
    let settled = section("fn consume_receive_settlement(", "/// Memory-only use of the sealed permit");
    assert!(settled.contains("claimed_receive.child_settled("));
}

#[test]
fn physical_restore_retains_claim_until_page_acknowledges() {
    let stages = section("unsafe fn restore_stages(", "/// Persist recovery authority");
    assert!(stages.contains("RestoreOwner::ClaimedReceive"));
    assert!(stages.contains("parent.phase = ParentPhase::ReceiveParentRestored"));
    let borrowed = section("fn with_restored_receive_page_claim<", "/// After a positive page effect");
    assert!(borrowed.contains("claimed_resource(key)"));
    let ack = section("fn take_and_ack_restored_receive_resources(", "fn quarantine_receive_page_restore(");
    assert!(ack.contains("acknowledge_restored_page(key)"));
    assert!(ack.contains("rows[ticket.index] = None"));
}

#[test]
fn ordinary_redrive_cannot_consume_a_claimed_receive() {
    let ordinary = section("fn ordinary_row(", "/// The `Drop` half");
    assert!(ordinary.contains("parent.claimed_receive.is_none()"));
    let mark = section("fn mark_restore_pending(", "unsafe fn mark_undelivered_root_restore_pending(");
    assert!(mark.contains("parent.claimed_receive.is_some()"));
}

#[test]
fn failed_preclaim_rollback_retains_the_exact_page_claim() {
    let begin = AUTHORITY.find("fn claim_parked_receive(").unwrap();
    let end = AUTHORITY[begin..].find("pub(crate) fn acknowledge_restore(").unwrap() + begin;
    let claim = &AUTHORITY[begin..end];
    assert!(claim.contains("retain_fenced_receive_claim(claim)"),
        "a failed exact rollback may not drop the move-only Restoring claim");
    assert!(AUTHORITY.contains("static mut FENCED_RECEIVE_CLAIM: Option<ReceivePageClaim>"));
}

#[test]
fn claimed_restore_stage_is_observed_only_for_exact_pending_parent() {
    let stage = section("fn claimed_receive_restore_step(", "/// Terminal mismatch");
    assert!(stage.contains("ticket_matches(ticket, parent)"));
    assert!(stage.contains("parent.phase != ParentPhase::RestorePending"));
    assert!(stage.contains("owner.key() != key"));
    assert!(stage.contains("ClaimedReceivePhase::ParentRestorePending"));
    assert!(stage.contains("parent.physical.restore_step()"));
}

#[test]
fn terminal_claimed_parent_quarantine_keeps_resources_in_exact_row() {
    let quarantine = section("fn quarantine_claimed_receive_parent(", "/// Borrow the exact claim");
    assert!(quarantine.contains("ticket_matches(ticket, parent)"));
    assert!(quarantine.contains("let key = owner.key()"));
    assert!(quarantine.contains("parent.phase = ParentPhase::Quarantined"));
    assert!(!quarantine.contains("claimed_receive.take()"));
    assert!(!quarantine.contains("rows[ticket.index] = None"));
}
