//! The nested directory broker must prove the selected publication's exact effect owner (#607).

const BROKER: &str = include_str!("../../../components/ntos-executive/src/provider_directory_broker.rs");
const DIRECTORY: &str = include_str!("../../../components/ntos-executive/src/exec_directory_object.rs");

fn body_after<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let open = source[start..].find('{').expect("function body") + start;
    let mut depth = 0usize;
    for (offset, byte) in source[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[open + 1..open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unclosed function body for {signature}")
}

#[test]
fn nested_pass_classifies_selected_publication_beside_all_effect_rows() {
    let pass = body_after(BROKER, "pub(crate) unsafe fn redrive_nested_ready_outcome(");
    assert!(pass.matches("publication_snapshot(").count() >= 2,
        "capture publication ownership before and after the selected native pass");
    assert!(pass.matches("effect_snapshot(").count() >= 2,
        "a pending publication must not hide another uncertain directory effect");
    assert!(pass.contains("nested_child_redrive_for_owned_publication_rows("),
        "use the tested exact-owner publication policy at the native parent boundary");
    assert!(!pass.contains("uncertain_publication_before || uncertain_publication_after"),
        "retryable publication is a scheduler predicate, not proof of an uncertain effect");
}

#[test]
fn publication_snapshot_attests_backing_effect_and_physical_reply() {
    let snapshot = body_after(BROKER, "fn publication_snapshot(");
    assert!(snapshot.contains("broker.pending")
        && snapshot.contains("canonical_publication_receipt("),
        "snapshot every retained publication through the canonical backing, not its broker phase alone");
    assert!(snapshot.contains("retained_service_reply_owned_phase("),
        "an exact parked or acknowledged Reply must be checked for every publication row");

    let receipt = body_after(DIRECTORY, "fn canonical_publication_receipt(");
    assert!(receipt.contains("self.canonical_directories")
        && receipt.contains("staged.canonical_publish")
        && receipt.contains("retry_without_effect()")
        && receipt.contains("pending_effect()"),
        "a broker CanonicalPending phase can be BusyNoEffect or a native PendingEffect");
    assert!(receipt.contains("reserved_for_publish(")
        && (receipt.contains("pending_publish(")
            || receipt.contains("pending_publish_identity(")),
        "certify both the no-effect reserved row and the exact pending native request");
}

#[test]
fn busy_to_native_pending_is_progress_without_replaying_or_quarantining_parent() {
    let redrive = body_after(BROKER, "unsafe fn redrive_one(");
    let pending = redrive.rsplit_once("if work.phase == PublishPhase::CanonicalPending {")
        .map(|(_, tail)| tail).expect("canonical pending publication branch");
    let arm = pending.split_once("DirectoryPublishProgress::Pending =>")
        .map(|(_, tail)| tail).expect("pending canonical response");
    let arm = arm.trim_start();
    assert!(arm.starts_with('{'), "pending response needs a state-aware branch");
    let arm = body_after(arm, "{");
    assert!(arm.contains("canonical_publication_receipt(")
        && arm.contains("PendingEffect")
        && arm.contains("return true"),
        "newly admitted exact canonical request is progress; a stationary pending poll remains owned");
}
