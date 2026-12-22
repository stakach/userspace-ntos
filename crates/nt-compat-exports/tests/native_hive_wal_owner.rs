//! Native non-SYSTEM hive publication must retain each physical effect through ACK.

#[test]
fn mounted_hive_journal_uses_retained_native_claims() {
    let source = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_native.rs");
    let start = source.find("pub(crate) unsafe fn begin_native_hive_journal(")
        .expect("mounted hive journal admission");
    let body = &source[start..];
    assert!(source.contains("claim_next_native_hive_io"));
    assert!(source.contains("mark_native_hive_io_entered"));
    assert!(source.contains("complete_native_hive_io"));
    assert!(source.contains("AsyncWalSnapshotAnchorUpdate"));
    assert!(source.contains("snapshot_storage::take_rechecked_wal_continuation"));
    assert!(source.contains("update.into_anchored_publication()"));
    assert!(source.contains("snapshot_storage::install_wal_continuation"));
    assert!(!body.contains("wal.prepare()"));
    assert!(!body.contains("wal.commit()"));
    assert!(!body.contains("update.advance()"));
    assert!(!body.contains("checkpoint_dirty_volume()"));
}

#[test]
fn mounted_hive_log_capacity_is_reserved_before_baseline_and_consumed_after_anchor() {
    let source = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_native.rs");
    let begin = source.find("pub(crate) unsafe fn begin_native_hive_journal(")
        .expect("native hive admission");
    let poll = source.find("pub(crate) unsafe fn poll_native_hive_journal(")
        .expect("native hive polling");
    let admission = &source[begin..poll];
    let reserve = admission.find("reserve_snapshot_append_by_path(")
        .expect("exact LOG create/append capacity reservation");
    let baseline = admission.find("inspect_baseline_with_reservation(")
        .expect("baseline may create a missing LOG");
    assert!(reserve < baseline, "disk-full must refuse before LOG creation or WAL effects");
    assert!(admission.contains("capacity_reservation"),
        "the retained Journal must own the capacity reservation across BUSY and effects");

    let anchor = source.find("update.into_anchored_publication()")
        .expect("durable paired anchor");
    let replay = source.find("replay_anchored_record_reserved(&journal.path, &journal.record")
        .expect("post-anchor mounted LOG append");
    assert!(anchor < replay, "the reserved append follows the durable WAL and anchor");
    let mounted = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal.rs");
    assert!(mounted.contains("replay_hive_log_wal_payload_reserved("),
        "post-anchor LOG append consumes the exact prior reservation");
    assert!(source.contains("cancel_snapshot_reservation("),
        "only a proven no-effect abort may return the capacity reservation");
    assert!(source.contains("if journal.capacity_reservation.is_some()"),
        "a retained charge cannot be discarded by successful publication");
}

#[test]
fn named_hive_replay_capacity_is_checked_before_wal_entry_on_both_routes() {
    let native = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_native.rs");
    let boot = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_boot.rs");
    let native_poll = native.split_once("pub(crate) unsafe fn poll_native_hive_journal(")
        .expect("native journal poll").1
        .split_once("pub(crate) unsafe fn native_hive_journal_has_entered_wal(")
        .expect("end of native journal poll").0;
    let boot_prepare = boot.split_once("pub(crate) unsafe fn prepare_boot_hive_journal(")
        .expect("Boot journal prepare").1
        .split_once("pub(crate) unsafe fn enter_boot_hive_journal(")
        .expect("end of Boot journal prepare").0;

    for (route, source, take, restore) in [
        ("native", native_poll, "take_rechecked_wal_continuation(",
            "restore_unentered_recheck(lease,continuation,proof,status)"),
        ("Boot", boot_prepare, "take_wal_continuation(",
            "restore_unentered(lease,token,pair,status)"),
    ] {
        let take = source.find(take).expect("take the exact paired WAL authority");
        let check = source.find(".check_named_hive_replay_capacity(")
            .expect("check the proposed named-hive replay against both durable slots");
        let region = source.find("snapshot_storage::owned_wal_region(")
            .expect("transfer the lease into the WAL range");
        let begin = source.find("wal.begin(").expect("reserve the proposed WAL record");
        assert!(take < check && check < region && region < begin,
            "{route}: the replay check must use the exact taken authority before WAL entry");

        let failure = &source[check..region];
        let end = failure.find("return Err(status);")
            .expect("known pre-entry refusal returns its restored status");
        let refusal: String = failure[..end].chars()
            .filter(|character| !character.is_whitespace()).collect();
        assert!(refusal.contains(restore),
            "{route}: return the unentered lease, WAL continuation and paired proof on refusal");
        assert!(refusal.contains("Phase::Released") && refusal.contains("Phase::Failed")
            && refusal.contains("journal.failed=Some(status);"),
            "{route}: distinguish released no-effect refusal from uncertain restoration");
        assert!(!refusal.contains("block(status)"),
            "{route}: a restored replay-capacity refusal must not block the volume");
    }
}

#[test]
fn boot_named_hive_live_capacity_is_retained_before_wal_and_consumed_after_anchor() {
    let source = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_boot.rs");
    let begin = source.split_once("pub(crate) unsafe fn begin_boot_hive_journal(")
        .expect("Boot admission").1.split_once("fn restore_unentered(")
        .expect("end of Boot admission").0;
    let reserve = begin.find("reserve_snapshot_append_by_path(")
        .expect("Boot must reserve live CREATE and append capacity before provisional effects");
    let baseline = begin.find("inspect_baseline_with_reservation(")
        .expect("Boot baseline must consume the exact reserved CREATE portion");
    assert!(reserve < baseline && begin.contains("capacity_reservation"));
    let entered = source.split_once("pub(crate) unsafe fn enter_boot_hive_journal(")
        .expect("Boot entry").1.split_once("pub(crate) unsafe fn abort_unentered_boot_hive_journal(")
        .expect("end of Boot entry").0;
    let anchor = entered.find("into_anchored_publication()")
        .expect("exact durable anchor receipt");
    let replay = entered.find("replay_anchored_record_reserved(")
        .expect("Boot live replay must consume its retained append reservation");
    assert!(anchor < replay);
    let normalized: String = entered[replay..].chars().filter(|character| !character.is_whitespace()).collect();
    assert!(normalized.contains("&mutjournal.capacity_reservation"));
    assert!(!entered.contains("replay_anchored_record("), "unreserved live replay must not follow a physical marker");
    let install = source.split_once("pub(crate) unsafe fn install_boot_hive_publication(")
        .expect("Boot install").1;
    assert!(install.contains("capacity_reservation.is_some()"), "successful publication cannot discard a live charge");
}
