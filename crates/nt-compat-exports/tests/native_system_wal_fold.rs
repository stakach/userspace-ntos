//! Native v2 SYSTEM checkpoint keeps one physical reserve through fold and reclamation.

use std::path::Path;

fn source(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

#[test]
fn draining_route_defers_system_fold_before_snapshot_io() {
    let fold = source("writable_fs/system_wal_fold.rs");
    let entry = &fold[fold.find("pub(crate) unsafe fn fold_system_wal_if_dirty(").unwrap()..];
    let draining = entry.find("Some(BlockSourceKind::Draining)")
        .expect("storage handoff must explicitly defer a new fold");
    let defer = entry[draining..]
        .find("return Err(nt_fs::STATUS_DEVICE_NOT_READY)")
        .expect("handoff is a retryable condition, not a failed fold") + draining;
    assert!(defer < entry.find("ensure_mounted()?").unwrap()
        && defer < entry.find("prepare_fold_admission(BlockSourceKind::Boot,").unwrap(),
        "the initial draining route must refuse before mounting or beginning admission");
    let retry = &fold[fold.find("unsafe fn retry_pre_capacity_fold()").unwrap()
        ..fold.find("fn observe_fold_manifest(").unwrap()];
    assert!(retry.find("Some(BlockSourceKind::Draining)").unwrap()
        < retry.find("snapshot_storage::acquire()").unwrap(),
        "a retained pre-capacity checkpoint must not acquire the reserve during drain");
    let observe = &fold[fold.find("fn observe_fold_manifest(").unwrap()
        ..fold.find("unsafe fn prepare_fold_admission(").unwrap()];
    assert!(observe.contains("BlockSourceKind::Boot => snapshot_storage::peek_wal_continuation(lease)")
        && observe.contains("BlockSourceKind::Native => snapshot_storage::cached_wal_manifest(lease)")
        && observe.contains("BlockSourceKind::Draining => Err(nt_fs::STATUS_DEVICE_NOT_READY)"),
        "only the Boot route may peek the synchronous continuation");
    let prepare = &fold[fold.find("unsafe fn prepare_fold_admission(").unwrap()
        ..fold.find("pub(crate) unsafe fn fold_system_wal_if_dirty(").unwrap()];
    assert!(prepare.find("exec_block_route_kind(mount) != Some(route)").unwrap()
        < prepare.find("observe_fold_manifest(").unwrap(),
        "new admission must authenticate the route before observing the reserve");
    let service = source("service_sec_image.rs");
    let retry = &service[service.find("fn maybe_fold_system_wal()").unwrap()..];
    assert!(retry.contains("SYSTEM_WAL_FOLD_DUE.store(true")
        && retry.contains("SYSTEM_WAL_FOLD_RETRY_100NS.store("),
        "a deferred fold must retain demand for the native route");
}

#[test]
fn v2_fold_owns_cm_checkpoint_and_exact_reserve_until_two_slots_and_rollover() {
    let fold = source("writable_fs/system_wal_fold.rs");
    let native = source("writable_fs/system_wal_fold/native.rs");
    let entry = &fold[fold.find("pub(crate) unsafe fn fold_system_wal_if_dirty(").unwrap()..];
    assert!(entry.find("BlockSourceKind::Native").unwrap()
        < entry.find("ensure_mounted()?").unwrap(),
        "native cutover must enter the retained fold before any synchronous mount I/O");
    let stage = &native[native.find("unsafe fn advance_recheck()").unwrap()
        ..native.find("pub(super) unsafe fn fold_system_wal_native(").unwrap()];
    assert!(stage.contains("take_rechecked_wal_continuation(id)")
        && stage.contains("FileSystem::from_volume_snapshot(baseline.as_slice())")
        && stage.contains("stage_prepared_checkpoint(&mut staged, &prepared)")
        && stage.contains("CapturedSnapshot::capture(&lease, &staged)")
        && stage.contains("cursor: Some(Cursor::First(commit))"),
        "the exact rechecked lease must retain a private prepared image for native writes");
    assert!(!stage.contains("apply_prepared_checkpoint(fs,"),
        "pending native effects must not expose the prepared SYSTEM image in the live overlay");
    let complete = &native[native.find("pub(crate) unsafe fn complete(").unwrap()
        ..native.find("fn stall(").unwrap()];
    let first = complete.find("Cursor::First(commit) =>").unwrap();
    let reused = complete[first..].find("finish_with_payload_and_paired_proof()").unwrap() + first;
    let second = complete.find("Cursor::Second(commit) =>").unwrap();
    let rollover = complete.find("AsyncWalEpochRollover::admit(").unwrap();
    let ready = complete.find("Cursor::Rollover(cursor) =>").unwrap();
    assert!(first < reused && reused < second && second < rollover && rollover < ready,
        "both slots must use the same owned capture before optional rollover");
    assert!(stage.contains("AsyncSnapshotCommit::new_from_rechecked_pair(")
        && complete.contains("AsyncSnapshotCommit::new_from_verified_pair(")
        && complete.contains("publish_ready(active, None, pair)")
        && complete.contains("publish_ready(active, Some(next), pair)"),
        "small and rollover folds must retain the exact pair until CM acknowledgement");
    let acknowledge = &fold[fold.find("unsafe fn acknowledge_retained()").unwrap()..];
    assert!(native.contains("phase: Phase::Acknowledging")
        && acknowledge.contains("config_manager_acknowledge_system_hive_checkpoint(prepared)")
        && acknowledge.contains("install_retained()"),
        "the CM ACK follows native proof completion while FOLD_WORK owns the lease");
    let release = &native[native.find("fn release_unwritten_fold(").unwrap()..];
    assert_eq!(native.matches("config_manager_abort_system_hive_checkpoint(").count(), 1);
    assert!(release[..release.find("\n}\n").unwrap()]
        .contains("config_manager_abort_system_hive_checkpoint("));
    assert_eq!(native.matches("match release_unwritten_fold(").count(), 1,
        "only a fold that wrote nothing can abandon its CM checkpoint");
}

#[test]
fn uncertain_fold_keeps_owner_and_dirty_state_for_boot_recovery() {
    let fold = source("writable_fs/system_wal_fold.rs");
    let native = source("writable_fs/system_wal_fold/native.rs");
    assert!(fold.contains("WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED"));
    assert!(fold.contains("SNAPSHOT_PUBLICATION.fail_fold()"));
    assert!(fold.contains("FOLD_WORK"));
    assert!(fold.contains("core::mem::forget") || fold.contains("Phase::Blocked"),
        "uncertain effects cannot drop the exact lease");
    assert!(native.contains("Work::Stalled") && native.contains("active.failed = true")
        && native.contains("block(nt_fs::STATUS_DEVICE_NOT_READY)"),
        "native uncertainty must retain the exact lease and leave dirty work visible");

    let writable = source("writable_fs.rs");
    assert!(writable.contains("mod system_wal_fold;"));
    assert!(writable.contains("fold_system_wal_if_dirty"),
        "flush policy needs a narrow fold entry point");
}

#[test]
fn wal_fold_only_deadline_cannot_be_skipped_before_blocking_receive() {
    let timer = source("timer_deadline.rs");
    assert!(timer.contains("service_sec_image::system_wal_fold_next_deadline()"),
        "the unified timer selector must retain the WAL-fold deadline");

    let resume = source("component_resume.rs");
    let preflight = resume
        .split_once("unsafe fn reconcile_runtime(")
        .and_then(|(_, rest)| rest.split_once("unsafe fn drain_terminals("))
        .map(|(body, _)| body)
        .expect("outer receive timer preflight");
    let after_reconciliation = preflight
        .split_once("reconcile_demand(&handler.pm, now);")
        .map(|(_, body)| body)
        .expect("component demand reconciliation");
    let before_selection = after_reconciliation
        .split_once("Some(delay_timer_rearm_at(handler, nt_time_snapshot_at(now)))")
        .map(|(body, _)| body)
        .expect("canonical timer selection before receive");
    assert!(!before_selection.contains("return None"),
        "an incomplete demand shortcut must not skip the canonical timer selector");
}

#[test]
fn pending_cm_ack_redrives_before_generic_snapshot_or_timer_gate() {
    let fold = source("writable_fs/system_wal_fold.rs");
    assert!(fold.contains("system_wal_fold_ack_pending()"));
    assert!(fold.contains("Phase::Acknowledging"));
    let writable = source("writable_fs.rs");
    assert!(writable.contains("system_wal_fold_ack_pending"));

    let service = source("service_sec_image.rs");
    let start = service.find("fn finalize_service_loop_work(").unwrap();
    let body = &service[start..];
    let pending = body.find("system_wal_fold_ack_pending()").expect("pending ACK gate");
    let redrive = body.find("fold_system_wal_if_dirty(").expect("exact ACK redrive");
    let generic = body.find("checkpoint_dirty_volume()").expect("generic snapshot");
    assert!(pending < redrive && redrive < generic,
        "an ACK held under the reserve must redrive before generic snapshot acquisition");
    let early = &body[pending..generic];
    assert!(early.contains("SYSTEM_WAL_FOLD_RETRY_100NS.store(")
        && early.contains("monotonic_time_100ns().saturating_add(SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS)")
        && early.contains("rearm_registered_active_delay_timer()"),
        "a refused ACK must move its timer deadline forward instead of rearming a past deadline");
}

#[test]
fn completed_native_fold_can_advance_inside_the_active_irp_pump() {
    let pump = source("component_shared_pump.rs");
    let start = pump.find("pub(super) unsafe fn receive(")
        .expect("active component Receive pump");
    let body = &pump[start..];
    let loop_start = body.find("loop {").expect("retained Receive loop");
    let pass_call = body.find("nested_root_progress_pass(&NestedProgressHost::pump(ch, route))")
        .expect("nested root progress under held parent");
    let next_message = body.find("take_own_call(ch, route)")
        .expect("blocking Receive frontier");
    assert!(loop_start < pass_call && pass_call < next_message);
    let pass = source("nested_root_progress.rs");
    let mutation = pass.find("crate::registry_mutation_work::redrive_provider()")
        .expect("CM mutation redrive under held parent");
    let progress = pass.find("redrive_retained_system_wal_fold_after_native_completion()")
        .expect("exact folded checkpoint continuation under held parent");
    assert!(progress < mutation,
        "the folded checkpoint must release CM's writer before a BUSY mutation retries or the active IRP pump waits");
    assert!(!body[loop_start..pass_call].contains("finalize_service_loop_state(")
        && !pass[..mutation].contains("finalize_service_loop_state("),
        "the active IRP pump must not run the generic provider/filesystem finalizer");
}

#[test]
fn overdue_wal_fold_progresses_at_nested_receive_boundary_without_timer_storm() {
    let main = source("main.rs");
    let timer = &main[main.find("unsafe fn delay_timer_drain_due_work(").unwrap()..];
    let drain = &timer[..timer.find("pub(crate) unsafe fn delay_timer_drain_overdue_without_badge(").unwrap()];
    assert!(drain.contains("record_due_system_wal_fold(now_100ns)"),
        "timer delivery records fold demand before its caller rearms");

    let pump = source("component_shared_pump.rs");
    let body = &pump[pump.find("pub(super) unsafe fn receive(").unwrap()..];
    let pass_call = body.find("nested_root_progress_pass(&NestedProgressHost::pump(ch, route))")
        .expect("nested receiver must run the nested root progress pass");
    let next_message = body.find("take_own_call(ch, route)")
        .expect("next blocking receive");
    assert!(pass_call < next_message,
        "a retained IRP pump must advance the fold before it blocks for another message");
    let pass = source("nested_root_progress.rs");
    let fold = pass.find("service_due_system_wal_fold()")
        .expect("nested receiver must service a due SYSTEM WAL fold");
    let narrow = &pass[pass.find("let wal_fold_pending").unwrap()..fold];
    assert!(narrow.contains("host.bracket("),
        "the fold must run inside the host's park/restore bracket");
    let host = &pass[pass.find("    unsafe fn bracket<R>(").unwrap()..];
    let host = &host[..host.find("service()").unwrap()];
    assert!(host.contains("runtime::nested::park_current()"),
        "the fold must run with its physical Receive parent parked");

    let service = source("service_sec_image.rs");
    let deadline = &service[service.find("pub(crate) fn system_wal_fold_next_deadline()").unwrap()..];
    assert!(deadline.find("SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire)").unwrap()
        < deadline.find("wal_fold_cadence::next_background_fold_deadline").unwrap(),
        "pending fold demand must replace the past deadline with a retry deadline");
    let wake = &service[service.find("pub(crate) fn record_due_system_wal_fold(").unwrap()..];
    assert!(wake.contains("now_100ns.saturating_add(SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS)")
        && wake.contains("SYSTEM_WAL_FOLD_RETRY_100NS.store("),
        "a busy CM must retain a bounded future retry without a minimum-shot IRQ storm");
    let entry = &service[service.find("pub(crate) fn service_due_system_wal_fold()").unwrap()..];
    assert!(entry.contains("maybe_fold_system_wal()")
        && entry.contains("SYSTEM_WAL_FOLD_RUNNING.swap(true, Ordering::AcqRel)")
        && entry.contains("system_wal_fold_blocked()"),
        "nested progress must use the same fold and failure policy as the outer finalizer");
}

#[test]
fn small_fold_keeps_anchored_epoch_and_reserves_rollover_for_capacity() {
    let fold = source("writable_fs/system_wal_fold.rs");
    let native = source("writable_fs/system_wal_fold/native.rs");
    let first = fold.find("commit_next_with_wal_manifest(").unwrap();
    let second = fold[first + 1..].find("commit_next_with_wal_manifest(").unwrap() + first + 1;
    let decision = fold.find("if needs_epoch_rollover(manifest.high_water_end_lba, sectors)")
        .expect("capacity gate after two folded slots");
    let rollover = fold.find("WalSnapshotEpochRollover::admit(").unwrap();
    assert!(first < second && second < decision && decision < rollover);
    assert!(fold.contains("wal_sectors.saturating_sub(wal_sectors / 4)"),
        "routine small folds must not erase the WAL epoch");
    assert!(fold.contains("work.old_continuation.take()")
        && fold.contains("work.next_continuation.is_some()"),
        "no rollover reuses the exact anchored token after CM ACK");
    assert!(native.contains("if needs_epoch_rollover(active.manifest.high_water_end_lba, sectors)")
        && native.contains("publish_ready(active, None, pair)")
        && native.contains("publish_ready(active, Some(next), pair)"),
        "native small fold retains its anchored token and rolls only at the capacity gate");
}

#[test]
fn fold_lease_preserves_batched_reserve_io() {
    let fold = source("writable_fs/system_wal_fold.rs");
    let adapter = &fold[fold.find("impl SnapshotBlockDevice for FoldLease").unwrap()
        ..fold.find("fn block(").unwrap()];
    assert!(adapter.contains("fn write_sectors(") && adapter.contains("self.0.write_sectors(lba, data)"),
        "epoch erase must use the reserve's batched AHCI write path");
    assert!(adapter.contains("fn read_sectors(") && adapter.contains("self.0.read_sectors(lba, out)"),
        "WAL reads must preserve the reserve's batched AHCI read path");
}


#[test]
fn pre_capacity_owner_keeps_its_retry_deadline_and_required_checkpoint() {
    let service = source("service_sec_image.rs");
    let entry = &service[service.find("fn maybe_fold_system_wal()").unwrap()
        ..service.find("fn finalize_service_loop_work(").unwrap()];
    let owner = entry.find("pre_capacity_fold_retry_deadline()").unwrap();
    let early = entry.find("now < deadline").unwrap();
    let fold = entry.find("fold_system_wal_if_dirty(").unwrap();
    let guard = entry.find("pre_capacity_fold_retry_deadline().is_none()").unwrap();
    let retry = entry[guard..].find("SYSTEM_WAL_FOLD_RETRY_100NS.store(").unwrap() + guard;
    let rearm = entry[guard..].find("rearm_registered_active_delay_timer()").unwrap() + guard;
    assert!(owner < early && early < fold && fold < guard && guard < retry && retry < rearm,
        "the stored retry must defer early wake and own its deadline/rearm through the fold attempt");
    let note = &service[service.find("pub(crate) fn note_system_wal_fold_retry(").unwrap()
        ..service.find("pub(crate) fn note_system_wal_fold_complete()").unwrap()];
    assert!(note.contains("SYSTEM_WAL_FOLD_RETRY_100NS.store(retry_after_100ns")
        && note.contains("rearm_registered_active_delay_timer()"),
        "the owner records its completion-clock deadline and arms that wake");
    let required = &service[service.find("fn checkpoint_service_loop_volume(").unwrap()..];
    let fold_gate = required.split("let fold_status = if").nth(1).unwrap()
        .split("fold_system_wal_if_dirty(").next().unwrap();
    assert!(fold_gate.contains("crate::writable_fs::system_wal_fold_owner_retained()")
        && fold_gate.contains("|| (crate::writable_fs::snapshot_publication_owed()"),
        "an owned preparation must keep explicit checkpoint admission owed after dirty cadence clears");
    let fold = source("writable_fs/system_wal_fold.rs");
    let retained = fold.split("pub(crate) fn system_wal_fold_owner_retained(").nth(1).unwrap()
        .split("\n}\n").next().unwrap();
    assert!(retained.contains("addr_of!(PRE_CAPACITY_FOLD)")
        && retained.contains("addr_of!(FOLD_WORK)")
        && retained.contains("native::owner_retained()"),
        "every retained preparation, fold and native continuation must keep its owner");
}
