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
    assert!(mounted.contains("cancel_snapshot_reservation(")
        && source.contains("cancel_unentered_capacity(&mut journal.capacity_reservation)?;"),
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

#[test]
fn boot_hive_capacity_abort_restores_physical_authority_before_releasing_live_charge() {
    let boot = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_boot.rs");
    let native = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_native.rs");
    let mounted = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal.rs");
    let abort = boot.split_once("pub(crate) unsafe fn abort_unentered_boot_hive_journal(")
        .expect("Boot abort").1.split_once("pub(crate) unsafe fn install_boot_hive_publication(")
        .expect("end of Boot abort").0;
    let ready = abort.find("if matches!(journal.phase, Phase::ReadyToEnter { .. })")
        .expect("restore only on the first ReadyToEnter abort");
    let pin = abort.find("core::mem::replace(&mut journal.phase, Phase::Failed)")
        .expect("pin an uncertain physical owner");
    let restore = abort.find("restore_unentered_wal(wal, pair, 0)")
        .expect("restore the exact physical authority");
    let refusal = abort.find("if !restored").expect("failed physical restore");
    let released = abort.find("journal.phase = Phase::Released;")
        .expect("settle the physical restoration before attempting live cancellation");
    let safe_phase = abort.find("if !matches!(journal.phase, Phase::Baseline | Phase::Released)")
        .expect("cancel only a proven unentered owner");
    let cancel = abort.find("cancel_unentered_capacity(&mut journal.capacity_reservation)")
        .expect("release the exact prior live charge");
    let defer = abort.find("defer_unadmitted_capacity(&mut journal.capacity_reservation)?;")
        .expect("transfer a transiently refused charge to the shared retry owner");
    let clear = abort.find("*slot = None;").expect("clear only after the live charge has an exact owner");
    assert!(ready < pin && pin < restore && restore < refusal && refusal < released
        && released < safe_phase && safe_phase < cancel && cancel < defer && defer < clear);
    assert!(abort[refusal..released].contains("journal.failed = Some(status);")
        && abort[refusal..released].contains("return Err(status);"));
    assert!(!abort.contains("slot.take()"), "uncertain restore retains the journal and live charge");
    assert!(abort[cancel..defer].contains("Err(status) if status == snapshot_storage::BUSY"));
    assert!(abort[defer..clear].contains("Err(status) => return Err(status)"),
        "a permanent cancellation failure retains the exact journal and charge");

    let shared = mounted.split_once("unsafe fn cancel_unentered_capacity(")
        .expect("shared exact cancellation").1.split_once("unsafe fn cancel_unadmitted_capacity(")
        .expect("end of shared cancellation").0;
    assert!(shared.contains("fs.cancel_snapshot_reservation(token)")
        && shared.contains("Err(status) => Err((status, token))"));
    let reattach = shared.find("*reservation = Some(token);").expect("retain refused token");
    assert!(reattach < shared.find("return Err(status);").expect("return refused status"));
    assert!(mounted.contains("static mut UNADMITTED_CAPACITY:")
        && mounted.contains("*slot = reservation.take();")
        && mounted.contains("cancel_unentered_capacity(slot)?;"));
    for route in [boot, native] {
        let retry = route.find("retry_unadmitted_capacity_cancel()?;")
            .expect("retry retained unadmitted cancellation across route handoff");
        let reserve = route.find("reserve_snapshot_append_by_path(").expect("new live charge");
        assert!(retry < reserve);
    }
}

#[test]
fn boot_hive_capacity_abort_retries_the_same_charge_after_known_no_effect() {
    let boot = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_boot.rs");
    let common = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal.rs");
    let abort = boot.split_once("pub(crate) unsafe fn abort_unentered_boot_hive_journal(")
        .unwrap().1.split_once("/// Install the move-only continuation").unwrap().0;
    let cancellation = common.split_once("static mut UNADMITTED_CAPACITY:")
        .unwrap().1.split_once("/// Both mounted routes").unwrap().0;
    let fixture = format!(r#"
        mod nt_fs {{
            #[derive(Debug, PartialEq, Eq)]
            pub struct SnapshotCapacityReservation(pub u64);
            pub const STATUS_DATA_ERROR: u32 = 1;
            pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 2;
            pub const STATUS_SUCCESS: u32 = 0;
            pub const STATUS_DEVICE_NOT_READY: u32 = 4;
        }}
        mod snapshot_storage {{ pub const BUSY: u32 = 3; }}
        struct Fs;
        static mut FS: Fs = Fs;
        static mut CANCEL_STATUS: u32 = snapshot_storage::BUSY;
        static mut BLOCKED: bool = false;
        static mut RESTORE_REFUSED: bool = false;
        static mut RESTORES: usize = 0;
        static mut CANCELS: usize = 0;
        fn block(status: u32) -> u32 {{ unsafe {{ BLOCKED = true; }} status }}
        unsafe fn writable_fs() -> Result<&'static mut Fs, u32> {{
            Ok(&mut *core::ptr::addr_of_mut!(FS))
        }}
        impl Fs {{
            unsafe fn cancel_snapshot_reservation(&mut self, token: nt_fs::SnapshotCapacityReservation)
                -> Result<(), (u32, nt_fs::SnapshotCapacityReservation)> {{
                assert!(matches!(token.0, 91 | 92 | 93));
                assert!(RESTORES > 0);
                CANCELS += 1;
                if CANCEL_STATUS == nt_fs::STATUS_SUCCESS {{ Ok(()) }} else {{ Err((CANCEL_STATUS, token)) }}
            }}
        }}
        enum Phase {{ Baseline, ReadyToEnter {{ wal: u64, pair: u64 }}, Released, Failed }}
        struct Journal {{ id: u64, phase: Phase, failed: Option<u32>, capacity_reservation: Option<nt_fs::SnapshotCapacityReservation> }}
        static mut JOURNAL: Option<Journal> = None;
        fn restore_unentered_wal(wal: u64, pair: u64, status: u32) -> (u32, bool) {{
            assert_eq!((wal, pair, status), (41, 42, 0));
            unsafe {{ RESTORES += 1; if RESTORE_REFUSED {{ (nt_fs::STATUS_DATA_ERROR, false) }} else {{ (0, true) }} }}
        }}
        static mut UNADMITTED_CAPACITY:{cancellation}
        pub(crate) unsafe fn abort_unentered_boot_hive_journal({abort}
        unsafe fn admit() {{
            *core::ptr::addr_of_mut!(JOURNAL) = Some(Journal {{ id: 7,
                phase: Phase::ReadyToEnter {{ wal: 41, pair: 42 }}, failed: None,
                capacity_reservation: Some(nt_fs::SnapshotCapacityReservation(91)) }});
        }}
        fn main() {{ unsafe {{
            admit();
            // Restoration succeeds once. The unavailable cancellation cannot prevent the
            // caller's known-no-effect abort and must leave exactly its live token reachable.
            assert_eq!(abort_unentered_boot_hive_journal(7), Ok(()));
            assert!((&*core::ptr::addr_of!(JOURNAL)).is_none());
            assert_eq!((&*core::ptr::addr_of!(UNADMITTED_CAPACITY)).as_ref().unwrap().0, 91);
            assert_eq!((RESTORES, CANCELS), (1, 1));
            assert_eq!(retry_unadmitted_capacity_cancel(), Err(snapshot_storage::BUSY));
            assert_eq!((&*core::ptr::addr_of!(UNADMITTED_CAPACITY)).as_ref().unwrap().0, 91);
            CANCEL_STATUS = nt_fs::STATUS_SUCCESS;
            assert_eq!(retry_unadmitted_capacity_cancel(), Ok(()));
            assert!((&*core::ptr::addr_of!(UNADMITTED_CAPACITY)).is_none());
            assert_eq!(retry_unadmitted_capacity_cancel(), Ok(()));
            assert_eq!((RESTORES, CANCELS), (1, 3));
            // Permanent refusal keeps the journal and exact charge after restoration.
            CANCEL_STATUS = nt_fs::STATUS_DATA_ERROR;
            admit();
            assert_eq!(abort_unentered_boot_hive_journal(7), Err(nt_fs::STATUS_DATA_ERROR));
            let journal = (&*core::ptr::addr_of!(JOURNAL)).as_ref().unwrap();
            assert!(matches!(journal.phase, Phase::Released));
            assert_eq!(journal.capacity_reservation.as_ref().unwrap().0, 91);
            assert!((&*core::ptr::addr_of!(UNADMITTED_CAPACITY)).is_none());
            CANCEL_STATUS = nt_fs::STATUS_DEVICE_NOT_READY;
            assert_eq!(abort_unentered_boot_hive_journal(7), Err(nt_fs::STATUS_DEVICE_NOT_READY));
            assert_eq!((&*core::ptr::addr_of!(JOURNAL)).as_ref().unwrap().capacity_reservation.as_ref().unwrap().0, 91);
            assert_eq!((RESTORES, CANCELS), (2, 5));
            CANCEL_STATUS = nt_fs::STATUS_SUCCESS;
            assert_eq!(abort_unentered_boot_hive_journal(7), Ok(()));
            assert!((&*core::ptr::addr_of!(JOURNAL)).is_none());
            assert_eq!((RESTORES, CANCELS), (2, 6));
            // Checked transfer rejects a missing token and cannot displace an occupied owner.
            assert_eq!(defer_unadmitted_capacity(&mut None), Err(nt_fs::STATUS_DATA_ERROR));
            let mut previous = Some(nt_fs::SnapshotCapacityReservation(92));
            assert_eq!(defer_unadmitted_capacity(&mut previous), Ok(()));
            assert!(previous.is_none());
            CANCEL_STATUS = snapshot_storage::BUSY;
            admit();
            assert_eq!(abort_unentered_boot_hive_journal(7), Err(nt_fs::STATUS_DATA_ERROR));
            assert_eq!((&*core::ptr::addr_of!(UNADMITTED_CAPACITY)).as_ref().unwrap().0, 92);
            let journal = (&*core::ptr::addr_of!(JOURNAL)).as_ref().unwrap();
            assert!(matches!(journal.phase, Phase::Released));
            assert_eq!(journal.capacity_reservation.as_ref().unwrap().0, 91);
            assert_eq!((RESTORES, CANCELS), (3, 7));
            CANCEL_STATUS = nt_fs::STATUS_SUCCESS;
            assert_eq!(retry_unadmitted_capacity_cancel(), Ok(()));
            assert_eq!(abort_unentered_boot_hive_journal(7), Ok(()));
            assert_eq!((RESTORES, CANCELS), (3, 9));
            // An impossible preadmission conflict blocks rather than overwriting the owner.
            let mut previous = Some(nt_fs::SnapshotCapacityReservation(92));
            assert_eq!(defer_unadmitted_capacity(&mut previous), Ok(()));
            CANCEL_STATUS = snapshot_storage::BUSY;
            assert_eq!(cancel_unadmitted_capacity(nt_fs::SnapshotCapacityReservation(93), 9), nt_fs::STATUS_DATA_ERROR);
            assert!(BLOCKED);
            assert_eq!((&*core::ptr::addr_of!(UNADMITTED_CAPACITY)).as_ref().unwrap().0, 92);
            CANCEL_STATUS = nt_fs::STATUS_SUCCESS;
            assert_eq!(retry_unadmitted_capacity_cancel(), Ok(()));
            assert_eq!((RESTORES, CANCELS), (3, 11));
            // An uncertain physical restore pins its journal and charge. No live caller
            // cancellation is attempted and a retry cannot restore an unknown owner again.
            RESTORE_REFUSED = true;
            admit();
            assert_eq!(abort_unentered_boot_hive_journal(7), Err(nt_fs::STATUS_DATA_ERROR));
            let journal = (&*core::ptr::addr_of!(JOURNAL)).as_ref().unwrap();
            assert!(matches!(journal.phase, Phase::Failed));
            assert_eq!(journal.failed, Some(nt_fs::STATUS_DATA_ERROR));
            assert_eq!(journal.capacity_reservation.as_ref().unwrap().0, 91);
            assert!((&*core::ptr::addr_of!(UNADMITTED_CAPACITY)).is_none());
            assert_eq!(abort_unentered_boot_hive_journal(7), Err(snapshot_storage::BUSY));
            assert_eq!((RESTORES, CANCELS), (4, 11));
        }} }}
    "#);
    let directory = std::env::temp_dir().join(format!("nt-boot-hive-live-cancel-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let compiled = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021"]).arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let output = std::process::Command::new(&binary).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    std::fs::remove_dir_all(directory).unwrap();
}
