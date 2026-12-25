//! Exercise the native CM storage admission seam without replacing its persistence policy.

use std::process::Command;

fn source_block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing source block: {marker}"));
    let open = source[start..].find('{').expect("source block body") + start;
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated source block: {marker}");
}

#[test]
fn completed_relation_publications_reuse_one_cm_begin_requester() {
    let admission = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let relation = include_str!("../../../components/ntos-executive/src/hosted_relation_publication.rs");
    let admission = source_block(admission, "unsafe fn publish_hosted_bus_relations(");
    assert!(admission.contains("reserve_relation_mutation_begin("));
    assert!(!admission.contains("CmMutationBeginAttempts::new()"));
    assert!(relation.contains("static mut RELATION_BEGIN_ATTEMPTS: CmMutationBeginAttempts"));
    assert!(!relation.contains("attempts: CmMutationBeginAttempts,"));
}

#[test]
fn native_registry_mount_requires_wal_replay_admission() {
    let source = include_str!("../../../components/ntos-executive/src/writable_fs.rs");
    let start = source.find("unsafe fn restore_snapshot_volume(").unwrap();
    let end = source[start..]
        .find("\nunsafe fn restore_snapshot_volume_once(")
        .unwrap()
        + start;
    let restore = &source[start..end];
    assert!(
        restore.contains("restore_volume_snapshot_before_wal_replay_from_store")
            || source.contains("verified_boot_system_log("),
        "native boot must refuse an advanced WAL snapshot until its suffix is verified"
    );
    assert!(
        !restore.contains("restore_volume_snapshot_from_store("),
        "the format-blind reader could publish a snapshot without its committed WAL suffix"
    );
}

#[test]
fn native_boot_verifies_wal_suffix_before_publishing_volume_for_cm_import() {
    let source = include_str!("../../../components/ntos-executive/src/writable_fs.rs");
    let fs_source = include_str!("../../nt-fs/src/fs.rs");
    let replay_source = include_str!("../../nt-fs/src/boot_system_pre_read.rs");
    assert!(
        fs_source.contains("read_latest_streaming_with_metadata(dev,"),
        "boot must decode the selected payload and WAL metadata under one snapshot lease"
    );
    let boot = &source[source.find("fn verified_boot_log(").unwrap()
        ..source.find("\n/// Whether the volume has been mounted").unwrap()];
    assert!(boot.contains("wal.verified_prefix()")
        && boot.contains("wal.verified_record_end_lba(anchor.serial)"),
        "boot must bind the selected snapshot anchor to the recovered physical WAL prefix");
    assert!(
        boot.contains("decode_volume_wal_payload(&record.payload)")
            && boot.contains("complete_log_sequence_span(bytes)")
            && boot.contains("complete_log_sequence_span_from(bytes, previous)")
            && boot.contains("hive_wal::validate_first_record(")
            && boot.contains("payload.expected_log_len, payload.record")
            && boot.contains("pre_read.replay_hive_log(fs, payload)")
            && replay_source.contains("fs.replay_hive_log_wal_payload(payload)"),
        "boot must route mixed records and verify complete contiguous hive journals before publication"
    );
    assert!(boot.contains("fs: Some(fs)"), "boot must retain the unpublished volume");

    let main = include_str!("../../../components/ntos-executive/src/main.rs");
    let prepare = &main[main.find("unsafe fn prepare_boot_system_hive_image()").unwrap()..];
    let restore = prepare.find("restore_boot_system_persistence(").unwrap();
    let import = prepare.find("compose_boot_system_hive(").unwrap();
    let wal_import = prepare.find("compose_boot_system_hive_with_wal_suffix(").unwrap();
    let publish = prepare.find("restored.publish()").unwrap();
    assert!(restore < import, "CM import must consume the verified boot log");
    assert!(wal_import < publish, "strict WAL replay must precede writable mount publication");
    assert!(import < publish, "CM semantic replay must precede writable mount publication");
}

#[test]
fn retained_wal_files_and_checkpoint_images_escape_transient_request_scope() {
    let fold = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold.rs");
    let commit = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_native.rs");
    let fold_entry = source_block(fold, "pub(crate) unsafe fn fold_system_wal_if_dirty(");
    let commit_entry = source_block(commit, "pub(crate) unsafe fn begin_native_hive_journal(");
    let native_fold = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold/native.rs");
    let native_entry = source_block(native_fold, "pub(super) unsafe fn fold_system_wal_native(");
    let admission = source_block(fold, "unsafe fn prepare_fold_admission(");
    for entry in [fold_entry, native_entry] {
        assert!(entry.find("allocator::enter_durable()").expect("durable fold entry")
            < entry.find("prepare_fold_admission(").expect("shared checkpoint transfer"),
            "both routes enter durable allocation scope before owning a CM checkpoint");
    }
    assert!(admission.find("config_manager_prepare_system_hive_checkpoint()").unwrap()
        < admission.find("addr_of_mut!(PRE_CAPACITY_FOLD)").unwrap(),
        "the exact CM preparation must be published in the retained admission before local effects");
    assert!(commit_entry.find("allocator::enter_durable()").expect("durable log admission")
        < commit_entry.find("inspect_baseline_with_reservation(").expect("log baseline"),
        "retained log catalog and WAL replay bytes must be allocated durably");
}

#[test]
fn persistence_busy_holder_receipt_is_only_on_the_sampled_unadmitted_provider_retry() {
    let source = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
    for marker in ["fn trace_interface_retry(", "fn trace_existing_provider_retry("] {
        let trace = source_block(source, marker);
        let sample = trace.find("if !trace_interface_retry_at(count) { return; }").unwrap();
        let receipt = trace.find("finish_provider_retry_receipt(")
            .expect("both provider admissions must report storage Busy at their sampled boundary");
        assert!(sample < receipt);
        assert!(trace[receipt..].contains("admission.dispatch.dispatch()"));
    }
    let receipt = source_block(source, "fn finish_provider_retry_receipt(");
    let predicate = receipt.find("let persistence_busy =").unwrap();
    let holder = receipt.find("print_admit_holder(prepared)").unwrap();
    assert!(predicate < holder);
    assert!(receipt.contains("matches!(work.phase, Phase::Admit)"));
    assert!(receipt.contains("matches!(substage, AdmitRetrySubstage::PersistenceAdmit)"));
    assert!(receipt.contains("error == nt_status::NtStatus::DEVICE_BUSY.raw()"));
    assert!(receipt.contains("matches!(&work.persistence.owner, PersistenceOwner::Unadmitted)"));
    let gate = receipt.find("print_mounted_batch_holder_gate(work.id)").unwrap();
    assert!(receipt[..gate].contains("PersistenceAdmitBoundary::BatchHoldsReserve"));
    let block = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");
    let observer = source_block(block, "pub(super) unsafe fn print_batch_holder_gate(");
    assert!(observer.find("if !active {").unwrap() < observer.find("addr_of!(PENDING)").unwrap());
    assert!(!observer.contains("addr_of_mut!"));
    let capacity = include_str!("../../../components/ntos-executive/src/writable_fs/system_snapshot_capacity.rs");
    let observation = source_block(capacity, "pub(crate) unsafe fn print_admit_holder(");
    assert!(!observation.contains("addr_of_mut!"));
    assert!(!observation.contains("begin_fold("));
    assert!(!observation.contains("reserve_snapshot_replacement_by_path("));
}

#[test]
fn actual_provider_retry_writers_sample_exact_interface_and_existing_busy_owner() {
    // KVM 50568254094 reached InterfaceRegister id31, lane42/gen1/epoch1740,
    // while the Existing writer already had a storage boundary receipt (#854).
    // Execute both native writers, their sampling predicate and shared holder
    // classifier. Replace only canonical row metadata and serial/holder sinks.
    let source = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
    let sample = source_block(source, "fn trace_interface_retry_at(");
    let interface = source_block(source, "fn trace_interface_retry(");
    let existing = source_block(source, "fn trace_existing_provider_retry(");
    let boundary = source_block(source, "enum PersistenceAdmitBoundary {");
    let label = source_block(source, "impl PersistenceAdmitBoundary {");
    let substage = source_block(source, "enum AdmitRetrySubstage {");
    let finish = if source.contains("fn finish_provider_retry_receipt(") {
        source_block(source, "fn finish_provider_retry_receipt(")
    } else { "" };
    let fixture = format!(
        "{RETRY_SUPPORT}\n#[derive(Clone, Copy, PartialEq, Eq)] {boundary}\n{label}\n\
         #[derive(Clone, Copy)] {substage}\n{sample}\n{interface}\n{existing}\n{finish}\n{RETRY_CASES}");
    let directory = std::env::temp_dir().join(format!("nt-provider-retry-owner-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "provider retry fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "provider retry receipt:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const RETRY_SUPPORT: &str = r#"
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
static LAST_INTERFACE_RETRY_WORK_ID: AtomicU64 = AtomicU64::new(0);
static LAST_INTERFACE_RETRY_PHASE: AtomicU64 = AtomicU64::new(0);
static INTERFACE_RETRY_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_EXISTING_RETRY_WORK_ID: AtomicU64 = AtomicU64::new(0);
static LAST_EXISTING_RETRY_PHASE: AtomicU64 = AtomicU64::new(0);
static EXISTING_RETRY_COUNT: AtomicU64 = AtomicU64::new(0);
const RETRY_DELAY: u64 = 10_000_000;
mod nt_status {
    #[derive(Clone, Copy)] pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x8000_0011u32 as i32);
        pub fn raw(self) -> i32 { self.0 }
    }
}
mod nt_component_suspension {
    #[derive(Clone, Copy)] pub struct Lane { pub index: u32, pub generation: u64 }
    #[derive(Clone, Copy)] pub struct LaneDispatchIdentity { pub lane: Lane, pub epoch: u64 }
    impl LaneDispatchIdentity {
        pub fn lane(self) -> Lane { self.lane }
        pub fn epoch(self) -> u64 { self.epoch }
    }
}
#[derive(Clone, Copy)] struct Route(u64);
impl Route { fn badge(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] struct Publication { route: Route, dispatch: nt_component_suspension::LaneDispatchIdentity }
impl Publication {
    fn route(self) -> Route { self.route }
    fn dispatch(self) -> nt_component_suspension::LaneDispatchIdentity { self.dispatch }
}
struct Admission { dispatch: Publication, expected_generation: u64 }
mod provider {
    use super::*;
    pub enum ProviderAdmission { InterfaceRegister(Admission), Existing(Admission) }
    pub struct ProviderCaller { pub admission: ProviderAdmission }
}
enum Caller { Provider(provider::ProviderCaller), Hosted }
enum Phase { Begin(Attempt), Prepare(Preparation), Admit, Complete }
fn phase_name(phase: &Phase) -> &'static str {
    match phase { Phase::Begin(_) => "begin", Phase::Prepare(_) => "prepare",
        Phase::Admit => "admit", Phase::Complete => "complete" }
}
struct Attempt;
impl Attempt {
    fn server_nonce(&self) -> Option<u64> { None }
    fn outcome_status(&self) -> Option<i32> { None }
    fn is_acknowledged(&self) -> bool { false }
}
enum CmMutationPreparationPhase { Appending, Preparing, Allocating, Pulling, Prepared,
    Cancelling, AcknowledgingCancellation, Cancelled, Taken }
struct Preparation;
impl Preparation {
    fn phase(&self) -> CmMutationPreparationPhase { CmMutationPreparationPhase::Preparing }
    fn uploaded_len(&self) -> usize { 0 }
    fn collected_len(&self) -> usize { 0 }
}
enum PersistenceOwner { Unadmitted, CapacityOnly, NoStorage, Admitting { id: u64 },
    BatchAdmissionPending {}, BatchSlot(()), Legacy(()), Wal(()) }
struct Persistence { owner: PersistenceOwner, last_admit_boundary: PersistenceAdmitBoundary }
impl Persistence {
    fn admission_recheck_id(&self) -> Option<u64> {
        if let PersistenceOwner::Admitting { id } = self.owner { Some(id) } else { None }
    }
}
struct Work { id: u64, caller: Caller, phase: Phase, status: u32,
    persistence: Persistence, prepared: Option<u64> }
thread_local! { static OUTPUT: RefCell<String> = RefCell::new(String::new()); }
fn print_str(bytes: &[u8]) { OUTPUT.with(|out| out.borrow_mut().push_str(std::str::from_utf8(bytes).unwrap())); }
fn print_u64(value: u64) { print_str(value.to_string().as_bytes()); }
fn print_hex_u64(value: u64) { print_str(format!("0x{value:016x}").as_bytes()); }
fn output() -> String { OUTPUT.with(|out| std::mem::take(&mut *out.borrow_mut())) }
mod driver_launch {
    pub unsafe fn print_mounted_batch_holder_gate(id: u64) {
        super::print_str(b"native-holder="); super::print_u64(id); super::print_str(b"\n");
    }
}
mod writable_fs {
    use super::*;
    pub mod volume_owner { pub fn owns_volume() -> bool { false } }
    pub mod system_snapshot_capacity {
        pub unsafe fn print_admit_holder(prepared: &u64) { super::print_str(b"capacity-holder="); super::print_u64(*prepared); super::print_str(b"\n"); }
    }
    pub mod snapshot_storage { pub unsafe fn print_quiesce_header_owner() { super::print_str(b"header-holder\n"); } }
    pub mod system_wal_batch_native { pub unsafe fn print_quiesce_owner() { super::print_str(b"batch-holder\n"); } }
    pub unsafe fn print_quiesce_snapshot_owners() { print_str(b"snapshot-holder\n"); }
}
"#;
const RETRY_CASES: &str = r#"
fn work(interface: bool, id: u64) -> Work {
    let admission = Admission { dispatch: Publication { route: Route(1152921504606847022),
        dispatch: nt_component_suspension::LaneDispatchIdentity {
            lane: nt_component_suspension::Lane { index: 42, generation: 1 }, epoch: 1740 } },
        expected_generation: 31 };
    Work { id, caller: Caller::Provider(provider::ProviderCaller { admission: if interface {
        provider::ProviderAdmission::InterfaceRegister(admission)
    } else { provider::ProviderAdmission::Existing(admission) } }),
        phase: Phase::Admit, status: 0, persistence: Persistence {
            owner: PersistenceOwner::Unadmitted, last_admit_boundary: PersistenceAdmitBoundary::BatchHoldsReserve },
        prepared: Some(17) }
}
fn trace(work: &Work, error: i32, substage: AdmitRetrySubstage) {
    trace_interface_retry(work, error, substage);
    trace_existing_provider_retry(work, error, substage);
}
#[test]
fn both_native_writers_sample_and_identify_the_exact_unadmitted_busy_owner() {
    for interface in [true, false] {
        let id = if interface { 31 } else { 33 };
        let work = work(interface, id);
        let busy = nt_status::NtStatus::DEVICE_BUSY.raw();
        for count in 1..=4 {
            trace(&work, busy, AdmitRetrySubstage::PersistenceAdmit);
            let text = output();
            if count == 3 {
                assert!(text.is_empty(), "unsampled retry must not inspect or emit holder");
                continue;
            }
            let prefix = if interface { "[registry-interface-retry]" } else { "[registry-existing-retry]" };
            assert!(text.starts_with(&format!("{prefix} id={id} count={count} route=1152921504606847022")));
            assert!(text.contains("persistence-boundary=batch-holds-reserve"), "{text}");
            assert_eq!(text.matches("batch-holder").count(), 1, "{text}");
            assert!(text.contains(&format!("native-holder={id}")), "{text}");
            assert!(text.contains("dispatch=42/1/1740"), "{text}");
        }
    }
}
#[test]
fn non_storage_busy_and_already_entered_rows_never_emit_holder() {
    for interface in [true, false] {
        let mut work = work(interface, if interface { 40 } else { 41 });
        let busy = nt_status::NtStatus::DEVICE_BUSY.raw();
        trace(&work, busy, AdmitRetrySubstage::ValidateStorage);
        assert!(!output().contains("holder"));
        trace(&work, -1, AdmitRetrySubstage::PersistenceAdmit);
        assert!(!output().contains("holder"));
        work.persistence.owner = PersistenceOwner::Admitting { id: 2 };
        work.id += 10;
        trace(&work, busy, AdmitRetrySubstage::PersistenceAdmit);
        assert!(!output().contains("holder"));
        work.phase = Phase::Complete;
        work.persistence.owner = PersistenceOwner::Unadmitted;
        trace(&work, busy, AdmitRetrySubstage::PersistenceAdmit);
        assert!(!output().contains("holder"));
    }
}
"#;

#[test]
fn non_system_wal_fold_fences_new_system_capacity_admission_until_install() {
    let capacity = include_str!("../../../components/ntos-executive/src/writable_fs/system_snapshot_capacity.rs");
    let fold = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold.rs");
    let admit = source_block(capacity, "pub(crate) unsafe fn admit(");
    let begin = source_block(capacity, "pub(crate) unsafe fn begin_fold(");
    let install = source_block(fold, "unsafe fn install_retained(");
    assert!(admit.contains("addr_of!(FOLDING)"),
        "SYSTEM admission must observe a fold even when no SYSTEM image is prepared");
    assert!(begin.contains("addr_of_mut!(FOLDING)"),
        "every admitted fold must fence new SYSTEM reservations");
    assert!(install.contains("system_snapshot_capacity::finish_fold()"),
        "the fence must survive physical fold and CM ACK until installation completes");
}

#[test]
fn boot_hive_log_baseline_folds_an_older_wal_suffix_before_ordinary_checkpoint() {
    let boot = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_boot.rs");
    let cache = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal.rs");
    let admission = source_block(boot, "pub(crate) unsafe fn begin_boot_hive_journal(");
    let prepare = source_block(boot, "pub(crate) unsafe fn prepare_boot_hive_journal(");
    let classify = admission.find("if baseline_needs_checkpoint(&path)? {")
        .expect("read-only baseline preflight");
    let fold = admission.find("fold_system_wal_if_dirty(")
        .expect("older shared WAL suffix must be folded before a fresh baseline");
    let reserve = admission.find("reserve_snapshot_append_by_path(")
        .expect("reserve live log growth after folding");
    let inspect = admission.find("inspect_baseline_with_reservation(&path, &owned,")
        .expect("re-inspect the exact log after folding with its live reservation");
    let protect = admission.find("protect_wal_log(&path, baseline.file_id)")
        .expect("protect the exact post-fold log");
    assert!(classify < fold && fold < reserve && reserve < inspect && inspect < protect,
        "a fold must run before reservation, provisional journal or log protection, then recheck the baseline");
    assert!(admission.contains("if !manifest.ordinary_checkpoint_ready() {")
        && cache.contains("unsafe fn baseline_needs_checkpoint("),
        "only a new/changed log with an older shared WAL suffix needs a fold");
    assert!(prepare.contains("checkpoint_dirty_volume()?"),
        "the new log still needs ordinary publication after the older suffix is folded");
}

#[test]
fn native_system_fold_keeps_prepared_hive_private_until_ack() {
    let native = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold/native.rs");
    let fold = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold.rs");
    let stage = source_block(native, "unsafe fn advance_recheck()");
    assert!(stage.contains("FileSystem::from_volume_snapshot(baseline.as_slice())")
        && stage.contains("stage_prepared_checkpoint(&mut staged, &prepared)")
        && stage.contains("CapturedSnapshot::capture(&lease, &staged)"));
    assert!(!stage.contains("apply_prepared_checkpoint(fs,"));
    let ack = source_block(fold, "unsafe fn acknowledge_retained()");
    let install = source_block(fold, "unsafe fn install_retained()");
    assert!(ack.find("config_manager_acknowledge_system_hive_checkpoint(prepared)")
        < ack.find("install_retained()"));
    assert!(install.find("apply_prepared_checkpoint(fs, &mut work.prepared)")
        < install.find("snapshot_storage::install_wal_continuation(&work.lease"));
}

#[test]
fn rollback_keeps_admitting_system_wal_owner_until_header_recheck_is_settled() {
    let source = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
    let start = source.find("pub(crate) unsafe fn release_rolled_back(").unwrap();
    let release = &source[start..source[start..].find("\n}\n\nstruct Work {").unwrap() + start];
    assert!(!release.contains("PersistenceOwner::Admitting { .. } => {}"),
        "rollback ACK must not discard retained CM bytes while header recheck owns the reserve");
    assert!(release.contains("snapshot_storage::take_rechecked_wal_continuation"),
        "rollback must distinguish completed/no-effect recheck from entered uncertainty");
}

#[test]
fn mounted_v2_volume_refuses_legacy_cm_journal_before_effects() {
    let journal = include_str!("../../../components/ntos-executive/src/writable_fs/registry_journal.rs");
    let admission = &journal[journal.find("pub(crate) unsafe fn admit(").unwrap()
        ..journal.find("\n    pub(crate) fn context(").unwrap()];
    let format_guard = admission
        .find("legacy_snapshot_writes_allowed()")
        .expect("CM v1 journal admission must guard mounted v2 format");
    let effect = admission.find("snapshot_storage::acquire()").unwrap();
    assert!(format_guard < effect, "v2 refusal must precede storage or file effects");
}

#[test]
fn generic_checkpoint_uses_exact_v2_manifest_and_retains_uncertain_reserve() {
    let writable = include_str!("../../../components/ntos-executive/src/writable_fs.rs");
    let writer = &writable[writable.find("unsafe fn checkpoint_volume_snapshot(").unwrap()
        ..writable.find("\n/// Commit pending volume bytes").unwrap()];
    let checkpoint = &writable[writable.find("pub(crate) unsafe fn checkpoint_dirty_volume()").unwrap()
        ..writable.find("\n/// Reclaim immutable blob payloads").unwrap()];
    assert!(checkpoint.contains("snapshot_storage::take_wal_continuation(&mut dev)"),
        "the mounted v2 writer must move the exact WAL and paired snapshot proof under its lease");
    assert!(checkpoint.contains("let (wal_manifest, authority) = if wal_format {"),
        "every dirty v2 checkpoint must select its manifest and authority under the reserve lease");
    assert!(checkpoint.contains("verify_paired_wal_snapshot(&mut dev)"),
        "a settled checkpoint must refresh its payload proof before later writers can enter");
    assert!(writer.contains("nt_fs::AsyncSnapshotCommit::new(")
        && writer.contains("commit.run_sync(dev)")
        && checkpoint.contains("snapshot_capture::CapturedSnapshot::capture(&dev, fs)")
        && checkpoint.contains("captured_image.as_ref().map(snapshot_capture::CapturedSnapshot::as_slice)"),
        "an unrelated dirty-file checkpoint must freeze its image and retain the v2 WAL floor");
    assert!(checkpoint.contains("core::mem::forget(dev)"),
        "an uncertain v2 checkpoint must keep the exact reserve unavailable");
    assert!(checkpoint.contains("WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true"),
        "an uncertain v2 checkpoint must block later writes and success replies");
}

#[test]
fn writable_hive_provider_refuses_every_v2_legacy_log_append_before_file_effect() {
    let source = include_str!("../../../components/ntos-executive/src/writable_fs.rs");
    let guard = &source[source.find("fn require_legacy_file_mutation(").unwrap()
        ..source.find("\n    pub(crate) fn truncate_log_to(").unwrap()];
    assert!(guard.contains("legacy_snapshot_writes_allowed()"),
        "the file mutation gate must refuse every v2 legacy log append");
    assert!(guard.contains("ensure_mounted()"),
        "a lazy restored v2 volume must be classified before its legacy provider writes");
    let provider = &source[source.find("impl nt_hive_core::HiveIoProvider for WritableHiveIoProvider {").unwrap()
        ..source.find("\n/// `NtFlushBuffersFile` on a writable-volume file object.").unwrap()];
    let append = &provider[provider.find("fn append_log_record(").unwrap()
        ..provider.find("\n    fn truncate_log(").unwrap()];
    let guard = append.find("require_legacy_file_mutation()")
        .expect("the ordinary provider must refuse mounted v2 before any append");
    let effect = append.find("append_file(").expect("legacy provider append effect");
    assert!(guard < effect, "v2 refusal must precede the file append");
}

#[test]
fn retired_one_shot_system_mutation_path_cannot_bypass_retained_owner() {
    let main = include_str!("../../../components/ntos-executive/src/main.rs");
    assert!(!main.contains("fn persist_and_publish_system_hive_mutation("));
    assert!(!main.contains("fn config_manager_publish_system_hive_mutation("));

    let worker = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
    let owner = &worker[worker.find("pub(crate) struct MutationPersistence").unwrap()
        ..worker.find("struct Work {").unwrap()];
    assert!(owner.contains("ensure_mounted()") && owner.contains("legacy_snapshot_writes_allowed()"),
        "retained CM work must classify a lazy restored volume before storage effects");
    assert!(owner.contains("WalJournal::admit(prepared, bytes)"),
        "v2 admission uses the exact CM preparation instead of legacy journal storage");
    let admit = &worker[worker.find("Phase::Admit => {").unwrap()..worker.find("Phase::Durable => {").unwrap()];
    assert!(admit.contains("work.persistence.admit(prepared, bytes)"));
    assert!(admit.contains("work.phase = Phase::Abort"),
        "a refused v2 v1-storage admission must abort the still-prepared CM mutation");
}

#[test]
fn journal_bearing_cm_mutations_still_require_precommit_storage() {
    let source = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
    let start = source.find("fn system_mutation_storage(").unwrap();
    let end = source[start..].find("\nenum Phase {").unwrap() + start;
    let seam = &source[start..end];
    syn::parse_str::<syn::File>(seam).expect("native storage seam parses");
    let harness = format!(
        "struct PreparedSystemHiveMutation {{ journal: Vec<u8> }}\n\
         impl PreparedSystemHiveMutation {{ fn durable_journal(&self) -> &[u8] {{ &self.journal }} }}\n\
         {seam}\n\
         fn main() {{\n\
             let empty = PreparedSystemHiveMutation {{ journal: Vec::new() }};\n\
             assert!(matches!(system_mutation_storage(&empty), Ok(bytes) if bytes.is_empty()));\n\
             let prepared = PreparedSystemHiveMutation {{ journal: vec![1, 2, 3] }};\n\
             assert!(matches!(system_mutation_storage(&prepared), Ok(bytes) if bytes == [1, 2, 3]));\n\
         }}"
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-registry-writeback-boundary-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, harness).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native storage seam must compile: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(result.status.success(), "native storage admission contract failed");
}

#[test]
fn cm_persistence_owner_retains_refused_release_for_exact_retry() {
    let source = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
    let start = source.find("enum PersistenceOwner {").unwrap();
    let end = source[start..].find("\nstruct Work {").unwrap() + start;
    let owner = &source[start..end];
    syn::parse_str::<syn::File>(owner).expect("native persistence owner parses");
    let harness = String::from(r#"
        use std::vec::Vec;
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        static LIVE_CONFIG_MANAGER_SYSTEM_GENERATION: AtomicU64 = AtomicU64::new(0);
        static ACTIVE_BATCH: AtomicBool = AtomicBool::new(false);
        static HELD_BATCH: AtomicBool = AtomicBool::new(false);
        #[derive(Clone, Copy, PartialEq, Eq)] struct SystemHiveMutationStorageBinding(u8);
        struct PreparedSystemHiveMutation(SystemHiveMutationStorageBinding);
        impl PreparedSystemHiveMutation {
            fn storage_binding(&self) -> SystemHiveMutationStorageBinding { self.0 }
        }
        #[derive(Clone, Copy, PartialEq, Eq)] struct SystemHiveMutationCommitReceipt(u8);
        impl SystemHiveMutationCommitReceipt {
            fn matches_storage_binding(self, binding: SystemHiveMutationStorageBinding) -> bool { self.0 == binding.0 }
            fn outcome(self) -> CommitOutcome { CommitOutcome { generation: self.0 as u64 } }
        }
        struct CommitOutcome { generation: u64 }
        #[derive(Clone, Copy, PartialEq, Eq)] struct SystemHiveMutationAbortReceipt(u8);
        impl SystemHiveMutationAbortReceipt {
            fn matches_storage_binding(self, binding: SystemHiveMutationStorageBinding) -> bool { self.0 == binding.0 }
        }
        #[derive(Clone, Copy)] struct SystemHiveMutationAcknowledgement(SystemHiveMutationCommitReceipt);
        impl SystemHiveMutationAcknowledgement {
            fn receipt(self) -> SystemHiveMutationCommitReceipt { self.0 }
        }
        #[derive(Clone, Copy)] struct SystemHiveMutationAbortAcknowledgement(SystemHiveMutationAbortReceipt);
        impl SystemHiveMutationAbortAcknowledgement {
            fn receipt(self) -> SystemHiveMutationAbortReceipt { self.0 }
        }
        mod nt_fs {
            pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC000_0010;
            pub const STATUS_DATA_ERROR: u32 = 0xC000_003E;
            pub const STATUS_DEVICE_NOT_READY: u32 = 0xC000_00A3;
            pub const STATUS_DISK_FULL: u32 = 0xC000_007F;
            pub struct AsyncWalIoRequest;
            pub enum BlockOperation { Flush }
            pub enum BlockSourceKind { Draining, Native }
            pub enum SystemWalBatchError { OutOfSpace, ReservationMismatch }
        }
        mod nt_memory_manager { pub struct SectionMountId; }
        mod nt_status {
            pub struct NtStatus(pub u32);
            impl NtStatus {
                pub const DEVICE_BUSY: Self = Self(0x8000_0011);
                pub fn raw(self) -> u32 { self.0 }
            }
        }
        mod fs_loader {
            use super::*;
            pub static ROUTE: AtomicUsize = AtomicUsize::new(0);
            pub fn exec_fs_mount_identity() -> Option<crate::nt_memory_manager::SectionMountId> {
                (ROUTE.load(Ordering::Relaxed) != 0).then_some(crate::nt_memory_manager::SectionMountId)
            }
            pub fn exec_block_route_kind(_: crate::nt_memory_manager::SectionMountId)
                -> Option<crate::nt_fs::BlockSourceKind> {
                match ROUTE.load(Ordering::Relaxed) {
                    1 => Some(crate::nt_fs::BlockSourceKind::Draining),
                    2 => Some(crate::nt_fs::BlockSourceKind::Native),
                    _ => None,
                }
            }
        }
        mod writable_fs {
            use super::*;
            pub static MOUNT_BUSY: AtomicBool = AtomicBool::new(false);
            pub fn ensure_mounted() -> Result<(), u32> {
                if MOUNT_BUSY.load(Ordering::Relaxed) { Err(nt_status::NtStatus::DEVICE_BUSY.raw()) }
                else { Ok(()) }
            }
            pub fn block_uncertain_snapshot_reserve() {}
            pub static LEGACY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
            pub static CAPACITY_FULL: AtomicBool = AtomicBool::new(false);
            pub static CAPACITY_BUSY: AtomicBool = AtomicBool::new(false);
            pub static CAPACITY_CHECKS: AtomicUsize = AtomicUsize::new(0);
            pub mod system_snapshot_capacity {
                use super::*;
                pub unsafe fn admit(prepared: &PreparedSystemHiveMutation) -> Result<bool, u32> {
                    CAPACITY_CHECKS.fetch_add(1, Ordering::Relaxed);
                    if CAPACITY_BUSY.load(Ordering::Relaxed) {
                        Err(nt_status::NtStatus::DEVICE_BUSY.raw())
                    } else if CAPACITY_FULL.load(Ordering::Relaxed) {
                        Err(nt_fs::STATUS_DISK_FULL)
                    } else {
                        Ok(prepared.0.0 != 9)
                    }
                }
                pub unsafe fn commit_after_ack(_: SystemHiveMutationStorageBinding)
                    -> Result<(), u32> { Ok(()) }
                pub unsafe fn abort_after_ack(_: SystemHiveMutationStorageBinding)
                    -> Result<(), u32> { Ok(()) }
            }
            pub fn legacy_snapshot_writes_allowed() -> bool {
                LEGACY.load(std::sync::atomic::Ordering::Relaxed)
            }
            pub mod snapshot_storage {
                use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
                pub static OUTCOME: AtomicU8 = AtomicU8::new(0);
                pub static INSTALLS: AtomicUsize = AtomicUsize::new(0);
                pub struct Lease;
                pub struct Token;
                pub struct Pair;
                pub struct Proof;
                impl Proof { pub fn into_pair(self) -> Pair { Pair } }
                pub fn take_rechecked_wal_continuation(_: u64)
                    -> Result<Option<(Lease, Token, Proof)>, u32> {
                    match OUTCOME.load(Ordering::Relaxed) {
                        0 => Ok(None),
                        1 => Ok(Some((Lease, Token, Proof))),
                        2 => Err(0xC000_00A3),
                        _ => Err(0xC000_003E),
                    }
                }
                pub fn recheck_was_aborted_no_effect(_: u64) -> bool {
                    OUTCOME.load(Ordering::Relaxed) == 2
                }
                pub fn install_wal_continuation(_: &Lease, token: Token, pair: Pair)
                    -> Result<(), (u32, Token, Pair)> {
                    INSTALLS.fetch_add(1, Ordering::Relaxed);
                    let _ = (token, pair);
                    Ok(())
                }
                pub static RECHECK_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                pub fn begin_wal_continuation_recheck() -> Result<u64, u32> {
                    if RECHECK_BUSY.load(Ordering::Relaxed) { Err(crate::nt_status::NtStatus::DEVICE_BUSY.raw()) }
                    else { Ok(1) }
                }
            }
            pub mod native_snapshot_io {
                pub fn admission_busy(status: u32) -> bool { status == crate::nt_status::NtStatus::DEVICE_BUSY.raw() }
            }
            pub mod registry_journal {
                use super::*;
                pub struct Journal<C> { pub context: C, pub phase: u8, pub refuse_release: bool }
                impl Journal<()> {
                    pub unsafe fn admit(_: Vec<u8>, context: ()) -> Result<Self, (u32, Vec<u8>, ())> {
                        Ok(Self { context, phase: 0, refuse_release: true })
                    }
                    pub fn make_durable(&mut self) -> Result<(), u32> {
                        assert_eq!(self.phase, 0); self.phase = 1; Ok(())
                    }
                    pub fn begin_publication(&mut self) -> Result<&mut (), u32> {
                        assert_eq!(self.phase, 1); self.phase = 2; Ok(&mut self.context)
                    }
                    pub fn rollback(&mut self) -> Result<(), u32> {
                        assert_eq!(self.phase, 1); self.phase = 3; Ok(())
                    }
                    pub unsafe fn release_after_publication(mut self) -> Result<(), Self> {
                        assert_eq!(self.phase, 2);
                        if self.refuse_release { self.refuse_release = false; Err(self) } else { Ok(()) }
                    }
                    pub unsafe fn release_rolled_back(mut self) -> Result<(), Self> {
                        assert_eq!(self.phase, 3);
                        if self.refuse_release { self.refuse_release = false; Err(self) } else { Ok(()) }
                    }
                }
            }
            pub mod registry_wal {
                use super::*;
                pub struct BatchOwner;
                pub struct BatchReservation;
                impl BatchOwner {
                    pub fn admit_rechecked(_: &PreparedSystemHiveMutation,
                        _: crate::writable_fs::snapshot_storage::Lease,
                        _: crate::writable_fs::snapshot_storage::Token,
                        _: crate::writable_fs::snapshot_storage::Proof, _: u64)
                        -> Result<Self, u32> { Ok(Self) }
                }
                pub struct Journal;
                impl Journal {
                    pub unsafe fn admit(_: &PreparedSystemHiveMutation, _: Vec<u8>) -> Result<Self, u32> { Ok(Self) }
                    pub fn admit_rechecked(_: &PreparedSystemHiveMutation, _: Vec<u8>,
                        _: crate::writable_fs::snapshot_storage::Lease,
                        _: crate::writable_fs::snapshot_storage::Token,
                        _: crate::writable_fs::snapshot_storage::Proof) -> Result<Self, u32> { Ok(Self) }
                    pub fn mount(&self) -> crate::nt_memory_manager::SectionMountId {
                        crate::nt_memory_manager::SectionMountId
                    }
                    pub fn claim_native_io(&mut self)
                        -> Result<Option<(crate::nt_fs::AsyncWalIoRequest,
                            crate::nt_fs::BlockOperation, Vec<u8>)>, u32> { Ok(None) }
                    pub fn prepare(&mut self) -> Result<(), u32> { Ok(()) }
                    pub fn commit_marker(&mut self, _: SystemHiveMutationCommitReceipt) -> Result<(), u32> { Ok(()) }
                    pub fn anchor(&mut self) -> Result<(), u32> { Ok(()) }
                    pub fn abort_prepared(&mut self, _: SystemHiveMutationAbortReceipt) -> Result<(), u32> { Ok(()) }
                    pub fn release_after_ack(self, _: SystemHiveMutationAcknowledgement) -> Result<(), Self> { Ok(()) }
                    pub fn release_after_abort(self, _: SystemHiveMutationAbortAcknowledgement) -> Result<(), Self> { Ok(()) }
                }
            }
            pub mod system_wal_batch_native {
                use super::*;
                use crate::writable_fs::registry_wal::{BatchOwner, BatchReservation};
                pub unsafe fn install(owner: BatchOwner) -> Result<u64, (u32, BatchOwner)> {
                    let _ = owner; Ok(1)
                }
                pub unsafe fn active_epoch_for(_: &PreparedSystemHiveMutation) -> Option<u64> {
                    super::super::ACTIVE_BATCH.load(std::sync::atomic::Ordering::Relaxed).then_some(1)
                }
                pub unsafe fn holds_reserve() -> bool {
                    super::super::ACTIVE_BATCH.load(std::sync::atomic::Ordering::Relaxed)
                        || super::super::HELD_BATCH.load(std::sync::atomic::Ordering::Relaxed)
                }
                pub unsafe fn reserve(_: u64, _: &PreparedSystemHiveMutation, bytes: Vec<u8>)
                    -> Result<BatchReservation, (nt_fs::SystemWalBatchError, Vec<u8>)> {
                    let _ = bytes; Ok(BatchReservation)
                }
                pub unsafe fn has_collected_entries(_: u64) -> bool { false }
                pub unsafe fn request_drain(_: u64) -> Result<(), u32> { Ok(()) }
                pub fn batch_error_status(_: nt_fs::SystemWalBatchError) -> u32 {
                    nt_fs::STATUS_INVALID_DEVICE_REQUEST
                }
                pub unsafe fn append_committed(_: u64, slot: BatchReservation,
                    _: SystemHiveMutationCommitReceipt)
                    -> Result<(), (nt_fs::SystemWalBatchError, BatchReservation)> {
                    let _ = slot; Ok(())
                }
                pub unsafe fn cancel(_: u64, slot: BatchReservation)
                    -> Result<Vec<u8>, (nt_fs::SystemWalBatchError, BatchReservation)> {
                    let _ = slot; Ok(Vec::new())
                }
            }
        }
        use writable_fs::registry_wal::Journal as WalJournal;
    "#) + owner + r#"
        fn main() { unsafe {
            let prepared = PreparedSystemHiveMutation(SystemHiveMutationStorageBinding(7));
            let receipt = SystemHiveMutationCommitReceipt(7);
            let ack = SystemHiveMutationAcknowledgement(receipt);
            let mut committed = MutationPersistence::new();
            committed.admit(&prepared, vec![1]).unwrap();
            committed.make_durable().unwrap();
            committed.begin_publication().unwrap();
            committed.commit_durable(receipt).unwrap();
            assert_eq!(LIVE_CONFIG_MANAGER_SYSTEM_GENERATION.load(Ordering::Acquire), 7);
            assert_eq!(committed.release_after_publication(ack), Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST));
            assert!(committed.has_journal());
            committed.release_after_publication(ack).unwrap();
            assert!(!committed.has_journal());

            let receipt = SystemHiveMutationAbortReceipt(8);
            let ack = SystemHiveMutationAbortAcknowledgement(receipt);
            let prepared = PreparedSystemHiveMutation(SystemHiveMutationStorageBinding(8));
            let mut aborted = MutationPersistence::new();
            aborted.admit(&prepared, vec![2]).unwrap();
            aborted.make_durable().unwrap();
            aborted.rollback().unwrap();
            aborted.abort_after_receipt(receipt).unwrap();
            assert_eq!(aborted.release_rolled_back(ack), Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST));
            assert!(aborted.has_journal());
            aborted.release_rolled_back(ack).unwrap();
            assert!(!aborted.has_journal());

            use std::sync::atomic::Ordering;
            use writable_fs::snapshot_storage::{OUTCOME, INSTALLS};
            let mut pending = MutationPersistence::new();
            pending.owner = PersistenceOwner::Admitting { recheck_id: 41, bytes: vec![4] };
            pending.abort_receipt = Some(receipt);
            OUTCOME.store(0, Ordering::Relaxed);
            assert_eq!(pending.release_rolled_back(ack), Err(nt_fs::STATUS_DEVICE_NOT_READY));
            assert!(pending.admitting());
            OUTCOME.store(1, Ordering::Relaxed);
            pending.release_rolled_back(ack).unwrap();
            assert!(!pending.admitting());
            assert_eq!(INSTALLS.load(Ordering::Relaxed), 1);

            let mut no_effect = MutationPersistence::new();
            no_effect.owner = PersistenceOwner::Admitting { recheck_id: 42, bytes: vec![5] };
            no_effect.abort_receipt = Some(receipt);
            OUTCOME.store(2, Ordering::Relaxed);
            no_effect.release_rolled_back(ack).unwrap();
            assert!(!no_effect.admitting());

            let mut uncertain = MutationPersistence::new();
            uncertain.owner = PersistenceOwner::Admitting { recheck_id: 43, bytes: vec![6] };
            uncertain.abort_receipt = Some(receipt);
            OUTCOME.store(3, Ordering::Relaxed);
            assert_eq!(uncertain.release_rolled_back(ack), Err(nt_fs::STATUS_DATA_ERROR));
            assert!(uncertain.admitting());

            writable_fs::LEGACY.store(false, std::sync::atomic::Ordering::Relaxed);
            let prepared = PreparedSystemHiveMutation(SystemHiveMutationStorageBinding(9));
            let receipt = SystemHiveMutationCommitReceipt(9);
            let ack = SystemHiveMutationAcknowledgement(receipt);
            let mut volatile = MutationPersistence::new();
            volatile.admit(&prepared, Vec::new()).unwrap();
            assert!(!volatile.has_journal());
            volatile.commit_durable(receipt).unwrap();
            volatile.release_after_publication(ack).unwrap();
            assert_eq!(LIVE_CONFIG_MANAGER_SYSTEM_GENERATION.load(Ordering::Acquire), 9);

            ACTIVE_BATCH.store(true, Ordering::Release);
            let prepared = PreparedSystemHiveMutation(SystemHiveMutationStorageBinding(10));
            let receipt = SystemHiveMutationCommitReceipt(10);
            let ack = SystemHiveMutationAcknowledgement(receipt);
            let mut batched = MutationPersistence::new();
            batched.admit(&prepared, vec![10]).unwrap();
            assert!(batched.waits_for_batch_barrier());
            batched.commit_durable(receipt).unwrap();
            assert_eq!(LIVE_CONFIG_MANAGER_SYSTEM_GENERATION.load(Ordering::Acquire), 9,
                "a CM receipt in a live batch cannot claim physical WAL durability");
            batched.release_after_publication(ack).unwrap();
            ACTIVE_BATCH.store(false, Ordering::Release);

            // The projected folded SYSTEM image exceeds the mounted slot budget. The
            // prepared CM mutation is still abortable, and storage must not start a
            // header recheck, WAL effect, COMMIT, or publication ACK for it.
            use writable_fs::{CAPACITY_CHECKS, CAPACITY_FULL};
            CAPACITY_FULL.store(true, Ordering::Release);
            let checks = CAPACITY_CHECKS.load(Ordering::Acquire);
            let prepared = PreparedSystemHiveMutation(SystemHiveMutationStorageBinding(11));
            let mut full = MutationPersistence::new();
            assert_eq!(full.admit(&prepared, vec![11]), Err(nt_fs::STATUS_DISK_FULL));
            assert_eq!(CAPACITY_CHECKS.load(Ordering::Acquire), checks + 1);
            assert!(!full.admitting());
            assert!(!full.has_journal());
            assert!(full.binding.is_none());
            assert!(full.commit_receipt.is_none());
            let abort = SystemHiveMutationAbortReceipt(11);
            full.abort_after_receipt(abort).unwrap();
            full.release_rolled_back(SystemHiveMutationAbortAcknowledgement(abort)).unwrap();
            CAPACITY_FULL.store(false, Ordering::Release);

            // The same unadmitted mutation may be refused at several boundaries. Its raw
            // status and semantic owner do not change, but the sampled diagnostic must name
            // the actual boundary from this attempt, never infer it from DEVICE_BUSY alone.
            let mut refused = MutationPersistence::new();
            let busy = nt_status::NtStatus::DEVICE_BUSY.raw();
            writable_fs::MOUNT_BUSY.store(true, Ordering::Release);
            let checks = CAPACITY_CHECKS.load(Ordering::Acquire);
            assert_eq!(refused.admit(&prepared, vec![11]), Err(busy));
            assert_eq!(refused.last_admit_boundary, PersistenceAdmitBoundary::EnsureMounted);
            assert_eq!(CAPACITY_CHECKS.load(Ordering::Acquire), checks);
            assert!(refused.binding.is_none());
            assert!(!refused.has_journal());
            writable_fs::MOUNT_BUSY.store(false, Ordering::Release);

            writable_fs::CAPACITY_BUSY.store(true, Ordering::Release);
            assert_eq!(refused.admit(&prepared, vec![11]), Err(busy));
            assert_eq!(refused.last_admit_boundary, PersistenceAdmitBoundary::SnapshotCapacity);
            assert!(refused.binding.is_none());
            assert!(matches!(&refused.owner, PersistenceOwner::Unadmitted));
            writable_fs::CAPACITY_BUSY.store(false, Ordering::Release);

            HELD_BATCH.store(true, Ordering::Release);
            assert_eq!(refused.admit(&prepared, vec![11]), Err(busy));
            assert_eq!(refused.last_admit_boundary, PersistenceAdmitBoundary::BatchHoldsReserve);
            assert!(matches!(&refused.owner, PersistenceOwner::Unadmitted));
            assert!(refused.binding == Some(prepared.storage_binding()));
            HELD_BATCH.store(false, Ordering::Release);

            fs_loader::ROUTE.store(1, Ordering::Release);
            assert_eq!(refused.admit(&prepared, vec![11]), Err(busy));
            assert_eq!(refused.last_admit_boundary, PersistenceAdmitBoundary::MountDraining);
            assert!(matches!(&refused.owner, PersistenceOwner::Unadmitted));

            fs_loader::ROUTE.store(2, Ordering::Release);
            writable_fs::snapshot_storage::RECHECK_BUSY.store(true, Ordering::Release);
            assert_eq!(refused.admit(&prepared, vec![11]), Err(busy));
            assert_eq!(refused.last_admit_boundary, PersistenceAdmitBoundary::NativeRecheckBegin);
            assert!(matches!(&refused.owner, PersistenceOwner::Unadmitted));
            assert!(refused.commit_receipt.is_none());
            writable_fs::snapshot_storage::RECHECK_BUSY.store(false, Ordering::Release);
            assert_eq!(refused.admit(&prepared, vec![11]), Err(busy));
            assert_eq!(refused.last_admit_boundary, PersistenceAdmitBoundary::NativeRecheckBegin);
            assert!(refused.admitting(), "an entered recheck is distinct from unadmitted Busy");
        } }
    "#;
    let directory = std::env::temp_dir().join(format!(
        "nt-registry-persistence-owner-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, harness).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native persistence owner must compile: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(result.status.success(),
        "persistence owner lost a refused release: {}",
        String::from_utf8_lossy(&result.stderr));
}

#[test]
fn hosted_relation_query_owns_publication_before_cm_transport() {
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let query = source_block(driver, "struct HostedDeviceRelationQuery {");
    assert!(query.contains("publication: Option<HostedRelationPublication>"),
        "the already-retained relation query must own PnP preparation and CM progress");
    let start = source_block(driver, "unsafe fn start_hosted_device_relation_query() -> usize {");
    assert!(start.contains("publication: None"), "a new query starts without a publication owner");

    let publish = source_block(driver, "unsafe fn publish_hosted_bus_relations() -> Result<(), HostedRelationPublishError> {");
    assert!(publish.contains("query.publication.as_mut()"),
        "a retry must redrive the installed publication instead of preparing another provider batch");
    let install = publish.find("query.publication = Some(")
        .expect("install the exact PnP and CM owner in the query before transport");
    let before_install = &publish[..install];
    assert!(!before_install.contains("cm_mutation_transport::begin(")
        && !before_install.contains("cm_mutation_transport::prepare(")
        && !before_install.contains("cm_mutation_transport::commit(")
        && !before_install.contains("advance_hosted_relation_publication("),
        "first CM transport/advance must follow installation of the relation owner");
    assert!(publish[install..].contains("advance_hosted_relation_publication("),
        "the installed publication must be advanced by the relation pump");
}

#[test]
fn hosted_relation_uncertain_cm_keeps_provider_batch_and_invalidation_claim() {
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let publish = source_block(driver, "unsafe fn publish_hosted_bus_relations() -> Result<(), HostedRelationPublishError> {");
    assert!(!publish.contains("crate::persist_and_publish_system_hive_mutation("),
        "the one-shot CM path cannot distinguish an uncertain reply from a confirmed refusal");
    let pending = source_block(publish, "HostedRelationPublicationProgress::Pending => {");
    assert!(pending.contains("Err(HostedRelationPublishError::Retry)"),
        "uncertain CM progress must return Retry for the same query owner");
    for forbidden in ["publication.take()", "provider_batch.abort(", "complete_terminal(",
        "set_hosted_relation_query_disposition("] {
        assert!(!pending.contains(forbidden), "pending CM arm may not release {forbidden}");
    }
    let pump = source_block(driver, "unsafe fn drain_hosted_device_relation_query() -> usize {");
    assert!(pump.contains("Err(HostedRelationPublishError::Retry) => return progress"),
        "pending CM progress must retain the relation query and invalidation claim");
}

#[test]
fn hosted_relation_definite_preparation_refusal_cancels_exact_token() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let owner = source_block(&helper, "struct HostedRelationPublication {");
    assert!(owner.contains("SystemHiveMutationPreparation"),
        "the preparation token must remain owned through cancellation");
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    let prepare = source_block(advance, "Phase::Prepare => {");
    assert!(prepare.contains("CmMutationPreparationPhase::Cancelled")
        || (prepare.contains("CmMutationPreparationPhase as P")
            && prepare.contains("P::Cancelled")));
    for required in ["take_cancelled()",
        "CmMutationPreparationOperation::Cancel",
        "CmMutationPreparationOperation::AcknowledgeCancellation"] {
        assert!(prepare.contains(required),
            "a definite preparation refusal must retain and cancel the exact CM token: {required}");
    }
    assert!(prepare.contains("Phase::AbortProvider"),
        "only an acknowledged cancellation may release the provider batch");
}

#[test]
fn hosted_relation_local_publication_precedes_exact_cm_ack() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let owner = source_block(&helper, "struct HostedRelationPublication {");
    for field in ["PreparedBusRelations", "PreparedEnumeratedPdoBatch",
        "PreparedAcceptedPdoProviderBatch", "CmMutationBeginAttempt",
        "SystemHiveMutationPreparation", "SystemHiveMutationCommitReceipt"] {
        assert!(owner.contains(field), "retained relation publication is missing {field}");
    }
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    let local = source_block(&helper, "unsafe fn finish_hosted_relation_local_publication(");
    let cm_commit = advance.find("cm_mutation_transport::commit(")
        .expect("CM COMMIT needs an exact retained receipt");
    let publication = advance.find("commit_prospective_relation_with_lease(")
        .expect("prevalidate and publish the retained devnode, bus, and provider owners together");
    let finish = advance.find("finish_hosted_relation_local_publication(owner)")
        .expect("finish local publication in the same PnP step");
    let catalog = local.find("try_commit_hosted_acpi_pci_relation_sources(")
        .expect("publish the retained ACPI catalog after preflight");
    let claim = local.find(".complete_terminal(")
        .expect("complete the exact invalidation claim from the owner");
    let ack = advance.find("cm_mutation_transport::acknowledge(")
        .expect("acknowledge the exact retained CM COMMIT receipt");
    assert!(cm_commit < publication && publication < finish && finish < ack
        && catalog < claim,
        "the exact CM receipt must remain owned until local PnP publication finishes before ACK");
    assert!(advance.contains("PostCommitRepair"),
        "fallible PnP publication after CM COMMIT requires a retained repair phase");
    assert!(advance.contains("Phase::Reprepare")
        && advance.contains("batch.abort(io_manager_mut())")
        && advance.contains("prepare_bus_relations(")
        && advance.contains("prepare_relation("),
        "drift after CM COMMIT must release the old exact provider lease and reprepare all owners");
}

#[test]
fn hosted_relation_preflights_terminal_owners_before_pnp_effects() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let repair = source_block(&helper, "Phase::PostCommitRepair => {");
    let pnp_effect = repair.find("commit_prospective_relation_with_lease(")
        .expect("combined PnP publication must remain retained");
    for admission in ["validate_prospective_reservations(",
        "preview_complete_terminal(", "validate_hosted_pci_relation_completion("] {
        let index = repair.find(admission)
            .unwrap_or_else(|| panic!("missing pre-effect terminal admission: {admission}"));
        assert!(index < pnp_effect,
            "{admission} must refuse before any PnP/provider publication");
    }
    assert!(repair.contains("Phase::Reprepare"),
        "a pre-effect terminal refusal must retain the CM receipt for forward repair");
}

#[test]
fn hosted_relation_retains_same_bus_exclusion_through_cm_ack() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let owner = source_block(&helper, "struct HostedRelationPublication {");
    assert!(owner.contains("BusRelationPublicationLease"),
        "the relation owner must retain exact same-bus exclusion through uncertain CM effects");
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    assert!(advance.contains("commit_prospective_relation_with_lease("),
        "only the retained relation owner may publish while the bus is excluded");
    let ack = advance.find("cm_mutation_transport::acknowledge(").unwrap();
    let release = advance.find("release_publication_lease(")
        .expect("the bus lease must be released after exact CM ACK");
    assert!(ack < release);
}

#[test]
fn hosted_relation_never_reenters_pnp_commit_after_local_publication() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    let precommit = source_block(advance, "Phase::PostCommitRepair => {");
    let terminal = source_block(advance, "Phase::FinishLocalPublication => {");
    assert!(precommit.contains("commit_prospective_relation_with_lease(")
        && precommit.contains("owner.phase = Phase::FinishLocalPublication"),
        "successful PnP/provider commit must enter a forward-only terminal phase");
    assert!(!terminal.contains("commit_prospective_relation_with_lease(")
        && !terminal.contains("Phase::Reprepare"),
        "catalog or terminal refusal after PnP publication must retain exact state without replay");
}

#[test]
fn hosted_relation_budget_edge_finishes_catalog_before_yield() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    let post = source_block(advance, "Phase::PostCommitRepair => {");
    let success = source_block(post, "Ok(()) => {");
    assert!(success.contains("finish_hosted_relation_local_publication(owner)"),
        "the same pump step that publishes PnP must finish catalog and terminal owners");
    assert!(!success.contains("continue;"),
        "a 16-step budget edge must not yield after PnP before catalog publication");
}

#[test]
fn config_child_start_waits_for_retained_relation_writer_release() {
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let gate = source_block(driver, "pub(crate) unsafe fn hosted_relation_cm_writer_pending(");
    assert!(gate.contains("HOSTED_DEVICE_RELATION_QUERY")
        && gate.contains("was_submitted()")
        && gate.contains("preparation.is_some()")
        && gate.contains("prepared.is_some()")
        && gate.contains("receipt.is_some()")
        && gate.contains("HostedRelationPublicationPhase::ReleaseBus"),
        "a submitted relation BEGIN may own the shared CM writer through release");

    let start = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
    let one = source_block(start, "unsafe fn start_one_devnode<");
    let gate_call = one.find("hosted_relation_cm_writer_pending(")
        .expect("config child start must consult the shared CM writer owner");
    let prepare = one.find("prepare_current_hosted_devnode(")
        .expect("child start must retain normal resource preparation");
    assert!(gate_call < prepare && one.contains("HostedPnpDevnodeProgress::BusRelationPending"),
        "the config PnP batch must retain the child before AddDevice enters CM");
}

#[test]
fn hosted_relation_v2_wal_barriers_precede_local_publication_and_ack() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    let durable = advance.find("owner.persistence.make_durable(").unwrap();
    let cm_commit = advance.find("cm_mutation_transport::commit(").unwrap();
    let durable_commit = advance.find("owner.persistence.commit_durable(")
        .expect("exact CM receipt must authorize marker and paired-header barriers");
    let local = advance.find("commit_prospective_relation_with_lease(").unwrap();
    let ack = advance.find("cm_mutation_transport::acknowledge(").unwrap();
    let storage_release = advance.find("owner.persistence.release_after_publication(")
        .expect("exact CM acknowledgement must release the retained WAL reserve");
    let bus_release = advance.find("release_publication_lease(").unwrap();
    assert!(durable < cm_commit && cm_commit < durable_commit
        && durable_commit < local && local < ack && ack < storage_release
        && storage_release < bus_release,
        "PREPARE→WAL barrier→CM COMMIT→marker→two anchors→PnP→ACK→release ordering");
    assert!(advance.contains("Phase::DurableCommit"),
        "uncertain marker or anchor must retain the exact publication owner for redrive");
}

#[test]
fn hosted_relation_v2_abort_keeps_wal_owner_through_acknowledged_cancel() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    let abort = advance.find("cm_mutation_transport::abort(").unwrap();
    let wal_abort = advance.find("owner.persistence.abort_after_receipt(")
        .expect("exact CM abort receipt must authorize WAL prepare rollback");
    let ack_abort = advance.find("cm_mutation_transport::acknowledge_abort(").unwrap();
    let release = advance.find("owner.persistence.release_rolled_back(")
        .expect("confirmed CM abort acknowledgement must release the WAL reserve");
    let providers = advance.rfind("batch.abort(io_manager_mut())").unwrap();
    let bus = advance.rfind("release_publication_lease(").unwrap();
    assert!(abort < wal_abort && wal_abort < ack_abort && ack_abort < release
        && release < providers && providers < bus,
        "abort receipt, WAL rollback, ACK_ABORT, provider cleanup and bus release must be retained");
}

#[test]
fn hosted_relation_zero_durable_journal_keeps_semantic_cm_commit() {
    let helper = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src/hosted_relation_publication.rs"
    )).expect("retained relation publication helper must exist");
    let advance = source_block(&helper, "unsafe fn advance_hosted_relation_publication(");
    let admit = source_block(advance, "Phase::Admit => {");
    assert!(admit.contains("validate_storage(prepared)")
        && admit.contains("owner.persistence.admit(prepared, bytes)"),
        "a volatile-only mutation needs exact NoStorage admission and CM COMMIT");
    assert!(!admit.contains("prepared.durable_journal().is_empty()"),
        "empty durable bytes alone must not turn a semantic mutation into ABORT");
    assert!(advance.contains("Phase::Commit"),
        "semantic CM publication must continue after NoStorage admission");
}

/// Every published image must say which changes it holds, and in the live volume's own order.
#[test]
fn every_image_capture_records_the_live_volumes_change_mark() {
    let boot = include_str!("../../../components/ntos-executive/src/writable_fs.rs");
    let native = include_str!("../../../components/ntos-executive/src/writable_fs/native_checkpoint.rs");
    let fold = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold.rs");
    let native_fold = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold/native.rs");
    assert!(boot.contains("capture.captured(image.proof().change_mark());"));
    assert!(native.contains("capture_epoch.captured(image.proof().change_mark());"));
    assert!(fold.contains("capture_epoch.captured(snapshot.proof().change_mark());"));
    // The native fold writes a private copy of the volume, whose changes count separately.
    let stage = source_block(native_fold, "unsafe fn advance_recheck()");
    let live = stage.find("CapturedSnapshot::capture(&lease, fs)").unwrap();
    let mark = stage.find("let live_mark = baseline.proof().change_mark();").unwrap();
    let staged = stage.find("CapturedSnapshot::capture(&lease, &staged)").unwrap();
    let record = stage.find("capture_epoch.captured(live_mark);").unwrap();
    assert!(live < mark && mark < staged && staged < record);
}

#[test]
fn a_native_journal_waits_for_an_image_only_if_none_holds_its_log() {
    let native = include_str!("../../../components/ntos-executive/src/writable_fs/hive_wal_native.rs");
    let poll = source_block(native, "pub(crate) unsafe fn poll_native_hive_journal(");
    let held = poll.find("if *started || !published_image_holds(&journal.path)? {")
        .expect("a started checkpoint is followed to its receipt, any other is not started");
    let checkpoint = poll.find("checkpoint_dirty_native()").unwrap();
    let validate = poll.find("finish_baseline(&journal.path").unwrap();
    assert!(held < checkpoint && checkpoint < validate,
        "the first record is validated with or without a new image");
}
