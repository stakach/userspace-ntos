//! Native SYSTEM create ownership from before BEGIN through exact terminal ACK.

use crate::*;
use alloc::string::String;
use crate::exec_handler::registry_admission::HostedRegistryPublication;
use nt_config_client::*;
use nt_process::RegistryKeyHandlePublication;
use nt_process::native_handle::NativeThreadProcessReference;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;
use nt_thread_start::amd64_context::UserApcContinuation;
use writable_fs::registry_wal::Journal as WalJournal;

struct HostedCaller {
    completion: HostedCompletion,
    pi: usize,
    tid: u64,
    badge: u64,
    reply: u64,
    logical: ProviderLogicalCaller,
    reference: NativeThreadProcessReference,
    _continuation: UserApcContinuation,
}

enum HostedCompletion {
    Create {
        publication: HostedRegistryPublication,
        parent_owner: RegistryKeyHandlePublication,
        parent: KeyRef,
        parent_target: CmSystemKeyTarget,
        leaf: String,
        grant: u32,
    },
    Existing {
        key_owner: RegistryKeyHandlePublication,
        key: KeyRef,
        target: CmSystemKeyTarget,
        kind: ExistingMutationKind,
        setup_write: Option<nt_hosted_runtime::SetupWriteCandidate>,
    },
    /// A value of a native service; a default locale takes effect with it.
    SystemValue { lease: SystemHiveKeyLease, physical_path: String, locale: Option<u32> },
    /// An accepted boot's Last Known Good; the lease is the `Select` key's.
    ControlSet { lease: SystemHiveKeyLease, physical_path: String, saved: String, retired: Option<String> },
}

/// What a committed SYSTEM mutation changed, named by the affected key's physical path. The
/// queue of changes that wait for the handler also holds a driver's watch of a key from before
/// the handler, and the close of that key: the watch sees what is committed between the two.
pub(crate) enum CommittedChange {
    Values,
    Security,
    KeyDeleted,
    /// Carries the new canonical path; the change itself is named by the old one.
    KeyRenamed(String),
    KeyRestored,
    KeyCreated,
    /// `Select` names a new control set: the keys that came and went with it.
    ControlSetSaved { saved: String, retired: Option<String> },
    Watched {
        body: (nt_process::ProcessId, u64),
        filter: u32,
        watch_tree: bool,
        watcher: crate::driver_launch::hosted_zw_notify_change_key::DriverKeyWatcher,
    },
    WatchedKeyClosed { body: (nt_process::ProcessId, u64) },
}

fn joined_key(parent: &str, leaf: &str) -> Option<String> {
    let mut path = String::new();
    path.try_reserve(parent.len() + 1 + leaf.len()).ok()?;
    path.push_str(parent);
    path.push('\\');
    path.push_str(leaf);
    Some(path)
}

fn owned_key(path: &str) -> Option<String> {
    let mut owned = String::new();
    owned.try_reserve(path.len()).ok()?;
    owned.push_str(path);
    Some(owned)
}

/// The change a caller's mutation makes once its COMMIT is durable. A provider's created key
/// is reported when its publication OPEN names it.
fn committed_change(caller: &Caller) -> Option<(String, CommittedChange)> {
    match caller {
        Caller::Hosted(HostedCaller { completion, .. }) => match completion {
            HostedCompletion::Create { parent_target, leaf, .. } =>
                Some((joined_key(&parent_target.physical_path, leaf)?, CommittedChange::KeyCreated)),
            HostedCompletion::Existing {
                kind: ExistingMutationKind::RenameKey { committed, .. }, ..
            } => {
                let (old, new) = committed.as_ref()?;
                Some((owned_key(old)?, CommittedChange::KeyRenamed(owned_key(new)?)))
            }
            HostedCompletion::Existing { target, kind, .. } => Some((
                owned_key(&target.physical_path)?,
                match kind {
                    ExistingMutationKind::SetValue | ExistingMutationKind::DeleteValue =>
                        CommittedChange::Values,
                    ExistingMutationKind::SetSecurity => CommittedChange::Security,
                    ExistingMutationKind::DeleteKey => CommittedChange::KeyDeleted,
                    ExistingMutationKind::RestoreKey => CommittedChange::KeyRestored,
                    // A time is not a change that a registry notification reports.
                    ExistingMutationKind::SetLastWriteTime => return None,
                    ExistingMutationKind::RenameKey { .. } => unreachable!("matched above"),
                },
            )),
            HostedCompletion::SystemValue { physical_path, .. } =>
                Some((owned_key(physical_path)?, CommittedChange::Values)),
            HostedCompletion::ControlSet { physical_path, saved, retired, .. } => Some((
                owned_key(physical_path)?,
                CommittedChange::ControlSetSaved {
                    saved: owned_key(saved)?,
                    retired: retired.as_deref().and_then(owned_key),
                },
            )),
        },
        Caller::Provider(caller) => caller.committed_change(),
    }
}

unsafe fn report_committed(handler: &mut ExecNtHandler, path: &str, change: &CommittedChange) {
    match change {
        CommittedChange::Values => handler.registry_key_values_changed(path),
        CommittedChange::Security => handler.registry_key_security_changed(path),
        CommittedChange::KeyDeleted => handler.registry_key_deleted(path),
        CommittedChange::KeyRenamed(new) => handler.registry_key_renamed(path, new),
        CommittedChange::KeyRestored => handler.registry_key_restored(path),
        CommittedChange::KeyCreated => handler.registry_subkey_created(path),
        &CommittedChange::Watched { body, filter, watch_tree, watcher } => {
            let status = handler.watch_key_for_driver(body, path, filter, watch_tree, watcher);
            if status & 0x8000_0000 != 0 {
                print_str(b"[cm-notify] early driver watch lost status=0x");
                print_hex(status);
                print_str(b"\n");
            }
        }
        &CommittedChange::WatchedKeyClosed { body: (process, handle) } =>
            handler.registry_notify_handle_closed(process, handle),
        CommittedChange::ControlSetSaved { saved, retired } => {
            handler.registry_subkey_created(saved);
            handler.registry_key_values_changed(path);
            if let Some(retired) = retired {
                handler.registry_subtree_deleted(retired);
            }
        }
    }
}

/// Report now when a handler is present; otherwise keep the change for the next hosted redrive.
unsafe fn note_committed(context: &mut HostedContext<'_>, change: Option<(String, CommittedChange)>) {
    let Some((path, change)) = change else { return; };
    match context.as_mut() {
        Some(handler) => report_committed(handler, &path, &change),
        None => {
            let queue = &mut *core::ptr::addr_of_mut!(COMMITTED_CHANGES);
            if queue.try_reserve(1).is_ok() {
                queue.push((path, change));
                COMMITTED_CHANGES_READY.store(true, Ordering::Release);
            }
        }
    }
}

/// A path-addressed CM write committed without a handler (a provider or the executive's own
/// configuration). Name it as the notify sessions do: a SYSTEM path by the physical path its
/// mounted CurrentControlSet selects, any other path as written. The next hosted redrive reports
/// it in commit order, like a provider pump's SYSTEM commit.
pub(crate) unsafe fn queue_path_committed_change(path: &str, change: CommittedChange) {
    let physical = match crate::config_manager_resolve_system_hive_path(path) {
        Ok(resolved) => resolved.physical_path,
        Err(_) => match owned_key(path) {
            Some(path) => path,
            None => return,
        },
    };
    let _durable = allocator::enter_durable();
    let queue = &mut *core::ptr::addr_of_mut!(COMMITTED_CHANGES);
    if queue.try_reserve(1).is_ok() {
        queue.push((physical, change));
        COMMITTED_CHANGES_READY.store(true, Ordering::Release);
    }
}

/// Keep a driver's watch of the key at `path` until there is a handler to arm it.
pub(crate) unsafe fn queue_driver_watch(
    body: (nt_process::ProcessId, u64),
    path: &str,
    filter: u32,
    watch_tree: bool,
    watcher: crate::driver_launch::hosted_zw_notify_change_key::DriverKeyWatcher,
) -> u32 {
    if filter & !nt_config_notify::REG_LEGAL_CHANGE_FILTER != 0 {
        return nt_process::STATUS_INVALID_PARAMETER;
    }
    let _durable = allocator::enter_durable();
    let queue = &mut *core::ptr::addr_of_mut!(COMMITTED_CHANGES);
    let Some(path) = owned_key(path).filter(|_| queue.try_reserve(1).is_ok()) else {
        return nt_process::STATUS_INSUFFICIENT_RESOURCES;
    };
    queue.push((path, CommittedChange::Watched { body, filter, watch_tree, watcher }));
    COMMITTED_CHANGES_READY.store(true, Ordering::Release);
    nt_process::STATUS_PENDING
}

/// A driver closed a key before there is a handler. Only the key of a waiting watch matters.
pub(crate) unsafe fn queue_watched_key_close(body: (nt_process::ProcessId, u64)) {
    let queue = &mut *core::ptr::addr_of_mut!(COMMITTED_CHANGES);
    if !queue.iter().any(|(_, change)| {
        matches!(change, CommittedChange::Watched { body: watched, .. } if *watched == body)
    }) {
        return;
    }
    let _durable = allocator::enter_durable();
    if queue.try_reserve(1).is_ok() {
        queue.push((String::new(), CommittedChange::WatchedKeyClosed { body }));
    } else {
        // A watch must not outlive its key, whose handle value can be used again.
        queue.retain(|(_, change)| {
            !matches!(change, CommittedChange::Watched { body: watched, .. } if *watched == body)
        });
    }
}

pub(crate) unsafe fn report_queued_committed(handler: &mut ExecNtHandler) {
    if !COMMITTED_CHANGES_READY.swap(false, Ordering::AcqRel) { return; }
    let queued = {
        let _durable = allocator::enter_durable();
        core::mem::take(&mut *core::ptr::addr_of_mut!(COMMITTED_CHANGES))
    };
    for (path, change) in &queued {
        report_committed(handler, path, change);
    }
    let _durable = allocator::enter_durable();
    drop(queued);
}

enum ExistingMutationKind {
    SetValue,
    DeleteValue,
    SetSecurity,
    SetLastWriteTime,
    DeleteKey,
    /// The canonical paths of the key before and after the rename, once CM committed it.
    RenameKey { name: String, committed: Option<(String, String)> },
    RestoreKey,
}

/// CM has committed a rename: every handle at or below the key takes its new path before any other
/// request can compare it with CM's.
fn rename_committed_key(caller: &mut Caller) {
    let Caller::Hosted(HostedCaller { completion: HostedCompletion::Existing {
        target, kind: ExistingMutationKind::RenameKey { name, committed }, ..
    }, .. }) = caller else { return };
    let _durable = allocator::enter_durable();
    let old = nt_hive_core::canon_path(&target.physical_path);
    let parent = old.rsplit_once('\\').map_or("", |(parent, _)| parent);
    let new = nt_hive_core::canon_path(&alloc::format!("{parent}\\{name}"));
    registry_key_targets::rename_system(&old, &new);
    *committed = Some((old, new));
}

#[must_use = "release the exact Key reservation or transfer it to retained mutation work"]
pub(crate) struct HostedExistingKey {
    key: KeyRef,
    target: CmSystemKeyTarget,
    owner: Option<RegistryKeyHandlePublication>,
}

impl HostedExistingKey {
    pub(crate) fn lease(&self) -> nt_config_client::SystemHiveKeyLease {
        self.target.lease
    }

    pub(crate) fn validate(&self, information: &nt_config_client::LeasedHiveKeyInformation) -> Result<(), u32> {
        let current = registry_key_targets::system(self.key).ok_or(0xC000_0008u32)?;
        if current.lease != self.target.lease
            || nt_hive_core::canon_path(&information.path)
                != nt_hive_core::canon_path(&current.physical_path)
        {
            return Err(0xC000_0008);
        }
        Ok(())
    }

    pub(crate) unsafe fn information(&self) -> Result<nt_config_client::LeasedHiveKeyInformation, u32> {
        let information = config_manager_query_leased_system_hive_key_information(self.lease())
            .map_err(|status| status as u32)?;
        self.validate(&information)?;
        Ok(information)
    }

    pub(crate) fn abort(mut self, handler: &mut ExecNtHandler) {
        if let Some(target) = self.owner.take().unwrap().abort(&mut handler.pm)
            .expect("retained existing Key admission") {
            handler.release_registry_key_target(target);
        }
    }
}

#[path = "registry_mutation_retry.rs"]
mod retry;

/// Bind a hidden PM reference before any CM query can reenter the executive.
pub(crate) fn retain_hosted_existing(handler: &mut ExecNtHandler, key: KeyRef) -> Result<HostedExistingKey, u32> {
    let target = registry_key_targets::system(key).ok_or(0xC000_0008u32)?;
    let tid = u32::try_from(handler.current_tid).map_err(|_| 0xC000_0008u32)?;
    let lifetime = handler.pm.thread_lifetime(tid).ok_or(0xC000_0008u32)?;
    let caller = handler.pm.capture_native_handle_caller(lifetime, nt_types::AccessMode::UserMode)?;
    let mut owner = handler.pm.reserve_native_registry_key_handle(caller, 0)?;
    if let Err(status) = owner.bind(&mut handler.pm, key, 0) {
        owner.abort(&mut handler.pm).expect("unbound existing Key reservation");
        return Err(status);
    }
    Ok(HostedExistingKey { key, target, owner: Some(owner) })
}

#[path = "registry_mutation_provider.rs"]
mod provider;
pub(crate) use provider::{
    submit_provider, submit_provider_existing, submit_provider_interface, submit_provider_reported_device, DeferredRegistryExisting, ProviderRegistryResult,
    ProviderKeyMutation,
};

enum Caller {
    Hosted(HostedCaller),
    Provider(provider::ProviderCaller),
}

impl Caller {
    fn logical(&self) -> Option<ProviderLogicalCaller> {
        match self {
            Self::Hosted(caller) => Some(caller.logical),
            Self::Provider(caller) => caller.logical,
        }
    }

    /// Whether a stale BEGIN is repeated once the leased Key it names answers again.
    fn rebases_by_key(&self) -> bool {
        !matches!(self, Self::Provider(caller) if caller.admission.device_write_mount().is_some())
    }

    fn leaf(&self) -> &str {
        match self {
            Self::Hosted(HostedCaller { completion: HostedCompletion::Create { leaf, .. }, .. }) => leaf,
            Self::Hosted(_) => unreachable!("non-create mutation does not open a child"),
            Self::Provider(provider::ProviderCaller {
                admission: provider::ProviderAdmission::Create(admission), ..
            }) => &admission.leaf,
            Self::Provider(_) => unreachable!("existing provider Key does not open a child"),
        }
    }
}

type HostedContext<'a> = Option<&'a mut ExecNtHandler>;

fn system_mutation_storage(prepared: &PreparedSystemHiveMutation) -> Result<Vec<u8>, u32> {
    let journal = prepared.durable_journal();
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(journal.len()).map_err(|_| 0xC000_009Au32)?;
    bytes.extend_from_slice(journal);
    Ok(bytes)
}

enum Phase {
    ProviderAdmit,
    Begin(CmMutationBeginAttempt<()>),
    Prepare(SystemHiveMutationPreparation<()>),
    Admit,
    Durable,
    Commit,
    CommitDurable,
    Open,
    Acknowledge,
    ReleasePublication(SystemHiveMutationAcknowledgement),
    Abort,
    Rollback,
    DurableAbort(SystemHiveMutationAbortReceipt),
    AcknowledgeAbort(SystemHiveMutationAbortReceipt),
    ReleaseRollback(SystemHiveMutationAbortAcknowledgement),
    Complete,
    ReadyReply,
    ReplyEntered,
    ReplySent,
    RevokeReply,
    RetypeReply,
    ReconcileRuntime,
    ProviderReplyEntered,
}

enum PersistenceOwner {
    Unadmitted,
    CapacityOnly,
    NoStorage,
    Admitting { recheck_id: u64, bytes: Vec<u8> },
    BatchAdmissionPending { owner: writable_fs::registry_wal::BatchOwner, bytes: Vec<u8> },
    BatchSlot { epoch: u64, reservation: Option<writable_fs::registry_wal::BatchReservation> },
    Legacy(writable_fs::registry_journal::Journal<()>),
    Wal(WalJournal),
}

/// The local admission operation most recently attempted. This witness never grants a lease
/// or selects a retry; the existing provider retry receipt uses it only for unadmitted Busy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PersistenceAdmitBoundary {
    Unobserved,
    EnsureMounted,
    SnapshotCapacity,
    BatchReserve,
    BatchFrameDrain,
    BatchHoldsReserve,
    MountDraining,
    NativeRecheckBegin,
    NativeRecheckAwait,
    RecheckedBatchOwner,
    BatchInstall,
    LegacyJournal,
    WalJournal,
}

impl PersistenceAdmitBoundary {
    /// Admission stopped because another owner has the snapshot reserve.
    fn awaits_reserve(self) -> bool {
        matches!(self, Self::BatchHoldsReserve | Self::BatchFrameDrain | Self::NativeRecheckBegin)
    }

    fn label(self) -> &'static [u8] {
        match self {
            Self::Unobserved => b"unobserved",
            Self::EnsureMounted => b"ensure-mounted",
            Self::SnapshotCapacity => b"snapshot-capacity",
            Self::BatchReserve => b"batch-reserve-slot",
            Self::BatchFrameDrain => b"batch-frame-drain",
            Self::BatchHoldsReserve => b"batch-holds-reserve",
            Self::MountDraining => b"mount-draining",
            Self::NativeRecheckBegin => b"native-recheck-begin",
            Self::NativeRecheckAwait => b"native-recheck-await",
            Self::RecheckedBatchOwner => b"rechecked-batch-owner",
            Self::BatchInstall => b"batch-install",
            Self::LegacyJournal => b"legacy-journal",
            Self::WalJournal => b"wal-journal",
        }
    }
}

/// One retained storage owner, chosen from the mounted snapshot format before CM COMMIT.
/// The exact CM receipt and typed acknowledgement are required to release either format.
pub(crate) struct MutationPersistence {
    owner: PersistenceOwner,
    capacity_admitted: bool,
    binding: Option<SystemHiveMutationStorageBinding>,
    commit_receipt: Option<SystemHiveMutationCommitReceipt>,
    abort_receipt: Option<SystemHiveMutationAbortReceipt>,
    marker_complete: bool,
    last_admit_boundary: PersistenceAdmitBoundary,
}

impl MutationPersistence {
    pub(crate) fn admission_recheck_id(&self) -> Option<u64> {
        match &self.owner {
            PersistenceOwner::Admitting { recheck_id, .. } if *recheck_id != 0 =>
                Some(*recheck_id),
            _ => None,
        }
    }

    pub(crate) fn has_native_wal(&self) -> bool {
        matches!(&self.owner, PersistenceOwner::Wal(_))
    }

    pub(crate) fn admitting(&self) -> bool {
        matches!(&self.owner,
            PersistenceOwner::Admitting { .. } | PersistenceOwner::BatchAdmissionPending { .. })
    }

    pub(crate) fn pending_batch_install(&self) -> bool {
        matches!(&self.owner, PersistenceOwner::BatchAdmissionPending { .. })
    }

    pub(crate) fn claim_native_wal_io(&mut self) -> Result<Option<(nt_fs::AsyncWalIoRequest, nt_fs::BlockOperation, Vec<u8>, nt_memory_manager::SectionMountId)>, u32> {
        let PersistenceOwner::Wal(wal) = &mut self.owner else { return Ok(None); };
        let mount = wal.mount();
        wal.claim_native_io().map(|claim| claim.map(|(request, operation, input)| (request, operation, input, mount)))
    }

    pub(crate) fn native_wal_mut(&mut self) -> Option<&mut WalJournal> {
        match &mut self.owner { PersistenceOwner::Wal(wal) => Some(wal), _ => None }
    }

    pub(crate) fn new() -> Self {
        Self {
            owner: PersistenceOwner::Unadmitted,
            capacity_admitted: false,
            binding: None,
            commit_receipt: None,
            abort_receipt: None,
            marker_complete: false,
            last_admit_boundary: PersistenceAdmitBoundary::Unobserved,
        }
    }

    pub(crate) fn has_journal(&self) -> bool {
        matches!(&self.owner,
            PersistenceOwner::Legacy(_) | PersistenceOwner::Wal(_) | PersistenceOwner::BatchSlot { .. })
    }

    /// A CM receipt may advance publication before the batch marker reaches stable storage.
    pub(crate) fn waits_for_batch_barrier(&self) -> bool {
        matches!(&self.owner, PersistenceOwner::BatchSlot { .. })
    }

    pub(crate) unsafe fn admit(
        &mut self,
        prepared: &PreparedSystemHiveMutation,
        bytes: Vec<u8>,
    ) -> Result<(), u32> {
        self.last_admit_boundary = PersistenceAdmitBoundary::Unobserved;
        if matches!(&self.owner, PersistenceOwner::BatchAdmissionPending { .. }) {
            let PersistenceOwner::BatchAdmissionPending { owner, bytes: retained } =
                core::mem::replace(&mut self.owner, PersistenceOwner::Unadmitted)
            else { unreachable!() };
            drop(bytes);
            self.last_admit_boundary = PersistenceAdmitBoundary::BatchInstall;
            let epoch = match writable_fs::system_wal_batch_native::install(owner) {
                Ok(epoch) => epoch,
                Err((_status, owner)) => {
                    self.owner = PersistenceOwner::BatchAdmissionPending { owner, bytes: retained };
                    return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
                }
            };
            return self.reserve_batch_slot(prepared, retained, epoch);
        }
        if let PersistenceOwner::Admitting { recheck_id, .. } = &self.owner {
            let recheck_id = *recheck_id;
            self.last_admit_boundary = PersistenceAdmitBoundary::NativeRecheckAwait;
            let Some((lease, token, rechecked)) =
                writable_fs::snapshot_storage::take_rechecked_wal_continuation(recheck_id)?
            else { return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32); };
            let PersistenceOwner::Admitting { bytes: retained, .. } =
                core::mem::replace(&mut self.owner, PersistenceOwner::Unadmitted)
            else { unreachable!() };
            // The prepared CM bytes are checked again by admit_rechecked before its lease
            // moves into the WAL. The retained copy is the only bytes that may be persisted.
            drop(bytes);
            let durable_generation = LIVE_CONFIG_MANAGER_SYSTEM_GENERATION.load(Ordering::Acquire);
            self.last_admit_boundary = PersistenceAdmitBoundary::RecheckedBatchOwner;
            let owner = writable_fs::registry_wal::BatchOwner::admit_rechecked(
                prepared, lease, token, rechecked, durable_generation,
            )?;
            self.last_admit_boundary = PersistenceAdmitBoundary::BatchInstall;
            let epoch = match writable_fs::system_wal_batch_native::install(owner) {
                Ok(epoch) => epoch,
                Err((_status, owner)) => {
                    self.owner = PersistenceOwner::BatchAdmissionPending { owner, bytes: retained };
                    return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
                }
            };
            return self.reserve_batch_slot(prepared, retained, epoch);
        }
        assert!(matches!(&self.owner, PersistenceOwner::Unadmitted), "one storage owner per CM mutation");
        self.last_admit_boundary = PersistenceAdmitBoundary::EnsureMounted;
        writable_fs::ensure_mounted()?;
        if !writable_fs::legacy_snapshot_writes_allowed() {
            self.last_admit_boundary = PersistenceAdmitBoundary::SnapshotCapacity;
            let admitted = writable_fs::system_snapshot_capacity::admit(prepared)?;
            if !bytes.is_empty() && !admitted {
                return Err(nt_fs::STATUS_DATA_ERROR);
            }
            self.capacity_admitted = admitted;
            if admitted { self.binding = Some(prepared.storage_binding()); }
        }
        if let Some(epoch) = writable_fs::system_wal_batch_native::active_epoch_for(prepared) {
            return self.reserve_batch_slot(prepared, bytes, epoch);
        }
        // An empty semantic journal still occupies one CM generation. It cannot bypass a
        // sealed batch whose earlier published bytes have not reached their physical barrier.
        if writable_fs::system_wal_batch_native::holds_reserve() {
            self.last_admit_boundary = PersistenceAdmitBoundary::BatchHoldsReserve;
            return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
        }
        if bytes.is_empty() {
            // Volatile-only and idempotent CM mutations have semantic work but no durable
            // journal. They still COMMIT and ACK; no WAL serial is consumed.
            self.owner = PersistenceOwner::NoStorage;
            self.binding = Some(prepared.storage_binding());
            return Ok(());
        }
        match crate::fs_loader::exec_fs_mount_identity()
            .and_then(crate::fs_loader::exec_block_route_kind) {
            Some(nt_fs::BlockSourceKind::Draining) => {
                self.last_admit_boundary = PersistenceAdmitBoundary::MountDraining;
                return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
            }
            Some(nt_fs::BlockSourceKind::Native) => {
                self.last_admit_boundary = PersistenceAdmitBoundary::NativeRecheckBegin;
                let recheck_id = writable_fs::snapshot_storage::begin_wal_continuation_recheck()
                    .map_err(|status| if writable_fs::native_snapshot_io::admission_busy(status) {
                        nt_status::NtStatus::DEVICE_BUSY.raw() as u32
                    } else { status })?;
                self.binding = Some(prepared.storage_binding());
                self.owner = PersistenceOwner::Admitting { recheck_id, bytes };
                return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
            }
            _ => {}
        }
        self.owner = if writable_fs::legacy_snapshot_writes_allowed() {
            self.last_admit_boundary = PersistenceAdmitBoundary::LegacyJournal;
            let journal = writable_fs::registry_journal::Journal::admit(bytes, ())
                .map_err(|(status, _, ())| status)?;
            PersistenceOwner::Legacy(journal)
        } else {
            self.last_admit_boundary = PersistenceAdmitBoundary::WalJournal;
            let wal = WalJournal::admit(prepared, bytes)?;
            PersistenceOwner::Wal(wal)
        };
        self.binding = Some(prepared.storage_binding());
        Ok(())
    }

    unsafe fn reserve_batch_slot(
        &mut self, prepared: &PreparedSystemHiveMutation, bytes: Vec<u8>, epoch: u64,
    ) -> Result<(), u32> {
        self.last_admit_boundary = PersistenceAdmitBoundary::BatchReserve;
        match writable_fs::system_wal_batch_native::reserve(epoch, prepared, bytes) {
            Ok(reservation) => {
                self.binding = Some(prepared.storage_binding());
                self.owner = PersistenceOwner::BatchSlot { epoch, reservation: Some(reservation) };
                Ok(())
            }
            Err((nt_fs::SystemWalBatchError::OutOfSpace, _bytes))
                if writable_fs::system_wal_batch_native::has_collected_entries(epoch) => {
                // Earlier published rows occupy this bounded frame. Their independent
                // physical owner can drain; this row has not entered CM COMMIT and retries
                // against the next batch. A single oversized row remains a terminal error.
                self.last_admit_boundary = PersistenceAdmitBoundary::BatchFrameDrain;
                writable_fs::system_wal_batch_native::request_drain(epoch)?;
                Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32)
            }
            Err((error, _bytes)) =>
                Err(writable_fs::system_wal_batch_native::batch_error_status(error)),
        }
    }

    pub(crate) fn make_durable(&mut self) -> Result<(), u32> {
        match &mut self.owner {
            PersistenceOwner::Legacy(journal) => journal.make_durable(),
            PersistenceOwner::Wal(wal) => wal.prepare(),
            PersistenceOwner::BatchSlot { reservation: Some(_), .. }
            | PersistenceOwner::NoStorage | PersistenceOwner::Unadmitted => Ok(()),
            PersistenceOwner::CapacityOnly | PersistenceOwner::Admitting { .. }
            | PersistenceOwner::BatchAdmissionPending { .. }
            | PersistenceOwner::BatchSlot { reservation: None, .. } =>
                Err(nt_fs::STATUS_DEVICE_NOT_READY),
        }
    }

    pub(crate) fn begin_publication(&mut self) -> Result<(), u32> {
        if let PersistenceOwner::Legacy(journal) = &mut self.owner {
            journal.begin_publication()?;
        }
        Ok(())
    }

    pub(crate) fn commit_durable(
        &mut self,
        receipt: SystemHiveMutationCommitReceipt,
    ) -> Result<(), u32> {
        let binding = self.binding.ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
        if !receipt.matches_storage_binding(binding)
            || self.abort_receipt.is_some()
            || self.commit_receipt.is_some_and(|previous| previous != receipt)
        {
            return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
        }
        self.commit_receipt = Some(receipt);
        if let PersistenceOwner::BatchSlot { epoch, reservation } = &mut self.owner {
            let slot = reservation.take().ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
            match unsafe { writable_fs::system_wal_batch_native::append_committed(*epoch, slot, receipt) } {
                Ok(()) => return Ok(()),
                Err((error, slot)) => {
                    *reservation = Some(slot);
                    return Err(writable_fs::system_wal_batch_native::batch_error_status(error));
                }
            }
        }
        if let PersistenceOwner::Wal(wal) = &mut self.owner {
            if !self.marker_complete {
                wal.commit_marker(receipt)?;
                self.marker_complete = true;
            }
            wal.anchor()?;
        }
        // This is the only per-row durable publication authority. A batch returns
        // above with only CM publication; its retained owner advances this counter
        // after the shared marker and both anchors settle.
        LIVE_CONFIG_MANAGER_SYSTEM_GENERATION.fetch_max(
            receipt.outcome().generation, Ordering::AcqRel,
        );
        Ok(())
    }

    pub(crate) fn rollback(&mut self) -> Result<(), u32> {
        match &mut self.owner {
            PersistenceOwner::Legacy(journal) => journal.rollback(),
            PersistenceOwner::Wal(_) | PersistenceOwner::BatchSlot { .. }
            | PersistenceOwner::NoStorage | PersistenceOwner::Unadmitted => Ok(()),
            PersistenceOwner::CapacityOnly | PersistenceOwner::Admitting { .. }
            | PersistenceOwner::BatchAdmissionPending { .. } =>
                Err(nt_fs::STATUS_DEVICE_NOT_READY),
        }
    }

    pub(crate) fn abort_after_receipt(
        &mut self,
        receipt: SystemHiveMutationAbortReceipt,
    ) -> Result<(), u32> {
        if self.binding.is_some_and(|binding| !receipt.matches_storage_binding(binding))
            || self.commit_receipt.is_some()
            || self.abort_receipt.is_some_and(|previous| previous != receipt)
        {
            return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
        }
        self.abort_receipt = Some(receipt);
        if let PersistenceOwner::BatchSlot { epoch, reservation } = &mut self.owner {
            let slot = reservation.take().ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
            match unsafe { writable_fs::system_wal_batch_native::cancel(*epoch, slot) } {
                Ok(_bytes) => return Ok(()),
                Err((error, slot)) => {
                    *reservation = Some(slot);
                    return Err(writable_fs::system_wal_batch_native::batch_error_status(error));
                }
            }
        }
        if let PersistenceOwner::Wal(wal) = &mut self.owner {
            wal.abort_prepared(receipt)?;
        }
        Ok(())
    }

    pub(crate) unsafe fn release_after_publication(
        &mut self,
        ack: SystemHiveMutationAcknowledgement,
    ) -> Result<(), u32> {
        if self.commit_receipt != Some(ack.receipt()) {
            return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
        }
        match core::mem::replace(&mut self.owner, PersistenceOwner::Unadmitted) {
            PersistenceOwner::CapacityOnly => {}
            PersistenceOwner::NoStorage => {}
            PersistenceOwner::Admitting { recheck_id, bytes } => {
                self.owner = PersistenceOwner::Admitting { recheck_id, bytes };
                return Err(nt_fs::STATUS_DEVICE_NOT_READY);
            }
            PersistenceOwner::BatchAdmissionPending { owner, bytes } => {
                self.owner = PersistenceOwner::BatchAdmissionPending { owner, bytes };
                return Err(nt_fs::STATUS_DEVICE_NOT_READY);
            }
            PersistenceOwner::BatchSlot { epoch, reservation } => {
                if reservation.is_some() {
                    self.owner = PersistenceOwner::BatchSlot { epoch, reservation };
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
            }
            PersistenceOwner::Unadmitted => return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST),
            PersistenceOwner::Legacy(journal) => match journal.release_after_publication() {
                Ok(()) => {}
                Err(journal) => {
                    self.owner = PersistenceOwner::Legacy(journal);
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
            },
            PersistenceOwner::Wal(wal) => match wal.release_after_ack(ack) {
                Ok(()) => {}
                Err(wal) => {
                    self.owner = PersistenceOwner::Wal(wal);
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
            },
        }
        self.owner = PersistenceOwner::CapacityOnly;
        self.finish_committed_capacity()
    }

    unsafe fn finish_committed_capacity(&mut self) -> Result<(), u32> {
        if self.capacity_admitted {
            writable_fs::system_snapshot_capacity::commit_after_ack(
                self.binding.ok_or(nt_fs::STATUS_DATA_ERROR)?,
            )?;
            self.capacity_admitted = false;
        }
        self.owner = PersistenceOwner::Unadmitted;
        Ok(())
    }

    unsafe fn finish_aborted_capacity(&mut self) -> Result<(), u32> {
        if self.capacity_admitted {
            writable_fs::system_snapshot_capacity::abort_after_ack(
                self.binding.ok_or(nt_fs::STATUS_DATA_ERROR)?,
            )?;
            self.capacity_admitted = false;
        }
        self.owner = PersistenceOwner::Unadmitted;
        Ok(())
    }

    pub(crate) unsafe fn release_rolled_back(
        &mut self,
        ack: SystemHiveMutationAbortAcknowledgement,
    ) -> Result<(), u32> {
        if self.abort_receipt != Some(ack.receipt()) {
            return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
        }
        if let PersistenceOwner::Admitting { recheck_id, .. } = &self.owner {
            let recheck_id = *recheck_id;
            match writable_fs::snapshot_storage::take_rechecked_wal_continuation(recheck_id) {
                Ok(None) => return Err(nt_fs::STATUS_DEVICE_NOT_READY),
                Err(status) => {
                    if writable_fs::snapshot_storage::recheck_was_aborted_no_effect(recheck_id) {
                        self.owner = PersistenceOwner::CapacityOnly;
                        return self.finish_aborted_capacity();
                    }
                    return Err(status);
                }
                Ok(Some((lease, token, proof))) => {
                    if let Err((status, token, pair)) =
                        writable_fs::snapshot_storage::install_wal_continuation(
                            &lease, token, proof.into_pair()) {
                        core::mem::forget(lease);
                        core::mem::forget(token);
                        core::mem::forget(pair);
                        writable_fs::block_uncertain_snapshot_reserve();
                        return Err(status);
                    }
                    drop(lease);
                    self.owner = PersistenceOwner::CapacityOnly;
                    return self.finish_aborted_capacity();
                }
            }
        }
        match core::mem::replace(&mut self.owner, PersistenceOwner::Unadmitted) {
            PersistenceOwner::CapacityOnly | PersistenceOwner::NoStorage
            | PersistenceOwner::Unadmitted => {}
            PersistenceOwner::Admitting { recheck_id, bytes } => {
                self.owner = PersistenceOwner::Admitting { recheck_id, bytes };
                return Err(nt_fs::STATUS_DEVICE_NOT_READY);
            }
            PersistenceOwner::BatchAdmissionPending { owner, bytes } => {
                self.owner = PersistenceOwner::BatchAdmissionPending { owner, bytes };
                return Err(nt_fs::STATUS_DEVICE_NOT_READY);
            }
            PersistenceOwner::BatchSlot { epoch, reservation } => {
                if reservation.is_some() {
                    self.owner = PersistenceOwner::BatchSlot { epoch, reservation };
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
            }
            PersistenceOwner::Legacy(journal) => match journal.release_rolled_back() {
                Ok(()) => {}
                Err(journal) => {
                    self.owner = PersistenceOwner::Legacy(journal);
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
            },
            PersistenceOwner::Wal(wal) => match wal.release_after_abort(ack) {
                Ok(()) => {}
                Err(wal) => {
                    self.owner = PersistenceOwner::Wal(wal);
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
            }
        }
        self.owner = PersistenceOwner::CapacityOnly;
        self.finish_aborted_capacity()
    }
}

struct Work {
    id: u64,
    caller: Caller,
    phase: Phase,
    prepared: Option<PreparedSystemHiveMutation>,
    persistence: MutationPersistence,
    receipt: Option<SystemHiveMutationCommitReceipt>,
    opening: Option<cm_key_ownership::PublicationOpen>,
    /// The new Key of a process, from its open until `Complete` hands it to the process.
    opened: Option<KeyRef>,
    status: u32,
    cancelled: bool,
    commit_entered: bool,
    published: bool,
    last_refusal: Option<(&'static str, u32)>,
    refusal_count: u64,
    retry_at: u64,
}

impl Work {
    /// Whether this pass can run the write's next step. A process's write needs its process
    /// only once CM has released the writer lease: for its handle and its reply. All steps
    /// before run anywhere, because a driver may wait for that lease with root held (#1348).
    fn runs(&self, with_process: bool) -> bool {
        with_process
            || matches!(self.caller, Caller::Provider(_))
            || !matches!(self.phase, Phase::Complete | Phase::ReadyReply | Phase::ReplyEntered
                | Phase::ReplySent | Phase::RevokeReply | Phase::RetypeReply
                | Phase::ReconcileRuntime)
    }
}

static mut ATTEMPTS: CmMutationBeginAttempts =
    CmMutationBeginAttempts::with_clock(crate::nt_system_time_100ns);
static mut WORK: Vec<Option<Work>> = Vec::new();
/// Shared by syscall rows and relation publications observed in the same CM outcome ledger.
static NEXT_WORK_ID: AtomicU64 = AtomicU64::new(1);

/// The executive retains one process-local CM outcome ledger across rows and parked flushes.
/// Its state transitions and ticket identity checks are independently tested in nt-config-client.
pub(crate) use nt_config_client::SystemCommitOutcome;
static mut SYSTEM_COMMIT_OBSERVATIONS: nt_config_client::SystemCommitObservations =
    nt_config_client::SystemCommitObservations::new();

/// A flush's exact claim on one entered CM COMMIT outcome. Its pure ticket is returned to
/// this wrapper on any release refusal, so a parked flush can retain it without guessing.
#[must_use = "release the exact CM COMMIT observation after fixing the flush target"]
pub(crate) struct SystemCommitTicket {
    inner: Option<nt_config_client::SystemCommitObservationTicket>,
}

impl SystemCommitTicket {
    fn live(&self) -> &nt_config_client::SystemCommitObservationTicket {
        self.inner.as_ref().expect("retained SYSTEM COMMIT observation")
    }
    pub(crate) fn work_id(&self) -> u64 { self.live().work_id() }
    pub(crate) fn mount(&self) -> SystemHiveMount { self.live().mount() }
    pub(crate) fn generation(&self) -> u64 { self.live().generation() }
}

impl Drop for SystemCommitTicket {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else { return; };
        let ledger = unsafe { &mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS) };
        if let Err((error, inner)) = ledger.release(inner) {
            let status = system_commit_status(error);
            writable_fs::block_uncertain_snapshot_reserve();
            print_str(b"[cm-commit-observation] dropped-ticket-release status=0x");
            print_hex(status);
            print_str(b"\n");
            core::mem::forget(inner);
        }
    }
}

fn system_commit_status(error: nt_config_client::SystemCommitObservationError) -> u32 {
    match error {
        nt_config_client::SystemCommitObservationError::Invalid =>
            nt_fs::STATUS_INVALID_DEVICE_REQUEST,
        nt_config_client::SystemCommitObservationError::Busy =>
            nt_status::NtStatus::DEVICE_BUSY.raw() as u32,
        nt_config_client::SystemCommitObservationError::Exhausted =>
            nt_fs::STATUS_INSUFFICIENT_RESOURCES,
    }
}

pub(crate) unsafe fn arm_system_commit(work_id: u64, prepared: &PreparedSystemHiveMutation) -> Result<(), u32> {
    (&mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS))
        .arm(work_id, prepared).map_err(system_commit_status)
}

pub(crate) unsafe fn enter_system_commit(work_id: u64, prepared: &PreparedSystemHiveMutation) -> Result<(), u32> {
    (&mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS))
        .enter(work_id, prepared).map_err(system_commit_status)
}

pub(crate) unsafe fn publish_system_commit(
    work_id: u64, prepared: &PreparedSystemHiveMutation,
    receipt: SystemHiveMutationCommitReceipt,
) -> Result<(), u32> {
    (&mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS))
        .publish(work_id, prepared, receipt).map_err(system_commit_status)
}

pub(crate) unsafe fn abort_system_commit(
    work_id: u64, prepared: &PreparedSystemHiveMutation,
    ack: SystemHiveMutationAbortAcknowledgement,
) -> Result<(), u32> {
    (&mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS))
        .no_effect(work_id, prepared, ack).map_err(system_commit_status)
}

pub(crate) unsafe fn capture_system_commit(
    mount: SystemHiveMount,
) -> Result<Option<SystemCommitTicket>, u32> {
    (&mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS))
        .capture(mount).map(|ticket| ticket.map(|inner| SystemCommitTicket { inner: Some(inner) }))
        .map_err(system_commit_status)
}

pub(crate) unsafe fn poll_system_commit(ticket: &SystemCommitTicket)
    -> Result<SystemCommitOutcome, u32>
{
    (&*core::ptr::addr_of!(SYSTEM_COMMIT_OBSERVATIONS))
        .poll(ticket.live()).map_err(system_commit_status)
}

/// A refusal returns the same move-only ticket to the caller's parked flush.
pub(crate) unsafe fn release_system_commit(
    mut ticket: SystemCommitTicket,
) -> Result<(), (u32, SystemCommitTicket)> {
    let Some(inner) = ticket.inner.take() else {
        return Err((nt_fs::STATUS_INVALID_DEVICE_REQUEST, ticket));
    };
    match (&mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS)).release(inner) {
        Ok(()) => Ok(()),
        Err((error, inner)) => {
            ticket.inner = Some(inner);
            Err((system_commit_status(error), ticket))
        }
    }
}

pub(crate) unsafe fn retire_system_commit(work_id: u64) {
    (&mut *core::ptr::addr_of_mut!(SYSTEM_COMMIT_OBSERVATIONS)).retire(work_id);
}

static LAST_INTERFACE_RETRY_WORK_ID: AtomicU64 = AtomicU64::new(0);
static LAST_INTERFACE_RETRY_PHASE: AtomicU64 = AtomicU64::new(0);
static INTERFACE_RETRY_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_EXISTING_RETRY_WORK_ID: AtomicU64 = AtomicU64::new(0);
static LAST_EXISTING_RETRY_PHASE: AtomicU64 = AtomicU64::new(0);
static EXISTING_RETRY_COUNT: AtomicU64 = AtomicU64::new(0);
static HOSTED_REPLY_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static HOSTED_REPLY_RECEIVE_WORK: AtomicU64 = AtomicU64::new(0);
type WatchedBinding = nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>;
#[derive(Clone, Copy)]
struct HostedReplyWatch {
    binding: WatchedBinding,
    work_id: u64,
    old_reply: u64,
    call_seen: bool,
    syscall_seen: bool,
}
static mut HOSTED_REPLY_WATCHES: [Option<HostedReplyWatch>; 16] = [None; 16];
static HOSTED_REPLY_WATCH_NEXT: AtomicU64 = AtomicU64::new(0);
static HOSTED_REPLY_WATCH_PRINTS: AtomicU64 = AtomicU64::new(0);

fn trace_reply_watch(stage: &[u8], watch: HostedReplyWatch, reply: u64,
    label: u64, raw_ssn: u64, normalized_ssn: u64,
) {
    if HOSTED_REPLY_WATCH_PRINTS.fetch_add(1, Ordering::Relaxed) >= 1024 { return; }
    print_str(b"[registry-reply-watch] stage="); print_str(stage);
    print_str(b" id/pi/tid/badge/tcb/old-reply/new-reply=");
    print_u64(watch.work_id); print_str(b"/");
    print_u64(watch.binding.pi as u64); print_str(b"/");
    print_u64(watch.binding.tid); print_str(b"/");
    print_u64(watch.binding.badge); print_str(b"/");
    print_u64(watch.binding.tcb); print_str(b"/");
    print_u64(watch.old_reply); print_str(b"/"); print_u64(reply);
    print_str(b" label/raw-ssn/normalized-ssn=");
    print_u64(label); print_str(b"/"); print_u64(raw_ssn);
    print_str(b"/"); print_u64(normalized_ssn);
    print_str(b"\n");
}

/// Publish before the native Reply effect: a promptly resumed caller may reenter immediately.
unsafe fn watch_hosted_reply(work_id: u64, caller: &HostedCaller) {
    let Some(binding) = crate::service_sec_image::hosted_ingress_binding(caller.badge)
        .filter(|binding| binding.pi == caller.pi && binding.tid == caller.tid
            && binding.badge == caller.logical.badge()
            && binding.process == caller.logical.process()
            && binding.tcb == caller.logical.tcb())
        else { return; };
    let watch = HostedReplyWatch {
        binding, work_id, old_reply: caller.reply, call_seen: false, syscall_seen: false,
    };
    let watches = &mut *core::ptr::addr_of_mut!(HOSTED_REPLY_WATCHES);
    let index = watches.iter().position(|slot| slot.is_some_and(|row| row.binding == binding))
        .or_else(|| watches.iter().position(Option::is_none))
        .unwrap_or_else(|| HOSTED_REPLY_WATCH_NEXT.fetch_add(1, Ordering::Relaxed) as usize % watches.len());
    watches[index] = Some(watch);
    trace_reply_watch(b"published", watch, 0, 0, 0, 0);
}

/// Observe the first physical Call for each exact watched binding, even during Reply send.
pub(crate) unsafe fn trace_next_hosted_call(binding: WatchedBinding, reply: u64, info: u64, mr0: u64) {
    for slot in (&mut *core::ptr::addr_of_mut!(HOSTED_REPLY_WATCHES)).iter_mut() {
        let Some(watch) = slot.as_mut().filter(|watch| watch.binding == binding && !watch.call_seen)
            else { continue; };
        watch.call_seen = true;
        trace_reply_watch(b"next-call", *watch, reply, info >> 12, mr0, 0);
        break;
    }
}

/// Observe the first normalized root syscall independently of the Call observation.
pub(crate) unsafe fn trace_next_hosted_syscall(
    binding: WatchedBinding, raw_ssn: u64, normalized_ssn: u64,
) {
    for slot in (&mut *core::ptr::addr_of_mut!(HOSTED_REPLY_WATCHES)).iter_mut() {
        let Some(watch) = slot.as_mut().filter(|watch| watch.binding == binding && !watch.syscall_seen)
            else { continue; };
        watch.syscall_seen = true;
        trace_reply_watch(b"next-syscall", *watch, 0, 2, raw_ssn, normalized_ssn);
        break;
    }
}

fn trace_hosted_reply(work: &Work, from: &'static str, effect_status: u32) {
    let Caller::Hosted(caller) = &work.caller else { return; };
    if from != "complete" && from != "ready-reply" && from != "reply-entered"
        && from != "reply-sent" { return; }
    HOSTED_REPLY_RECEIVE_WORK.store(work.id, Ordering::Release);
    // Keep every transition through a bounded boot budget so a later caller is not sampled away.
    let count = HOSTED_REPLY_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 1024 { return; }
    print_str(b"[registry-hosted-reply] n="); print_u64(count);
    print_str(b" id="); print_u64(work.id);
    print_str(b" pi/tid/reply="); print_u64(caller.pi as u64);
    print_str(b"/"); print_u64(caller.tid);
    print_str(b"/"); print_u64(caller.reply);
    print_str(b" from="); print_str(from.as_bytes());
    print_str(b" to="); print_str(phase_name(&work.phase).as_bytes());
    print_str(b" status=0x"); print_hex(work.status);
    print_str(b" effect=0x"); print_hex(effect_status);
    print_str(b" cancelled="); print_u64(u64::from(work.cancelled));
    print_str(b"\n");
}

/// One copied work identity for the first root receive after a hosted Reply phase transition.
pub(crate) fn take_hosted_reply_receive_work() -> u64 {
    HOSTED_REPLY_RECEIVE_WORK.swap(0, Ordering::AcqRel)
}

pub(crate) fn next_work_id() -> u64 {
    let id = NEXT_WORK_ID.fetch_add(1, Ordering::Relaxed);
    assert_ne!(id, 0, "registry mutation work id exhausted");
    id
}
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// SYSTEM changes committed by a provider pump, which has no handler to report them to the
/// registry notify sessions. The next hosted redrive reports them in commit order.
static mut COMMITTED_CHANGES: Vec<(String, CommittedChange)> = Vec::new();
static COMMITTED_CHANGES_READY: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicU64 = AtomicU64::new(0);
static SYSTEM_LOCALE_PENDING: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(0);
static CURSOR: AtomicU64 = AtomicU64::new(0);
static TRANSFERRED: AtomicBool = AtomicBool::new(false);
static mut EXECUTING: Option<ProviderLogicalCaller> = None;
static EXECUTING_INDEX: AtomicU64 = AtomicU64::new(u64::MAX);
const RETRY_DELAY: u64 = 10_000_000;

#[derive(Eq, PartialEq)]
enum PhaseProgressFingerprint {
    Other(core::mem::Discriminant<Phase>),
    Begin(Option<u64>, Option<i32>, bool),
    Prepare(CmMutationPreparationPhase, usize, usize),
}

fn phase_progress_fingerprint(phase: &Phase) -> PhaseProgressFingerprint {
    match phase {
        Phase::Begin(attempt) => PhaseProgressFingerprint::Begin(
            attempt.server_nonce(), attempt.outcome_status(), attempt.is_acknowledged(),
        ),
        Phase::Prepare(preparation) => PhaseProgressFingerprint::Prepare(
            preparation.phase(), preparation.uploaded_len(), preparation.collected_len(),
        ),
        _ => PhaseProgressFingerprint::Other(core::mem::discriminant(phase)),
    }
}

fn trace_interface_retry_at(failures: u64) -> bool {
    failures != 0 && failures.is_power_of_two()
}

#[derive(Clone, Copy)]
enum AdmitRetrySubstage {
    None,
    ValidateStorage,
    PersistenceAdmit,
}

fn phase_name(phase: &Phase) -> &'static str {
    match phase {
        Phase::ProviderAdmit => "provider-admit", Phase::Begin(_) => "begin",
        Phase::Prepare(_) => "prepare", Phase::Admit => "admit",
        Phase::Durable => "durable", Phase::Commit => "commit",
        Phase::CommitDurable => "commit-durable", Phase::Open => "open",
        Phase::Acknowledge => "acknowledge",
        Phase::ReleasePublication(_) => "release-publication",
        Phase::Abort => "abort", Phase::Rollback => "rollback",
        Phase::DurableAbort(_) => "durable-abort",
        Phase::AcknowledgeAbort(_) => "acknowledge-abort",
        Phase::ReleaseRollback(_) => "release-rollback",
        Phase::Complete => "complete", Phase::ReadyReply => "ready-reply",
        Phase::ReplyEntered => "reply-entered", Phase::ReplySent => "reply-sent",
        Phase::RevokeReply => "revoke-reply", Phase::RetypeReply => "retype-reply",
        Phase::ReconcileRuntime => "reconcile-runtime",
        Phase::ProviderReplyEntered => "provider-reply-entered",
    }
}

/// The registry writer can retry a retained provider mutation indefinitely. Log only the
/// first and power-of-two failures of the same interface-registration owner/phase so a bounded
/// boot names the refused CM step without flooding serial or changing its retry contract.
fn trace_interface_retry(work: &Work, error: i32, substage: AdmitRetrySubstage) {
    let Caller::Provider(provider::ProviderCaller {
        admission: provider::ProviderAdmission::InterfaceRegister(admission), ..
    }) = &work.caller else { return; };
    let phase = phase_name(&work.phase);
    let phase_key = phase.as_ptr() as usize as u64;
    let previous = LAST_INTERFACE_RETRY_WORK_ID.swap(work.id, Ordering::AcqRel);
    let previous_phase = LAST_INTERFACE_RETRY_PHASE.swap(phase_key, Ordering::AcqRel);
    let count = if previous == work.id && previous_phase == phase_key {
        INTERFACE_RETRY_COUNT.fetch_add(1, Ordering::AcqRel).saturating_add(1)
    } else {
        INTERFACE_RETRY_COUNT.store(1, Ordering::Release);
        1
    };
    if !trace_interface_retry_at(count) { return; }
    print_str(b"[registry-interface-retry] id="); print_u64(work.id);
    print_str(b" count="); print_u64(count);
    print_str(b" route="); print_u64(admission.dispatch.route().badge());
    print_str(b" phase="); print_str(phase.as_bytes());
    if matches!(work.phase, Phase::Admit) {
        print_str(b" admit-substage=");
        print_str(match substage {
            AdmitRetrySubstage::None => b"none",
            AdmitRetrySubstage::ValidateStorage => b"validate-storage",
            AdmitRetrySubstage::PersistenceAdmit => b"persistence-admit",
        });
        print_str(b" storage-owner=");
        print_str(match &work.persistence.owner {
            PersistenceOwner::Unadmitted => b"unadmitted",
            PersistenceOwner::CapacityOnly => b"capacity-only",
            PersistenceOwner::NoStorage => b"no-storage",
            PersistenceOwner::Admitting { .. } => b"admitting",
            PersistenceOwner::BatchAdmissionPending { .. } => b"batch-install-pending",
            PersistenceOwner::BatchSlot { .. } => b"batch-slot",
            PersistenceOwner::Legacy(_) => b"legacy",
            PersistenceOwner::Wal(_) => b"wal",
        });
        if let Some(recheck_id) = work.persistence.admission_recheck_id() {
            print_str(b" recheck-id="); print_u64(recheck_id);
        }
    }
    print_str(b" error=0x"); print_hex_u64(error as u32 as u64);
    print_str(b" work-status=0x"); print_hex_u64(work.status as u64);
    print_str(b" expected-generation="); print_u64(admission.expected_generation);
    match &work.phase {
        Phase::Begin(attempt) => {
            print_str(b" begin-nonce="); print_u64(attempt.server_nonce().unwrap_or(0));
            print_str(b" begin-outcome=0x");
            print_hex_u64(attempt.outcome_status().unwrap_or(0) as u32 as u64);
            print_str(b" begin-ack="); print_u64(u64::from(attempt.is_acknowledged()));
        }
        Phase::Prepare(preparation) => {
            print_str(b" prepare-phase=");
            print_str(match preparation.phase() {
                CmMutationPreparationPhase::Appending => b"appending",
                CmMutationPreparationPhase::Preparing => b"preparing",
                CmMutationPreparationPhase::Allocating => b"allocating",
                CmMutationPreparationPhase::Pulling => b"pulling",
                CmMutationPreparationPhase::Prepared => b"prepared",
                CmMutationPreparationPhase::Cancelling => b"cancelling",
                CmMutationPreparationPhase::AcknowledgingCancellation => b"acknowledging-cancellation",
                CmMutationPreparationPhase::Cancelled => b"cancelled",
                CmMutationPreparationPhase::Taken => b"taken",
            });
            print_str(b" uploaded="); print_u64(preparation.uploaded_len() as u64);
            print_str(b" collected="); print_u64(preparation.collected_len() as u64);
        }
        _ => {}
    }
    print_str(b" retry-100ns="); print_u64(RETRY_DELAY);
    finish_provider_retry_receipt(work, error, substage, admission.dispatch.dispatch());
}

/// Name a retained SYSTEM value mutation that repeatedly fails during a nested provider call.
fn trace_existing_provider_retry(work: &Work, error: i32, substage: AdmitRetrySubstage) {
    let Caller::Provider(provider::ProviderCaller {
        admission: provider::ProviderAdmission::Existing(admission), ..
    }) = &work.caller else { return; };
    let phase = phase_name(&work.phase);
    let phase_key = phase.as_ptr() as usize as u64;
    let previous = LAST_EXISTING_RETRY_WORK_ID.swap(work.id, Ordering::AcqRel);
    let previous_phase = LAST_EXISTING_RETRY_PHASE.swap(phase_key, Ordering::AcqRel);
    let count = if previous == work.id && previous_phase == phase_key {
        EXISTING_RETRY_COUNT.fetch_add(1, Ordering::AcqRel).saturating_add(1)
    } else {
        EXISTING_RETRY_COUNT.store(1, Ordering::Release);
        1
    };
    if !trace_interface_retry_at(count) { return; }
    print_str(b"[registry-existing-retry] id="); print_u64(work.id);
    print_str(b" count="); print_u64(count);
    print_str(b" route="); print_u64(admission.dispatch.route().badge());
    print_str(b" phase="); print_str(phase.as_bytes());
    print_str(b" admit-substage=");
    print_str(match substage {
        AdmitRetrySubstage::None => b"none",
        AdmitRetrySubstage::ValidateStorage => b"validate-storage",
        AdmitRetrySubstage::PersistenceAdmit => b"persistence-admit",
    });
    print_str(b" storage-owner=");
    print_str(match &work.persistence.owner {
        PersistenceOwner::Unadmitted => b"unadmitted",
        PersistenceOwner::CapacityOnly => b"capacity-only",
        PersistenceOwner::NoStorage => b"no-storage",
        PersistenceOwner::Admitting { .. } => b"admitting",
        PersistenceOwner::BatchAdmissionPending { .. } => b"batch-install-pending",
        PersistenceOwner::BatchSlot { .. } => b"batch-slot",
        PersistenceOwner::Legacy(_) => b"legacy",
        PersistenceOwner::Wal(_) => b"wal",
    });
    if let Some(recheck_id) = work.persistence.admission_recheck_id() {
        print_str(b" recheck-id="); print_u64(recheck_id);
    }
    print_str(b" error=0x"); print_hex_u64(error as u32 as u64);
    print_str(b" work-status=0x"); print_hex_u64(work.status as u64);
    print_str(b" expected-generation="); print_u64(admission.expected_generation);
    print_str(b" retry-100ns="); print_u64(RETRY_DELAY);
    finish_provider_retry_receipt(work, error, substage, admission.dispatch.dispatch());
}

/// Append the sampled storage refusal and observe its holder for either provider admission.
/// The dispatch is the retained publication's captured lane identity; no live route lookup or
/// admission effect is needed for this receipt.
#[cold]
#[inline(never)]
fn finish_provider_retry_receipt(
    work: &Work, error: i32, substage: AdmitRetrySubstage,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) {
    let persistence_busy = matches!(work.phase, Phase::Admit)
        && matches!(substage, AdmitRetrySubstage::PersistenceAdmit)
        && error == nt_status::NtStatus::DEVICE_BUSY.raw()
        && matches!(&work.persistence.owner, PersistenceOwner::Unadmitted);
    if persistence_busy {
        let lane = dispatch.lane();
        print_str(b" dispatch="); print_u64(u64::from(lane.index)); print_str(b"/");
        print_u64(lane.generation); print_str(b"/"); print_u64(dispatch.epoch());
        print_str(b" persistence-boundary=");
        print_str(work.persistence.last_admit_boundary.label());
        if work.persistence.last_admit_boundary == PersistenceAdmitBoundary::EnsureMounted {
            print_str(b" volume-owned=");
            print_u64(u64::from(writable_fs::volume_owner::owns_volume()));
        }
    }
    print_str(b"\n");
    if persistence_busy {
        // Read only owners already retained at this serialized admission boundary. A holder's
        // state is evidence for diagnosis, not authority to claim its physical command.
        unsafe {
            if work.persistence.last_admit_boundary == PersistenceAdmitBoundary::SnapshotCapacity {
                if let Some(prepared) = work.prepared.as_ref() {
                    writable_fs::system_snapshot_capacity::print_admit_holder(prepared);
                }
            }
            if work.persistence.last_admit_boundary == PersistenceAdmitBoundary::NativeRecheckBegin {
                writable_fs::print_quiesce_snapshot_owners();
                writable_fs::snapshot_storage::print_quiesce_header_owner();
            } else {
                writable_fs::system_wal_batch_native::print_quiesce_owner();
                if work.persistence.last_admit_boundary == PersistenceAdmitBoundary::BatchHoldsReserve {
                    crate::driver_launch::print_mounted_batch_holder_gate(work.id);
                }
            }
        }
    }
}

/// Includes work retained across a failed CM exchange or a storage effect. The bootstrap
/// handoff must wait for this count and the journal owner before moving Ps into the handler.
pub(crate) fn pending_count() -> u64 {
    PENDING.load(Ordering::Acquire)
}

/// Bounded quiesce-only census. The selected row may be temporarily moved out while ACTIVE.
pub(crate) unsafe fn print_quiesce_owners() {
    print_str(b"[quiesce-registry-mutation] pending=");
    print_u64(PENDING.load(Ordering::Acquire));
    print_str(b" active="); print_u64(u64::from(ACTIVE.load(Ordering::Acquire)));
    print_str(b" next-100ns="); print_u64(NEXT.load(Ordering::Acquire));
    print_str(b" selected-index="); print_u64(EXECUTING_INDEX.load(Ordering::Relaxed));
    print_str(b"\n");
    let mut shown = 0usize;
    let mut omitted = 0usize;
    for work in (&*core::ptr::addr_of!(WORK)).iter().flatten() {
        if shown == 8 { omitted += 1; continue; }
        print_str(b"[quiesce-registry-owner] id="); print_u64(work.id);
        print_str(b" caller=");
        print_str(match &work.caller { Caller::Hosted(_) => b"hosted", Caller::Provider(_) => b"provider" });
        print_str(b" phase="); print_str(phase_name(&work.phase).as_bytes());
        print_str(b" storage=");
        print_str(match &work.persistence.owner {
            PersistenceOwner::Unadmitted => b"unadmitted",
            PersistenceOwner::CapacityOnly => b"capacity-only",
            PersistenceOwner::NoStorage => b"no-storage",
            PersistenceOwner::Admitting { .. } => b"admitting",
            PersistenceOwner::BatchAdmissionPending { .. } => b"batch-install-pending",
            PersistenceOwner::BatchSlot { .. } => b"batch-slot",
            PersistenceOwner::Legacy(_) => b"legacy",
            PersistenceOwner::Wal(_) => b"wal",
        });
        print_str(b" recheck-id=");
        print_u64(work.persistence.admission_recheck_id().unwrap_or(0));
        print_str(b" status="); print_hex(work.status);
        print_str(b" commit-entered="); print_u64(u64::from(work.commit_entered));
        print_str(b"\n");
        shown += 1;
    }
    if omitted != 0 {
        print_str(b"[quiesce-registry-owner] omitted="); print_u64(omitted as u64);
        print_str(b"\n");
    }
}

/// A driver's registry write waits for the reserve that another owner has. The frame that holds
/// the driver's Call may be keeping the outer loop out, so that owner must not wait for it (#494).
pub(crate) fn provider_write_awaits_reserve() -> bool {
    unsafe {
        !ACTIVE.load(Ordering::Acquire)
            && (&*core::ptr::addr_of!(WORK)).iter().flatten().any(|work| {
                matches!(&work.phase, Phase::Admit)
                    && matches!(&work.caller, Caller::Provider(_))
                    && work.persistence.last_admit_boundary.awaits_reserve()
            })
    }
}

/// A write's retained storage admission is the authority for its native header recheck.
/// The numeric recheck id alone never authorizes unrelated mounted block work. A nested wait
/// serves a process's write too: a driver's write may wait for its lease.
pub(crate) fn pending_header_recheck() -> Option<u64> {
    unsafe {
        if ACTIVE.load(Ordering::Acquire) {
            return None;
        }
        (&*core::ptr::addr_of!(WORK)).iter().flatten().find_map(|work| {
            matches!(&work.phase, Phase::Admit)
                .then(|| work.persistence.admission_recheck_id())
                .flatten()
        })
    }
}

/// A mutation waiting for its own native WAL PREPARE, marker, abort, or anchor.
/// The row remains pinned while the physical command is outstanding. A numeric work id alone
/// cannot authorize native I/O; the exact retained owner and phase are checked here.
pub(crate) fn pending_native_wal_io() -> Option<u64> {
    unsafe {
        if ACTIVE.load(Ordering::Acquire) {
            return None;
        }
        (&*core::ptr::addr_of!(WORK)).iter().flatten().find_map(|work| {
            if !matches!(&work.phase,
                Phase::Durable | Phase::CommitDurable | Phase::DurableAbort(_))
            {
                return None;
            }
            match &work.persistence.owner {
                PersistenceOwner::Wal(wal) if wal.native_io_active() => Some(work.id),
                _ => None,
            }
        })
    }
}

/// Copied census evidence. The work table is inspected only on the executive thread.
#[derive(Debug)]
pub(crate) struct CensusSnapshot {
    pending: u64,
    active: bool,
    next_deadline: u64,
    selected_index: u64,
    hosted_rows: usize,
    provider_rows: usize,
    hosted_samples: [Option<HostedRowSample>; 4],
    hosted_sample_overflow: usize,
    first_provider: Option<(u64, &'static str, &'static str)>,
}

/// Fixed-size copied evidence; no retained Reply, Key, journal, or table reference escapes.
#[derive(Clone, Copy, Debug)]
struct HostedRowSample {
    id: u64,
    pi: usize,
    tid: u64,
    phase: &'static str,
    storage: &'static str,
    recheck_id: Option<u64>,
    wal_io_active: bool,
    status: u32,
    commit_entered: bool,
    last_refusal: Option<(&'static str, u32)>,
    refusal_count: u64,
    retry_at: u64,
}

pub(crate) unsafe fn census_snapshot() -> CensusSnapshot {
    let rows = &*core::ptr::addr_of!(WORK);
    let mut hosted_rows = 0;
    let mut provider_rows = 0;
    let mut hosted_samples = [None; 4];
    let mut hosted_sample_overflow = 0;
    let mut first_provider = None;
    for work in rows.iter().flatten() {
        match &work.caller {
            Caller::Hosted(caller) => {
                hosted_rows += 1;
                if let Some(slot) = hosted_samples.iter_mut().find(|slot| slot.is_none()) {
                    *slot = Some(HostedRowSample {
                        id: work.id,
                        pi: caller.pi,
                        tid: caller.tid,
                        phase: phase_name(&work.phase),
                        storage: persistence_name(&work.persistence.owner),
                        recheck_id: work.persistence.admission_recheck_id(),
                        wal_io_active: match &work.persistence.owner {
                            PersistenceOwner::Wal(wal) => wal.native_io_active(),
                            _ => false,
                        },
                        status: work.status,
                        commit_entered: work.commit_entered,
                        last_refusal: work.last_refusal,
                        refusal_count: work.refusal_count,
                        retry_at: work.retry_at,
                    });
                } else {
                    hosted_sample_overflow += 1;
                }
            }
            Caller::Provider(_) => {
                provider_rows += 1;
                if first_provider.is_none() {
                    let storage = persistence_name(&work.persistence.owner);
                    first_provider = Some((work.id, phase_name(&work.phase), storage));
                }
            }
        }
    }
    CensusSnapshot {
        pending: PENDING.load(Ordering::Acquire),
        active: ACTIVE.load(Ordering::Acquire),
        next_deadline: NEXT.load(Ordering::Acquire),
        selected_index: EXECUTING_INDEX.load(Ordering::Relaxed),
        hosted_rows,
        provider_rows,
        hosted_samples,
        hosted_sample_overflow,
        first_provider,
    }
}

fn persistence_name(owner: &PersistenceOwner) -> &'static str {
    match owner {
        PersistenceOwner::Unadmitted => "unadmitted",
        PersistenceOwner::CapacityOnly => "capacity-only",
        PersistenceOwner::NoStorage => "no-storage",
        PersistenceOwner::Admitting { .. } => "admitting",
        PersistenceOwner::BatchAdmissionPending { .. } => "batch-install-pending",
        PersistenceOwner::BatchSlot { .. } => "batch-slot",
        PersistenceOwner::Legacy(_) => "legacy",
        PersistenceOwner::Wal(_) => "wal",
    }
}

/// Eligibility is value-only. The selected row is taken only after its next step and
/// deadline have been checked, so an unrelated refusal cannot delay another retained owner.
fn select_ready_mutation(
    rows: &[Option<Work>], start: usize, now: u64, with_process: bool,
) -> Option<usize> {
    nt_config_client::mutation_retry_schedule::select_ready_index(
        rows.len(), start, now, |index| rows[index].as_ref().and_then(|work| {
            work.runs(with_process).then_some(work.retry_at)
        }),
    )
}

fn earliest_mutation_retry(rows: &[Option<Work>]) -> Option<u64> {
    nt_config_client::mutation_retry_schedule::earliest_retry_deadline(
        rows.len(), |index| rows[index].as_ref().map(|work| work.retry_at),
    )
}

fn wake_mutation_row(work: &mut Work) {
    let now = monotonic_time_100ns();
    work.retry_at = now;
    NEXT.store(now, Ordering::Release);
}

/// The native header recheck retained by a storage admission reached a terminal state: that
/// is what its refused row waits for. Ready the exact row now; `RETRY_DELAY` remains the
/// bound when no row is found, such as one a running redrive has taken out of the table.
pub(crate) unsafe fn wake_header_recheck_waiter(recheck_id: u64) {
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let waiter = nt_config_client::mutation_retry_schedule::header_recheck_waiter(
        rows.len(), recheck_id,
        |index| rows[index].as_ref().and_then(|work| work.persistence.admission_recheck_id()),
    );
    if let Some(work) = waiter.and_then(|index| rows[index].as_mut()) {
        wake_mutation_row(work);
    }
}

/// A mutation has released the CM writer lease. Ready each row whose latest refusal
/// was BEGIN's busy answer, which is what it waits for; `RETRY_DELAY` remains the bound for a
/// lease held outside this table.
unsafe fn wake_writer_waiters() {
    let busy = nt_status::NtStatus::DEVICE_BUSY.raw() as u32;
    let mut now = None;
    nt_config_client::mutation_retry_schedule::ready_writer_waiters(
        (&*core::ptr::addr_of!(WORK)).len(),
        |index| (&*core::ptr::addr_of!(WORK))[index].as_ref().is_some_and(|work|
            matches!(&work.phase, Phase::Begin(_))
                && work.last_refusal == Some((phase_name(&work.phase), busy))),
        |index| if let Some(work) = (&mut *core::ptr::addr_of_mut!(WORK))[index].as_mut() {
            work.retry_at = *now.get_or_insert_with(|| monotonic_time_100ns());
        },
    );
}

pub(crate) fn redrive_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// The outer native block executor alone claims physical WAL commands. A selected work row is
/// temporarily moved out of this table, so skip it until redrive has restored the owner.
pub(crate) unsafe fn claim_next_native_wal_io() -> Option<writable_fs::native_snapshot_io::SnapshotClaim> {
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    for (index, row) in rows.iter_mut().enumerate() {
        if EXECUTING_INDEX.load(Ordering::Relaxed) == index as u64 { continue; }
        let Some(work) = row.as_mut() else { continue; };
        match work.persistence.claim_native_wal_io() {
            Ok(Some((request, operation, input, mount))) => {
                return Some(writable_fs::native_snapshot_io::SnapshotClaim::from_mutation(
                    mount, operation, input, work.id, request,
                ));
            }
            Ok(None) => {},
            Err(_) => {
                return None;
            }
        }
    }
    None
}

/// Claim only the retained row selected under a parked Receive parent. The outer
/// executor may claim any work; nested Receive has authority for this one exact WAL owner.
pub(crate) unsafe fn claim_native_wal_io_for(id: u64) -> Option<writable_fs::native_snapshot_io::SnapshotClaim> {
    if pending_native_wal_io() != Some(id) {
        return None;
    }
    let work = (&mut *core::ptr::addr_of_mut!(WORK)).iter_mut().flatten()
        .find(|work| work.id == id)?;
    match work.persistence.claim_native_wal_io() {
        Ok(Some((request, operation, input, mount))) =>
            Some(writable_fs::native_snapshot_io::SnapshotClaim::from_mutation(
                mount, operation, input, work.id, request,
            )),
        Ok(None) | Err(_) => None,
    }
}

unsafe fn native_wal_by_id(id: u64) -> Result<&'static mut WalJournal, u32> {
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    rows.iter_mut().flatten().find(|work| work.id == id)
        .and_then(|work| work.persistence.native_wal_mut())
        .ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)
}

pub(crate) unsafe fn mark_native_wal_io_entered(id: u64, request: nt_fs::AsyncWalIoRequest) -> Result<(), u32> {
    native_wal_by_id(id)?.mark_native_io_entered(request)
}

pub(crate) unsafe fn release_unentered_native_wal_io(id: u64, request: nt_fs::AsyncWalIoRequest) -> Result<(), u32> {
    let work = (&mut *core::ptr::addr_of_mut!(WORK)).iter_mut().flatten()
        .find(|work| work.id == id).ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    work.persistence.native_wal_mut().ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?
        .release_unentered_native_io(request)?;
    wake_mutation_row(work);
    Ok(())
}

pub(crate) unsafe fn refuse_unentered_native_wal_io(
    id: u64, request: nt_fs::AsyncWalIoRequest, status: nt_status::NtStatus,
) -> Result<(), u32> {
    let work = (&mut *core::ptr::addr_of_mut!(WORK)).iter_mut().flatten()
        .find(|work| work.id == id).ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    let wal = work.persistence.native_wal_mut().ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    let refusal = wal.refuse_unentered_native_io(request)?;
    work.status = status.raw() as u32;
    if refusal == nt_fs::AsyncWalRefusal::NoEffect {
        work.phase = Phase::Rollback;
    }
    wake_mutation_row(work);
    Ok(())
}

pub(crate) unsafe fn complete_native_wal_io(
    id: u64, request: nt_fs::AsyncWalIoRequest, result: Result<&[u8], nt_status::NtStatus>,
) -> Result<writable_fs::native_snapshot_io::SnapshotCompletion, u32> {
    let work = (&mut *core::ptr::addr_of_mut!(WORK)).iter_mut().flatten()
        .find(|work| work.id == id).ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    let settled = work.persistence.native_wal_mut().ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?
        .complete_native_io(request, result);
    wake_mutation_row(work);
    settled
}

/// Failure returns both canonical owners unchanged; no CM mutation has been sent.
pub(crate) unsafe fn submit_hosted(
    handler: &mut ExecNtHandler,
    publication: HostedRegistryPublication,
    parent_owner: RegistryKeyHandlePublication,
    parent: KeyRef,
    leaf: String,
    grant: u32,
    expected_generation: u64,
    mutation: SystemHiveMutation<'_>,
) -> Result<(), (u32, HostedRegistryPublication, RegistryKeyHandlePublication)> {
    let _durable = allocator::enter_durable();
    let admission = (|| {
        let parent_target = registry_key_targets::system(parent).ok_or(0xC000_0008u32)?;
        match &mutation {
            SystemHiveMutation::CreateChildRelative { parent: lease, name, .. }
            | SystemHiveMutation::CreateLinkRelative { parent: lease, name, .. }
                if *lease == parent_target.lease && *name == leaf.as_str() => {}
            _ => return Err(0xC000_0008u32),
        }
        let tcb = handler.hosted_thread_tcb(handler.current_tid).ok_or(0xC000_0008u32)?;
        let logical = handler.capture_provider_logical_caller(
            handler.pi, handler.current_tid, handler.current_badge, tcb,
        ).ok_or(0xC000_0008u32)?;
        if logical.thread() != publication.subject.caller().original_thread() {
            return Err(0xC000_0008);
        }
        let mount = LIVE_CONFIG_MANAGER_SYSTEM_MOUNT.ok_or(0xC000_00A3u32)?;
        let park = root_reply_park::RootReplyPark::prepare().ok_or(0xC000_009Au32)?;
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        let index = rows.iter().enumerate().find_map(|(index, row)|
            (row.is_none() && EXECUTING_INDEX.load(Ordering::Relaxed) != index as u64)
                .then_some(index));
        if index.is_none() { rows.try_reserve(1).map_err(|_| 0xC000_009Au32)?; }
        let actor = publication.subject.caller().original_thread();
        let requestor = handler.pm.capture_native_handle_caller(
            actor, nt_types::AccessMode::KernelMode,
        )?;
        let mut reference = handler.pm.reference_native_requestor(requestor)?;
        let attempt = match (&mut *core::ptr::addr_of_mut!(ATTEMPTS))
            .reserve(mount, expected_generation, &[mutation], ())
        {
            Ok(attempt) => attempt,
            Err((status, ())) => {
                reference.release(&mut handler.pm).expect("unsubmitted registry caller");
                return Err(status as u32);
            }
        };
        Ok(((park, index, logical, reference, attempt), parent_target))
    })();
    let (admission, parent_target) = match admission {
        Ok(admission) => admission,
        Err(status) => return Err((status, publication, parent_owner)),
    };
    install_hosted(handler, admission, HostedCompletion::Create { publication, parent_owner, parent, parent_target, leaf, grant });
    Ok(())
}

type HostedMutationAdmission = (
    root_reply_park::RootReplyPark,
    Option<usize>,
    ProviderLogicalCaller,
    NativeThreadProcessReference,
    CmMutationBeginAttempt<()>,
);

unsafe fn admit_hosted_mutation(
    handler: &mut ExecNtHandler,
    expected_generation: u64,
    mutations: &[SystemHiveMutation<'_>],
) -> Result<HostedMutationAdmission, u32> {
    let tcb = handler.hosted_thread_tcb(handler.current_tid).ok_or(0xC000_0008u32)?;
    let logical = handler.capture_provider_logical_caller(
        handler.pi, handler.current_tid, handler.current_badge, tcb,
    ).ok_or(0xC000_0008u32)?;
    if u64::from(logical.thread().thread_id()) != handler.current_tid {
        return Err(0xC000_0008);
    }
    let mount = LIVE_CONFIG_MANAGER_SYSTEM_MOUNT.ok_or(0xC000_00A3u32)?;
    let park = root_reply_park::RootReplyPark::prepare().ok_or(0xC000_009Au32)?;
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let index = rows.iter().enumerate().find_map(|(index, row)|
        (row.is_none() && EXECUTING_INDEX.load(Ordering::Relaxed) != index as u64)
            .then_some(index));
    if index.is_none() { rows.try_reserve(1).map_err(|_| 0xC000_009Au32)?; }
    let requestor = handler.pm.capture_native_handle_caller(
        logical.thread(), nt_types::AccessMode::KernelMode,
    )?;
    let mut reference = handler.pm.reference_native_requestor(requestor)?;
    let attempt = match (&mut *core::ptr::addr_of_mut!(ATTEMPTS))
        .reserve(mount, expected_generation, mutations, ()) {
        Ok(attempt) => attempt,
        Err((status, ())) => {
            reference.release(&mut handler.pm).expect("unsubmitted registry caller");
            return Err(status as u32);
        }
    };
    Ok((park, index, logical, reference, attempt))
}

/// Own an admitted mutation and the caller's Reply until its CM acknowledgement.
unsafe fn install_hosted(
    handler: &mut ExecNtHandler,
    admission: HostedMutationAdmission,
    completion: HostedCompletion,
) {
    let (park, index, logical, reference, attempt) = admission;
    let caller = HostedCaller {
        completion,
        pi: handler.pi,
        tid: handler.current_tid,
        badge: handler.current_badge,
        reply: REPLY_MAIN_SLOT.load(Ordering::Relaxed),
        logical,
        reference,
        _continuation: if handler.current_native_call_transport {
            UserApcContinuation::NativeCall
        } else {
            UserApcContinuation::Fault {
                resume_ip: handler.current_resume_ip,
                resume_sp: handler.current_sp,
                resume_flags: handler.current_flags,
            }
        },
    };
    assert_ne!(caller.reply, 0);
    let work = Some(Work {
        id: next_work_id(),
        caller: Caller::Hosted(caller), phase: Phase::Begin(attempt), prepared: None, persistence: MutationPersistence::new(),
        receipt: None, opening: None, opened: None, status: 0,
        cancelled: false, commit_entered: false, published: false,
        last_refusal: None, refusal_count: 0, retry_at: 0,
    });
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    match index {
        Some(index) => rows[index] = work,
        None => rows.push(work),
    }
    // The row owns the live Reply before ingress can select a replacement.
    park.commit();
    PENDING.fetch_add(1, Ordering::Release);
    NEXT.store(monotonic_time_100ns(), Ordering::Release);
    assert!(!TRANSFERRED.swap(true, Ordering::AcqRel));
}

/// The existing Key remains referenced by an invisible handle until exact ACK and caller reply.
/// A failed admission has made no CM request and releases every reservation before returning.
pub(crate) unsafe fn submit_hosted_existing(
    handler: &mut ExecNtHandler,
    mut retained: HostedExistingKey,
    expected_generation: u64,
    mutation: SystemHiveMutation<'_>,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let (kind, mutation_path) = match &mutation {
        SystemHiveMutation::SetValue { path, .. } => (ExistingMutationKind::SetValue, *path),
        SystemHiveMutation::DeleteValue { path, .. } => (ExistingMutationKind::DeleteValue, *path),
        SystemHiveMutation::SetKeySecurity { path, .. } => (ExistingMutationKind::SetSecurity, *path),
        SystemHiveMutation::SetLastWriteTime { path, .. } =>
            (ExistingMutationKind::SetLastWriteTime, *path),
        SystemHiveMutation::DeleteKey { path } => (ExistingMutationKind::DeleteKey, *path),
        SystemHiveMutation::RestoreSubtree { path, .. } => (ExistingMutationKind::RestoreKey, *path),
        SystemHiveMutation::RenameKey { path, name } => (
            ExistingMutationKind::RenameKey { name: String::from(*name), committed: None }, *path),
        _ => {
            retained.abort(handler);
            return Err(0xC000_000Du32);
        }
    };
    // A rename may have been committed since the key was retained; the lease names the same key.
    match registry_key_targets::system(retained.key) {
        Some(current) if current.lease == retained.target.lease
            && nt_hive_core::canon_path(mutation_path)
                == nt_hive_core::canon_path(&current.physical_path) => retained.target = current,
        _ => {
            retained.abort(handler);
            return Err(0xC000_0008u32);
        }
    }
    let admission = match admit_hosted_mutation(handler, expected_generation, &[mutation]) {
        Ok(admitted) => admitted,
        Err(status) => {
            retained.abort(handler);
            return Err(status);
        }
    };
    let setup_write = match mutation {
        SystemHiveMutation::SetValue { path, name, value_type, data } =>
            crate::setup_registry_write_diagnostic::capture(
                handler, admission.2, path, name, value_type, data),
        _ => None,
    };
    let key_owner = retained.owner.take().expect("retained existing Key owner");
    install_hosted(handler, admission, HostedCompletion::Existing { key_owner, key: retained.key, target: retained.target, kind, setup_write });
    Ok(())
}

/// The exact SYSTEM key lease and caller Reply remain owned until CM acknowledgement.
pub(crate) unsafe fn submit_hosted_system_value(
    handler: &mut ExecNtHandler,
    lease: SystemHiveKeyLease,
    expected_generation: u64,
    path: &str,
    name: &str,
    value_type: u32,
    data: &[u8],
    locale: Option<u32>,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let mut physical_path = String::new();
    if physical_path.try_reserve_exact(path.len()).is_err() {
        let _ = config_manager_retire_system_hive_key(lease);
        return Err(0xC000_009Au32);
    }
    physical_path.push_str(path);
    let mutation = SystemHiveMutation::SetValue { path, name, value_type, data };
    let admission = match admit_hosted_mutation(handler, expected_generation, &[mutation]) {
        Ok(admitted) => admitted,
        Err(status) => {
            let _ = config_manager_retire_system_hive_key(lease);
            return Err(status);
        }
    };
    if locale.is_some() {
        SYSTEM_LOCALE_PENDING.fetch_add(1, Ordering::Release);
    }
    install_hosted(handler, admission, HostedCompletion::SystemValue { lease, physical_path, locale });
    Ok(())
}

/// Save the current control set as Last Known Good. `mutations` address the `Select` key that
/// `lease` holds open and its siblings, whose physical paths are `saved` and `retired`.
pub(crate) unsafe fn submit_hosted_control_set(
    handler: &mut ExecNtHandler,
    lease: SystemHiveKeyLease,
    expected_generation: u64,
    select: &str,
    saved: &str,
    retired: Option<&str>,
    mutations: &[SystemHiveMutation<'_>],
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let owned = (|| Some((owned_key(select)?, owned_key(saved)?, match retired {
        Some(retired) => Some(owned_key(retired)?),
        None => None,
    })))();
    let admission = match &owned {
        Some(_) => admit_hosted_mutation(handler, expected_generation, mutations),
        None => Err(0xC000_009Au32),
    };
    match (owned, admission) {
        (Some((physical_path, saved, retired)), Ok(admission)) => {
            install_hosted(handler, admission,
                HostedCompletion::ControlSet { lease, physical_path, saved, retired });
            Ok(())
        }
        (_, admission) => {
            let _ = config_manager_retire_system_hive_key(lease);
            Err(admission.err().unwrap_or(0xC000_009A))
        }
    }
}

pub(crate) fn take_transferred() -> bool {
    TRANSFERRED.swap(false, Ordering::AcqRel)
}

pub(crate) fn system_locale_pending() -> bool {
    SYSTEM_LOCALE_PENDING.load(Ordering::Acquire) != 0
}

pub(crate) fn has_thread(tid: u64) -> bool {
    has_matching(|caller| u64::from(caller.thread().thread_id()) == tid)
}

pub(crate) fn has_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    has_matching(|caller| caller.pi() == pi
        && preserve_tid != Some(u64::from(caller.thread().thread_id())))
}

fn has_matching(predicate: impl Fn(ProviderLogicalCaller) -> bool) -> bool {
    unsafe {
        (*core::ptr::addr_of!(EXECUTING)).is_some_and(&predicate)
            || (&*core::ptr::addr_of!(WORK)).iter().flatten()
                .any(|work| !matches!(work.phase, Phase::ReconcileRuntime)
                    && work.caller.logical().is_some_and(&predicate))
    }
}

/// Committed notifications are ordinary handler work, not provider mutation retries.
/// They survive bootstrap and parked provider turns until the live handler can report them.
pub(crate) fn committed_reports_pending() -> bool {
    COMMITTED_CHANGES_READY.load(Ordering::Acquire)
}

pub(crate) fn next_deadline() -> Option<u64> {
    let work = (PENDING.load(Ordering::Acquire) != 0 && !ACTIVE.load(Ordering::Acquire))
        .then(|| NEXT.load(Ordering::Acquire));
    let service = unsafe {
        spawn_hosts::shared_ingress::owner::runtime::retained_service_resume_next_deadline()
    };
    match (work, service) {
        (Some(work), Some(service)) => Some(work.min(service)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    }
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}

/// Top-level only. The selected owner is moved, never borrowed, across component IPC.
pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) {
    report_queued_committed(handler);
    redrive_inner(Some(handler), None);
}

/// Bootstrap and provider pumps may progress every write as far as it runs without its process.
#[inline(never)]
pub(crate) unsafe fn redrive_provider() -> bool {
    // Keep the common empty/already-running path out of redrive_inner's large Work frame.
    // Nested hosted pumps can reach this call several times on the rootserver stack.
    if PENDING.load(Ordering::Acquire) == 0 { return false; }
    let now = monotonic_time_100ns();
    if now < NEXT.load(Ordering::Acquire) || ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    redrive_inner(None, Some(now))
}

#[inline(never)]
unsafe fn redrive_inner(mut context: HostedContext<'_>, gate_time: Option<u64>) -> bool {
    if PENDING.load(Ordering::Acquire) == 0 { return false; }
    // One reading gates the retry and selects the ready row. Only memory operations run
    // between the caller's gate, this gate and the selection, so they share it.
    let now = gate_time.unwrap_or_else(|| monotonic_time_100ns());
    if now < NEXT.load(Ordering::Acquire) || ACTIVE.swap(true, Ordering::AcqRel) {
        return false;
    }
    let _durable = allocator::enter_durable();
    let mut failed = false;
    let mut immediate_progress = false;
    let mut completed = false;
    let selected = {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        let count = rows.len();
        let start = CURSOR.load(Ordering::Relaxed) as usize;
        select_ready_mutation(rows, start, now, context.is_some())
            .and_then(|index| rows[index].take().map(|work| (index, work)))
    };
    if let Some((index, mut work)) = selected {
        EXECUTING_INDEX.store(index as u64, Ordering::Relaxed);
        CURSOR.store(index as u64 + 1, Ordering::Relaxed);
        *core::ptr::addr_of_mut!(EXECUTING) = work.caller.logical();
        // Bound each sweep; long journals resume fairly on the next maintenance tick.
        for _ in 0..16 {
            if !work.runs(context.is_some()) { break; }
            *core::ptr::addr_of_mut!(EXECUTING) =
                if matches!(work.phase, Phase::ReconcileRuntime) { None } else { work.caller.logical() };
            let previous_phase = phase_progress_fingerprint(&work.phase);
            let previous_name = phase_name(&work.phase);
            let mut admit_retry_substage = AdmitRetrySubstage::None;
            let result = advance(&mut context, &mut work, &mut admit_retry_substage);
            trace_hosted_reply(&work, previous_name,
                result.as_ref().err().copied().unwrap_or(0) as u32);
            match result {
                Ok(true) => {
                    retire_system_commit(work.id);
                    completed = true;
                    immediate_progress = true;
                    break;
                }
                Ok(false) => {
                    immediate_progress = previous_phase != phase_progress_fingerprint(&work.phase);
                    if immediate_progress && matches!(work.phase, Phase::Complete) {
                        wake_writer_waiters();
                    }
                }
                Err(status) => {
                    work.last_refusal = Some((phase_name(&work.phase), status as u32));
                    work.refusal_count = work.refusal_count.saturating_add(1);
                    trace_interface_retry(&work, status, admit_retry_substage);
                    trace_existing_provider_retry(&work, status, admit_retry_substage);
                    failed = true;
                    immediate_progress = false;
                    break;
                }
            }
        }
        if completed {
            PENDING.fetch_sub(1, Ordering::Release);
        } else {
            work.retry_at = if failed {
                monotonic_time_100ns().saturating_add(RETRY_DELAY)
            } else { 0 };
            (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        }
        *core::ptr::addr_of_mut!(EXECUTING) = None;
        EXECUTING_INDEX.store(u64::MAX, Ordering::Relaxed);
    }
    let next = earliest_mutation_retry(&*core::ptr::addr_of!(WORK)).unwrap_or(0);
    NEXT.store(next, Ordering::Release);
    ACTIVE.store(false, Ordering::Release);
    if !completed && immediate_progress {
        return true;
    }
    completed && PENDING.load(Ordering::Acquire) != 0
}

unsafe fn caller_cancelled(handler: &ExecNtHandler, caller: &HostedCaller) -> bool {
    spawn_hosts::shared_ingress::owner::runtime::hosted_reply_cancelled(caller.reply)
        || handler.pm.thread(caller.logical.thread().thread_id())
            .is_some_and(|thread| thread.state == nt_process::ThreadState::Terminated)
        || handler.pm.process(caller.logical.process().pid)
            .is_some_and(|process| process.state == nt_process::ProcessState::Terminated)
}

unsafe fn advance(
    context: &mut HostedContext<'_>,
    work: &mut Work,
    admit_retry_substage: &mut AdmitRetrySubstage,
) -> Result<bool, i32> {
    work.cancelled |= match &work.caller {
        // Without its process here, the next pass that has it asks.
        Caller::Hosted(caller) => context.as_ref()
            .is_some_and(|handler| caller_cancelled(&**handler, caller)),
        Caller::Provider(caller) => caller.cancelled(),
    };
    if work.cancelled && work.status == 0 { work.status = 0xC000_0120; }
    match &mut work.phase {
        Phase::ProviderAdmit => {
            if work.cancelled {
                work.phase = Phase::Complete;
                return Ok(false);
            }
            let Caller::Provider(caller) = &work.caller else { unreachable!() };
            match caller.begin() {
                Ok(attempt) => work.phase = Phase::Begin(attempt),
                Err(status) => { work.status = status as u32; work.phase = Phase::Complete; }
            }
        }
        Phase::Begin(attempt) => {
            let attempts = &mut *core::ptr::addr_of_mut!(ATTEMPTS);
            if attempt.is_acknowledged() {
                if attempt.outcome_status() == Some(0) {
                    work.phase = Phase::Prepare(attempts.take_upload(attempt)?.into_preparation());
                } else if attempt.outcome_status() == Some(nt_status::NtStatus::DEVICE_BUSY.raw() as i32)
                    && !work.cancelled
                {
                    // CM ACKed an exact no-token refusal: another writer holds SYSTEM. NT has
                    // no transient registry failure, so neither a hosted caller nor a driver
                    // (for example a registry write during StartDevice) may see this status.
                    // Keep the original caller, Reply, mutation journal and mount while the
                    // prior writer releases its lease, and complete with the real result.
                    attempts.retry_acknowledged_busy(attempt)?;
                    return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as i32);
                } else if attempt.outcome_status() == Some(0xC000_0059u32 as i32)
                    && !work.cancelled
                    && work.caller.rebases_by_key()
                {
                    let rebase = (|| {
                        let generation = LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire);
                        let mount = LIVE_CONFIG_MANAGER_SYSTEM_MOUNT
                            .ok_or(0xC000_00A3u32 as i32)?;
                        if mount != attempt.mount() {
                            return Err(0xC000_0008u32 as i32);
                        }
                        if generation <= attempt.expected_generation() {
                            return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as i32);
                        }
                        match retry::revalidate_revision(&mut work.caller, mount, generation)? {
                            Some(path) => attempts.retry_acknowledged_revision_at_path(
                                attempt, mount, generation, &path),
                            None => attempts.retry_acknowledged_revision(attempt, mount, generation),
                        }?;
                        if let Caller::Provider(caller) = &mut work.caller {
                            caller.rebased_to(generation);
                        }
                        Ok(())
                    })();
                    match rebase {
                        Ok(()) => return Err(nt_status::NtStatus::DEVICE_BUSY.raw() as i32),
                        // An entered CM COMMIT may still be awaiting its exact receipt. Keep
                        // the ACKed attempt for the next published-generation revalidation.
                        Err(status) if status == nt_status::NtStatus::DEVICE_BUSY.raw() as i32 =>
                            return Err(status),
                        Err(status) => {
                            let _ = attempts.take_failure(attempt)?;
                            work.status = status as u32;
                            work.phase = Phase::Complete;
                        }
                    }
                } else if attempt.outcome_status() == Some(0xC000_0059u32 as i32)
                    && !work.cancelled
                    && matches!(&work.caller, Caller::Provider(caller)
                        if caller.admission.device_write_mount().is_some())
                {
                    // The old BEGIN is durably ACKed with no effect. A concurrent writer may
                    // advance SYSTEM, but the original interface may retry only on the same
                    // mounted hive while its exact PDO and devnode still name that instance.
                    let rebase = (|| {
                        let generation = LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire);
                        let mount = LIVE_CONFIG_MANAGER_SYSTEM_MOUNT
                            .ok_or(0xC000_00A3u32 as i32)?;
                        let Caller::Provider(caller) = &mut work.caller else { unreachable!() };
                        if caller.admission.device_write_mount() != Some(mount) {
                            return Err(0xC000_00A3u32 as i32);
                        }
                        if generation <= attempt.expected_generation() {
                            return Err(0x8000_0011u32 as i32);
                        }
                        CONFIG_CLIENT_PTR.as_mut()
                            .ok_or(0xC000_00A3u32 as i32)?
                            .validate_system_hive_mount(mount, generation)?;
                        caller.admission.revalidate_device_write(
                            mount, attempt.expected_generation(), generation,
                        )?;
                        attempts.retry_acknowledged_revision(attempt, mount, generation)?;
                        caller.rebased_to(generation);
                        Ok(())
                    })();
                    match rebase {
                        Ok(()) => return Ok(false),
                        Err(status) if status == 0x8000_0011u32 as i32 => return Err(status),
                        Err(status) => {
                            let _ = attempts.take_failure(attempt)?;
                            work.status = status as u32;
                            work.phase = Phase::Complete;
                        }
                    }
                } else {
                    let (status, ()) = attempts.take_failure(attempt)?;
                    work.status = status as u32;
                    work.phase = Phase::Complete;
                }
                return Ok(false);
            }
            let op = if attempt.server_nonce().is_none() {
                CmMutationBeginOperation::Query
            } else if attempt.outcome_status().is_none() {
                CmMutationBeginOperation::Begin
            } else {
                CmMutationBeginOperation::Acknowledge
            };
            let mut exchange = attempts.begin_exchange(attempt, op)?;
            let response = cm_mutation_transport::begin(&exchange);
            (&mut *core::ptr::addr_of_mut!(ATTEMPTS))
                .complete_exchange(attempt, &mut exchange, response)?;
        }
        Phase::Prepare(preparation) => {
            use CmMutationPreparationPhase as P;
            if preparation.phase() == P::Prepared {
                let (prepared, ()) = preparation.take_prepared()?;
                work.prepared = Some(prepared);
                work.phase = Phase::Admit;
                return Ok(false);
            }
            if preparation.phase() == P::Cancelled {
                preparation.take_cancelled()?;
                work.phase = Phase::Complete;
                return Ok(false);
            }
            if preparation.phase() == P::Allocating && work.status == 0 {
                if let Err(status) = preparation.allocate_journal() {
                    work.status = status as u32;
                }
                return Ok(false);
            }
            let op = match preparation.phase() {
                P::AcknowledgingCancellation => CmMutationPreparationOperation::AcknowledgeCancellation,
                _ if work.status != 0 => CmMutationPreparationOperation::Cancel,
                P::Appending => CmMutationPreparationOperation::Append,
                P::Preparing => CmMutationPreparationOperation::Prepare,
                P::Pulling => CmMutationPreparationOperation::Pull,
                _ => unreachable!("registry preparation phase"),
            };
            let mut exchange = preparation.begin_exchange(op)?;
            let response = cm_mutation_transport::prepare(&exchange);
            if let Err(status) = preparation.complete_exchange(&mut exchange, response) {
                // Before COMMIT an acknowledged cancellation is safe even after a lost PREPARE.
                if work.status == 0 { work.status = status as u32; }
                return Err(status);
            }
        }
        Phase::Admit => {
            if work.cancelled && !work.persistence.admitting() {
                work.phase = Phase::Abort;
                return Ok(false);
            }
            let prepared = work.prepared.as_ref().unwrap();
            if !work.persistence.pending_batch_install() {
                if let Err(status) = cm_mutation_transport::validate_storage(prepared) {
                    if status == nt_status::NtStatus::DEVICE_BUSY.raw() {
                        *admit_retry_substage = AdmitRetrySubstage::ValidateStorage;
                        return Err(status);
                    }
                    work.status = status as u32;
                    work.phase = Phase::Abort;
                    return Ok(false);
                }
            }
            let bytes = if work.persistence.admitting() { Vec::new() }
                else { system_mutation_storage(prepared).map_err(|status| status as i32)? };
            match work.persistence.admit(prepared, bytes) {
                Ok(()) => {
                    work.phase = if work.persistence.has_journal() { Phase::Durable } else { Phase::Commit };
                }
                Err(status) if status == nt_status::NtStatus::DEVICE_BUSY.raw() as u32 => {
                    *admit_retry_substage = AdmitRetrySubstage::PersistenceAdmit;
                    return Err(status as i32)
                }
                Err(status) => {
                    work.status = status;
                    work.phase = Phase::Abort;
                }
            }
        }
        Phase::Durable => {
            if work.cancelled {
                work.phase = Phase::Rollback;
                return Ok(false);
            }
            work.persistence.make_durable().map_err(|status| status as i32)?;
            work.phase = Phase::Commit;
        }
        Phase::Commit => {
            if work.cancelled && !work.commit_entered {
                work.phase = if work.persistence.has_journal() { Phase::Rollback } else { Phase::Abort };
                return Ok(false);
            }
            if !work.commit_entered {
                arm_system_commit(work.id, work.prepared.as_ref().unwrap())
                    .map_err(|status| status as i32)?;
                work.persistence.begin_publication().map_err(|status| status as i32)?;
                enter_system_commit(work.id, work.prepared.as_ref().unwrap())
                    .map_err(|status| status as i32)?;
                // No IPC separates the storage barrier from the typed COMMIT entry.
                work.commit_entered = true;
            }
            let receipt = cm_mutation_transport::commit(work.prepared.as_ref().unwrap())?;
            work.receipt = Some(receipt);
            rename_committed_key(&mut work.caller);
            work.phase = Phase::CommitDurable;
        }
        Phase::CommitDurable => {
            let receipt = work.receipt.expect("retained CM COMMIT receipt");
            publish_system_commit(work.id, work.prepared.as_ref().unwrap(), receipt)
                .map_err(|status| status as i32)?;
            work.persistence.commit_durable(receipt).map_err(|status| status as i32)?;
            let outcome = receipt.outcome();
            CM_RUNTIME_SYSTEM_MUTATION_COMMITS.fetch_add(1, Ordering::Relaxed);
            if !work.persistence.waits_for_batch_barrier() {
                note_boot_progress(BootProgress::DurableRegistryPublication);
            }
            match &work.caller {
                Caller::Hosted(HostedCaller { completion: HostedCompletion::Existing { kind, .. }, .. }) => {
                    match kind {
                        ExistingMutationKind::SetValue => {
                            CM_RUNTIME_SYSTEM_SET_VALUES.fetch_add(1, Ordering::Relaxed);
                        }
                        ExistingMutationKind::DeleteValue => {
                            CM_RUNTIME_SYSTEM_DELETE_VALUES.fetch_add(1, Ordering::Relaxed);
                        }
                        ExistingMutationKind::SetSecurity => {
                            CM_RUNTIME_SYSTEM_SET_SECURITY.fetch_add(1, Ordering::Relaxed);
                        }
                        ExistingMutationKind::SetLastWriteTime => {
                            CM_RUNTIME_SYSTEM_SET_WRITE_TIMES.fetch_add(1, Ordering::Relaxed);
                        }
                        ExistingMutationKind::RenameKey { .. } => {
                            CM_RUNTIME_SYSTEM_RENAME_KEYS.fetch_add(1, Ordering::Relaxed);
                        }
                        ExistingMutationKind::RestoreKey => {
                            CM_RUNTIME_SYSTEM_RESTORE_KEYS.fetch_add(1, Ordering::Relaxed);
                        }
                        ExistingMutationKind::DeleteKey => {
                            CM_RUNTIME_SYSTEM_DELETE_KEYS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Caller::Hosted(HostedCaller {
                    completion: HostedCompletion::SystemValue { .. } | HostedCompletion::ControlSet { .. }, ..
                }) => {
                    CM_RUNTIME_SYSTEM_SET_VALUES.fetch_add(1, Ordering::Relaxed);
                }
                Caller::Provider(provider::ProviderCaller {
                    admission: provider::ProviderAdmission::Existing(admission), ..
                }) => match &admission.mutation {
                    provider::ProviderKeyMutation::Set { .. } => {
                        CM_RUNTIME_SYSTEM_SET_VALUES.fetch_add(1, Ordering::Relaxed);
                    }
                    provider::ProviderKeyMutation::Delete { .. } => {
                        CM_RUNTIME_SYSTEM_DELETE_VALUES.fetch_add(1, Ordering::Relaxed);
                    }
                    provider::ProviderKeyMutation::DeleteKey => {
                        CM_RUNTIME_SYSTEM_DELETE_KEYS.fetch_add(1, Ordering::Relaxed);
                    }
                },
                _ => { CM_RUNTIME_SYSTEM_CREATE_KEYS.fetch_add(1, Ordering::Relaxed); }
            }
            note_committed(context, committed_change(&work.caller));
            if outcome.has_pending_device_action {
                if !CONFIG_DEVICE_ACTION_PENDING.swap(true, Ordering::AcqRel) {
                    config_manager_request_device_action_wake();
                }
            }
            work.phase = Phase::Open;
        }
        Phase::Open => {
            if matches!(&work.caller, Caller::Hosted(HostedCaller {
                completion: HostedCompletion::Existing { .. } | HostedCompletion::SystemValue { .. }
                    | HostedCompletion::ControlSet { .. }, ..
            }) | Caller::Provider(provider::ProviderCaller {
                admission: provider::ProviderAdmission::Existing(_)
                    | provider::ProviderAdmission::InterfaceRegister(_)
                    | provider::ProviderAdmission::ReportedDevice(_), ..
            })) {
                work.published = !work.cancelled;
                work.phase = Phase::Acknowledge;
                return Ok(false);
            }
            if work.cancelled && work.opening.is_none() {
                work.phase = Phase::Acknowledge;
                return Ok(false);
            }
            if work.opening.is_none() {
                let lease = match &work.caller {
                    Caller::Hosted(HostedCaller {
                        completion: HostedCompletion::Create { parent, .. }, ..
                    }) => registry_key_targets::system(*parent)
                        .expect("retained SYSTEM parent disappeared").lease,
                    Caller::Hosted(_) => unreachable!("non-create mutation does not open a child"),
                    Caller::Provider(provider::ProviderCaller {
                        admission: provider::ProviderAdmission::Create(admission), ..
                    }) => admission.parent_lease,
                    Caller::Provider(_) => unreachable!("existing provider Key does not open a child"),
                };
                work.opening = Some(cm_key_ownership::reserve_publication_open(lease, work.caller.leaf())?);
            }
            let Some(opened) = cm_key_ownership::resume_publication_open(work.opening.as_ref().unwrap())? else {
                return Ok(false);
            };
            work.opening = None;
            let result = match opened {
                Ok(opened) if work.cancelled => {
                    let _ = config_manager_retire_system_hive_key(opened.lease);
                    Err(work.status)
                }
                Ok(opened) => { if matches!(&work.caller, Caller::Provider(_)) {
                    note_committed(context,
                        owned_key(&opened.physical_path).map(|path| (path, CommittedChange::KeyCreated)));
                } match registry_key_targets::install_system(CmSystemKeyTarget {
                    lease: opened.lease,
                    physical_path: nt_hive_core::canon_path(&opened.physical_path),
                }) {
                    Ok(target) => match &mut work.caller {
                        // Its handle table may be out of reach here: `Complete` publishes it.
                        Caller::Hosted(_) => {
                            work.opened = Some(target);
                            Ok(())
                        }
                        Caller::Provider(caller) => {
                            let result = caller.bind_target(target).map_err(|status| status as u32);
                            work.published = result.is_ok();
                            result
                        }
                    },
                    Err(status) => {
                        let _ = config_manager_retire_system_hive_key(opened.lease);
                        Err(status)
                    }
                } },
                Err(status) => Err(status as u32),
            };
            work.status = result.err().unwrap_or(0);
            work.phase = Phase::Acknowledge;
        }
        Phase::Acknowledge => {
            let ack = cm_mutation_transport::acknowledge(work.receipt.unwrap())?;
            work.phase = Phase::ReleasePublication(ack);
        }
        Phase::ReleasePublication(ack) => {
            let storage = match &work.persistence.owner {
                PersistenceOwner::BatchSlot { epoch, .. } => nt_hosted_runtime::SetupWriteStorage::Batch {
                    epoch: *epoch, cm_mount: work.prepared.as_ref().unwrap().mount().identity_token(),
                },
                _ => nt_hosted_runtime::SetupWriteStorage::PerRow,
            };
            work.persistence.release_after_publication(*ack).map_err(|status| status as i32)?;
            if let Caller::Hosted(HostedCaller {
                completion: HostedCompletion::Existing { setup_write: Some(candidate), .. }, ..
            }) = &work.caller {
                crate::setup_registry_write_diagnostic::cm_acked(
                    work.id,
                    nt_hosted_runtime::AckedSetupWrite::new(
                        *candidate, ack.receipt().outcome().generation, storage),
                    work.status,
                    work.cancelled,
                );
            }
            if let Caller::Hosted(HostedCaller {
                completion: HostedCompletion::SystemValue { locale: Some(locale_id), .. }, ..
            }) = &work.caller {
                crate::exec_handler::publish_system_default_locale(
                    *locale_id, work.receipt.unwrap().outcome().generation,
                );
            }
            work.phase = Phase::Complete;
        }
        Phase::Abort => {
            let receipt = cm_mutation_transport::abort(work.prepared.as_ref().unwrap())?;
            work.phase = Phase::DurableAbort(receipt);
        }
        Phase::Rollback => {
            work.persistence.rollback().map_err(|status| status as i32)?;
            work.phase = Phase::Abort;
        }
        Phase::DurableAbort(receipt) => {
            work.persistence.abort_after_receipt(*receipt).map_err(|status| status as i32)?;
            work.phase = Phase::AcknowledgeAbort(*receipt);
        }
        Phase::AcknowledgeAbort(receipt) => {
            let ack = cm_mutation_transport::acknowledge_abort(*receipt)?;
            work.phase = Phase::ReleaseRollback(ack);
        }
        Phase::ReleaseRollback(ack) => {
            work.persistence.release_rolled_back(*ack).map_err(|status| status as i32)?;
            // The no-effect terminal is observable only after exact storage cleanup has
            // released its owner under the matching CM abort acknowledgement.
            abort_system_commit(work.id, work.prepared.as_ref().unwrap(), *ack)
                .map_err(|status| status as i32)?;
            work.phase = Phase::Complete;
        }
        Phase::Complete => {
            match &mut work.caller {
                Caller::Hosted(caller) => {
                    let handler = &mut **context.as_mut().unwrap();
                    if let Some(target) = work.opened.take() {
                        let result = publish_target(handler, caller, target);
                        work.published = result.is_ok();
                        work.status = result.err().unwrap_or(0);
                    }
                    match &mut caller.completion {
                        HostedCompletion::Create { publication, parent_owner, .. } => {
                            crate::exec_handler::registry_admission::trace_computer_name_registry(
                                b"create-completion", &publication.path, work.status,
                                caller.pi, caller.tid,
                            );
                            crate::registry_security_audit::admission_error(
                                b"create-completion", &publication.path, work.status,
                                caller.pi, caller.tid,
                            );
                            if !work.published {
                                handler.abort_hosted_registry_publication(publication);
                            }
                            if let Some(target) = parent_owner.abort(&mut handler.pm)
                                .expect("retained registry create parent") {
                                handler.release_registry_key_target(target);
                            }
                        }
                        HostedCompletion::Existing { key_owner, kind, .. } => {
                            if let Some(target) = key_owner.abort(&mut handler.pm)
                                .expect("retained existing Key") {
                                if matches!(*kind, ExistingMutationKind::SetValue) {
                                    if let Some(path) = handler.registry_target_path(target) {
                                        crate::exec_handler::registry_admission::trace_computer_name_registry(
                                            b"set-completion", &path, work.status,
                                            caller.pi, caller.tid,
                                        );
                                    }
                                }
                                if work.status != 0 {
                                    if let Some(path) = handler.registry_target_path(target) {
                                        let operation: &[u8] = match kind {
                                            ExistingMutationKind::SetValue => b"set-value-completion",
                                            ExistingMutationKind::DeleteValue => b"delete-value-completion",
                                            ExistingMutationKind::SetSecurity => b"set-security-completion",
                                            ExistingMutationKind::SetLastWriteTime => b"set-write-time-completion",
                                            ExistingMutationKind::DeleteKey => b"delete-key-completion",
                                            ExistingMutationKind::RenameKey { .. } => b"rename-key-completion",
                                            ExistingMutationKind::RestoreKey => b"restore-key-completion",
                                        };
                                        crate::registry_security_audit::admission_error(
                                            operation, &path, work.status, caller.pi, caller.tid,
                                        );
                                    }
                                }
                                handler.release_registry_key_target(target);
                            }
                        }
                        HostedCompletion::ControlSet { lease, saved, .. } => {
                            print_str(b"[last-known-good] saved=");
                            print_str(saved.as_bytes());
                            print_str(b" status=0x");
                            print_hex(work.status);
                            print_str(b"\n");
                            // As below: a failed close stays with the CM lease journal.
                            let _ = config_manager_retire_system_hive_key(*lease);
                        }
                        HostedCompletion::SystemValue { lease, locale, .. } => {
                            // Failed close effects remain owned by the CM lease journal.
                            let _ = config_manager_retire_system_hive_key(*lease);
                            if locale.is_some() {
                                SYSTEM_LOCALE_PENDING.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                    }
                }
                Caller::Provider(caller) => {
                    caller.cleanup(work.published && !work.cancelled)?;
                    work.phase = Phase::ProviderReplyEntered;
                    return caller.finish(work.status, work.published);
                }
            }
            work.phase = Phase::ReadyReply;
        }
        Phase::ReadyReply => {
            let work_id = work.id;
            let Caller::Hosted(caller) = &mut work.caller else { unreachable!() };
            let handler = &mut **context.as_mut().unwrap();
            if work.cancelled {
                work.phase = Phase::RevokeReply;
                return Ok(false);
            }
            parked_reply::validate_saved(caller.reply).map_err(|status| status as i32)?;
            watch_hosted_reply(work_id, caller);
            // An uncertain send cannot repeat cleanup or issue a second reply to this owner.
            work.phase = Phase::ReplyEntered;
            let delivered = crate::service_sec_image::complete_registry_mutation_reply(
                handler, caller.tid, caller.badge, caller.reply, work.status,
            );
            if !delivered { return Err(0xC000_00A3u32 as i32); }
            work.phase = Phase::ReplySent;
        }
        Phase::ReplySent => {
            let Caller::Hosted(caller) = &mut work.caller else { unreachable!() };
            let handler = &mut **context.as_mut().unwrap();
            parked_reply::retire_sent(caller.reply).map_err(|status| status as i32)?;
            if work.cancelled {
                work.phase = Phase::ReconcileRuntime;
                return Ok(false);
            }
            thread_wait_state_clear_badge_ready(handler, caller.badge);
            caller.reference.release(&mut handler.pm).expect("registry caller reference");
            return Ok(true);
        }
        Phase::ReplyEntered => {
            let Caller::Hosted(caller) = &work.caller else { unreachable!() };
            if spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(caller.reply)
                .map_err(|_| 0xC000_00A3u32 as i32)? {
                work.phase = Phase::ReplySent;
                return Ok(false);
            }
            if !work.cancelled { return Err(0xC000_00A3u32 as i32); }
            work.phase = Phase::RevokeReply;
        }
        Phase::RevokeReply => {
            let Caller::Hosted(caller) = &work.caller else { unreachable!() };
            if !spawn_hosts::shared_ingress::owner::runtime::hosted_reply_cancelled(caller.reply) {
                parked_reply::revoke(caller.reply).map_err(|status| status as i32)?;
            }
            work.phase = Phase::RetypeReply;
        }
        Phase::RetypeReply => {
            let Caller::Hosted(caller) = &work.caller else { unreachable!() };
            parked_reply::retype(caller.reply).map_err(|status| status as i32)?;
            work.phase = Phase::ReconcileRuntime;
        }
        Phase::ReconcileRuntime => {
            let Caller::Hosted(caller) = &mut work.caller else { unreachable!() };
            let handler = &mut **context.as_mut().unwrap();
            if !hosted_termination::reconcile(handler, caller.logical) {
                return Err(0xC000_00A3u32 as i32);
            }
            caller.reference.release(&mut handler.pm).expect("retired registry caller reference");
            return Ok(true);
        }
        Phase::ProviderReplyEntered => {
            let Caller::Provider(caller) = &mut work.caller else { unreachable!() };
            return caller.finish(work.status, work.published);
        }
    }
    Ok(false)
}

/// Give the process its handle for the Key that its write created.
unsafe fn publish_target(
    handler: &mut ExecNtHandler, caller: &mut HostedCaller, target: KeyRef,
) -> Result<(), u32> {
    if caller_cancelled(handler, caller) || !handler.validate_provider_logical_caller(caller.logical) {
        handler.release_registry_key_target(target);
        return Err(0xC000_004B);
    }
    let HostedCompletion::Create { publication, grant, .. } = &mut caller.completion else {
        unreachable!("existing Key has no target publication")
    };
    let saved_pi = handler.pi;
    handler.pi = caller.pi;
    let result = handler.finish_hosted_registry_publication(publication, target, *grant, true);
    handler.pi = saved_pi;
    result
}
