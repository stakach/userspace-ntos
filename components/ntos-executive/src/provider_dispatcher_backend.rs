//! Native namespace adapter for field-borrowed canonical dispatcher waits.

use crate::*;
use nt_user_host::provider_dispatcher_backend::{
    dispatcher_lease_is_ready, ProviderDispatcherAccess, ProviderDispatcherLease,
    ProviderDispatcherObjects, ProviderEventBacking,
};

// The root dispatcher owns canonical sync state. Provider-side bodies never enter this table;
// its keys are local generation identities published through the authenticated broker.
static mut ROOT_PROVIDER_SYNC: Option<nt_provider_wait::ProviderLocalSyncCatalog> = None;
static MUTANT_OWNER_TRACES: AtomicU64 = AtomicU64::new(0);

/// Read-only ownership receipts for a bounded boot investigation. The catalog's
/// caller identity is authoritative; a provider KMUTANT header is not.
fn trace_mutant_owner(
    stage: &[u8],
    snapshot: nt_provider_wait::ProviderLocalSyncSnapshot,
    caller: Option<nt_component_suspension::SuspensionCaller>,
    dispatch_id: u64,
    wait_id: u64,
) {
    if snapshot.kind != nt_provider_wait::ProviderSyncKind::Mutant
        || MUTANT_OWNER_TRACES.fetch_add(1, Ordering::Relaxed) >= 2048
    {
        return;
    }
    print_str(b"[root-mutant-owner] stage=");
    print_str(stage);
    print_str(b" canonical-id/gen/local-id/body/signal/leases/dispatch/wait=");
    for (index, value) in [
        snapshot.canonical.map_or(0, |object| object.object_id),
        snapshot.canonical.map_or(0, |object| object.object_generation),
        snapshot.id.raw(),
        snapshot.body,
        snapshot.signal_state as u32 as u64,
        snapshot.wait_leases as u64,
        dispatch_id,
        wait_id,
    ].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_hex_u64(value);
    }
    for (label, identity) in [(b" owner=".as_slice(), snapshot.mutant_owner),
        (b" caller=".as_slice(), caller)] {
        print_str(label);
        match identity {
            Some(nt_component_suspension::SuspensionCaller::Hosted(hosted)) => {
                print_str(b"hosted/");
                for (index, value) in [hosted.client_pi as u64, hosted.client_generation,
                    hosted.client_tid, hosted.client_badge].into_iter().enumerate() {
                    if index != 0 { print_str(b"/"); }
                    print_u64(value);
                }
            }
            Some(nt_component_suspension::SuspensionCaller::Kernel { lane }) => {
                print_str(b"kernel/"); print_u64(lane.index as u64);
                print_str(b"/"); print_u64(lane.generation);
            }
            None => print_str(b"none"),
        }
    }
    print_str(b"\n");
}

pub(crate) unsafe fn trace_sync_wait_admission(
    owner: nt_provider_wait::ProviderWaitOwner,
    object: nt_provider_wait::ProviderWaitObject,
    wait_id: u64,
) {
    let provider = nt_provider_wait::ProviderDomainIdentity {
        domain: owner.provider_domain,
        generation: owner.provider_generation,
    };
    if let Some(snapshot) = snapshot_sync_for_stale_trace(provider, object) {
        trace_mutant_owner(b"request", snapshot, Some(owner.caller), owner.dispatch_id, wait_id);
    }
}

unsafe fn sync_catalog_mut(
    provider: nt_provider_wait::ProviderDomainIdentity,
) -> Result<&'static mut nt_provider_wait::ProviderLocalSyncCatalog, u32> {
    const INVALID_PARAMETER: u32 = 0xC000_000D;
    if !crate::win32k_provider_domain_is_current(provider) {
        return Err(INVALID_PARAMETER);
    }
    let slot = &mut *core::ptr::addr_of_mut!(ROOT_PROVIDER_SYNC);
    if slot.as_ref().is_some_and(|catalog| catalog.provider() != provider) {
        if slot.as_ref().is_none_or(|catalog| catalog.validate_domain_retirement().is_err()) {
            return Err(INVALID_PARAMETER);
        }
        // No sync object or lease survives the old provider generation.
        *slot = None;
    }
    if slot.is_none() {
        *slot = Some(nt_provider_wait::ProviderLocalSyncCatalog::new(provider)
            .map_err(|_| INVALID_PARAMETER)?);
    }
    let catalog = slot.as_mut().ok_or(INVALID_PARAMETER)?;
    if catalog.provider() != provider {
        return Err(INVALID_PARAMETER);
    }
    Ok(catalog)
}

unsafe fn sync_catalog_for_lease(
    lease: nt_provider_wait::ProviderLocalSyncLease,
) -> &'static mut nt_provider_wait::ProviderLocalSyncCatalog {
    let catalog = (&mut *core::ptr::addr_of_mut!(ROOT_PROVIDER_SYNC))
        .as_mut().expect("canonical sync catalog disappeared with a live wait lease");
    assert_eq!(catalog.snapshot_for_canonical(lease.canonical).ok().map(|snapshot| snapshot.id), Some(lease.id),
        "canonical sync lease changed physical identity");
    catalog
}

/// Observe an already-published canonical sync object during a stalled-pump trace.
/// This never creates a catalog, enters the provider, or changes a wait lease.
pub(crate) unsafe fn snapshot_sync_for_stale_trace(
    provider: nt_provider_wait::ProviderDomainIdentity,
    canonical: nt_provider_wait::ProviderWaitObject,
) -> Option<nt_provider_wait::ProviderLocalSyncSnapshot> {
    let catalog = (&*core::ptr::addr_of!(ROOT_PROVIDER_SYNC)).as_ref()?;
    if catalog.provider() != provider {
        return None;
    }
    catalog.snapshot_for_canonical(canonical).ok()
}

pub(crate) unsafe fn publish_sync(
    provider: nt_provider_wait::ProviderDomainIdentity,
    local_identity: u64,
    kind: nt_provider_wait::ProviderSyncKind,
) -> Result<nt_provider_wait::ProviderWaitObject, u32> {
    sync_catalog_mut(provider)?.publish(local_identity, kind)
        .map_err(|_| 0xC000_000Du32)
}

pub(crate) unsafe fn release_sync_semaphore(
    provider: nt_provider_wait::ProviderDomainIdentity,
    local_identity: u64,
    count: i32,
) -> Result<i32, u32> {
    sync_catalog_mut(provider)?.release_semaphore(local_identity, count)
        .map_err(|_| 0xC000_000Du32)
}

pub(crate) unsafe fn snapshot_sync(
    provider: nt_provider_wait::ProviderDomainIdentity,
    local_identity: u64,
    canonical: nt_provider_wait::ProviderWaitObject,
) -> Result<nt_provider_wait::ProviderLocalSyncSnapshot, u32> {
    sync_catalog_mut(provider)?.snapshot_bound(local_identity, canonical)
        .map_err(|_| 0xC000_000Du32)
}

pub(crate) unsafe fn release_sync_mutant(
    provider: nt_provider_wait::ProviderDomainIdentity,
    local_identity: u64,
    owner: nt_provider_wait::ProviderWaitOwner,
) -> Result<i32, u32> {
    let catalog = sync_catalog_mut(provider)?;
    if let Ok(snapshot) = catalog.snapshot_for_body(local_identity) {
        trace_mutant_owner(b"release-before", snapshot, Some(owner.caller), owner.dispatch_id, 0);
    }
    let result = catalog.release_mutant(local_identity, owner)
        .map_err(|_| 0xC000_000Du32);
    if let Ok(snapshot) = catalog.snapshot_for_body(local_identity) {
        trace_mutant_owner(b"release-after", snapshot, Some(owner.caller), owner.dispatch_id, 0);
    }
    result
}

pub(crate) unsafe fn begin_retire_sync(
    provider: nt_provider_wait::ProviderDomainIdentity,
    local_identity: u64,
) -> Result<nt_provider_wait::ProviderLocalSyncRetirement, u32> {
    let catalog = sync_catalog_mut(provider)?;
    let id = catalog.snapshot_for_body(local_identity)
        .map_err(|_| 0xC000_000Du32)?.id;
    catalog.begin_retire_sync(id).map_err(|_| 0xC000_000Du32)
}

pub(crate) unsafe fn ack_retire_sync(
    provider: nt_provider_wait::ProviderDomainIdentity,
    local_identity: u64,
    canonical: nt_provider_wait::ProviderWaitObject,
) -> Result<(), u32> {
    let catalog = sync_catalog_mut(provider)?;
    let id = catalog.snapshot_for_body(local_identity)
        .map_err(|_| 0xC000_000Du32)?.id;
    catalog.ack_retirement(nt_provider_wait::ProviderLocalSyncRetirement { id, canonical })
        .map_err(|_| 0xC000_000Du32)
}

pub(crate) struct NativeEventBacking<'a> {
    pub objects: &'a mut ObjectNamespace,
    pub file_completion: Option<&'a mut ExecFileCompletion>,
    pub pm: Option<&'a mut nt_process::ProcessManager>,
}

impl ProviderEventBacking for NativeEventBacking<'_> {
    fn is_live_event(&self, native_identity: u64) -> bool {
        usize::try_from(native_identity)
            .ok()
            .and_then(|index| self.objects.get(index))
            .is_some_and(|entry| entry.is_live() && entry.kind == OBJ_KIND_EVENT)
    }

    fn retire_event(
        &mut self,
        events: &mut nt_kernel_exec::EventStore,
        retired: nt_kernel_exec::RetiredEventObject,
    ) {
        finalize_retired_event(self.objects, events, retired);
    }

    fn acquire_file_wait(
        &mut self,
        owner: nt_provider_wait::ProviderWaitOwner,
        object: nt_provider_wait::ProviderWaitObject,
        process: Option<nt_kernel_exec::EventObjectOwner>,
    ) -> Result<u64, u32> {
        if process.is_none() {
            return Err(0xC000_000D);
        }
        crate::provider_file_wait::acquire(
            owner,
            object,
            self.file_completion.as_deref_mut().ok_or(0xC000_000Du32)?,
        )
    }

    fn file_wait_is_ready(&self, lease: u64) -> bool {
        self.file_completion.as_deref().is_some_and(|files| {
            crate::provider_file_wait::is_ready(lease, files)
        })
    }

    fn release_file_wait(&mut self, lease: u64) {
        crate::provider_file_wait::release(
            lease,
            self.file_completion.as_deref_mut().expect("File wait has no completion owner"),
        );
    }

    fn acquire_thread_wait(&mut self, owner: nt_provider_wait::ProviderWaitOwner, object: nt_provider_wait::ProviderWaitObject) -> Result<u64, u32> {
        if !crate::provider_ps_wait::has_canonical(owner, object) { return Err(0xC000_000Du32); }
        let pm = self.pm.as_deref_mut().ok_or(0xC000_000Du32)?;
        let tid = u32::try_from(object.object_id).map_err(|_| 0xC000_000Du32)?;
        let lifetime = pm.thread_lifetime(tid).ok_or(0xC000_000Du32)?;
        if object.object_generation == 0 || lifetime.generation() != object.object_generation {
            return Err(0xC000_000D);
        }
        pm.retain_thread_wait_reference(tid)?;
        Ok(object.object_id)
    }

    fn thread_wait_is_ready(&self, lease: u64) -> bool {
        let pm = self.pm.as_deref().expect("Thread wait has no Process Manager");
        let tid = u32::try_from(lease).expect("Thread wait lease lost its TID");
        pm.is_thread_signaled(tid)
    }

    fn release_thread_wait(&mut self, lease: u64) {
        let pm = self.pm.as_deref_mut().expect("Thread wait has no Process Manager");
        let tid = u32::try_from(lease).expect("Thread wait lease lost its TID");
        pm.release_thread_wait_reference(tid).expect("Thread wait lost its exact reference");
    }

    fn acquire_sync_wait(
        &mut self,
        owner: nt_provider_wait::ProviderWaitOwner,
        object: nt_provider_wait::ProviderWaitObject,
    ) -> Result<nt_provider_wait::ProviderLocalSyncLease, u32> {
        let provider = nt_provider_wait::ProviderDomainIdentity {
            domain: owner.provider_domain,
            generation: owner.provider_generation,
        };
        let catalog = unsafe { sync_catalog_mut(provider)? };
        let lease = catalog.acquire_wait(owner, object)
            .map_err(|_| 0xC000_000Du32)?;
        if let Ok(snapshot) = catalog.snapshot_for_canonical(object) {
            trace_mutant_owner(b"lease", snapshot, Some(owner.caller), owner.dispatch_id, 0);
        }
        Ok(lease)
    }

    fn sync_wait_is_ready(&self, lease: nt_provider_wait::ProviderLocalSyncLease) -> bool {
        unsafe { sync_catalog_for_lease(lease).is_ready(lease) }
            .expect("canonical sync readiness lost its exact lease")
    }

    fn consume_sync_wait(&mut self, lease: nt_provider_wait::ProviderLocalSyncLease) {
        let catalog = unsafe { sync_catalog_for_lease(lease) };
        if let Ok(snapshot) = catalog.snapshot_for_canonical(lease.canonical) {
            trace_mutant_owner(b"consume-before", snapshot, Some(lease.caller), 0, 0);
        }
        assert!(catalog.consume_ready(lease)
            .expect("canonical sync consumption lost its exact lease"),
            "canonical sync waiter selected an unready object");
        if let Ok(snapshot) = catalog.snapshot_for_canonical(lease.canonical) {
            trace_mutant_owner(b"consume-after", snapshot, Some(lease.caller), 0, 0);
        }
    }

    fn release_sync_wait(&mut self, lease: nt_provider_wait::ProviderLocalSyncLease) {
        unsafe { sync_catalog_for_lease(lease).release_wait(lease) }
            .expect("canonical sync wait release lost its exact lease");
    }

    fn lease_acquired(&mut self) {
        crate::service_sec_image::provider_wait_record_dispatcher_lease_acquired();
    }

    fn lease_released(&mut self) {
        crate::service_sec_image::provider_wait_record_dispatcher_lease_released();
    }
}

pub(crate) fn finalize_retired_event(
    obj_ns: &mut ObjectNamespace,
    events: &mut nt_kernel_exec::EventStore,
    retired: nt_kernel_exec::RetiredEventObject,
) {
    if retired.provider_local_identity.is_some() {
        crate::provider_local_event::finalize_local_backing(obj_ns, events, retired);
        return;
    }
    let Ok(index) = usize::try_from(retired.native_identity) else {
        return;
    };
    let Some(entry) = obj_ns.get_mut(index) else {
        return;
    };
    if !entry.is_live() || entry.kind != OBJ_KIND_EVENT {
        return;
    }
    if entry.wait_references != 0 {
        // Wait records taken before the registry knew this Event still name the entry. Their
        // final release deletes it (`release_dispatcher_wait_reference`).
        entry.retired_awaiting_waiters = true;
        return;
    }
    events.remove_existing(index as u64);
    // `retired` is the registry's proof that no handle, pointer, wait, operation or signal
    // lease remains. Dispatcher state that could not be removed (a prepared completion
    // signal) still names the index, so the slot then stays retired for good.
    obj_ns.retire(index, usize::from(events.contains(index as u64)));
    if retired.provider_body.is_some() {
        // Only publish the existing memory-local reclaim marker; no provider IPC here.
        unsafe { crate::win32k_subsystem::mark_event_provider_reclaim_pending() };
    }
}

impl ExecNtHandler {
    pub(crate) fn dispatcher_objects(
        &mut self,
        access: Option<ProviderDispatcherAccess>,
    ) -> ProviderDispatcherObjects<'_, NativeEventBacking<'_>> {
        ProviderDispatcherObjects {
            events: &mut self.events,
            event_objects: &mut self.event_objects,
            timers: self.provider_timers.as_mut(),
            backing: NativeEventBacking {
                objects: &mut self.obj_ns,
                file_completion: Some(&mut self.file_completion),
                pm: Some(&mut self.pm),
            },
            access,
        }
    }
}

// Hosted admission still authenticates current process and provider generations on every call.
// Kernel activation transactions construct field-only objects after their own canonical check.
impl nt_provider_wait::ProviderDispatcherWaitBackend for ExecNtHandler {
    type Lease = ProviderDispatcherLease;
    type Error = u32;

    fn acquire_dispatcher_wait(
        &mut self,
        owner: nt_provider_wait::ProviderWaitOwner,
        object: nt_provider_wait::ProviderWaitObject,
    ) -> Result<Self::Lease, u32> {
        const INVALID_PARAMETER: u32 = 0xC000_000D;
        let client = owner.hosted_client().ok_or(INVALID_PARAMETER)?;
        let client_pid = self
            .pm_pid_for_pi(client.client_pi as usize)
            .ok_or(INVALID_PARAMETER)?;
        let provider = nt_provider_wait::ProviderDomainIdentity {
            domain: owner.provider_domain,
            generation: owner.provider_generation,
        };
        if !crate::win32k_provider_domain_is_current(provider)
            || self
                .hosted_process_generation(client.client_pi as usize)
                .unwrap_or(0)
                != client.client_generation
        {
            return Err(INVALID_PARAMETER);
        }
        let access = ProviderDispatcherAccess::hosted(owner, client_pid as u64)?;
        self.dispatcher_objects(Some(access))
            .acquire_dispatcher_wait(owner, object)
    }

    fn dispatcher_is_ready(&self, lease: Self::Lease) -> bool {
        if let ProviderDispatcherLease::File(token) = lease {
            return crate::provider_file_wait::is_ready(token, &self.file_completion);
        }
        if let ProviderDispatcherLease::Thread(tid) = lease {
            return self.pm.is_thread_signaled(u32::try_from(tid).expect("Thread wait lost TID"));
        }
        if let ProviderDispatcherLease::Sync(lease) = lease {
            return unsafe { sync_catalog_for_lease(lease).is_ready(lease) }
                .expect("canonical sync readiness lost its exact lease");
        }
        dispatcher_lease_is_ready(
            &self.event_objects,
            &self.events,
            self.provider_timers.as_ref(),
            lease,
        )
    }

    fn consume_ready_dispatcher(&mut self, lease: Self::Lease) {
        self.dispatcher_objects(None)
            .consume_ready_dispatcher(lease);
    }

    fn release_dispatcher_wait(&mut self, lease: Self::Lease) {
        self.dispatcher_objects(None).release_dispatcher_wait(lease);
    }
}
