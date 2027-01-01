use super::*;
use nt_user_host::thread_slot::{RuntimeConstruction, RuntimeIdentity, RuntimeTcbProjection, ThreadRuntimeSlot};

type RuntimeSlot = ThreadRuntimeSlot<HostedThreadRuntimeOwner>;

#[path = "thread_memory_retirement.rs"]
mod memory_retirement;

/// Durable memory/progress ownership is distinct from copied routing/diagnostic metadata.
/// Mechanism inventory stays alongside this payload in the pending row's sealed retirement actor.
#[derive(Debug)]
pub(crate) struct HostedThreadRuntimeOwner {
    runtime: HostedThreadRuntime,
    pub(crate) suspension: crate::thread_suspend::HostedThreadSuspend,
    /// Exact published TCB/SC ownership; copied runtime metadata is never core authority.
    physical_placement: Option<nt_user_host::thread_physical_placement::PlacementReadOwner>,
    /// Physical priority work pins this exact runtime until canonical PM commit.
    priority_transition_pending: core::cell::Cell<bool>,
    pub(crate) initial_creation: core::cell::RefCell<
        Option<crate::exec_handler::initial_thread_creation::PendingInitialThreadCreation>,
    >,
    pub(crate) process_create_callout: core::cell::RefCell<
        Option<nt_user_host::process_create_callout::ProcessCreateCalloutOwner>,
    >,
    fresh_creation: core::cell::RefCell<Option<nt_process::FreshHostedThreadPreparation>>,
    memory_coverage: nt_user_host::thread_construction::MemoryConstructionCoverage<TP_WORKER_STACK_FRAME_COUNT>,
    registered_memory: Option<nt_user_host::thread_construction::RegisteredThreadMemory>,
    registry_preparation: nt_user_host::thread_reconciliation::ThreadRegistryReconciliation<TP_WORKER_STACK_FRAME_COUNT>,
    alias_preparation: core::cell::OnceCell<win32k_glue::ThreadAliasCleanup>,
    prefetch_preparation: core::cell::OnceCell<client_prefetch::ThreadPrefetchCleanup>,
    provider_preparation: core::cell::OnceCell<win32k_glue::ThreadProviderAliasCleanup>,
    memory_retirement: core::cell::OnceCell<memory_retirement::MemoryRetirement>,
    retirement_error: core::cell::Cell<Option<u32>>,
}

impl HostedThreadRuntimeOwner {
    fn new(runtime: HostedThreadRuntime) -> Self {
        Self {
            runtime,
            suspension: crate::thread_suspend::HostedThreadSuspend::new(),
            physical_placement: None,
            priority_transition_pending: core::cell::Cell::new(false),
            initial_creation: core::cell::RefCell::new(None),
            process_create_callout: core::cell::RefCell::new(None),
            fresh_creation: core::cell::RefCell::new(None),
            memory_coverage: nt_user_host::thread_construction::MemoryConstructionCoverage::empty(),
            registered_memory: None,
            registry_preparation: nt_user_host::thread_reconciliation::ThreadRegistryReconciliation::empty(),
            alias_preparation: core::cell::OnceCell::new(),
            prefetch_preparation: core::cell::OnceCell::new(),
            provider_preparation: core::cell::OnceCell::new(),
            memory_retirement: core::cell::OnceCell::new(),
            retirement_error: core::cell::Cell::new(None),
        }
    }

    fn construction_is_empty(&self) -> bool {
        self.suspension.is_empty() && self.retains_only_suspension()
    }

    /// Whether the suspension, which ends with the TCB, is all that is left to release.
    fn retains_only_suspension(&self) -> bool {
        self.physical_placement.as_ref().is_none_or(
                nt_user_host::thread_physical_placement::PlacementReadOwner::may_retire,
            )
            && !self.priority_transition_pending.get()
            && self.initial_creation.try_borrow().is_ok_and(|owner| owner.is_none())
            && self.process_create_callout.try_borrow().is_ok_and(|owner| {
                owner.as_ref().is_none_or(nt_user_host::process_create_callout::ProcessCreateCalloutOwner::may_retire)
            })
            && self.fresh_creation.try_borrow().is_ok_and(|owner| owner.is_none())
            && self.memory_coverage.is_empty()
            && !self.registry_preparation.is_prepared() && self.alias_preparation.get().is_none()
            && self.prefetch_preparation.get().is_none()
            && self.provider_preparation.get().is_none()
            && self.memory_retirement.get().is_none()
    }

    fn into_legacy_runtime(self) -> HostedThreadRuntime {
        assert!(
            self.construction_is_empty(),
            "construction ownership cannot escape through a copied runtime"
        );
        self.runtime
    }
}

impl core::ops::Deref for HostedThreadRuntimeOwner {
    type Target = HostedThreadRuntime;

    fn deref(&self) -> &Self::Target {
        &self.runtime
    }
}

/// Copyable metadata only; construction slots belong to the pending row's sealed retirement actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostedThreadRuntime {
    pub(crate) pi: usize,
    pub(crate) process: nt_user_host::process_identity::ProcessIdentity,
    pub(crate) tid: u64,
    pub(crate) tcb: u64,
    pub(crate) badge: u64,
    pub(crate) role: HostedThreadRole,
    pub(crate) mechanism: HostedThreadMechanismCaps,
    pub(crate) teb_alias: u64,
    pub(crate) resources: HostedThreadResources,
    pub(crate) user_stack_allocation_base: u64,
    pub(crate) user_stack_base: u64,
    /// Broker port handle that delivered the server thread's current LPC message.
    pub(crate) lpc_server_port: u64,
    pub(crate) lpc_client_process: u32,
    pub(crate) publication: nt_user_host::thread_publication::ThreadPublicationSlot,
    pub(crate) reservations: Option<nt_user_host::thread_binding::ThreadRuntimeReservations>,
}

pub(crate) struct PreparedHostedThreadRuntime {
    pub(crate) index: usize,
    pub(crate) ticket: nt_user_host::thread_publication::PreparedThreadPublication<
        nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    >,
}

impl HostedThreadRuntime {
    pub(crate) const fn is_live(self) -> bool {
        self.tid != 0
    }

    pub(crate) fn binding(&self) -> nt_user_host::thread_binding::ThreadBinding<HostedThreadRole> {
        nt_user_host::thread_binding::ThreadBinding {
            pi: self.pi,
            process: self.process,
            tid: self.tid,
            tcb: self.tcb,
            badge: self.badge,
            role: self.role,
            reservations: self.reservations,
        }
    }

    /// The exact identity a fenced Reply of this thread's Call is recorded under.
    pub(crate) fn fenced_caller(&self) -> nt_user_host::fenced_reply::FencedCaller {
        nt_user_host::fenced_reply::FencedCaller {
            pi: self.pi,
            process: self.process,
            tid: self.tid,
            tcb: self.tcb,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostedThreadQuiesceRecord {
    pub(crate) badge: u64,
    pub(crate) tid: u64,
    pub(crate) state: Option<nt_process::ThreadState>,
    pub(crate) caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
}

impl HostedThreadQuiesceRecord {
    pub(crate) const fn empty() -> Self {
        Self {
            badge: 0,
            tid: 0,
            state: None,
            caller: None,
        }
    }
}

pub(crate) struct HostedThreadRuntimeTable {
    pub(crate) entries: Vec<RuntimeSlot>,
    /// A slot is over 3 KB, and each request looks its thread up several times.
    by_badge: nt_user_host::slot_hint::SlotHints,
    by_tid: nt_user_host::slot_hint::SlotHints,
    pub(crate) allocation_failures: u64,
    pub(crate) store_failures: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MainRuntimeRefusal {
    InvalidIdentity,
    Conflict,
    Busy,
    InsufficientResources,
    PostTransfer(u32),
}

impl MainRuntimeRefusal {
    pub(crate) fn status(self) -> u32 {
        match self {
            Self::InvalidIdentity | Self::Conflict => nt_process::STATUS_INVALID_PARAMETER,
            Self::Busy => nt_process::STATUS_DEVICE_BUSY,
            Self::InsufficientResources => nt_process::STATUS_INSUFFICIENT_RESOURCES,
            Self::PostTransfer(status) => status,
        }
    }

    pub(crate) fn is_permanent(self) -> bool {
        matches!(self, Self::InvalidIdentity | Self::Conflict)
    }
}

enum RuntimeStoreError {
    Binding(nt_user_host::thread_binding::ThreadBindingError),
    Conflict,
    InsufficientResources,
}

impl From<RuntimeStoreError> for MainRuntimeRefusal {
    fn from(error: RuntimeStoreError) -> Self {
        match error {
            RuntimeStoreError::Binding(
                nt_user_host::thread_binding::ThreadBindingError::InvalidIdentity,
            ) => Self::InvalidIdentity,
            RuntimeStoreError::Binding(_) | RuntimeStoreError::Conflict => Self::Conflict,
            RuntimeStoreError::InsufficientResources => Self::InsufficientResources,
        }
    }
}

impl HostedThreadRuntimeTable {
    fn placement_topology() -> Option<u8> {
        let count = u8::try_from(SYSTEM_PROCESSOR_COUNT.load(Ordering::Relaxed)).ok()?;
        (count > thread_sched_context::GUEST_SCHED_CONTROL_CORE && count <= 64).then_some(count)
    }

    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
            by_badge: nt_user_host::slot_hint::SlotHints::new(),
            by_tid: nt_user_host::slot_hint::SlotHints::new(),
            allocation_failures: 0,
            store_failures: 0,
        }
    }

    pub(crate) fn reset(&mut self, initial_reserve: usize) {
        assert!(self.entries.iter().all(|entry| {
            !entry.is_protected()
                && entry.owner().is_none_or(|owner| owner.construction_is_empty())
        }));
        self.entries.clear();
        if self.entries.capacity() < initial_reserve
            && self.entries.try_reserve(initial_reserve).is_err()
        {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
        }
    }

    pub(crate) fn register(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        role: HostedThreadRole,
    ) -> Option<HostedThreadRuntime> {
        if tcb <= 1 {
            return None;
        }
        self.store(pi, process, tid, tcb, badge, role, None)
    }

    pub(crate) fn preflight_main(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        mechanism: HostedThreadMechanismCaps,
        teb_alias: u64,
        prepared_placement: &Option<nt_user_host::thread_physical_placement::PlacementReadOwner>,
    ) -> Result<(), MainRuntimeRefusal> {
        use nt_user_host::thread_binding::{ThreadBinding, ThreadBindingAdmission};
        if tcb <= 1 || mechanism.sched_context <= 1 || !mechanism.is_live()
            || !process.is_valid() || tid == 0 || teb_alias == 0 || teb_alias & 0xfff != 0
        {
            return Err(MainRuntimeRefusal::InvalidIdentity);
        }
        if Self::placement_topology().is_none() {
            return Err(MainRuntimeRefusal::Busy);
        }
        if self.get_by_tid(tid).is_some_and(|entry| {
            entry.teb_alias != 0 && entry.teb_alias != teb_alias
        }) {
            return Err(MainRuntimeRefusal::Conflict);
        }
        let previous = self.get_by_tid(tid)
            .map(|entry| entry.mechanism)
            .unwrap_or(HostedThreadMechanismCaps::empty());
        if previous.is_live() || !nt_user_host::thread_binding::admits_mechanism_publication(
            [previous.raw_cnode, previous.cnode, previous.sched_context],
            [mechanism.raw_cnode, mechanism.cnode, mechanism.sched_context],
        ) {
            return Err(MainRuntimeRefusal::Conflict);
        }
        let identity = nt_user_host::thread_physical_placement::PlacementIdentity {
            process, tid, tcb, sched_context: mechanism.sched_context,
        };
        let existing = self.entries.iter().filter_map(RuntimeSlot::owner)
            .filter(|entry| entry.tid == tid)
            .find_map(|entry| entry.physical_placement.as_ref());
        if existing.is_some() {
            return Err(MainRuntimeRefusal::Conflict);
        }
        let Some(placement) = prepared_placement.as_ref() else {
            return Err(MainRuntimeRefusal::InvalidIdentity);
        };
        if !placement.may_retire() {
            return Err(MainRuntimeRefusal::Busy);
        }
        if placement.current_core(identity) != Ok(thread_sched_context::GUEST_SCHED_CONTROL_CORE) {
            return Err(MainRuntimeRefusal::InvalidIdentity);
        }
        let admission = self.admit_binding(ThreadBinding {
            pi, process, tid, tcb, badge, role: HostedThreadRole::Main, reservations: None,
        }).map_err(|error| MainRuntimeRefusal::from(RuntimeStoreError::Binding(error)))?;
        match admission {
            ThreadBindingAdmission::Replay { index } => {
                if !self.entries[index].owner().is_some_and(|entry|
                    entry.construction_is_empty()) {
                    return Err(MainRuntimeRefusal::Conflict);
                }
            }
            ThreadBindingAdmission::Promote { index } => {
                let Some(entry) = self.entries[index].owner() else {
                    return Err(MainRuntimeRefusal::Conflict);
                };
                if !entry.construction_is_empty()
                    || entry.runtime.mechanism.is_live()
                    || entry.runtime.resources.is_live()
                    || entry.runtime.teb_alias != 0
                {
                    return Err(MainRuntimeRefusal::Conflict);
                }
            }
            ThreadBindingAdmission::Insert => {
                if !self.entries.iter().any(RuntimeSlot::is_empty)
                    && self.entries.len() == self.entries.capacity()
                    && self.entries.try_reserve(1).is_err()
                {
                    self.allocation_failures = self.allocation_failures.saturating_add(1);
                    return Err(MainRuntimeRefusal::InsufficientResources);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn register_main(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        mechanism: HostedThreadMechanismCaps,
        teb_alias: u64,
        prepared_placement: &mut Option<nt_user_host::thread_physical_placement::PlacementReadOwner>,
    ) -> Result<HostedThreadRuntime, MainRuntimeRefusal> {
        self.preflight_main(
            pi, process, tid, tcb, badge, mechanism, teb_alias, prepared_placement,
        )?;
        let runtime = self.try_store(
            pi, process, tid, tcb, badge, HostedThreadRole::Main, None,
        ).map_err(MainRuntimeRefusal::from)?;
        let entry = self
            .entries
            .iter_mut()
            .filter_map(RuntimeSlot::ordinary_mut)
            .find(|entry| entry.is_live() && entry.tid == tid)
            .expect("stored exact main runtime remains addressable until ownership transfer");
        entry.runtime.mechanism = mechanism;
        entry.runtime.teb_alias = teb_alias;
        assert!(entry.physical_placement.is_none(), "new main runtime has no prior placement owner");
        entry.physical_placement = prepared_placement.take();
        Ok(HostedThreadRuntime {
            mechanism,
            teb_alias,
            ..runtime
        })
    }

    pub(crate) fn prepare_spawn(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        badge: u64,
        role: HostedThreadRole,
        reservations: nt_user_host::thread_binding::ThreadRuntimeReservations,
    ) -> Result<PreparedHostedThreadRuntime, u32> {
        use nt_user_host::thread_binding::{
            admit_thread_binding, ThreadBinding, ThreadBindingAdmission,
        };
        let key = ThreadBinding {
            pi,
            process,
            tid,
            badge,
            role,
            tcb: 1,
            reservations: Some(reservations),
        };
        let admission = admit_thread_binding(
            key,
            self.entries
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| slot.owner().map(|entry| (index, entry.binding()))),
        )
        .map_err(|_| nt_process::STATUS_INVALID_PARAMETER)?;
        let ThreadBindingAdmission::Replay { index } = admission else {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        };
        let entry = self.entries[index]
            .ordinary_mut()
            .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        if !entry.construction_is_empty()
            || entry.mechanism.is_live()
            || entry.resources.is_live()
            || entry.teb_alias != 0
        {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        let ticket = entry
            .runtime
            .publication
            .prepare(key)
            .map_err(|error| match error {
                nt_user_host::thread_publication::PublicationError::Exhausted => {
                    nt_process::STATUS_INSUFFICIENT_RESOURCES
                }
                _ => nt_process::STATUS_INVALID_PARAMETER,
            })?;
        Ok(PreparedHostedThreadRuntime { index, ticket })
    }

    pub(crate) fn cancel_spawn(&mut self, prepared: PreparedHostedThreadRuntime) {
        let entry = self.entries[prepared.index]
            .publishing_mut(&prepared.ticket)
            .expect("construction ticket retains its runtime slot");
        let key = entry.binding();
        assert!(
            entry.construction_is_empty(),
            "cancellation cannot discard construction slots"
        );
        entry
            .runtime
            .publication
            .finish(prepared.ticket, &key)
            .expect("cancel must retain its exclusive runtime reservation");
    }

    pub(crate) fn construction_binding(
        &self, pi: usize, tid: u64, pid: u64,
    ) -> Option<nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>> {
        let slot = self.entries.iter().find(|slot| {
            slot.owner().is_some_and(|owner| owner.tid == tid)
        })?;
        if slot.is_pending() { return None; }
        let owner = slot.owner()?;
        (owner.pi == pi && u64::from(owner.process.pid) == pid && owner.tcb == 1
            && owner.reservations.is_some() && owner.publication.is_busy()
            && owner.construction_is_empty() && !owner.resources.is_live())
            .then(|| owner.binding())
    }

    pub(crate) fn retain_failed_spawn(
        &mut self, prepared: PreparedHostedThreadRuntime, partial: RetainedHostedThreadConstruction,
    ) -> nt_user_host::thread_rollback::ThreadRollbackId {
        let slot = self.entries.get_mut(prepared.index)
            .expect("constructor retains its pre-reserved runtime row");
        match slot.retain_failed_construction(prepared.ticket, partial) {
            Ok(id) => id,
            Err((_error, _ticket, _partial)) => {
                panic!("constructor lost its exclusive runtime publication ticket");
            }
        }
    }

    /// Prepare immutable coverage after exact pending admission, then claim external aliases only
    /// after all ownership checks pass. No mutable runtime projection or registry transfer escapes.
    pub(crate) unsafe fn reconcile_failed_spawn(
        &self, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(), ThreadReconciliationError> {
        if !self.entries.iter().filter_map(RuntimeSlot::pending)
            .any(|pending| pending.id() == id && pending.construction_retirement().is_some())
        {
            return Err(ThreadReconciliationError::OwnerChanged);
        }
        self.reconcile_pending_memory(id)
    }

    /// Retain the exact published mechanism bundle before preparing any registered memory cleanup.
    /// This only transfers ownership metadata; it neither stops execution nor invokes a backend.
    /// Caller must have completed retained GUI obligations and validated PM/process/reservation
    /// identity before this handoff closes lifecycle dispatch admission. No component reentry.
    pub(crate) unsafe fn reconcile_registered_runtime(
        &mut self, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(), ThreadReconciliationError> {
        let slot = self.entries.iter_mut()
            .find(|slot| slot.pending().is_some_and(|pending| pending.id() == id))
            .ok_or(ThreadReconciliationError::OwnerChanged)?;
        let pending = slot.pending().ok_or(ThreadReconciliationError::OwnerChanged)?;
        let owner = pending.runtime();
        if pending.construction_retirement().is_some()
            || !owner.registered_memory.as_ref().is_some_and(|registered| registered.matches(&owner.resources))
        {
            return Err(ThreadReconciliationError::OwnerChanged);
        }
        slot.handoff_registered_mechanisms(id)
            .map_err(|_| ThreadReconciliationError::OwnerChanged)?;
        self.reconcile_pending_memory(id)
    }

    /// Advance only the already-handed-off registered mechanisms. The same pending row retains
    /// memory, external cleanup journals, charges and reservations even after this returns Ok.
    /// This is deliberately not an ordinary teardown entry point or a registered-memory drain.
    ///
    /// # Safety
    /// Caller retains the exact PM/process/reservation identities and has finished lifecycle EXIT
    /// prerequisites before registered handoff. No component IPC may reenter the table while this
    /// exclusive borrow is held. Completion authorizes neither payload extraction nor charge release.
    pub(crate) unsafe fn advance_registered_mechanisms(
        &mut self, index: usize, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(), u32> {
        let _durable = allocator::enter_durable();
        let pending = self.entries.get(index).and_then(RuntimeSlot::pending)
            .filter(|pending| pending.id() == id)
            .ok_or(nt_address_space::STATUS_INVALID_PARAMETER)?;
        let retirement = pending.registered_mechanism_retirement()
            .ok_or(nt_address_space::STATUS_INVALID_PARAMETER)?;
        if retirement.is_complete() {
            return Ok(());
        }
        let owner = pending.runtime();
        // Do not manufacture initial reconciliation or handoff here. All three external journals
        // and the immutable registry snapshot must already belong to this exact pending attempt.
        if owner.registry_preparation.retained_snapshot(id).is_err()
            || owner.alias_preparation.get().is_none()
            || owner.prefetch_preparation.get().is_none()
            || owner.provider_preparation.get().is_none()
            || owner.memory_retirement.get().is_some()
        {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        }
        // Retry validation consults only still-owned mechanism slots, not original numbers that
        // an earlier successful recycle may already have assigned to an unrelated owner.
        self.reconcile_pending_memory(id).map_err(|error| error.status())?;
        let slot = self.entries.get_mut(index).ok_or(nt_address_space::STATUS_INVALID_PARAMETER)?;
        crate::thread_mechanism_retirement::advance(
            slot, id, crate::thread_mechanism_retirement::Provenance::Registered,
        )
    }

    unsafe fn reconcile_pending_memory(
        &self, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(), ThreadReconciliationError> {
        let _durable = allocator::enter_durable();
        if !temporary_frame_alias::backing_release_available()
            || !service_sec_image::section_scratch_is_quiescent()
        {
            return Err(ThreadReconciliationError::Aliases(nt_address_space::STATUS_INSUFFICIENT_RESOURCES));
        }
        let pending = self.entries.iter().filter_map(RuntimeSlot::pending)
            .find(|pending| pending.id() == id)
            .ok_or(ThreadReconciliationError::OwnerChanged)?;
        let owner = pending.runtime();
        let construction_retirement = pending.construction_retirement();
        let retirement = construction_retirement.or_else(|| pending.registered_mechanism_retirement())
            .ok_or(ThreadReconciliationError::OwnerChanged)?;
        let mechanisms = retirement.inventory();
        let registry = &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY);
        let snapshot = if construction_retirement.is_some() {
            owner.registry_preparation.reconcile(
                id, &owner.resources, &owner.memory_coverage, retirement, registry,
            )
        } else {
            let registered = owner.registered_memory.as_ref()
                .filter(|registered| registered.matches(&owner.resources))
                .ok_or(ThreadReconciliationError::OwnerChanged)?;
            let mut pages = [0u64; TP_WORKER_STACK_FRAME_COUNT + nt_user_host::thread_construction::TEB_PAGES];
            let mut len = 0;
            for page in registered.pages() {
                *pages.get_mut(len).ok_or(ThreadReconciliationError::OwnershipConflict)? = page;
                len += 1;
            }
            owner.registry_preparation.reconcile_registered(id, &owner.resources, &pages[..len], registry)
        }.map_err(ThreadReconciliationError::Registry)?;
        for cap in mechanisms.entries().filter_map(|(_, state)| state.slot()) {
            if (construction_retirement.is_some() && owner.memory_coverage.empty_slot() == Some(cap))
                || snapshot.rollback_resources().iter().any(|resource| resource.cap == cap)
                || registry.records().any(|record|
                    [record.frame, record.alias_cap, record.source_cap].contains(&cap))
            {
                return Err(ThreadReconciliationError::OwnershipConflict);
            }
        }
        let aliases = match owner.alias_preparation.get() {
            Some(aliases) => aliases,
            None => {
                let layout = owner.resources.layout().ok_or(ThreadReconciliationError::OwnerChanged)?;
                let aliases = win32k_glue::ThreadAliasCleanup::prepare(id, layout)
                    .map_err(ThreadReconciliationError::Aliases)?;
                assert!(owner.alias_preparation.set(aliases).is_ok());
                owner.alias_preparation.get().expect("retained alias preparation")
            }
        };
        let prefetch = match owner.prefetch_preparation.get() {
            Some(prefetch) => prefetch,
            None => {
                let layout = owner.resources.layout().ok_or(ThreadReconciliationError::OwnerChanged)?;
                let prefetch = client_prefetch::ThreadPrefetchCleanup::prepare(id, layout)
                    .map_err(ThreadReconciliationError::Aliases)?;
                assert!(owner.prefetch_preparation.set(prefetch).is_ok());
                owner.prefetch_preparation.get().expect("retained prefetch preparation")
            }
        };
        let provider = match owner.provider_preparation.get() {
            Some(provider) => provider,
            None => {
                let layout = owner.resources.layout().ok_or(ThreadReconciliationError::OwnerChanged)?;
                let provider = win32k_glue::ThreadProviderAliasCleanup::prepare(id, layout)
                    .map_err(ThreadReconciliationError::Aliases)?;
                assert!(owner.provider_preparation.set(provider).is_ok());
                owner.provider_preparation.get().expect("retained provider alias preparation")
            }
        };
        aliases.revalidate(id).map_err(ThreadReconciliationError::Aliases)?;
        prefetch.revalidate(id).map_err(ThreadReconciliationError::Aliases)?;
        provider.revalidate(id).map_err(ThreadReconciliationError::Aliases)?;
        for cap in snapshot.rollback_resources().iter().map(|resource| resource.cap)
            .chain(mechanisms.entries().filter_map(|(_, state)| state.slot()))
            .chain(retirement.pending_memory_slot())
        {
            if client_prefetch::owns_cap(cap) || win32k_glue::attachment_owns_cap(cap)
                || win32k_glue::provider_alias_owns_root_cap(cap)
                || temporary_frame_alias::owns_root_cap(cap)
                || frame_acquisition::owns_root_cap(cap)
                || crate::ps_object_backing::owns_root_cap(cap)
            {
                return Err(ThreadReconciliationError::OwnershipConflict);
            }
        }
        if aliases.capabilities().any(|cap| client_prefetch::owns_cap(cap))
            || prefetch.capabilities().any(|cap| win32k_glue::attachment_owns_cap(cap))
            || aliases.capabilities().chain(prefetch.capabilities()).any(|cap|
                win32k_glue::provider_alias_owns_root_cap(cap) || temporary_frame_alias::owns_root_cap(cap)
                    || frame_acquisition::owns_root_cap(cap))
            || provider.root_capabilities().any(|cap|
                client_prefetch::owns_cap(cap) || win32k_glue::attachment_owns_cap(cap)
                    || temporary_frame_alias::owns_root_cap(cap))
            || provider.root_capabilities().any(frame_acquisition::owns_root_cap)
            || aliases.capabilities()
                .chain(prefetch.capabilities())
                .chain(provider.root_capabilities())
                .any(crate::ps_object_backing::owns_root_cap)
        {
            return Err(ThreadReconciliationError::OwnershipConflict);
        }
        for cap in aliases.capabilities().chain(prefetch.capabilities()).chain(provider.root_capabilities()) {
            if registry.records().any(|record|
                    [record.frame, record.alias_cap, record.source_cap].contains(&cap))
            {
                return Err(ThreadReconciliationError::OwnershipConflict);
            }
        }
        // All journals and every cross-owner check precede the first pin. No backend call,
        // allocation or reentry occurs between these disjoint, prevalidated claim commits.
        aliases.claim(id).map_err(ThreadReconciliationError::Aliases)?;
        prefetch.claim(id).map_err(ThreadReconciliationError::Aliases)?;
        provider.claim(id).map_err(ThreadReconciliationError::Aliases)
    }

    /// Validate the original reservation and completed owner before PM activation or first run.
    pub(crate) fn validate_spawn(
        &mut self, prepared: &PreparedHostedThreadRuntime, spawn: &HostedThreadSpawn,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(prepared.index)
            .and_then(|slot| slot.publishing_mut(&prepared.ticket)) else { return false; };
        let key = entry.binding();
        let identity = nt_user_host::thread_physical_placement::PlacementIdentity {
            process: key.process, tid: key.tid, tcb: spawn.tcb(),
            sched_context: spawn.mechanism().sched_context,
        };
        let placement_valid = spawn.placement().is_some_and(|placement| {
            placement.may_retire() && placement.current_core(identity) == Ok(spawn.physical_core())
        });
        entry.construction_is_empty() && !entry.resources.is_live() && !entry.mechanism.is_live()
            && entry.tcb == 1 && entry.teb_alias == 0 && key == spawn.binding()
            && key == *prepared.ticket.owner() && spawn.resources().client_pi == key.pi
            && spawn.tcb() > 1 && spawn.mechanism().sched_context > 1
            && placement_valid && spawn.mechanism().is_live()
            && spawn.resources().is_live()
            && spawn.registered_memory().is_ok()
    }

    pub(crate) fn commit_spawn(
        &mut self,
        prepared: PreparedHostedThreadRuntime,
        spawn: &mut HostedThreadSpawn,
    ) {
        assert!(self.validate_spawn(&prepared, spawn), "prevalidated constructor publication remains current");
        let entry = self.entries[prepared.index]
            .publishing_mut(&prepared.ticket)
            .expect("construction ticket retains its runtime slot");
        let key = entry.binding();
        assert!(
            entry.construction_is_empty(),
            "publication cannot overwrite construction slots"
        );
        assert!(spawn.tcb() > 1 && spawn.mechanism().is_live() && spawn.resources().is_live());
        assert_eq!(spawn.resources().client_pi, key.pi);
        let registered = spawn.registered_memory().expect("validated complete constructor registration");
        entry
            .runtime
            .publication
            .finish(prepared.ticket, &key)
            .expect("construction must retain its exclusive runtime reservation");
        entry.runtime.tcb = spawn.tcb();
        entry.runtime.mechanism = spawn.mechanism();
        entry.runtime.teb_alias = spawn.teb_alias();
        entry.runtime.resources = spawn.resources();
        entry.registered_memory = Some(registered);
        entry.physical_placement = spawn.take_placement();
    }

    pub(crate) fn reserve(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        badge: u64,
        role: HostedThreadRole,
        reservations: nt_user_host::thread_binding::ThreadRuntimeReservations,
    ) -> Option<HostedThreadRuntime> {
        self.store(pi, process, tid, 1, badge, role, Some(reservations))
    }

    pub(crate) fn store(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        role: HostedThreadRole,
        reservations: Option<nt_user_host::thread_binding::ThreadRuntimeReservations>,
    ) -> Option<HostedThreadRuntime> {
        self.try_store(pi, process, tid, tcb, badge, role, reservations).ok()
    }

    fn admit_binding(
        &self,
        binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    ) -> Result<nt_user_host::thread_binding::ThreadBindingAdmission,
        nt_user_host::thread_binding::ThreadBindingError>
    {
        nt_user_host::thread_binding::admit_thread_binding(
            binding,
            self.entries.iter().enumerate()
                .filter_map(|(index, slot)| slot.owner().map(|entry| (index, entry.binding()))),
        )
    }

    fn try_store(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        role: HostedThreadRole,
        reservations: Option<nt_user_host::thread_binding::ThreadRuntimeReservations>,
    ) -> Result<HostedThreadRuntime, RuntimeStoreError> {
        use nt_user_host::thread_binding::{
            ThreadBinding, ThreadBindingAdmission,
        };
        let admission = self.admit_binding(
            ThreadBinding {
                pi,
                process,
                tid,
                tcb,
                badge,
                role,
                reservations,
            },
        )
        .map_err(RuntimeStoreError::Binding)?;
        match admission {
            ThreadBindingAdmission::Replay { index } => {
                return self.entries[index]
                    .ordinary_mut()
                    .filter(|entry| entry.construction_is_empty())
                    .map(|entry| entry.runtime)
                    .ok_or(RuntimeStoreError::Conflict);
            }
            ThreadBindingAdmission::Promote { index } => {
                let existing = self.entries[index].ordinary_mut()
                    .ok_or(RuntimeStoreError::Conflict)?;
                if !existing.construction_is_empty()
                    || existing.mechanism.is_live()
                    || existing.resources.is_live()
                    || existing.teb_alias != 0
                {
                    return Err(RuntimeStoreError::Conflict);
                }
                existing.runtime.tcb = tcb;
                return Ok(existing.runtime);
            }
            ThreadBindingAdmission::Insert => {}
        }
        let runtime = HostedThreadRuntime {
            pi,
            process,
            tid,
            tcb,
            badge,
            role,
            mechanism: HostedThreadMechanismCaps::empty(),
            teb_alias: 0,
            resources: HostedThreadResources::empty(),
            user_stack_allocation_base: 0,
            user_stack_base: 0,
            lpc_server_port: 0,
            lpc_client_process: 0,
            publication: nt_user_host::thread_publication::ThreadPublicationSlot::empty(),
            reservations,
        };
        if let Some(empty) = self.entries.iter_mut().find(|entry| entry.is_empty()) {
            empty
                .insert(HostedThreadRuntimeOwner::new(runtime))
                .expect("admitted runtime fills a vacant row");
            return Ok(runtime);
        }
        if self.entries.len() == self.entries.capacity() && self.entries.try_reserve(1).is_err() {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            self.store_failures = self.store_failures.saturating_add(1);
            return Err(RuntimeStoreError::InsufficientResources);
        }
        let mut slot = RuntimeSlot::empty();
        slot.insert(HostedThreadRuntimeOwner::new(runtime))
            .expect("admitted runtime fills a new row");
        self.entries.push(slot);
        Ok(runtime)
    }

    pub(crate) fn stats(&self) -> (usize, usize, usize, u64, u64) {
        (
            self.entries
                .iter()
                .filter(|entry| !entry.is_empty())
                .count(),
            self.entries.len(),
            self.entries.capacity(),
            self.allocation_failures,
            self.store_failures,
        )
    }

    fn find_slot(
        &self,
        hints: &nt_user_host::slot_hint::SlotHints,
        key: u64,
        matches: impl Fn(&RuntimeSlot) -> bool,
    ) -> Option<&RuntimeSlot> {
        hints.find(key, self.entries.len(), |index| matches(&self.entries[index]))
            .map(|index| &self.entries[index])
    }

    pub(crate) fn get_by_tid(&self, tid: u64) -> Option<HostedThreadRuntime> {
        (tid != 0).then_some(())?;
        self.find_slot(&self.by_tid, tid, |slot| slot.owner().is_some_and(|entry| entry.is_live() && entry.tid == tid))
            .and_then(RuntimeSlot::owner)
            .map(|entry| entry.runtime)
    }

    pub(crate) fn unbuilt_reservation_by_tid(&self, tid: u64) -> Option<HostedThreadRuntime> {
        self.entries
            .iter()
            .filter_map(RuntimeSlot::releasable)
            .filter(|entry| entry.construction_is_empty())
            .map(|entry| entry.runtime)
            .find(|entry| {
                entry.is_live()
                    && entry.tid == tid
                    && entry.publication.can_release_unbuilt(
                        entry.tcb,
                        entry.mechanism.is_live() || entry.resources.is_live() || entry.teb_alias != 0,
                    )
            })
    }

    pub(crate) fn executable_by_tid(&self, tid: u64) -> Option<HostedThreadRuntime> {
        self.find_slot(&self.by_tid, tid, |slot| slot.executable().is_some_and(|entry| entry.tid == tid))
            .and_then(RuntimeSlot::executable)
            .map(|entry| entry.runtime)
    }

    /// The copied ingress runtime is only a lookup key. The published owner retains core authority.
    pub(crate) fn known_physical_core(
        &self,
        binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
        sched_context: u64,
    ) -> Result<u8, nt_user_host::thread_physical_placement::PlacementError> {
        use nt_user_host::thread_physical_placement::{PlacementError, PlacementIdentity};
        let slot = self.entries.iter()
            .find(|slot| slot.owner().is_some_and(|owner| owner.binding() == binding))
            .ok_or(PlacementError::WrongIdentity)?;
        let owner = slot.executable().ok_or(PlacementError::Busy)?;
        if owner.binding() != binding || owner.mechanism.sched_context != sched_context {
            return Err(PlacementError::WrongIdentity);
        }
        let identity = PlacementIdentity {
            process: binding.process,
            tid: binding.tid,
            tcb: binding.tcb,
            sched_context,
        };
        owner.physical_placement.as_ref()
            .ok_or(PlacementError::InvalidIdentity)?
            .current_core(identity)
    }

    /// Borrow only the exact published placement owner. Root holds this table exclusively
    /// while one passive executor runs, and the owner keeps its state in a stable allocation.
    #[cfg(feature = "executor-processor-number-route")]
    fn processor_placement_mut(
        &mut self,
        caller: HostedThreadRuntime,
    ) -> Result<&mut nt_user_host::thread_physical_placement::PlacementReadOwner,
        nt_user_host::processor_route::ProcessorRouteError> {
        use nt_user_host::processor_route::ProcessorRouteError;
        let slot = self.entries.iter_mut()
            .find(|slot| slot.owner().is_some_and(|owner| owner.binding() == caller.binding()))
            .ok_or(ProcessorRouteError::WrongIdentity)?;
        if slot.executable().is_none_or(|owner| {
            owner.runtime.binding() != caller.binding()
                || owner.runtime.mechanism.sched_context
                    != caller.mechanism.sched_context
        }) {
            return Err(ProcessorRouteError::WrongIdentity);
        }
        slot.ordinary_mut()
            .and_then(|owner| owner.physical_placement.as_mut())
            .ok_or(ProcessorRouteError::WrongIdentity)
    }

    #[cfg(feature = "executor-processor-number-route")]
    fn processor_placement_loan_mut(
        &mut self,
        caller: HostedThreadRuntime,
        route: &nt_user_host::processor_route::ProcessorReadRoute,
    ) -> Result<&mut nt_user_host::thread_physical_placement::PlacementReadOwner,
        nt_user_host::processor_route::ProcessorRouteError> {
        use nt_user_host::processor_route::ProcessorRouteError;
        let placement = nt_user_host::thread_physical_placement::PlacementIdentity {
            process: caller.process,
            tid: caller.tid,
            tcb: caller.tcb,
            sched_context: caller.mechanism.sched_context,
        };
        self.entries.iter_mut()
            .find_map(|slot| slot.retained_processor_loan_mut(
                caller.binding(), placement, route.job(), route))
            .ok_or(ProcessorRouteError::WrongIdentity)
    }

    pub(crate) fn retained_processor_owner(
        &self,
        caller: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
        placement: nt_user_host::thread_physical_placement::PlacementIdentity,
        job: nt_component_suspension::LiveJobId,
        route: &nt_user_host::processor_route::ProcessorReadRoute,
    ) -> Option<HostedThreadRuntime> {
        self.entries.iter().find_map(|slot| slot.retained_processor_owner(
            caller, placement, job, route).map(|owner| owner.runtime))
    }

    /// Root's revalidated native ingress lends the exact hosted placement to one table job.
    #[cfg(feature = "executor-processor-number-route")]
    pub(crate) unsafe fn acquire_processor_route(
        &mut self,
        caller: HostedThreadRuntime,
        job: nt_component_suspension::LiveJobId,
    ) -> Result<nt_user_host::processor_route::ProcessorReadRoute,
        nt_user_host::processor_route::ProcessorRouteError> {
        use nt_user_host::thread_physical_placement::PlacementIdentity;
        let placement = PlacementIdentity {
            process: caller.process,
            tid: caller.tid,
            tcb: caller.tcb,
            sched_context: caller.mechanism.sched_context,
        };
        let owner = self.processor_placement_mut(caller)?;
        // SAFETY: root retains the published row and exact TCB/SC while this run token is lent.
        unsafe { nt_user_host::processor_route::ProcessorReadRoute::acquire(
            owner, caller.binding(), caller.binding(), placement, placement, job,
        ) }
    }

    #[cfg(feature = "executor-processor-number-route")]
    pub(crate) fn settle_processor_route(
        &mut self,
        caller: HostedThreadRuntime,
        route: nt_user_host::processor_route::ProcessorReadRoute,
        settlement: nt_component_suspension::LiveJobSettlement,
    ) -> Result<(), (nt_user_host::processor_route::ProcessorRouteError,
        nt_user_host::processor_route::ProcessorReadRoute,
        nt_component_suspension::LiveJobSettlement)> {
        let owner = match self.processor_placement_loan_mut(caller, &route) {
            Ok(owner) => owner,
            Err(error) => return Err((error, route, settlement)),
        };
        route.settle_checked_normal(owner, settlement)
    }

    #[cfg(feature = "executor-processor-number-route")]
    pub(crate) fn cancel_processor_route(
        &mut self,
        caller: HostedThreadRuntime,
        route: nt_user_host::processor_route::ProcessorReadRoute,
        no_effect: nt_component_suspension::LiveJobNoEffect,
    ) -> Result<nt_component_suspension::LiveJobNoEffect,
        (nt_user_host::processor_route::ProcessorRouteError,
        nt_user_host::processor_route::ProcessorReadRoute,
        nt_component_suspension::LiveJobNoEffect)> {
        let owner = match self.processor_placement_loan_mut(caller, &route) {
            Ok(owner) => owner,
            Err(error) => return Err((error, route, no_effect)),
        };
        route.cancel_before_native(owner, no_effect)
    }

    /// Guard the first physical stop and its later delete against an exact live read loan.
    pub(crate) fn placement_may_retire(&self, tid: u64, tcb: u64) -> bool {
        use nt_user_host::thread_physical_placement::PlacementIdentity;
        let Some(owner) = self.entries.iter().filter_map(RuntimeSlot::owner)
            .find(|owner| owner.tid == tid && owner.tcb == tcb) else { return false; };
        if !owner.mechanism.is_live() {
            return owner.physical_placement.is_none();
        }
        let identity = PlacementIdentity {
            process: owner.process,
            tid,
            tcb,
            sched_context: owner.mechanism.sched_context,
        };
        owner.physical_placement.as_ref().is_some_and(|placement| {
            placement.may_retire() && placement.current_core(identity).is_ok()
        })
    }

    pub(crate) fn reserve_priority_effects(
        &self,
        effects: &[nt_user_host::thread_priority_transition::PriorityEffect<HostedThreadRole>],
    ) -> Result<(), u32> {
        for effect in effects {
            let binding = effect.binding();
            let owner = self.entries.iter().filter_map(RuntimeSlot::executable)
                .find(|entry| entry.runtime.tid == binding.tid)
                .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
            if owner.binding() != binding || owner.priority_transition_pending.get() {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
        }
        for effect in effects {
            let binding = effect.binding();
            let owner = self.entries.iter().filter_map(RuntimeSlot::owner)
                .find(|entry| entry.runtime.tid == binding.tid)
                .expect("preflighted priority runtime is held by the serialized table");
            owner.priority_transition_pending.set(true);
        }
        Ok(())
    }

    pub(crate) fn release_priority_effects(
        &self,
        effects: &[nt_user_host::thread_priority_transition::PriorityEffect<HostedThreadRole>],
    ) -> Result<(), u32> {
        for effect in effects {
            let binding = effect.binding();
            let owner = self.entries.iter().filter_map(RuntimeSlot::owner)
                .find(|entry| entry.runtime.tid == binding.tid)
                .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
            if owner.binding() != binding || !owner.priority_transition_pending.get() {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
        }
        for effect in effects {
            let binding = effect.binding();
            let owner = self.entries.iter().filter_map(RuntimeSlot::owner)
                .find(|entry| entry.runtime.tid == binding.tid)
                .expect("preflighted priority owner remains in the serialized table");
            owner.priority_transition_pending.set(false);
        }
        Ok(())
    }

    pub(crate) fn executable_by_badge(&self, badge: u64) -> Option<HostedThreadRuntime> {
        self.find_slot(&self.by_badge, badge, |slot| slot.executable().is_some_and(|entry| entry.badge == badge))
            .and_then(RuntimeSlot::executable)
            .map(|entry| entry.runtime)
    }

    pub(crate) fn executable_by_role(
        &self,
        pi: usize,
        role: HostedThreadRole,
    ) -> Option<HostedThreadRuntime> {
        self.entries
            .iter()
            .filter_map(RuntimeSlot::executable)
            .map(|entry| entry.runtime)
            .find(|entry| entry.pi == pi && entry.role == role)
    }

    pub(crate) fn executable_by_index(&self, index: usize) -> Option<HostedThreadRuntime> {
        self.entries.get(index)?.executable().map(|entry| entry.runtime)
    }

    pub(crate) fn pending_for_tid(&self, tid: u64) -> bool {
        self.entries
            .iter()
            .any(|slot| slot.is_pending() && slot.owner().is_some_and(|entry| entry.tid == tid))
    }

    pub(crate) fn pending_for_badge(&self, badge: u64) -> bool {
        self.entries
            .iter()
            .any(|slot| slot.is_pending() && slot.owner().is_some_and(|entry| entry.badge == badge))
    }

    pub(crate) fn record_count(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn set_user_stack(
        &mut self,
        tid: u64,
        allocation_base: u64,
        stack_base: u64,
    ) -> Option<HostedThreadRuntime> {
        if tid == 0 || allocation_base == 0 || stack_base <= allocation_base {
            return None;
        }
        let entry = self
            .entries
            .iter_mut()
            .filter_map(RuntimeSlot::ordinary_mut)
            .find(|entry| entry.is_live() && entry.tid == tid)?;
        entry.runtime.user_stack_allocation_base = allocation_base;
        entry.runtime.user_stack_base = stack_base;
        Some(entry.runtime)
    }

    pub(crate) fn tcb_by_tid(&self, tid: u64) -> Option<u64> {
        self.executable_by_tid(tid)
            .map(|entry| entry.tcb)
            .filter(|&tcb| tcb > 1)
    }

    pub(crate) fn tcb_for_main_pi(&self, pi: usize) -> Option<u64> {
        self.executable_by_role(pi, HostedThreadRole::Main)
            .map(|entry| entry.tcb)
            .filter(|&tcb| tcb > 1)
    }

    pub(crate) fn has_process(&self, pi: usize) -> bool {
        self.entries
            .iter()
            .filter_map(RuntimeSlot::owner)
            .any(|entry| entry.pi == pi)
    }

    pub(crate) fn holds_pool_slot(&self, pi: usize, slot: usize) -> bool {
        self.entries
            .iter()
            .filter_map(RuntimeSlot::owner)
            .any(|entry| entry.binding().holds_pool_slot(pi, slot))
    }

    pub(crate) fn holds_window_slot(&self, pi: usize, slot: usize) -> bool {
        self.entries
            .iter()
            .filter_map(RuntimeSlot::owner)
            .any(|entry| entry.binding().holds_window_slot(pi, slot))
    }

    pub(crate) fn get_by_role(
        &self,
        pi: usize,
        role: HostedThreadRole,
    ) -> Option<HostedThreadRuntime> {
        self.entries
            .iter()
            .filter_map(RuntimeSlot::owner)
            .map(|entry| entry.runtime)
            .find(|entry| entry.is_live() && entry.pi == pi && entry.role == role)
    }

    pub(crate) fn get_by_badge(&self, badge: u64) -> Option<&HostedThreadRuntime> {
        self.find_slot(&self.by_badge, badge, |slot| slot.owner().is_some_and(|entry| entry.is_live() && entry.badge == badge))
            .and_then(RuntimeSlot::owner)
            .map(|entry| &entry.runtime)
    }

    pub(crate) fn set_lpc_server_context(&mut self, badge: u64, port: u64, process: u32) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .filter_map(RuntimeSlot::ordinary_mut)
            .find(|entry| entry.is_live() && entry.badge == badge)
        else {
            return false;
        };
        entry.runtime.lpc_server_port = port;
        entry.runtime.lpc_client_process = process;
        true
    }

    pub(crate) fn tcb_for_role(&self, pi: usize, role: HostedThreadRole) -> Option<u64> {
        self.executable_by_role(pi, role)
            .map(|entry| entry.tcb)
            .filter(|&tcb| tcb > 1)
    }

    /// Whether deleting `tcb` lets `release_tid` take the row of `tid` right away.
    pub(crate) fn may_release_without_tcb(&self, tid: u64, tcb: u64) -> bool {
        self.entries.iter().filter_map(RuntimeSlot::owner)
            .find(|entry| tid != 0 && entry.tid == tid)
            .is_some_and(|entry| entry.tcb == tcb
                && !entry.suspension.is_pending()
                && entry.retains_only_suspension())
    }

    pub(crate) fn release_tid(&mut self, tid: u64) -> Option<HostedThreadRuntime> {
        (tid != 0).then_some(())?;
        let slot = self.entries
            .iter_mut()
            .find(|slot| slot.owner().is_some_and(|entry| entry.tid == tid))?;
        if !slot.owner()?.construction_is_empty() {
            return None;
        }
        slot.release_published()
            .map(HostedThreadRuntimeOwner::into_legacy_runtime)
    }
}

static mut HOSTED_THREAD_RUNTIME_WORK: HostedThreadRuntimeTable = HostedThreadRuntimeTable::new();

/// Reserve the bootstrap row before SEC_IMAGE constructs its first native TCB and SC. The
/// handler's later reset retains this capacity, so runtime insertion cannot allocate there.
pub(crate) fn reserve_primary_main_runtime() -> bool {
    let table = core::ptr::addr_of_mut!(HOSTED_THREAD_RUNTIME_WORK);
    unsafe { (&mut *table).entries.try_reserve(HOSTED_THREAD_RUNTIME_INITIAL_RESERVE).is_ok() }
}

/// Read-only shortcut geometry from an executable runtime's actual fixed-stack inventory.
/// Missing, pending, unmirrored and caller-stack runtimes expose no fixed mirror range. As with
/// the memory exclusion queries, no allocation, IPC or callbacks may occur during this borrow.
pub(crate) fn hosted_thread_fixed_stack_geometry(pi: usize, badge: u64) -> (u64, u64) {
    let table = unsafe { &*core::ptr::addr_of!(HOSTED_THREAD_RUNTIME_WORK) };
    let Some(runtime) = table.executable_by_badge(badge)
        .filter(|runtime| runtime.pi == pi && runtime.resources.client_pi == pi)
    else {
        return (0, 0);
    };
    let resources = &runtime.resources;
    let Some(layout) = resources.layout() else {
        return (0, 0);
    };
    let frames = resources.stack_frames();
    if frames == 0 || resources.has_unlocated_capabilities()
        || (0..frames as usize).any(|index| {
            resources.stack_owner[index] <= 1 || resources.stack_target[index] <= 1
                || resources.stack_mirror[index] <= 1
        })
    {
        return (0, 0);
    }
    (layout.stack().base, frames)
}

/// Deny-only stack hint for nested ingress. The root stack pager revalidates this exact row.
pub(crate) fn hosted_thread_user_stack_for_binding(
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
) -> Option<(u64, u64)> {
    let table = unsafe { &*core::ptr::addr_of!(HOSTED_THREAD_RUNTIME_WORK) };
    let runtime = table.executable_by_badge(binding.badge)?;
    if runtime.binding() != binding
        || runtime.user_stack_allocation_base == 0
        || runtime.user_stack_base <= runtime.user_stack_allocation_base
    {
        return None;
    }
    Some((runtime.user_stack_allocation_base, runtime.user_stack_base))
}

/// Deny-only query for ordinary memory paths, including copies already borrowing ExecNtHandler.
/// No allocation, IPC or callbacks may occur during this short table borrow. Cleanup backends
/// holding a mutable slot must use retained capabilities directly, never recurse through here.
pub(crate) fn hosted_thread_memory_access(pi: u64, base: u64, size: u64) -> Result<(), u32> {
    let _census = crate::copy_in_census::CheckScope::enter();
    hosted_thread_memory_retirement_access(pi, base, size)?;
    if !unsafe { (&*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY)).memory_available(pi, base, size) } {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    if !unsafe { (&*core::ptr::addr_of!(PROCESS_PAGEFILE)).memory_available(pi, base, size) } {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    Ok(())
}

/// Retained VM cleanup uses exact registry rows, but must still respect pending thread owners
/// and live scratch aliases. Ordinary reads, mappings and writes use the stricter entry above.
pub(crate) fn hosted_thread_memory_retirement_access(pi: u64, base: u64, size: u64) -> Result<(), u32> {
    use nt_user_host::thread_memory_access::{check_pending_thread_memory, PendingThreadMemory};
    if !crate::exec_handler::private_residency::memory_available(pi, base, size) {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    if !crate::native_image_residency::memory_available(pi, base, size) {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    if !crate::transition_page_restoration::memory_available(pi, base, size) {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    if !crate::temporary_frame_alias::memory_available(pi, base, size) {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    let pi = usize::try_from(pi).map_err(|_| nt_address_space::STATUS_ACCESS_VIOLATION)?;
    let table = unsafe { &*core::ptr::addr_of!(HOSTED_THREAD_RUNTIME_WORK) };
    check_pending_thread_memory(
        pi,
        base,
        size,
        table.entries.iter().filter_map(|slot| {
            let owner = slot.pending()?;
            let runtime = owner.runtime();
            Some(PendingThreadMemory {
                owner: owner.id(),
                memory: &runtime.resources,
                user_stack_allocation_base: runtime.user_stack_allocation_base,
                user_stack_base: runtime.user_stack_base,
            })
        }),
    )
    .map_err(|_| nt_address_space::STATUS_ACCESS_VIOLATION)
}

/// Live transport mappings have their own target/mirror journals. A residency row cannot revoke
/// their canonical backing; the thread owner must retire or transfer those journals first.
pub(crate) fn hosted_thread_retains_page_backing(pi: u64, page: u64) -> bool {
    let table = unsafe { &*core::ptr::addr_of!(HOSTED_THREAD_RUNTIME_WORK) };
    table.entries.iter().filter_map(RuntimeSlot::owner).any(|owner| {
        owner.pi as u64 == pi && owner.resources.retains_page_backing(page)
    })
}

/// Exclusive pointer to the serialized executive's hosted TID -> seL4 TCB table.
///
/// The table is deliberately not stored inline in `ExecNtHandler`; that handler is constructed on the
/// root task stack during the early SEC_IMAGE self-tests. The record store grows in the executive
/// heap and reuses released records.
pub(crate) struct HostedThreadRuntimes {
    pub(crate) table: *mut HostedThreadRuntimeTable,
}

impl HostedThreadRuntimes {
    pub(crate) fn retain_fresh_construction(
        &mut self,
        preparation: nt_process::FreshHostedThreadPreparation,
    ) {
        let lifetime = preparation.lifetime();
        let owner = unsafe { (&*self.table).entries.iter()
            .filter_map(RuntimeSlot::owner)
            .find(|owner| owner.tid == u64::from(lifetime.thread_id())
                && owner.process.pid == lifetime.process_id()) }
            .expect("uncertain construction retains its exact runtime owner");
        let mut held = owner.fresh_creation.borrow_mut();
        assert!(held.is_none(), "fresh construction ownership transfers once");
        *held = Some(preparation);
    }
    pub(crate) fn admit_ingress(
        &self,
        badge: u64,
        current_process: Option<nt_user_host::process_identity::ProcessIdentity>,
    ) -> Result<&HostedThreadRuntime, nt_user_host::thread_slot::ThreadIngressError> {
        use nt_user_host::thread_slot::ThreadIngressError;
        let table = unsafe { &*self.table };
        let slot = table
            .find_slot(&table.by_badge, badge, |slot|
                slot.owner().is_some_and(|runtime| runtime.badge == badge))
            .ok_or(ThreadIngressError::UnknownBadge)?;
        slot.admit_ingress(badge, current_process).map(|entry| &entry.runtime)
    }

    pub(crate) fn executable_by_tid(&self, tid: u64) -> Option<HostedThreadRuntime> {
        unsafe { (&*self.table).executable_by_tid(tid) }
    }

    pub(crate) fn known_physical_core(
        &self,
        binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
        sched_context: u64,
    ) -> Result<u8, nt_user_host::thread_physical_placement::PlacementError> {
        unsafe { (&*self.table).known_physical_core(binding, sched_context) }
    }

    #[cfg(feature = "executor-processor-number-route")]
    pub(crate) unsafe fn acquire_processor_route(
        &mut self,
        caller: HostedThreadRuntime,
        job: nt_component_suspension::LiveJobId,
    ) -> Result<nt_user_host::processor_route::ProcessorReadRoute,
        nt_user_host::processor_route::ProcessorRouteError> {
        unsafe { (&mut *self.table).acquire_processor_route(caller, job) }
    }

    pub(crate) fn retained_processor_owner(
        &self,
        caller: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
        placement: nt_user_host::thread_physical_placement::PlacementIdentity,
        job: nt_component_suspension::LiveJobId,
        route: &nt_user_host::processor_route::ProcessorReadRoute,
    ) -> Option<HostedThreadRuntime> {
        unsafe { (&*self.table).retained_processor_owner(caller, placement, job, route) }
    }

    #[cfg(feature = "executor-processor-number-route")]
    pub(crate) fn settle_processor_route(
        &mut self,
        caller: HostedThreadRuntime,
        route: nt_user_host::processor_route::ProcessorReadRoute,
        settlement: nt_component_suspension::LiveJobSettlement,
    ) -> Result<(), (nt_user_host::processor_route::ProcessorRouteError,
        nt_user_host::processor_route::ProcessorReadRoute,
        nt_component_suspension::LiveJobSettlement)> {
        unsafe { (&mut *self.table).settle_processor_route(caller, route, settlement) }
    }

    #[cfg(feature = "executor-processor-number-route")]
    pub(crate) fn cancel_processor_route(
        &mut self,
        caller: HostedThreadRuntime,
        route: nt_user_host::processor_route::ProcessorReadRoute,
        no_effect: nt_component_suspension::LiveJobNoEffect,
    ) -> Result<nt_component_suspension::LiveJobNoEffect,
        (nt_user_host::processor_route::ProcessorRouteError,
        nt_user_host::processor_route::ProcessorReadRoute,
        nt_component_suspension::LiveJobNoEffect)> {
        unsafe { (&mut *self.table).cancel_processor_route(caller, route, no_effect) }
    }

    pub(crate) fn placement_may_retire(&self, tid: u64, tcb: u64) -> bool {
        unsafe { (&*self.table).placement_may_retire(tid, tcb) }
    }

    pub(crate) fn reserve_priority_effects(
        &self,
        effects: &[nt_user_host::thread_priority_transition::PriorityEffect<HostedThreadRole>],
    ) -> Result<(), u32> {
        unsafe { (&*self.table).reserve_priority_effects(effects) }
    }

    pub(crate) fn release_priority_effects(
        &self,
        effects: &[nt_user_host::thread_priority_transition::PriorityEffect<HostedThreadRole>],
    ) -> Result<(), u32> {
        unsafe { (&*self.table).release_priority_effects(effects) }
    }

    pub(crate) fn executable_by_badge(&self, badge: u64) -> Option<HostedThreadRuntime> {
        unsafe { (&*self.table).executable_by_badge(badge) }
    }

    pub(crate) fn executable_by_role(
        &self,
        pi: usize,
        role: HostedThreadRole,
    ) -> Option<HostedThreadRuntime> {
        unsafe { (&*self.table).executable_by_role(pi, role) }
    }

    pub(crate) fn executable_by_index(&self, index: usize) -> Option<HostedThreadRuntime> {
        unsafe { (&*self.table).executable_by_index(index) }
    }

    pub(crate) fn pending_for_tid(&self, tid: u64) -> bool {
        unsafe { (&*self.table).pending_for_tid(tid) }
    }

    pub(crate) fn pending_for_badge(&self, badge: u64) -> bool {
        unsafe { (&*self.table).pending_for_badge(badge) }
    }

    pub(crate) fn reset() -> Self {
        let table = core::ptr::addr_of_mut!(HOSTED_THREAD_RUNTIME_WORK);
        // SAFETY: service_sec_image is serialized. A previous handler has been
        // dropped before a new one is constructed, so no other table reference exists.
        unsafe { (&mut *table).reset(HOSTED_THREAD_RUNTIME_INITIAL_RESERVE) };
        Self { table }
    }

    pub(crate) fn register(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        role: HostedThreadRole,
    ) -> Option<HostedThreadRuntime> {
        // SAFETY: this wrapper is the sole owner while its handler is live.
        unsafe { (&mut *self.table).register(pi, process, tid, tcb, badge, role) }
    }

    pub(crate) fn preflight_main(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        mechanism: HostedThreadMechanismCaps,
        teb_alias: u64,
        prepared_placement: &Option<nt_user_host::thread_physical_placement::PlacementReadOwner>,
    ) -> Result<(), MainRuntimeRefusal> {
        unsafe { (&mut *self.table).preflight_main(
            pi, process, tid, tcb, badge, mechanism, teb_alias, prepared_placement,
        ) }
    }

    pub(crate) fn register_main(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        tcb: u64,
        badge: u64,
        mechanism: HostedThreadMechanismCaps,
        teb_alias: u64,
        prepared_placement: &mut Option<nt_user_host::thread_physical_placement::PlacementReadOwner>,
    ) -> Result<HostedThreadRuntime, MainRuntimeRefusal> {
        unsafe { (&mut *self.table).register_main(pi, process, tid, tcb, badge, mechanism, teb_alias, prepared_placement) }
    }

    pub(crate) fn prepare_spawn(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        badge: u64,
        role: HostedThreadRole,
        reservations: nt_user_host::thread_binding::ThreadRuntimeReservations,
    ) -> Result<PreparedHostedThreadRuntime, u32> {
        unsafe { (&mut *self.table).prepare_spawn(pi, process, tid, badge, role, reservations) }
    }

    pub(crate) fn cancel_spawn(&mut self, prepared: PreparedHostedThreadRuntime) {
        unsafe { (&mut *self.table).cancel_spawn(prepared) }
    }

    pub(crate) fn construction_binding(
        &self, pi: usize, tid: u64, pid: u64,
    ) -> Option<nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>> {
        unsafe { (&*self.table).construction_binding(pi, tid, pid) }
    }

    pub(crate) fn retain_failed_spawn(
        &mut self, prepared: PreparedHostedThreadRuntime, partial: RetainedHostedThreadConstruction,
    ) -> nt_user_host::thread_rollback::ThreadRollbackId {
        unsafe { (&mut *self.table).retain_failed_spawn(prepared, partial) }
    }

    pub(crate) unsafe fn reconcile_failed_spawn(
        &self, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(), ThreadReconciliationError> {
        (&*self.table).reconcile_failed_spawn(id)
    }

    pub(crate) unsafe fn reconcile_registered_runtime(
        &mut self, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(), ThreadReconciliationError> {
        (&mut *self.table).reconcile_registered_runtime(id)
    }

    /// # Safety
    /// Same exact lifecycle/PM/reservation and no-reentry contract as the table method. Only
    /// mechanisms advance; retained memory, charges and all reservation ownership stay in place.
    pub(crate) unsafe fn advance_registered_mechanisms(
        &mut self, index: usize, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(), u32> {
        (&mut *self.table).advance_registered_mechanisms(index, id)
    }

    pub(crate) fn validate_spawn(
        &mut self, prepared: &PreparedHostedThreadRuntime, spawn: &HostedThreadSpawn,
    ) -> bool {
        unsafe { (&mut *self.table).validate_spawn(prepared, spawn) }
    }

    pub(crate) fn slot_count(&self) -> usize {
        unsafe { (&*self.table).entries.len() }
    }

    pub(crate) fn pending_construction_at(&self, index: usize) -> Option<(
        nt_user_host::thread_rollback::ThreadRollbackId, HostedThreadRuntime,
    )> {
        let pending = unsafe { (&*self.table).entries.get(index)?.pending()? };
        pending.construction_retirement()?;
        Some((pending.id(), pending.runtime().runtime))
    }

    /// # Safety
    /// Caller has validated current PM/process identity and held pool/window reservations.
    /// Direct kernel operations only. Completed bookkeeping is returned for immediate, allocation-
    /// free reservation release. Failed construction never committed an MM/job charge.
    pub(crate) unsafe fn advance_failed_construction(
        &mut self, index: usize, id: nt_user_host::thread_rollback::ThreadRollbackId,
    ) -> Result<(HostedThreadRuntime, Option<nt_process::FreshHostedThreadPreparation>), u32> {
        let _durable = allocator::enter_durable();
        let table = &mut *self.table;
        let result = (|| {
            if table.entries.get(index).and_then(RuntimeSlot::pending)
                .is_none_or(|pending| pending.id() != id)
            { return Err(nt_address_space::STATUS_INVALID_PARAMETER); }
            // Original cap numbers are only pre-handoff provenance. Once a registry transfer
            // exists, retries validate the exact retained owners, never recycled numeric slots.
            if table.entries[index].pending().unwrap().runtime().memory_retirement.get().is_none() {
                table.reconcile_failed_spawn(id).map_err(|error| error.status())?;
            }
            let slot = table.entries.get_mut(index).ok_or(nt_address_space::STATUS_INVALID_PARAMETER)?;
            if slot.pending().is_none_or(|pending| pending.id() != id) {
                return Err(nt_address_space::STATUS_INVALID_PARAMETER);
            }
            if !slot.pending().and_then(|pending| pending.construction_retirement())
                .is_some_and(|owner| owner.is_complete())
            {
                crate::thread_mechanism_retirement::advance(
                    slot, id, crate::thread_mechanism_retirement::Provenance::Construction,
                )?;
            }
            memory_retirement::prepare(slot, id)?;
            memory_retirement::advance(slot, id)?;
            let owner = slot.take_retired_payload(id).ok_or(nt_address_space::STATUS_INVALID_PARAMETER)?;
            Ok((owner.runtime, owner.fresh_creation.into_inner()))
        })();
        if let Some(pending) = table.entries.get(index).and_then(RuntimeSlot::pending)
            .filter(|pending| pending.id() == id)
        {
            let current = result.as_ref().err().copied();
            if pending.runtime().retirement_error.replace(current) != current {
                if let Some(status) = current {
                    print_str(b"[thread-retirement] retained tid=");
                    print_u64(id.identity().tid);
                    print_str(b" status=0x");
                    print_hex(status);
                    print_str(b"\n");
                }
            }
        }
        result
    }

    pub(crate) fn commit_spawn(
        &mut self,
        prepared: PreparedHostedThreadRuntime,
        spawn: &mut HostedThreadSpawn,
    ) {
        unsafe { (&mut *self.table).commit_spawn(prepared, spawn) }
    }

    pub(crate) fn reserve(
        &mut self,
        pi: usize,
        process: nt_user_host::process_identity::ProcessIdentity,
        tid: u64,
        badge: u64,
        role: HostedThreadRole,
        reservations: nt_user_host::thread_binding::ThreadRuntimeReservations,
    ) -> Option<HostedThreadRuntime> {
        // SAFETY: this wrapper is the sole owner while its handler is live.
        unsafe { (&mut *self.table).reserve(pi, process, tid, badge, role, reservations) }
    }

    pub(crate) fn set_lpc_server_context(&mut self, badge: u64, port: u64, process: u32) -> bool {
        // SAFETY: this wrapper is the sole owner while its handler is live.
        unsafe { (&mut *self.table).set_lpc_server_context(badge, port, process) }
    }

    pub(crate) fn get_by_tid(&self, tid: u64) -> Option<HostedThreadRuntime> {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).get_by_tid(tid) }
    }

    pub(crate) fn unbuilt_reservation_by_tid(&self, tid: u64) -> Option<HostedThreadRuntime> {
        unsafe { (&*self.table).unbuilt_reservation_by_tid(tid) }
    }

    pub(crate) fn record_count(&self) -> usize {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).record_count() }
    }

    pub(crate) fn set_user_stack(
        &mut self,
        tid: u64,
        allocation_base: u64,
        stack_base: u64,
    ) -> Option<HostedThreadRuntime> {
        // SAFETY: this wrapper is the sole owner while its handler is live.
        unsafe { (&mut *self.table).set_user_stack(tid, allocation_base, stack_base) }
    }

    pub(crate) fn tcb_by_tid(&self, tid: u64) -> Option<u64> {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).tcb_by_tid(tid) }
    }

    pub(crate) fn get_by_role(
        &self,
        pi: usize,
        role: HostedThreadRole,
    ) -> Option<HostedThreadRuntime> {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).get_by_role(pi, role) }
    }

    pub(crate) fn get_by_badge(&self, badge: u64) -> Option<&HostedThreadRuntime> {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).get_by_badge(badge) }
    }

    pub(crate) fn tcb_for_main_pi(&self, pi: usize) -> Option<u64> {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).tcb_for_main_pi(pi) }
    }

    pub(crate) fn has_process(&self, pi: usize) -> bool {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).has_process(pi) }
    }

    pub(crate) fn holds_pool_slot(&self, pi: usize, slot: usize) -> bool {
        unsafe { (&*self.table).holds_pool_slot(pi, slot) }
    }

    pub(crate) fn holds_window_slot(&self, pi: usize, slot: usize) -> bool {
        unsafe { (&*self.table).holds_window_slot(pi, slot) }
    }

    pub(crate) fn tcb_for_role(&self, pi: usize, role: HostedThreadRole) -> Option<u64> {
        // SAFETY: shared access is bounded by the borrow of this sole-owner wrapper.
        unsafe { (&*self.table).tcb_for_role(pi, role) }
    }

    pub(crate) fn may_release_without_tcb(&self, tid: u64, tcb: u64) -> bool {
        unsafe { (&*self.table).may_release_without_tcb(tid, tcb) }
    }

    pub(crate) fn release_tid(&mut self, tid: u64) -> Option<HostedThreadRuntime> {
        // SAFETY: this wrapper is the sole owner while its handler is live.
        unsafe { (&mut *self.table).release_tid(tid) }
    }
}

pub(crate) fn hosted_thread_runtime_table_stats() -> (usize, usize, usize, u64, u64) {
    unsafe { (&*core::ptr::addr_of!(HOSTED_THREAD_RUNTIME_WORK)).stats() }
}

impl RuntimeIdentity for HostedThreadRuntimeOwner {
    type Role = HostedThreadRole;

    fn binding(&self) -> nt_user_host::thread_binding::ThreadBinding<Self::Role> {
        self.runtime.binding()
    }

    fn publication(&self) -> &nt_user_host::thread_publication::ThreadPublicationSlot {
        &self.runtime.publication
    }

    fn control_busy(&self) -> bool {
        self.suspension.is_pending()
            || self.priority_transition_pending.get()
            || self.physical_placement.as_ref().is_some_and(|owner| !owner.may_retire())
            || self.initial_creation.try_borrow().map_or(true, |owner| owner.is_some())
    }
}

impl nt_user_host::thread_slot::ProcessorRuntimeIdentity for HostedThreadRuntimeOwner {
    fn processor_placement(&self) ->
        nt_user_host::thread_physical_placement::PlacementIdentity {
        nt_user_host::thread_physical_placement::PlacementIdentity {
            process: self.runtime.process,
            tid: self.runtime.tid,
            tcb: self.runtime.tcb,
            sched_context: self.runtime.mechanism.sched_context,
        }
    }

    fn processor_loan_owner(&self) ->
        Option<&nt_user_host::thread_physical_placement::PlacementReadOwner> {
        self.physical_placement.as_ref()
    }

    fn processor_loan_owner_mut(&mut self) ->
        Option<&mut nt_user_host::thread_physical_placement::PlacementReadOwner> {
        self.physical_placement.as_mut()
    }

    fn other_processor_control_busy(&self) -> bool {
        self.suspension.is_pending() || self.priority_transition_pending.get()
            || self.initial_creation.try_borrow().map_or(true, |owner| owner.is_some())
    }
}

impl nt_user_host::thread_memory_retirement_access::RuntimeThreadMemory<TP_WORKER_STACK_FRAME_COUNT>
    for HostedThreadRuntimeOwner
{
    fn thread_memory(&self) -> &HostedThreadResources {
        &self.runtime.resources
    }

    fn user_stack_bounds(&self) -> (u64, u64) {
        (self.runtime.user_stack_allocation_base, self.runtime.user_stack_base)
    }
}

pub(crate) fn check_user_stack_retirement_access(
    permit: &nt_user_host::thread_memory_retirement_access::UserStackRetirementPermit<'_>,
    current: nt_user_host::process_identity::ProcessIdentity,
    pi: usize,
    page: u64,
) -> Result<(), u32> {
    if !temporary_frame_alias::memory_available(pi as u64, page, 4096) {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    let table = unsafe { &*core::ptr::addr_of!(HOSTED_THREAD_RUNTIME_WORK) };
    permit.check(pi, current, page, 4096, table.entries.iter().filter_map(|slot| {
        let owner = slot.pending()?;
        let runtime = owner.runtime();
        Some(nt_user_host::thread_memory_access::PendingThreadMemory {
            owner: owner.id(),
            memory: &runtime.resources,
            user_stack_allocation_base: runtime.user_stack_allocation_base,
            user_stack_base: runtime.user_stack_base,
        })
    })).map_err(|_| nt_address_space::STATUS_ACCESS_VIOLATION)
}

impl RuntimeTcbProjection for HostedThreadRuntimeOwner {
    fn clear_retired_tcb_projection(&mut self, expected_cap: u64) -> Result<(), u32> {
        if self.physical_placement.as_ref().is_some_and(|owner| !owner.may_retire())
            || self.initial_creation.try_borrow().map_or(true, |owner| owner.is_some())
            || self.process_create_callout.try_borrow().map_or(true, |owner| {
                owner.as_ref().is_some_and(|owner| !owner.may_retire())
            })
        {
            return Err(nt_process::STATUS_DEVICE_BUSY);
        }
        if expected_cap <= 1 || (self.runtime.tcb != expected_cap && self.runtime.tcb != 1) {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        }
        // Delete has been acknowledged by the sealed actor; a failed empty-slot publication
        // retries this local acknowledgment, never deletion or physical hold release.
        unsafe { self.suspension.retire_deleted_tcb(self.binding())?; }
        self.runtime.tcb = 1;
        Ok(())
    }
}

impl nt_user_host::thread_slot::RuntimeMechanismHandoff for HostedThreadRuntimeOwner {
    fn registered_mechanism_slots(&self) -> Result<[u64; 4], u32> {
        if self.physical_placement.as_ref().is_some_and(|owner| !owner.may_retire()) {
            return Err(nt_process::STATUS_DEVICE_BUSY);
        }
        if self.runtime.tcb <= 1 || !self.runtime.mechanism.is_live() {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        }
        Ok([
            self.runtime.mechanism.raw_cnode,
            self.runtime.mechanism.cnode,
            self.runtime.tcb,
            self.runtime.mechanism.sched_context,
        ])
    }

    fn clear_registered_mechanism_projections(
        &mut self, id: nt_user_host::thread_rollback::ThreadRollbackId, expected: [u64; 4],
    ) -> Result<(), u32> {
        // The enclosing pending owner validates the opaque attempt and reservation tuple before
        // this callback. Recheck every locally held identity and source slot before the first clear.
        if self.physical_placement.as_ref().is_some_and(|owner| !owner.may_retire()) {
            return Err(nt_process::STATUS_DEVICE_BUSY);
        }
        let identity = id.identity();
        if self.runtime.pi != identity.pi || self.runtime.process.pid != identity.pid
            || self.runtime.process.generation != identity.process_generation
            || self.runtime.tid != identity.tid || self.runtime.publication.is_busy()
            || self.registered_mechanism_slots()? != expected
        {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        }
        self.runtime.mechanism = HostedThreadMechanismCaps::empty();
        Ok(())
    }
}

impl RuntimeConstruction for HostedThreadRuntimeOwner {
    type Partial = RetainedHostedThreadConstruction;

    fn construction_binding(partial: &Self::Partial) -> nt_user_host::thread_binding::ThreadBinding<Self::Role> {
        partial.binding
    }

    fn construction_tcb(partial: &Self::Partial) -> Option<u64> {
        partial.construction.live_tcb()
    }

    fn validate_construction(partial: &Self::Partial) -> Result<(), nt_user_host::thread_rollback::ThreadRollbackError> {
        partial.memory_progress.validate_failed_slot(&partial.construction, &partial.resources)
    }

    fn publication_mut(&mut self) -> &mut nt_user_host::thread_publication::ThreadPublicationSlot {
        &mut self.runtime.publication
    }

    fn retain_partial(&mut self, partial: Self::Partial) -> (nt_user_host::thread_construction::ThreadConstructionInventory, Option<nt_user_host::thread_construction::FailedMemorySlot>) {
        assert!(self.construction_is_empty() && !self.runtime.resources.is_live());
        self.runtime.tcb = partial.construction.live_tcb().unwrap_or(1);
        self.runtime.resources = partial.resources;
        self.runtime.teb_alias = partial.teb_alias;
        let (coverage, memory_slot) = partial.memory_progress.into_retained();
        self.memory_coverage = coverage;
        (partial.construction, memory_slot)
    }
}
