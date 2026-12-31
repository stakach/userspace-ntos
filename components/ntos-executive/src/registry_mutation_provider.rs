//! Provider service ownership for the shared retained SYSTEM mutation engine.

use super::*;
use crate::driver_launch::DeferredRegistryCreate;
use crate::driver_launch::driver_registry_handles::{
    self, OwnedDriverRegistryPublication, RegistryPublicationDispatch,
};
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_process::native_handle::NativeHandleCaller;
use nt_user_host::registry_subject::RegistrySubject;

pub(crate) enum ProviderRegistryResult {
    Ready((i32, u64, u64)),
    Deferred,
}

pub(crate) enum ProviderKeyMutation {
    Set { name: String, value_type: u32, data: Vec<u8> },
    Delete { name: String },
    /// The key itself, which must have no subkeys.
    DeleteKey,
}

impl ProviderKeyMutation {
    /// The access that the key's handle needs.
    pub(crate) fn access(&self) -> u32 {
        const KEY_SET_VALUE: u32 = 2;
        match self {
            Self::Set { .. } | Self::Delete { .. } => KEY_SET_VALUE,
            Self::DeleteKey => DELETE_ACCESS,
        }
    }
}

/// Owns an invisible PM reference to the exact Key while CM and the provider Reply are pending.
/// The mutation payload is copied out of provider scratch memory before the lane is parked.
pub(crate) struct DeferredRegistryExisting {
    caller: NativeHandleCaller,
    pub(super) dispatch: RegistryPublicationDispatch,
    key_owner: OwnedDriverRegistryPublication,
    pub(super) lease: SystemHiveKeyLease,
    pub(super) physical_path: String,
    pub(super) expected_generation: u64,
    pub(super) mutation: ProviderKeyMutation,
}

impl DeferredRegistryExisting {
    pub(crate) unsafe fn admit(
        caller: NativeHandleCaller,
        dispatch: RegistryPublicationDispatch,
        handle: u64,
        mutation: ProviderKeyMutation,
    ) -> Result<Self, i32> {
        let slot = driver_registry_handles::driver_registry_handle_slot(caller, handle, mutation.access())?;
        let crate::driver_launch::DriverRegistryHandleTarget::System { lease, physical_path } = slot.target else {
            return Err(0xC000_000Du32 as i32);
        };
        let target = with_provider_process_manager(|pm|
            pm.lookup_native_registry_key_handle(caller, handle, mutation.access()))
            .map_err(|status| status as i32)?;
        let current = registry_key_targets::system(target).ok_or(0xC000_0008u32 as i32)?;
        if current.lease != lease
            || nt_hive_core::canon_path(&current.physical_path)
                != nt_hive_core::canon_path(physical_path.as_str())
        {
            return Err(0xC000_0008u32 as i32);
        }
        let mut key_owner = driver_registry_handles::reserve_driver_registry_publication(
            dispatch, caller, 0,
        )?;
        if let Err(status) = key_owner.bind_borrowed_target(target, 0) {
            key_owner.abort().expect("unbound provider Key reservation");
            return Err(status);
        }
        let information = config_manager_query_leased_system_hive_key_information(lease);
        let information = match information {
            Ok(information) if nt_hive_core::canon_path(&information.path)
                == nt_hive_core::canon_path(physical_path.as_str()) => information,
            Ok(_) => {
                key_owner.abort().expect("mismatched provider Key reservation");
                return Err(0xC000_0008u32 as i32);
            }
            Err(status) => {
                key_owner.abort().expect("unqueried provider Key reservation");
                return Err(status);
            }
        };
        if matches!(mutation, ProviderKeyMutation::DeleteKey) && information.subkey_count != 0 {
            key_owner.abort().expect("refused provider Key reservation");
            return Err(STATUS_CANNOT_DELETE as i32);
        }
        Ok(Self {
            caller, dispatch, key_owner, lease,
            physical_path: nt_hive_core::canon_path(physical_path.as_str()),
            expected_generation: information.mount_generation, mutation,
        })
    }

    unsafe fn abort(&mut self) -> Result<(), i32> {
        self.key_owner.abort()
    }
}

pub(super) enum ProviderAdmission {
    Create(DeferredRegistryCreate),
    Existing(DeferredRegistryExisting),
    InterfaceRegister(crate::driver_launch::hosted_driver_interface_registry::DeferredInterfaceRegistration),
    ReportedDevice(crate::driver_launch::hosted_reported_device::DeferredReportedDevice),
}

impl ProviderAdmission {
    /// The mount that a write for a device was made for. `None` for a write that names a Key.
    pub(super) fn device_write_mount(&self) -> Option<SystemHiveMount> {
        match self {
            Self::InterfaceRegister(value) => Some(value.mount),
            Self::ReportedDevice(value) => Some(value.mount),
            Self::Create(_) | Self::Existing(_) => None,
        }
    }

    /// Whether the live objects of a write for a device still allow it on top of another
    /// writer's commit.
    pub(super) unsafe fn revalidate_device_write(
        &self,
        mount: SystemHiveMount,
        previous_generation: u64,
        generation: u64,
    ) -> Result<(), i32> {
        match self {
            Self::InterfaceRegister(value) =>
                value.revalidate_for_revision_retry(mount, previous_generation, generation),
            // Its key and values are the same on any revision of the hive.
            Self::ReportedDevice(_) => Ok(()),
            Self::Create(_) | Self::Existing(_) => unreachable!("a write that names a Key"),
        }
    }

    fn caller(&self) -> NativeHandleCaller {
        match self {
            Self::Create(value) => value.caller,
            Self::Existing(value) => value.caller,
            Self::InterfaceRegister(value) => value.caller,
            Self::ReportedDevice(value) => value.caller,
        }
    }

    fn dispatch(&self) -> RegistryPublicationDispatch {
        match self {
            Self::Create(value) => value.dispatch,
            Self::Existing(value) => value.dispatch,
            Self::InterfaceRegister(value) => value.dispatch,
            Self::ReportedDevice(value) => value.dispatch,
        }
    }

    unsafe fn cleanup(&mut self, publish: bool) -> Result<(), i32> {
        match self {
            Self::Create(value) => {
                value.release_parent()?;
                if !publish { value.abort_child()?; }
            }
            Self::Existing(value) => value.abort()?,
            Self::InterfaceRegister(_) | Self::ReportedDevice(_) => {}
        }
        Ok(())
    }

    unsafe fn abort_child(&mut self) -> Result<(), i32> {
        match self { Self::Create(value) => value.abort_child(), Self::Existing(_) | Self::InterfaceRegister(_) | Self::ReportedDevice(_) => Ok(()) }
    }

    unsafe fn release_existing(&mut self) -> Result<(), i32> {
        match self { Self::Create(_) | Self::InterfaceRegister(_) | Self::ReportedDevice(_) => Ok(()), Self::Existing(value) => value.abort() }
    }

    unsafe fn return_child_pending(&mut self) -> Result<Option<u64>, i32> {
        match self {
            Self::Create(value) => value.return_child_pending().map(Some),
            Self::Existing(_) => Ok(None),
            Self::InterfaceRegister(_) | Self::ReportedDevice(_) => Ok(None),
        }
    }
}

pub(super) struct ProviderCaller {
    pub(super) admission: ProviderAdmission,
    pub(super) logical: Option<ProviderLogicalCaller>,
    subject: Option<RegistrySubject>,
    reference: NativeThreadProcessReference,
    reply: u64,
    token: u64,
    child_handle: Option<u64>,
    reply_entered: bool,
    /// BEGIN was repeated after another writer's commit.
    rebased: bool,
}


impl ProviderCaller {
    /// The change this provider's mutation of an existing key makes once committed.
    pub(super) fn committed_change(&self) -> Option<(String, CommittedChange)> {
        match &self.admission {
            ProviderAdmission::Existing(existing) =>
                Some((owned_key(&existing.physical_path)?, match existing.mutation {
                    ProviderKeyMutation::Set { .. } | ProviderKeyMutation::Delete { .. } =>
                        CommittedChange::Values,
                    ProviderKeyMutation::DeleteKey => CommittedChange::KeyDeleted,
                })),
            // A created key is named by its publication OPEN. An interface registration
            // commits a group of keys and values, some of which may already exist; which of
            // them changed is not known here, so nothing is reported for it. A reported
            // device is the same case.
            ProviderAdmission::Create(_) | ProviderAdmission::InterfaceRegister(_)
                | ProviderAdmission::ReportedDevice(_) => None,
        }
    }
}

pub(crate) unsafe fn submit_provider(
    channel: &spawn_hosts::PumpChannel,
    admission: DeferredRegistryCreate,
    subject: RegistrySubject,
) -> ProviderRegistryResult {
    submit_provider_inner(channel, ProviderAdmission::Create(admission), Some(subject))
}

pub(crate) unsafe fn submit_provider_existing(
    channel: &spawn_hosts::PumpChannel,
    admission: DeferredRegistryExisting,
) -> ProviderRegistryResult {
    submit_provider_inner(channel, ProviderAdmission::Existing(admission), None)
}

pub(crate) unsafe fn submit_provider_interface(
    channel: &spawn_hosts::PumpChannel,
    admission: crate::driver_launch::hosted_driver_interface_registry::DeferredInterfaceRegistration,
) -> ProviderRegistryResult {
    submit_provider_inner(channel, ProviderAdmission::InterfaceRegister(admission), None)
}

pub(crate) unsafe fn submit_provider_reported_device(
    channel: &spawn_hosts::PumpChannel,
    admission: crate::driver_launch::hosted_reported_device::DeferredReportedDevice,
) -> ProviderRegistryResult {
    submit_provider_inner(channel, ProviderAdmission::ReportedDevice(admission), None)
}

unsafe fn submit_provider_inner(
    channel: &spawn_hosts::PumpChannel,
    mut admission: ProviderAdmission,
    mut subject: Option<RegistrySubject>,
) -> ProviderRegistryResult {
    let _durable = allocator::enter_durable();
    let admitted = (|| {
        if subject.as_ref().is_some_and(|subject| admission.caller() != subject.caller())
            || crate::driver_launch::driver_registry_handles::RegistryPublicationDispatch::capture(channel)
                .map_err(|status| status as i32)? != admission.dispatch() {
            return Err(0xC000_0008u32 as i32);
        }
        let reply = runtime::current_reply(admission.dispatch().route())
            .map_err(|_| 0xC000_0008u32 as i32)?;
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        let index = rows.iter().enumerate().find_map(|(index, row)|
            (row.is_none() && EXECUTING_INDEX.load(Ordering::Relaxed) != index as u64)
                .then_some(index));
        if index.is_none() { rows.try_reserve(1).map_err(|_| 0xC000_009Au32 as i32)?; }
        let token = runtime::next_service_wait_token()
            .map_err(|_| 0xC000_009Au32 as i32)?;
        let reference = with_provider_process_manager(|pm| {
            let requestor = pm.capture_native_handle_caller(
                admission.caller().original_thread(), nt_types::AccessMode::KernelMode,
            )?;
            pm.reference_native_requestor(requestor)
        })
            .map_err(|status| status as i32)?;
        Ok((reply, token, index, reference))
    })();
    let (reply, token, index, reference) = match admitted {
        Ok(admitted) => admitted,
        Err(status) => {
            admission.cleanup(false).expect("unsubmitted provider registry owner");
            if let Some(mut subject) = subject.take() {
                with_provider_security_managers(|_, tokens| subject.release(tokens))
                    .expect("unsubmitted provider subject");
            }
            return ProviderRegistryResult::Ready((status, 0, 0));
        }
    };
    let route = admission.dispatch().route();
    let caller = ProviderCaller {
        admission, logical: channel.logical_caller, subject, reference,
        reply, token, child_handle: None, reply_entered: false, rebased: false,
    };
    let work = Some(Work {
        id: next_work_id(),
        caller: Caller::Provider(caller), phase: Phase::ProviderAdmit,
        prepared: None, persistence: MutationPersistence::new(), receipt: None, opening: None, opened: None, status: 0,
        cancelled: false, commit_entered: false, published: false,
        last_refusal: None, refusal_count: 0, retry_at: 0,
    });
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    let index = match index {
        Some(index) => { rows[index] = work; index }
        None => { let index = rows.len(); rows.push(work); index }
    };
    // Publish all semantic owners before changing the exact physical service lane.
    if runtime::park_retained_service(route, token).is_err() {
        let mut work = (&mut *core::ptr::addr_of_mut!(WORK))[index].take().unwrap();
        let Caller::Provider(caller) = &mut work.caller else { unreachable!() };
        caller.cleanup(false).expect("unparked provider registry cleanup");
        caller.admission.release_existing().expect("unparked provider Key owner");
        with_provider_process_manager(|pm| caller.reference.release(pm))
            .expect("unparked provider registry actor");
        return ProviderRegistryResult::Ready((0xC000_009Au32 as i32, 0, 0));
    }
    PENDING.fetch_add(1, Ordering::Release);
    NEXT.store(monotonic_time_100ns(), Ordering::Release);
    ProviderRegistryResult::Deferred
}

impl ProviderCaller {
    pub(super) fn rebased_to(&mut self, generation: u64) {
        self.rebased = true;
        match &mut self.admission {
            ProviderAdmission::Create(value) => value.expected_generation = generation,
            ProviderAdmission::Existing(value) => value.expected_generation = generation,
            ProviderAdmission::InterfaceRegister(value) => value.expected_generation = generation,
            ProviderAdmission::ReportedDevice(value) => value.expected_generation = generation,
        }
    }

    pub(super) unsafe fn cancelled(&self) -> bool {
        self.service_cancelled() || with_provider_process_manager(|pm| {
            let thread = self.admission.caller().original_thread();
            Ok(pm.thread(thread.thread_id())
                .is_some_and(|thread| thread.state == nt_process::ThreadState::Terminated)
                || pm.process(thread.process_id())
                    .is_some_and(|process| process.state == nt_process::ProcessState::Terminated))
        }).unwrap_or(false)
    }

    unsafe fn service_cancelled(&self) -> bool {
        runtime::retained_service_cancelled(self.admission.dispatch().route(),
            self.admission.dispatch().dispatch(), self.reply, self.token)
    }

    pub(super) unsafe fn begin(&self) -> Result<CmMutationBeginAttempt<()>, i32> {
        let mount = LIVE_CONFIG_MANAGER_SYSTEM_MOUNT.ok_or(0xC000_00A3u32 as i32)?;
        if let ProviderAdmission::InterfaceRegister(value) = &self.admission {
            if value.mount != mount {
                return Err(0xC000_00A3u32 as i32);
            }
        }
        if let ProviderAdmission::ReportedDevice(value) = &self.admission {
            if value.mount != mount {
                return Err(0xC000_00A3u32 as i32);
            }
            return (&mut *core::ptr::addr_of_mut!(ATTEMPTS))
                .reserve(mount, value.expected_generation, &value.mutations(), ())
                .map_err(|(status, ())| status);
        }
        let (expected_generation, mutation) = match &self.admission {
            ProviderAdmission::Create(value) => (
                value.expected_generation,
                SystemHiveMutation::CreateChildRelative {
                    parent: value.parent_lease,
                    name: &value.leaf,
                    class_name: value.class_name.as_deref(),
                    descriptor: &value.descriptor,
                    volatile: value.volatile,
                },
            ),
            ProviderAdmission::Existing(value) => (
                value.expected_generation,
                match &value.mutation {
                    ProviderKeyMutation::Set { name, value_type, data } => SystemHiveMutation::SetValue {
                        path: &value.physical_path, name, value_type: *value_type, data,
                    },
                    ProviderKeyMutation::Delete { name } => SystemHiveMutation::DeleteValue {
                        path: &value.physical_path, name,
                    },
                    ProviderKeyMutation::DeleteKey =>
                        SystemHiveMutation::DeleteKey { path: &value.physical_path },
                },
            ),
            ProviderAdmission::InterfaceRegister(value) => (
                value.expected_generation,
                SystemHiveMutation::CreateKey { path: &value.registry_parent },
            ),
            ProviderAdmission::ReportedDevice(_) => unreachable!("reserved above"),
        };
        (&mut *core::ptr::addr_of_mut!(ATTEMPTS))
            .reserve(mount, expected_generation, &[mutation], ())
            .map_err(|(status, ())| status)
    }

    pub(super) unsafe fn bind_target(&mut self, target: KeyRef) -> Result<(), i32> {
        if self.cancelled() {
            let retired = with_provider_process_manager(|pm|
                Ok(registry_key_targets::take_unreferenced(pm, target)))
                .expect("retained provider PM");
            if let Some(retired) = retired { registry_key_targets::retire(retired); }
            return Err(0xC000_0120u32 as i32);
        }
        let ProviderAdmission::Create(admission) = &mut self.admission else {
            unreachable!("existing provider Key does not bind a child")
        };
        admission.bind_child(target)
    }

    pub(super) unsafe fn cleanup(&mut self, publish: bool) -> Result<(), i32> {
        if let ProviderAdmission::Create(value) = &mut self.admission {
            value.release_parent()?;
            if !publish { value.abort_child()?; }
        }
        if let Some(mut subject) = self.subject.take() {
            with_provider_security_managers(|_, tokens| subject.release(tokens))
                .expect("retained provider registry subject");
        }
        Ok(())
    }

    pub(super) unsafe fn finish(&mut self, status: u32, publish: bool) -> Result<bool, i32> {
        let dispatch = self.admission.dispatch();
        if self.reply_entered && runtime::reconcile_retained_service_reply(
            dispatch.route(), dispatch.dispatch(), self.reply, self.token,
        ).map_err(|_| 0xC000_00A3u32 as i32)? {
            self.admission.release_existing()?;
            runtime::retire_stopped_acknowledged_retained_service(
                dispatch.route(), dispatch.dispatch(), self.reply, self.token,
            ).map_err(|_| 0xC000_00A3u32 as i32)?;
            with_provider_process_manager(|pm| self.reference.release(pm))
                .expect("acknowledged provider registry actor");
            return Ok(true);
        }
        if self.service_cancelled() {
            if let Some(handle) = self.child_handle {
                crate::driver_launch::driver_registry_handles::abort_driver_registry_publication(
                    dispatch, self.admission.caller(), handle,
                )?;
                self.child_handle = None;
            } else {
                self.admission.abort_child()?;
            }
            self.admission.release_existing()?;
            runtime::acknowledge_retained_service_cancellation(dispatch.route(),
                dispatch.dispatch(), self.reply, self.token)
                .map_err(|_| 0xC000_00A3u32 as i32)?;
            with_provider_process_manager(|pm| self.reference.release(pm))
                .expect("stopped provider registry actor");
            return Ok(true);
        }
        if self.reply_entered { return Err(0xC000_00A3u32 as i32); }
        let status = if matches!(&self.admission, ProviderAdmission::Create(_)) {
            nt_hosted_runtime::registry_create_status(status as i32, self.rebased) as u32
        } else { status };
        let status = if publish && status == 0 {
            match &mut self.admission {
                ProviderAdmission::InterfaceRegister(value) => match value.publish() {
                    Ok(()) => status,
                    Err(error) => error as u32,
                },
                ProviderAdmission::ReportedDevice(value) => match value.publish() {
                    Ok(()) => status,
                    Err(error) => error as u32,
                },
                _ => status,
            }
        } else { status };
        if publish && status == 0 && self.child_handle.is_none() {
            self.child_handle = self.admission.return_child_pending()?;
        } else if status != 0 {
            self.admission.abort_child()?;
        }
        self.reply_entered = true;
        runtime::wake_registry_service(dispatch.route(),
            dispatch.dispatch(), self.reply, self.token,
            status as i32, self.child_handle.unwrap_or(0),
            u64::from(status == 0 && matches!(&self.admission, ProviderAdmission::Create(_))))
            .map_err(|_| 0xC000_00A3u32 as i32)?;
        self.admission.release_existing()?;
        runtime::retire_stopped_acknowledged_retained_service(
            dispatch.route(), dispatch.dispatch(), self.reply, self.token,
        ).map_err(|_| 0xC000_00A3u32 as i32)?;
        with_provider_process_manager(|pm| self.reference.release(pm))
            .expect("completed provider registry actor");
        Ok(true)
    }
}
