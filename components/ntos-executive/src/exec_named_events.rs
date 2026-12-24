//! Named Event security and publication (#753). `ObInsertObject` assigns a named Event's descriptor
//! before its name or handle exists, and an existing Event is opened only through
//! `ObCheckObjectAccess` against that descriptor. An unnamed Event has none.
use super::*;
use crate::access_denial_trace::DeniedObject;
use nt_process::native_handle::NativeHandleCaller;
use nt_user_host::named_object_admission::{admit_named_create, NamedObjectAdmission};
use nt_user_host::provider_named_event::NamedEventCreate;
use nt_user_host::ps_object_security::{
    assign_event_object_security, assign_system_event_object_security, authorize_event_object_open,
};

impl ExecNtHandler {
    pub(crate) fn provider_create_named_event<O: Copy + Eq>(
        &mut self,
        target_pi: usize,
        caller: nt_process::native_handle::NativeHandleCaller,
        capture: &NamedEventCreate<O>,
    ) -> Result<(u32, u64), u32> {
        const INVALID: u32 = nt_process::STATUS_INVALID_HANDLE;
        const BAD_NAME: u32 = 0xC000_0033;
        self.pm.validate_native_handle_caller(caller)?;
        let target_pid = self.pm_pid_for_pi(target_pi).ok_or(INVALID)?;
        let mut name = [0u8; OBJ_NAME_CAP];
        if capture.name.len() > name.len() { return Err(BAD_NAME); }
        for (index, &unit) in capture.name.iter().enumerate() {
            let byte = u8::try_from(unit).map_err(|_| BAD_NAME)?;
            if !byte.is_ascii() { return Err(BAD_NAME); }
            name[index] = byte.to_ascii_lowercase();
        }
        let name = &name[..capture.name.len()];
        let (root, name) = self.native_directory_root_and_path(
            caller, capture.root_directory, name,
        )?;
        // The rooted directory handle is owned by the same authenticated provider call.
        if capture.root_directory != 0 {
            self.pm.lookup_native_object_directory_handle(
                caller, capture.root_directory, DIRECTORY_CREATE_OBJECT_ACCESS,
            )?;
        }
        let existing = self.obj_resolve(name, root);
        let observed = existing.map(|index| (self.obj_ns[index].kind, self.obj_ns[index].identity));
        let admission = admit_named_create(observed, OBJ_KIND_EVENT, capture.attributes)?;
        if let (NamedObjectAdmission::Open(_), Some(index)) = (admission, existing) {
            let granted = self.authorize_event_open_as(caller, index, capture.desired_access, name)?;
            let handle = self.mint_event_handle_for_pi(target_pi, index, granted)
                .ok_or(nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
            return Ok((0x4000_0000, handle));
        }
        let creator = (!capture.security_descriptor.is_empty())
            .then_some(capture.security_descriptor.as_slice());
        let descriptor = self.assign_event_security_as(caller, creator, root, name)?;
        let index = self.publish_named_event(name, root, capture.attributes & OBJ_PERMANENT != 0,
            capture.event_type == 1, capture.initial_state, descriptor)?;
        let handle = match self.mint_event_handle_for_pi(target_pi, index, capture.desired_access) {
            Some(handle) => handle,
            None => {
                self.rollback_new_event(index);
                return Err(nt_process::STATUS_INSUFFICIENT_RESOURCES);
            }
        };
        assert_eq!(self.pm_pid_for_pi(target_pi), Some(target_pid));
        Ok((0, handle))
    }

    /// Name a new Event at `(root, path)` with its assigned descriptor. The descriptor row is
    /// reserved before the name exists, so an Event is never visible without it.
    pub(super) fn publish_named_event(
        &mut self,
        path: &[u8],
        root: usize,
        permanent: bool,
        synchronization: bool,
        initial_state: bool,
        descriptor: Vec<u8>,
    ) -> Result<usize, u32> {
        let _durable = allocator::enter_durable();
        self.named_event_security.try_reserve(1)
            .map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
        self.obj_ns.try_reserve(1)
            .map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
        let index = self.obj_create(path, root, OBJ_KIND_EVENT, &[], permanent)
            .ok_or(nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
        // The name resolved to nothing, but its leaf may be a symbolic link to a missing target.
        if self.obj_ns[index].kind != OBJ_KIND_EVENT {
            return Err(0xC000_0035); // STATUS_OBJECT_NAME_COLLISION
        }
        self.events.initialize(index as u64,
            if synchronization { EventKind::Synchronization } else { EventKind::Notification },
            initial_state);
        let identity = self.obj_ns[index].identity;
        self.named_event_security.push((identity, descriptor));
        Ok(index)
    }

    /// NtCreateEvent's `SeAssignSecurity` as the calling thread at `previous_mode`: the
    /// ObjectAttributes descriptor at `creator_address`, the directory of `(root, path)`, and the
    /// caller's defaults.
    pub(super) fn assign_created_event_security(
        &mut self,
        creator_address: u64,
        root: usize,
        path: &[u8],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<Vec<u8>, u32> {
        let creator = match creator_address {
            0 => None,
            address => Some(self.capture_named_creator_security_descriptor(address)?),
        };
        let caller = self.native_handle_caller(previous_mode)?;
        self.assign_event_security_as(caller, creator.as_deref(), root, path)
    }

    fn assign_event_security_as(
        &mut self,
        caller: NativeHandleCaller,
        creator: Option<&[u8]>,
        root: usize,
        path: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let _durable = allocator::enter_durable();
        let parent = self.event_parent_descriptor(root, path)?;
        assign_event_object_security(&self.pm, &mut self.token_store, caller, creator, &parent)
    }

    /// Publish a non-signaled notification Event the kernel creates during initialization, with
    /// the `creator` descriptor it names for it, if any.
    pub(super) fn provision_kernel_event(
        &mut self,
        path: &[u8],
        permanent: bool,
        creator: Option<&[u8]>,
    ) -> Result<(), u32> {
        if self.obj_resolve(path, 0).is_some() {
            return Err(0xC000_0035); // STATUS_OBJECT_NAME_COLLISION
        }
        let descriptor = self.assign_system_event_security(path, creator)?;
        let index = self.publish_named_event(path, 0, permanent, false, false, descriptor)?;
        print_str(b"[srm-init] provisioned ");
        print_str(path);
        print_str(b" obj=");
        print_u64(index as u64);
        print_str(b"\n");
        Ok(())
    }

    fn assign_system_event_security(
        &mut self,
        path: &[u8],
        creator: Option<&[u8]>,
    ) -> Result<Vec<u8>, u32> {
        let _durable = allocator::enter_durable();
        let parent = self.event_parent_descriptor(0, path)?;
        assign_system_event_object_security(&self.pm, &mut self.token_store, creator, &parent)
    }

    fn event_parent_descriptor(&self, root: usize, path: &[u8]) -> Result<Vec<u8>, u32> {
        const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
        let parent = self.obj_parent(path, root).ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?;
        Ok(self.directory_security_descriptor(parent)?.to_vec())
    }

    /// `ObCheckObjectAccess` of the existing Event at namespace `index`, opened by `name`, as the
    /// calling thread at `previous_mode`. Returns the access the handle carries.
    pub(super) fn authorize_named_event_open(
        &mut self,
        index: usize,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        name: &[u8],
    ) -> Result<u32, u32> {
        let caller = self.native_handle_caller(previous_mode)?;
        self.authorize_event_open_as(caller, index, desired_access, name)
    }

    /// The same check for an authenticated `caller`; a refusal is traced first.
    fn authorize_event_open_as(
        &mut self,
        caller: NativeHandleCaller,
        index: usize,
        desired_access: u32,
        name: &[u8],
    ) -> Result<u32, u32> {
        let descriptor = self.event_security_descriptor(index)?
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?
            .to_vec();
        let result = authorize_event_object_open(
            &self.pm, &mut self.token_store, caller, &descriptor, desired_access,
        )?;
        if result.granted() {
            return Ok(result.granted_access);
        }
        self.trace_access_denied(
            DeniedObject::Event,
            name.iter().map(|&byte| u16::from(byte)),
            desired_access,
            result.granted_access,
            result.status,
        );
        Err(result.status)
    }

    /// The stored descriptor of the Event at namespace `index`: `Ok(None)` for an unnamed Event,
    /// an error for a named one whose descriptor is missing.
    pub(super) fn event_security_descriptor(&self, index: usize) -> Result<Option<&[u8]>, u32> {
        let entry = self.obj_ns.get(index)
            .filter(|entry| entry.is_live() && entry.kind == OBJ_KIND_EVENT)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        match self.named_event_security.iter().find(|(owned, _)| *owned == entry.identity) {
            Some((_, descriptor)) => Ok(Some(descriptor)),
            None if entry.parent == OBJ_PARENT_ANONYMOUS => Ok(None),
            None => Err(nt_process::STATUS_INVALID_HANDLE),
        }
    }
}
