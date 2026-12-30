//! Security and publication of named objects whose descriptor the namespace stores (#753).
//! `ObInsertObject` assigns a named object's descriptor before its name or handle exists, and an
//! existing object is opened only through `ObCheckObjectAccess` against that descriptor. None of
//! these types is `SecurityRequired`, so an unnamed object has no descriptor.
use super::namespace_security::NamedDirectoryAdmission;
use super::*;
use crate::access_denial_trace::DeniedObject;
use nt_process::native_handle::NativeHandleCaller;
use nt_process::HandleObject;
use nt_security::{DuplicateSecurity, NamedObjectType};
use nt_user_host::named_object_admission::{
    admit_named_create, admit_named_open,
};
use nt_user_host::provider_named_event::NamedEventCreate;
use nt_user_host::ps_object_security::{
    assign_named_object_security, assign_system_named_object_security, authorize_named_object_open,
};

/// A named object a create service resolved or published.
#[derive(Clone, Copy)]
pub(super) struct NamedObject {
    pub(super) index: usize,
    /// The access to mint: the checked grant of an existing object, or a creator's request.
    pub(super) access: u32,
    /// The object existed, so its backing state must not be initialized or rolled back.
    pub(super) existed: bool,
}

/// A new object's checked place in the namespace: nothing is published there yet.
pub(super) struct NewObjectName<'a> {
    pub(super) parent: usize,
    pub(super) leaf: &'a [u8],
    /// How `leaf` was compared with the names that are there.
    pub(super) ignores_case: bool,
    /// The parent Directory's descriptor, which the new object's inherits from.
    pub(super) parent_descriptor: Vec<u8>,
}

/// What `ObInsertObject` does with a name.
pub(super) enum NamedObjectCreate<'a> {
    /// Open the existing object at this namespace index.
    Open(usize),
    Insert(NewObjectName<'a>),
}

/// Whether names of `kind` are compared without case.
pub(super) fn name_ignores_case(kind: u8, attributes: u32) -> bool {
    // A port is still published and sought by its folded name.
    let always = matches!(kind, OBJ_KIND_DIRECTORY | OBJ_KIND_SYMBOLIC_LINK | OBJ_KIND_LPC_PORT);
    object_attributes::name_ignores_case(always, attributes)
}

/// The final component of an object name; a name ending in a separator has none.
fn named_object_leaf(path: &[u8]) -> Result<&[u8], u32> {
    const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
    path.rsplit(|&byte| byte == b'\\').next().filter(|leaf| !leaf.is_empty())
        .ok_or(STATUS_OBJECT_NAME_INVALID)
}

fn named_object_type(kind: u8) -> Option<NamedObjectType> {
    match kind {
        OBJ_KIND_EVENT => Some(NamedObjectType::Event),
        OBJ_KIND_TIMER => Some(NamedObjectType::Timer),
        OBJ_KIND_SEMAPHORE => Some(NamedObjectType::Semaphore),
        OBJ_KIND_MUTANT => Some(NamedObjectType::Mutant),
        OBJ_KIND_IO_COMPLETION => Some(NamedObjectType::IoCompletion),
        OBJ_KIND_LPC_PORT => Some(NamedObjectType::Port),
        OBJ_KIND_SYMBOLIC_LINK => Some(NamedObjectType::SymbolicLink),
        OBJ_KIND_SECTION => Some(NamedObjectType::Section),
        _ => None,
    }
}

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
            name[index] = byte;
        }
        let name = &name[..capture.name.len()];
        let (root, name) = self.native_directory_root_and_path(
            caller, capture.root_directory, name,
        )?;
        let creator = (!capture.security_descriptor.is_empty())
            .then_some(capture.security_descriptor.as_slice());
        let named = self.create_named_object_as(caller, OBJ_KIND_EVENT, capture.desired_access,
            capture.attributes, creator, root, name)?;
        if !named.existed {
            self.events.initialize(named.index as u64,
                if capture.event_type == 1 { EventKind::Synchronization }
                else { EventKind::Notification },
                capture.initial_state);
        }
        let handle = match self.mint_event_handle_for_pi(target_pi, named.index, named.access,
            capture.attributes) {
            Some(handle) => handle,
            None => {
                if !named.existed { self.rollback_new_event(named.index); }
                return Err(nt_process::STATUS_INSUFFICIENT_RESOURCES);
            }
        };
        assert_eq!(self.pm_pid_for_pi(target_pi), Some(target_pid));
        Ok((if named.existed { 0x4000_0000 } else { 0 }, handle))
    }

    /// `ObInsertObject` for a create service of the calling thread at `previous_mode`, naming
    /// `(root, path)` with its captured ObjectAttributes.
    pub(super) fn create_named_object(
        &mut self,
        kind: u8,
        desired_access: u32,
        captured: &CapturedNamedObjectAttributes,
        root: usize,
        path: &[u8],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<NamedObject, u32> {
        // ObCreateObject captures the descriptor before the name is looked up.
        let creator = match captured.security_descriptor {
            0 => None,
            address => Some(self.capture_named_creator_security_descriptor(address)?),
        };
        let caller = self.native_handle_caller(previous_mode)?;
        self.create_named_object_as(caller, kind, desired_access, captured.attributes,
            creator.as_deref(), root, path)
    }

    /// Open the object already at `(root, path)` if OBJ_OPENIF and its descriptor allow it,
    /// otherwise publish a new one with its assigned descriptor. The caller initializes a new
    /// object's backing state before it mints a handle.
    fn create_named_object_as(
        &mut self,
        caller: NativeHandleCaller,
        kind: u8,
        desired_access: u32,
        attributes: u32,
        creator: Option<&[u8]>,
        root: usize,
        path: &[u8],
    ) -> Result<NamedObject, u32> {
        let object = named_object_type(kind).ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        let name = match self.admit_named_object_create(caller, kind, attributes, root, path)? {
            NamedObjectCreate::Open(index) => {
                let access = self.authorize_named_object_open(caller, index, desired_access, path)?;
                return Ok(NamedObject { index, access, existed: true });
            }
            NamedObjectCreate::Insert(name) => name,
        };
        let descriptor = {
            let _durable = allocator::enter_durable();
            assign_named_object_security(object, &self.pm, &mut self.token_store, caller,
                creator, &name.parent_descriptor)?
        };
        let index = self.publish_named_object(&name, kind,
            attributes & OBJ_PERMANENT != 0, descriptor)?;
        // ObInsertObject grants the creator its request without a check.
        Ok(NamedObject { index, access: desired_access, existed: false })
    }

    /// The free name `path` for an object the kernel creates during initialization.
    pub(super) fn admit_kernel_object_name<'a>(
        &self,
        path: &'a [u8],
    ) -> Result<NewObjectName<'a>, u32> {
        if self.obj_resolve(path, 0).is_some() {
            return Err(0xC000_0035); // STATUS_OBJECT_NAME_COLLISION
        }
        let parent = self.obj_parent(path, 0).ok_or(0xC000_003Au32)?; // PATH_NOT_FOUND
        let _durable = allocator::enter_durable();
        Ok(NewObjectName {
            parent,
            leaf: named_object_leaf(path)?,
            ignores_case: true,
            parent_descriptor: self.directory_security_descriptor(parent)?.to_vec(),
        })
    }

    /// Publish a non-signaled notification Event the kernel creates during initialization, with
    /// the `creator` descriptor it names for it, if any.
    pub(super) fn provision_kernel_event(
        &mut self,
        path: &[u8],
        permanent: bool,
        creator: Option<&[u8]>,
    ) -> Result<(), u32> {
        let name = self.admit_kernel_object_name(path)?;
        let descriptor = {
            let _durable = allocator::enter_durable();
            assign_system_named_object_security(NamedObjectType::Event, &self.pm,
                &mut self.token_store, creator, &name.parent_descriptor)?
        };
        let index = self.publish_named_object(&name, OBJ_KIND_EVENT, permanent, descriptor)?;
        self.events.initialize(index as u64, EventKind::Notification, false);
        print_str(b"[srm-init] provisioned ");
        print_str(path);
        print_str(b" obj=");
        print_u64(index as u64);
        print_str(b"\n");
        Ok(())
    }

    /// `ObInsertObject`'s name lookup: an existing object is one OBJ_OPENIF may open, whose own
    /// descriptor the caller still has to check.
    pub(super) fn admit_named_object_create<'a>(
        &mut self,
        caller: NativeHandleCaller,
        kind: u8,
        attributes: u32,
        root: usize,
        path: &'a [u8],
    ) -> Result<NamedObjectCreate<'a>, u32> {
        let ignores_case = name_ignores_case(kind, attributes);
        match self.admit_named_object_directory(caller, root, path,
            kind != OBJ_KIND_SYMBOLIC_LINK, ignores_case, attributes, true)? {
            NamedDirectoryAdmission::Existing(index) => {
                let entry = &self.obj_ns[index];
                admit_named_create(Some((entry.kind, entry.identity)), kind, attributes)?;
                Ok(NamedObjectCreate::Open(index))
            }
            NamedDirectoryAdmission::Create { parent, descriptor, .. } =>
                Ok(NamedObjectCreate::Insert(NewObjectName {
                    parent,
                    leaf: named_object_leaf(path)?,
                    ignores_case,
                    parent_descriptor: descriptor,
                })),
        }
    }

    /// `ObOpenObjectByName`'s name lookup. The caller still has to check the object's descriptor.
    pub(super) fn admit_named_object_open(
        &mut self,
        caller: NativeHandleCaller,
        kind: u8,
        attributes: u32,
        root: usize,
        path: &[u8],
    ) -> Result<usize, u32> {
        let NamedDirectoryAdmission::Existing(index) = self.admit_named_object_directory(
            caller, root, path, kind != OBJ_KIND_SYMBOLIC_LINK,
            name_ignores_case(kind, attributes), attributes, false)? else {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        };
        let entry = &self.obj_ns[index];
        admit_named_open(Some((entry.kind, entry.identity)), kind)?;
        Ok(index)
    }

    /// Insert a new name into the Directory that admitted it.
    pub(super) fn publish_object_name(
        &mut self,
        name: &NewObjectName,
        kind: u8,
        permanent: bool,
    ) -> Result<usize, u32> {
        // The name resolved to nothing, but its leaf may be a symbolic link to a missing target.
        if self.obj_child_case(name.parent, name.leaf, name.ignores_case).is_some() {
            return Err(0xC000_0035); // STATUS_OBJECT_NAME_COLLISION
        }
        self.obj_ns.push_kind(name.leaf, name.parent, kind, &[], permanent)
            .ok_or(nt_process::STATUS_INSUFFICIENT_RESOURCES)
    }

    /// The descriptor row is reserved before the name exists, so a named object is never visible
    /// without it.
    pub(super) fn publish_named_object(
        &mut self,
        name: &NewObjectName,
        kind: u8,
        permanent: bool,
        descriptor: Vec<u8>,
    ) -> Result<usize, u32> {
        let _durable = allocator::enter_durable();
        self.named_object_security.try_reserve(1)
            .map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
        self.obj_ns.try_reserve(1)
            .map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
        let index = self.publish_object_name(name, kind, permanent)?;
        let identity = self.obj_ns[index].identity;
        self.named_object_security.push((identity, descriptor));
        Ok(index)
    }

    /// Forget a retired object's descriptor. Unnamed objects have none.
    pub(super) fn drop_named_object_security(&mut self, identity: u64) {
        self.named_object_security.retain(|(owned, _)| *owned != identity);
    }

    /// The open service of an existing object: `(namespace index, granted access)`.
    pub(super) fn open_named_object(
        &mut self,
        kind: u8,
        desired_access: u32,
        attributes: u32,
        root: usize,
        path: &[u8],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<(usize, u32), u32> {
        let caller = self.native_handle_caller(previous_mode)?;
        let index = self.admit_named_object_open(caller, kind, attributes, root, path)?;
        let granted = self.authorize_named_object_open(caller, index, desired_access, path)?;
        Ok((index, granted))
    }

    /// `ObCheckObjectAccess` of the existing object at namespace `index`, opened by `name`, as
    /// `caller`. Returns the access the handle carries; a refusal is traced first.
    pub(super) fn authorize_named_object_open(
        &mut self,
        caller: NativeHandleCaller,
        index: usize,
        desired_access: u32,
        name: &[u8],
    ) -> Result<u32, u32> {
        let (object, descriptor) = self.named_object_descriptor(index)?;
        let descriptor = descriptor.ok_or(nt_process::STATUS_INVALID_HANDLE)?.to_vec();
        let result = authorize_named_object_open(
            object, &self.pm, &mut self.token_store, caller, &descriptor, desired_access,
        )?;
        if result.granted() {
            return Ok(result.granted_access);
        }
        self.trace_access_denied(
            match object {
                NamedObjectType::Event => DeniedObject::Event,
                NamedObjectType::Timer => DeniedObject::Timer,
                NamedObjectType::Semaphore => DeniedObject::Semaphore,
                NamedObjectType::Mutant => DeniedObject::Mutant,
                NamedObjectType::IoCompletion => DeniedObject::IoCompletion,
                NamedObjectType::Port => DeniedObject::Port,
                NamedObjectType::SymbolicLink => DeniedObject::SymbolicLink,
                NamedObjectType::Section => DeniedObject::Section,
            },
            name.iter().map(|&byte| u16::from(byte)),
            desired_access,
            result.granted_access,
            result.status,
        );
        Err(result.status)
    }

    /// The type and stored descriptor of the object at namespace `index`: no descriptor for an
    /// unnamed object, an error for a named one whose descriptor is missing.
    pub(super) fn named_object_descriptor(
        &self,
        index: usize,
    ) -> Result<(NamedObjectType, Option<&[u8]>), u32> {
        let entry = self.obj_ns.get(index).filter(|entry| entry.is_live())
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let object = named_object_type(entry.kind).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        match self.named_object_security.iter().find(|(owned, _)| *owned == entry.identity) {
            Some((_, descriptor)) => Ok((object, Some(descriptor))),
            None if entry.parent == OBJ_PARENT_ANONYMOUS => Ok((object, None)),
            None => Err(nt_process::STATUS_INVALID_HANDLE),
        }
    }

    /// The type and namespace index behind an Event, timer, semaphore, mutant, symbolic link or
    /// completion port handle. The index is `None` when the object is gone; other objects are not named here.
    pub(super) fn named_handle_target(
        &self,
        object: HandleObject,
    ) -> Option<(NamedObjectType, Option<usize>)> {
        match object {
            HandleObject::Event(id) => Some((
                NamedObjectType::Event,
                self.event_objects.snapshot(nt_kernel_exec::EventObjectId(id)).ok()
                    .and_then(|snapshot| usize::try_from(snapshot.native_identity).ok()),
            )),
            HandleObject::IoCompletion(id) => Some((
                NamedObjectType::IoCompletion,
                self.obj_ns.iter().position(|entry| entry.is_live()
                    && entry.kind == OBJ_KIND_IO_COMPLETION && entry.payload == u64::from(id)),
            )),
            HandleObject::Opaque(tag) => Self::opaque_object_namespace_index(tag)
                .and_then(|(kind, index)| Some((named_object_type(kind)?, Some(index)))),
            _ => None,
        }
    }

    /// The stored descriptor lookup behind such a handle. Other opaque handles are not assessed
    /// yet.
    pub(super) fn named_handle_security(
        &self,
        object: HandleObject,
    ) -> DuplicateSecurity<Result<&[u8], u32>> {
        let Some((object, index)) = self.named_handle_target(object) else {
            return DuplicateSecurity::Unassessed;
        };
        let descriptor = index.ok_or(nt_process::STATUS_INVALID_HANDLE)
            .and_then(|index| self.named_object_descriptor(index))
            .and_then(|(found, descriptor)| if found == object { Ok(descriptor) }
                else { Err(nt_process::STATUS_INVALID_HANDLE) });
        DuplicateSecurity::Named(object, descriptor.transpose())
    }
}
