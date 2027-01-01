//! `NtCreateDebugObject`: the Dbgk `DEBUG_OBJECT` creation service (`ntoskrnl/dbgk/dbgkobj.c`).
//!
//! DebugObject is a `SecurityRequired` type (`dbgkobj.c:1515`): `ObInsertObject` assigns its
//! descriptor from the ObjectAttributes descriptor, the parent directory of a named object and
//! the caller's defaults before a name or handle publishes it. An existing debug object is
//! opened only through `ObCheckObjectAccess` against that descriptor. `DbgkpCloseObject` runs on
//! the last handle; a permanent name keeps the inactive body reachable.

use super::*;
use crate::access_denial_trace::DeniedObject;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const STATUS_OBJECT_NAME_EXISTS: u32 = 0x4000_0000;
const OBJ_OPENIF: u32 = 0x0000_0080;

impl ExecNtHandler {
    /// NtCreateDebugObject(*DebugHandle[R10]=args[0], DesiredAccess, *OA[R8]=args[2], Flags).
    pub(super) unsafe fn nt_create_debug_object(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;

        let out = args[0];
        if out == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        if out & 7 != 0 {
            return 0x8000_0002; // STATUS_DATATYPE_MISALIGNMENT
        }
        if !self.probe_event_output(out, 8) {
            return STATUS_ACCESS_VIOLATION;
        }
        let Some(pid) = self.pm_pid_for_pi(self.pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        let desired_access = nt_ulong_arg(args[1]);
        let flags = nt_ulong_arg(args[3]);
        if flags & !nt_process::dbgk::DBGK_ALL_FLAGS != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let captured = match args[2] {
            0 => None,
            address => match self.capture_named_object_attributes(address) {
                Ok(captured) => Some(captured),
                Err(status) => return status,
            },
        };
        if let Some(captured) = captured.as_ref() {
            if let Err(status) = self.admit_created_object_attributes(captured, previous_mode) {
                return status;
            }
        }

        let mut namespace = None;
        let mut permanent = false;
        if let Some(captured) = captured.as_ref() {
            permanent = captured.attributes & OBJ_PERMANENT != 0;
            if let Some(path) = captured.path() {
                let (root, path) = match self.event_root_and_path(captured.root, path) {
                    Ok(value) => value,
                    Err(status) => return status,
                };
                let admission = self.native_handle_caller(previous_mode).and_then(|caller| self
                    .admit_named_object_create(caller, OBJ_KIND_DEBUG_OBJECT, captured.attributes, root, path));
                match admission {
                    Err(status) => return status,
                    Ok(named_objects::NamedObjectCreate::Open(index)) => {
                        return self.open_existing_named_debug_object(
                            index,
                            path,
                            desired_access,
                            previous_mode,
                            out,
                        );
                    }
                    Ok(named_objects::NamedObjectCreate::Insert(name)) => namespace = Some(name),
                }
            }
        }

        let creator_address = captured
            .as_ref()
            .map_or(0, |captured| captured.security_descriptor);
        let descriptor = match self.assign_created_debug_object_security(
            creator_address,
            namespace.as_ref().map(|name| name.parent_descriptor.as_slice()),
            previous_mode,
        ) {
            Ok(descriptor) => descriptor,
            Err(status) => return status,
        };
        let object = match self.pm.create_debug_object(flags) {
            Ok(object) => object,
            Err(status) => return status,
        };
        self.pm
            .insert_debug_object_security(object, descriptor)
            .expect("a newly created debug object accepts its assigned descriptor");
        // DebugObject->EventsPresent: a REAL notification dispatcher object. This is an
        // internal dispatcher event, not an object-manager namespace entry, because no user
        // handle or named-open path exists for this KEVENT.
        let Some(index) = self.obj_create_internal_dispatcher_event(false, false) else {
            self.pm.destroy_debug_object(object);
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        if let Some(o) = self.pm.debug_object_mut(object) {
            o.host_event = index + 1;
        }
        let namespace_index = match namespace.as_ref() {
            Some(name) => {
                let index = match self.publish_object_name(name, OBJ_KIND_DEBUG_OBJECT, permanent) {
                    Ok(index) => index,
                    Err(status) => {
                        self.pm.destroy_debug_object(object);
                        return status;
                    }
                };
                self.obj_ns[index].payload = u64::from(object);
                Some(index)
            }
            None => None,
        };
        // ObInsertObject grants the creator its mapped request without an access check.
        let access = nt_process::dbgk::map_debug_object_access(desired_access);
        let Ok(handle) =
            self.insert_process_handle(pid, nt_process::HandleObject::DebugObject(object), access)
        else {
            if let Some(index) = namespace_index {
                self.obj_ns[index].unlink();
            }
            self.pm.destroy_debug_object(object);
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        if !self.xas_write_u64(out, handle as u64) {
            self.close_current_handle(handle as u64);
            return STATUS_ACCESS_VIOLATION;
        }
        DBGK_OBJECTS_CREATED.fetch_add(1, Ordering::Relaxed);
        0
    }

    /// An OPENIF create admitted the debug object `path` already names at namespace `index`: it is
    /// an open, checked against that object's descriptor.
    unsafe fn open_existing_named_debug_object(
        &mut self,
        index: usize,
        path: &[u8],
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        out: u64,
    ) -> u32 {
        let object = self.obj_ns[index].payload as nt_process::dbgk::DebugObjectId;
        let Some(pid) = self.pm_pid_for_pi(self.pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        let granted =
            match self.authorize_debug_object_open(object, desired_access, previous_mode, path) {
                Ok(granted) => granted,
                Err(status) => return status,
            };
        let handle = match self.insert_process_handle(
            pid,
            nt_process::HandleObject::DebugObject(object),
            granted,
        ) {
            Ok(handle) => handle,
            Err(status) => return status,
        };
        if !self.xas_write_u64(out, handle as u64) {
            self.close_current_handle(handle as u64);
            return STATUS_ACCESS_VIOLATION;
        }
        STATUS_OBJECT_NAME_EXISTS
    }

    /// NtCreateDebugObject's `SeAssignSecurity` as the calling thread at `previous_mode`: the
    /// ObjectAttributes descriptor at `creator_address`, the `parent` Directory's descriptor for a
    /// named object, and the caller's defaults.
    fn assign_created_debug_object_security(
        &mut self,
        creator_address: u64,
        parent: Option<&[u8]>,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<Vec<u8>, u32> {
        let _durable = allocator::enter_durable();
        let creator = match creator_address {
            0 => None,
            address => Some(self.capture_named_creator_security_descriptor(address)?),
        };
        let caller = self.native_handle_caller(previous_mode)?;
        nt_user_host::ps_object_security::assign_debug_object_security(
            &self.pm,
            &mut self.token_store,
            caller,
            creator.as_deref(),
            parent,
        )
    }

    /// `ObCheckObjectAccess` of existing debug object `object`, opened by `name` (empty for a
    /// pointer open), as the calling thread at `previous_mode`. Returns the access the handle
    /// carries; a refusal is traced first.
    pub(super) fn authorize_debug_object_open(
        &mut self,
        object: nt_process::dbgk::DebugObjectId,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        name: &[u8],
    ) -> Result<u32, u32> {
        let caller = self.native_handle_caller(previous_mode)?;
        let result = nt_user_host::ps_object_security::authorize_debug_object_open(
            &self.pm,
            &mut self.token_store,
            caller,
            object,
            desired_access,
        )?;
        if result.granted() {
            return Ok(result.granted_access);
        }
        self.trace_access_denied(
            DeniedObject::DebugObject,
            name.iter().map(|&byte| u16::from(byte)),
            desired_access,
            result.granted_access,
            result.status,
        );
        Err(result.status)
    }

    /// The namespace entry naming debug object `object`, if it has one.
    pub(super) fn debug_object_namespace_index(
        &self,
        object: nt_process::dbgk::DebugObjectId,
    ) -> Option<usize> {
        self.obj_ns.iter().position(|entry| {
            entry.is_live()
                && entry.kind == OBJ_KIND_DEBUG_OBJECT
                && entry.payload == u64::from(object)
        })
    }

    /// `DbgkpCloseObject` for the last handle of `object`, after its blocked reporters and PEB
    /// marks are released. A permanent name keeps the inactive body; otherwise the name and the
    /// body go together.
    pub(super) fn close_last_debug_object_handle(
        &mut self,
        object: nt_process::dbgk::DebugObjectId,
    ) {
        // A thread that still waits for an event finds the object gone (`DebuggerInactive`).
        let event = self.pm.debug_object(object).map_or(0, |object| object.host_event);
        let named = self.debug_object_namespace_index(object);
        if let Some(index) = named {
            if self.obj_ns[index].permanent {
                self.pm.close_debug_object(object);
                self.wake_debug_event_waiters(event);
                return;
            }
        }
        if let Some(index) = named {
            self.obj_ns[index].unlink();
        }
        self.pm.destroy_debug_object(object);
        self.wake_debug_event_waiters(event);
    }

    /// Set `EventsPresent`, given as the object's `host_event`.
    fn wake_debug_event_waiters(&mut self, event: u64) {
        if event != 0 {
            let _ = self.events.set_existing(event - 1);
            // SAFETY: the handler runs on the root thread, which owns the wait table.
            unsafe { wait_wake_dispatcher_set(self) };
        }
    }
}
