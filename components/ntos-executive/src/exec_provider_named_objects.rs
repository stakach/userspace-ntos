//! Named objects opened on behalf of a kernel driver, whose handles may live in System's table.

use super::*;
use nt_process::native_handle::{NativeHandleCaller, KERNEL_HANDLE_TAG, OBJ_KERNEL_HANDLE};
use nt_process::{HandleObject, ProcessId, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER};

/// The name lookup reads this one. Attributes this path does not carry out are refused.
const OBJ_CASE_INSENSITIVE: u32 = 0x40;

impl ExecNtHandler {
    /// The table a handle for `caller` goes into.
    fn provider_handle_table(
        &self,
        caller: NativeHandleCaller,
        attributes: u32,
    ) -> Result<ProcessId, u32> {
        self.pm.validate_native_handle_caller(caller)?;
        if attributes & !(OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE) != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if attributes & OBJ_KERNEL_HANDLE == 0 {
            return Ok(caller.effective_process());
        }
        if caller.mode() != nt_types::AccessMode::KernelMode {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let system = self.pm.initial_system_identity().ok_or(STATUS_INVALID_HANDLE)?;
        Ok(system.process_id())
    }

    fn provider_open_named_object(
        &mut self,
        caller: NativeHandleCaller,
        kind: u8,
        access: u32,
        attributes: u32,
        root: u64,
        name: &[u8],
    ) -> Result<(usize, u32), u32> {
        let (root, path) = self.native_directory_root_and_path(caller, root, name)?;
        let index = self.admit_named_object_open(caller, kind, attributes, root, path)?;
        let granted = self.authorize_named_object_open(caller, index, access, path)?;
        Ok((index, granted))
    }

    pub(crate) fn provider_open_named_event(
        &mut self,
        caller: NativeHandleCaller,
        access: u32,
        attributes: u32,
        root: u64,
        name: &[u8],
    ) -> Result<u64, u32> {
        let table = self.provider_handle_table(caller, attributes)?;
        let (index, granted) = self.provider_open_named_object(
            caller, OBJ_KIND_EVENT, access, attributes, root, name)?;
        let system = self.pm.initial_system_identity().ok_or(STATUS_INVALID_HANDLE)?;
        // Owner of the executive's Event record, should this be its first handle.
        let owner = nt_kernel_exec::EventObjectOwner::new(
            u64::from(system.process_id()), system.thread().generation());
        self.mint_event_handle_for_owner(
            index, granted, owner, table, attributes & OBJ_KERNEL_HANDLE != 0, attributes)
            .ok_or(nt_process::STATUS_INSUFFICIENT_RESOURCES)
    }

    pub(crate) fn provider_open_symbolic_link(
        &mut self,
        caller: NativeHandleCaller,
        access: u32,
        attributes: u32,
        root: u64,
        name: &[u8],
    ) -> Result<u64, u32> {
        let table = self.provider_handle_table(caller, attributes)?;
        let (index, granted) = self.provider_open_named_object(
            caller, OBJ_KIND_SYMBOLIC_LINK, access, attributes, root, name)?;
        let tag = Self::object_namespace_handle_tag(OBJ_KIND_SYMBOLIC_LINK, index)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let handle = self.insert_requested_handle(
            table, HandleObject::Opaque(tag), granted, attributes)?;
        let kernel = if attributes & OBJ_KERNEL_HANDLE != 0 { KERNEL_HANDLE_TAG } else { 0 };
        Ok(u64::from(handle) | kernel)
    }

    /// The target of the symbolic link behind `handle`, without following it.
    pub(crate) fn provider_symbolic_link_target(
        &self,
        caller: NativeHandleCaller,
        handle: u64,
    ) -> Result<&[u8], u32> {
        const MISMATCH: u32 = nt_process::native_handle::STATUS_OBJECT_TYPE_MISMATCH;
        let HandleObject::Opaque(tag) =
            self.pm.inspect_native_close_target(caller, handle)?.object()
        else {
            return Err(MISMATCH);
        };
        let Some((OBJ_KIND_SYMBOLIC_LINK, index)) = Self::opaque_object_namespace_index(tag) else {
            return Err(MISMATCH);
        };
        self.obj_ns.get(index).filter(|entry| entry.is_live())
            .map(|entry| entry.target())
            .ok_or(STATUS_INVALID_HANDLE)
    }
}
