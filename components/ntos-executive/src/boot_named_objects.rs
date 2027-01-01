//! Symbolic links that a driver opens before the executive's handler is live.
//!
//! A system-start driver runs then, and bootstrap still owns the namespace and the handle tables.
//! The handler takes both over with their indices, so a handle that is opened here stays good.
//! Only links that a last close does not delete are served: deleting one is the handler's work.

use crate::exec_handler::provider_named_objects::provider_handle_table;
use crate::*;
use nt_process::native_handle::{
    NativeHandleCaller, KERNEL_HANDLE_TAG, OBJ_KERNEL_HANDLE, STATUS_OBJECT_TYPE_MISMATCH,
};
use nt_process::{HandleObject, STATUS_INVALID_HANDLE};
use nt_security::NamedObjectType;
use nt_user_host::named_object_admission::admit_named_open;

const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
const STATUS_DEVICE_NOT_READY: u32 = 0xC000_00A3;

/// The permanent link at `path`. Kernel mode traverses every Directory.
fn find_link(namespace: &ObjectNamespace, path: &[u8]) -> Result<usize, u32> {
    let walk = |path: &[u8], follow| namespace.resolve(path, 0, follow, true, |_| Ok(()));
    let Some(index) = walk(path, false)? else {
        let parent = path.rsplitn(2, |&byte| byte == b'\\').nth(1).unwrap_or(&[]);
        return Err(match walk(parent, true)? {
            Some(parent) if namespace[parent].kind == OBJ_KIND_DIRECTORY => {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
            Some(_) => STATUS_OBJECT_TYPE_MISMATCH,
            None => STATUS_OBJECT_PATH_NOT_FOUND,
        });
    };
    let entry = &namespace[index];
    admit_named_open(Some((entry.kind, entry.identity)), OBJ_KIND_SYMBOLIC_LINK)?;
    if entry.permanent { Ok(index) } else { Err(STATUS_DEVICE_NOT_READY) }
}

fn link_index(object: HandleObject) -> Option<usize> {
    let HandleObject::Opaque(tag) = object else { return None };
    match ExecNtHandler::opaque_object_namespace_index(tag) {
        Some((OBJ_KIND_SYMBOLIC_LINK, index)) => Some(index),
        _ => None,
    }
}

pub(crate) unsafe fn open_symbolic_link(
    caller: NativeHandleCaller,
    access: u32,
    attributes: u32,
    root: u64,
    name: &[u8],
) -> Result<u64, u32> {
    if caller.mode() != nt_types::AccessMode::KernelMode {
        return Err(STATUS_DEVICE_NOT_READY);
    }
    if root != 0 {
        // Nobody can have opened a Directory yet.
        return Err(STATUS_INVALID_HANDLE);
    }
    if name.first() != Some(&b'\\') {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let index = dispatcher_bootstrap::with_object_namespace(|namespace| find_link(namespace, name))??;
    let tag = ExecNtHandler::object_namespace_handle_tag(OBJ_KIND_SYMBOLIC_LINK, index)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let granted = NamedObjectType::SymbolicLink.creator_access(access);
    let handle = ps_bootstrap::with_process_manager(|pm| {
        let table = provider_handle_table(pm, caller, attributes)?;
        pm.insert_handle_for_attributes(table, HandleObject::Opaque(tag), granted, attributes)
    })?;
    let kernel = if attributes & OBJ_KERNEL_HANDLE != 0 { KERNEL_HANDLE_TAG } else { 0 };
    Ok(u64::from(handle) | kernel)
}

/// The target of the link behind `handle`, without following it.
pub(crate) unsafe fn symbolic_link_target(
    caller: NativeHandleCaller,
    handle: u64,
) -> Result<alloc::vec::Vec<u8>, u32> {
    let object = ps_bootstrap::with_process_manager(|pm| {
        pm.inspect_native_close_target(caller, handle).map(|target| target.object())
    })?;
    let index = link_index(object).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
    dispatcher_bootstrap::with_object_namespace(|namespace| {
        namespace.get(index).filter(|entry| entry.is_live()).map(|entry| entry.target().to_vec())
    })?
    .ok_or(STATUS_INVALID_HANDLE)
}

/// Whether closing a handle to `object` needs nothing beyond its table.
pub(crate) unsafe fn is_permanent_link(object: HandleObject) -> bool {
    link_index(object).is_some_and(|index| {
        dispatcher_bootstrap::with_object_namespace(|namespace| {
            namespace.get(index).is_some_and(|entry| entry.is_live() && entry.permanent)
        })
        .unwrap_or(false)
    })
}
