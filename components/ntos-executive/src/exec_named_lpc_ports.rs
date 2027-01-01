//! Named LPC port security and names (#753). ReactOS `LpcpCreatePort` inserts a port with
//! `ObInsertObject`, and `NtSecureConnectPort` references it by name for `PORT_CONNECT`. The LPC
//! broker owns the port itself; the object namespace owns its name and descriptor.
use super::named_objects::{NamedObjectCreate, NewObjectName};
use super::*;
use crate::access_denial_trace::DeniedObject;
use nt_security::NamedObjectType;
use nt_user_host::ps_object_security::{
    assign_named_object_security, assign_system_named_object_security, authorize_port_connect,
};

/// The Port type accepts only OBJ_CASE_INSENSITIVE (`lpc/port.c:58`), so a port is never permanent
/// and a create never opens an existing one.
pub(super) const PORT_INVALID_ATTRIBUTES: u32 = 0x0000_07F2 & !0x0000_0040;

const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;

/// A port name that may be published, and the descriptor the port will have.
pub(super) struct NewLpcPort<'a> {
    name: NewObjectName<'a>,
    descriptor: Vec<u8>,
    /// The broker knows a port by its absolute name in the namespace.
    pub(super) broker_name: Vec<u16>,
}

/// A port that the caller may connect to.
pub(super) struct ConnectablePort {
    pub(super) listen_handle: u64,
    /// The port's own absolute name, by which the broker knows it. The caller's name may lead
    /// here through a symbolic link.
    pub(super) name: Vec<u16>,
}

/// The ASCII form the object namespace uses for `name16`.
pub(super) fn lpc_port_path(
    name16: &[u16],
    path: &mut [u8; NAMED_OBJECT_PATH_CAP],
) -> Result<usize, u32> {
    if name16.is_empty() || name16.len() > path.len() || name16.iter().any(|&unit| unit > 0x7f) {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    for (byte, &unit) in path.iter_mut().zip(name16) {
        *byte = unit as u8;
    }
    Ok(name16.len())
}

impl ExecNtHandler {
    /// `ObInsertObject`'s checks for a port that NtCreatePort names `path` under the Directory
    /// handle `root`, with the ObjectAttributes descriptor at `creator_address`.
    pub(super) fn admit_named_lpc_port<'a>(
        &mut self,
        root: u64,
        path: &'a [u8],
        attributes: u32,
        creator_address: u64,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<NewLpcPort<'a>, u32> {
        let creator = match creator_address {
            0 => None,
            address => Some(self.capture_named_creator_security_descriptor(address)?),
        };
        let caller = self.native_handle_caller(previous_mode)?;
        let (root, path) = self.native_directory_root_and_path(caller, root, path)?;
        let NamedObjectCreate::Insert(name) =
            self.admit_named_object_create(caller, OBJ_KIND_LPC_PORT, attributes, root, path)? else {
            return Err(0xC000_0035); // STATUS_OBJECT_NAME_COLLISION
        };
        let mut absolute = [0u8; NAMED_OBJECT_PATH_CAP];
        let length = self.object_namespace_absolute_name_into(name.parent, name.leaf, &mut absolute)
            .ok_or(STATUS_OBJECT_NAME_INVALID)?;
        let broker_name = absolute[..length].iter().map(|&byte| u16::from(byte)).collect();
        let _durable = allocator::enter_durable();
        let descriptor = assign_named_object_security(NamedObjectType::Port, &self.pm,
            &mut self.token_store, caller, creator.as_deref(), &name.parent_descriptor)?;
        Ok(NewLpcPort { name, descriptor, broker_name })
    }

    /// Name the broker port `handle`. A port that cannot be named is closed again.
    pub(super) fn publish_named_lpc_port(
        &mut self,
        port: NewLpcPort,
        handle: u64,
    ) -> Result<usize, u32> {
        match self.publish_named_object(&port.name, OBJ_KIND_LPC_PORT, false, port.descriptor) {
            Ok(index) => {
                self.obj_ns[index].payload = handle;
                Ok(index)
            }
            Err(status) => {
                if let Some(client) = unsafe { lpc_client() } {
                    let _ = client.close_port(handle);
                }
                Err(status)
            }
        }
    }

    /// Name a port the kernel created during initialization, with the system's default security.
    pub(super) fn provision_kernel_lpc_port(
        &mut self,
        path: &[u8],
        handle: u64,
    ) -> Result<usize, u32> {
        let name = self.admit_kernel_object_name(path)?;
        let descriptor = {
            let _durable = allocator::enter_durable();
            assign_system_named_object_security(NamedObjectType::Port, &self.pm,
                &mut self.token_store, None, &name.parent_descriptor)?
        };
        self.publish_named_lpc_port(
            NewLpcPort { name, descriptor, broker_name: Vec::new() }, handle)
    }

    /// `NtSecureConnectPort`'s `ObReferenceObjectByName(.., PORT_CONNECT, ..)`: the port that
    /// `name16` leads to, which the caller may connect to. The reference has no attributes, so
    /// the name is compared exactly (`lpc/connect.c:245`).
    pub(super) fn authorize_lpc_port_connect(
        &mut self,
        name16: &[u16],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<ConnectablePort, u32> {
        let mut path = [0u8; NAMED_OBJECT_PATH_CAP];
        let length = lpc_port_path(name16, &mut path)?;
        let caller = self.native_handle_caller(previous_mode)?;
        let (root, path) = self.native_directory_root_and_path(caller, 0, &path[..length])?;
        let index = self.admit_named_object_open(caller, OBJ_KIND_LPC_PORT, 0, root, path)?;
        let (_, descriptor) = self.named_object_descriptor(index)?;
        let descriptor = descriptor.ok_or(nt_process::STATUS_INVALID_HANDLE)?.to_vec();
        let result = authorize_port_connect(&self.pm, &mut self.token_store, caller, &descriptor)?;
        if !result.granted() {
            self.trace_access_denied(DeniedObject::Port, name16.iter().copied(),
                nt_security::PORT_CONNECT, result.granted_access, result.status);
            return Err(result.status);
        }
        let mut absolute = [0u8; NAMED_OBJECT_PATH_CAP];
        let length = self.object_namespace_path_exact(index, &mut absolute)
            .ok_or(STATUS_OBJECT_NAME_INVALID)?;
        Ok(ConnectablePort {
            listen_handle: self.obj_ns[index].payload,
            name: absolute[..length].iter().map(|&byte| u16::from(byte)).collect(),
        })
    }

    /// Retire the name of every port whose last handle the broker has closed. A port that cannot
    /// be queried for any other reason keeps its name.
    pub(super) fn retire_closed_lpc_port_names(&mut self) {
        let Some(client) = (unsafe { lpc_client() }) else { return };
        for index in 0..self.obj_ns.len() {
            let entry = &self.obj_ns[index];
            if !entry.is_live() || entry.kind != OBJ_KIND_LPC_PORT || entry.payload == 0 {
                continue;
            }
            if !matches!(client.query_handle(entry.payload),
                Err(status) if status == nt_status::NtStatus::INVALID_HANDLE) {
                continue;
            }
            self.drop_named_object_security(self.obj_ns[index].identity);
            self.retire_namespace_slot(index);
        }
    }
}
