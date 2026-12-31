//! `NtCreatePrivateNamespace`, `NtOpenPrivateNamespace` and `NtDeletePrivateNamespace`.
//! `nt_object_manager::private_namespace` owns the boundary rules; the directory itself is opened
//! like any other.

use super::*;
use nt_object_manager::private_namespace::{boundary_bytes, Boundary, BoundaryError};

const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const DELETE: u32 = 0x0001_0000;

pub(super) fn boundary_status(error: BoundaryError) -> u32 {
    match error {
        BoundaryError::Invalid => STATUS_INVALID_PARAMETER,
        BoundaryError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
    }
}

impl ExecNtHandler {
    /// The header is read once: a size the caller changes meanwhile makes the copy invalid.
    unsafe fn capture_boundary(&mut self, address: u64) -> Result<Boundary, u32> {
        if address == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let header = self.capture_user::<16>(address)?;
        let length = boundary_bytes(&header).map_err(boundary_status)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        bytes.resize(length, 0);
        self.process_memory_read_status(self.pi, address, &mut bytes)?;
        Boundary::from_captured(bytes).map_err(boundary_status)
    }

    /// NtCreate/OpenPrivateNamespace(*Handle, DesiredAccess, *ObjectAttributes, *Boundary).
    pub(super) unsafe fn nt_private_namespace_service(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
        create: bool,
    ) -> u32 {
        let out = args[0];
        if out & 7 != 0 {
            return 0x8000_0002; // STATUS_DATATYPE_MISALIGNMENT
        }
        if let Err(status) = self.probe_copy_output(self.pi, out, 8) {
            return status;
        }
        let captured = match self.capture_named_object_attributes(args[2]) {
            Ok(captured) if captured.path().is_some() => return STATUS_OBJECT_NAME_INVALID,
            Ok(captured) => captured,
            Err(status) => return status,
        };
        // The boundary outlives this call as the namespace's key.
        let boundary = {
            let _durable = allocator::enter_durable();
            match self.capture_boundary(args[3]) {
                Ok(boundary) => boundary,
                Err(status) => return status,
            }
        };
        let caller = match self.native_handle_caller(previous_mode) {
            Ok(caller) => caller,
            Err(status) => return status,
        };
        if self.pending_native_directory_open_transfer.is_some() {
            return nt_status::NtStatus::DEVICE_BUSY.raw() as u32;
        }
        let mut reference = match self.pm.reference_native_syscall_requestor(caller) {
            Ok(reference) => reference,
            Err(status) => return status,
        };
        let reserved = match self.reserve_private_namespace_open(
            boundary, &captured, caller, nt_ulong_arg(args[1]), create,
        ) {
            Ok(reserved) => reserved,
            Err(status) => {
                reference.release(&mut self.pm)
                    .expect("unsubmitted private namespace requestor reference");
                return status;
            }
        };
        self.pending_native_directory_open_transfer = Some(
            crate::native_directory_open_work::PendingNativeDirectoryOpen::new(
                reserved, reference, caller, self.pi, self.current_tid, self.current_badge, out,
            ),
        );
        STATUS_PENDING
    }

    /// NtDeletePrivateNamespace(Handle): free the boundary. The directory lives on until its last
    /// handle closes.
    pub(super) fn nt_delete_private_namespace(
        &mut self,
        handle: u64,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        let identity = self.native_handle_caller(previous_mode)
            .and_then(|caller| self.pm.lookup_native_object_directory_handle(caller, handle, DELETE));
        match identity {
            Ok(identity) if self.private_namespaces.remove(identity) => 0,
            Ok(_) => STATUS_OBJECT_NAME_NOT_FOUND,
            Err(status) => status,
        }
    }
}
