//! I/O completion-port binding and packet delivery for every File, hosted or local. The shared
//! File-completion table is the one owner of bindings and notification modes; local FILE_OBJECTs
//! enter it on their first binding and leave it when their filesystem destroys them.

use super::*;
use nt_io_completion::{FileCompletionDomain, FileCompletionId, FileIoMode};

const IO_COMPLETION_MODIFY_STATE: u32 = 0x2;
const FILE_COMPLETION_INFORMATION: u32 = 30;
const FILE_IO_COMPLETION_NOTIFICATION_INFORMATION: u32 = 41;

impl ExecNtHandler {
    /// FileCompletionInformation on a hosted File: bind it to the port named in `payload`,
    /// holding one port reference for as long as the binding lives.
    pub(super) fn bind_file_completion_port(&mut self, file_id: u64, payload: &[u8]) -> u32 {
        if payload.len() < 16 {
            return nt_fs::STATUS_INFO_LENGTH_MISMATCH;
        }
        if let Err(status) = self.file_completion.can_associate(file_id) {
            return status;
        }
        let binding = match self.retain_completion_port(payload) {
            Ok(binding) => binding,
            Err(status) => return status,
        };
        match self.file_completion.associate(file_id, binding) {
            Ok(()) => nt_io_completion::STATUS_SUCCESS,
            Err(status) => {
                self.release_io_completion_reference(binding.port_id);
                status
            }
        }
    }

    /// The binding a FileCompletionInformation payload names, holding one reference on its
    /// port. The caller hands that reference to the binding or releases it.
    fn retain_completion_port(
        &mut self,
        payload: &[u8],
    ) -> Result<nt_io_completion::FileCompletionBinding, u32> {
        let port_handle = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        let key_context = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        let port_id = self.io_completion_id_for(port_handle, IO_COMPLETION_MODIFY_STATE)?;
        self.io_completion_ports.retain(port_id)?;
        Ok(nt_io_completion::FileCompletionBinding {
            port_id,
            key_context,
        })
    }

    /// FileCompletionInformation on a local FILE_OBJECT. The port is resolved before the
    /// object is admitted to the table, so a refused call leaves no entry behind.
    unsafe fn bind_local_file_completion_port(
        &mut self,
        route: LocalByteLockRoute,
        payload: &[u8],
    ) -> u32 {
        let file = route.file_object.completion_id();
        let io_mode = local_file_io_mode(route);
        if io_mode.is_synchronous() || self.file_completion.binding(file).is_some() {
            return nt_fs::STATUS_INVALID_PARAMETER;
        }
        self.release_retired_local_completion_bindings();
        let binding = match self.retain_completion_port(payload) {
            Ok(binding) => binding,
            Err(status) => return status,
        };
        let admitted = match self
            .file_completion
            .associate_local_file(file, io_mode, binding)
        {
            Ok(admitted) => admitted,
            Err(status) => {
                self.release_io_completion_reference(binding.port_id);
                return status;
            }
        };
        if admitted {
            if let Err(status) = self.announce_local_completion_owner(route.file_object) {
                self.file_completion
                    .release_file(file)
                    .expect("unannounced local completion entry disappeared");
                self.release_io_completion_reference(binding.port_id);
                return status;
            }
        }
        nt_fs::STATUS_SUCCESS
    }

    /// Classes 30 and 41 on a local FILE_OBJECT, applied inside the local SET's retained
    /// delivery so its IOSB, File signal and event complete exactly like every other class.
    pub(super) unsafe fn set_local_file_completion_information(
        &mut self,
        route: LocalByteLockRoute,
        information_class: u32,
        payload: &[u8],
    ) -> Option<u32> {
        let file = route.file_object.completion_id();
        Some(match information_class {
            FILE_COMPLETION_INFORMATION if payload.len() < 16 => nt_fs::STATUS_INFO_LENGTH_MISMATCH,
            FILE_COMPLETION_INFORMATION => self.bind_local_file_completion_port(route, payload),
            FILE_IO_COMPLETION_NOTIFICATION_INFORMATION if payload.len() < 4 => {
                nt_fs::STATUS_INFO_LENGTH_MISMATCH
            }
            FILE_IO_COMPLETION_NOTIFICATION_INFORMATION => {
                let flags = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                // Synchronous Files have already been refused before SET admission.
                // No recognized bits means no change, even on an already bound File.
                if flags & nt_io_completion::FILE_IO_COMPLETION_NOTIFICATION_VALID_FLAGS == 0 {
                    nt_fs::STATUS_SUCCESS
                } else {
                    match self.admit_local_file_for_modes(route) {
                        Ok(()) => match self.file_completion.set_notification_modes(file, flags) {
                            Ok(_) => nt_fs::STATUS_SUCCESS,
                            Err(status) => status,
                        },
                        Err(status) => status,
                    }
                }
            }
            _ => return None,
        })
    }

    /// Admit a local FILE_OBJECT for notification modes on their first use, announcing it to
    /// its filesystem so the object's destruction releases the entry.
    unsafe fn admit_local_file_for_modes(&mut self, route: LocalByteLockRoute) -> Result<(), u32> {
        let file = route.file_object.completion_id();
        if self.file_completion.notification_modes(file).is_ok() {
            return Ok(());
        }
        let io_mode = local_file_io_mode(route);
        self.release_retired_local_completion_bindings();
        self.file_completion.insert_local_file(file, io_mode)?;
        if let Err(status) = self.announce_local_completion_owner(route.file_object) {
            self.file_completion
                .release_file(file)
                .expect("unannounced local completion entry disappeared");
            return Err(status);
        }
        Ok(())
    }

    /// A local File enters the completion table lazily. Only a live, retained
    /// File without an entry has the initial zero modes. Neither user write
    /// may cause us to resolve a replacement handle for release.
    pub(super) unsafe fn query_local_file_notification_modes(
        &mut self,
        handle: u64,
        iosb: u64,
        output: u64,
    ) -> u32 {
        let file = match self.local_file_io_route_for(handle) {
            Ok(Some(route)) => route.file_object,
            Ok(None) => return nt_fs::STATUS_INVALID_HANDLE,
            Err(status) => return status,
        };
        if let Err(status) = self.retain_local_file_io_reference(file) {
            return status;
        }
        let flags = match self.file_completion.notification_modes(file.completion_id()) {
            Ok(flags) => flags,
            Err(nt_fs::STATUS_INVALID_HANDLE) => 0,
            Err(status) => {
                self.release_local_file_io_reference(file);
                return status;
            }
        };
        let delivered = self.xas_try_write_buf(output, &flags.to_le_bytes())
            && self.write_current_iosb(iosb, nt_fs::STATUS_SUCCESS, 4);
        self.release_local_file_io_reference(file);
        if delivered {
            nt_fs::STATUS_SUCCESS
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    unsafe fn announce_local_completion_owner(
        &mut self,
        file_object: LocalFileObject,
    ) -> Result<(), u32> {
        match file_object {
            LocalFileObject::ReadonlyFile(object_id) => {
                self.readonly_file_opens.bind_completion_owner(object_id)
            }
            LocalFileObject::Overlay(file_id) => crate::writable_fs::bind_completion_owner(file_id),
        }
    }

    /// Release the completion entries of local FILE_OBJECTs their filesystems destroyed. The
    /// bound port loses its reference; closing a File never queues a packet.
    pub(super) unsafe fn release_retired_local_completion_bindings(&mut self) {
        let retired = self
            .readonly_file_opens
            .take_retired_completion_bindings()
            .into_iter()
            .map(FileCompletionId::local_readonly)
            .chain(
                crate::writable_fs::take_retired_completion_bindings()
                    .into_iter()
                    .map(FileCompletionId::local_overlay),
            );
        for file in retired {
            let release = self
                .file_completion
                .release_file(file)
                .expect("retired local File lost its completion entry");
            if let Some(port_id) = release.port_id {
                self.release_io_completion_reference(port_id);
            }
        }
    }

    /// Queue the completion packet `pending` owes its File's port, if the File is bound and its
    /// notification modes and the operation do not suppress it. The caller publishes the IOSB
    /// first.
    pub(crate) fn post_pending_file_completion_packet(
        &mut self,
        pending: nt_io_manager::PendingFileIo,
        status: u32,
        information: u64,
    ) -> u32 {
        let packet = pending.completion_packet(status, information);
        if packet.file.domain != FileCompletionDomain::Hosted
            && self
                .file_completion
                .notification_modes(packet.file)
                .is_err()
        {
            // A local FILE_OBJECT that never entered the table has no port.
            return nt_fs::STATUS_SUCCESS;
        }
        self.post_file_completion_packet(
            packet.file,
            packet.apc_context,
            packet.status,
            packet.information,
            packet.completed_inline,
            packet.suppressed,
        )
    }

    /// Whether a File with an APC routine would also owe a port packet: NT refuses that pair.
    pub(super) fn local_apc_conflicts_with_port(
        &self,
        file_object: LocalFileObject,
        apc_routine: u64,
    ) -> bool {
        apc_routine != 0
            && self
                .file_completion
                .binding(file_object.completion_id())
                .is_some()
    }

    /// Whether a local operation completing without an APC owes its File's port a packet.
    pub(super) fn local_operation_publishes_iocp(
        &self,
        file_object: LocalFileObject,
        apc_routine: u64,
    ) -> bool {
        apc_routine == 0
            && self
                .file_completion
                .binding(file_object.completion_id())
                .is_some()
    }
}

fn local_file_io_mode(route: LocalByteLockRoute) -> FileIoMode {
    match (route.synchronous, route.alertable) {
        (false, _) => FileIoMode::Asynchronous,
        (true, true) => FileIoMode::SynchronousAlertable,
        (true, false) => FileIoMode::SynchronousNonAlertable,
    }
}
