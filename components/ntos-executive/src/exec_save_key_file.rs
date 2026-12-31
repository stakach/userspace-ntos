//! The File `NtSaveKey` writes its hive image to, and `NtRestoreKey` reads one from.
//!
//! The Configuration Manager writes through the File the caller opened (`CmpFileWrite` is
//! `ZwWriteFile` on that handle), then flushes it. A local overlay File is written in place; a
//! File on the mounted volume takes the same sequence as canonical IRPs.

use super::*;

/// The caller's File, resolved once with the needed access proven on its handle.
#[derive(Clone, Copy)]
pub(super) enum RegistryFile {
    Overlay(u64),
    /// A canonical File on the mounted volume device.
    MountedVolume(u64),
}

static SAVE_KEY_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

/// What a request the mounted volume completed inline reports in `IoStatus.Information`.
fn inline_result(
    result: Result<(i32, u64, Option<nt_io_manager::IrpId>, Option<u64>), u32>,
) -> Result<u64, u32> {
    match result? {
        // No owner can retain a pending request; the mounted volume never returns one.
        (_, _, Some(_), _) => Err(STATUS_UNSUCCESSFUL),
        (0, information, None, _) => Ok(information),
        (status, _, None, _) => Err(status as u32),
    }
}

impl ExecNtHandler {
    /// The File behind `handle`, which must grant one of the rights in `access`.
    pub(super) fn registry_file_for(&self, handle: u64, access: u32) -> Result<RegistryFile, u32> {
        const GENERIC_ALL: u32 = 0x1000_0000;

        let process_handle =
            nt_process::Handle::try_from(handle).map_err(|_| STATUS_INVALID_HANDLE)?;
        let pid = self.pm_pid_for_pi(self.pi).ok_or(STATUS_INVALID_HANDLE)?;
        let object = self
            .pm
            .lookup_handle(pid, process_handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let granted = self
            .pm
            .handle_access(pid, process_handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if granted & (access | GENERIC_ALL) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        match object {
            nt_process::HandleObject::OverlayFile(file_id) => Ok(RegistryFile::Overlay(file_id)),
            nt_process::HandleObject::RoutedFile { file_id, device_id } => {
                let (live_device_id, _) =
                    driver_launch::hosted_file_route(file_id).ok_or(STATUS_INVALID_HANDLE)?;
                if live_device_id != device_id {
                    return Err(STATUS_INVALID_HANDLE);
                }
                // The mounted volume completes READ, WRITE, SET_INFORMATION and FLUSH inline. A
                // File on any other device may pend, and no owner here can retain that IRP.
                if crate::mounted_volume::exec_volume_device() != Some(device_id) {
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
                Ok(RegistryFile::MountedVolume(file_id))
            }
            nt_process::HandleObject::File(_) | nt_process::HandleObject::DiskFile { .. } => {
                Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST)
            }
            _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
        }
    }

    /// The whole content of `file`, read from offset zero.
    pub(super) unsafe fn read_registry_file(file: RegistryFile) -> Result<alloc::vec::Vec<u8>, u32> {
        const READ_CHUNK: usize = 64 * 1024;
        let mut content = alloc::vec::Vec::new();
        loop {
            let offset = content.len();
            content.try_reserve(READ_CHUNK).map_err(|_| nt_fs::STATUS_INSUFFICIENT_RESOURCES)?;
            content.resize(offset + READ_CHUNK, 0);
            let read = match file {
                RegistryFile::Overlay(file_id) => {
                    match crate::writable_fs::read_backing_into(
                        file_id, offset as u64, &mut content[offset..],
                    ) {
                        (nt_fs::STATUS_SUCCESS, read) => Ok(read as u64),
                        (status, _) => Err(status),
                    }
                }
                RegistryFile::MountedVolume(file_id) => {
                    inline_result(driver_launch::dispatch_hosted_file_read_write_irp_result_exact(
                        file_id,
                        major::IRP_MJ_READ,
                        crate::initial_system_driver_caller(),
                        nt_io_manager::ReadWriteParameters {
                            length: READ_CHUNK as u32,
                            key: 0,
                            offset: offset as u64,
                        },
                        &[],
                        &mut content[offset..],
                    ))
                }
            };
            let read = match read {
                Ok(read) => usize::try_from(read).unwrap_or(READ_CHUNK).min(READ_CHUNK),
                Err(nt_fs::STATUS_END_OF_FILE) => 0,
                Err(status) => return Err(status),
            };
            content.truncate(offset + read);
            if read < READ_CHUNK {
                return Ok(content);
            }
        }
    }

    /// Replace the File's contents with `image` and flush it: truncate, write the whole image at
    /// offset zero, then flush. The first failing step's status is the save's status.
    pub(super) unsafe fn write_save_key_image(file: RegistryFile, image: &[u8]) -> u32 {
        let status = match file {
            RegistryFile::Overlay(file_id) => Self::write_overlay_save_key_image(file_id, image),
            RegistryFile::MountedVolume(file_id) => {
                Self::write_mounted_save_key_image(file_id, image)
            }
        };
        Self::trace_save_key(file, image.len(), status);
        status
    }

    unsafe fn write_overlay_save_key_image(file_id: u64, image: &[u8]) -> u32 {
        let truncate = 0u64.to_le_bytes();
        let status = crate::writable_fs::set_information(
            file_id,
            nt_fs::FILE_END_OF_FILE_INFORMATION,
            &truncate,
        );
        if status != nt_fs::STATUS_SUCCESS {
            return status;
        }
        let (status, written) = crate::writable_fs::write(file_id, Some(0), image);
        if status != nt_fs::STATUS_SUCCESS {
            return status;
        }
        if written != image.len() {
            return nt_fs::STATUS_INSUFFICIENT_RESOURCES;
        }
        crate::writable_fs::flush(file_id)
    }

    unsafe fn write_mounted_save_key_image(file_id: u64, image: &[u8]) -> u32 {
        // Each WRITE is copied into a system buffer; bound that copy rather than doubling the
        // whole image in the executive heap.
        const WRITE_CHUNK: usize = 64 * 1024;
        // The Configuration Manager's own writes run as the System thread, as `Zw` calls do.
        let caller = crate::initial_system_driver_caller();
        let truncate = 0u64.to_le_bytes();
        if let Err(status) = inline_result(driver_launch::dispatch_hosted_file_set_information_irp_result_exact(
            file_id,
            caller,
            nt_io_manager::SetInformationParameters {
                info_class: nt_fs::FILE_END_OF_FILE_INFORMATION,
                length: truncate.len() as u32,
                target_file: None,
                control: nt_io_manager::SetInformationControl::None,
            },
            &truncate,
        )) {
            return status;
        }
        let mut offset = 0usize;
        for chunk in image.chunks(WRITE_CHUNK) {
            match inline_result(driver_launch::dispatch_hosted_file_read_write_irp_result_exact(
                file_id,
                major::IRP_MJ_WRITE,
                caller,
                nt_io_manager::ReadWriteParameters {
                    length: chunk.len() as u32,
                    key: 0,
                    offset: offset as u64,
                },
                chunk,
                &mut [],
            )) {
                Ok(written) if written == chunk.len() as u64 => offset += chunk.len(),
                Ok(_) => return nt_fs::STATUS_INSUFFICIENT_RESOURCES,
                Err(status) => return status,
            }
        }
        match inline_result(driver_launch::dispatch_hosted_file_irp_result_exact(
            file_id,
            major::IRP_MJ_FLUSH_BUFFERS as u64,
            0,
            caller,
            &[],
            &mut [],
            0,
        )) {
            Ok(_) => nt_fs::STATUS_SUCCESS,
            Err(status) => status,
        }
    }

    /// One bounded line per save: which File, how many bytes, and the status setup will see.
    fn trace_save_key(file: RegistryFile, bytes: usize, status: u32) {
        if SAVE_KEY_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 16 {
            return;
        }
        print_str(b"[profile-hive] save-key path=\"");
        match file {
            RegistryFile::Overlay(file_id) => {
                match unsafe { crate::writable_fs::opened_name(file_id) } {
                    Ok(name) => print_ascii_str(&name),
                    Err(_) => print_str(b"?"),
                }
                print_str(b"\" file=overlay");
            }
            RegistryFile::MountedVolume(file_id) => {
                driver_launch::print_hosted_file_name(file_id);
                print_str(b"\" file=mounted-volume");
            }
        }
        print_str(b" bytes=");
        print_u64(bytes as u64);
        print_str(b" status=");
        print_hex(status);
        print_str(b"\n");
    }
}
