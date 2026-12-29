//! `NtReadFileScatter` and `NtWriteFileGather`: `NtReadFile` and `NtWriteFile` whose memory is a
//! list of pages. The read and write services do the transfer; this module captures the list and
//! is their only access to the caller's memory.

use super::*;
use nt_io_manager::user_transfer_buffer::{
    TransferPiece, UserSegments, UserSegmentsTable, UserTransferBuffer,
};

static mut SEGMENTS: UserSegmentsTable = UserSegmentsTable::new();

/// Where the next completed bytes of a pending request go, for at most `length` of them.
pub(crate) unsafe fn pending_output_piece(
    pending: &nt_io_manager::PendingFileIo,
    offset: u32,
    length: usize,
) -> Option<(u64, usize)> {
    let (offset, length) = (u64::from(offset), length as u64);
    let piece = match pending.output_segments {
        Some(id) => (&*core::ptr::addr_of!(SEGMENTS)).piece(id, offset, length)?,
        None => UserTransferBuffer::Range(pending.output_va).piece(offset, length)?,
    };
    Some((piece.address, piece.length as usize))
}

impl ExecNtHandler {
    /// Only a file on a disk volume, opened without intermediate buffering and not for
    /// synchronous I/O, takes a segment list.
    fn accepts_segments(
        &self,
        local: Option<&LocalByteLockRoute>,
        hosted: Option<&(file_capture::HostedFileCapture, nt_io_completion::FileIoMode)>,
    ) -> Result<bool, u32> {
        if let Some((capture, mode)) = hosted {
            use nt_io_manager::DeviceType;
            let route = capture.route;
            let on_volume = driver_launch::io_manager_mut()
                .device(nt_io_manager::DeviceId(route.device_id))
                .is_some_and(|device| {
                    matches!(
                        device.device_type,
                        DeviceType::DISK
                            | DeviceType::DISK_FILE_SYSTEM
                            | DeviceType::CD_ROM
                            | DeviceType::CD_ROM_FILE_SYSTEM
                            | DeviceType::NETWORK_FILE_SYSTEM
                    )
                });
            let options = driver_launch::owned_hosted_file_metadata(route.file_id)?.create_options;
            return Ok(on_volume
                && !mode.is_synchronous()
                && options.contains(nt_io_manager::CreateOptions::NO_INTERMEDIATE_BUFFERING));
        }
        let route = local.ok_or(STATUS_INVALID_HANDLE)?;
        let options = match route.file_object {
            LocalFileObject::ReadonlyFile(id) => self.readonly_file_opens.get(id)?.create_options,
            LocalFileObject::Overlay(id) => {
                unsafe { crate::writable_fs::file_object_information(id) }?.mode
            }
            _ => return Ok(false),
        };
        Ok(!route.synchronous && options & nt_fs::FILE_NO_INTERMEDIATE_BUFFERING != 0)
    }

    /// The caller's memory for this read or write. `buffer` is the array for a segmented one.
    pub(super) unsafe fn transfer_buffer(
        &mut self,
        segmented: bool,
        local: Option<&LocalByteLockRoute>,
        hosted: Option<&(file_capture::HostedFileCapture, nt_io_completion::FileIoMode)>,
        buffer: u64,
        length: usize,
    ) -> Result<UserTransferBuffer, u32> {
        if !segmented {
            return Ok(UserTransferBuffer::Range(buffer));
        }
        if !self.accepts_segments(local, hosted)? {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let bytes = UserSegments::count(length as u32) * 8;
        exec_file_transfer::validate_transfer_input_extent(buffer, bytes, 8)?;
        let mut array = try_zeroed_transfer_buffer(bytes)?;
        self.process_memory_read_status(self.pi, buffer, &mut array)?;
        // A pending read keeps the list after this call.
        let _durable = allocator::enter_durable();
        let mut pages = alloc::vec::Vec::new();
        pages.try_reserve_exact(bytes / 8).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        pages.extend(array.chunks_exact(8).map(|page| {
            u64::from_le_bytes(page.try_into().expect("eight bytes"))
        }));
        UserSegments::new(pages)
            .map(UserTransferBuffer::Segments)
            .map_err(|status| status.raw() as u32)
    }

    /// Keep a read's segments for its completion. The buffer still holds them for this call.
    pub(super) unsafe fn retain_output_segments(
        &mut self,
        buffer: &UserTransferBuffer,
    ) -> Result<Option<nt_io_manager::user_transfer_buffer::UserSegmentsId>, u32> {
        let UserTransferBuffer::Segments(segments) = buffer else {
            return Ok(None);
        };
        let _durable = allocator::enter_durable();
        let staged = self.pending_file_io_transfer.and_then(|pending| pending.output_segments);
        let table = &*core::ptr::addr_of!(crate::PENDING_FILE_IO);
        (&mut *core::ptr::addr_of_mut!(SEGMENTS))
            .retain(segments, |id| {
                staged == Some(id) || table.rows().any(|(_, row)| row.output_segments == Some(id))
            })
            .map(Some)
            .map_err(|status| status.raw() as u32)
    }

    pub(super) unsafe fn probe_transfer_output(
        &mut self,
        buffer: &UserTransferBuffer,
        length: usize,
    ) -> Result<(), u32> {
        buffer.each_piece(length as u64, |_, piece| {
            self.probe_copy_output(self.pi, piece.address, piece.length)
        })
    }

    pub(super) fn check_transfer_input(
        &self,
        buffer: &UserTransferBuffer,
        length: usize,
    ) -> Result<(), u32> {
        buffer.each_piece(length as u64, |_, piece| {
            exec_file_transfer::validate_transfer_input_extent(
                piece.address, piece.length as usize, 1,
            )
        })
    }

    pub(super) unsafe fn read_transfer_input(
        &mut self,
        buffer: &UserTransferBuffer,
        payload: &mut [u8],
    ) -> Result<(), u32> {
        buffer.each_piece(payload.len() as u64, |offset, TransferPiece { address, length }| {
            let bytes = &mut payload[offset as usize..][..length as usize];
            self.process_memory_read_status(self.pi, address, bytes)
        })
    }

    pub(super) unsafe fn write_transfer_output(
        &mut self,
        buffer: &UserTransferBuffer,
        output: &[u8],
    ) -> bool {
        buffer
            .each_piece(output.len() as u64, |offset, TransferPiece { address, length }| {
                let bytes = &output[offset as usize..][..length as usize];
                if self.xas_try_write_buf(address, bytes) {
                    Ok(())
                } else {
                    Err(STATUS_ACCESS_VIOLATION)
                }
            })
            .is_ok()
    }
}
