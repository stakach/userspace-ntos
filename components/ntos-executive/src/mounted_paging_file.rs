//! Paging files on the mounted volume.
//!
//! The writable layer holds file contents in executive memory, so a File opened with
//! `SL_OPEN_PAGING_FILE` keeps its name, size and sharing there and its contents in free clusters
//! of the installed volume. As in NT5 fastfat, nobody else can open it while it is in use.

use super::*;
use nt_fs::{DiskFileError, DiskFileQueue};

pub(crate) type MountedDiskFileQueue = Rc<RefCell<DiskFileQueue>>;

/// The paging Files of this volume, from CREATE to CLOSE.
pub(super) struct PagingFiles {
    queue: MountedDiskFileQueue,
    /// Each File with its volume-relative canonical path.
    open: Vec<(u64, Vec<u8>)>,
}

impl PagingFiles {
    pub(super) fn new(queue: MountedDiskFileQueue) -> Self {
        Self { queue, open: Vec::new() }
    }

    pub(super) fn names(&self, relative: &[u8]) -> bool {
        self.open.iter().any(|(_, path)| path == relative)
    }

    pub(super) fn is_file(&self, file: u64) -> bool {
        self.open.iter().any(|(id, _)| *id == file)
    }

    pub(super) fn open(&mut self, file: u64, relative: &[u8]) -> Result<(), NtStatus> {
        let mut path = Vec::new();
        self.open.try_reserve(1).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        path.try_reserve_exact(relative.len()).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        path.extend_from_slice(relative);
        self.queue.borrow_mut().add_file(file).map_err(refusal)?;
        self.open.push((file, path));
        Ok(())
    }

    /// The File is gone, or its CREATE failed. Its disk space is free again.
    pub(super) fn close(&mut self, file: u64) {
        if self.is_file(file) {
            self.queue.borrow_mut().remove_file(file)
                .expect("the I/O manager closes a File after its last IRP");
            self.open.retain(|(id, _)| *id != file);
        }
    }
}

fn refusal(error: DiskFileError) -> NtStatus {
    match error {
        DiskFileError::NoCapacity => NtStatus::INSUFFICIENT_RESOURCES,
        DiskFileError::Invalid | DiskFileError::WrongClaim => NtStatus::INVALID_PARAMETER,
    }
}

fn pended(result: Result<(), DiskFileError>) -> Result<DispatchOutcome, NtStatus> {
    result.map_err(refusal)?;
    crate::service_sec_image::request_mounted_native_timer_rearm();
    Ok(DispatchOutcome::Pending)
}

impl MountedVolumeBackend {
    /// Read or write pages of a paging File; `None` for any other File.
    pub(super) fn transfer_paging_file(
        &mut self,
        irp: &IrpProjection,
        buffer: &[u8],
    ) -> Option<Result<DispatchOutcome, NtStatus>> {
        let file = irp.file_id?.raw();
        if !self.paging_files.is_file(file) {
            return None;
        }
        let mut queue = self.paging_files.queue.borrow_mut();
        let result = match irp.parameters {
            IoParameters::Read(read) =>
                queue.read(irp.irp_id.raw(), file, read.offset, read.length as usize),
            IoParameters::Write(write) => match buffer.get(..write.length as usize) {
                Some(data) => queue.write(irp.irp_id.raw(), file, write.offset, data),
                None => Err(DiskFileError::Invalid),
            },
            _ => Err(DiskFileError::Invalid),
        };
        drop(queue);
        Some(pended(result))
    }

    /// Give a paging File disk space for a new end of file; `None` for any other File.
    pub(super) fn resize_paging_file(
        &mut self,
        irp: &IrpProjection,
        end_of_file: u64,
    ) -> Option<Result<DispatchOutcome, NtStatus>> {
        let file = irp.file_id?.raw();
        if !self.paging_files.is_file(file) {
            return None;
        }
        let geometry = self.geometry();
        let result =
            self.paging_files.queue.borrow_mut().grow(irp.irp_id.raw(), file, end_of_file, geometry);
        Some(pended(result))
    }

    /// Record the size of a paging File whose disk space is now bound.
    pub(super) fn service_paging_files(&mut self) -> usize {
        let grown = self.paging_files.queue.borrow().grown();
        let Some((irp, file, end_of_file)) = grown else {
            return 0;
        };
        let status = match self.opens.get_by_file_id(file).map(|(_, record)| record.source) {
            Ok(nt_fs::LayeredOpenSource::Overlay { file_id }) => unsafe {
                crate::writable_fs::set_information(
                    file_id, nt_fs::FILE_END_OF_FILE_INFORMATION, &end_of_file.to_le_bytes())
            },
            Ok(_) => nt_fs::STATUS_INVALID_HANDLE,
            Err(status) => status,
        };
        // The volume is busy with its journal: the space stays bound for the next turn.
        if status == RESIDENT_BUSY.raw() as u32 {
            return 0;
        }
        self.paging_files.queue.borrow_mut().finish_grow(irp, status)
            .expect("the resize just reported is still waiting");
        1
    }

    pub(super) fn poll_paging_file_completion(&mut self) -> Option<DriverCompletion> {
        let (irp, status, transferred) = self.paging_files.queue.borrow_mut().next_completion()?;
        Some(DriverCompletion {
            irp_id: IrpId(irp),
            status: NtStatus(status as i32),
            information: transferred as u64,
            file_context: None,
        })
    }

    /// Copy a finished transfer's output; `None` when this IRP is not a paging-file transfer.
    pub(super) fn copy_paging_file_output(
        &self,
        irp: IrpId,
        offset: usize,
        output: &mut [u8],
    ) -> Option<Result<usize, NtStatus>> {
        let queue = self.paging_files.queue.borrow();
        queue.owns_irp(irp.raw())
            .then(|| queue.copy(irp.raw(), offset, output).map_err(refusal))
    }

    pub(super) fn acknowledge_paging_file(&mut self, irp: IrpId) -> Option<Result<(), NtStatus>> {
        let mut queue = self.paging_files.queue.borrow_mut();
        queue.owns_irp(irp.raw()).then(|| queue.acknowledge(irp.raw()).map_err(refusal))
    }
}
