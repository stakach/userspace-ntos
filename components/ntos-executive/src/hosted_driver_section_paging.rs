//! Pages of a mapped file and the file's cache are the same pages in NT. Here the driver's cache
//! has its own copy, so it answers the Memory Manager's paging requests for a file it holds; the
//! file system answers for any other.

use super::hosted_driver_cache::{existing, stream_of};
use super::*;
use nt_io_manager::irp_request_flags::IRP_PAGING_IO;

/// A request the Memory Manager sent about `file`, with its data at `data`.
pub(super) struct Paging {
    pub major: u64,
    pub irp_flags: u32,
    pub file: u64,
    pub offset: u64,
    pub data: u64,
    pub length: u64,
}

impl Paging {
    /// Status and bytes moved, or `None` when the file system has to be asked.
    pub(super) unsafe fn serve(&self) -> Option<(i32, u64)> {
        if self.irp_flags & IRP_PAGING_IO == 0 || self.file == 0 {
            return None;
        }
        let (cache, stream) = (existing()?, stream_of(self.file));
        let length = self.length as usize;
        let moved = match self.major {
            IRP_MJ_READ => cache.page_in(stream, self.offset, self.data as *mut u8, length)?,
            IRP_MJ_WRITE => cache.page_out(stream, self.offset, self.data as *const u8, length)?,
            _ => return None,
        };
        Some(match moved {
            Ok(bytes) => (STATUS_SUCCESS, bytes as u64),
            Err(status) => (status, 0),
        })
    }
}
