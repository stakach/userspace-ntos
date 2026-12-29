//! `CcMapData`: one unbroken range of a cached file for a driver to look at, until `CcUnpinData`.

use super::hosted_driver_cache::{existing, offset_at, stream_of};
use super::*;
use nt_cache_manager::driver_cache::{Mapping, Piece, STATUS_END_OF_FILE};

const MAP_WAIT: u32 = 1;
const CACHE_NTC_BCB: u16 = 0x02FD;

/// The driver sees the `PUBLIC_BCB` at its start.
#[repr(C)]
struct Bcb {
    node_type: u16,
    node_size: u16,
    mapped_length: u32,
    mapped_offset: u64,
    stream: u64,
    /// In the cache, or null when a copy follows this record.
    data: *mut u8,
}

const HEADER: u64 = core::mem::size_of::<Bcb>() as u64;

/// `BOOLEAN CcMapData(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, ULONG Flags, PVOID *Bcb,
/// PVOID *Buffer)`.
///
/// NT promises unbroken data inside 256 KB of the file. The views here are smaller, so a range
/// that spans two is copied, and then does not show what others write later.
pub(super) unsafe fn map(
    file: u64, offset: u64, length: u32, flags: u32, bcb: u64, buffer: u64,
) -> Result<bool, i32> {
    let cache = existing().ok_or(STATUS_INVALID_PARAMETER)?;
    let (stream, offset, wait) = (stream_of(file), offset_at(offset)?, flags & MAP_WAIT != 0);
    let piece = match cache.map(stream, offset, length, wait)? {
        Mapping::InPlace(piece) => Some(piece),
        Mapping::Copy => None,
        Mapping::WouldBlock => return Ok(false),
    };
    let room = if piece.is_some() { 0 } else { u64::from(length) };
    let record = pool_alloc_zeroed(HEADER + room);
    if record == 0 {
        if let Some(piece) = piece { cache.release(stream, [piece], false, false)?; }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let data = match piece {
        Some(piece) => piece.data as u64,
        None => {
            let copy = record + HEADER;
            let copied = match cache.read(stream, offset, copy as *mut u8, length as usize, wait) {
                // What lies behind the end of the file is zero.
                Err(STATUS_END_OF_FILE) => Ok(Some(0)),
                other => other,
            };
            if !matches!(copied, Ok(Some(_))) {
                pool_free(record);
                return copied.map(|_| false);
            }
            copy
        }
    };
    (record as *mut Bcb).write(Bcb {
        node_type: CACHE_NTC_BCB,
        node_size: HEADER as u16,
        mapped_length: length,
        mapped_offset: offset,
        stream,
        data: piece.map_or(core::ptr::null_mut(), |piece| piece.data),
    });
    write_unaligned(bcb as *mut u64, record);
    write_unaligned(buffer as *mut u64, data);
    Ok(true)
}

/// `VOID CcUnpinData(PVOID Bcb)`.
unsafe extern "win64" fn unpin(bcb: u64) {
    let Bcb { node_type, mapped_length: length, stream, data, .. } = (bcb as *const Bcb).read();
    if node_type != CACHE_NTC_BCB {
        crate::provider_bugcheck::report(0x34, [bcb, u64::from(node_type), 0, 0]);
    }
    (bcb as *mut u16).write(0);
    if let (false, Some(cache)) = (data.is_null(), existing()) {
        // Only a write can fail, and this writes nothing.
        let _ = cache.release(stream, [Piece { data, length }], false, false);
    }
    pool_free(bcb);
}

/// `NTSTATUS CcWaitForCurrentLazyWriterActivity(VOID)`: does what the lazy writer would, so
/// that closed streams have let go of their files. The caller holds none of its locks.
extern "win64" fn wait_for_lazy_writer() -> i32 {
    if let Some(cache) = existing() {
        cache.lazy_write();
    }
    STATUS_SUCCESS
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("CcUnpinData", unpin as *const () as usize as u64);
    reg.bind(
        "CcWaitForCurrentLazyWriterActivity",
        wait_for_lazy_writer as *const () as usize as u64,
    );
}
