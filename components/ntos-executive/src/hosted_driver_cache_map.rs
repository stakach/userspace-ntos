//! `CcMapData` and `CcPinRead`: one unbroken range of a cached file for a driver to look at or to
//! change, until `CcUnpinData`.

use super::hosted_driver_cache::{complete, existing, offset_at, stream_of};
use super::*;
use nt_cache_manager::driver_cache::{Mapping, Piece, PinClaim, STATUS_END_OF_FILE};

const MAP_WAIT: u32 = 1;
const PIN_WAIT: u32 = 0x01;
const PIN_EXCLUSIVE: u32 = 0x02;
const PIN_HIGH_PRIORITY: u32 = 0x40;
const PIN_VERIFY_REQUIRED: u32 = 0x80;
const FILE_VPB: u64 = 0x10;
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
    /// `CcRepinBcb` keeps the record past `CcUnpinData`.
    references: AtomicU32,
    pinned: AtomicBool,
    dirty: AtomicBool,
}

impl Bcb {
    fn new(stream: u64, offset: u64, length: u32, data: *mut u8, pinned: bool) -> Self {
        Self {
            node_type: CACHE_NTC_BCB,
            node_size: HEADER as u16,
            mapped_length: length,
            mapped_offset: offset,
            stream,
            data,
            references: AtomicU32::new(1),
            pinned: AtomicBool::new(pinned),
            dirty: AtomicBool::new(false),
        }
    }

    fn piece(&self) -> Piece {
        Piece { data: self.data, length: self.mapped_length }
    }
}

/// The record a driver passes. Anything else is an error of the driver that NT stops for too.
unsafe fn record_at<'a>(bcb: u64) -> &'a Bcb {
    let node_type = read_unaligned(bcb as *const u16);
    if node_type != CACHE_NTC_BCB {
        crate::provider_bugcheck::report(0x34, [bcb, u64::from(node_type), 0, 0]);
    }
    &*(bcb as *const Bcb)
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
    let in_cache = piece.map_or(core::ptr::null_mut(), |piece| piece.data);
    (record as *mut Bcb).write(Bcb::new(stream, offset, length, in_cache, false));
    write_unaligned(bcb as *mut u64, record);
    write_unaligned(buffer as *mut u64, data);
    Ok(true)
}

/// `BOOLEAN CcPinRead(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, ULONG Flags, PVOID *Bcb,
/// PVOID *Buffer)`.
pub(super) unsafe fn pin_read(
    file: u64, offset: u64, length: u32, flags: u32, bcb: u64, buffer: u64,
) -> Result<bool, i32> {
    let wait = pin_wait(flags)?;
    let cache = existing().ok_or(STATUS_INVALID_PARAMETER)?;
    let (stream, offset) = (stream_of(file), offset_at(offset)?);
    let record = pool_alloc_zeroed(HEADER);
    if record == 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let pinned = match cache.claim(claim_of(record, stream, offset, length, flags), wait) {
        Ok(true) => {
            let pinned = cache.pin(stream, offset, length, wait);
            if !matches!(pinned, Ok(Some(_))) {
                cache.end_claim(record);
            }
            pinned
        }
        refused => refused.map(|_| None),
    };
    let Ok(Some(piece)) = pinned else {
        pool_free(record);
        return pinned.map(|_| false);
    };
    (record as *mut Bcb).write(Bcb::new(stream, offset, length, piece.data, true));
    write_unaligned(bcb as *mut u64, record);
    write_unaligned(buffer as *mut u64, piece.data as u64);
    Ok(true)
}

/// The claim of the pin whose record is at `record`.
fn claim_of(record: u64, stream: u64, offset: u64, length: u32, flags: u32) -> PinClaim {
    let (owner, exclusive) = (hosted_thread_correlation(), flags & PIN_EXCLUSIVE != 0);
    PinClaim { ticket: record, stream, offset, length, owner, exclusive }
}

/// Whether a pin may wait. The kinds that skip the read, or that ask what is pinned already, are
/// refused.
fn pin_wait(flags: u32) -> Result<bool, i32> {
    if flags & !(PIN_WAIT | PIN_EXCLUSIVE | PIN_HIGH_PRIORITY | PIN_VERIFY_REQUIRED) != 0 {
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    Ok(flags & PIN_WAIT != 0)
}

/// `BOOLEAN CcPreparePinWrite(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, BOOLEAN Zero,
/// ULONG Flags, PVOID *Bcb, PVOID *Buffer)`.
pub(super) unsafe fn prepare_pin_write(
    file: u64, offset: u64, length: u32, zero: bool, flags: u32, bcb: u64, buffer: u64,
) -> Result<bool, i32> {
    if !pin_read(file, offset, length, flags, bcb, buffer)? {
        return Ok(false);
    }
    if zero {
        (read_unaligned(buffer as *const u64) as *mut u8).write_bytes(0, length as usize);
    }
    set_dirty(read_unaligned(bcb as *const u64), 0);
    Ok(true)
}

/// `BOOLEAN CcPinMappedData(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, ULONG Flags, PVOID *Bcb)`:
/// data that was mapped will be changed. Its address stays.
pub(super) unsafe fn pin_mapped(offset: u64, length: u32, flags: u32, bcb: u64) -> Result<bool, i32> {
    let wait = pin_wait(flags)?;
    let bcb = read_unaligned(bcb as *const u64);
    let (start, record) = (offset_at(offset)?, record_at(bcb));
    let mapped_end = record.mapped_offset + u64::from(record.mapped_length);
    if start < record.mapped_offset || start.saturating_add(u64::from(length)) > mapped_end {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if record.data.is_null() {
        // The driver has a copy, and a change of that would reach nobody.
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    if record.pinned.load(Ordering::Acquire) {
        return Ok(true);
    }
    let cache = existing().ok_or(STATUS_INVALID_PARAMETER)?;
    let claimed = cache.claim(claim_of(bcb, record.stream, start, length, flags), wait)?;
    if claimed {
        record.pinned.store(true, Ordering::Release);
    }
    Ok(claimed)
}

/// `VOID CcSetDirtyPinnedData(PVOID Bcb, PLARGE_INTEGER Lsn)`. No log waits for a sequence number.
unsafe extern "win64" fn set_dirty(bcb: u64, _lsn: u64) {
    let record = record_at(bcb);
    if !record.pinned.load(Ordering::Acquire) {
        crate::provider_bugcheck::report(0x34, [bcb, 1, 0, 0]);
    }
    record.dirty.store(true, Ordering::Release);
    if let Some(cache) = existing() {
        cache.set_dirty(record.stream, record.piece());
    }
}

/// `VOID CcRepinBcb(PVOID Bcb)`.
unsafe extern "win64" fn repin(bcb: u64) {
    record_at(bcb).references.fetch_add(1, Ordering::AcqRel);
}

/// Give one reference back, with `through` once its changes are written.
unsafe fn give_back(bcb: u64, through: bool) -> Result<(), i32> {
    let record = record_at(bcb);
    let (stream, piece) = (record.stream, record.piece());
    let range = (record.mapped_offset, u64::from(record.mapped_length));
    let dirty = record.dirty.load(Ordering::Acquire);
    let cache = if piece.data.is_null() { None } else { existing() };
    if let (true, true, Some(cache)) = (dirty, through, cache) {
        // Changes since the last write count too.
        cache.set_dirty(stream, piece);
    }
    if record.references.fetch_sub(1, Ordering::AcqRel) != 1 {
        // The others keep the data, and the record may go with them at any time.
        return match cache {
            Some(cache) if dirty && through => cache.flush(stream, Some(range)).0,
            _ => Ok(()),
        };
    }
    // The other references may have changed the data since.
    let dirty = record.dirty.load(Ordering::Acquire);
    (bcb as *mut u16).write(0);
    pool_free(bcb);
    cache.map_or(Ok(()), |cache| cache.unpin(stream, piece, dirty, through))
}

/// `VOID CcUnpinData(PVOID Bcb)`.
unsafe extern "win64" fn unpin(bcb: u64) {
    if let (true, Some(cache)) = (record_at(bcb).pinned.load(Ordering::Acquire), existing()) {
        cache.end_claim(bcb);
    }
    // Only a write can fail, and this leaves that to the lazy writer.
    let _ = give_back(bcb, false);
}

/// `VOID CcUnpinRepinnedBcb(PVOID Bcb, BOOLEAN WriteThrough, PIO_STATUS_BLOCK)`.
unsafe extern "win64" fn unpin_repinned(bcb: u64, through: u8, iosb: u64) {
    let status = give_back(bcb, through != 0).err().unwrap_or(STATUS_SUCCESS);
    complete(iosb, status, 0);
}

/// `VOID CcSetBcbOwnerPointer(PVOID Bcb, PVOID OwnerPointer)`: another thread will give the data
/// back. The record names the pin, so every one may.
unsafe extern "win64" fn set_owner(bcb: u64, owner: u64) {
    record_at(bcb);
    if let Some(cache) = existing() {
        cache.set_claim_owner(bcb, owner);
    }
}

/// `VOID CcUnpinDataForThread(PVOID Bcb, ERESOURCE_THREAD)`.
unsafe extern "win64" fn unpin_for_thread(bcb: u64, _thread: u64) {
    unpin(bcb);
}

/// `PFILE_OBJECT CcGetFileObjectFromBcb(PVOID Bcb)`: the one the cache pages through.
unsafe extern "win64" fn file_of(bcb: u64) -> u64 {
    let stream = record_at(bcb).stream;
    existing().and_then(|cache| cache.file_of(stream)).unwrap_or(0)
}

/// `BOOLEAN CcIsThereDirtyData(PVPB)`.
unsafe extern "win64" fn is_there_dirty_data(vpb: u64) -> u8 {
    let on_volume = |file: u64| read_unaligned((file + FILE_VPB) as *const u64) == vpb;
    existing().is_some_and(|cache| cache.has_unwritten(on_volume)).into()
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
    reg.bind("CcGetFileObjectFromBcb", file_of as *const () as usize as u64);
    reg.bind("CcIsThereDirtyData", is_there_dirty_data as *const () as usize as u64);
    reg.bind("CcRepinBcb", repin as *const () as usize as u64);
    reg.bind("CcSetBcbOwnerPointer", set_owner as *const () as usize as u64);
    reg.bind("CcSetDirtyPinnedData", set_dirty as *const () as usize as u64);
    reg.bind("CcUnpinData", unpin as *const () as usize as u64);
    reg.bind("CcUnpinDataForThread", unpin_for_thread as *const () as usize as u64);
    reg.bind("CcUnpinRepinnedBcb", unpin_repinned as *const () as usize as u64);
    reg.bind(
        "CcWaitForCurrentLazyWriterActivity",
        wait_for_lazy_writer as *const () as usize as u64,
    );
}
