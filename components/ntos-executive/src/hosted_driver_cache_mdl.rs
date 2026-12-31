//! `CcMdlRead` and `CcPrepareMdlWrite`: cached data that a driver reaches in place, described by a
//! chain of MDLs, one for each view.

use super::hosted_driver_cache::{complete, existing, offset_at, stream_of, writes_through};
use super::*;
use nt_cache_manager::driver_cache::Piece;

/// `VOID CcMdlRead(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, PMDL *MdlChain, PIO_STATUS_BLOCK)`.
pub(super) unsafe fn read(file: u64, offset: u64, length: u32, chain: u64, iosb: u64) -> Result<(), i32> {
    let cache = existing().ok_or(STATUS_INVALID_PARAMETER)?;
    let pieces = cache.pieces_to_read(stream_of(file), offset_at(offset)?, length)?;
    hand_out(file, &pieces, chain, iosb)
}

/// `VOID CcPrepareMdlWrite(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, PMDL *MdlChain,
/// PIO_STATUS_BLOCK)`.
pub(super) unsafe fn prepare_write(
    file: u64, offset: u64, length: u32, chain: u64, iosb: u64,
) -> Result<(), i32> {
    let cache = existing().ok_or(STATUS_INVALID_PARAMETER)?;
    let pieces = cache.pieces_to_write(stream_of(file), offset_at(offset)?, length)?;
    hand_out(file, &pieces, chain, iosb)
}

/// Append the MDLs of `pieces` to the driver's chain.
unsafe fn hand_out(file: u64, pieces: &[Piece], chain: u64, iosb: u64) -> Result<(), i32> {
    let mut slot = chain;
    loop {
        let next = read_unaligned(slot as *const u64);
        if next == 0 {
            break;
        }
        slot = next + nt_mdl::MDL_OFF_NEXT;
    }
    let first = slot;
    for piece in pieces {
        let mdl = s_io_allocate_mdl(piece.data as u64, piece.length, 0, 0, 0);
        if mdl == 0 {
            free(read_unaligned(first as *const u64));
            write_unaligned(first as *mut u64, 0);
            let cache = existing().expect("it gave the pieces");
            cache.release(stream_of(file), pieces.iter().copied(), false, false)?;
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        s_mm_build_mdl_for_nonpaged_pool(mdl);
        write_unaligned(slot as *mut u64, mdl);
        slot = mdl + nt_mdl::MDL_OFF_NEXT;
    }
    let bytes = pieces.iter().map(|piece| u64::from(piece.length)).sum();
    complete(iosb, STATUS_SUCCESS, bytes);
    Ok(())
}

unsafe fn mdls(chain: u64) -> impl Iterator<Item = u64> {
    let mut next = chain;
    core::iter::from_fn(move || {
        let mdl = next;
        (mdl != 0).then(|| {
            next = read_unaligned((mdl + nt_mdl::MDL_OFF_NEXT) as *const u64);
            mdl
        })
    })
}

unsafe fn free(chain: u64) {
    for mdl in mdls(chain) {
        s_io_free_mdl(mdl);
    }
}

unsafe fn pieces_of(chain: u64) -> impl Iterator<Item = Piece> {
    mdls(chain).map(|mdl| {
        let page = read_unaligned((mdl + nt_mdl::MDL_OFF_START_VA) as *const u64);
        let offset = read_unaligned((mdl + nt_mdl::MDL_OFF_BYTE_OFFSET) as *const u32);
        Piece {
            data: (page + u64::from(offset)) as *mut u8,
            length: read_unaligned((mdl + nt_mdl::MDL_OFF_BYTE_COUNT) as *const u32),
        }
    })
}

unsafe fn give_back(file: u64, chain: u64, written: bool, through: bool) -> Result<(), i32> {
    let result = match existing() {
        Some(cache) => cache.release(stream_of(file), pieces_of(chain), written, through),
        None => Err(STATUS_INVALID_PARAMETER),
    };
    free(chain);
    result
}

/// `VOID CcMdlReadComplete(PFILE_OBJECT, PMDL MdlChain)`.
pub(super) unsafe extern "win64" fn read_complete(file: u64, chain: u64) {
    // Only a write can fail, and this writes nothing.
    let _ = give_back(file, chain, false, false);
}

/// `VOID CcMdlWriteComplete(PFILE_OBJECT, PLARGE_INTEGER, PMDL MdlChain)`.
pub(super) unsafe fn write_complete(file: u64, chain: u64) -> Result<(), i32> {
    give_back(file, chain, true, writes_through(file))
}

/// `VOID CcMdlWriteAbort(PFILE_OBJECT, PMDL MdlChain)`.
unsafe extern "win64" fn write_abort(file: u64, chain: u64) {
    if let Some(cache) = existing() {
        cache.abort(stream_of(file), pieces_of(chain));
    }
    free(chain);
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("CcMdlReadComplete", read_complete as *const () as usize as u64);
    reg.bind("CcMdlWriteAbort", write_abort as *const () as usize as u64);
}
