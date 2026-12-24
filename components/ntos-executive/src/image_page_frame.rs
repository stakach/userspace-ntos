//! A frame holding one page of a loaded image, ready to map into a process.
//!
//! The executive sees the frame only while it is filled. Later accesses go through the frame's
//! record, like those to any other process page.
use super::*;

pub(super) unsafe fn fill(
    pe: &nt_pe_loader::PeFile,
    rva: u32,
    scratch_base: u64,
) -> Result<u64, u32> {
    let frame = frame_acquisition::acquire(scratch_base)?;
    let filled = temporary_frame_alias::with_scratch_range(
        frame,
        scratch_base,
        0..nt_address_space::PAGE_SIZE as usize,
        true,
        |address| {
            let _ = fill_image_page(pe, rva, address);
        },
    );
    match filled {
        Ok(()) => Ok(frame),
        Err(status) => {
            discard(frame);
            Err(status)
        }
    }
}

/// Give back a frame no process maps. A frame the executive may still map stays out of use.
pub(super) unsafe fn discard(frame: u64) {
    if frame != 0 && temporary_frame_alias::drain().is_ok() {
        vm_frame_release_unmapped(frame);
    }
}
