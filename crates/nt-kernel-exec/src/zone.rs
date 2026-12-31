//! Zones: blocks of one size cut from storage that the driver provides. The driver takes and
//! returns blocks itself, with the inline routines of `ntddk.h` on the free list.

use crate::single_list::{push, SingleListEntry};
use core::ptr::null_mut;

/// `ZONE_HEADER`.
#[repr(C)]
pub struct ZoneHeader {
    pub free: SingleListEntry,
    pub segments: SingleListEntry,
    pub block_size: u32,
    pub total_segment_size: u32,
}

/// `ZONE_SEGMENT_HEADER`, at the start of the storage.
#[repr(C)]
struct SegmentHeader {
    link: SingleListEntry,
    reserved: *mut u8,
}

const HEADER: u32 = core::mem::size_of::<SegmentHeader>() as u32;
/// A free block holds a link.
const SMALLEST_BLOCK: u32 = core::mem::size_of::<SingleListEntry>() as u32;

/// `ExInitializeZone`. False for storage that is not on 8-byte bounds, and for blocks that hold no
/// link or are larger than the storage.
///
/// # Safety
/// `zone` is writable, and `segment` is writable for `size` bytes while the zone is in use.
pub unsafe fn initialize(zone: *mut ZoneHeader, block_size: u32, segment: *mut u8, size: u32) -> bool {
    if segment as usize & 7 != 0
        || size & 7 != 0
        || size < HEADER
        || !(SMALLEST_BLOCK..=size).contains(&block_size)
    {
        return false;
    }
    unsafe {
        zone.write_unaligned(ZoneHeader {
            free: SingleListEntry { next: null_mut() },
            segments: SingleListEntry { next: null_mut() },
            block_size,
            total_segment_size: 0,
        });
        (*segment.cast::<SegmentHeader>()).reserved = null_mut();
        push(&raw mut (*zone).segments, segment.cast());
        let mut used = HEADER;
        while size - used >= block_size {
            push(&raw mut (*zone).free, segment.add(used as usize).cast());
            used += block_size;
        }
        (&raw mut (*zone).total_segment_size).write_unaligned(used);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::single_list::pop;

    #[repr(align(8))]
    struct Storage([u8; 128]);

    fn zone() -> ZoneHeader {
        ZoneHeader {
            free: SingleListEntry { next: null_mut() },
            segments: SingleListEntry { next: null_mut() },
            block_size: 0,
            total_segment_size: 0,
        }
    }

    #[test]
    fn storage_is_cut_into_blocks_behind_its_header() {
        let (mut zone, mut storage) = (zone(), Storage([0xEE; 128]));
        let start = storage.0.as_mut_ptr();
        assert!(unsafe { initialize(&mut zone, 48, start, 128) });
        // 16 + 2 * 48; the last 16 bytes are no whole block.
        assert_eq!((zone.block_size, zone.total_segment_size), (48, 112));
        assert_eq!(zone.segments.next.cast::<u8>(), start);
        let mut taken = || unsafe { pop(&mut zone.free) }.cast::<u8>();
        assert_eq!(taken(), start.wrapping_add(64));
        assert_eq!(taken(), start.wrapping_add(16));
        assert!(taken().is_null());
        assert_eq!(core::mem::size_of::<ZoneHeader>(), 24);
    }

    #[test]
    fn a_zone_that_cannot_be_is_refused_and_left_alone() {
        let (mut zone, mut storage) = (zone(), Storage([0; 128]));
        let start = storage.0.as_mut_ptr();
        for (block, at, size) in [(48, 4, 64), (48, 0, 60), (72, 0, 64), (0, 0, 64), (4, 0, 64),
            (8, 0, 8)]
        {
            assert!(!unsafe { initialize(&mut zone, block, start.wrapping_add(at), size) });
        }
        assert_eq!(zone.block_size, 0);
        // A block as large as the storage leaves no room for it behind the header.
        assert!(unsafe { initialize(&mut zone, 64, start, 64) });
        assert!(zone.free.next.is_null());
    }
}
