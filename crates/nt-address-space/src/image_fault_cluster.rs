//! Which other pages of an image view one page fault may map.
//!
//! Every fault is a message to the memory manager, and that costs far more than the mapping
//! itself. A program uses most of an image's code and constants in runs, so the pages around a
//! fault that are in memory anyway are mapped with it.

use crate::{
    VmBasicInformation, MEM_COMMIT, MEM_IMAGE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_READONLY,
    PAGE_SIZE,
};
use core::ops::Range;

/// The size and alignment of the span one fault may map.
pub const IMAGE_FAULT_CLUSTER: u64 = 0x1_0000;

/// The pages around `page` in its `region`, or nothing if the region's pages must each be faulted.
///
/// A write-copy page is left alone: when it is written first, it needs no shared mapping. So is
/// every page with a modifier, because a guard page has to fault.
pub fn image_fault_cluster(page: u64, region: &VmBasicInformation) -> Range<u64> {
    let region_end = region.base_address.saturating_add(region.region_size);
    let shared = matches!(region.protect, PAGE_READONLY | PAGE_EXECUTE | PAGE_EXECUTE_READ);
    let ours = page % PAGE_SIZE == 0 && (region.base_address..region_end).contains(&page);
    if !shared || !ours || region.state != MEM_COMMIT || region.type_ != MEM_IMAGE {
        return page..page;
    }
    let start = page - page % IMAGE_FAULT_CLUSTER;
    start.max(region.base_address)..start.saturating_add(IMAGE_FAULT_CLUSTER).min(region_end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MEM_MAPPED, MEM_RESERVE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_WRITECOPY};

    const CODE: VmBasicInformation = VmBasicInformation {
        base_address: 0x18000_1000,
        allocation_base: 0x18000_0000,
        allocation_protect: PAGE_EXECUTE_WRITECOPY,
        region_size: 0x2_4000,
        state: MEM_COMMIT,
        protect: PAGE_EXECUTE_READ,
        type_: MEM_IMAGE,
    };

    #[test]
    fn a_cluster_is_aligned_and_stays_in_its_region() {
        assert_eq!(image_fault_cluster(0x18001_3000, &CODE), 0x18001_0000..0x18002_0000);
        assert_eq!(image_fault_cluster(0x18000_1000, &CODE), 0x18000_1000..0x18001_0000);
        assert_eq!(image_fault_cluster(0x18002_4000, &CODE), 0x18002_0000..0x18002_5000);
    }

    #[test]
    fn pages_that_must_fault_have_no_cluster() {
        let alone = |region: VmBasicInformation| image_fault_cluster(0x18001_3000, &region).is_empty();
        for protect in [PAGE_WRITECOPY, PAGE_EXECUTE_WRITECOPY, PAGE_READONLY | PAGE_GUARD, 0] {
            assert!(alone(VmBasicInformation { protect, ..CODE }), "{protect:#x}");
        }
        assert!(alone(VmBasicInformation { type_: MEM_MAPPED, ..CODE }));
        assert!(alone(VmBasicInformation { state: MEM_RESERVE, ..CODE }));
        assert!(alone(VmBasicInformation { region_size: 0x1000, ..CODE }));
        assert!(image_fault_cluster(0x18001_3010, &CODE).is_empty());
        for protect in [PAGE_READONLY, PAGE_EXECUTE] {
            assert!(!alone(VmBasicInformation { protect, ..CODE }), "{protect:#x}");
        }
    }
}
