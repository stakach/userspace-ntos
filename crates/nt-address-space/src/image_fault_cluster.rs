//! Which other pages of an image view one page fault may map.
//!
//! Every fault is a message to the memory manager, and that costs far more than the mapping
//! itself. A program uses most of an image in runs, so the pages around a fault that are in
//! memory anyway are mapped with it.

use crate::{
    image_view_fault_plan, VmBasicInformation, MEM_COMMIT, MEM_IMAGE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_WRITECOPY, PAGE_READONLY, PAGE_WRITECOPY,
};
use core::ops::Range;

/// The size and alignment of the span one fault may map.
pub const IMAGE_FAULT_CLUSTER: u64 = 0x1_0000;

/// The span around `page`, inside the view of `size` bytes at `base`.
pub fn image_fault_cluster(page: u64, base: u64, size: u64) -> Range<u64> {
    let start = page - page % IMAGE_FAULT_CLUSTER;
    start.max(base)..start.saturating_add(IMAGE_FAULT_CLUSTER).min(base.saturating_add(size))
}

/// The protection to map a page of the view at `base` with that nobody has touched yet, or
/// `None` if it has to fault by itself.
///
/// Image sections are write-copy, code too. Such a page is mapped for reading, and its first
/// write still takes the one fault that makes the private copy. A page with a modifier, a guard
/// page for one, must fault, and a page that is writable at once is not shared by looking at it.
pub fn untouched_image_page_protection(base: u64, page: &VmBasicInformation) -> Option<u32> {
    let readable = matches!(
        page.protect,
        PAGE_READONLY | PAGE_WRITECOPY | PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY
    );
    (readable && page.state == MEM_COMMIT && page.type_ == MEM_IMAGE && page.allocation_base == base)
        .then(|| image_view_fault_plan(page.protect, false).map_protection)
}

#[cfg(test)]
mod tests {
    use crate::shared_list::LimitedMemory;
    use super::*;
    use crate::{
        VmCommittedRange, VmCommittedRangeTable, MEM_MAPPED, PAGE_EXECUTE_READWRITE, PAGE_GUARD,
        PAGE_NOACCESS, PAGE_READWRITE,
    };

    const BASE: u64 = 0x1_8000_0000;

    #[test]
    fn a_cluster_is_aligned_and_stays_in_its_view() {
        let cluster = |page| image_fault_cluster(BASE + page, BASE, 0x2_5000);
        assert_eq!(cluster(0x1_3000), BASE + 0x1_0000..BASE + 0x2_0000);
        assert_eq!(cluster(0x1000), BASE..BASE + 0x1_0000);
        assert_eq!(cluster(0x2_4000), BASE + 0x2_0000..BASE + 0x2_5000);
        // A view need not start on the alignment of a cluster.
        assert_eq!(
            image_fault_cluster(0x1_5000, 0x1_3000, 0x4000),
            0x1_3000..0x1_7000
        );
    }

    fn table(protect: u32, type_: u32) -> VmCommittedRangeTable<LimitedMemory<4>> {
        let mut table = VmCommittedRangeTable::new();
        table
            .register(VmCommittedRange {
                base: BASE,
                size: 0x2_5000,
                allocation_base: BASE,
                allocation_protect: PAGE_EXECUTE_WRITECOPY,
                protect,
                type_,
            })
            .unwrap();
        table
    }

    fn mapped(protect: u32) -> Option<u32> {
        let page = table(protect, MEM_IMAGE).query_basic(BASE + 0x1_3000).unwrap();
        untouched_image_page_protection(BASE, &page)
    }

    #[test]
    fn the_pages_of_an_ordinary_image_are_mapped_for_reading() {
        assert_eq!(mapped(PAGE_EXECUTE_WRITECOPY), Some(PAGE_EXECUTE_READ));
        assert_eq!(mapped(PAGE_WRITECOPY), Some(PAGE_READONLY));
        assert_eq!(mapped(PAGE_EXECUTE_READ), Some(PAGE_EXECUTE_READ));
        assert_eq!(mapped(PAGE_READONLY), Some(PAGE_READONLY));
    }

    #[test]
    fn pages_that_must_fault_are_left_alone() {
        for protect in [
            PAGE_READWRITE,
            PAGE_EXECUTE_READWRITE,
            PAGE_NOACCESS,
            PAGE_READONLY | PAGE_GUARD,
            PAGE_WRITECOPY | PAGE_GUARD,
        ] {
            assert_eq!(mapped(protect), None, "{protect:#x}");
        }
        let data = table(PAGE_READONLY, MEM_MAPPED).query_basic(BASE).unwrap();
        assert_eq!(untouched_image_page_protection(BASE, &data), None);
        let other = table(PAGE_READONLY, MEM_IMAGE).query_basic(BASE).unwrap();
        assert_eq!(untouched_image_page_protection(BASE - 0x1_0000, &other), None);
    }
}
