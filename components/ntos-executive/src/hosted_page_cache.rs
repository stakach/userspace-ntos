//! The native x86 PageMap encoding for hosted physical page cache attributes.

use core::sync::atomic::Ordering;
use nt_pnp_context::resource_mapping::MappingCache;

/// rust-micro's compressed x86 PageMap ABI uses bit 3 for PWT+PCD (strong UC) and bit 4 for
/// the PAT entry that is write-combining.
pub(crate) const fn page_map_rights(rights: u64, cache: MappingCache) -> u64 {
    match cache {
        MappingCache::WriteBack => rights,
        MappingCache::Uncached => rights | 0b1000,
        MappingCache::WriteCombining => rights | 0b1_0000,
    }
}

/// The cache type that every mapping of this page of device memory uses.
pub(crate) fn device_page_cache(page: u64) -> MappingCache {
    let bar = crate::FB_BAR_PADDR.load(Ordering::Acquire);
    if bar == 0 {
        return MappingCache::Uncached;
    }
    MappingCache::of_device_page(
        page,
        bar + crate::FB_SCANOUT_BAR_OFFSET.load(Ordering::Acquire),
        crate::FB_SIZE_BYTES.load(Ordering::Acquire),
    )
}
