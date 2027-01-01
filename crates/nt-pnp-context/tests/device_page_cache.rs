use nt_pnp_context::resource_mapping::MappingCache;

const SCANOUT: u64 = 0x8000_0000;
const BYTES: u64 = 0x30_0800;

#[test]
fn only_pages_of_the_scanout_are_write_combined() {
    let cache = |page| MappingCache::of_device_page(page, SCANOUT, BYTES);
    assert_eq!(cache(SCANOUT - 0x1000), MappingCache::Uncached);
    assert_eq!(cache(SCANOUT), MappingCache::WriteCombining);
    assert_eq!(cache(SCANOUT + 0x2f_f000), MappingCache::WriteCombining);
    // Half of this page is pixels; the other half may be anything.
    assert_eq!(cache(SCANOUT + 0x30_0000), MappingCache::Uncached);
    assert_eq!(cache(SCANOUT + 0x30_1000), MappingCache::Uncached);
}

#[test]
fn without_a_scanout_device_memory_is_uncached() {
    assert_eq!(
        MappingCache::of_device_page(0, 0, 0),
        MappingCache::Uncached
    );
    assert_eq!(
        MappingCache::of_device_page(0xfee0_0000, 0, 0),
        MappingCache::Uncached
    );
    assert_eq!(
        MappingCache::of_device_page(!0xfff, 0x1000, u64::MAX),
        MappingCache::Uncached
    );
}
