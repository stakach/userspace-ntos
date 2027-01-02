//! A process may have as many allocations, views and page protections as its memory allows (#1581).

use nt_address_space::shared_list::LimitedMemory;
use nt_address_space::*;

const LOW: u64 = 0x1_0000;
const HIGH: u64 = 0x7ff_ffff_0000;
const COMMITTED: u32 = MEM_RESERVE | MEM_COMMIT;

#[test]
fn a_process_has_thousands_of_allocations() {
    let mut map = <VmRegionMap>::new(LOW, HIGH);
    for index in 0..4000 {
        let plan = map.allocate(None, PAGE_SIZE, COMMITTED, PAGE_READWRITE).unwrap();
        assert_eq!(plan.base, LOW + index * ALLOCATION_GRANULARITY);
    }
    assert_eq!(map.extent_count(), 4000);
    assert_eq!(map.private_committed_bytes(), 4000 * PAGE_SIZE);
    map.free(LOW + 1234 * ALLOCATION_GRANULARITY, 0, MEM_RELEASE).unwrap();
    let again = map.allocate(None, PAGE_SIZE, MEM_RESERVE, PAGE_READWRITE).unwrap();
    assert_eq!(again.base, LOW + 1234 * ALLOCATION_GRANULARITY);
}

#[test]
fn every_second_page_of_an_allocation_has_a_protection_of_its_own() {
    const PAGES: u64 = 2000;
    let mut map = <VmRegionMap>::new(LOW, HIGH);
    let base = map.allocate(None, PAGES * PAGE_SIZE, COMMITTED, PAGE_READWRITE).unwrap().base;
    for page in (0..PAGES).step_by(2) {
        map.protect(base + page * PAGE_SIZE, PAGE_SIZE, PAGE_READONLY).unwrap();
    }
    for page in 0..PAGES {
        let info = map.query_basic(base + page * PAGE_SIZE, HIGH).unwrap();
        let protect = if page % 2 == 0 { PAGE_READONLY } else { PAGE_READWRITE };
        assert_eq!((info.region_size, info.protect), (PAGE_SIZE, protect));
    }
    map.protect(base, PAGES * PAGE_SIZE, PAGE_READONLY).unwrap();
    assert_eq!(map.protected_run_count(), 1);
}

#[test]
fn a_process_has_thousands_of_view_ranges() {
    let mut table = <VmCommittedRangeTable>::new();
    for image in 0..1000u64 {
        let base = 0x1000_0000 + image * 0x10_0000;
        for (section, protect) in [PAGE_READONLY, PAGE_EXECUTE_READ, PAGE_READWRITE].iter().enumerate() {
            let page = base + section as u64 * PAGE_SIZE;
            table.register(VmCommittedRange::image_region(page, PAGE_SIZE, base, *protect)).unwrap();
        }
    }
    assert_eq!(table.range_count(), 3000);
    assert_eq!(table.unregister_allocation_base(0x1000_0000 + 500 * 0x10_0000), Ok(3));
    assert_eq!(table.range_count(), 2997);
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Page {
    allocation: u64,
    default: u32,
    own: Option<u32>,
    committed: bool,
}

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % limit
    }
}

fn check<M: shared_list::TableMemory>(map: &VmRegionMap<M>, pages: &[Option<Page>]) {
    for (index, page) in pages.iter().enumerate() {
        let address = LOW + index as u64 * PAGE_SIZE;
        let extent = map.extent_at(address);
        assert_eq!(extent.map(|extent| extent.allocation_base), page.map(|page| page.allocation));
        assert_eq!(map.is_committed(address), page.is_some_and(|page| page.committed));
        assert_eq!(
            map.protection_at(address),
            page.filter(|page| page.committed).map(|page| page.own.unwrap_or(page.default)),
        );
        let info = map.query_basic(address, HIGH).unwrap();
        assert!(info.base_address == address && info.region_size >= PAGE_SIZE);
        let same = |other: &Option<Page>| match (page, other) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.allocation == b.allocation
                    && a.committed == b.committed
                    && (!a.committed || a.own.unwrap_or(a.default) == b.own.unwrap_or(b.default))
            }
            _ => false,
        };
        let run = pages[index..].iter().take_while(|other| same(other)).count();
        if index + run < pages.len() {
            assert!(info.region_size <= run as u64 * PAGE_SIZE);
        }
    }
}

/// Random calls, compared page by page with the plainest possible table. A full table refuses the
/// call and stays what it was.
#[test]
fn the_table_says_what_each_page_is() {
    const PAGES: usize = 128;
    for seed in 1..40u64 {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut map = VmRegionMap::<LimitedMemory<12>>::new(LOW, LOW + PAGES as u64 * PAGE_SIZE);
        let mut pages: Vec<Option<Page>> = vec![None; PAGES];
        let mut full = 0;
        for _ in 0..400 {
            let first = random.below(PAGES as u64) as usize;
            let count = (1 + random.below(6) as usize).min(PAGES - first);
            let (base, size) = (LOW + first as u64 * PAGE_SIZE, count as u64 * PAGE_SIZE);
            let protection = [PAGE_READONLY, PAGE_READWRITE, PAGE_NOACCESS][random.below(3) as usize];
            let before = map.clone();
            let mut expected = pages.clone();
            let call = random.below(5);
            let result = match call {
                0 => map.allocate(Some(base), size, COMMITTED, protection).map(|plan| {
                    let first = ((plan.base - LOW) / PAGE_SIZE) as usize;
                    for page in &mut expected[first..][..(plan.size / PAGE_SIZE) as usize] {
                        assert_eq!(*page, None);
                        *page = Some(Page { allocation: plan.base, default: protection, own: None, committed: true });
                    }
                }),
                1 => map.allocate(Some(base), size, MEM_COMMIT, protection).map(|_| {
                    for page in expected[first..][..count].iter_mut().flatten() {
                        *page = Page { default: protection, own: None, committed: true, ..*page };
                    }
                }),
                2 => map.protect(base, size, protection).map(|_| {
                    for page in expected[first..][..count].iter_mut().flatten() {
                        page.own = (protection != page.default).then_some(protection);
                    }
                }),
                3 => map.free(base, size, MEM_DECOMMIT).map(|_| {
                    for page in expected[first..][..count].iter_mut().flatten() {
                        *page = Page { own: None, committed: false, ..*page };
                    }
                }),
                _ => map.free(base, size, MEM_RELEASE).map(|_| {
                    let allocation = expected[first].unwrap().allocation;
                    expected[first..][..count].fill(None);
                    for page in expected[first + count..].iter_mut().flatten() {
                        if page.allocation == allocation {
                            page.allocation = base + size;
                        }
                    }
                }),
            };
            match result {
                Ok(()) => pages = expected,
                Err(status) => {
                    full += usize::from(status == STATUS_INSUFFICIENT_RESOURCES);
                    assert!(map == before);
                }
            }
            check(&map, &pages);
        }
        assert!(full > 0);
    }
}
