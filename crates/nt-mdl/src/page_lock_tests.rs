use super::*;

const BAND: Range<u64> = 0x10_0000..0x11_0000;

fn mdl(domain: u64, address: u64) -> MdlKey {
    MdlKey::new(domain, 7, address).unwrap()
}

/// Lock `frames` for `key`, as the executive does: record a page, then map it.
fn lock(ledger: &mut FrameLockLedger, key: MdlKey, frames: &[u64], writable: bool) -> u64 {
    let base = ledger
        .begin(key, BAND, frames.len() as u64, writable)
        .unwrap();
    for (index, &physical) in frames.iter().enumerate() {
        let page = LockedPage {
            physical,
            alias: 100 + index as u64,
        };
        assert_eq!(ledger.hold(key, page), Ok(base + index as u64 * PAGE_SIZE));
    }
    base
}

/// Undo a lock, last page first, and return the frames whose capability comes back.
fn unlock(ledger: &mut FrameLockLedger, key: MdlKey) -> Vec<u64> {
    let mut returned = Vec::new();
    while ledger.last_page(key).is_some() {
        returned.extend(ledger.drop_last(key).unwrap());
    }
    ledger.end(key).unwrap();
    returned
}

#[test]
fn a_frame_stays_locked_until_the_last_mdl_unlocks_it() {
    let mut ledger = FrameLockLedger::new();
    let (first, second) = (mdl(1, 0x1000), mdl(2, 0x1000));
    lock(&mut ledger, first, &[0x5000, 0x6000], true);
    lock(&mut ledger, second, &[0x6000], false);
    assert!(unlock(&mut ledger, first).is_empty());
    assert!(!ledger.is_locked(0x5000));
    assert!(ledger.is_locked(0x6000), "the other driver still uses it");
    unlock(&mut ledger, second);
    assert!(!ledger.is_locked(0x6000));
}

#[test]
fn one_mdl_can_hold_a_frame_twice() {
    // Two pages of a view can be the same page of a section.
    let mut ledger = FrameLockLedger::new();
    let key = mdl(1, 0x1000);
    lock(&mut ledger, key, &[0x5000, 0x5000], false);
    ledger.drop_last(key).unwrap();
    assert!(ledger.is_locked(0x5000));
    ledger.drop_last(key).unwrap();
    assert!(!ledger.is_locked(0x5000));
}

#[test]
fn a_frame_given_up_while_locked_comes_back_with_the_last_unlock() {
    let mut ledger = FrameLockLedger::new();
    let (first, second) = (mdl(1, 0x1000), mdl(2, 0x1000));
    lock(&mut ledger, first, &[0x5000], true);
    lock(&mut ledger, second, &[0x5000], true);
    assert_eq!(
        ledger.adopt(0x9000, 41),
        Ok(false),
        "not locked: its owner recycles it"
    );
    assert_eq!(ledger.adopt(0x5000, 42), Ok(true));
    assert_eq!(ledger.adopt(0x5000, 43), Err(PageLockError::AlreadyAdopted));
    assert_eq!(ledger.adopted(0x5000), Some(42));
    assert!(unlock(&mut ledger, first).is_empty());
    assert_eq!(unlock(&mut ledger, second), [42]);
    assert_eq!(ledger.adopt(0x5000, 44), Ok(false));
}

#[test]
fn every_mapping_of_a_frame_can_be_restored() {
    let mut ledger = FrameLockLedger::new();
    let (first, second) = (mdl(1, 0x1000), mdl(2, 0x1000));
    let a = lock(&mut ledger, first, &[0x4000, 0x5000], true);
    let b = lock(&mut ledger, second, &[0x5000], false);
    let found: Vec<_> = ledger.mappings(0x5000).collect();
    assert_eq!(
        found,
        [
            LockedMapping {
                mdl: first,
                address: a + PAGE_SIZE,
                alias: 101,
                writable: true
            },
            LockedMapping {
                mdl: second,
                address: b,
                alias: 100,
                writable: false
            },
        ]
    );
    assert_eq!(
        ledger
            .mapping_at(1, 7, a + PAGE_SIZE)
            .map(|(mapping, _)| mapping),
        Some(found[0])
    );
    assert_eq!(ledger.mapping_at(1, 7, a + 2 * PAGE_SIZE), None);
    assert_eq!(
        ledger.mapping_at(1, 8, a),
        None,
        "another life of the driver"
    );
}

#[test]
fn ranges_of_one_driver_are_apart_and_drivers_do_not_share_a_band() {
    let mut ledger = FrameLockLedger::new();
    let a = lock(&mut ledger, mdl(1, 0x1000), &[0x4000, 0x5000], true);
    let b = lock(&mut ledger, mdl(1, 0x2000), &[0x6000], true);
    let other = lock(&mut ledger, mdl(2, 0x1000), &[0x7000], true);
    assert_eq!(a, BAND.start);
    assert!(
        b > a + 2 * PAGE_SIZE,
        "a page past the end of a buffer must fault"
    );
    assert_eq!(other, BAND.start);
    unlock(&mut ledger, mdl(1, 0x1000));
    assert_eq!(
        lock(&mut ledger, mdl(1, 0x3000), &[0x8000], true),
        a,
        "a free gap is used again"
    );
}

#[test]
fn a_full_band_and_a_bad_range_are_refused() {
    let mut ledger = FrameLockLedger::new();
    let pages = (BAND.end - BAND.start) / PAGE_SIZE;
    assert_eq!(
        ledger.begin(mdl(1, 0x1000), BAND, 0, true),
        Err(PageLockError::InvalidRange)
    );
    assert_eq!(
        ledger.begin(mdl(1, 0x1000), BAND, pages + 1, true),
        Err(PageLockError::InsufficientResources)
    );
    assert_eq!(
        ledger.begin(mdl(1, 0x1000), BAND, u64::MAX, true),
        Err(PageLockError::InsufficientResources)
    );
    ledger.begin(mdl(1, 0x1000), BAND, pages, true).unwrap();
    assert_eq!(
        ledger.begin(mdl(1, 0x2000), BAND, 1, true),
        Err(PageLockError::InsufficientResources)
    );
}

#[test]
fn a_lock_is_exact_for_its_mdl() {
    let mut ledger = FrameLockLedger::new();
    let key = mdl(1, 0x1000);
    let page = LockedPage {
        physical: 0x5000,
        alias: 9,
    };
    assert_eq!(ledger.hold(key, page), Err(PageLockError::NotLocked));
    lock(&mut ledger, key, &[0x4000], true);
    assert_eq!(
        ledger.begin(key, BAND, 1, true),
        Err(PageLockError::AlreadyLocked)
    );
    assert_eq!(
        ledger.hold(key, page),
        Err(PageLockError::NotLocked),
        "every page is held"
    );
    assert_eq!(
        ledger.end(key),
        Err(PageLockError::NotLocked),
        "a page is still held"
    );
    assert_eq!(ledger.base(key), Some(BAND.start));
    unlock(&mut ledger, key);
    assert_eq!(ledger.base(key), None);
    assert_eq!(ledger.end(key), Err(PageLockError::NotLocked));
}

#[test]
fn a_driver_that_ends_leaves_its_locks_to_be_found() {
    let mut ledger = FrameLockLedger::new();
    lock(&mut ledger, mdl(1, 0x1000), &[0x4000], true);
    lock(&mut ledger, mdl(2, 0x1000), &[0x4000], true);
    assert_eq!(ledger.first_of_domain(1, 7), Some(mdl(1, 0x1000)));
    assert_eq!(ledger.first_of_domain(1, 8), None);
    unlock(&mut ledger, mdl(1, 0x1000));
    assert_eq!(ledger.first_of_domain(1, 7), None);
    assert!(ledger.is_locked(0x4000));
}

#[test]
fn a_range_of_a_locked_buffer_is_split_at_its_pages() {
    let mut ledger = FrameLockLedger::new();
    let a = lock(&mut ledger, mdl(1, 0x1000), &[0x4000, 0x5000], false);
    lock(&mut ledger, mdl(1, 0x2000), &[0x6000], true);
    let parts = |address, length, write| {
        ledger.parts(1, 7, address, length, write).map(|parts| {
            parts
                .map(|part| (part.within, part.offset))
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(
        parts(a + 0x10, 0x20, false),
        Some(Vec::from([(0x10..0x30, 0)]))
    );
    assert_eq!(
        parts(a + 0xff0, 0x1010, false),
        Some(Vec::from([(0xff0..0x1000, 0), (0..0x1000, 0x10)]))
    );
    let aliases = ledger.parts(1, 7, a, 0x2000, false).unwrap();
    assert_eq!(
        aliases.map(|part| part.alias).collect::<Vec<_>>(),
        ledger
            .mappings(0x4000)
            .chain(ledger.mappings(0x5000))
            .map(|mapping| mapping.alias)
            .collect::<Vec<_>>()
    );
    assert_eq!(parts(a, 0, false), None);
    assert_eq!(parts(a + 0x1ff0, 0x11, false), None, "past the end");
    assert_eq!(parts(a - 8, 0x10, false), None, "before the start");
    assert_eq!(parts(a, usize::MAX, false), None);
    assert_eq!(parts(a, 8, true), None, "locked for reading only");
    assert!(
        ledger.parts(1, 8, a, 8, false).is_none(),
        "another life of the driver"
    );
}
