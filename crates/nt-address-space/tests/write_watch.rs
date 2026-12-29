use nt_address_space::write_watch::{WriteWatchRange, WriteWatchScan, WriteWatchTable};
use nt_address_space::{
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_SIZE, STATUS_INVALID_PARAMETER,
};

const BASE: u64 = 0x10_0000;
const OWNER: u64 = 7;

fn page(number: u64) -> u64 {
    BASE + number * PAGE_SIZE
}

fn watched(pages: u64) -> WriteWatchTable {
    let mut table = WriteWatchTable::new();
    table.watch(OWNER, BASE, pages * PAGE_SIZE).unwrap();
    table
}

fn written(table: &WriteWatchTable, from: u64, end: u64) -> Vec<u64> {
    let (mut from, mut pages) = (page(from), Vec::new());
    while let Some(found) = table.next_written(OWNER, from, page(end)) {
        pages.push((found - BASE) / PAGE_SIZE);
        from = found + PAGE_SIZE;
        if from == page(end) {
            break;
        }
    }
    pages
}

#[test]
fn a_new_region_has_no_written_page_and_no_write_access() {
    let table = watched(200);
    assert_eq!(written(&table, 0, 200), []);
    let mapped = |protection| table.mapped_protection(OWNER, page(3), protection);
    assert_eq!(mapped(PAGE_READWRITE), PAGE_READONLY);
    assert_eq!(mapped(PAGE_EXECUTE_READWRITE), PAGE_EXECUTE_READ);
    assert_eq!(mapped(PAGE_READWRITE | PAGE_GUARD), PAGE_READONLY | PAGE_GUARD);
    assert_eq!(mapped(PAGE_NOACCESS), PAGE_NOACCESS);
}

#[test]
fn a_write_gives_access_back_and_is_found_in_order() {
    let mut table = watched(200);
    for number in [199, 0, 64, 63, 130, 64] {
        assert_eq!(table.record_write(OWNER, page(number)), Ok(true));
    }
    assert_eq!(table.mapped_protection(OWNER, page(64), PAGE_READWRITE), PAGE_READWRITE);
    assert_eq!(written(&table, 0, 200), [0, 63, 64, 130, 199]);
    assert_eq!(written(&table, 1, 130), [63, 64]);
    table.reset_page(OWNER, page(64));
    assert_eq!(table.mapped_protection(OWNER, page(64), PAGE_READWRITE), PAGE_READONLY);
    assert_eq!(written(&table, 0, 200), [0, 63, 130, 199]);
}

#[test]
fn other_memory_is_left_alone() {
    let mut table = watched(4);
    assert_eq!(table.record_write(OWNER, page(4)), Ok(false));
    assert_eq!(table.record_write(OWNER + 1, page(1)), Ok(false));
    assert_eq!(table.mapped_protection(OWNER, page(4), PAGE_READWRITE), PAGE_READWRITE);
    assert_eq!(table.mapped_protection(OWNER + 1, page(1), PAGE_READWRITE), PAGE_READWRITE);
    assert_eq!(table.watch(OWNER, page(3), PAGE_SIZE), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(table.watch(OWNER + 1, page(3), PAGE_SIZE), Ok(()));
}

#[test]
fn a_range_covers_whole_pages_of_one_region() {
    let mut table = watched(4);
    table.watch(OWNER, page(4), PAGE_SIZE).unwrap();
    let resolve = |base, size| WriteWatchRange::resolve(&table, OWNER, base, size);
    assert_eq!(resolve(page(1) + 5, PAGE_SIZE), Ok(WriteWatchRange { base: page(1), end: page(3) }));
    assert_eq!(resolve(page(0), 4 * PAGE_SIZE), Ok(WriteWatchRange { base: page(0), end: page(4) }));
    for (base, size) in [
        (page(1), 0),
        (page(3), PAGE_SIZE + 1),
        (page(5), 1),
        (BASE - 1, 2),
        (page(1), u64::MAX),
        (u64::MAX - 4, 2),
    ] {
        assert_eq!(resolve(base, size), Err(STATUS_INVALID_PARAMETER), "{base:x}+{size:x}");
    }
}

#[test]
fn a_release_keeps_the_records_of_the_memory_that_stays() {
    let all = |table: &mut WriteWatchTable| {
        for number in 0..200 {
            table.record_write(OWNER, page(number)).unwrap();
        }
    };
    // From the middle, the start, the end, and everything.
    let mut table = watched(200);
    all(&mut table);
    table.release(OWNER, page(70), 60 * PAGE_SIZE).unwrap();
    assert_eq!(written(&table, 0, 70), (0..70).collect::<Vec<_>>());
    assert_eq!(written(&table, 130, 200), (130..200).collect::<Vec<_>>());
    assert!(!table.is_watched(OWNER, page(70)) && !table.is_watched(OWNER, page(129)));
    assert_eq!(table.next_written(OWNER, page(69), page(200)), Some(page(69)));

    table.release(OWNER, page(0), 10 * PAGE_SIZE).unwrap();
    table.release(OWNER, page(190), 10 * PAGE_SIZE).unwrap();
    assert!(!table.is_watched(OWNER, page(9)) && !table.is_watched(OWNER, page(190)));
    assert_eq!(written(&table, 10, 70), (10..70).collect::<Vec<_>>());
    assert_eq!(written(&table, 130, 190), (130..190).collect::<Vec<_>>());

    table.release(OWNER, page(130), 60 * PAGE_SIZE).unwrap();
    table.release(OWNER, page(10), 60 * PAGE_SIZE).unwrap();
    assert!(table.is_empty());
    // The same addresses start again unwritten.
    table.watch(OWNER, BASE, 4 * PAGE_SIZE).unwrap();
    assert_eq!(written(&table, 0, 4), []);
}

#[test]
fn an_ended_process_leaves_nothing_behind() {
    let mut table = watched(4);
    table.watch(OWNER + 1, BASE, PAGE_SIZE).unwrap();
    table.retire_owner(OWNER);
    assert!(!table.is_watched(OWNER, page(0)) && table.is_watched(OWNER + 1, page(0)));
}

#[test]
fn a_scan_stops_at_its_limit_and_reports_each_page_once() {
    let mut table = watched(200);
    for number in [1, 2, 70, 71, 150] {
        table.record_write(OWNER, page(number)).unwrap();
    }
    let range = WriteWatchRange::resolve(&table, OWNER, BASE, 200 * PAGE_SIZE).unwrap();
    for (limit, expected) in [(3, vec![1, 2, 70]), (5, vec![1, 2, 70, 71, 150]), (900, vec![1, 2, 70, 71, 150])] {
        let mut scan = WriteWatchScan::new(OWNER, range, limit);
        assert_eq!(scan.limit(), limit.min(200));
        let mut found = Vec::new();
        loop {
            let mut pages = [0; 2];
            let batch = scan.batch(&table, &mut pages);
            if batch.is_empty() {
                break;
            }
            found.extend(batch.iter().map(|at| (at - BASE) / PAGE_SIZE));
        }
        assert_eq!(found, expected);
        assert_eq!(scan.found(), expected.len() as u64);
    }
}
