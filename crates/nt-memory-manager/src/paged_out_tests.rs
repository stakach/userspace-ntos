extern crate std;

use super::*;
use crate::paging_file::PagingFileSizes;
use crate::MemoryLifetime;

const OWNER: WorkingSetOwnerId = 3;
const FILE: u64 = 0x55;
const LIFETIME: MemoryLifetime = MemoryLifetime::Process(crate::ProcessIdentity {
    pid: 1,
    generation: crate::ProcessGeneration::Hosted(1),
});

fn entry(page: u64, backing: u64) -> PagefilePage {
    PagefilePage { owner: OWNER, lifetime: LIFETIME, page, protection: 4, backing }
}

fn store(pages: &[(u64, u64)]) -> PagefileStore {
    let mut store = PagefileStore::new();
    store.add_file(FILE, PagingFileSizes::new(1 << 20, 1 << 20).unwrap()).unwrap();
    for (page, frame) in pages {
        let plan = store.prepare_publish(entry(*page, *frame)).unwrap();
        store.commit_publish(plan).unwrap();
    }
    store
}

fn in_use(store: &PagefileStore) -> u32 {
    store.files().usage().map(|file| file.in_use).sum()
}

/// Write the oldest page and give up its frame.
fn page_out(store: &mut PagefileStore) -> u64 {
    let write = store.begin_write().unwrap().unwrap();
    store.finish_write(write, true).unwrap();
    let mut freed = 0;
    assert_eq!(store.reuse_standby_with(|frame| { freed = frame; Ok(()) }), Ok(true));
    freed
}

#[test]
fn the_oldest_page_is_written_then_its_frame_reused() {
    let mut store = store(&[(0x1000, 11), (0x2000, 12)]);
    let write = store.begin_write().unwrap().unwrap();
    assert_eq!((write.frame(), write.file()), (11, FILE));
    assert_eq!(store.residency(OWNER, 0x1000), Some(PageResidency::InMemory));
    assert_eq!(store.reuse_standby_with(|_| panic!("nothing is written yet")), Ok(false));

    store.finish_write(write, true).unwrap();
    assert_eq!(store.finish_write(write, true), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(store.residency(OWNER, 0x1000), Some(PageResidency::InMemory));
    // A refused transfer keeps the frame.
    assert_eq!(store.reuse_standby_with(|_| Err(7)), Err(7));
    assert_eq!(store.residency(OWNER, 0x1000), Some(PageResidency::InMemory));
    assert_eq!(store.reuse_standby_with(|frame| { assert_eq!(frame, 11); Ok(()) }), Ok(true));
    assert_eq!(store.residency(OWNER, 0x1000), Some(PageResidency::InFile));
    assert_eq!(store.page(OWNER, 0x1000), None);
    assert!(store.contains(OWNER, 0x1000));
    assert_eq!(in_use(&store), 1);
}

#[test]
fn a_page_is_taken_back_while_it_is_written_or_once_it_is() {
    for settled_first in [false, true] {
        let mut store = store(&[(0x1000, 11)]);
        let write = store.begin_write().unwrap().unwrap();
        if settled_first {
            store.finish_write(write, true).unwrap();
        }
        assert_eq!(store.page(OWNER, 0x1000), Some(entry(0x1000, 11)));
        assert_eq!(store.take_for(OWNER, LIFETIME, 0x1000), Ok(Some(entry(0x1000, 11))));
        if !settled_first {
            assert_eq!(in_use(&store), 1, "the driver still writes to the slot");
            // The page can be trimmed again before the first write settles.
            store.restore(entry(0x1000, 11)).unwrap();
            assert_eq!(store.finish_write(write, true), Ok(()));
            assert_eq!(store.reuse_standby_with(|_| panic!("the new version is unwritten")), Ok(false));
        }
        assert_eq!(in_use(&store), 0, "the file copy is stale once the page can change");
        assert_eq!(store.finish_write(write, true), Err(STATUS_INVALID_PARAMETER));
    }
}

#[test]
fn a_failed_write_leaves_the_page_in_memory() {
    let mut store = store(&[(0x1000, 11)]);
    let write = store.begin_write().unwrap().unwrap();
    store.finish_write(write, false).unwrap();
    assert_eq!(in_use(&store), 0);
    assert_eq!(store.page(OWNER, 0x1000), Some(entry(0x1000, 11)));
    assert_eq!(store.reuse_standby_with(|_| panic!("not written")), Ok(false));
}

#[test]
fn a_paged_out_page_is_read_into_a_new_frame() {
    let mut store = store(&[(0x1000, 11)]);
    let write = store.begin_write().unwrap().unwrap();
    store.finish_write(write, true).unwrap();
    store.reuse_standby_with(|_| Ok(())).unwrap();

    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 21).unwrap();
    assert_eq!((read.frame(), read.file(), read.offset()), (21, FILE, write.offset()));
    assert_eq!(store.begin_read(OWNER, LIFETIME, 0x1000, 22), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(store.finish_write(read, true), Err(STATUS_INVALID_PARAMETER));
    // A failed read gives the frame back and can be tried again.
    assert_eq!(store.finish_read(read, false), Ok(Some(21)));
    assert_eq!(store.residency(OWNER, 0x1000), Some(PageResidency::InFile));
    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 23).unwrap();
    assert_eq!(store.finish_read(read, true), Ok(None));
    assert_eq!(store.take(OWNER, 0x1000), Ok(Some(entry(0x1000, 23))));
    assert_eq!(in_use(&store), 0);
}

#[test]
fn protection_changes_wherever_the_page_is() {
    let mut store = store(&[(0x1000, 11)]);
    page_out(&mut store);
    let plan = store.prepare_protection(OWNER, 0x1000, 2).unwrap().unwrap();
    store.commit_protection(plan).unwrap();
    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 21).unwrap();
    let plan = store.prepare_protection(OWNER, 0x1000, 0x20).unwrap().unwrap();
    store.commit_protection(plan).unwrap();
    store.finish_read(read, true).unwrap();
    assert_eq!(store.page(OWNER, 0x1000).unwrap().protection, 0x20);
}

#[test]
fn releasing_a_page_frees_its_slot() {
    let mut store = store(&[(0x1000, 11), (0x2000, 12), (0x3000, 13)]);
    page_out(&mut store);
    // Only the file has it: nothing is left to retire.
    assert_eq!(store.begin_retirement(OWNER, 0x1000), Ok(None));
    assert!(!store.contains(OWNER, 0x1000));
    assert_eq!(in_use(&store), 0);
    // A written page retires its frame as before.
    let write = store.begin_write().unwrap().unwrap();
    store.finish_write(write, true).unwrap();
    assert_eq!(store.begin_retirement(OWNER, 0x2000).unwrap().unwrap().page().backing, 12);
    assert_eq!(in_use(&store), 0);
    assert_eq!(store.residency(OWNER, 0x2000), Some(PageResidency::Retiring));
    assert_eq!(store.begin_write().unwrap().unwrap().frame(), 13);
}

#[test]
fn no_write_starts_without_a_page_or_a_slot() {
    assert_eq!(store(&[]).begin_write(), Ok(None));
    let mut empty = PagefileStore::new();
    let plan = empty.prepare_publish(entry(0x1000, 11)).unwrap();
    empty.commit_publish(plan).unwrap();
    assert_eq!(empty.begin_write(), Ok(None));
    assert_eq!(empty.page(OWNER, 0x1000), Some(entry(0x1000, 11)));
}

/// A page the size of the real one, filled with `fill`.
fn frame_bytes(fill: u8) -> std::vec::Vec<u8> {
    std::vec![fill; WORKING_SET_PAGE_SIZE as usize]
}

#[test]
fn bytes_written_while_out_are_applied_in_order_by_the_read() {
    let mut store = store(&[(0x1000, 11)]);
    assert_eq!(
        store.write_paged(OWNER, LIFETIME, 0x1000, &[1]),
        Err(STATUS_INVALID_PARAMETER),
        "a page in memory is written directly"
    );
    page_out(&mut store);
    store.write_paged(OWNER, LIFETIME, 0x1010, &[1, 2, 3, 4]).unwrap();
    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 21).unwrap();
    store.write_paged(OWNER, LIFETIME, 0x1012, &[9]).unwrap();
    let mut bytes = frame_bytes(0xcc);
    store.apply_paged_writes(read, &mut bytes).unwrap();
    assert_eq!(&bytes[0x0f..0x15], &[0xcc, 1, 2, 9, 4, 0xcc]);
    store.finish_read(read, true).unwrap();
    // The file copy is stale, so the frame cannot be reused before another write.
    assert_eq!(store.reuse_standby_with(|_| panic!("stale copy")), Ok(false));
    assert_eq!(in_use(&store), 0);
    assert_eq!(store.begin_write().unwrap().unwrap().frame(), 21);
}

#[test]
fn a_failed_read_keeps_the_written_bytes() {
    let mut store = store(&[(0x1000, 11)]);
    page_out(&mut store);
    store.write_paged(OWNER, LIFETIME, 0x1000, &[7]).unwrap();
    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 21).unwrap();
    store.apply_paged_writes(read, &mut frame_bytes(0)).unwrap();
    store.finish_read(read, false).unwrap();
    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 22).unwrap();
    let mut bytes = frame_bytes(0);
    store.apply_paged_writes(read, &mut bytes).unwrap();
    assert_eq!(bytes[0], 7);
}

#[test]
fn a_read_with_unapplied_bytes_cannot_finish() {
    let mut store = store(&[(0x1000, 11)]);
    page_out(&mut store);
    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 21).unwrap();
    store.apply_paged_writes(read, &mut frame_bytes(0)).unwrap();
    store.write_paged(OWNER, LIFETIME, 0x1000, &[7]).unwrap();
    assert_eq!(store.finish_read(read, true), Err(STATUS_PAGE_BUSY));
    store.apply_paged_writes(read, &mut frame_bytes(0)).unwrap();
    assert_eq!(store.finish_read(read, true), Ok(None));
}

#[test]
fn a_write_stays_inside_one_page_of_its_owner() {
    let mut store = store(&[(0x1000, 11)]);
    page_out(&mut store);
    let other = MemoryLifetime::Process(crate::ProcessIdentity {
        pid: 2,
        generation: crate::ProcessGeneration::Hosted(1),
    });
    for (lifetime, address, bytes) in
        [(LIFETIME, 0x1fff, &[1, 2][..]), (other, 0x1000, &[1]), (LIFETIME, 0x2000, &[1])]
    {
        assert_eq!(
            store.write_paged(OWNER, lifetime, address, bytes),
            Err(STATUS_INVALID_PARAMETER)
        );
    }
    // Releasing the page drops them.
    store.write_paged(OWNER, LIFETIME, 0x1000, &[1]).unwrap();
    store.begin_retirement(OWNER, 0x1000).unwrap();
    assert!(!store.contains(OWNER, 0x1000));
}

#[test]
fn a_page_just_read_back_is_the_last_to_lose_its_frame() {
    // Its thread has yet to run again; taking the oldest record would give the frame away first.
    let mut store = store(&[(0x1000, 11), (0x2000, 12)]);
    page_out(&mut store);
    let transfer = store.begin_write().unwrap().unwrap();
    store.finish_write(transfer, true).unwrap();
    let read = store.begin_read(OWNER, LIFETIME, 0x1000, 21).unwrap();
    store.finish_read(read, true).unwrap();
    let mut reused = std::vec::Vec::new();
    while store
        .reuse_standby_with(|frame| {
            reused.push(frame);
            Ok(())
        })
        .unwrap()
    {}
    assert_eq!(reused, [12, 21]);
    assert!(!store.has_standby());
}

#[test]
fn a_page_can_be_released_while_it_is_written() {
    let mut store = store(&[(0x1000, 11)]);
    let write = store.begin_write().unwrap().unwrap();
    assert_eq!((write.page().owner, write.page().page), (OWNER, 0x1000));
    // The driver has its own copy of the bytes, so the frame can go at once.
    let retirement = store.begin_retirement_for(OWNER, LIFETIME, 0x1000).unwrap().unwrap();
    assert_eq!(retirement.page().backing, 11);
    assert_eq!(in_use(&store), 1);
    assert_eq!(store.finish_write(write, true), Ok(()));
    assert_eq!(in_use(&store), 0);
    assert_eq!(store.finish_write(write, true), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(store.residency(OWNER, 0x1000), Some(PageResidency::Retiring));
}

#[test]
fn a_page_can_be_released_while_it_is_read() {
    for read_ok in [true, false] {
        let mut store = store(&[(0x1000, 11)]);
        page_out(&mut store);
        store.write_paged(OWNER, LIFETIME, 0x1000, &[1]).unwrap();
        let read = store.begin_read(OWNER, LIFETIME, 0x1000, 21).unwrap();
        assert!(!store.is_released(read));
        assert_eq!(store.begin_retirement_for(OWNER, LIFETIME, 0x1000), Ok(None));
        assert!(store.is_released(read));
        assert!(!store.contains(OWNER, 0x1000));
        assert_eq!(store.first_for_owner(OWNER), None);
        assert_eq!(store.finish_read(read, read_ok), Ok(Some(21)));
        assert_eq!(in_use(&store), 0);
        assert!(!store.is_released(read));
    }
}
