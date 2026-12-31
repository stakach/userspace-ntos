#![allow(clippy::undocumented_unsafe_blocks)] // every buffer is a local of the test

extern crate std;

use super::*;
use std::collections::BTreeMap as Map;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::vec;

const STREAM: u64 = 0x1000;
const FILE: u64 = 0x2000;
const PAGE: usize = PAGE_BYTES as usize;
const VIEW: usize = VIEW_BYTES as usize;
const FAILED: i32 = 0xC000_0185_u32 as i32;

#[derive(Default)]
struct Disk {
    files: Map<u64, Vec<u8>>,
    reads: Vec<(u64, u32)>,
    writes: Vec<(u64, u32)>,
    fail_reads: bool,
    fail_writes: bool,
    valid_data: Vec<i64>,
    attached: Vec<u64>,
    closed: Vec<(u64, Vec<u64>)>,
    lost: Vec<i32>,
    posted: Vec<DeferredWrite>,
    views: usize,
    most_views: usize,
    lazy: i32,
    second_writers: u32,
    urgent: bool,
    refuse_lazy: bool,
}

#[derive(Default)]
struct Host {
    held: Mutex<bool>,
    changed: Condvar,
    disk: Mutex<Disk>,
    threads: bool,
    /// The next write meets it twice: when it begins and before it reaches the disk.
    slow_write: Mutex<Option<Arc<Barrier>>>,
}

impl Host {
    fn disk(&self) -> std::sync::MutexGuard<'_, Disk> {
        self.disk.lock().unwrap()
    }

    fn assert_free(&self) {
        // Another thread may own the lock at this moment, so only one thread can tell.
        assert!(
            self.threads || !*self.held.lock().unwrap(),
            "the lock is held across a call out"
        );
    }
}

fn layout() -> std::alloc::Layout {
    std::alloc::Layout::from_size_align(VIEW, PAGE).unwrap()
}

impl CacheHost for Host {
    fn lock(&self) {
        let mut held = self.held.lock().unwrap();
        while *held {
            assert!(self.threads, "one thread takes the lock twice");
            held = self.changed.wait(held).unwrap();
        }
        *held = true;
    }
    fn unlock(&self) {
        assert!(core::mem::take(&mut *self.held.lock().unwrap()));
        self.changed.notify_all();
    }
    fn wait(&self) {
        assert!(self.threads, "one thread waits for itself");
        let mut held = self.held.lock().unwrap();
        *held = false;
        self.changed.notify_all();
        held = self.changed.wait(held).unwrap();
        while *held {
            held = self.changed.wait(held).unwrap();
        }
        *held = true;
    }
    fn notify(&self) {
        self.changed.notify_all();
    }
    fn allocate_view(&self) -> *mut u8 {
        let mut disk = self.disk();
        disk.views += 1;
        disk.most_views = disk.most_views.max(disk.views);
        let view = unsafe { std::alloc::alloc(layout()) };
        // Memory from the pool holds what was there before.
        unsafe { view.write_bytes(0xEE, VIEW) };
        view
    }
    unsafe fn free_view(&self, view: *mut u8) {
        self.disk().views -= 1;
        std::alloc::dealloc(view, layout());
    }
    fn schedule(&self, soon: bool) {
        self.disk().urgent |= soon;
    }
    fn attach(&self, stream: u64) {
        self.disk().attached.push(stream);
    }
    fn detach(&self, stream: u64) {
        self.disk().attached.retain(|attached| *attached != stream);
    }
    fn read(&self, file: u64, offset: u64, buffer: *mut u8, length: u32) -> Result<u32, i32> {
        self.assert_free();
        let mut disk = self.disk();
        disk.reads.push((offset, length));
        if disk.fail_reads {
            return Err(FAILED);
        }
        let bytes = &disk.files[&file];
        let from = (offset as usize).min(bytes.len());
        let count = (length as usize).min(bytes.len() - from);
        if count == 0 {
            return Err(STATUS_END_OF_FILE);
        }
        unsafe { bytes[from..].as_ptr().copy_to_nonoverlapping(buffer, count) };
        Ok(count as u32)
    }
    fn write(&self, file: u64, offset: u64, buffer: *const u8, length: u32) -> Result<(), i32> {
        self.assert_free();
        assert!(offset.is_multiple_of(PAGE_BYTES) && u64::from(length).is_multiple_of(PAGE_BYTES));
        let slow = self.slow_write.lock().unwrap().take();
        if let Some(meeting) = slow {
            meeting.wait();
            meeting.wait();
        }
        let mut disk = self.disk();
        disk.writes.push((offset, length));
        if disk.fail_writes {
            return Err(FAILED);
        }
        let end = offset as usize + length as usize;
        let bytes = disk.files.entry(file).or_default();
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        let target = bytes[offset as usize..].as_mut_ptr();
        unsafe { buffer.copy_to_nonoverlapping(target, length as usize) };
        Ok(())
    }
    fn advance_valid_data(&self, _: u64, valid_data_length: i64) -> Result<(), i32> {
        self.assert_free();
        self.disk().valid_data.push(valid_data_length);
        Ok(())
    }
    fn acquire_for_lazy_write(&self, owner: LazyWriteOwner) -> bool {
        self.assert_free();
        assert_eq!(owner.callbacks, 7);
        let mut disk = self.disk();
        // File systems keep the lazy writer's thread, of which there is one for a file.
        disk.second_writers += u32::from(disk.lazy != 0);
        disk.lazy += i32::from(!disk.refuse_lazy);
        !disk.refuse_lazy
    }
    fn release_from_lazy_write(&self, _: LazyWriteOwner) {
        self.assert_free();
        self.disk().lazy -= 1;
    }
    fn lost_write(&self, _: u64, status: i32) {
        self.disk().lost.push(status);
    }
    fn post(&self, write: DeferredWrite) {
        self.assert_free();
        self.disk().posted.push(write);
    }
    fn closed(&self, file: u64, events: Vec<u64>) {
        self.assert_free();
        self.disk().closed.push((file, events));
    }
}

fn sizes(file_size: usize) -> CcFileSizes {
    let file_size = file_size as i64;
    CcFileSizes {
        allocation_size: file_size,
        file_size,
        valid_data_length: i64::MAX,
    }
}

fn contents(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8).collect()
}

fn cache(file: Vec<u8>, views: usize) -> DriverCache<Host> {
    let cache = DriverCache::new(Host::default(), views);
    let length = file.len();
    cache.host.disk().files.insert(FILE, file);
    let owner = LazyWriteOwner {
        callbacks: 7,
        context: 8,
    };
    assert_eq!(cache.open(STREAM, FILE, sizes(length), owner), Ok(true));
    cache
}

fn read(cache: &DriverCache<Host>, offset: usize, length: usize) -> Vec<u8> {
    let mut bytes = vec![0xAA; length];
    let count = unsafe { cache.read(STREAM, offset as u64, bytes.as_mut_ptr(), length, true) };
    bytes.truncate(count.unwrap().unwrap());
    bytes
}

fn write(cache: &DriverCache<Host>, offset: usize, bytes: &[u8]) -> Result<bool, i32> {
    unsafe {
        cache.write(
            STREAM,
            offset as u64,
            bytes.as_ptr(),
            bytes.len(),
            true,
            false,
        )
    }
}

#[test]
fn a_read_fills_the_view_once_and_stops_at_the_end_of_the_file() {
    let file = contents(VIEW + 5000);
    let cache = cache(file.clone(), 8);
    assert_eq!(read(&cache, 10, 100), file[10..110]);
    assert_eq!(read(&cache, 5000, 9000), file[5000..14000]);
    assert_eq!(cache.host.disk().reads, [(0, VIEW as u32)]);
    assert_eq!(read(&cache, VIEW - 3, 9999), file[VIEW - 3..]);
    // The last transfer covers the pages of the file, not the whole view.
    assert_eq!(
        cache.host.disk().reads[1..],
        [(VIEW as u64, 2 * PAGE as u32)]
    );
    assert_eq!(read(&cache, file.len(), 5), []);
}

#[test]
fn a_caller_that_cannot_wait_gets_only_what_is_there() {
    let cache = cache(contents(PAGE), 8);
    let mut bytes = [0u8; 8];
    let mut poll = || unsafe { cache.read(STREAM, 0, bytes.as_mut_ptr(), 8, false) };
    assert_eq!(poll(), Ok(None));
    read(&cache, 0, 1);
    assert_eq!(poll(), Ok(Some(8)));
}

#[test]
fn a_failed_read_is_reported_and_can_be_repeated() {
    let cache = cache(contents(PAGE), 8);
    cache.host.disk().fail_reads = true;
    let mut byte = 0u8;
    assert_eq!(
        unsafe { cache.read(STREAM, 0, &mut byte, 1, true) },
        Err(FAILED)
    );
    cache.host.disk().fail_reads = false;
    assert_eq!(read(&cache, 7, 1), [7]);
}

#[test]
fn a_write_keeps_the_rest_of_its_pages_and_reaches_the_file_when_flushed() {
    let mut file = contents(3 * PAGE);
    let cache = cache(file.clone(), 8);
    assert_eq!(write(&cache, PAGE - 10, &[1; 20]), Ok(true));
    file[PAGE - 10..PAGE + 10].fill(1);
    assert_eq!(read(&cache, 0, 3 * PAGE), file);
    assert!(cache.host.disk().writes.is_empty());
    assert_eq!(cache.flush(STREAM, None), (Ok(()), 2 * PAGE_BYTES));
    assert_eq!(cache.host.disk().files[&FILE], file);
    // Nothing is left to write.
    assert_eq!(cache.flush(STREAM, None), (Ok(()), 0));
}

#[test]
fn whole_pages_and_the_end_of_the_file_are_written_without_a_read() {
    let cache = cache(Vec::new(), 8);
    cache.set_sizes(STREAM, sizes(PAGE + 100));
    assert_eq!(write(&cache, 0, &[3; PAGE + 100]), Ok(true));
    assert!(cache.host.disk().reads.is_empty());
    // The page behind the end of the file is clean, not what the pool held.
    cache.flush(STREAM, None).0.unwrap();
    let disk = cache.host.disk();
    assert_eq!(disk.files[&FILE][..PAGE + 100], [3; PAGE + 100]);
    assert_eq!(disk.files[&FILE][PAGE + 100..], [0; PAGE - 100]);
}

#[test]
fn a_write_outside_the_file_or_an_unknown_stream_is_refused() {
    let cache = cache(contents(10), 8);
    assert_eq!(write(&cache, 5, &[0; 6]), Err(STATUS_INVALID_PARAMETER));
    let mut byte = 0u8;
    assert_eq!(
        unsafe { cache.read(1, 0, &mut byte, 1, true) },
        Err(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn a_write_through_is_on_disk_when_it_returns() {
    let cache = cache(contents(PAGE), 8);
    let bytes = [9u8; 4];
    assert_eq!(
        unsafe { cache.write(STREAM, 0, bytes.as_ptr(), 4, true, true) },
        Ok(true)
    );
    assert_eq!(cache.host.disk().files[&FILE][..5], [9, 9, 9, 9, 4]);
}

#[test]
fn a_flush_of_a_range_leaves_the_rest_unwritten() {
    let cache = cache(contents(VIEW * 2), 8);
    write(&cache, 0, &[1]).unwrap();
    write(&cache, VIEW + PAGE, &[1]).unwrap();
    assert_eq!(
        cache.flush(STREAM, Some((VIEW_BYTES, VIEW_BYTES))),
        (Ok(()), PAGE_BYTES)
    );
    assert_eq!(
        cache.host.disk().writes,
        [(VIEW_BYTES + PAGE_BYTES, PAGE as u32)]
    );
}

#[test]
fn a_failed_write_keeps_the_data_for_the_next_flush() {
    let cache = cache(contents(PAGE), 8);
    write(&cache, 0, &[1]).unwrap();
    cache.host.disk().fail_writes = true;
    assert_eq!(cache.flush(STREAM, None), (Err(FAILED), 0));
    cache.host.disk().fail_writes = false;
    assert_eq!(cache.flush(STREAM, None), (Ok(()), PAGE_BYTES));
    assert_eq!(cache.host.disk().files[&FILE][0], 1);
}

#[test]
fn a_shorter_file_forgets_its_end_and_a_longer_one_starts_empty() {
    let cache = cache(contents(3 * PAGE), 8);
    write(&cache, 2 * PAGE, &[5; PAGE]).unwrap();
    read(&cache, 0, 3 * PAGE);
    cache
        .host
        .disk()
        .files
        .get_mut(&FILE)
        .unwrap()
        .truncate(100);
    cache.set_sizes(STREAM, sizes(100));
    cache.set_sizes(STREAM, sizes(3 * PAGE));
    let bytes = read(&cache, 0, 3 * PAGE);
    assert_eq!(bytes[..100], contents(100));
    assert!(bytes[100..].iter().all(|byte| *byte == 0));
    // The cut pages were never written.
    assert_eq!(cache.flush(STREAM, None), (Ok(()), 0));
}

#[test]
fn a_purge_forgets_a_range_and_can_take_the_cache_maps_away() {
    let cache = cache(contents(2 * PAGE), 8);
    write(&cache, 0, &[1]).unwrap();
    assert!(cache.purge(STREAM, Some((0, 1)), false).files.is_empty());
    assert_eq!(read(&cache, 0, 2), [0, 1]);
    assert_eq!(cache.purge(STREAM, None, true).files, [FILE]);
    let disk = cache.host.disk();
    assert_eq!(disk.closed, [(FILE, vec![])]);
    assert_eq!((disk.views, disk.attached.len()), (0, 0));
}

#[test]
fn the_last_close_writes_the_data_before_the_file_is_let_go() {
    let cache = cache(contents(PAGE), 8);
    let owner = LazyWriteOwner {
        callbacks: 7,
        context: 8,
    };
    assert_eq!(cache.open(STREAM, FILE + 1, sizes(PAGE), owner), Ok(false));
    write(&cache, 0, &[1]).unwrap();
    assert!(cache.close(STREAM, FILE, None, Some(1)));
    assert!(!cache.host.disk().urgent);
    assert!(cache.close(STREAM, FILE + 1, None, Some(2)));
    assert!(cache.host.disk().urgent && cache.host.disk().closed.is_empty());
    assert!(!cache.lazy_write());
    let disk = cache.host.disk();
    assert_eq!(disk.closed, [(FILE, vec![1, 2])]);
    assert_eq!((disk.files[&FILE][0], disk.lazy, disk.views), (1, 0, 0));
}

#[test]
fn a_close_without_a_cache_map_signals_at_once() {
    let cache = cache(contents(PAGE), 8);
    assert!(!cache.close(STREAM + 1, FILE, None, Some(3)));
    assert_eq!(cache.host.disk().closed, [(0, vec![3])]);
    // A file object that never opened the stream does not close it for the others.
    assert!(!cache.close(STREAM, FILE + 9, None, None));
    assert_eq!(read(&cache, 0, 1), [0]);
}

#[test]
fn a_deleted_file_is_closed_without_writing() {
    let cache = cache(contents(PAGE), 8);
    write(&cache, 0, &[1]).unwrap();
    assert!(cache.close(STREAM, FILE, Some(0), None));
    let disk = cache.host.disk();
    assert_eq!(
        (disk.closed.len(), disk.writes.len(), disk.views),
        (1, 0, 0)
    );
}

#[test]
fn a_closed_file_that_cannot_be_written_is_let_go_and_reported() {
    let cache = cache(contents(PAGE), 8);
    write(&cache, 0, &[1]).unwrap();
    cache.close(STREAM, FILE, None, None);
    cache.host.disk().fail_writes = true;
    assert!(cache.lazy_write());
    assert!(cache.lazy_write());
    assert!(cache.host.disk().lost.is_empty());
    assert!(!cache.lazy_write());
    let disk = cache.host.disk();
    assert_eq!(
        (disk.lost.as_slice(), disk.closed.len(), disk.views),
        (&[FAILED][..], 1, 0)
    );
}

#[test]
fn the_lazy_writer_reports_how_far_the_file_is_valid() {
    let cache = cache(contents(2 * PAGE), 8);
    let known = CcFileSizes {
        valid_data_length: 10,
        ..sizes(2 * PAGE)
    };
    cache.set_sizes(STREAM, known);
    write(&cache, 0, &[1; PAGE + 5]).unwrap();
    cache.host.disk().refuse_lazy = true;
    assert!(cache.lazy_write());
    cache.host.disk().refuse_lazy = false;
    assert!(!cache.lazy_write());
    assert!(!cache.lazy_write());
    assert_eq!(cache.host.disk().valid_data, [PAGE as i64 + 5]);
}

#[test]
fn memory_stays_bounded_and_unwritten_data_is_never_dropped_for_it() {
    let length = VIEW * 12;
    let cache = cache(vec![0; length], 4);
    for view in 0..12 {
        assert_eq!(write(&cache, view * VIEW + 1, &[view as u8 + 1]), Ok(true));
    }
    for view in 0..12 {
        assert_eq!(read(&cache, view * VIEW, 2), [0, view as u8 + 1]);
    }
    assert!(cache.host.disk().most_views <= 4);
    cache.flush(STREAM, None).0.unwrap();
    assert!((0..12).all(|view| cache.host.disk().files[&FILE][view * VIEW + 1] == view as u8 + 1));
}

#[test]
fn a_writer_is_held_back_until_data_is_written() {
    let cache = cache(vec![0; VIEW * 4], 4);
    assert!(
        cache.can_write(VIEW_BYTES * 100, false, false),
        "an empty cache takes any write"
    );
    write(&cache, 0, &[1]).unwrap();
    write(&cache, VIEW, &[1]).unwrap();
    assert!(!cache.can_write(1, false, false));
    assert!(cache.can_write(1, true, false));
    assert_eq!(cache.host.disk().writes.len(), 2);
}

#[test]
fn threads_share_a_small_cache_without_losing_a_byte() {
    const THREADS: usize = 6;
    const BLOCK: usize = 3000;
    let host = Host {
        threads: true,
        ..Host::default()
    };
    let cache = DriverCache::new(host, 4);
    let length = THREADS * BLOCK * 40;
    let owner = LazyWriteOwner {
        callbacks: 7,
        context: 8,
    };
    for stream in 0..2u64 {
        cache
            .host
            .disk()
            .files
            .insert(FILE + stream, vec![0; length]);
        cache
            .open(STREAM + stream, FILE + stream, sizes(length), owner)
            .unwrap();
    }
    let value = |round: usize, thread: usize, stream: u64| {
        (round * 7 + thread * 31 + stream as usize * 101) as u8 | 1
    };
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let cache = &cache;
            scope.spawn(move || {
                for round in 0..40 {
                    for stream in 0..2 {
                        let key = STREAM + stream;
                        let at = ((round * THREADS + thread) * BLOCK) as u64;
                        let bytes = [value(round, thread, stream); BLOCK];
                        let through = round % 5 == 0;
                        let wrote =
                            unsafe { cache.write(key, at, bytes.as_ptr(), BLOCK, true, through) };
                        assert_eq!(wrote, Ok(true));
                        let mut back = [0u8; BLOCK];
                        let count = unsafe { cache.read(key, at, back.as_mut_ptr(), BLOCK, true) };
                        assert_eq!(count, Ok(Some(BLOCK)));
                        assert!(back == bytes, "round {round} thread {thread}");
                    }
                    if round % 7 == thread {
                        cache.lazy_write();
                    }
                }
            });
        }
    });
    for stream in 0..2 {
        cache.flush(STREAM + stream, None).0.unwrap();
        cache.close(STREAM + stream, FILE + stream, None, None);
        let disk = cache.host.disk();
        let blocks = disk.files[&(FILE + stream)][..length]
            .chunks(BLOCK)
            .enumerate();
        for (block, bytes) in blocks {
            let expected = value(block / THREADS, block % THREADS, stream);
            assert!(
                bytes.iter().all(|byte| *byte == expected),
                "stream {stream} block {block}"
            );
        }
    }
    let disk = cache.host.disk();
    assert!(disk.most_views <= 4);
    assert_eq!((disk.views, disk.closed.len()), (0, 2));
}

#[test]
fn zeros_reach_the_file_and_stop_at_its_end() {
    let file = contents(2 * VIEW + 100);
    let cache = cache(file.clone(), 8);
    assert_eq!(
        cache.zero(STREAM, 10, VIEW as u64 + 20, true, false),
        Ok(true)
    );
    let got = read(&cache, 0, file.len());
    assert!(got[..10] == file[..10] && got[VIEW + 20..] == file[VIEW + 20..]);
    assert!(got[10..VIEW + 20].iter().all(|byte| *byte == 0));
    // Beyond the end there is nothing to clear.
    assert_eq!(
        cache.zero(STREAM, 2 * VIEW as u64 + 50, u64::MAX, true, true),
        Ok(true)
    );
    let disk = cache.host.disk();
    assert!(disk.files[&FILE][2 * VIEW + 50..2 * VIEW + 100]
        .iter()
        .all(|byte| *byte == 0));
    assert!(disk.files[&FILE][2 * VIEW..2 * VIEW + 50] == file[2 * VIEW..2 * VIEW + 50]);
}

fn bytes(piece: &Piece) -> &[u8] {
    unsafe { core::slice::from_raw_parts(piece.data, piece.length as usize) }
}

#[test]
fn a_range_is_read_in_place_and_stays_until_it_is_given_back() {
    let file = contents(6 * VIEW);
    let cache = cache(file.clone(), 8);
    let pieces = cache.pieces_to_read(STREAM, VIEW as u64 - 7, 20).unwrap();
    assert_eq!(pieces.len(), 2);
    assert_eq!(bytes(&pieces[0]), &file[VIEW - 7..VIEW]);
    assert_eq!(bytes(&pieces[1]), &file[VIEW..VIEW + 13]);
    // More data than the cache holds goes through; the pieces keep their views.
    for _ in 0..3 {
        assert!(read(&cache, 0, file.len()) == file);
    }
    assert_eq!(bytes(&pieces[0]), &file[VIEW - 7..VIEW]);
    assert_eq!(
        cache.release(STREAM, pieces.iter().copied(), false, false),
        Ok(())
    );
    assert_eq!(cache.host.disk().writes, []);
}

#[test]
fn a_read_in_place_ends_with_the_file() {
    let cache = cache(contents(PAGE + 5), 8);
    let pieces = cache.pieces_to_read(STREAM, PAGE as u64, 4096).unwrap();
    assert_eq!(pieces.len(), 1);
    assert_eq!(pieces[0].length, 5);
    cache
        .release(STREAM, pieces.iter().copied(), false, false)
        .unwrap();
    assert_eq!(
        cache.pieces_to_read(STREAM, PAGE as u64 + 5, 9),
        Ok(Vec::new())
    );
}

#[test]
fn a_range_filled_in_place_is_written_once_it_is_given_back() {
    let file = contents(3 * PAGE);
    let cache = cache(file.clone(), 8);
    let offset = PAGE as u64 - 3;
    let pieces = cache
        .pieces_to_write(STREAM, offset, PAGE as u32 + 6)
        .unwrap();
    assert_eq!(pieces.len(), 1);
    unsafe { pieces[0].data.write_bytes(0x5A, PAGE + 6) };
    assert_eq!(cache.host.disk().writes, []);
    assert_eq!(
        cache.release(STREAM, pieces.iter().copied(), true, true),
        Ok(())
    );
    let disk = cache.host.disk();
    let now = &disk.files[&FILE];
    assert!(now[..PAGE - 3] == file[..PAGE - 3] && now[2 * PAGE + 3..] == file[2 * PAGE + 3..]);
    assert!(now[PAGE - 3..2 * PAGE + 3].iter().all(|byte| *byte == 0x5A));
}

#[test]
fn data_in_place_takes_at_most_a_quarter_of_the_views() {
    let cache = cache(contents(6 * VIEW), 8);
    let too_much = cache.pieces_to_read(STREAM, 0, 2 * VIEW as u32 + 1);
    assert_eq!(too_much, Err(STATUS_INSUFFICIENT_RESOURCES));
    let first = cache.pieces_to_read(STREAM, 0, VIEW as u32).unwrap();
    let second = cache.pieces_to_read(STREAM, VIEW as u64, 1).unwrap();
    // More of the same view costs nothing.
    let again = cache.pieces_to_read(STREAM, VIEW as u64, 9).unwrap();
    assert_eq!(
        cache.pieces_to_read(STREAM, 2 * VIEW as u64, 1),
        Err(STATUS_INSUFFICIENT_RESOURCES)
    );
    cache
        .release(STREAM, first.iter().copied(), false, false)
        .unwrap();
    cache
        .release(STREAM, second.iter().copied(), false, false)
        .unwrap();
    // One of the views is still in use, the other one is not.
    assert_eq!(
        cache.pieces_to_read(STREAM, 2 * VIEW as u64, VIEW as u32 + 1),
        Err(STATUS_INSUFFICIENT_RESOURCES)
    );
    cache
        .release(STREAM, again.iter().copied(), false, false)
        .unwrap();
    assert_eq!(
        cache
            .pieces_to_read(STREAM, 2 * VIEW as u64, VIEW as u32)
            .map(|pieces| pieces.len()),
        Ok(1)
    );
}

#[test]
fn a_failed_read_in_place_leaves_nothing_held() {
    let cache = cache(contents(6 * VIEW), 8);
    read(&cache, 0, 10);
    cache.host.disk().fail_reads = true;
    assert_eq!(
        cache.pieces_to_read(STREAM, VIEW as u64 - 1, 2),
        Err(FAILED)
    );
    cache.host.disk().fail_reads = false;
    let pieces = cache.pieces_to_read(STREAM, 0, 2 * VIEW as u32).unwrap();
    cache
        .release(STREAM, pieces.iter().copied(), false, false)
        .unwrap();
    assert!(cache.close(STREAM, FILE, None, None));
    assert_eq!(cache.host.disk().views, 0);
}

#[test]
fn a_write_in_place_must_lie_inside_the_file() {
    let cache = cache(contents(PAGE), 8);
    assert_eq!(
        cache.pieces_to_write(STREAM, 0, PAGE as u32 + 1),
        Err(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn whole_pages_filled_in_place_are_not_read_first() {
    let cache = cache(contents(3 * PAGE), 8);
    let pieces = cache
        .pieces_to_write(STREAM, PAGE as u64, 2 * PAGE as u32)
        .unwrap();
    assert_eq!(cache.host.disk().reads, []);
    assert!(bytes(&pieces[0]).iter().all(|byte| *byte == 0));
    cache
        .release(STREAM, pieces.iter().copied(), true, false)
        .unwrap();
    assert!(read(&cache, PAGE, PAGE).iter().all(|byte| *byte == 0));
}

#[test]
fn a_stream_without_a_cache_map_has_no_data_in_place() {
    let cache = cache(contents(PAGE), 8);
    let refused = Err(STATUS_INVALID_PARAMETER);
    assert_eq!(cache.pieces_to_read(STREAM + 8, 0, 1), refused);
    assert_eq!(
        cache.zero(STREAM + 8, 0, 1, true, false),
        Err(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn a_mapped_range_is_one_piece_of_the_cache() {
    let file = contents(2 * VIEW + 5);
    let cache = cache(file.clone(), 8);
    let at = VIEW as u64 + 2048;
    assert_eq!(cache.map(STREAM, at, 2048, false), Ok(Mapping::WouldBlock));
    let Ok(Mapping::InPlace(piece)) = cache.map(STREAM, at, 2048, true) else {
        panic!("the range is inside one view");
    };
    assert_eq!(bytes(&piece), &file[VIEW + 2048..VIEW + 4096]);
    // Others see and change the same data.
    write(&cache, VIEW + 2048, b"new").unwrap();
    assert_eq!(&bytes(&piece)[..3], b"new");
    assert_eq!(
        cache.map(STREAM, at, 1, false),
        Ok(Mapping::InPlace(Piece { length: 1, ..piece }))
    );
    // Two views are a quarter of all.
    let Ok(Mapping::InPlace(other)) = cache.map(STREAM, 0, 1, true) else {
        panic!("one view is in use");
    };
    assert_eq!(
        cache.map(STREAM, 2 * VIEW as u64, 1, true),
        Ok(Mapping::Copy)
    );
    cache.release(STREAM, [other], false, false).unwrap();
    for _ in 0..2 {
        cache.release(STREAM, [piece], false, false).unwrap();
    }
    assert_eq!(
        cache.map(STREAM, VIEW as u64 - 1, 2, true),
        Ok(Mapping::Copy)
    );
}

#[test]
fn a_mapping_ends_with_the_last_page_of_the_file() {
    let cache = cache(contents(PAGE + 5), 8);
    let refused = Err(STATUS_INVALID_PARAMETER);
    assert_eq!(
        cache.map(STREAM, PAGE as u64, PAGE as u32 + 1, true),
        refused
    );
    assert_eq!(cache.map(STREAM, 0, 0, true), refused);
    assert_eq!(cache.map(STREAM + 8, 0, 1, true), refused);
    let Ok(Mapping::InPlace(piece)) = cache.map(STREAM, PAGE as u64, PAGE as u32, true) else {
        panic!("the page exists");
    };
    assert!(bytes(&piece)[5..].iter().all(|byte| *byte == 0));
    cache.release(STREAM, [piece], false, false).unwrap();
}

#[test]
fn a_mapped_file_is_paged_from_its_cache() {
    let file = contents(PAGE + 100);
    let cache = cache(file.clone(), 8);
    let page_in = |offset: usize| {
        let mut page = vec![0xAA; PAGE];
        let read = unsafe { cache.page_in(STREAM, offset as u64, page.as_mut_ptr(), PAGE) };
        read.unwrap().map(|count| page[..count].to_vec())
    };
    // What was written and has not reached the volume is what a mapping shows.
    write(&cache, 10, b"new").unwrap();
    assert_eq!(cache.host.disk().files[&FILE], file);
    assert_eq!(
        page_in(0).unwrap()[..14],
        [&file[..10], b"new", &file[13..14]].concat()
    );
    assert_eq!(page_in(PAGE).unwrap(), file[PAGE..]);
    assert_eq!(page_in(2 * PAGE), Err(STATUS_END_OF_FILE));
}

#[test]
fn a_page_of_a_mapped_file_replaces_the_cached_one_and_reaches_the_volume() {
    let cache = cache(contents(PAGE + 100), 8);
    write(&cache, PAGE + 1, b"old").unwrap();
    let page = vec![0x55; PAGE];
    let page_out =
        |offset: usize| unsafe { cache.page_out(STREAM, offset as u64, page.as_ptr(), PAGE) };
    assert_eq!(page_out(PAGE), Some(Ok(100)));
    assert_eq!(read(&cache, PAGE, PAGE), page[..100]);
    assert_eq!(
        cache.host.disk().files[&FILE][PAGE..PAGE + 100],
        page[..100]
    );
    assert_eq!(page_out(2 * PAGE), Some(Ok(0)));
    cache.host.disk().fail_writes = true;
    assert_eq!(page_out(0), Some(Err(FAILED)));
}

#[test]
fn pages_of_a_file_that_is_not_cached_are_the_file_systems() {
    let cache = cache(contents(PAGE), 8);
    let mut page = vec![0u8; PAGE];
    unsafe {
        assert_eq!(cache.page_in(STREAM + 8, 0, page.as_mut_ptr(), PAGE), None);
        assert_eq!(cache.page_out(STREAM + 8, 0, page.as_ptr(), PAGE), None);
    }
}

fn pin(cache: &DriverCache<Host>, offset: usize, length: usize) -> Piece {
    let pinned = cache.pin(STREAM, offset as u64, length as u32, true);
    pinned.unwrap().expect("a pin that may wait ends")
}

#[test]
fn pinned_data_is_changed_in_place_and_written_later() {
    let file = contents(3 * PAGE);
    let cache = cache(file.clone(), 8);
    assert_eq!(cache.pin(STREAM, PAGE as u64, 32, false), Ok(None));
    let piece = pin(&cache, PAGE + 32, 32);
    assert_eq!(bytes(&piece), &file[PAGE + 32..PAGE + 64]);
    cache.set_dirty(STREAM, piece);
    unsafe { piece.data.write_bytes(0x5A, 32) };
    assert_eq!(read(&cache, PAGE + 32, 32), [0x5A; 32]);
    assert_eq!(cache.host.disk().writes, []);
    assert_eq!(cache.unpin(STREAM, piece, true, false), Ok(()));
    assert_eq!(cache.host.disk().writes, []);
    assert!(!cache.lazy_write());
    let disk = cache.host.disk();
    assert_eq!(disk.writes, [(PAGE as u64, PAGE as u32)]);
    assert_eq!(disk.files[&FILE][PAGE + 32..PAGE + 64], [0x5A; 32]);
    assert!(disk.files[&FILE][PAGE + 64..] == file[PAGE + 64..]);
}

#[test]
fn a_change_after_the_data_was_written_out_is_not_lost() {
    let cache = cache(contents(PAGE), 8);
    let piece = pin(&cache, 0, 32);
    cache.set_dirty(STREAM, piece);
    // The lazy writer comes between the mark and the change.
    cache.lazy_write();
    unsafe { piece.data.write_bytes(0x5A, 32) };
    cache.unpin(STREAM, piece, true, false).unwrap();
    cache.lazy_write();
    assert_eq!(cache.host.disk().files[&FILE][..32], [0x5A; 32]);
}

#[test]
fn a_pin_given_back_through_the_cache_tells_whether_the_write_failed() {
    let cache = cache(contents(2 * PAGE), 8);
    let piece = pin(&cache, 0, 32);
    cache.set_dirty(STREAM, piece);
    write(&cache, PAGE, b"other").unwrap();
    cache.host.disk().fail_writes = true;
    assert_eq!(cache.unpin(STREAM, piece, true, true), Err(FAILED));
    cache.host.disk().fail_writes = false;
    // The data waits for the next attempt, and only the pinned range is written.
    let piece = pin(&cache, 0, 32);
    assert_eq!(cache.unpin(STREAM, piece, true, true), Ok(()));
    assert_eq!(cache.host.disk().writes.last(), Some(&(0, PAGE as u32)));
}

#[test]
fn clean_pins_write_nothing() {
    let cache = cache(contents(PAGE), 8);
    let piece = pin(&cache, 0, 32);
    assert_eq!(cache.unpin(STREAM, piece, false, true), Ok(()));
    assert!(!cache.lazy_write());
    assert_eq!(cache.host.disk().writes, []);
}

#[test]
fn many_pins_share_views_and_leave_some_for_the_rest() {
    let file = contents(8 * VIEW);
    let cache = cache(file.clone(), 8);
    // Every page of three views.
    let pins: Vec<_> = (0..48).map(|page| pin(&cache, page * PAGE, PAGE)).collect();
    let refused = Err(STATUS_INSUFFICIENT_RESOURCES);
    assert_eq!(cache.pin(STREAM, 3 * VIEW as u64, 1, true), refused);
    for piece in &pins {
        cache.set_dirty(STREAM, *piece);
    }
    // Neither reads nor writes of the rest are held up by them.
    write(&cache, 4 * VIEW, &vec![1; 4 * VIEW]).unwrap();
    assert!(read(&cache, 0, 4 * VIEW) == file[..4 * VIEW]);
    for piece in pins {
        cache.unpin(STREAM, piece, true, false).unwrap();
    }
    let piece = pin(&cache, 3 * VIEW, 1);
    cache.unpin(STREAM, piece, false, false).unwrap();
}

#[test]
fn a_pin_lies_inside_one_view_and_the_file() {
    let cache = cache(contents(2 * VIEW), 8);
    // It cannot be copied, because the change would not reach the file.
    let refused = Err(STATUS_INSUFFICIENT_RESOURCES);
    assert_eq!(cache.pin(STREAM, VIEW as u64 - 1, 2, true), refused);
    let refused = Err(STATUS_INVALID_PARAMETER);
    assert_eq!(cache.pin(STREAM, 2 * VIEW as u64, 1, true), refused);
    assert_eq!(cache.pin(STREAM + 8, 0, 1, true), refused);
}

#[test]
fn data_in_use_is_not_purged() {
    let file = contents(2 * VIEW);
    let cache = cache(file.clone(), 8);
    let piece = pin(&cache, 0, 32);
    cache.set_dirty(STREAM, piece);
    let purge = |range| cache.purge(STREAM, range, false).complete;
    assert!(!purge(None));
    assert!(!purge(Some((0, 1))));
    assert!(purge(Some((VIEW as u64, 0))));
    assert_eq!(bytes(&piece), &file[..32]);
    cache.unpin(STREAM, piece, true, false).unwrap();
    assert!(purge(None));
    cache.lazy_write();
    assert_eq!(cache.host.disk().writes, []);
}

#[test]
fn a_closed_file_stays_until_its_pins_are_given_back() {
    let cache = cache(contents(PAGE), 8);
    let piece = pin(&cache, 0, 32);
    assert!(cache.close(STREAM, FILE, None, None));
    assert_eq!(cache.host.disk().closed, []);
    unsafe { piece.data.write_bytes(0x5A, 32) };
    cache.unpin(STREAM, piece, true, true).unwrap();
    let disk = cache.host.disk();
    assert_eq!(disk.closed, [(FILE, vec![])]);
    assert_eq!(disk.files[&FILE][..32], [0x5A; 32]);
}

#[test]
fn unwritten_data_is_known_by_its_file() {
    let cache = cache(contents(PAGE), 8);
    assert_eq!(
        (cache.file_of(STREAM), cache.file_of(STREAM + 8)),
        (Some(FILE), None)
    );
    assert!(!cache.has_unwritten(|_| true));
    write(&cache, 0, b"new").unwrap();
    assert!(cache.has_unwritten(|file| file == FILE));
    assert!(!cache.has_unwritten(|file| file != FILE));
    cache.flush(STREAM, None).0.unwrap();
    assert!(!cache.has_unwritten(|_| true));
}

fn deferred(name: u64, bytes: usize) -> DeferredWrite {
    DeferredWrite {
        routine: 1,
        contexts: [name, 0],
        bytes: bytes as u64,
    }
}

fn posted(cache: &DriverCache<Host>) -> Vec<u64> {
    let posted = core::mem::take(&mut cache.host.disk().posted);
    posted.iter().map(|write| write.contexts[0]).collect()
}

#[test]
fn deferred_writes_are_called_in_order_when_they_fit() {
    let cache = cache(contents(8 * VIEW), 8);
    write(&cache, 0, &vec![1; 4 * VIEW]).unwrap();
    cache.host.disk().fail_writes = true;
    assert!(!cache.can_write(1, false, false));
    cache.defer(deferred(1, 2 * VIEW - 1), false);
    cache.defer(deferred(2, 2 * VIEW - 1), false);
    cache.defer(deferred(3, 1), false);
    // It was called and did not fit after all.
    cache.defer(deferred(4, 1), true);
    assert!(cache.host.disk().urgent);
    assert!(cache.lazy_write());
    assert_eq!(posted(&cache), []);
    cache.host.disk().fail_writes = false;
    // Four views may wait: one, two, and not two more.
    assert!(cache.lazy_write(), "there are more to call");
    assert_eq!(posted(&cache), [4, 1]);
    // A new write does not overtake them.
    assert!(!cache.can_write(1, false, false));
    assert!(cache.can_write(1, false, true));
    assert!(!cache.lazy_write());
    assert_eq!(posted(&cache), [2, 3]);
    assert!(cache.can_write(1, false, false));
}

#[test]
fn a_deferred_write_of_any_size_is_called_when_nothing_waits() {
    let cache = cache(contents(PAGE), 8);
    cache.defer(deferred(1, 100 * VIEW), false);
    cache.defer(deferred(2, 1), false);
    assert!(cache.lazy_write());
    assert_eq!(posted(&cache), [1]);
    assert!(!cache.lazy_write());
    assert_eq!(posted(&cache), [2]);
}

#[test]
fn data_without_write_behind_waits_for_a_flush_or_the_close() {
    let cache = cache(contents(PAGE), 8);
    cache.set_attributes(
        STREAM,
        CacheAttributes {
            no_write_behind: true,
            ..Default::default()
        },
    );
    write(&cache, 0, b"new").unwrap();
    assert!(!cache.lazy_write());
    assert_eq!(cache.host.disk().writes, []);
    cache.flush(STREAM, None).0.unwrap();
    write(&cache, 0, b"two").unwrap();
    assert!(cache.close(STREAM, FILE, None, None));
    cache.lazy_write();
    assert_eq!(cache.host.disk().writes.len(), 2);
    assert_eq!(cache.host.disk().closed.len(), 1);
}

#[test]
fn without_read_ahead_only_the_wanted_pages_are_read() {
    let file = contents(VIEW);
    let cache = cache(file.clone(), 8);
    cache.set_attributes(
        STREAM,
        CacheAttributes {
            no_read_ahead: true,
            ..Default::default()
        },
    );
    assert!(read(&cache, 2 * PAGE + 9, PAGE) == file[2 * PAGE + 9..3 * PAGE + 9]);
    let expected = [(2 * PAGE as u64, 2 * PAGE as u32)];
    assert_eq!(cache.host.disk().reads, expected);
}

#[test]
fn pages_read_ahead_need_no_wait_and_take_nobodys_place() {
    let cache = cache(contents(10 * VIEW), 8);
    assert_eq!(cache.prefetch(STREAM + 8, 0, 1), None);
    let page = PAGE as u64;
    assert_eq!(cache.prefetch(STREAM, page, VIEW as u64), Some(Ok(())));
    let mut byte = 0;
    let read = |at: u64, byte: &mut u8| unsafe { cache.read(STREAM, at, byte, 1, false) };
    assert_eq!(read(page, &mut byte), Ok(Some(1)));
    assert_eq!(read(VIEW as u64, &mut byte), Ok(Some(1)));
    // More than the cache holds, and more than the file has.
    assert_eq!(cache.prefetch(STREAM, 0, 99 * VIEW as u64), Some(Ok(())));
    assert_eq!(read(page, &mut byte), Ok(Some(1)));
    assert_eq!(read(7 * VIEW as u64, &mut byte), Ok(Some(1)));
    assert_eq!(read(8 * VIEW as u64, &mut byte), Ok(None));
    cache.purge(STREAM, None, false);
    cache.host.disk().fail_reads = true;
    assert_eq!(cache.prefetch(STREAM, 0, 1), Some(Err(FAILED)));
}

#[test]
fn an_aborted_write_leaves_what_the_file_holds() {
    let file = contents(3 * PAGE);
    let cache = cache(file.clone(), 8);
    write(&cache, 2 * PAGE, b"new").unwrap();
    let pieces = cache.pieces_to_write(STREAM, 0, 2 * PAGE as u32).unwrap();
    unsafe { pieces[0].data.write_bytes(0x5A, PAGE) };
    cache.abort(STREAM, pieces);
    assert!(read(&cache, 0, 2 * PAGE) == file[..2 * PAGE]);
    assert_eq!(read(&cache, 2 * PAGE, 3), b"new");
}

fn claim(ticket: u64, offset: u64, owner: u64, exclusive: bool) -> PinClaim {
    PinClaim {
        ticket,
        stream: STREAM,
        offset,
        length: 32,
        owner,
        exclusive,
    }
}

#[test]
fn an_exclusive_pin_keeps_other_owners_away() {
    let cache = DriverCache::new(Host::default(), 8);
    assert_eq!(cache.claim(claim(1, 0, 10, false), false), Ok(true));
    assert_eq!(cache.claim(claim(2, 16, 11, false), false), Ok(true));
    // Two others share the bytes, then one of them, then nobody.
    assert_eq!(cache.claim(claim(3, 0, 12, true), false), Ok(false));
    cache.end_claim(1);
    assert_eq!(cache.claim(claim(3, 0, 12, true), false), Ok(false));
    cache.end_claim(2);
    assert_eq!(cache.claim(claim(3, 0, 12, true), false), Ok(true));
    assert_eq!(cache.claim(claim(4, 31, 10, false), false), Ok(false));
    // Bytes beside them, another stream and the owner itself are free.
    assert_eq!(cache.claim(claim(5, 32, 10, true), false), Ok(true));
    let elsewhere = PinClaim {
        stream: STREAM + 1,
        ..claim(6, 0, 10, true)
    };
    assert_eq!(cache.claim(elsewhere, false), Ok(true));
    assert_eq!(cache.claim(claim(7, 0, 12, false), false), Ok(true));
}

#[test]
fn a_claim_may_change_its_owner() {
    let cache = DriverCache::new(Host::default(), 8);
    assert_eq!(cache.claim(claim(1, 0, 10, false), false), Ok(true));
    cache.set_claim_owner(1, 3);
    // The thread that pinned is one of the others now.
    assert_eq!(cache.claim(claim(2, 0, 10, true), false), Ok(false));
    assert_eq!(cache.claim(claim(3, 0, 3, true), false), Ok(true));
}

#[test]
fn a_thread_waits_for_an_exclusive_pin() {
    let host = Host {
        threads: true,
        ..Host::default()
    };
    let cache = DriverCache::new(host, 8);
    let given_back = std::sync::atomic::AtomicBool::new(false);
    let order = std::sync::atomic::Ordering::SeqCst;
    cache.claim(claim(1, 0, 10, true), false).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert_eq!(cache.claim(claim(2, 0, 11, true), true), Ok(true));
            assert!(given_back.load(order));
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        given_back.store(true, order);
        cache.end_claim(1);
    });
}

#[test]
fn one_thread_at_a_time_writes_a_stream_lazily() {
    const ROUNDS: usize = 200;
    let host = Host {
        threads: true,
        ..Host::default()
    };
    let cache = DriverCache::new(host, 4);
    cache.host.disk().files.insert(FILE, vec![0; VIEW]);
    let owner = LazyWriteOwner {
        callbacks: 7,
        context: 8,
    };
    let sizes = CcFileSizes {
        allocation_size: VIEW as i64,
        file_size: VIEW as i64,
        valid_data_length: 0,
    };
    assert_eq!(cache.open(STREAM, FILE, sizes, owner), Ok(true));
    std::thread::scope(|scope| {
        for thread in 0..3 {
            let cache = &cache;
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    let byte = [round as u8];
                    assert_eq!(write(cache, thread * PAGE, &byte), Ok(true));
                    cache.lazy_write();
                    // Whoever wrote it, it is written when this returns.
                    let disk = cache.host.disk();
                    assert_eq!(disk.files[&FILE][thread * PAGE], byte[0]);
                }
            });
        }
    });
    assert!(!cache.has_unwritten(|_| true));
    assert_eq!(cache.host.disk().second_writers, 0);
}

#[test]
fn data_on_its_way_to_the_disk_is_not_written_yet() {
    let mut cache = cache(vec![0; PAGE], 4);
    cache.host.threads = true;
    write(&cache, 0, b"new").unwrap();
    let meeting = Arc::new(Barrier::new(2));
    *cache.host.slow_write.lock().unwrap() = Some(meeting.clone());
    let (unwritten, seen) = std::thread::scope(|scope| {
        scope.spawn(|| cache.lazy_write());
        meeting.wait();
        let unwritten = cache.has_unwritten(|_| true);
        let second = scope.spawn(|| {
            cache.lazy_write();
            cache.host.disk().files[&FILE][..3].to_vec()
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        meeting.wait();
        (unwritten, second.join().unwrap())
    });
    assert!(unwritten);
    assert_eq!(seen, b"new");
    assert!(!cache.has_unwritten(|_| true));
}
