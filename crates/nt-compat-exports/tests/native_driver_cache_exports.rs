//! #1463: fastfat.sys changes its tables and directories in the cache, defers writes and reads
//! ahead. Runs the production modules over the real cache, as such a driver uses them.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_cache_map.rs");

#[test]
fn a_driver_pins_changes_and_writes_cached_data() {
    compiled_module::run("pinned_cache", &["nt_cache_manager"], SUPPORT, MODULE, CASES);
}

#[test]
fn a_driver_defers_writes_purges_and_reads_ahead() {
    let module = include_str!("../../../components/ntos-executive/src/hosted_driver_cache_control.rs");
    compiled_module::run("cache_control", &["nt_cache_manager"], SUPPORT, module, CONTROL_CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
use std::ptr::{read_unaligned, write_unaligned};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use nt_cache_manager::driver_cache::{CacheHost, CcFileSizes, DeferredWrite, DriverCache, LazyWriteOwner, VIEW_BYTES};

extern crate core;
pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
pub const STATUS_NOT_SUPPORTED: i32 = 0xc000_00bbu32 as i32;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xc000_0002u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
pub const FAILED: i32 = 0xc000_0185u32 as i32;
pub struct DriverExportRegistry;
impl DriverExportRegistry { pub fn bind(&mut self, _: &str, _: u64) {} }
mod provider_bugcheck {
    pub unsafe fn report(code: u32, parameters: [u64; 4]) -> ! { panic!("stop {code:#x} {parameters:x?}") }
}

thread_local! {
    pub static THREAD: Cell<u64> = const { Cell::new(1) };
    pub static BLOCKS: Cell<i64> = const { Cell::new(0) };
    pub static MEMORY: Cell<bool> = const { Cell::new(true) };
    pub static POSTED: RefCell<Vec<(u64, Vec<u64>)>> = const { RefCell::new(Vec::new()) };
    pub static READS: Cell<u32> = const { Cell::new(0) };
    pub static WRITES: Cell<u32> = const { Cell::new(0) };
    pub static BROKEN: Cell<bool> = const { Cell::new(false) };
    pub static DISK: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static CACHE: &'static DriverCache<Host> = Box::leak(Box::new(DriverCache::new(Host, 8)));
}
unsafe fn pool_alloc_zeroed(bytes: u64) -> u64 {
    if !MEMORY.get() { return 0; }
    BLOCKS.set(BLOCKS.get() + 1);
    Box::into_raw(vec![0u128; bytes.div_ceil(16) as usize].into_boxed_slice()) as *mut u128 as u64
}
unsafe fn call_hosted_pe(routine: u64, arguments: &[u64]) -> u64 {
    POSTED.with_borrow_mut(|posted| posted.push((routine, arguments.to_vec())));
    0
}
pub fn hosted_thread_correlation() -> u64 { THREAD.get() }
fn pool_free(_: u64) { BLOCKS.set(BLOCKS.get() - 1); }

pub struct Host;
impl CacheHost for Host {
    fn lock(&self) {}
    fn unlock(&self) {}
    fn wait(&self) { panic!("nobody would wake this thread") }
    fn notify(&self) {}
    fn allocate_view(&self) -> *mut u8 { Box::into_raw(vec![0u128; VIEW_BYTES as usize / 16].into_boxed_slice()) as *mut u8 }
    unsafe fn free_view(&self, _: *mut u8) {}
    fn schedule(&self, _: bool) {}
    fn attach(&self, _: u64) {}
    fn detach(&self, _: u64) {}
    fn read(&self, _: u64, at: u64, to: *mut u8, length: u32) -> Result<u32, i32> {
        READS.set(READS.get() + 1);
        DISK.with_borrow(|disk| unsafe { disk[at as usize..][..length as usize].as_ptr().copy_to(to, length as usize) });
        Ok(length)
    }
    fn write(&self, _: u64, at: u64, from: *const u8, length: u32) -> Result<(), i32> {
        WRITES.set(WRITES.get() + 1);
        if BROKEN.get() { return Err(FAILED); }
        DISK.with_borrow_mut(|disk| unsafe { from.copy_to(disk[at as usize..][..length as usize].as_mut_ptr(), length as usize) });
        Ok(())
    }
    fn advance_valid_data(&self, _: u64, _: i64) -> Result<(), i32> { Ok(()) }
    fn acquire_for_lazy_write(&self, _: LazyWriteOwner) -> bool { true }
    fn release_from_lazy_write(&self, _: LazyWriteOwner) {}
    fn lost_write(&self, _: u64, status: i32) { panic!("lost {status:#x}") }
    fn post(&self, write: DeferredWrite) { module_post(write) }
    fn closed(&self, _: u64, _: Vec<u64>) {}
}
mod hosted_driver_cache {
    use super::*;
    pub fn existing() -> Option<&'static DriverCache<Host>> { Some(CACHE.with(|cache| *cache)) }
    pub unsafe fn stream_of(file: u64) -> u64 { read_unaligned((file + 0x28) as *const u64) }
    pub unsafe fn offset_at(offset: u64) -> Result<u64, i32> {
        u64::try_from(read_unaligned(offset as *const i64)).map_err(|_| STATUS_INVALID_PARAMETER)
    }
    pub unsafe fn purge_range(
        cache: &DriverCache<Host>, stream: u64, range: Option<(u64, u64)>, uninitialize: bool,
    ) -> bool {
        cache.purge(stream, range, uninitialize).complete
    }
    pub unsafe fn complete(iosb: u64, status: i32, information: u64) {
        write_unaligned(iosb as *mut u64, u64::from(status as u32));
        write_unaligned((iosb + 8) as *mut u64, information);
    }
}
"##;

const CONTROL_CASES: &str = r##"
fn module_post(write: DeferredWrite) { module::post(write) }
const STREAM: u64 = 0x5000;

unsafe fn open() -> u64 {
    let file = Box::leak(Box::new([0u64; 0x20]));
    file[5] = STREAM;
    let file = file.as_ptr() as u64;
    let bytes = 0x20_0000;
    DISK.set(vec![0x11; bytes as usize]);
    let sizes = CcFileSizes { allocation_size: bytes, file_size: bytes, valid_data_length: i64::MAX };
    let owner = LazyWriteOwner { callbacks: 0, context: 0 };
    assert_eq!(cache().open(STREAM, file, sizes, owner), Ok(true));
    file
}
fn cache() -> &'static DriverCache<Host> { hosted_driver_cache::existing().unwrap() }
fn store(at: u64, length: usize) {
    let data = vec![0x5A; length];
    assert_eq!(unsafe { cache().write(STREAM, at, data.as_ptr(), length, true, false) }, Ok(true));
}
unsafe fn flush_and_purge(offset: u64, flags: u32) -> (i32, u64) {
    let mut iosb = [!0u64; 2];
    module::flush_and_purge(STREAM, &offset as *const u64 as u64, 0x1000, iosb.as_mut_ptr() as u64, flags);
    (iosb[0] as i32, iosb[1])
}

#[test]
fn a_deferred_write_comes_back_to_the_file_system() { unsafe {
    let file = open();
    module::defer_write(file, 0x77, 1, 2, 0x1000, 0);
    assert_eq!(POSTED.with_borrow(Vec::len), 0);
    assert!(!cache().lazy_write());
    assert_eq!(POSTED.take(), [(0x77, vec![1, 2])]);
} }

/// An uncached transfer needs the newest data on the volume and nothing older in the cache.
#[test]
fn a_flush_with_a_purge_tells_what_it_did() { unsafe {
    let _ = open();
    store(0, 0x1000);
    assert_eq!(flush_and_purge(0, 1), (STATUS_SUCCESS, 0x1000));
    let reads = READS.get();
    let mut byte = 0;
    assert_eq!(cache().read(STREAM, 0, &mut byte, 1, true), Ok(Some(1)));
    assert_eq!(READS.get(), reads, "it was not to be purged");
    assert_eq!(flush_and_purge(0, 0), (STATUS_SUCCESS, 0));
    assert_eq!(cache().read(STREAM, 0, &mut byte, 1, true), Ok(Some(1)));
    assert_eq!((READS.get(), byte), (reads + 1, 0x5A));

    let held = cache().pin(STREAM, 0, 1, true).unwrap().unwrap();
    assert_eq!(flush_and_purge(0, 0), (0x115, 0));
    cache().unpin(STREAM, held, false, false).unwrap();

    store(0, 1);
    BROKEN.set(true);
    assert_eq!(flush_and_purge(0, 0), (FAILED, 0));
    BROKEN.set(false);
    assert_eq!(flush_and_purge(0, 0), (STATUS_SUCCESS, 0x1000), "nothing was forgotten");
} }

#[test]
fn a_file_without_write_behind_is_left_to_its_flush() { unsafe {
    let file = open();
    module::set_attributes_ex(file, 4);
    store(0, 1);
    assert!(!cache().lazy_write());
    assert_eq!(WRITES.get(), 0);
    module::set_attributes(file, 0, 0);
    assert!(!cache().lazy_write());
    assert_eq!(WRITES.get(), 1);
} }

#[test]
fn pages_are_read_ahead_into_the_cache() { unsafe {
    let file = open();
    // Two pages, the low bits of an entry are priorities.
    let mut list = [file, 2, 0x3000 | 0x25, 0x4000 | 0x25];
    let lists = [list.as_ptr() as u64];
    assert_eq!(module::prefetch_pages(1, lists.as_ptr() as u64), STATUS_SUCCESS);
    let mut data = [0u8; 0x2000];
    assert_eq!(cache().read(STREAM, 0x3000, data.as_mut_ptr(), 0x2000, false), Ok(Some(0x2000)));
    list[1] |= 1 << 32;
    let lists = [list.as_ptr() as u64];
    assert_eq!(module::prefetch_pages(1, lists.as_ptr() as u64), STATUS_NOT_SUPPORTED);
} }
"##;

const CASES: &str = r##"
fn module_post(_: DeferredWrite) {}

const WAIT: u32 = 1;
const EXCLUSIVE: u32 = 2;
const PAGE: u64 = 0x1000;
const VPB: u64 = 0x7000;

/// A file object of 0x200 KB on volume `VPB`.
unsafe fn open() -> u64 {
    let file = Box::leak(Box::new([0u64; 0x20]));
    file[2] = VPB;
    file[5] = 0x5000;
    let file = file.as_ptr() as u64;
    let bytes = 0x20_0000;
    DISK.set(vec![0x11; bytes as usize]);
    let sizes = CcFileSizes { allocation_size: bytes, file_size: bytes, valid_data_length: i64::MAX };
    let owner = LazyWriteOwner { callbacks: 0, context: 0 };
    assert_eq!(hosted_driver_cache::existing().unwrap().open(0x5000, file, sizes, owner), Ok(true));
    file
}
fn at(offset: &u64) -> u64 { offset as *const u64 as u64 }
unsafe fn pin(file: u64, offset: u64, length: u32) -> (u64, *mut u8) {
    let (mut bcb, mut buffer) = (0u64, 0u64);
    let pinned = module::pin_read(file, at(&offset), length, WAIT, &mut bcb as *mut _ as u64, &mut buffer as *mut _ as u64);
    assert_eq!(pinned, Ok(true));
    (bcb, buffer as *mut u8)
}
unsafe fn write_through(bcb: u64) -> i32 {
    let mut iosb = [!0u64; 2];
    module::unpin_repinned(bcb, 1, iosb.as_mut_ptr() as u64);
    assert_eq!(iosb[1], 0);
    iosb[0] as i32
}
fn on_disk(offset: u64) -> u8 { DISK.with_borrow(|disk| disk[offset as usize]) }

/// FatSetDirtyBcb repins what it marks, unpins it, and writes it when the request ends.
#[test]
fn a_change_is_written_when_the_request_ends() { unsafe {
    let file = open();
    let (bcb, data) = pin(file, 3 * PAGE + 64, 32);
    // The PUBLIC_BCB that the driver may read.
    assert_eq!(*((bcb + 4) as *const u32), 32);
    assert_eq!(*((bcb + 8) as *const u64), 3 * PAGE + 64);
    assert_eq!(module::file_of(bcb), file);
    module::set_dirty(bcb, 0);
    module::repin(bcb);
    data.write(0xE5);
    module::unpin(bcb);
    assert_eq!((on_disk(3 * PAGE + 64), WRITES.get()), (0x11, 0));
    assert_eq!((module::is_there_dirty_data(VPB), module::is_there_dirty_data(VPB + 8)), (1, 0));
    assert_eq!(write_through(bcb), STATUS_SUCCESS);
    assert_eq!((on_disk(3 * PAGE + 64), WRITES.get(), BLOCKS.get()), (0xE5, 1, 0));
    assert_eq!(module::is_there_dirty_data(VPB), 0);
} }

#[test]
fn a_failed_write_is_reported_and_waits_for_the_next() { unsafe {
    let file = open();
    let (bcb, data) = pin(file, 0, 512);
    module::set_dirty(bcb, 0);
    data.write(0xE5);
    BROKEN.set(true);
    assert_eq!(write_through(bcb), FAILED);
    BROKEN.set(false);
    assert_eq!(module::is_there_dirty_data(VPB), 1);
    hosted_driver_cache::existing().unwrap().lazy_write();
    assert_eq!(on_disk(0), 0xE5);
} }

#[test]
fn a_write_through_with_other_users_leaves_them_the_data() { unsafe {
    let file = open();
    let (bcb, data) = pin(file, 0, 512);
    module::repin(bcb);
    module::set_dirty(bcb, 0);
    data.write(1);
    assert_eq!(write_through(bcb), STATUS_SUCCESS);
    assert_eq!((on_disk(0), BLOCKS.get()), (1, 1));
    data.write(2);
    module::unpin(bcb);
    hosted_driver_cache::existing().unwrap().lazy_write();
    assert_eq!((on_disk(0), BLOCKS.get()), (2, 0));
} }

/// The driver looks at a page of a directory, finds its entry there and pins that.
#[test]
fn mapped_data_is_pinned_where_it_is() { unsafe {
    let file = open();
    let (mut bcb, mut buffer) = (0u64, 0u64);
    let (bcb_at, buffer_at) = (&mut bcb as *mut _ as u64, &mut buffer as *mut _ as u64);
    let page = 5 * PAGE;
    assert_eq!(module::map(file, at(&page), PAGE as u32, WAIT, bcb_at, buffer_at), Ok(true));
    let first = read_unaligned(bcb_at as *const u64);
    let entry = page + 96;
    assert_eq!(module::pin_mapped(at(&entry), 32, WAIT, bcb_at), Ok(true));
    assert_eq!(read_unaligned(bcb_at as *const u64), first);
    let outside = page + PAGE - 16;
    assert_eq!(module::pin_mapped(at(&outside), 32, WAIT, bcb_at), Err(STATUS_INVALID_PARAMETER));
    ((read_unaligned(buffer_at as *const u64) + 96) as *mut u8).write(0xE5);
    module::set_dirty(first, 0);
    module::unpin(first);
    hosted_driver_cache::existing().unwrap().lazy_write();
    assert_eq!((on_disk(entry), BLOCKS.get()), (0xE5, 0));

    // This range is in two views, so the driver got a copy: a change of it would be lost.
    let across = VIEW_BYTES - 16;
    assert_eq!(module::map(file, at(&across), 32, WAIT, bcb_at, buffer_at), Ok(true));
    assert_eq!(module::pin_mapped(at(&across), 32, WAIT, bcb_at), Err(STATUS_INSUFFICIENT_RESOURCES));
    module::unpin(read_unaligned(bcb_at as *const u64));
    assert_eq!(BLOCKS.get(), 0);
} }

#[test]
fn a_prepared_write_is_zero_and_unwritten() { unsafe {
    let file = open();
    let (mut bcb, mut buffer) = (0u64, 0u64);
    let (bcb_at, buffer_at) = (&mut bcb as *mut _ as u64, &mut buffer as *mut _ as u64);
    assert_eq!(module::prepare_pin_write(file, at(&PAGE), 512, true, WAIT, bcb_at, buffer_at), Ok(true));
    module::set_owner(read_unaligned(bcb_at as *const u64), 3);
    module::unpin_for_thread(read_unaligned(bcb_at as *const u64), 3);
    hosted_driver_cache::existing().unwrap().lazy_write();
    assert_eq!((on_disk(PAGE), on_disk(PAGE + 511), on_disk(PAGE + 512)), (0, 0, 0x11));
} }

#[test]
fn a_pin_that_cannot_be_honoured_is_refused_and_holds_nothing() { unsafe {
    let file = open();
    let mut out = [0u64; 2];
    let (bcb, buffer) = (out.as_mut_ptr() as u64, out.as_mut_ptr().add(1) as u64);
    assert_eq!(module::pin_read(file, at(&0), 32, 0, bcb, buffer), Ok(false));
    for flags in [WAIT | 4, WAIT | 8, WAIT | 0x20] {
        assert_eq!(module::pin_read(file, at(&0), 32, flags, bcb, buffer), Err(STATUS_NOT_IMPLEMENTED));
    }
    MEMORY.set(false);
    assert_eq!(module::pin_read(file, at(&0), 32, WAIT, bcb, buffer), Err(STATUS_INSUFFICIENT_RESOURCES));
    MEMORY.set(true);
    assert_eq!(out, [0, 0]);
    // Another thread can have the bytes for itself.
    THREAD.set(2);
    assert_eq!(module::pin_read(file, at(&0), 32, WAIT | EXCLUSIVE, bcb, buffer), Ok(true));
    module::unpin(out[0]);
    assert!(hosted_driver_cache::existing().unwrap().purge(0x5000, None, false).complete);
} }

/// ext2fs.sys saves an inode under an exclusive pin.
#[test]
fn an_exclusive_pin_waits_for_the_pins_of_others() { unsafe {
    let file = open();
    let mut out = [0u64; 2];
    let (bcb, buffer) = (out.as_mut_ptr() as u64, out.as_mut_ptr().add(1) as u64);
    let (shared, _) = pin(file, 0, 32);
    let blocks = BLOCKS.get();
    THREAD.set(2);
    assert_eq!(module::pin_read(file, at(&0), 32, EXCLUSIVE, bcb, buffer), Ok(false));
    assert_eq!((BLOCKS.get(), out), (blocks, [0, 0]));
    // Its owner may be named, and gives it back from any thread.
    module::set_owner(shared, 2);
    assert_eq!(module::prepare_pin_write(file, at(&0), 32, false, WAIT | EXCLUSIVE, bcb, buffer), Ok(true));
    THREAD.set(1);
    module::unpin_for_thread(shared, 2);
    let mut other = [0u64; 2];
    let (bcb, buffer) = (other.as_mut_ptr() as u64, other.as_mut_ptr().add(1) as u64);
    assert_eq!(module::pin_read(file, at(&0), 32, 0, bcb, buffer), Ok(false));
    // Data that is only looked at is not kept away, but changing it is.
    assert_eq!(module::map(file, at(&0), 32, WAIT, bcb, buffer), Ok(true));
    assert_eq!(module::pin_mapped(at(&0), 32, 0, bcb), Ok(false));
    module::unpin(out[0]);
    assert_eq!(module::pin_mapped(at(&0), 32, 0, bcb), Ok(true));
    assert_eq!(module::pin_mapped(at(&0), 32, 0, bcb), Ok(true));
    module::unpin(other[0]);
    THREAD.set(3);
    assert_eq!(module::pin_read(file, at(&0), 32, EXCLUSIVE, bcb, buffer), Ok(true));
    module::unpin(other[0]);
} }

#[test]
#[should_panic(expected = "stop 0x34")]
fn a_record_that_was_given_back_stops_the_driver() { unsafe {
    let record = [0u64; 8];
    let _ = module::pin_mapped(at(&0), 1, WAIT, at(&(record.as_ptr() as u64)));
} }
"##;
