//! Map control blocks of file systems (`FsRtl*LargeMcb*`), over [`nt_fsrtl::extent_map`].

use super::*;
use core::ptr::{addr_of, addr_of_mut};
use nt_fsrtl::extent_map::{Added, ExtentMap, NeedsRoom, Run, PAIR_SIZE};

/// `LARGE_MCB`. The first word is the WDK's mutex pointer; here it is only the lock.
#[repr(C)]
pub(super) struct LargeMcb {
    lock: AtomicU64,
    map: ExtentMap,
}

const LEAST_PAIRS: u32 = 8;

unsafe fn locked<T>(mcb: *mut LargeMcb, work: impl FnOnce(&mut ExtentMap) -> T) -> T {
    nt_fsrtl::with_locked_slot(&*addr_of!((*mcb).lock), crate::yield_now, |_| {
        work(&mut *addr_of_mut!((*mcb).map))
    })
}

unsafe fn free(block: *mut u8) {
    if !block.is_null() { s_ex_free_pool(block as u64); }
}

/// Make a change that can need more room. The memory is taken while nobody waits for the map.
unsafe fn change<T>(
    mcb: *mut LargeMcb,
    work: impl Fn(&mut ExtentMap) -> Result<T, NeedsRoom>,
) -> Result<T, i32> {
    loop {
        let pairs = match locked(mcb, &work) {
            Ok(done) => return Ok(done),
            Err(NeedsRoom { pairs }) => pairs.next_power_of_two().max(LEAST_PAIRS),
        };
        let block = pool_alloc(u64::from(pairs) * PAIR_SIZE as u64) as *mut u8;
        if block.is_null() { return Err(STATUS_INSUFFICIENT_RESOURCES); }
        free(locked(mcb, |map| map.grow(block, pairs)));
    }
}

unsafe extern "win64" fn initialize(mcb: *mut LargeMcb, pool_type: u32) {
    mcb.write(LargeMcb { lock: AtomicU64::new(0), map: ExtentMap::empty(pool_type as u16) });
}

unsafe extern "win64" fn uninitialize(mcb: *mut LargeMcb) {
    free(locked(mcb, ExtentMap::take_block));
}

/// `BOOLEAN FsRtlAddLargeMcbEntry(PLARGE_MCB, LONGLONG Vbn, LONGLONG Lbn, LONGLONG Count)`. It
/// raises when there is no memory.
pub(super) unsafe fn add(mcb: u64, at: i64, volume: i64, length: i64) -> Result<bool, i32> {
    change(mcb as *mut LargeMcb, |map| map.add(at, volume, length)).map(|added| added == Added::Yes)
}

/// `VOID FsRtlRemoveLargeMcbEntry(PLARGE_MCB, LONGLONG Vbn, LONGLONG Count)`. It raises when
/// there is no memory for a hole in the middle of a run.
pub(super) unsafe fn remove(mcb: u64, at: i64, length: i64) -> Result<(), i32> {
    change(mcb as *mut LargeMcb, |map| map.remove(at, length))
}

unsafe extern "win64" fn truncate(mcb: *mut LargeMcb, at: i64) {
    locked(mcb, |map| map.truncate(at));
}

unsafe extern "win64" fn number_of_runs(mcb: *mut LargeMcb) -> u32 {
    locked(mcb, |map| map.runs())
}

unsafe fn give<T>(place: *mut T, value: T) {
    if !place.is_null() { place.write_unaligned(value); }
}

/// `BOOLEAN FsRtlLookupLargeMcbEntry(PLARGE_MCB, LONGLONG Vbn, PLONGLONG Lbn, PLONGLONG
/// CountFromLbn, PLONGLONG StartingLbn, PLONGLONG CountFromStartingLbn, PULONG Index)`: false
/// behind the last run. The volume address of a hole is -1.
unsafe extern "win64" fn lookup(
    mcb: *mut LargeMcb,
    at: i64,
    volume: *mut i64,
    length: *mut i64,
    run_volume: *mut i64,
    run_length: *mut i64,
    index: *mut u32,
) -> u8 {
    let Some(run) = locked(mcb, |map| map.find(at)) else { return 0 };
    give(volume, run.volume_at(at));
    give(length, run.start + run.length - at);
    give(run_volume, run.volume);
    give(run_length, run.length);
    give(index, run.index);
    1
}

/// `BOOLEAN FsRtlLookupLastLargeMcbEntryAndIndex(PLARGE_MCB, PLONGLONG Vbn, PLONGLONG Lbn,
/// PULONG Index)`: the last mapped address; false when the map is empty.
unsafe extern "win64" fn lookup_last_and_index(
    mcb: *mut LargeMcb,
    at: *mut i64,
    volume: *mut i64,
    index: *mut u32,
) -> u8 {
    let Some(run) = locked(mcb, |map| map.last()) else { return 0 };
    let last = run.start + run.length - 1;
    give(at, last);
    give(volume, run.volume_at(last));
    give(index, run.index);
    1
}

/// `BOOLEAN FsRtlGetNextLargeMcbEntry(PLARGE_MCB, ULONG Index, PLONGLONG Vbn, PLONGLONG Lbn,
/// PLONGLONG Count)`: the run at a place in the map, holes included.
unsafe extern "win64" fn get_next(
    mcb: *mut LargeMcb,
    index: u32,
    at: *mut i64,
    volume: *mut i64,
    length: *mut i64,
) -> u8 {
    let Some(Run { start, length: count, volume: address, .. }) =
        locked(mcb, |map| map.run(index)) else { return 0 };
    give(at, start);
    give(volume, address);
    give(length, count);
    1
}

/// The two that raise are entries of the SEH image.
pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 7] = [
        ("FsRtlInitializeLargeMcb", initialize as *const () as u64),
        ("FsRtlUninitializeLargeMcb", uninitialize as *const () as u64),
        ("FsRtlTruncateLargeMcb", truncate as *const () as u64),
        ("FsRtlNumberOfRunsInLargeMcb", number_of_runs as *const () as u64),
        ("FsRtlLookupLargeMcbEntry", lookup as *const () as u64),
        ("FsRtlLookupLastLargeMcbEntryAndIndex", lookup_last_and_index as *const () as u64),
        ("FsRtlGetNextLargeMcbEntry", get_next as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
