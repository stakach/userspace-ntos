//! #1463: fastfat.sys and ext2fs.sys keep where a file lies in a `LARGE_MCB`. Runs the
//! production module in host memory, as such a driver uses it.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_extent_map.rs");

#[test]
fn a_driver_builds_reads_and_frees_a_map() {
    compiled_module::run("extent_map", &["nt_fsrtl"], SUPPORT, MODULE, CASES);
}

const SUPPORT: &str = r##"
use std::cell::Cell;
use std::sync::atomic::AtomicU64;

extern crate core;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
pub struct DriverExportRegistry;
impl DriverExportRegistry { pub fn bind(&mut self, _: &str, _: u64) {} }

thread_local! {
    static BLOCKS: Cell<i64> = const { Cell::new(0) };
    static MEMORY: Cell<bool> = const { Cell::new(true) };
}
fn yield_now() { panic!("the map is held") }
fn pool_alloc(bytes: u64) -> u64 {
    if !MEMORY.get() { return 0; }
    BLOCKS.set(BLOCKS.get() + 1);
    Box::into_raw(vec![0u128; bytes.div_ceil(16) as usize].into_boxed_slice()) as *mut u128 as u64
}
fn s_ex_free_pool(_: u64) { BLOCKS.set(BLOCKS.get() - 1); }
"##;

const CASES: &str = r##"
use std::ptr::null_mut;

unsafe fn runs(mcb: *mut module::LargeMcb) -> Vec<(i64, i64, i64)> {
    (0..module::number_of_runs(mcb)).map(|index| {
        let (mut at, mut volume, mut length) = (0, 0, 0);
        assert_eq!(module::get_next(mcb, index, &mut at, &mut volume, &mut length), 1);
        (at, length, volume)
    }).collect()
}

#[test]
fn a_map_grows_and_gives_its_memory_back() { unsafe {
    // sizeof(LARGE_MCB) of the WDK: the driver reserves no more.
    assert_eq!(std::mem::size_of::<module::LargeMcb>(), 0x20);
    let mut memory = [0xffu8; 0x20 + 8];
    let mcb = memory.as_mut_ptr().add(memory.as_ptr().align_offset(8)) as *mut module::LargeMcb;
    module::initialize(mcb, 1);
    assert_eq!(module::lookup(mcb, 0, null_mut(), null_mut(), null_mut(), null_mut(), null_mut()), 0);
    assert_eq!(module::lookup_last_and_index(mcb, null_mut(), null_mut(), null_mut()), 0);

    // Every second cluster of 40, so 20 runs and the holes between them.
    for cluster in 0..20 { assert_eq!(module::add(mcb as u64, 2 * cluster, 1000 + 7 * cluster, 1), Ok(true)); }
    assert_eq!(module::number_of_runs(mcb), 39);
    assert_eq!(module::add(mcb as u64, 0, 5, 1), Ok(false));
    assert_eq!(BLOCKS.get(), 1, "each block but the last is free");

    let (mut volume, mut length, mut index) = (0, 0, 0);
    assert_eq!(module::lookup(mcb, 3, &mut volume, &mut length, null_mut(), null_mut(), &mut index), 1);
    assert_eq!((volume, length, index), (-1, 1, 3));
    let mut at = 0;
    assert_eq!(module::lookup_last_and_index(mcb, &mut at, &mut volume, &mut index), 1);
    assert_eq!((at, volume, index), (38, 1133, 38));

    module::truncate(mcb, 3);
    assert_eq!(runs(mcb), [(0, 1, 1000), (1, 1, -1), (2, 1, 1007)]);
    assert_eq!(module::get_next(mcb, 3, null_mut(), null_mut(), null_mut()), 0);
    module::uninitialize(mcb);
    assert_eq!((module::number_of_runs(mcb), BLOCKS.get()), (0, 0));
} }

#[test]
fn a_change_without_memory_fails_and_changes_nothing() { unsafe {
    let mut mcb = std::mem::MaybeUninit::uninit();
    let mcb: *mut module::LargeMcb = mcb.as_mut_ptr();
    module::initialize(mcb, 1);
    MEMORY.set(false);
    assert_eq!(module::add(mcb as u64, 0, 100, 10), Err(STATUS_INSUFFICIENT_RESOURCES));
    MEMORY.set(true);
    for run in 0..4 { module::add(mcb as u64, 20 * run, 100 + 50 * run, 10).unwrap(); }
    MEMORY.set(false);
    let before = runs(mcb);
    assert_eq!(module::remove(mcb as u64, 2, 2), Err(STATUS_INSUFFICIENT_RESOURCES));
    assert_eq!(runs(mcb), before);
    assert_eq!(module::remove(mcb as u64, 60, 10), Ok(()), "a shorter map needs none");
    module::uninitialize(mcb);
    assert_eq!(BLOCKS.get(), 0);
} }
"##;
