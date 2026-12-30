//! The NDIS memory calls are pool calls of the driver that makes them, so a driver that shares
//! the one `ndis.sys` runs them itself (#1164).

mod compiled_module;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_ndis_memory.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

const NAMES: [&str; 6] = [
    "NdisAllocateMemory",
    "NdisAllocateMemoryWithTag",
    "NdisAllocateMemoryWithTagPriority",
    "NdisFreeMemory",
    "NdisFreeMemoryWithTag",
    "NdisFreeMemoryWithTagPriority",
];

#[test]
fn each_call_has_one_implementation() {
    for name in NAMES {
        assert!(NATIVE.contains(&format!("\"{name}\" => ")), "{name}");
        assert!(
            nt_hosted_runtime::hosted_provider_export_marshal_policy("ndis.sys", name).is_none(),
            "{name}"
        );
    }
}

#[test]
fn only_a_driver_that_shares_ndis_takes_them() {
    let resolver = &LAUNCH[LAUNCH
        .find("impl DriverImportResolver for HostedProviderImportResolver")
        .unwrap()..];
    let resident = resolver.find("hosted_driver_ndis_memory::export(").unwrap();
    assert!(resolver[..resident].contains("hosted_provider_is_shared(request.dll)"));
    let shared = resolver.find("lookup_hosted_provider_singleton_export_plan(").unwrap();
    assert!(resident < shared);
}

#[test]
fn the_calls_use_the_pool_the_memory_came_from() {
    compiled_module::run("ndis-memory", &[], SUPPORT, NATIVE, CASES);
}

const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell};
thread_local! {
    static CALLS: RefCell<Vec<(&'static str, Vec<u64>)>> = RefCell::new(Vec::new());
    static FAIL: Cell<bool> = Cell::new(false);
}
fn record(name: &'static str, arguments: &[u64]) -> u64 {
    CALLS.with(|calls| calls.borrow_mut().push((name, arguments.to_vec())));
    if FAIL.with(Cell::get) { 0 } else { 0x5000 }
}
extern "C" fn s_ex_alloc_pool_tag(pool: u64, size: u64, tag: u64) -> u64 {
    record("pool", &[pool, size, tag])
}
extern "C" fn s_ex_alloc_pool_tag_priority(pool: u64, size: u64, tag: u64, priority: u64) -> u64 {
    record("priority", &[pool, size, tag, priority])
}
extern "C" fn s_ex_alloc_pool(pool: u64, size: u64) -> u64 { record("untagged", &[pool, size]) }
extern "C" fn s_ex_free_pool(address: u64) { record("free", &[address]); }
extern "C" fn s_ex_free_pool_tag(address: u64, tag: u64) { record("free-tag", &[address, tag]); }
extern "C" fn s_mm_allocate_non_cached_memory(size: u64) -> u64 { record("noncached", &[size]) }
extern "C" fn s_mm_free_non_cached_memory(address: u64, size: u64) { record("free-noncached", &[address, size]); }
mod hosted_driver_contiguous_memory {
    pub extern "C" fn mm_allocate_contiguous_memory_specify_cache(
        length: u64, low: u64, high: u64, boundary: u64, cache: u32) -> u64 {
        super::record("contiguous", &[length, low, high, boundary, cache.into()])
    }
    pub extern "C" fn mm_free_contiguous_memory_specify_cache(address: u64, length: u64, cache: u32) {
        super::record("free-contiguous", &[address, length, cache.into()]);
    }
}
"#;

const CASES: &str = r#"
use module::*;
fn calls() -> Vec<(&'static str, Vec<u64>)> { CALLS.with(|calls| calls.take()) }
const NONPAGED: u64 = 0;
const HIGHEST: u64 = u64::MAX;

#[test]
fn tagged_memory_is_nonpaged_pool_with_that_tag() {
    let mut address = 1;
    assert_eq!(allocate_with_tag(&mut address, 48, 0x7473_6574), 0);
    assert_eq!(address, 0x5000);
    assert_eq!(allocate_with_tag_priority(9, 48, 7, 32), 0x5000);
    assert_eq!(calls(), [("pool", vec![NONPAGED, 48, 0x7473_6574]), ("priority", vec![NONPAGED, 48, 7, 32])]);
}

#[test]
fn an_allocation_that_fails_stores_null() {
    FAIL.with(|fail| fail.set(true));
    let mut address = 1;
    assert_eq!(allocate_with_tag(&mut address, 48, 7) as u32, 0xc000_0001);
    assert_eq!(address, 0);
    address = 1;
    assert_eq!(allocate(&mut address, 48, 0, HIGHEST) as u32, 0xc000_0001);
    assert_eq!(address, 0);
}

#[test]
fn the_flags_choose_the_memory_for_both_calls() {
    let mut address = 0;
    for flags in [0, 1, 2, 3] {
        assert_eq!(allocate(&mut address, 0x2000, flags, 0xffff_ffff), 0);
        free(address, 0x2000, flags);
    }
    assert_eq!(calls(), [
        ("untagged", vec![NONPAGED, 0x2000]), ("free", vec![0x5000]),
        ("contiguous", vec![0x2000, 0, 0xffff_ffff, 0, 1]), ("free-contiguous", vec![0x5000, 0x2000, 1]),
        ("noncached", vec![0x2000]), ("free-noncached", vec![0x5000, 0x2000]),
        ("contiguous", vec![0x2000, 0, 0xffff_ffff, 0, 0]), ("free-contiguous", vec![0x5000, 0x2000, 0]),
    ]);
}

#[test]
fn memory_from_the_executive_pool_can_be_freed_with_the_ndis_call() {
    free(0x1230, 48, 0);
    free_with_tag(0x1240, 7);
    free_with_tag_priority(9, 0x1250, 8);
    assert_eq!(calls(), [("free", vec![0x1230]), ("free-tag", vec![0x1240, 7]), ("free-tag", vec![0x1250, 8])]);
}
"#;
