//! #1282: root stops the running lane to serve another thread's call, and may then enter a
//! newer lane of the same component, which must finish before the stopped one can go on. A lane
//! stopped inside a short internal lock would keep that newer lane waiting for ever. NT holds
//! such locks at raised IRQL, where nothing else runs.

const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const RUNTIME: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const SHORT_LOCK: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/short_lock.rs");
const IOCTL: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/file_ioctl.rs");
const READ: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/file_read.rs");
const ALLOCATOR: &str = include_str!("../../../components/ntos-executive/src/allocator.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const POOL: &str = include_str!("../../../components/ntos-executive/src/hosted_pool_lock.rs");

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("missing {name}"));
    &source[start..start + source[start..].find("\n}\n").unwrap()]
}

#[test]
fn another_threads_call_waits_until_the_running_lane_has_left_its_lock() {
    let service = function(PUMP, "service_autonomous_scoped");
    let held = service.find("runtime::running_lane_holds_short_lock()").expect("the lane is asked");
    // Nothing is reserved, stopped or entered yet: the call stays where it was retained.
    assert!(held < service.find("retained::reserve(route)").unwrap());
    assert!(held < service.find("park_current_service()").unwrap());
    let answer = &service[held..held + 120];
    assert!(answer.contains("return Ok(Progress::Idle);"), "{answer}");
}

/// #1306: win32k takes in the result of its own driver request in one pass, and root has no
/// owner for a pause of it. A call served in between could be kept, and then the lane stopped
/// for it was never taken back.
#[test]
fn a_lane_that_takes_in_its_own_drivers_result_is_not_stopped_for_another_thread() {
    let service = function(PUMP, "service_autonomous_scoped");
    let held = service.find("if runtime::running_lane_may_not_pause() {").expect("the lane is asked");
    assert!(held < service.find("retained::reserve(route)").unwrap());
    assert!(service[held..held + 120].contains("return Ok(Progress::Idle);"));
    let query = function(RUNTIME, "running_lane_may_not_pause");
    assert!(query.contains("lanes().running()") && query.contains("UNPAUSED_LANE"));

    let dispatch = function(GLUE, "win32k_dispatch_wide_observed_inner");
    let enter = dispatch.find("source_claim.is_some().then(||").expect("a source result is named");
    let pump = enter + dispatch[enter..].find("component_pump(&ch)").unwrap();
    assert!(dispatch[enter..pump].contains("UnpausedLane::enter(lane)"));
    let end = pump + dispatch[pump..].find("drop(unpaused);").expect("and only while it runs");
    assert!(!dispatch[pump..end].contains("return"));
    // The name ends with the pump, and an enclosing one comes back.
    let guard = &RUNTIME[RUNTIME.find("impl UnpausedLane {").unwrap()..];
    assert!(guard.contains("impl Drop for UnpausedLane"));
}

#[test]
fn the_lanes_own_domain_names_its_locks() {
    let query = function(RUNTIME, "running_lane_holds_short_lock");
    assert!(query.contains("lanes().running()"));
    assert!(query.contains("physical_source(route)"));
    assert!(query.contains("PhysicalDomain::Provider { .. }")
        && query.contains("win32k_subsystem::short_lock_held()"));
    assert!(query.contains("PhysicalDomain::Hosted(domain)")
        && query.contains("hosted_pool_lock::domain_pool_locked(domain)"));
    assert!(function(POOL, "domain_pool_locked").contains("HOSTED_POOL_LOCK_FREE"));
}

/// #1573: the tables of pending device controls and reads, the work queue, the Section list and
/// the metadata each had a lock of their own, and root knew of one. They share a type that counts
/// its holders, so a new lock cannot be left out of root's question.
#[test]
fn every_short_lock_of_win32k_is_one_root_can_see() {
    let held = function(WIN32K, "short_lock_held");
    assert!(held.contains("short_lock::any_held()"));
    assert!(held.contains("WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET"));
    assert!(held.contains("WIN32K_HEAP_LOCK"));
    let acquire = &SHORT_LOCK[SHORT_LOCK.find("fn acquire(").expect("the one way in")..];
    // Counted before the attempt: root may stop the lane between any two instructions.
    assert!(acquire.find("HELD.fetch_add(1").unwrap() < acquire.find(".swap(true").unwrap());
    assert!(acquire.contains("poll.yield_once()"));
    for (file, source) in [("win32k_subsystem.rs", WIN32K), ("file_ioctl.rs", IOCTL), ("file_read.rs", READ)] {
        assert!(!source.contains("spin_loop()"), "{file}: a lane must not keep the processor");
        assert!(source.contains("ShortLock::new(b\""), "{file}");
    }
    let named = WIN32K.matches("LockPoll::new(b\"provider-pool").count();
    assert_eq!(named, WIN32K.matches("LockPoll::new(").count(), "a yielding lock is a ShortLock");
}

/// #1573: every allocation takes the heap's lock. It is a word root can read, its holder has a
/// name, and a waiter lets the holder run.
#[test]
fn the_heap_lock_of_a_component_is_one_root_can_see() {
    let guard = &ALLOCATOR[ALLOCATOR.find("impl HeapLockGuard {").unwrap()..];
    let guard = &guard[..guard.find("\n}\n").unwrap()];
    assert!(guard.contains("heap_lock()") && guard.contains("wait_for_heap_holder("));
    let entry = function(WIN32K, "win32k_subsystem_entry");
    assert!(entry.contains("allocator::share_heap_lock(&WIN32K_HEAP_LOCK"));
    let entry = function(DRIVER, "fsd_component_entry");
    assert!(entry.contains("hosted_pool_lock::share_heap_lock()"));
    for query in ["domain_pool_locked", "hosted_instance_pool_quiescent"] {
        assert!(function(POOL, query).contains("COMPONENT_HEAP_LOCK_OFF"), "{query}");
    }
}

/// #1551: a holder needs root after all when its table grows into a heap page that is not mapped
/// yet. Root may be serving a newer lane that waits for that very lock, so the pages are made
/// present on entry, while the lane holds nothing.
#[test]
fn a_lane_maps_its_heap_ahead_before_it_can_take_a_lock() {
    let dispatch = function(WIN32K, "win32k_dispatch");
    let body = dispatch[dispatch.find("{\n").unwrap() + 2..].trim_start();
    assert!(body.starts_with("crate::allocator::map_heap_ahead();"), "{}", &body[..80]);
}
