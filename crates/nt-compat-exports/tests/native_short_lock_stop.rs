//! #1282: root stops the running lane to serve another thread's call, and may then enter a
//! newer lane of the same component, which must finish before the stopped one can go on. A lane
//! stopped inside a short internal lock would keep that newer lane waiting for ever. NT holds
//! such locks at raised IRQL, where nothing else runs.

const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const RUNTIME: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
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

/// Every lock a win32k lane waits for by yielding is one root can see.
#[test]
fn each_yielding_lock_of_win32k_is_asked() {
    let held = function(WIN32K, "short_lock_held");
    for (lock, word) in [
        ("provider-metadata", "PROVIDER_METADATA_BUSY"),
        ("provider-pool", "WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET"),
    ] {
        assert!(WIN32K.contains(&format!("LockPoll::new(b\"{lock}\")")));
        assert!(held.contains(word), "{lock}");
    }
    let named = WIN32K.matches("LockPoll::new(b\"").count();
    assert_eq!(named, 4, "a new yielding lock belongs in short_lock_held");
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
