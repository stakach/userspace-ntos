//! #1282: root stops the running lane to serve another thread's call, and may then enter a
//! newer lane of the same component, which must finish before the stopped one can go on. A lane
//! stopped inside a short internal lock would keep that newer lane waiting for ever. NT holds
//! such locks at raised IRQL, where nothing else runs.

const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const RUNTIME: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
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
        ("cursor-alias-pool", "CURSOR_ALIAS_BUSY"),
    ] {
        assert!(WIN32K.contains(&format!("LockPoll::new(b\"{lock}\")")));
        assert!(held.contains(word), "{lock}");
    }
    let named = WIN32K.matches("LockPoll::new(b\"").count();
    assert_eq!(named, 5, "a new yielding lock belongs in short_lock_held");
    // The alias pages are mapped only in win32k; its lock has to be a word root shares.
    assert!(function(WIN32K, "cursor_alias_lock").contains("CURSOR_ALIAS_BUSY"));
}
