//! A driver's executive resources exclude its other threads (#1154).

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const RESOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_resource.rs");

const EXPORTS: [&str; 15] = [
    "ExInitializeResourceLite",
    "ExDeleteResourceLite",
    "ExAcquireResourceExclusiveLite",
    "ExAcquireResourceSharedLite",
    "ExAcquireSharedStarveExclusive",
    "ExAcquireSharedWaitForExclusive",
    "ExReleaseResourceLite",
    "ExReleaseResourceForThreadLite",
    "ExConvertExclusiveToSharedLite",
    "ExIsResourceAcquiredExclusiveLite",
    "ExIsResourceAcquiredSharedLite",
    "ExGetExclusiveWaiterCount",
    "ExGetSharedWaiterCount",
    "ExEnterCriticalRegionAndAcquireResourceExclusive",
    "ExReleaseResourceAndLeaveCriticalRegion",
];

fn function<'a>(name: &str) -> &'a str {
    let start = RESOURCE.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("{name}"));
    &RESOURCE[start..start + RESOURCE[start..].find("\n}\n").unwrap()]
}

#[test]
fn every_resource_call_is_bound_once_to_the_real_resource() {
    assert!(LAUNCH.contains("hosted_driver_resource::bind(reg);"));
    for export in EXPORTS {
        let name = format!("\"{export}\",");
        assert_eq!(RESOURCE.matches(&name).count(), 1, "{export}");
        assert!(!LAUNCH.contains(&name), "{export} is still bound elsewhere");
    }
}

#[test]
fn nothing_waits_wakes_or_allocates_under_the_spin_lock() {
    let locked = function("with_lock<R>");
    assert!(locked.find("acquire_raise_to_dpc(").unwrap() < locked.find("operation(").unwrap());
    assert!(locked.find("operation(").unwrap() < locked.find("release_restore_irql(").unwrap());
    for (name, effect) in [
        ("acquire", "wait_for("),
        ("hand_over", "s_ke_set_event("),
        ("hand_over", "s_ke_release_semaphore("),
    ] {
        let body = function(name);
        let lock = body.find("with_lock(").unwrap();
        let unlocked = lock + body[lock..].find(";\n").unwrap();
        assert!(unlocked < body.find(effect).unwrap(), "{name}: {effect}");
    }
}

#[test]
fn an_exclusive_waiter_takes_the_ownership_it_was_handed() {
    let acquire = function("acquire");
    let waits = &acquire[acquire.find("Attempt::WaitExclusive").unwrap()..];
    assert!(waits.find("wait_for(").unwrap() < waits.find("finish_exclusive(thread)").unwrap());
}
