//! A driver thread that restricts its affinity really changes processor (#1153).

const AFFINITY: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_affinity.rs");
const CONTEXT: &str =
    include_str!("../../../components/ntos-executive/src/thread_sched_context.rs");
const POWER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_power_information.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

#[test]
fn the_move_happens_before_the_new_affinity_is_recorded_or_reported() {
    let service = AFFINITY.split_once("fn service(").unwrap().1;
    let service = &service[..service.find("\n}\n").unwrap()];
    let caller = service.find("hosted_driver_caller(").expect("only the thread itself");
    let moved = service.find("move_sched_context(").expect("the real move");
    let recorded = service.find(".affinity = next").expect("the record");
    assert!(caller < moved && moved < recorded);
    assert!(CONTEXT.contains("fn move_sched_context("));
}

#[test]
fn a_refused_affinity_stops_the_driver() {
    let request = AFFINITY.split_once("fn request(").unwrap().1;
    let request = &request[..request.find("\n}\n").unwrap()];
    assert!(request.contains("!= STATUS_SUCCESS") && request.contains("s_ke_bug_check_ex("));
}

#[test]
fn the_services_are_bound_and_routed() {
    for (source, exports) in [
        (AFFINITY, ["KeSetSystemAffinityThreadEx", "KeRevertToUserAffinityThreadEx"]),
        (AFFINITY, ["KeSetSystemAffinityThread", "KeRevertToUserAffinityThread"]),
        (POWER, ["ZwPowerInformation", "HalProcessorIdle"]),
    ] {
        for export in exports {
            assert_eq!(source.matches(&format!("\"{export}\",")).count(), 1, "{export}");
        }
    }
    for module in ["hosted_driver_affinity", "hosted_driver_power_information"] {
        assert!(LAUNCH.contains(&format!("{module}::bind(reg);")));
        assert!(PUMP.contains(&format!("{module}::service(")));
    }
}
