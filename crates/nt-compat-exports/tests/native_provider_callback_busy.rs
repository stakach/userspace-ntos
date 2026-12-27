//! #1269: a driver whose primary lane is parked inside a call owns its request page and its
//! marshal bank until that call returns. A callback that cannot enter it leaves both alone.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function(name: &str) -> &'static str {
    let start = DRIVER.find(&format!("\nunsafe fn {name}("))
        .unwrap_or_else(|| panic!("missing {name}")) + 1;
    &DRIVER[start..start + DRIVER[start..].find("\n}\n").unwrap()]
}

fn at(text: &str, needle: &str) -> usize {
    text.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn a_target_is_admissible_before_its_request_page_is_written() {
    let prepare = function("prepare_hosted_component_target");
    assert!(at(prepare, "component_target_free(instance_index)") < at(prepare, "write_volatile"));
    let free = function("component_target_free");
    assert!(free.contains("primary_route(instance_index)") && free.contains("ready_for_admission(route)"));
    for caller in ["dispatch_hosted_component_target", "dispatch_hosted_component_target_at_root",
        "dispatch_queued_component_target"]
    {
        let body = function(caller);
        assert!(at(body, "let Some((ch, shared)) = prepare_hosted_component_target(")
            < at(body, "hosted_component_pump_with_caller"), "{caller}");
    }
}

#[test]
fn a_callback_into_a_busy_driver_stops_before_its_adapter_marshals() {
    let service = function("service_hosted_provider_callback_service");
    let refused = at(service, "component_target_free(record.dependent_instance)");
    assert!(at(service, "trace_provider_callback_busy(record)") > refused);
    for first_effect in ["HostedDeviceDispatchContextGuard::enter", "SH_HOSTED_CURRENT_IRQL",
        "match record.callback_kind"]
    {
        assert!(refused < at(service, first_effect), "{first_effect}");
    }
    // An IRQ arena's callback runs on its own lane, not on the primary.
    assert!(service[..refused].ends_with("if keeps && !"));
}
