//! A library that serves an interrupt or DPC calls the driver with the driver's own device (#1444).
//! A miniport that works with ports faulted there: its lane had no port range.

mod compiled_module;

const BROKER: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");

fn method(name: &str) -> &'static str {
    let start = BROKER.find(&format!("    unsafe fn {name}(")).unwrap_or_else(|| panic!("{name}"));
    let end = BROKER[start..].find("\n    }\n").unwrap() + "\n    }\n".len();
    &BROKER[start..start + end]
}

#[test]
fn the_driver_gets_the_device_that_is_being_served() {
    let module = format!(
        "use super::*;\nimpl Session {{\n{}\n}}\n",
        method("provider_callback_device").replacen("unsafe fn", "pub unsafe fn", 1)
    );
    compiled_module::run("irq-callback-device", &[], SUPPORT, &module, CASES);
}

#[test]
fn the_device_is_in_the_lane_before_the_driver_runs() {
    let service = method("provider_callback_service");
    let at = |text: &str| service.find(text).unwrap_or_else(|| panic!("{text}"));
    assert!(at("if target.owns_transaction {") < at("project_device_into_irq_lane("));
    assert!(at("project_device_into_irq_lane(") < at("service_hosted_provider_callback_with_dispatch("));
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedDeviceBinding { pub device_id: u64, pub instance: usize }
#[derive(Clone, Copy)]
pub struct HostedIrqLaneView;
pub mod nt_hosted_runtime {
    #[derive(Clone, Copy)]
    pub struct HostedIrqServiceCommand { pub grant: u64 }
}
pub struct Lane { pub bank: Option<HostedDeviceBinding> }
pub struct Session { pub dpc_resource: Option<u64>, pub lanes: Vec<Lane> }
pub struct Connection { pub binding: HostedDeviceBinding }
/// Device 7 belongs to driver 3, device 8 to driver 4. Device 9 has no resources.
pub fn hosted_resource_binding_by_device_id(device_id: u64) -> Option<HostedDeviceBinding> {
    match device_id {
        7 => Some(HostedDeviceBinding { device_id, instance: 3 }),
        8 => Some(HostedDeviceBinding { device_id, instance: 4 }),
        _ => None,
    }
}
pub unsafe fn hosted_dpc_binding_for_driver(resource: u64, driver: usize) -> Option<HostedDeviceBinding> {
    Some(HostedDeviceBinding { device_id: resource, instance: driver })
}
/// A grant is the device whose interrupt it stands for; 0 is the library's own.
pub unsafe fn lane_has_connection_grant(_: HostedIrqLaneView, grant: u64) -> bool { grant != 0 }
pub unsafe fn connection_for_service(
    _: HostedIrqLaneView, command: nt_hosted_runtime::HostedIrqServiceCommand,
) -> Result<Connection, ()> {
    Ok(Connection { binding: HostedDeviceBinding { device_id: command.grant, instance: 99 } })
}
"#;

const CASES: &str = r#"
fn device(dpc_resource: Option<u64>, grant: u64, bank: Option<u64>, driver: usize) -> Option<u64> {
    let bank = bank.map(|device_id| HostedDeviceBinding { device_id, instance: 0 });
    let session = Session { dpc_resource, lanes: vec![Lane { bank }] };
    let command = nt_hosted_runtime::HostedIrqServiceCommand { grant };
    unsafe { session.provider_callback_device(0, HostedIrqLaneView, command, driver) }
        .map(|binding| binding.device_id)
}

#[test]
fn an_interrupt_a_dpc_and_a_nested_call_each_name_it() {
    assert_eq!(device(None, 7, None, 3), Some(7));
    assert_eq!(device(Some(7), 0, None, 3), Some(7));
    assert_eq!(device(None, 0, Some(7), 3), Some(7));
}

#[test]
fn a_driver_never_gets_the_device_of_another() {
    assert_eq!(device(None, 8, None, 3), None);
    assert_eq!(device(Some(8), 0, None, 3), None);
    assert_eq!(device(None, 0, Some(8), 3), None);
}

#[test]
fn there_may_be_no_device() {
    assert_eq!(device(None, 0, None, 3), None);
    assert_eq!(device(Some(9), 0, None, 3), None);
}
"#;
