//! #1164: a second card whose driver is a miniport of `ndis.sys`. Its AddDevice is in the driver
//! object that `ndis.sys` holds for it, and its START waits while `ndis.sys` starts another card.

mod compiled_module;

const PROVIDER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_pnp_provider.rs");
const START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn a_registered_driver_is_served_through_its_library() {
    let module = PROVIDER
        .replace("pub(super)", "pub")
        .replace("pub(crate)", "pub");
    compiled_module::run("pnp-library-lane", &[], SUPPORT, &module, CASES);
}

fn after<'a>(source: &'a str, marker: &str) -> &'a str {
    &source[source.find(marker).unwrap_or_else(|| panic!("missing {marker}"))..]
}

fn at(source: &str, needle: &str) -> usize {
    source.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn a_loaded_driver_is_asked_the_same_question_by_every_start() {
    let context = after(LAUNCH, "pub(crate) fn loaded_driver_pnp_start_context(");
    let context = &context[..at(context, "\n}\n")];
    assert!(context.contains("hosted_pnp_provider::accepts_devices("));
}

#[test]
fn nothing_is_prepared_for_a_request_that_the_library_would_refuse() {
    let filter = after(LAUNCH, "pub(crate) unsafe fn filter_hosted_device_resource_requirements(");
    assert!(at(filter, "pnp_library_busy(device_id)") < at(filter, "AdmissionPending"));
    assert!(at(filter, "AdmissionPending") < at(filter, "prepare_external_pnp_owned_to_device("));

    let fresh = after(START, "unsafe fn start_filtered_devnode(");
    let wait = at(fresh, "driver_launch::pnp_library_busy(device_id)");
    assert!(wait < at(fresh, "HostedPnpDevnodeProgress::GrantAdmissionPending"));
    assert!(wait < at(fresh, "grant_prepared_hosted_devnode_resources("));

    let retried = after(START, "if let Some(pending) = self.pending_grant_admission.take() {");
    assert!(at(retried, "driver_launch::pnp_library_busy(pending.device_id)")
        < at(retried, "begin_native_start_after_preload("));
}

const SUPPORT: &str = r#"
use std::cell::Cell;
thread_local! {
    static LANE: Cell<Option<usize>> = Cell::new(None);
    static PAGE: Cell<Option<u64>> = Cell::new(None);
    static PUBLISHED: Cell<bool> = Cell::new(true);
    static VIDEO: Cell<bool> = Cell::new(false);
}
pub mod nt_io_manager { #[derive(Clone, Copy)] pub struct DeviceId(pub u64); }
#[derive(Clone, Copy)] pub struct DriverId(u64);
impl DriverId { pub fn raw(self) -> u64 { self.0 } }
pub struct Device { pub driver_id: DriverId }
pub struct Manager;
// Device 0x20 is driver 7's, 0x21 driver 8's; the stacks stand on the PDOs 0x10 and 0x11.
impl Manager {
    pub fn top_of_device_stack(&self, pdo: nt_io_manager::DeviceId) -> Result<nt_io_manager::DeviceId, ()> {
        match pdo.0 { 0x10 | 0x11 => Ok(nt_io_manager::DeviceId(pdo.0 + 0x10)), _ => Err(()) }
    }
    pub fn device(&self, id: nt_io_manager::DeviceId) -> Option<Device> {
        Some(Device { driver_id: DriverId(id.0 - 0x20 + 7) })
    }
}
pub fn io_manager_mut() -> Manager { Manager }
pub struct Binding { pub pdo_device_id: u64 }
pub fn hosted_device_binding_by_device_id(id: u64) -> Option<Binding> {
    (0x20..=0x22).contains(&id).then(|| Binding { pdo_device_id: id - 0x10 })
}
#[derive(Clone, Copy)] pub struct DriverInstance { pub add_device: u64, pub exec_shared_va: u64 }
// Driver 7 is instance 1, a miniport of instance 3. Driver 8 is instance 2 and stands alone.
pub fn instance(index: usize) -> Option<DriverInstance> {
    Some(DriverInstance { add_device: 0, exec_shared_va: index as u64 * 0x1000 })
}
pub fn instance_by_driver_id(id: u64) -> Option<(usize, DriverInstance)> {
    let index = (id - 6) as usize;
    (index < 3).then(|| (index, instance(index).unwrap()))
}
pub struct Route { pub provider_instance: usize }
impl Route { pub fn add_device_ready(&self) -> bool { PUBLISHED.get() } }
pub unsafe fn hosted_provider_dispatch_route_for_instance(index: usize) -> Option<Route> {
    (index == 1).then_some(Route { provider_instance: 3 })
}
pub unsafe fn hosted_instance_video_port_initialized(_: DriverInstance) -> bool { VIDEO.get() }
pub unsafe fn driver_primary_busy(index: usize) -> bool { LANE.get() == Some(index) }
pub unsafe fn retained_hosted_irp_bank_owner(va: u64) -> Option<()> { (PAGE.get() == Some(va)).then_some(()) }
"#;

const CASES: &str = r#"
fn accepts(index: usize, add_device: u64) -> bool {
    unsafe { module::accepts_devices(index, &DriverInstance { add_device, exec_shared_va: 0 }) }
}
fn busy(device: u64) -> bool { unsafe { module::pnp_library_busy(device) } }

#[test] fn a_miniport_has_the_add_device_its_library_registered() {
    assert!(accepts(1, 0));
    PUBLISHED.set(false);
    assert!(!accepts(1, 0), "the registration has not finished");
    assert!(!accepts(1, 5), "its own AddDevice is never the one that is called");
}
#[test] fn a_driver_of_its_own_needs_its_own_add_device() {
    assert!(accepts(2, 5));
    assert!(!accepts(2, 0));
    VIDEO.set(true);
    assert!(accepts(2, 0), "the video port adds the device for it");
}
#[test] fn a_request_waits_for_the_library_and_not_for_the_driver() {
    assert!(!busy(0x20));
    LANE.set(Some(3));
    assert!(busy(0x20));
    LANE.set(Some(1));
    assert!(!busy(0x20));
    PAGE.set(Some(0x3000));
    assert!(busy(0x20), "a request page still in use is refused as well");
}
#[test] fn a_driver_of_its_own_is_left_to_its_other_lanes() {
    LANE.set(Some(2));
    assert!(!busy(0x21));
}
#[test] fn a_stack_that_cannot_be_read_does_not_wait() {
    LANE.set(Some(3));
    assert!(!busy(0x22) && !busy(0x99));
}
"#;
