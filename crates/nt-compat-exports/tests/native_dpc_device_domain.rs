//! The device of a DPC, for a driver whose device object is in its library's domain (#1444).
//! A miniport's own timer could not reach the ports of its card: only `ndis.sys` found the device.

mod compiled_module;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn a_miniport_and_its_library_both_find_the_device() {
    let mut module = String::from("use super::*;\n");
    for name in ["hosted_dpc_resource_for_binding", "hosted_dpc_resource_from_shared",
        "hosted_dpc_binding_for_resource"]
    {
        let start = DRIVER.find(&format!("\nunsafe fn {name}(")).unwrap() + 1;
        let end = DRIVER[start..].find("\n}\n").unwrap() + 3;
        module.push_str("pub ");
        module.push_str(&DRIVER[start..start + end]);
    }
    compiled_module::run("dpc-device-domain", &[], SUPPORT, &module, CASES);
}

const SUPPORT: &str = r#"
pub use std::ptr::read_volatile;
#[derive(Clone, Copy, Debug, PartialEq)] pub struct DomainId(pub u64);
impl DomainId { pub fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedDomainIdentity { pub domain_id: DomainId, pub cookie: u64 }
#[derive(Clone, Copy)] pub struct DriverInstance(pub usize);
pub fn instance(index: usize) -> Option<DriverInstance> { (index < 8).then_some(DriverInstance(index)) }
pub fn domain(index: usize) -> HostedDomainIdentity {
    HostedDomainIdentity { domain_id: DomainId(100 + index as u64), cookie: 200 + index as u64 }
}
pub fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> { Some(domain(inst.0)) }
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedDeviceBinding {
    pub device_id: u64, pub instance: usize, pub projection_instance: usize,
    pub projection_domain: HostedDomainIdentity, pub device_object: u64, pub pdo_object: u64,
    pub used: bool,
}
pub const NDIS: usize = 2;
pub const MINIPORT: usize = 5;
pub const PDO: u64 = 0x9000;
pub fn device() -> HostedDeviceBinding {
    HostedDeviceBinding { device_id: 7, instance: MINIPORT, projection_instance: NDIS,
        projection_domain: domain(NDIS), device_object: 0x8000, pdo_object: PDO, used: true }
}
pub fn hosted_device_bindings() -> Option<&'static Vec<HostedDeviceBinding>> {
    Some(Box::leak(Box::new(vec![device()])))
}
pub fn hosted_device_binding_by_device_id(id: u64) -> Option<HostedDeviceBinding> {
    (id == 7).then(device)
}
#[derive(Clone, Copy)] pub struct State {
    pub pnp_context_lease: Option<u64>, pub projection_domain: HostedDomainIdentity, pub pdo_object: u64,
}
pub fn hosted_device_resource_state_by_device_id(_: u64) -> Option<State> {
    Some(State { pnp_context_lease: Some(1), projection_domain: domain(NDIS), pdo_object: PDO })
}
pub fn hosted_pnp_context_lease_is_live(_: u64) -> bool { true }
thread_local! { pub static GENERATION: std::cell::Cell<u64> = const { std::cell::Cell::new(3) }; }
pub struct Io;
#[derive(Clone, Copy)] pub struct Registration;
impl Registration {
    pub fn device_id(&self) -> DomainId { DomainId(7) }
    pub fn generation(&self) -> u64 { GENERATION.get() }
}
impl Io {
    pub fn hosted_device_pointer_registration(&self, owner: HostedDomainIdentity, object: u64)
        -> Option<Registration>
    { ((owner, object) == (domain(NDIS), 0x8000)).then_some(Registration) }
}
pub fn io_manager_mut() -> Io { Io }
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedDpcResourceIdentity { pub device_id: u64, pub domain_id: u64, pub domain_cookie: u64, pub generation: u64 }
impl HostedDpcResourceIdentity {
    pub fn new(device_id: u64, domain_id: u64, domain_cookie: u64, generation: u64) -> Option<Self> {
        Some(Self { device_id, domain_id, domain_cookie, generation })
    }
}
pub const SH_RESOURCE_PDO_OBJECT: u64 = 8;
"#;

const CASES: &str = r#"
use module::*;

#[test]
fn each_driver_gets_an_identity_of_its_own_domain() { unsafe {
    let bank = [0u64, PDO];
    let shared = bank.as_ptr() as u64;
    let miniport = hosted_dpc_resource_from_shared(MINIPORT, shared).unwrap();
    // The DPC queue takes only a device of the DPC's own domain.
    assert_eq!((miniport.domain_id, miniport.domain_cookie), (105, 205));
    assert_eq!(hosted_dpc_binding_for_resource(miniport, MINIPORT), Some(device()));
    let library = hosted_dpc_resource_for_binding(device(), NDIS).unwrap();
    assert_eq!((library.domain_id, library.domain_cookie), (102, 202));
    assert_eq!(hosted_dpc_binding_for_resource(library, NDIS), Some(device()));
    // Neither may use the other's, and no other driver has one.
    assert_eq!(hosted_dpc_binding_for_resource(miniport, NDIS), None);
    assert_eq!(hosted_dpc_binding_for_resource(library, MINIPORT), None);
    assert_eq!(hosted_dpc_resource_for_binding(device(), 4), None);
    // A device that was registered again is another device.
    GENERATION.set(4);
    assert_eq!(hosted_dpc_binding_for_resource(miniport, MINIPORT), None);
}}
"#;
