//! #1164: a miniport asks `ndis.sys` for its PDO and sends the bus a request through the top of
//! the stack. Both devices are in the address space of `ndis.sys`, so the miniport gets copies of
//! its own. The driver's side and root's side of the exchange run against each other here.

mod compiled_module;

const COPY: &str =
    include_str!("../../../components/ntos-executive/src/hosted_stack_device_copy.rs");
const STACK: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_device_stack.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn a_driver_gets_one_copy_of_each_device_in_its_stacks() {
    let module = COPY.replace("pub(super)", "pub");
    compiled_module::run("stack-device-copy", &[], SUPPORT, &module, CASES);
}

/// The lookup by position names a device the driver has no pointer to, and is asked again after
/// the copy was made: only that second answer carries the caller's reference.
#[test]
fn a_position_in_the_stack_that_is_another_drivers_is_copied_first() {
    let start = STACK.find("fn reference(device: u64").unwrap();
    let reference = &STACK[start..start + STACK[start..].find("\n}\n").unwrap()];
    assert!(reference.contains("hosted_stack_device_copy::own_pointer(foreign)"));
    assert_eq!(reference.matches("find(device, position)").count(), 2);

    let service = &LAUNCH[LAUNCH.find("if op == HOSTED_DEVICE_OP_REFERENCE_STACK_DEVICE {").unwrap()..];
    let named = service.find("(STATUS_OBJECT_NAME_NOT_FOUND, 0, found.raw(), 0)").unwrap();
    assert!(named < service.find("reference_hosted_stack_device(").unwrap());
}

/// A PnP request to a copy finds no handler, so it takes the way of a foreign device.
#[test]
fn the_bus_interface_is_answered_for_a_foreign_device_too() {
    assert_eq!(LAUNCH.matches("hosted_bus_interface::try_query_interface(").count(), 2);
}

const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell};
pub use std::ptr::{read_volatile, write_volatile};
thread_local! {
    // (domain, device) -> address, as root knows it.
    static BOUND: RefCell<Vec<(u64, u64, u64)>> = RefCell::new(Vec::new());
    static PAGE: Cell<hosted_foreign_device::ForeignDevice> =
        Cell::new(hosted_foreign_device::ForeignDevice { address: 0 });
    static CALLER: Cell<usize> = Cell::new(1);
    static COPIES: Cell<u64> = Cell::new(0);
    // Another thread's copy that root accepts just before this thread's.
    static RIVAL: Cell<u64> = Cell::new(0);
}
pub const FSD_SERVICE_DEVICE_LABEL: u64 = 0x782;
pub const HOSTED_DEVICE_OP_DESCRIBE_STACK_DEVICE: u64 = 47;
pub const HOSTED_DEVICE_OP_BIND_STACK_DEVICE: u64 = 48;
pub const STATUS_SUCCESS: i32 = 0;
pub const FSD_ARG_BYTES: u64 = 4096;
pub mod nt_status {
    #[derive(Clone, Copy, Debug)] pub struct NtStatus(i32);
    impl NtStatus {
        pub const ACCESS_DENIED: Self = Self(-1);
        pub const INVALID_PARAMETER: Self = Self(-2);
        pub fn raw(self) -> i32 { self.0 }
    }
}
pub mod nt_io_manager {
    #[derive(Clone, Copy, PartialEq)] pub struct DeviceId(pub u64);
    impl DeviceId { pub fn raw(self) -> u64 { self.0 } }
}
use nt_io_manager::DeviceId;
pub struct ReplyLock;
pub unsafe fn component_device_reply_lock() -> ReplyLock { ReplyLock }
pub mod hosted_lane_window {
    pub fn component_arg() -> u64 { crate::PAGE.with(|page| page.as_ptr() as u64) }
    pub unsafe fn executive_arg(_: u64, _: u64) -> u64 { component_arg() }
}
pub mod provider_bugcheck { pub unsafe fn report(code: u32, _: [u64; 4]) -> ! { panic!("{code:x}") } }
pub mod spawn_hosts { pub struct PumpChannel { pub shared_va: u64 } }
#[derive(Clone, Copy)] pub struct DriverInstance { index: usize, pub exec_arg_va: u64 }
#[derive(Clone, Copy, PartialEq)] pub struct HostedDomainIdentity(u64);
pub fn instance_for_pump_channel(_: &spawn_hosts::PumpChannel, _: u64) -> Option<(usize, DriverInstance)> {
    Some((CALLER.get(), DriverInstance { index: CALLER.get(), exec_arg_va: 0 }))
}
pub fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(HostedDomainIdentity(inst.index as u64))
}
// Stacks: the PDO 10 under 20, which driver 1 drives; the PDO 11 under 21 of driver 2.
pub struct Binding { pub instance: usize }
pub fn hosted_device_binding_by_device_id(device: u64) -> Option<Binding> {
    match device { 20 => Some(Binding { instance: 1 }), 21 => Some(Binding { instance: 2 }), _ => None }
}
pub struct Manager;
pub fn io_manager_mut() -> Manager { Manager }
impl Manager {
    pub fn any_device_in_stack(&self, device: DeviceId, accepts: impl Fn(DeviceId) -> bool) -> bool {
        let stack = device.0 % 10;
        accepts(DeviceId(20 + stack)) || accepts(DeviceId(10 + stack))
    }
    pub fn hosted_device_address_by_identity(&self, domain: HostedDomainIdentity, device: DeviceId) -> Option<u64> {
        BOUND.with_borrow(|bound| bound.iter()
            .find(|row| (row.0, row.1) == (domain.0, device.0)).map(|row| row.2))
    }
}
pub mod hosted_device_publication {
    pub struct Refusal { pub status: crate::nt_status::NtStatus }
    pub unsafe fn register_foreign_hosted_device_projection(_: crate::DriverInstance,
        domain: crate::HostedDomainIdentity, address: u64, device: crate::DeviceId) -> Result<(), Refusal>
    {
        crate::BOUND.with_borrow_mut(|bound| bound.push((domain.0, device.0, address)));
        Ok(())
    }
}
/// Driver 3 reported the device 12, which is in no stack.
pub mod hosted_reported_device {
    pub fn is_reported_by(domain: crate::HostedDomainIdentity, device: crate::DeviceId) -> bool {
        (domain.0, device.0) == (3, 12)
    }
}
pub mod hosted_foreign_device {
    use crate::*;
    #[derive(Clone, Copy)] pub struct ForeignDevice { pub address: u64 }
    impl ForeignDevice {
        pub unsafe fn describe(domain: HostedDomainIdentity, id: DeviceId) -> Result<Self, nt_status::NtStatus> {
            Ok(Self { address: io_manager_mut().hosted_device_address_by_identity(domain, id).unwrap_or(0) })
        }
        pub unsafe fn address_or_copy(&self, bind: impl FnOnce(u64) -> bool) -> u64 {
            if self.address != 0 { return self.address; }
            COPIES.set(COPIES.get() + 1);
            let copy = 0x1000 * COPIES.get();
            if bind(copy) { copy } else { 0 }
        }
    }
}
pub unsafe fn call_on4_raw(info: u64, operation: u64, a1: u64, a2: u64, a3: u64) -> (u64, u64, u64, u64, u64) {
    assert_eq!(info, (FSD_SERVICE_DEVICE_LABEL << 12) | 4);
    if operation == HOSTED_DEVICE_OP_BIND_STACK_DEVICE && RIVAL.get() != 0 {
        BOUND.with_borrow_mut(|bound| bound.push((CALLER.get() as u64, a1, RIVAL.take())));
    }
    let channel = spawn_hosts::PumpChannel { shared_va: 0 };
    let status = module::service(&channel, operation, a1, a2, a3, 0);
    (4, status as u32 as u64, 0, 0, 0)
}
"#;

const CASES: &str = r#"
fn own(device: u64) -> u64 { unsafe { module::own_pointer(device) } }

#[test] fn a_device_of_the_stack_is_copied_once() {
    let pdo = own(10);
    assert_ne!(pdo, 0);
    assert_eq!(own(10), pdo);
    let top = own(20);
    assert!(top != 0 && top != pdo);
    assert_eq!(COPIES.get(), 2);
}
#[test] fn a_device_of_another_stack_is_refused() {
    assert_eq!(own(11), 0);
    assert_eq!(own(0), 0);
    CALLER.set(2);
    assert_ne!(own(11), 0);
}
#[test] fn a_reported_device_is_copied_for_its_driver_only() {
    assert_eq!(own(12), 0);
    CALLER.set(3);
    assert_ne!(own(12), 0);
}
#[test] fn the_library_that_holds_the_devices_uses_its_own() {
    CALLER.set(3);
    assert_eq!(own(10), 0);
    BOUND.with_borrow_mut(|bound| bound.push((3, 10, 0x7000)));
    assert_eq!(own(10), 0x7000);
    assert_eq!(COPIES.get(), 0);
}
#[test] fn the_copy_of_another_thread_wins() {
    RIVAL.set(0x9000);
    assert_eq!(own(10), 0x9000);
    assert_eq!(own(10), 0x9000);
}
"#;
