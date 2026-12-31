//! #1476: `btrfs.sys` reports its bus device with `IoReportDetectedDevice`. Runs the production
//! module, driver side and root side: one batch for the key, then a started device whose PDO only
//! the reporting driver may name.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_reported_device.rs");

#[test]
fn a_reported_device_is_written_started_and_named() {
    compiled_module::run("reported-device", &[], SUPPORT, MODULE, CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
use std::ptr::{read_volatile, write_volatile};
use std::sync::atomic::{AtomicU64, Ordering};

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_ACCESS_DENIED: i32 = 0xc000_0022u32 as i32;
pub const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
pub const STATUS_NOT_SUPPORTED: i32 = 0xc000_00bbu32 as i32;
pub const STATUS_DEVICE_NOT_READY: i32 = 0xc000_00a3u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
pub const HOSTED_REGISTRY_ARG_KEY_OFF: u64 = 0x40;
pub const HOSTED_REGISTRY_OP_REPORT_DEVICE: u64 = 22;
pub const SH_DRVOBJ: u64 = 0;
pub static LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION: AtomicU64 = AtomicU64::new(9);
pub static LIVE_CONFIG_MANAGER_SYSTEM_MOUNT: Option<nt_config_client::SystemHiveMount> =
    Some(nt_config_client::SystemHiveMount);
pub fn print_str(_: &[u8]) {}
pub fn print_u64(_: u64) {}

pub mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xc000_0034u32 as i32);
        pub const INSUFFICIENT_RESOURCES: Self = Self(0xc000_009au32 as i32);
        pub const DEVICE_NOT_CONNECTED: Self = Self(0xc000_009du32 as i32);
        pub const fn raw(self) -> i32 { self.0 }
    }
}
use nt_status::NtStatus;
pub mod nt_config_manager {
    #[derive(Clone, Copy)]
    pub enum RegistryValueType { Sz = 1, Dword = 4, MultiSz = 7 }
}
pub mod nt_config_client {
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct SystemHiveMount;
    #[derive(Debug, PartialEq)]
    pub enum SystemHiveMutation<'a> {
        CreateKey { path: &'a str },
        SetValue { path: &'a str, name: &'a str, value_type: u32, data: &'a [u8] },
    }
}
pub mod nt_process { pub mod native_handle { #[derive(Clone, Copy)] pub struct NativeHandleCaller; } }
pub mod nt_io_manager {
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct DeviceId(pub u64);
    impl DeviceId { pub fn raw(self) -> u64 { self.0 } }
}
pub mod nt_root_bus {
    #[derive(Clone, Debug, PartialEq)]
    pub struct ReportedDevice {
        pub instance_path: String, pub hardware_ids: [String; 1], pub compatible_ids: [String; 2],
    }
    impl ReportedDevice {
        pub fn new(service: &str, interface: u32) -> Option<Self> {
            (interface == u32::MAX).then(|| Self {
                instance_path: format!(r"ROOT\{service}\0000"),
                hardware_ids: [format!("H {service}")],
                compatible_ids: [format!("C1 {service}"), format!("C2 {service}")],
            })
        }
    }
}
pub mod nt_pnp_manager { pub mod device_text {
    pub struct Text { pub name: &'static str, pub value_type: u32, pub data: Vec<u8> }
    pub fn reactos_unknown_device_description() -> Result<Text, ()> {
        Ok(Text { name: "DeviceDesc", value_type: 1, data: b"unknown".to_vec() })
    }
} }
pub mod acpi_platform {
    use super::NtStatus;
    pub fn encode_registry_sz(value: &str) -> Result<Vec<u8>, NtStatus> { Ok(value.into()) }
    pub fn encode_registry_multi_sz(values: &[&str]) -> Result<Vec<u8>, NtStatus> { Ok(values.join("|").into()) }
}

// Root's records.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DomainId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedDomainIdentity { pub domain_id: DomainId, pub cookie: u64 }
pub const DOMAIN: HostedDomainIdentity = HostedDomainIdentity { domain_id: DomainId(7), cookie: 1 };
#[derive(Clone, Copy)]
pub struct DriverInstance { pub exec_arg_va: u64, pub exec_shared_va: u64 }
pub struct Key { pub values: Vec<Value> }
#[derive(Clone)]
pub struct Value { pub name: String, pub value_type: u32, pub data: Vec<u8> }
pub struct Pnp;
impl Pnp {
    pub fn devnode_for_instance(&self, path: &str) -> Option<u64> {
        PDOS.with_borrow(|pdos| pdos.iter().position(|pdo| pdo.0.eq_ignore_ascii_case(path))).map(|i| i as u64)
    }
    pub fn pdo(&self, devnode: u64) -> Option<u64> { Some(0x100 + devnode) }
    pub fn start_reported_device(&mut self, pdo: u64) -> Result<(), ()> {
        PDOS.with_borrow_mut(|pdos| pdos[(pdo - 0x100) as usize].2 = true);
        Ok(())
    }
}
pub fn hosted_pnp_status(_: ()) -> NtStatus { unreachable!() }
pub fn hosted_pnp_manager_mut() -> Pnp { Pnp }
pub struct Io;
impl Io {
    pub fn hosted_domain_identity(&self, id: DomainId) -> Option<HostedDomainIdentity> {
        LIVE.get().filter(|domain| domain.domain_id == id)
    }
}
pub fn io_manager_mut() -> Io { Io }
pub struct HostedPdoDescription;
impl HostedPdoDescription { pub fn root_enumerated() -> Self { Self } }
pub unsafe fn publish_root_pdo(path: &str, hardware: &[String], compatible: &[String], _: HostedPdoDescription)
    -> Result<u64, NtStatus> {
    PDOS.with_borrow_mut(|pdos| {
        let index = pdos.iter().position(|pdo| pdo.0 == path).unwrap_or_else(|| {
            pdos.push((path.into(), [hardware, compatible].concat(), false));
            pdos.len() - 1
        });
        Ok(0x100 + index as u64)
    })
}
pub unsafe fn config_manager_query_system_hive_key(path: &str) -> Result<Key, i32> {
    assert_eq!(path, r"\Registry\Machine\System\CurrentControlSet\Enum\ROOT\btrfs\0000");
    let values = VALUES.with_borrow(Vec::clone);
    if values.is_empty() { Err(NtStatus::OBJECT_NAME_NOT_FOUND.raw()) } else { Ok(Key { values }) }
}
pub mod provider_registry_caller {
    pub unsafe fn resolve(_: &crate::spawn_hosts::PumpChannel)
        -> Result<crate::nt_process::native_handle::NativeHandleCaller, u32> {
        Ok(crate::nt_process::native_handle::NativeHandleCaller)
    }
}
pub mod driver_registry_handles {
    pub struct RegistryPublicationDispatch;
    impl RegistryPublicationDispatch {
        pub unsafe fn capture(_: &crate::spawn_hosts::PumpChannel) -> Result<Self, u32> { Ok(Self) }
    }
}
pub mod registry_mutation_work {
    use crate::nt_config_client::SystemHiveMutation;
    pub enum ProviderRegistryResult { Ready((i32, u64, u64)), Deferred }
    /// The batch commits at once.
    pub unsafe fn submit_provider_reported_device(_: &crate::spawn_hosts::PumpChannel,
        mut admission: crate::module::DeferredReportedDevice) -> ProviderRegistryResult {
        assert_eq!(admission.expected_generation, 9);
        assert!(crate::PDOS.with_borrow(Vec::is_empty), "no device before its key is durable");
        let mut batch = admission.mutations().into_iter();
        assert!(matches!(batch.next(), Some(SystemHiveMutation::CreateKey { .. })));
        crate::VALUES.with_borrow_mut(|values| for mutation in batch {
            let SystemHiveMutation::SetValue { name, value_type, data, .. } = mutation else { panic!() };
            values.push(crate::Value { name: name.into(), value_type, data: data.into() });
        });
        crate::WRITES.set(crate::WRITES.get() + 1);
        if let Some(live) = crate::AFTER_WRITE.take() { crate::LIVE.set(live); }
        ProviderRegistryResult::Ready((admission.publish().err().unwrap_or(0), 0, 0))
    }
}
pub mod spawn_hosts { pub struct PumpChannel { pub shared_va: u64 } }
use spawn_hosts::PumpChannel;
pub fn instance_domain_identity(_: DriverInstance) -> Option<HostedDomainIdentity> { LIVE.get() }
pub fn instance_for_pump_channel(channel: &PumpChannel, _: u64) -> Option<(usize, DriverInstance)> {
    Some((3, DriverInstance { exec_arg_va: hosted_lane_window::component_arg(), exec_shared_va: channel.shared_va }))
}
pub mod hosted_private_images {
    pub struct Name(&'static str);
    impl Name { pub fn as_str(&self) -> &str { self.0 } }
    pub struct PrivateImage { pub service: Name, pub driver_object: super::AtomicU64 }
    static IMAGES: [PrivateImage; 3] = [
        PrivateImage { service: Name(""), driver_object: super::AtomicU64::new(0) },
        PrivateImage { service: Name("guest"), driver_object: super::AtomicU64::new(0x2000) },
        PrivateImage { service: Name("btrfs"), driver_object: super::AtomicU64::new(0) },
    ];
    pub unsafe fn images(_: u64) -> impl Iterator<Item = &'static PrivateImage> { IMAGES.iter() }
}

thread_local! {
    pub static PAGE: u64 = Box::leak(vec![0u64; 512].into_boxed_slice()).as_ptr() as u64;
    pub static LIVE: Cell<Option<HostedDomainIdentity>> = const { Cell::new(Some(DOMAIN)) };
    pub static AFTER_WRITE: Cell<Option<Option<HostedDomainIdentity>>> = const { Cell::new(None) };
    pub static VALUES: RefCell<Vec<Value>> = const { RefCell::new(Vec::new()) };
    pub static WRITES: Cell<u32> = const { Cell::new(0) };
    /// (instance path, IDs, started)
    pub static PDOS: RefCell<Vec<(String, Vec<String>, bool)>> = const { RefCell::new(Vec::new()) };
}

// The driver.
pub struct DriverExportRegistry;
impl DriverExportRegistry { pub fn bind(&mut self, _: &str, _: u64) {} }
pub mod hosted_lane_window {
    pub fn component_arg() -> u64 { crate::PAGE.with(|page| *page) }
    pub unsafe fn executive_arg(_: u64, main: u64) -> u64 { main }
}
pub mod hosted_stack_device_copy {
    pub unsafe fn own_pointer(device: u64) -> u64 {
        let domain = crate::LIVE.get().unwrap();
        assert!(crate::module::is_reported_by(domain, crate::nt_io_manager::DeviceId(device)));
        0xf000_0000 + device
    }
}
static SHARED: u64 = 0x1000;
pub unsafe fn hosted_registry_broker_call(op: u64, a1: u64, a2: u64, a3: u64) -> (i32, u64, u64) {
    assert_eq!((op, a3), (HOSTED_REGISTRY_OP_REPORT_DEVICE, 0));
    let channel = PumpChannel { shared_va: std::ptr::addr_of!(SHARED) as u64 };
    match module::service(&channel, a1, a2, 0) {
        registry_mutation_work::ProviderRegistryResult::Ready(result) => result,
        _ => unreachable!(),
    }
}
"##;

const CASES: &str = r##"
use module::*;
use nt_io_manager::DeviceId;
const NO_BUS: u32 = u32::MAX;
const PATH: &str = r"ROOT\btrfs\0000";

/// The module keeps its rows in a static: one test at a time.
static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn report(driver_object: u64, bus: u32) -> (i32, u64) {
    let mut pdo = 0;
    let status = unsafe { report_detected_device(driver_object, bus, NO_BUS, NO_BUS, 0, 0, 0, &mut pdo) };
    (status, pdo)
}
fn value(name: &str) -> (u32, Vec<u8>) {
    VALUES.with_borrow(|values| {
        let found: Vec<_> = values.iter().filter(|value| value.name == name).collect();
        assert_eq!(found.len(), 1, "{name}");
        (found[0].value_type, found[0].data.clone())
    })
}

#[test]
fn the_key_comes_first_and_the_device_runs() {
    let _one = ONE.lock().unwrap_or_else(|error| error.into_inner());
    assert!(!unsafe { is_running(PATH) });
    assert_eq!(report(0x1000, NO_BUS), (0, 0xf000_0100));
    assert_eq!(value("Service"), (1, b"btrfs".to_vec()));
    assert_eq!(value("HardwareID"), (7, b"H btrfs".to_vec()));
    assert_eq!(value("CompatibleIDs"), (7, b"C1 btrfs|C2 btrfs".to_vec()));
    assert_eq!(value("Legacy"), (4, vec![0; 4]));
    assert_eq!(value("DeviceReported"), (4, vec![1, 0, 0, 0]));
    assert_eq!(value("DeviceDesc"), (1, b"unknown".to_vec()));
    let ids = ["H btrfs", "C1 btrfs", "C2 btrfs"].map(String::from).to_vec();
    assert_eq!(PDOS.take(), [(PATH.to_string(), ids, true)]);
}

#[test]
fn a_later_load_finds_its_device_and_writes_nothing() {
    let _one = ONE.lock().unwrap_or_else(|error| error.into_inner());
    assert_eq!(report(0x1000, NO_BUS).0, 0);
    // An INF gave it a name meanwhile.
    VALUES.with_borrow_mut(|values| for value in values.iter_mut().filter(|value| value.name == "DeviceDesc") {
        value.name = "devicedesc".into();
        value.data = b"Btrfs controller".to_vec();
    });
    let later = HostedDomainIdentity { cookie: 2, ..DOMAIN };
    LIVE.set(Some(later));
    assert_eq!(report(0x1000, NO_BUS), (0, 0xf000_0100));
    assert_eq!(WRITES.get(), 1);
    assert_eq!(value("devicedesc").1, b"Btrfs controller");
    assert!(is_reported_by(later, DeviceId(0x100)));
    assert!(!is_reported_by(DOMAIN, DeviceId(0x100)), "the driver of before is gone");
    assert!(unsafe { is_running(PATH) });
}

#[test]
fn a_changed_value_is_written_again() {
    let _one = ONE.lock().unwrap_or_else(|error| error.into_inner());
    VALUES.with_borrow_mut(|values| values.push(Value {
        name: "Service".into(), value_type: 1, data: b"other".to_vec() }));
    assert_eq!(report(0x1000, NO_BUS).0, 0);
    assert_eq!(VALUES.with_borrow(|values| values.last().map(|value| value.name.clone())), Some("DeviceDesc".into()));
    assert!(VALUES.with_borrow(|values| values.iter().any(|value| value.name == "Service" && value.data == b"btrfs")));
}

#[test]
fn a_driver_that_is_gone_gets_no_device() {
    let _one = ONE.lock().unwrap_or_else(|error| error.into_inner());
    AFTER_WRITE.set(Some(None));
    assert_eq!(report(0x1000, NO_BUS), (0xc000_009du32 as i32, 0));
    assert!(PDOS.take().is_empty());
}

#[test]
fn what_would_need_a_bus_is_refused() {
    let _one = ONE.lock().unwrap_or_else(|error| error.into_inner());
    let ask = |resources, requirements, mut pdo: u64| unsafe {
        report_detected_device(0x1000, NO_BUS, 0, 0, resources, requirements, 0, &mut pdo)
    };
    assert_eq!([ask(1, 0, 0), ask(0, 1, 0), ask(0, 0, 1)], [STATUS_NOT_SUPPORTED; 3]);
    assert_eq!(report(0x1000, 77).0, STATUS_INVALID_PARAMETER, "no such bus");
    assert_eq!(report(0x3000, NO_BUS).0, STATUS_INVALID_PARAMETER, "not a driver object of this driver");
    assert_eq!(unsafe {
        report_detected_device(0x1000, NO_BUS, 0, 0, 0, 0, 0, std::ptr::null_mut())
    }, STATUS_INVALID_PARAMETER);
    assert_eq!(WRITES.get(), 0);
    assert!(PDOS.take().is_empty());
}
"##;
