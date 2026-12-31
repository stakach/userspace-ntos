//! A service whose image another driver brought along starts in that driver's address space
//! (#1162). The executive's module runs here over drivers that are plain tables.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_joined_service.rs");

const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell};
use std::ptr::read_volatile;
use std::sync::atomic::{AtomicU64, Ordering};

pub mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(-1);
        pub const DEVICE_NOT_CONNECTED: Self = Self(-2);
        pub fn raw(self) -> i32 { self.0 }
    }
}
pub mod nt_process { pub mod native_handle { #[derive(Clone, Copy)] pub struct NativeHandleCaller; } }
pub mod nt_hosted_runtime {
    pub fn driver_registry_path(service: &str) -> &str { service }
}
#[derive(Clone, Debug, Default)] pub struct HostedAscii<const N: usize>(String);
impl<const N: usize> HostedAscii<N> {
    pub fn empty() -> Self { Self(String::new()) }
    pub fn set_str(&mut self, text: &str) -> bool { self.0 = text.into(); text.len() <= N }
    pub fn as_str(&self) -> &str { &self.0 }
}
pub type Name = HostedAscii<32>;
#[derive(Default)] pub struct Images(pub RefCell<Vec<&'static hosted_private_images::PrivateImage>>);
pub mod hosted_private_images {
    use super::*;
    #[derive(Default)] pub struct PrivateImage {
        pub path: Name, pub service: Name, pub object_name: Name, pub driver_object: AtomicU64,
    }
    pub fn module_path(path: &[u8]) -> Option<Name> {
        let mut name = Name::empty();
        name.set_str(&format!("\\SystemRoot\\{}", std::str::from_utf8(path).ok()?)).then_some(name)
    }
    pub unsafe fn images(shared: u64) -> impl Iterator<Item = &'static PrivateImage> + Clone {
        (*(shared as *const Images)).0.borrow().clone().into_iter()
    }
    pub unsafe fn make_guest(shared: u64, index: usize, service: Name, object_name: Name) -> bool {
        let mut images = (*(shared as *const Images)).0.borrow_mut();
        let path = images[index].path.clone();
        images[index] = Box::leak(Box::new(PrivateImage { path, service, object_name, driver_object: AtomicU64::new(0) }));
        true
    }
}
#[derive(Clone, Copy, Default)] pub struct DriverInstance {
    pub used: bool, pub faulted: bool, pub driver_object: u64, pub exec_shared_va: u64, pub seh_linkage: Option<u8>,
    pub pml4: u64, pub fault_ep: u64, pub exec_pool_va: u64, pub exec_stack_va: u64, pub exec_arg_va: u64,
    pub image_frames: u64, pub image_frame_base: u64, pub exception_snapshot_frame_base: u64,
    pub exception_snapshot_frames: u64, pub exception_snapshot_bytes: u64, pub pool_frame_base: u64,
    pub data_frame_base: u64, pub shared_frame_base: u64, pub arg_frame_base: u64, pub stack_frame_base: u64,
    pub stack_frame_count: u64, pub exec_thunk_va: u64, pub run_thunk_va: u64, pub thunk_len: u64, pub thunk_next: u64,
    pub hosted_domain_id: u64, pub hosted_domain_cookie: u64, pub tcb: u64, pub main_thread_id: u64, pub cnode: u64,
    pub raw_cnode: u64, pub sched_context: u64, pub map_cap_bank: u64, pub reply_cap: u64,
}
#[derive(Debug, PartialEq)] pub struct DriverComponent {
    pub drvobj: u64, pub add_device: u64, pub driver_unload: u64, pub verdict: u32, pub finished: bool,
    pub instance: usize, pub driver_id: u64, pub exec_shared_va: u64, pub seh_linkage: u8,
    pub pml4: u64, pub fault_ep: u64, pub exec_pool_va: u64, pub exec_stack_va: u64, pub exec_arg_va: u64,
    pub image_frames: u64, pub image_frame_base: u64, pub exception_snapshot_frame_base: u64,
    pub exception_snapshot_frames: u64, pub exception_snapshot_bytes: u64, pub pool_frame_base: u64,
    pub data_frame_base: u64, pub shared_frame_base: u64, pub arg_frame_base: u64, pub stack_frame_base: u64,
    pub stack_frame_count: u64, pub exec_thunk_va: u64, pub run_thunk_va: u64, pub thunk_len: u64, pub thunk_next: u64,
    pub hosted_domain_id: u64, pub hosted_domain_cookie: u64, pub tcb: u64, pub main_thread_id: u64, pub cnode: u64,
    pub raw_cnode: u64, pub sched_context: u64, pub map_cap_bank: u64, pub reply_cap: u64,
}
pub const V_ENTERED: u32 = 1;
pub const V_RETURNED: u32 = 2;
pub const V_SUCCESS: u32 = 4;
pub const FSD_DISPATCH_JOINED_ENTRY: u64 = 77;
pub const STATUS_INVALID_PARAMETER: i32 = -3;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = -4;
pub const SH_REQ_FILEID: u64 = 0;
thread_local! {
    pub static INSTANCES: RefCell<Vec<DriverInstance>> = const { RefCell::new(Vec::new()) };
    pub static BUSY: Cell<bool> = const { Cell::new(false) };
    pub static DEVNODES: Cell<usize> = const { Cell::new(0) };
    pub static DRIVERS: RefCell<Vec<(u64, String)>> = const { RefCell::new(Vec::new()) };
    pub static SENT: RefCell<Vec<(usize, u64, u64, u64)>> = const { RefCell::new(Vec::new()) };
    pub static ANSWER: Cell<Option<Result<u64, i32>>> = const { Cell::new(None) };
}
pub struct Binding { pub devnodes: Vec<()> }
pub fn config_manager_query_driver_service(_: &str) -> Result<Binding, i32> { Ok(Binding { devnodes: vec![(); DEVNODES.get()] }) }
pub fn driver_instances_mut() -> Vec<DriverInstance> { INSTANCES.with_borrow(|all| all.clone()) }
pub fn instance(index: usize) -> Option<DriverInstance> { INSTANCES.with_borrow(|all| all.get(index).copied()) }
pub fn driver_primary_busy(_: usize) -> bool { BUSY.get() }
pub fn device_projection_control_admissible(_: usize) -> bool { !BUSY.get() }
pub fn register_io_driver(name: &str, _: usize) -> Result<u64, nt_status::NtStatus> {
    DRIVERS.with_borrow_mut(|all| all.push((40, name.into())));
    Ok(40)
}
pub struct DriverId(pub u64);
pub struct Io;
impl Io { pub fn destroy_driver(&mut self, id: DriverId) -> Result<(), nt_status::NtStatus> {
    DRIVERS.with_borrow_mut(|all| all.retain(|driver| driver.0 != id.0)); Ok(())
} }
pub fn io_manager_mut() -> Io { Io }
pub fn print_str(_: &[u8]) {}
pub fn print_hex(_: u32) {}

pub struct Pump;
pub struct ProjectionFinish;
pub enum PendingProjectionPump { Root(Pump), Wall(Pump) }
pub struct PendingProjectionControl;
impl PendingProjectionControl {
    pub fn into_parts(self) -> (PendingProjectionPump, ProjectionFinish) { (PendingProjectionPump::Root(Pump), ProjectionFinish) }
}
pub enum ProjectionDispatch { Done(Result<u64, nt_status::NtStatus>), Kept(Pump, ProjectionFinish), Pending(PendingProjectionControl) }
pub enum LoadStage { Joined(module::JoinedEntry, ProjectionFinish) }
pub enum LoadProgress { Done(Result<DriverComponent, nt_status::NtStatus>), Kept(Pump, LoadStage), RootTurn(Pump, LoadStage) }
pub unsafe fn begin_device_projection_control(
    index: usize, driver: u64, selector: u64, image: u64, _: u64, _: nt_process::native_handle::NativeHandleCaller,
) -> ProjectionDispatch {
    SENT.with_borrow_mut(|sent| sent.push((index, driver, selector, image)));
    match ANSWER.get() {
        Some(answer) => ProjectionDispatch::Done(answer.map_err(nt_status::NtStatus)),
        None => ProjectionDispatch::Pending(PendingProjectionControl),
    }
}

/// The shared pages of the driver under test: the request's field, then its images.
pub static mut SHARED: [u64; 1] = [0];
pub struct Shared;
impl std::ops::Add<u64> for Shared { type Output = u64; fn add(self, at: u64) -> u64 { std::ptr::addr_of!(SHARED) as u64 + at } }
pub const FSD_SHARED_VADDR: Shared = Shared;
pub mod hosted_dependency_initialize { pub unsafe fn pool_unicode_string(_: &str) -> u64 { 0x55 } }
pub unsafe fn pool_free(address: u64) { assert_eq!(address, 0x55) }
pub mod hosted_framework_library {}
"#;

const CASES: &str = r#"
use module::*;

const NETIO: &[u8] = b"drivers\\netio.sys";
const CALLER: nt_process::native_handle::NativeHandleCaller = nt_process::native_handle::NativeHandleCaller;

fn driver(files: &[(&str, &str)]) -> DriverInstance {
    let images = files.iter().map(|(file, service)| {
        let mut image = hosted_private_images::PrivateImage::default();
        image.path.set_str(&format!("\\SystemRoot\\drivers\\{file}"));
        image.service.set_str(service);
        &*Box::leak(Box::new(image))
    });
    let shared = Box::leak(Box::new(Images(RefCell::new(images.collect()))));
    DriverInstance { used: true, driver_object: 0xd0, exec_shared_va: shared as *const Images as u64, seh_linkage: Some(9), ..Default::default() }
}

fn boot() {
    INSTANCES.set(vec![driver(&[("afd.sys", "Afd")]), driver(&[("ndis.dll", ""), ("NETIO.SYS", ""), ("tcpip.sys", "Tcpip")])]);
}

#[test]
fn the_service_starts_where_its_image_is() {
    unsafe {
        boot();
        ANSWER.set(Some(Ok(0xe0)));
        let host = host(NETIO, "Netio").unwrap();
        let LoadProgress::Done(Ok(loaded)) = begin(host, "Netio", "\\Driver\\Netio", CALLER) else { panic!() };
        assert_eq!((loaded.instance, loaded.driver_id, loaded.drvobj), (1, 40, 0xe0));
        assert_eq!(SENT.take(), [(1, 0xd0, 77, 1)]);
        assert_eq!(DRIVERS.take(), [(40, "\\Driver\\Netio".to_string())]);
        assert!(module::host(NETIO, "Netio").is_none(), "it runs once");
        let image = hosted_private_images::images(instance(1).unwrap().exec_shared_va).nth(1).unwrap();
        assert_eq!((image.service.as_str(), image.object_name.as_str()), ("Netio", "\\Driver\\Netio"));
    }
}

#[test]
fn other_drivers_get_an_address_space_of_their_own() {
    unsafe {
        boot();
        assert!(host(b"drivers\\e1000.sys", "e1000").is_none(), "nobody has the image");
        assert!(host(b"drivers\\tcpip.sys", "Tcpip").is_none(), "that is the driver itself");
        DEVNODES.set(1);
        assert!(host(NETIO, "Netio").is_none(), "a driver with devices");
        DEVNODES.set(0);
        INSTANCES.with_borrow_mut(|all| all[1].driver_object = 0);
        assert!(host(NETIO, "Netio").is_none(), "its DriverEntry has not returned");
    }
}

#[test]
fn a_failed_entry_leaves_no_driver_object() {
    unsafe {
        boot();
        ANSWER.set(Some(Err(-9)));
        let entry = begin(host(NETIO, "Netio").unwrap(), "Netio", "\\Driver\\Netio", CALLER);
        assert!(matches!(entry, LoadProgress::Done(Err(nt_status::NtStatus(-9)))));
        assert!(DRIVERS.take().is_empty());
        assert!(host(NETIO, "Netio").is_none(), "its data are used up");
    }
}

#[test]
fn a_busy_driver_is_not_entered() {
    unsafe {
        boot();
        BUSY.set(true);
        assert!(host_busy(NETIO, "Netio") && !host_busy(b"drivers\\e1000.sys", "e1000"));
        let entry = begin(host(NETIO, "Netio").unwrap(), "Netio", "\\Driver\\Netio", CALLER);
        assert!(matches!(entry, LoadProgress::Done(Err(nt_status::NtStatus::DEVICE_BUSY))));
        assert!(SENT.take().is_empty() && DRIVERS.take().is_empty());
        BUSY.set(false);
        assert!(host(NETIO, "Netio").is_some(), "it can start later");
    }
}

#[test]
fn an_entry_that_waits_is_finished_later() {
    unsafe {
        boot();
        let entry = begin(host(NETIO, "Netio").unwrap(), "Netio", "\\Driver\\Netio", CALLER);
        let LoadProgress::RootTurn(_, LoadStage::Joined(entry, _)) = entry else { panic!() };
        assert_eq!(entry.end(Ok(0xe0)).unwrap().drvobj, 0xe0);
        assert_eq!(DRIVERS.take().len(), 1);
    }
}
"#;

#[test]
fn a_service_joins_the_driver_that_has_its_image() {
    let root = MODULE.split("// --- in the driver").next().unwrap();
    let module = root.replace("pub(super)", "pub").replace("pub(crate)", "pub").replace("crate::", "super::");
    compiled_module::run("joined-service", &[], SUPPORT, &module, CASES);
}
