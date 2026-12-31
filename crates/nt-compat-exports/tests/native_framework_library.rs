//! `ZwLoadDriver` of a framework library that is in its client's address space (#1382). The
//! driver's side of the executive module runs here against a client with one DLL and one library.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_framework_library.rs");

const SUPPORT: &str = r#"
use std::cell::RefCell;
use std::ptr::{read_unaligned, write_unaligned};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const FSD_SHARED_VADDR: u64 = 0;
const FSD_SERVICE_DEVICE_LABEL: u64 = 1;
const HOSTED_DEVICE_OP_LIBRARY_DRIVER_OBJECT: u64 = 46;
const HOSTED_REGISTRY_PATH_MAX: usize = 384;
const STATUS_SUCCESS: i32 = 0;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
const WDM_X64_DRIVER_UNLOAD_OFFSET: usize = 0x68;
const UNLOAD: u64 = 0x9999;

mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xC000_0034_u32 as i32);
        pub fn raw(&self) -> i32 { self.0 }
    }
}
mod nt_hosted_runtime {
    pub fn driver_service_of_registry_path(path: &str) -> Option<&str> {
        path.strip_prefix("Services\\")
    }
}
pub struct Text(pub &'static str);
impl Text { pub fn as_str(&self) -> &str { self.0 } }
/// A `name` is the address of a `Text`.
unsafe fn unicode_string_to_hosted_ascii<const N: usize>(name: u64, _: bool) -> Option<&'static Text> {
    (name as *const Text).as_ref()
}
mod hosted_private_images {
    use super::*;
    pub struct PrivateImage {
        pub base: u64, pub size: u32, pub entry: u64, pub service: Text, pub guest: AtomicBool,
        pub driver_object: AtomicU64,
    }
    thread_local!(pub static IMAGES: &'static [PrivateImage] = {
        let image = |entry, service, library| PrivateImage {
            base: 0x1000, size: 0x2000, entry, service: Text(service), guest: AtomicBool::new(library),
            driver_object: AtomicU64::new(0),
        };
        Box::leak(Box::new([
            image(1, "", false), image(2, "Wdf01000", true), image(3, "cdrom", false),
        ]))
    });
    pub unsafe fn images(_: u64) -> impl Iterator<Item = &'static PrivateImage> {
        IMAGES.with(|images| images.iter())
    }
}
mod hosted_driver_named_objects {
    use super::*;
    pub unsafe fn name_of_device(device: u64) -> Option<&'static Text> {
        (device != 0).then_some(&Text("\\Device\\KMDF0"))
    }
}
mod spawn_hosts {
    pub unsafe fn new_driver_object(_: &()) -> u64 {
        let driver = super::pool_alloc();
        super::write_unaligned((driver + 0x30) as *mut u64, super::pool_alloc());
        driver
    }
}
mod hosted_driver_object_image {
    pub unsafe fn describe(_: u64, _: &super::hosted_private_images::PrivateImage) -> bool { true }
    pub unsafe fn free(driver: u64) {
        super::pool_free(super::read_unaligned((driver + 0x30) as *const u64));
        super::pool_free(driver);
    }
}
mod provider_bugcheck {
    pub fn report(code: u64, parameters: [u64; 4]) -> ! { panic!("bugcheck {code:#x} {parameters:x?}") }
}
unsafe fn fsd_driver_object_spec() {}
unsafe fn pool_alloc() -> u64 {
    ALIVE.with(|alive| *alive.borrow_mut() += 1);
    Box::leak(Box::new([0u64; 64])).as_ptr() as u64
}
unsafe fn pool_free(address: u64) {
    assert_ne!(address, 0);
    ALIVE.with(|alive| *alive.borrow_mut() -= 1);
}
fn clear_component_driver_object_extensions(_: u64) {}
thread_local! {
    static ALIVE: RefCell<i32> = const { RefCell::new(0) };
    static CALLS: RefCell<Vec<(&'static str, u64)>> = const { RefCell::new(Vec::new()) };
    static ENTRY: RefCell<Box<dyn Fn(u64) -> i32>> = RefCell::new(Box::new(|_| 0));
    static CLAIM: RefCell<i32> = const { RefCell::new(0) };
}
fn note(what: &'static str, value: u64) { CALLS.with(|calls| calls.borrow_mut().push((what, value))) }
unsafe fn call_hosted_pe(target: u64, arguments: &[u64]) -> u64 {
    if target == UNLOAD {
        note("unload", arguments.len() as u64);
        write_unaligned((arguments[0] + 8) as *mut u64, 0);
        return 0;
    }
    note("entry", target);
    ENTRY.with(|entry| entry.borrow()(arguments[0])) as u32 as u64
}
unsafe fn call_on4_raw(_: u64, _: u64, _: u64, present: u64, _: u64) -> (u64, u64, u64, u64, u64) {
    note("announce", present);
    let status = if present == 1 { CLAIM.with(|claim| *claim.borrow()) } else { 0 };
    (4, status as u32 as u64, 0, 0, 0)
}
fn print_str(_: &[u8]) {}
fn print_hex(_: u32) {}
"#;

const CASES: &str = r#"
#[cfg(test)]
mod cases {
    use super::*;

    const ALREADY: i32 = 0xC000_010E_u32 as i32;
    static WDF: Text = Text("Services\\WDF01000");
    fn name(text: &'static Text) -> u64 { text as *const Text as u64 }
    fn calls() -> Vec<(&'static str, u64)> { CALLS.with(|calls| calls.take()) }
    fn alive() -> i32 { ALIVE.with(|alive| *alive.borrow()) }

    /// `DriverEntry` makes a device, opens it by its name and can be unloaded.
    fn entry(driver: u64) -> i32 {
        unsafe {
            assert_eq!(module::device_named(name(&Text("\\Device\\KMDF0"))), None);
            let device = pool_alloc();
            ALIVE.with(|alive| *alive.borrow_mut() -= 1);
            write_unaligned((driver + 8) as *mut u64, device);
            write_unaligned((driver + 0x68) as *mut u64, UNLOAD);
            assert_eq!(module::device_named(name(&Text("\\device\\kmdf0"))), Some(device));
            assert_eq!(module::device_named(name(&Text("\\Device\\KMDF1"))), None);
            assert_eq!(module::driver_of_device(device, 7), driver);
            assert_eq!(module::driver_of_device(device + 8, 7), 7);
        }
        0
    }

    #[test]
    fn a_library_runs_once_and_ends_with_its_unload() {
        unsafe {
            ENTRY.with(|slot| *slot.borrow_mut() = Box::new(entry));
            assert_eq!(module::load(name(&WDF)), Some(0));
            assert_eq!(calls(), [("announce", 1), ("entry", 2)]);
            assert_eq!(alive(), 2);
            assert_eq!(module::load(name(&WDF)), Some(ALREADY));
            assert_eq!((calls(), alive()), (vec![], 2));
            assert_eq!(module::unload(name(&WDF)), Some(0));
            assert_eq!(calls(), [("unload", 1), ("announce", 0)]);
            assert_eq!(alive(), 0);
            // Its data are used up.
            assert_eq!(module::load(name(&WDF)), Some(ALREADY));
            assert!(module::unload(name(&WDF)).is_some_and(|status| status < 0));
            assert_eq!((calls(), alive()), (vec![], 0));
        }
    }

    #[test]
    fn a_failed_entry_leaves_nothing() {
        unsafe {
            ENTRY.with(|slot| *slot.borrow_mut() = Box::new(|_| 0xC000_0001_u32 as i32));
            assert_eq!(module::load(name(&WDF)), Some(0xC000_0001_u32 as i32));
            assert_eq!(calls(), [("announce", 1), ("entry", 2), ("announce", 0)]);
            assert_eq!(alive(), 0);
        }
    }

    #[test]
    fn a_library_does_not_run_before_the_root_knows_it() {
        unsafe {
            CLAIM.with(|claim| *claim.borrow_mut() = 0xC000_0022_u32 as i32);
            assert_eq!(module::load(name(&WDF)), Some(0xC000_0022_u32 as i32));
            assert_eq!((calls(), alive()), (vec![("announce", 1)], 0));
            CLAIM.with(|claim| *claim.borrow_mut() = 0);
            assert_eq!(module::load(name(&WDF)), Some(0));
        }
    }

    #[test]
    fn other_drivers_are_left_to_the_root() {
        for service in [&Text("Services\\cdrom"), &Text("Services\\"), &Text("Services\\other")] {
            assert_eq!(unsafe { (module::load(name(service)), module::unload(name(service))) }, (None, None));
        }
    }

    #[test]
    fn a_library_without_an_unload_routine_stays() {
        unsafe {
            assert_eq!(module::load(name(&WDF)), Some(0));
            assert_eq!(module::unload(name(&WDF)), Some(STATUS_INVALID_DEVICE_REQUEST));
            assert_eq!(module::load(name(&WDF)), Some(ALREADY));
        }
    }
}
"#;

#[test]
fn a_library_is_loaded_in_its_clients_address_space() {
    let constants = MODULE.split("use hosted_private_images::PrivateImage;").nth(1).unwrap();
    let constants = constants.split("// --- in the root").next().unwrap();
    let constants: String = constants.lines().filter(|line| !line.contains("VERSIONS")).fold(
        String::new(),
        |all, line| all + line + "\n",
    );
    let driver = MODULE.split("// --- in the client ---").nth(1).unwrap();
    let module = format!("use super::*;\nuse hosted_private_images::PrivateImage;\n{constants}{driver}")
        .replace("pub(super)", "pub")
        .replace("crate::", "super::");
    compiled_module::run("framework-library", &[], SUPPORT, &module, CASES);
}

/// The framework's own device names the framework's driver object, and every framework device
/// has its `DeviceExtension` pointed at the framework's context.
#[test]
fn a_framework_device_is_a_device_of_its_client() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let check = launch
        .split("unsafe fn validate_and_sync_hosted_device_projection_with_type(").nth(1).unwrap()
        .split("\n}\n").next().unwrap();
    assert!(check.contains("device_driver_object_is("));
    assert!(!check.contains("(device_exec + 0x40)"));
}
