//! #1372: a filter driver that one device names is not read ahead. Its load began without the
//! image and failed. The start now waits until the image was read from the volume.
//! Runs the executive's own resolution of a device's filters.

mod compiled_module;

const START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");

#[test]
fn a_devices_filter_is_read_before_it_is_loaded() {
    let from = START.find("struct UpperFilterDriverResolution {").unwrap();
    let methods = from + START[from..].find("\nimpl UpperFilterDriverResolution {").unwrap();
    let to = methods + START[methods..].find("\n}\n").unwrap() + 2;
    let module = format!("use super::*;\npub {}", &START[from..to])
        .replace("\nenum ", "\npub enum ")
        .replace("\nunsafe fn", "\npub unsafe fn")
        .replace("    unsafe fn drive", "    pub unsafe fn drive");
    compiled_module::run("device-filter-image", &[], SUPPORT, &module, CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
thread_local! {
    // What the volume answers next, and what happened.
    pub static READ: Cell<Result<(), u32>> = Cell::new(Err(0xc000_022d));
    pub static LOG: RefCell<Vec<String>> = RefCell::new(Vec::new());
    pub static LOADED: Cell<bool> = Cell::new(false);
}
pub fn log(entry: &str) { LOG.with_borrow_mut(|log| log.push(entry.into())) }
pub fn print_str(_: &[u8]) {}
pub fn print_u64(_: u64) {}
pub fn print_hex(_: u32) {}
pub mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_NOT_READY: Self = Self(1);
        pub const INSUFFICIENT_RESOURCES: Self = Self(2);
        pub const INVALID_DEVICE_REQUEST: Self = Self(3);
        pub const INVALID_PARAMETER: Self = Self(4);
    }
}
pub mod nt_config_client {
    #[derive(Clone)] pub struct Binding {
        pub driver_object_path: String, pub image_path: String, pub service_name: String,
    }
    #[derive(Clone)] pub struct UpperFilterLaunchPlanSnapshot {
        pub mount_generation: u64, pub bindings: Vec<Binding>,
    }
    impl UpperFilterLaunchPlanSnapshot { pub fn selects_same_filters(&self, _: &Self) -> bool { true } }
}
pub type LoadedUpperFilters = (Option<nt_config_client::UpperFilterLaunchPlanSnapshot>, Vec<u64>);
pub unsafe fn config_manager_query_upper_filter_launch_plan(_: &str)
    -> Result<Option<nt_config_client::UpperFilterLaunchPlanSnapshot>, i32> {
    Ok(Some(nt_config_client::UpperFilterLaunchPlanSnapshot {
        mount_generation: 3,
        bindings: vec![nt_config_client::Binding {
            driver_object_path: "\\Driver\\filter".into(),
            image_path: "filter.sys".into(),
            service_name: "filter".into(),
        }],
    }))
}
pub fn registry_ascii_path(path: &str) -> Option<Vec<u8>> { Some(path.as_bytes().to_vec()) }
pub mod fs_loader { pub fn exec_fs() -> Option<()> { Some(()) } }
pub fn initial_system_driver_caller() {}
pub mod driver_launch {
    use super::*;
    pub enum DriverClass { Device }
    pub struct Loaded { pub driver_id: u64 }
    pub type Status = nt_status::NtStatus;
    pub enum DriverOperationProgress {
        Pending(PendingDriverOperation), LoadDone(Result<Loaded, Status>), UnloadDone(Result<(), Status>),
    }
    pub struct PendingDriverOperation;
    impl PendingDriverOperation {
        pub fn poll(self) -> DriverOperationProgress { DriverOperationProgress::Pending(self) }
        pub fn try_load(load: Result<Loaded, Status>) -> Result<Self, Result<Loaded, Status>> { Err(load) }
    }
    pub fn loaded_driver_pnp_start_context(_: &str) -> Option<(u64, ())> { LOADED.get().then_some((7, ())) }
    pub fn driver_id_by_name(_: &str) -> Option<u64> { LOADED.get().then_some(7) }
    pub fn driver_add_device(_: u64) -> u64 { 0x1000 }
    pub unsafe fn begin_load_driver(_: &(), path: &[u8], _: DriverClass, _: &str, _: &str, _: ())
        -> Result<Loaded, Status> {
        log(&format!("load {}", std::str::from_utf8(path).unwrap()));
        LOADED.set(true);
        Ok(Loaded { driver_id: 7 })
    }
    pub mod hosted_driver_image_fetch {
        use super::*;
        pub const STATUS_RETRY: u32 = 0xc000_022d;
        pub unsafe fn admit_driver(path: &[u8]) -> Result<(), u32> {
            log(&format!("read {}", std::str::from_utf8(path).unwrap()));
            READ.get()
        }
        pub unsafe fn discard(path: &[u8]) { log(&format!("done {}", std::str::from_utf8(path).unwrap())) }
    }
}
"##;

const CASES: &str = r##"
use module::{resolve_upper_filter_drivers, UpperFilterDriverResolutionProgress as Progress};
fn took() -> Vec<String> { LOG.with_borrow_mut(std::mem::take) }

#[test]
fn the_load_begins_when_the_image_was_read() {
    let Progress::Pending(waiting) = (unsafe { resolve_upper_filter_drivers("USB\\1") }) else {
        panic!("the image is not in memory yet");
    };
    assert_eq!(took(), ["read filter.sys"]);
    READ.set(Ok(()));
    let Progress::Done(Ok((_, drivers))) = (unsafe { waiting.drive("USB\\1") }) else {
        panic!("the filter starts");
    };
    assert_eq!(drivers, [7]);
    assert_eq!(took(), ["read filter.sys", "load filter.sys", "done filter.sys"]);
}

#[test]
fn an_image_that_cannot_be_read_fails_the_start() {
    READ.set(Err(0xc000_0034));
    let result = unsafe { resolve_upper_filter_drivers("USB\\1") };
    assert!(matches!(result, Progress::Done(Err(nt_status::NtStatus(status))) if status as u32 == 0xc000_0034));
    assert_eq!(took(), ["read filter.sys"]);
}
"##;
