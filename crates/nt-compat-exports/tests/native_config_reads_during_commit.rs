//! #1322: CM answers a SYSTEM read at a COMMIT that root has entered but not published yet. A
//! query that refused such an answer made a disk fail to start while something else wrote to the
//! registry. Compiles the executive's own queries.

use std::process::Command;

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn function(marker: &str) -> &'static str {
    let start = MAIN.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let end = start + MAIN[start..].find("\n}\n").unwrap() + 3;
    &MAIN[start..end]
}

#[test]
fn a_write_in_flight_refuses_no_read() {
    let queries: String = [
        "fn config_manager_system_generation_view(",
        "fn config_manager_system_read_admitted(",
        "unsafe fn config_manager_query_driver_launch_plan(",
        "unsafe fn config_manager_query_upper_filter_launch_plan(",
        "unsafe fn config_manager_query_critical_device_binding(",
        "unsafe fn config_manager_query_win32_service_launch_plan(",
        "unsafe fn config_manager_query_pnp(",
        "unsafe fn config_manager_query_system_hive_key(",
    ].into_iter().map(function).collect();
    // Absent before #1322.
    let helper = MAIN.contains("unsafe fn config_manager_read_system<")
        .then(|| function("unsafe fn config_manager_read_system<")).unwrap_or_default();
    let directory = std::env::temp_dir().join(format!("nt-1322-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    let view = include_str!("../../nt-config-client/src/system_generation.rs")
        .split("#[cfg(test)]").next().unwrap().lines()
        .filter(|line| !line.starts_with("//!")).collect::<Vec<_>>().join("\n");
    std::fs::write(&input, format!(
        "{SUPPORT}\nmod nt_config_client {{\n{view}\n{TYPES}\n}}\n{helper}\n{queries}\n{CASES}",
    )).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stdout));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
use nt_config_client::ConfigClient;
static LIVE_CONFIG_MANAGER_SYSTEM_GENERATION: AtomicU64 = AtomicU64::new(41);
static LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION: AtomicU64 = AtomicU64::new(42);
static LIVE_CONFIG_MANAGER_SYSTEM_COMMIT_ENTERED_GENERATION: AtomicU64 = AtomicU64::new(43);
const CONFIG_STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;
const CONFIG_STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
struct CmChan<'a>(&'a ());
static mut CONFIG_CLIENT_PTR: *mut ConfigClient<CmChan<'static>> = core::ptr::null_mut();
"#;

const TYPES: &str = r#"
pub struct Snapshot { pub mount_generation: u64 }
pub type DriverLaunchPlanSnapshot = Snapshot;
pub type UpperFilterLaunchPlanSnapshot = Snapshot;
pub type CriticalDeviceBinding = Snapshot;
pub type Win32ServiceLaunchPlanSnapshot = Snapshot;
pub type PnpQuerySnapshot = Snapshot;
pub type HiveKeySnapshot = Snapshot;
pub struct ConfigClient<B> { pub generation: u64, pub backend: core::marker::PhantomData<B> }
impl<B> ConfigClient<B> {
    fn answer(&self) -> Result<Snapshot, i32> { Ok(Snapshot { mount_generation: self.generation }) }
    pub fn query_driver_launch_plan(&mut self, _: u16) -> Result<Snapshot, i32> { self.answer() }
    pub fn query_win32_service_launch_plan(&mut self, _: u16) -> Result<Snapshot, i32> { self.answer() }
    pub fn query_system_hive_key(&mut self, _: &str) -> Result<Snapshot, i32> { self.answer() }
    pub fn query_pnp(&mut self, _: u16, _: u32, _: &str, _: &[u8]) -> Result<Snapshot, i32> { self.answer() }
    pub fn query_critical_device_binding(&mut self, id: &str) -> Result<Snapshot, i32> {
        if id == "absent" { Err(0xC000_0034u32 as i32) } else { self.answer() }
    }
    pub fn query_upper_filter_launch_plan(&mut self, id: &str) -> Result<Option<Snapshot>, i32> {
        if id == "absent" { Ok(None) } else { self.answer().map(Some) }
    }
}
"#;

const CASES: &str = r#"
/// The generation each query returns when CM answers at `generation`.
fn read(generation: u64) -> [Result<u64, i32>; 6] {
    let mut client = ConfigClient { generation, backend: core::marker::PhantomData };
    unsafe {
        CONFIG_CLIENT_PTR = &mut client;
        let seen = |snapshot: nt_config_client::Snapshot| snapshot.mount_generation;
        [
            config_manager_query_driver_launch_plan(1).map(seen),
            config_manager_query_upper_filter_launch_plan("disk").map(|plan| seen(plan.unwrap())),
            config_manager_query_critical_device_binding("disk").map(|found| seen(found.unwrap())),
            config_manager_query_win32_service_launch_plan(1).map(seen),
            config_manager_query_pnp(1, 0, "disk", &[]).map(seen),
            config_manager_query_system_hive_key("key").map(seen),
        ]
    }
}

#[test]
fn published_and_entered_generations_are_read() {
    for generation in [41, 42, 43] { assert_eq!(read(generation), [Ok(generation); 6]); }
}

#[test]
fn another_mount_history_is_refused() {
    for generation in [40, 44] {
        assert_eq!(read(generation), [Err(CONFIG_STATUS_DEVICE_NOT_READY); 6]);
    }
}

#[test]
fn what_is_not_there_names_no_generation() {
    read(44);
    let mut client = ConfigClient { generation: 44, backend: core::marker::PhantomData };
    unsafe {
        CONFIG_CLIENT_PTR = &mut client;
        assert!(config_manager_query_upper_filter_launch_plan("absent").unwrap().is_none());
        assert!(config_manager_query_critical_device_binding("absent").unwrap().is_none());
    }
}
"#;
