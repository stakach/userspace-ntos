//! #1314: a class upper filter that is inside an earlier call, for example `partmgr` serving the
//! first disk, only delays the next devnode's filter AddDevice. The attachment plan, whose
//! refusal is final, is not reserved until the filter's lane and dispatch page are free.
//! Compiles the executive's own functions against recording stubs.
use std::process::Command;

const START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
const FILTER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_upper_filter_add_device.rs");
const PROVIDER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_pnp_provider.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

#[test]
fn a_busy_filter_keeps_the_batch_waiting_and_a_free_one_attaches() {
    let fixture = format!(
        "{SUPPORT}\n{}\n{}\n{}\nmod driver_launch {{ use super::*;\n{}\n{DRIVER}\nmod hosted_pnp_provider {{ use super::*;\n{}\n}}\n}}\n{CASES}",
        item(START, "enum UpperFilterLoad {"),
        item(START, "impl UpperFilterLoad {"),
        item(START, "unsafe fn finish_upper_filter_driver_resolution("),
        item(FILTER, "pub(crate) fn upper_filter_busy("),
        item(PROVIDER, "pub(super) unsafe fn lane_held("),
    );
    let dir = std::env::temp_dir().join(format!("ntos-1314-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stdout)
    );
}

const SUPPORT: &str = r#"
use std::cell::Cell;
thread_local! {
    static LANE_BUSY: Cell<Option<usize>> = Cell::new(None);
    static PAGE_HELD: Cell<Option<u64>> = Cell::new(None);
    static ATTACHES: Cell<u32> = Cell::new(0);
    // What the hive says when the filters are attached: its generation and its filter list.
    static HIVE: Cell<(u64, u32)> = Cell::new((47, 1));
}
mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct NtStatus(pub i32);
    impl NtStatus { pub const DEVICE_NOT_READY: Self = Self(1); pub fn raw(self) -> i32 { self.0 } }
}
mod nt_driver_start {
    #[derive(Debug, PartialEq)] pub enum AddDeviceReadiness { NotReady, Ready }
    impl AddDeviceReadiness {
        pub fn for_loaded_filters(busy: bool) -> Self { if busy { Self::NotReady } else { Self::Ready } }
    }
}
mod nt_config_client {
    #[derive(Clone)] pub struct UpperFilterLaunchPlanSnapshot { pub mount_generation: u64, pub filters: u32 }
    impl UpperFilterLaunchPlanSnapshot {
        pub fn selects_same_filters(&self, other: &Self) -> bool { self.filters == other.filters }
    }
}
type LoadedUpperFilters = (Option<nt_config_client::UpperFilterLaunchPlanSnapshot>, Vec<u64>);
struct UpperFilterDriverResolution { fenced_result: Option<()> }
enum UpperFilterDriverResolutionProgress {
    Done(Result<LoadedUpperFilters, nt_status::NtStatus>), Pending(UpperFilterDriverResolution),
}
struct PreparedHostedResourcePlan;
#[derive(Clone, Copy)] struct HostedPnpStartOptions;
struct HostedPnpStartReport;
struct AddDeviceRefusalSlot;
impl AddDeviceRefusalSlot { fn reserve() -> Result<Self, nt_status::NtStatus> { Ok(Self) } }
enum HostedPnpDevnodeProgress {
    UpperFilterLoadPending { device_id: u64, resource_plan: PreparedHostedResourcePlan, filters: UpperFilterLoad },
    Attached, Failed(nt_status::NtStatus),
}
fn print_str(_: &[u8]) {}
fn print_hex(_: u32) {}
fn plan() -> nt_config_client::UpperFilterLaunchPlanSnapshot {
    nt_config_client::UpperFilterLaunchPlanSnapshot { mount_generation: 47, filters: 1 }
}
fn config_manager_query_upper_filter_launch_plan(_: &str)
    -> Result<Option<nt_config_client::UpperFilterLaunchPlanSnapshot>, i32> {
    let (mount_generation, filters) = HIVE.get();
    Ok(Some(nt_config_client::UpperFilterLaunchPlanSnapshot { mount_generation, filters }))
}
fn finish_filter_failure(_: u64, _: PreparedHostedResourcePlan, _: &str, _: &str,
    _: HostedPnpStartOptions, status: nt_status::NtStatus, _: &mut HostedPnpStartReport)
    -> HostedPnpDevnodeProgress { HostedPnpDevnodeProgress::Failed(status) }
fn finish_upper_filter_progress(_: (), _: u64, _: PreparedHostedResourcePlan,
    _: AddDeviceRefusalSlot, _: &str, _: &str, _: HostedPnpStartOptions,
    _: &mut HostedPnpStartReport) -> HostedPnpDevnodeProgress { HostedPnpDevnodeProgress::Attached }
"#;

const DRIVER: &str = r#"
#[derive(Clone, Copy)] pub struct Instance { pub exec_shared_va: u64 }
pub struct Route { pub provider_instance: usize }
// Driver 5 is instance 1. Driver 6 is instance 2 and its class provider is instance 3.
fn instance_by_driver_id(id: u64) -> Option<(usize, Instance)> {
    let index = match id { 5 => 1, 6 => 2, _ => return None };
    Some((index, instance(index).unwrap()))
}
fn instance(index: usize) -> Option<Instance> { Some(Instance { exec_shared_va: index as u64 * 0x1000 }) }
unsafe fn hosted_provider_dispatch_route_for_instance(index: usize) -> Option<Route> {
    (index == 2).then_some(Route { provider_instance: 3 })
}
unsafe fn driver_primary_busy(index: usize) -> bool { LANE_BUSY.get() == Some(index) }
unsafe fn retained_hosted_irp_bank_owner(va: u64) -> Option<()> { (PAGE_HELD.get() == Some(va)).then_some(()) }
pub unsafe fn attach_hosted_class_upper_filters_progress(_: &str, _: u64, _: u64, _: &[u64]) {
    ATTACHES.set(ATTACHES.get() + 1);
}
"#;

const CASES: &str = r#"
fn finish(drivers: &[u64]) -> HostedPnpDevnodeProgress {
    unsafe { finish_upper_filter_driver_resolution(
        UpperFilterDriverResolutionProgress::Done(Ok((Some(plan()), drivers.to_vec()))),
        9, PreparedHostedResourcePlan, "Disk", "SCSI\\Disk\\1", HostedPnpStartOptions,
        &mut HostedPnpStartReport) }
}
fn waits(drivers: &[u64]) {
    let before = ATTACHES.get();
    let HostedPnpDevnodeProgress::UpperFilterLoadPending { device_id: 9, filters, .. } =
        finish(drivers) else { panic!("a busy filter must keep the batch waiting") };
    assert_eq!(ATTACHES.get(), before, "no plan is reserved while a filter is busy");
    assert_eq!(filters.readiness(), nt_driver_start::AddDeviceReadiness::NotReady);
    assert!(!filters.fenced());
    LANE_BUSY.set(None);
    PAGE_HELD.set(None);
    assert_eq!(filters.readiness(), nt_driver_start::AddDeviceReadiness::Ready);
}
#[test] fn busy_lane_waits() { LANE_BUSY.set(Some(1)); waits(&[5]); }
#[test] fn held_page_waits() { PAGE_HELD.set(Some(0x1000)); waits(&[5]); }
#[test] fn a_later_filter_and_its_class_provider_count() { LANE_BUSY.set(Some(3)); waits(&[5, 6]); }
#[test] fn free_filters_attach_once() {
    LANE_BUSY.set(Some(7));
    assert!(matches!(finish(&[5, 6]), HostedPnpDevnodeProgress::Attached));
    assert_eq!(ATTACHES.get(), 1);
}
// #1322: the plan waited for its filter, and something else wrote to the registry meanwhile.
#[test] fn an_unrelated_registry_write_changes_no_plan() {
    HIVE.set((49, 1));
    assert!(matches!(finish(&[5]), HostedPnpDevnodeProgress::Attached));
}
#[test] fn another_filter_list_is_a_change() {
    HIVE.set((49, 2));
    assert!(matches!(finish(&[5]), HostedPnpDevnodeProgress::Failed(_)));
}
#[test] fn a_missing_driver_is_not_busy() {
    assert!(matches!(finish(&[99]), HostedPnpDevnodeProgress::Attached));
}
#[test] fn a_load_still_running_offers_nothing() {
    let load = UpperFilterLoad::Loading(UpperFilterDriverResolution { fenced_result: Some(()) });
    assert!(load.fenced());
    assert_eq!(load.readiness(), nt_driver_start::AddDeviceReadiness::NotReady);
}
"#;
