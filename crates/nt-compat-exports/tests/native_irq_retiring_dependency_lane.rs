//! #477: a dependency entering rundown still owns its exact IRQ lanes while an
//! entered dispatcher holds its lease on a native stack, outside a root retry table.
//! Execute the actual reference, dependency-rundown and retirement paths. Physical
//! route retirement and lane release are observation sinks; no guest mappings are used.

use std::process::Command;
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => { depth -= 1; if depth == 0 { return &source[start..=open+offset]; } }
            _ => {}
        }
    }
    panic!("unterminated {marker}")
}

#[test]
fn irq_lane_retirement_respects_exact_entered_dependency_during_rundown() {
    let mut fixture = SUPPORT.to_owned();
    for marker in [
        "#[derive(Clone, Copy)]\nstruct HostedProviderDomainDependency {",
        "fn hosted_provider_domain_dependency_is_live(",
        "struct HostedProviderDependencyDispatchLease {",
        "impl Drop for HostedProviderDependencyDispatchLease {",
        "unsafe fn acquire_hosted_provider_dependency_dispatch_lease(",
        "unsafe fn begin_hosted_provider_dependency_retirement_for_instance(",
        "unsafe fn hosted_irq_lane_is_referenced(",
        "unsafe fn retire_hosted_irq_lane_if_unreferenced(",
    ] {
        fixture.push_str(block(DRIVER, marker)); fixture.push('\n');
    }
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("nt-irq-retiring-dependency-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "IRQ lane fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "IRQ lane fixture:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
type HostedDomainIdentity = u64;
type HostedIrqGrantIdentity = u64;
const SOURCE_DOMAIN: u64 = 11;
const TARGET_DOMAIN: u64 = 13;
const SOURCE_GENERATION: u64 = 17;
const TARGET_GENERATION: u64 = 19;
const COOKIE: u64 = 23;
const SOURCE_ROUTE: u64 = 29;
const TARGET_ROUTE: u64 = 31;
#[derive(Clone, Copy)]
struct LaneIdentity { domain_id: u64, domain_cookie: u64, lane_generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedIrqLaneState { Ready, ShuttingDown, Quarantined, Booting }
struct Frame { exec_mapped: bool }
struct HostedIrqLaneRuntime {
    projection_instance: usize, domain: HostedDomainIdentity, identity: LaneIdentity,
    ingress_entered: bool, ingress_retired: bool, route: Option<u64>, tcb_resumed: bool,
    cspace_fault: bool, reply_cap: u64, state: HostedIrqLaneState,
    exec_arena_va: u64, arena: Vec<Frame>,
}
fn lane(instance: usize, domain: u64, generation: u64, route: u64) -> HostedIrqLaneRuntime {
    HostedIrqLaneRuntime { projection_instance: instance, domain,
        identity: LaneIdentity { domain_id: domain, domain_cookie: domain + 10, lane_generation: generation },
        ingress_entered: true, ingress_retired: false, route: Some(route), tcb_resumed: true,
        cspace_fault: true, reply_cap: route + 100, state: HostedIrqLaneState::Ready,
        // The fixture enters no raw arena path: an ingress retire must produce ShuttingDown.
        exec_arena_va: 0, arena: Vec::new() }
}
const DEPENDENCY: HostedProviderDomainDependency = HostedProviderDomainDependency {
    present: true, retiring: false, in_flight: 0, dependent_instance: 1, provider_instance: 2,
    dependent_domain: SOURCE_DOMAIN, provider_domain: TARGET_DOMAIN,
    provider_publication_cookie: COOKIE, dependent_lane_generation: SOURCE_GENERATION,
    provider_lane_generation: TARGET_GENERATION, dependent_grant: 37, provider_grant: 41,
};
static mut HOSTED_PROVIDER_DOMAIN_DEPENDENCIES: Option<Vec<HostedProviderDomainDependency>> = None;
static mut LANES: Vec<HostedIrqLaneRuntime> = Vec::new();
unsafe fn hosted_provider_domain_dependencies() -> Option<&'static [HostedProviderDomainDependency]> {
    (&*core::ptr::addr_of!(HOSTED_PROVIDER_DOMAIN_DEPENDENCIES)).as_deref()
}
unsafe fn hosted_provider_domain_dependencies_mut() -> &'static mut Vec<HostedProviderDomainDependency> {
    (&mut *core::ptr::addr_of_mut!(HOSTED_PROVIDER_DOMAIN_DEPENDENCIES)).as_mut().unwrap()
}
unsafe fn hosted_irq_lanes() -> Option<&'static [HostedIrqLaneRuntime]> { Some(&*core::ptr::addr_of!(LANES)) }
unsafe fn hosted_irq_lanes_mut() -> &'static mut Vec<HostedIrqLaneRuntime> { &mut *core::ptr::addr_of_mut!(LANES) }
// Existing exact publication liveness is the isolated lookup; all retirement ordering,
// in-flight counters and lane reference policy are from production source.
fn hosted_provider_domain_dependency_is_current(row: HostedProviderDomainDependency) -> bool {
    row.present && unsafe { hosted_irq_lanes().unwrap() }.iter().any(|lane| {
        lane.projection_instance == row.dependent_instance && lane.domain == row.dependent_domain
            && lane.identity.lane_generation == row.dependent_lane_generation
    }) && unsafe { hosted_irq_lanes().unwrap() }.iter().any(|lane| {
        lane.projection_instance == row.provider_instance && lane.domain == row.provider_domain
            && lane.identity.lane_generation == row.provider_lane_generation
    })
}
mod hosted_file_owners {
    pub fn instance_quiesced(_: usize) -> bool { true }
    pub fn domain_quiesced(_: u64) -> bool { true }
}
// No active IRQ/DPC retry-table row: the lease alone owns this in-stack dispatch.
struct Binding { projection_instance: usize, projection_domain: u64 }
#[derive(PartialEq)] enum InterruptConnectionDisposition { Active }
struct Rundown;
impl Rundown { fn disposition(&self) -> InterruptConnectionDisposition { InterruptConnectionDisposition::Active } }
struct Connection { binding: Binding, lane_generation: u64, rundown: Rundown }
struct Held { connection: Connection }
struct Scan;
impl Scan { fn leases(&self) -> &[Held] { &[] } }
struct Broker;
impl Broker { fn references_lane(&self, _: LaneIdentity) -> bool { false } }
struct ActiveIrq { scan: Scan, broker: Broker }
static ACTIVE_DMA_GATE_IRQS: Vec<ActiveIrq> = Vec::new();
fn hosted_irq_connections() -> Option<&'static [Connection]> { None }
struct HostedDpcOwner;
impl HostedDpcOwner { fn new(_: u64, _: u64, _: u64) -> Option<Self> { Some(Self) } }
struct Dpcs;
impl Dpcs { fn has_owner(&self, _: HostedDpcOwner) -> bool { false } }
static HOSTED_DPCS: Option<Dpcs> = None;
mod hosted_irq_broker { use super::*; pub fn quarantine_blocks_lane_retirement(_: LaneIdentity) -> bool { false } }
mod hosted_irq_stack_lease { use super::*; pub fn blocks_lane_retirement(_: LaneIdentity) -> bool { false } }
mod hosted_class_callback_thunk { pub fn references_irq_lane(_: usize, _: u64) -> bool { false } }
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct NtStatus(i32);
    impl NtStatus { pub const DEVICE_BUSY: Self = Self(-1); }
}
mod nt_hosted_runtime {
    use super::*;
    pub struct Control;
    impl Control { pub fn root_request_shutdown(&self, _: LaneIdentity) -> Result<(), ()> { panic!("fixture never reads an arena pointer") } }
    pub struct HostedIrqArena { pub control: Control }
}
static ROUTE_RETIREMENTS: AtomicU64 = AtomicU64::new(0);
static LANE_RELEASES: AtomicU64 = AtomicU64::new(0);
static RETIRED_ROUTE: AtomicU64 = AtomicU64::new(0);
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::*;
    pub fn retire(route: u64) -> Result<(), ()> {
        assert!(route == SOURCE_ROUTE || route == TARGET_ROUTE);
        ROUTE_RETIREMENTS.fetch_add(1, Ordering::SeqCst);
        RETIRED_ROUTE.store(route, Ordering::SeqCst);
        Ok(())
    }
}}}}
fn release_hosted_irq_lane_mechanism(lane: &mut HostedIrqLaneRuntime) -> u64 {
    assert_eq!(lane.state, HostedIrqLaneState::ShuttingDown);
    assert!(lane.ingress_retired && !lane.tcb_resumed && !lane.cspace_fault);
    assert_eq!(lane.reply_cap, 0);
    assert_eq!(RETIRED_ROUTE.load(Ordering::SeqCst), lane.route.unwrap());
    LANE_RELEASES.fetch_add(1, Ordering::SeqCst);
    0
}
"#;

const CASES: &str = r#"
unsafe fn setup() {
    LANES = vec![lane(1, SOURCE_DOMAIN, SOURCE_GENERATION, SOURCE_ROUTE),
        lane(2, TARGET_DOMAIN, TARGET_GENERATION, TARGET_ROUTE)];
    HOSTED_PROVIDER_DOMAIN_DEPENDENCIES = Some(vec![DEPENDENCY]);
    ROUTE_RETIREMENTS.store(0, Ordering::SeqCst);
    LANE_RELEASES.store(0, Ordering::SeqCst);
    RETIRED_ROUTE.store(0, Ordering::SeqCst);
}
unsafe fn enter_rundown() -> HostedProviderDependencyDispatchLease {
    let lease = acquire_hosted_provider_dependency_dispatch_lease(2, 1, COOKIE).unwrap();
    assert_eq!(begin_hosted_provider_dependency_retirement_for_instance(1, SOURCE_DOMAIN), 1);
    let row = hosted_provider_domain_dependencies().unwrap()[0];
    assert!(row.retiring && row.in_flight == 1);
    assert!(!hosted_provider_domain_dependency_is_live(row));
    lease
}
#[test]
fn retiring_in_flight_dependency_keeps_both_exact_lanes_until_lease_drop() {
    unsafe {
        for (instance, domain, route) in [(1, SOURCE_DOMAIN, SOURCE_ROUTE), (2, TARGET_DOMAIN, TARGET_ROUTE)] {
            setup();
            let lease = enter_rundown();
            let referenced = hosted_irq_lane_is_referenced(&hosted_irq_lanes().unwrap()[instance - 1]);
            retire_hosted_irq_lane_if_unreferenced(instance, domain).unwrap();
            assert_eq!(ROUTE_RETIREMENTS.load(Ordering::SeqCst), 0, "runtime retirement must not precede the last exact dispatch lease");
            assert_eq!(LANE_RELEASES.load(Ordering::SeqCst), 0);
            assert!(referenced);
            assert_eq!(hosted_irq_lanes().unwrap().len(), 2);
            drop(lease);
            assert_eq!(hosted_provider_domain_dependencies().unwrap()[0].in_flight, 0);
            retire_hosted_irq_lane_if_unreferenced(instance, domain).unwrap();
            assert_eq!(ROUTE_RETIREMENTS.load(Ordering::SeqCst), 1);
            assert_eq!(RETIRED_ROUTE.load(Ordering::SeqCst), route);
            assert_eq!(LANE_RELEASES.load(Ordering::SeqCst), 1);
        }
    }
}
#[test]
fn stale_dependency_generation_cannot_hold_replacement_lane() {
    unsafe {
        for (instance, domain, route) in [(1, SOURCE_DOMAIN, SOURCE_ROUTE), (2, TARGET_DOMAIN, TARGET_ROUTE)] {
            setup();
            let lease = enter_rundown();
            hosted_irq_lanes_mut()[instance - 1].identity.lane_generation += 1;
            assert!(!hosted_irq_lane_is_referenced(&hosted_irq_lanes().unwrap()[instance - 1]));
            retire_hosted_irq_lane_if_unreferenced(instance, domain).unwrap();
            assert_eq!(ROUTE_RETIREMENTS.load(Ordering::SeqCst), 1);
            assert_eq!(RETIRED_ROUTE.load(Ordering::SeqCst), route);
            assert_eq!(LANE_RELEASES.load(Ordering::SeqCst), 1);
            drop(lease);
        }
    }
}
#[test]
fn ordinary_live_dependency_without_dispatch_remains_referenced() {
    unsafe {
        setup();
        assert!(hosted_provider_domain_dependency_is_live(hosted_provider_domain_dependencies().unwrap()[0]));
        for (instance, domain) in [(1, SOURCE_DOMAIN), (2, TARGET_DOMAIN)] {
            assert!(hosted_irq_lane_is_referenced(&hosted_irq_lanes().unwrap()[instance - 1]));
            retire_hosted_irq_lane_if_unreferenced(instance, domain).unwrap();
        }
        assert_eq!(ROUTE_RETIREMENTS.load(Ordering::SeqCst), 0);
        assert_eq!(LANE_RELEASES.load(Ordering::SeqCst), 0);
    }
}
"#;
