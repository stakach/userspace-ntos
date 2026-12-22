//! Exercise the production rollback tail and File timer against a retained failed
//! DriverEntry. The synthetic mapping observer rejects any read after release entry.
use std::process::Command;

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/hosted_file_retirements.rs");
const PRIMARY: &str = include_str!("../../../components/ntos-executive/src/hosted_primary_retirement.rs");

#[test]
fn failed_entry_respects_provisional_claim_and_alias_custody() {
    let clear = LAUNCH.split_once("fn clear_instance(i: usize)").unwrap().1;
    let tail = clear.split_once("executable thunk retirement blocked inst=").unwrap().1;
    let tail = &tail[tail.find("    let inst = instance(i);").unwrap()..];
    let tail = tail.split_once("/// Mark instance `i` ready").unwrap().0;
    let started = &PRIMARY[PRIMARY.find("pub(super) unsafe fn started(").unwrap()..];
    let started = started.split_once("\n}\n").unwrap().0;
    let fixture = format!("{SUPPORT}
mod hosted_primary_retirement {{ use super::*; {started}
}}
}}
mod file {{
{FILE}
}}
fn clear_tail(i: usize) -> Result<(), nt_status::NtStatus> {{
    let mut teardown_blocked = false;
{tail}
{CASES}");
    let dir = std::env::temp_dir().join(format!("nt-failed-entry-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    let result = if compiled.status.success() {
        Command::new(binary).arg("--test-threads=1").output().unwrap()
    } else {
        compiled
    };
    let _ = std::fs::remove_dir_all(dir);
    assert!(result.status.success(), "{}\n{}", String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
mod nt_status {
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(-1);
        pub const INVALID_PARAMETER: Self = Self(-2);
        pub fn raw(self) -> i32 { self.0 }
    }
}
use nt_status::NtStatus;
type ResultNt = Result<(), NtStatus>;
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
struct DriverId(u64);
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
struct Id(u64);
impl Id { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
struct HostedDomainIdentity { domain_id: Id, cookie: u64 }
#[derive(Clone, Copy)]
struct DriverInstance {
    driver_id: u64, driver_object: u64, provisional_driver_object: u64,
    domain: HostedDomainIdentity, ready: bool, used: bool,
    tcb: u64, pml4: u64, exec_shared_va: u64, fault_ep: u64, reply_cap: u64,
}
const DOMAIN: HostedDomainIdentity = HostedDomainIdentity { domain_id: Id(7), cookie: 42 };
const EMPTY_INSTANCE: DriverInstance = DriverInstance {
    driver_id: 0, driver_object: 0, provisional_driver_object: 0,
    domain: DOMAIN, ready: false, used: false, tcb: 0, pml4: 0, exec_shared_va: 0,
    fault_ep: 0, reply_cap: 0,
};
const FAILED: DriverInstance = DriverInstance {
    driver_id: 17, provisional_driver_object: 0x300, used: true,
    exec_shared_va: 0x4000, pml4: 12, tcb: 13, ..EMPTY_INSTANCE
};
struct Release { instance: usize, domain: HostedDomainIdentity, tcb: u64, pml4: u64 }
static mut RELEASES: Vec<Release> = Vec::new();
static mut INSTANCES: Vec<DriverInstance> = Vec::new();
unsafe fn driver_instances() -> Option<&'static Vec<DriverInstance>> {
    Some(&*std::ptr::addr_of!(INSTANCES))
}
unsafe fn driver_instances_mut() -> &'static mut Vec<DriverInstance> {
    &mut *std::ptr::addr_of_mut!(INSTANCES)
}
fn instance(i: usize) -> Option<DriverInstance> {
    unsafe { driver_instances()?.get(i).copied().filter(|r| r.used) }
}
fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> { Some(inst.domain) }
struct Io {
    binding: Option<(u64, DriverId)>, destroyed: bool, blocked: bool, fail_late: bool,
    effects: Vec<&'static str>,
}
static mut IO: Io = Io { binding: None, destroyed: false, blocked: false, fail_late: false, effects: Vec::new() };
fn io_manager_mut() -> &'static mut Io { unsafe { &mut *std::ptr::addr_of_mut!(IO) } }
impl Io {
    fn can_unregister_hosted_domain_after_unbind_driver(&self, domain: HostedDomainIdentity, address: u64, id: DriverId) -> ResultNt {
        assert_eq!(domain, DOMAIN);
        assert_ne!(address, 0);
        if self.blocked || self.binding.is_some_and(|b| b != (address, id)) { Err(NtStatus::DEVICE_BUSY) } else { Ok(()) }
    }
    fn hosted_driver_by_identity(&self, d: HostedDomainIdentity, a: u64) -> Option<DriverId> {
        assert_eq!(d, DOMAIN);
        self.binding.filter(|b| b.0 == a).map(|b| b.1)
    }
    fn unbind_hosted_driver_identity(&mut self, d: HostedDomainIdentity, a: u64, id: DriverId) -> bool {
        assert_eq!(d, DOMAIN);
        assert_eq!(self.binding, Some((a, id)));
        self.effects.push("unbind");
        self.binding = None;
        true
    }
    fn driver(&self, id: DriverId) -> Option<()> { assert_eq!(id, DriverId(17)); (!self.destroyed).then_some(()) }
    fn destroy_driver(&mut self, _: DriverId) -> ResultNt {
        self.effects.push("destroy"); self.destroyed = true; Ok(())
    }
    fn can_unregister_hosted_domain(&self, domain: HostedDomainIdentity) -> ResultNt {
        assert_eq!(domain, DOMAIN);
        if self.blocked || self.binding.is_some() { Err(NtStatus::DEVICE_BUSY) } else { Ok(()) }
    }
    fn unregister_hosted_domain(&mut self, domain: HostedDomainIdentity) -> ResultNt {
        self.can_unregister_hosted_domain(domain)?;
        if self.fail_late { return Err(NtStatus::DEVICE_BUSY); }
        self.effects.push("unregister"); Ok(())
    }
}
unsafe fn release_driver_component_mechanism(index: usize, inst: DriverInstance) -> bool {
    io_manager_mut().effects.push("release");
    (*std::ptr::addr_of_mut!(RELEASES)).push(Release {
        instance: index, domain: inst.domain, tcb: inst.tcb, pml4: inst.pml4,
    });
    true
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn print_hex(_: u32) {}
fn print_hex64(_: u64) {}
fn clear_instance_exec_mappings(_: usize) { unreachable!() }
mod hosted_device_allocations {
    use super::*;
    pub fn instance_ready_to_drain_dma_tombstones(_: DriverInstance) -> bool { true }
    pub fn instance_quiesced(_: DriverInstance) -> bool { true }
    pub fn drain_dma_adapter_tombstones(_: DriverInstance) -> ResultNt { Ok(()) }
    pub fn drain_dma_private_tombstones(_: DriverInstance) -> ResultNt { Ok(()) }
    pub fn drain_interrupt_projection_tombstones(_: DriverInstance) -> ResultNt { Ok(()) }
    pub fn drain_file_storage_acknowledgements(_: DriverInstance) -> ResultNt { Ok(()) }
}
mod hosted_source_irp_ledger { pub fn drain_caller_terminal_acks(_: usize) -> super::ResultNt { Ok(()) } }
mod hosted_driver_process_notify { pub fn retire_instance_images(_: usize) -> Result<(), u32> { Ok(()) } }
mod hosted_contiguous_ram_broker { pub fn retire_instance(_: usize, _: super::DriverInstance) -> bool { true } }
mod hosted_video_caller_aperture {
    pub fn blocks_domain_retirement(_: super::spawn_hosts::shared_ingress::owner::runtime::PhysicalDomain) -> bool { false }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub enum PhysicalDomain { Hosted(crate::HostedDomainIdentity) }
}}}}
mod hosted_exception_images { pub fn retire(_: usize, _: super::HostedDomainIdentity) {} }
const SH_FILE_RETIREMENTS: u64 = 0x398;
const FSD_DISPATCH_DRAIN_FILE_RETIREMENTS: u64 = 1;
static READS: AtomicU64 = AtomicU64::new(0);
static HEADER: AtomicU64 = AtomicU64::new(0);
unsafe fn read_volatile(address: *const u64) -> u64 {
    assert_eq!(address as u64, FAILED.exec_shared_va + SH_FILE_RETIREMENTS);
    READS.fetch_add(1, Ordering::Relaxed);
    HEADER.load(Ordering::Relaxed)
}
mod component_scheduler { pub mod service_continuation {
    pub struct RootRow;
    impl RootRow { pub fn current() -> Option<Self> { Some(Self) } }
}}
struct PendingProjectionControl;
impl PendingProjectionControl { fn resume(self) -> ProjectionControl { unreachable!() } }
enum ProjectionControl { Done(Result<u64,NtStatus>), Pending(PendingProjectionControl) }
fn hosted_component_dispatch_active() -> bool { false }
fn monotonic_time_100ns() -> u64 { 100 }
fn initial_system_driver_caller() {}
fn dispatch_device_projection_control_at_root(_: &component_scheduler::service_continuation::RootRow,
    _: usize, _: u64, _: u64, _: u64, _: u64, _: ()) -> ProjectionControl { panic!("unexpected dispatch") }
"#;
const CASES: &str = r#"
fn reset(inst: DriverInstance, binding: Option<(u64, DriverId)>) {
    unsafe {
        RELEASES = Vec::new();
        INSTANCES = vec![inst];
        IO = Io { binding, destroyed: false, blocked: false, fail_late: false, effects: Vec::new() };
    }
    HEADER.store(0, Ordering::Relaxed);
    READS.store(0, Ordering::Relaxed);
}
#[test]
fn failed_entry_unbinds_the_exact_prepublication_driver_before_releasing() {
    for published in [0, FAILED.provisional_driver_object] {
        reset(DriverInstance { driver_object: published, ..FAILED }, Some((0x300, DriverId(17))));
        assert_eq!(clear_tail(0), Ok(()));
        assert_eq!(io_manager_mut().effects, ["unbind", "destroy", "release", "unregister"]);
        assert!(instance(0).is_none());
    }
}
#[test]
fn replacement_or_conflicting_claim_is_never_torn_down() {
    for (published, address, driver) in [(0, 0x300, 18), (0, 0x400, 17), (0x400, 0x400, 17)] {
        reset(DriverInstance { driver_object: published, ..FAILED }, Some((address, DriverId(driver))));
        assert_eq!(clear_tail(0), Err(NtStatus::DEVICE_BUSY));
        assert!(io_manager_mut().effects.is_empty());
        assert_eq!(io_manager_mut().binding, Some((address, DriverId(driver))));
    }
}
#[test]
fn no_claim_does_not_authorize_removal_of_a_binding() {
    let inst = DriverInstance { provisional_driver_object: 0, ..FAILED };
    reset(inst, Some((0x300, DriverId(17))));
    assert_eq!(clear_tail(0), Err(NtStatus::DEVICE_BUSY));
    assert!(io_manager_mut().effects.is_empty());
    reset(inst, None);
    assert_eq!(clear_tail(0), Ok(()));
    assert_eq!(io_manager_mut().effects, ["destroy", "release", "unregister"]);
}
#[test]
fn physical_release_rechecks_that_the_domain_is_empty() {
    reset(FAILED, None);
    io_manager_mut().blocked = true;
    assert_eq!(finish_instance_physical_release(0, FAILED), Err(NtStatus::DEVICE_BUSY));
    assert!(io_manager_mut().effects.is_empty());
}
#[test]
fn retained_failed_slot_cannot_read_the_released_shared_alias() {
    reset(FAILED, None);
    io_manager_mut().fail_late = true;
    assert_eq!(clear_tail(0), Err(NtStatus::DEVICE_BUSY));
    assert_eq!(io_manager_mut().effects, ["destroy", "release"]);
    assert!(instance(0).is_some());
    assert_eq!(file::retry_deadline(7), None);
    assert_eq!(file::retry_wake_due(8), 0);
    assert_eq!(unsafe { file::drain() }, 0);
    assert_eq!(READS.load(Ordering::Relaxed), 0);
    assert_eq!(unsafe { file::preflight_unload(0, FAILED) }, Err(NtStatus::DEVICE_BUSY));
    assert_eq!(READS.load(Ordering::Relaxed), 0);
}
#[test]
fn exact_release_entry_fences_reads_even_if_the_mapping_effect_is_uncertain() {
    reset(FAILED, None);
    unsafe { release_driver_component_mechanism(0, FAILED); }
    HEADER.store(1, Ordering::Relaxed);
    assert_eq!(file::retry_deadline(2), None);
    assert_eq!(READS.load(Ordering::Relaxed), 0);
    // Reuse at the same virtual address in a fresh domain is still live. Not-ready
    // alone never implies an empty retirement queue or authorizes teardown.
    let fresh = DriverInstance { domain: HostedDomainIdentity { cookie: 43, ..DOMAIN }, ..FAILED };
    unsafe { driver_instances_mut()[0] = fresh; }
    assert!(file::retry_deadline(3).is_some());
    assert!(!file::instance_quiesced(0));
    assert!(READS.load(Ordering::Relaxed) >= 2);
}
#[test]
fn stale_unload_snapshot_cannot_read_a_replacement_slot() {
    reset(DriverInstance { pml4: 13, ..FAILED }, None);
    assert_eq!(unsafe { file::preflight_unload(0, FAILED) }, Err(NtStatus::DEVICE_BUSY));
    assert_eq!(READS.load(Ordering::Relaxed), 0);
}
"#;
