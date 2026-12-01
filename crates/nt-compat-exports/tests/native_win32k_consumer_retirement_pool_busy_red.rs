//! A quiescent win32k consumer keeps its exact allocation when a component holds
//! the shared pool lock. Earlier unregister and unbind effects must not replay.
//! This extracts the production retirement body and native pool lock/retirement
//! boundaries; the child-process limit catches an unbounded root wait.

use std::{process::{Command, Stdio}, time::{Duration, Instant}};

const CONSUMER: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_device_consumer.rs");
const POOL: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/root_pool.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native retirement start");
    let last = source[first..].find(end).expect("native retirement end") + first;
    &source[first..last]
}

fn fixture_source() -> String {
    let shared_pool = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let memory = between(POOL, "impl shared_pool::PoolMemory for ProviderPoolMemory {",
        "struct ProviderPoolLockGuard(");
    let lock = between(POOL, "struct ProviderPoolLockGuard(",
        "unsafe fn provider_metadata_pool_lock()");
    let pinned_retire = between(POOL,
        "pub(crate) unsafe fn retire_pinned_root_provider_pool_packet(",
        "mod root_pool;");
    let root_types = between(ROOT,
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) enum RootPoolError",
        "unsafe fn validate_packet_range(");
    let validation = between(ROOT, "unsafe fn validate_packet_range(",
        "unsafe fn capture_packet_preflight(");
    let try_retire = between(ROOT,
        "pub(crate) unsafe fn try_retire_root_provider_pool_allocation(",
        "pub(crate) unsafe fn allocate_root_provider_pool_allocation(");
    let legacy_retire = between(ROOT,
        "pub(crate) unsafe fn retire_root_provider_pool_allocation(",
        "/// Root catalog admission precedes");
    let retire = CONSUMER[CONSUMER.find(
        "pub(crate) unsafe fn retire_quiescent_projections()")
        .expect("retained consumer retirement")..].to_owned();
    format!(
        "#[path = {:?}] mod shared_pool;\n#[path = {:?}] mod nt_hosted_runtime;\n\
         {MOCKS}\n{memory}\n{lock}\n{pinned_retire}\n{root_types}\n{validation}\n\
         {try_retire}\n{legacy_retire}\nmod consumer {{ use super::*; {retire} }}\n{CASE}",
        shared_pool, hosted_lock,
    )
}

#[test]
fn retained_consumer_allocation_defers_busy_without_replaying_prior_effects() {
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-consumer-pool-busy-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native consumer fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));

    let mut child = Command::new(&binary).stdout(Stdio::piped())
        .stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&directory);
            panic!("root waited for the suspended component's pool lock");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "consumer retirement lost its exact owner:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::ptr::{read_volatile, write_volatile};
use std::sync::atomic::{AtomicU64, Ordering};

static mut WIN32K_POOL_VADDR: u64 = 0;
const WIN32K_POOL_FRAMES: u64 = 4;
struct ProviderPoolMemory;
fn current_stack_pointer() -> u64 { 0x1234_5678 }
fn yield_now() { panic!("component lock holder unexpectedly yielded") }
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);
struct LockPoll;
impl LockPoll {
    fn new(_: &'static [u8]) -> Self { Self }
    fn yield_once(&mut self) -> ! {
        ROOT_YIELDS.fetch_add(1, Ordering::Relaxed);
        panic!("root yielded while a suspended component held the pool");
    }
}
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
fn current_win32k_provider_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
fn provider_pool_contains(pointer: u64) -> bool {
    let base = unsafe { WIN32K_POOL_VADDR };
    pointer >= base + shared_pool::DATA_OFFSET + shared_pool::HEADER_SIZE
        && pointer < base + WIN32K_POOL_FRAMES * 0x1000
}
mod provider_bugcheck {
    pub fn report(_: u64, _: [u64; 4]) -> ! { panic!("uncertain pool effect") }
}
#[derive(Clone, Copy)]
struct ProviderPoolPacketLease {
    pointer: u64,
    length: usize,
    provider: nt_provider_wait::ProviderDomainIdentity,
    allocation: shared_pool::AllocationIdentity,
    capacity: u64,
}
impl ProviderPoolPacketLease { fn address(self) -> u64 { self.pointer } }
#[derive(Clone, Copy)]
struct SharedPoolPin {
    provider: nt_provider_wait::ProviderDomainIdentity,
    allocation: shared_pool::AllocationIdentity,
    native: shared_pool::ExclusivePin,
}

const STATUS_DEVICE_NOT_READY: i32 = 0xc000_00a3u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xc000_0022u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
mod nt_status {
    pub struct NtStatus;
    impl NtStatus {
        pub const UNSUCCESSFUL: Status = Status(0xc000_0001u32 as i32);
    }
    pub struct Status(i32);
    impl Status { pub fn raw(self) -> i32 { self.0 } }
}
type HostedDomainIdentity = u64;
#[derive(Clone, Copy)]
enum ProjectionAllocation {
    Live(RootProviderPoolAllocation),
    Quarantined { allocation: RootProviderPoolAllocation, status: i32 },
}
struct Projection {
    address: u64,
    device: u64,
    registration: Option<u64>,
    bound: bool,
    owned_allocation: Option<ProjectionAllocation>,
}
struct Consumer {
    domain: HostedDomainIdentity,
    retiring: bool,
    projections: Vec<Projection>,
}
static mut CONSUMER: Option<Consumer> = None;
unsafe fn consumer_mut() -> Result<&'static mut Consumer, i32> {
    (&mut *core::ptr::addr_of_mut!(CONSUMER)).as_mut().ok_or(STATUS_DEVICE_NOT_READY)
}
static UNREG_POINTER: AtomicU64 = AtomicU64::new(0);
static UNBIND: AtomicU64 = AtomicU64::new(0);
static UNREG_DOMAIN: AtomicU64 = AtomicU64::new(0);
struct IoManager;
struct IoError(i32);
impl IoError { fn raw(self) -> i32 { self.0 } }
impl IoManager {
    fn unregister_hosted_device_pointer(&mut self, _: u64) -> Result<(), IoError> {
        UNREG_POINTER.fetch_add(1, Ordering::Relaxed); Ok(())
    }
    fn unbind_hosted_device_identity(&mut self, _: u64, _: u64, _: u64) -> bool {
        UNBIND.fetch_add(1, Ordering::Relaxed); true
    }
    fn unregister_hosted_domain(&mut self, _: u64) -> Result<(), IoError> {
        UNREG_DOMAIN.fetch_add(1, Ordering::Relaxed); Ok(())
    }
}
static mut IO_MANAGER: IoManager = IoManager;
unsafe fn io_manager_mut() -> &'static mut IoManager { &mut *core::ptr::addr_of_mut!(IO_MANAGER) }
mod video_device { pub fn video_file_owners_quiesced() -> bool { true } }
mod win32k_file_owners { pub fn quiescent() -> bool { true } }
mod win32k_glue { pub fn win32k_physical_lanes_quiescent() -> bool { true } }
mod driver_launch {
    pub fn source_pnp_capture_outstanding() -> bool { false }
    pub fn source_ioctl_capture_outstanding() -> bool { false }
    pub fn source_fsd_capture_outstanding() -> bool { false }
}
mod win32k_device_properties {
    pub fn retire_quiescent_transfers(_: u64) -> Result<(), i32> { Ok(()) }
}
mod win32k_device_interfaces {
    pub fn retire_quiescent_transfers(_: u64) -> Result<(), i32> { Ok(()) }
}
mod win32k_subsystem {
    pub(crate) use crate::{RootPoolError, RootProviderPoolAllocation,
        retire_root_provider_pool_allocation, try_retire_root_provider_pool_allocation};
}
"#;

const CASE: &str = r#"
fn main() {
    use shared_pool::PoolMemory;
    let words = vec![0u64; (WIN32K_POOL_FRAMES * 0x1000 / 8) as usize].into_boxed_slice();
    unsafe { WIN32K_POOL_VADDR = words.as_ptr() as u64; }
    let mut memory = ProviderPoolMemory;
    shared_pool::initialize(&mut memory).unwrap();
    let allocated = shared_pool::allocate(&mut memory, 64, true).unwrap();
    let native = shared_pool::pin_exclusive(&mut memory, allocated.identity).unwrap();
    let owned = RootProviderPoolAllocation {
        packet: ProviderPoolPacketLease {
            pointer: unsafe { WIN32K_POOL_VADDR } + allocated.payload_offset,
            length: 64,
            provider: 7,
            allocation: allocated.identity,
            capacity: allocated.capacity,
        },
        pin: SharedPoolPin { provider: 7, allocation: allocated.identity, native },
    };
    unsafe { CONSUMER = Some(Consumer {
        domain: 11, retiring: false,
        projections: vec![Projection {
            address: owned.packet.pointer, device: 13, registration: Some(17),
            bound: true, owned_allocation: Some(ProjectionAllocation::Live(owned)),
        }],
    }); }
    let lock = unsafe { &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64) };
    let component = nt_hosted_runtime::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    nt_hosted_runtime::try_acquire_hosted_pool_lock(lock, component).unwrap();
    let before_pool = words.to_vec();
    assert_eq!(unsafe { consumer::retire_quiescent_projections() }, Err(STATUS_DEVICE_NOT_READY));
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0, "root yielded on Busy");
    assert_eq!(lock.load(Ordering::Acquire), component.word());
    assert_eq!(&*words, before_pool.as_slice(), "Busy changed pool bytes");
    let retained = unsafe { CONSUMER.as_ref().unwrap() };
    assert!(retained.retiring);
    assert_eq!(retained.projections.len(), 1);
    let row = &retained.projections[0];
    assert_eq!(row.registration, None, "prior unregister already completed");
    assert!(!row.bound, "prior unbind already completed");
    let exact = match row.owned_allocation.expect("Busy retained exact allocation and pin") {
        ProjectionAllocation::Live(allocation) => allocation,
        ProjectionAllocation::Quarantined { .. } => panic!("Busy was quarantined"),
    };
    assert_eq!(exact.packet.allocation, owned.packet.allocation);
    assert_eq!(exact.pin.native, owned.pin.native);
    assert_eq!(UNREG_POINTER.load(Ordering::Relaxed), 1);
    assert_eq!(UNBIND.load(Ordering::Relaxed), 1);
    assert_eq!(UNREG_DOMAIN.load(Ordering::Relaxed), 0);
    assert!(shared_pool::pin_live(&memory, owned.pin.native));

    nt_hosted_runtime::release_hosted_pool_lock(lock, component).unwrap();
    assert_eq!(unsafe { consumer::retire_quiescent_projections() }, Ok(()));
    assert!(unsafe { CONSUMER.is_none() });
    assert_eq!(UNREG_POINTER.load(Ordering::Relaxed), 1, "unregister replayed");
    assert_eq!(UNBIND.load(Ordering::Relaxed), 1, "unbind replayed");
    assert_eq!(UNREG_DOMAIN.load(Ordering::Relaxed), 1);
    assert!(!shared_pool::pin_live(&memory, owned.pin.native));
    assert_eq!(shared_pool::census(&memory).unwrap().frees, 1);

    let allocated = shared_pool::allocate(&mut memory, 64, true).unwrap();
    let native = shared_pool::pin_exclusive(&mut memory, allocated.identity).unwrap();
    let second = RootProviderPoolAllocation {
        packet: ProviderPoolPacketLease {
            pointer: unsafe { WIN32K_POOL_VADDR } + allocated.payload_offset,
            length: 64, provider: 7, allocation: allocated.identity,
            capacity: allocated.capacity,
        },
        pin: SharedPoolPin { provider: 7, allocation: allocated.identity, native },
    };
    unsafe { CONSUMER = Some(Consumer {
        domain: 21, retiring: false,
        projections: vec![Projection {
            address: second.packet.pointer, device: 23, registration: Some(29),
            bound: true, owned_allocation: Some(ProjectionAllocation::Live(second)),
        }],
    }); }
    let generation_word = allocated.payload_offset - shared_pool::HEADER_SIZE + 16;
    assert!(memory.write_u64(generation_word, 0));
    let indeterminate = nt_status::NtStatus::UNSUCCESSFUL.raw();
    assert_eq!(unsafe { consumer::retire_quiescent_projections() }, Err(indeterminate));
    let retained = unsafe { CONSUMER.as_ref().unwrap() };
    assert!(retained.retiring);
    assert_eq!(retained.projections.len(), 1);
    match retained.projections[0].owned_allocation.unwrap() {
        ProjectionAllocation::Quarantined { allocation, status } => {
            assert_eq!(status, indeterminate);
            assert_eq!(allocation.packet.allocation, second.packet.allocation);
            assert_eq!(allocation.pin.native, second.pin.native);
        }
        ProjectionAllocation::Live(_) => panic!("indeterminate Free remained replayable"),
    }
    assert_eq!(UNREG_POINTER.load(Ordering::Relaxed), 2);
    assert_eq!(UNBIND.load(Ordering::Relaxed), 2);
    assert_eq!(UNREG_DOMAIN.load(Ordering::Relaxed), 1);
    assert!(memory.write_u64(generation_word, allocated.identity.allocation_generation));
    assert!(shared_pool::pin_live(&memory, second.pin.native));
    assert_eq!(unsafe { consumer::retire_quiescent_projections() }, Err(indeterminate));
    assert!(shared_pool::pin_live(&memory, second.pin.native), "uncertain Free replayed");
    assert_eq!(shared_pool::census(&memory).unwrap().frees, 1);
    assert_eq!(UNREG_POINTER.load(Ordering::Relaxed), 2, "unregister replayed");
    assert_eq!(UNBIND.load(Ordering::Relaxed), 2, "unbind replayed");
    assert_eq!(UNREG_DOMAIN.load(Ordering::Relaxed), 1);
}
"#;
