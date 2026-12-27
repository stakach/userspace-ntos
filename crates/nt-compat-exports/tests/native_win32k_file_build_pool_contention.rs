//! Execute the live win32k File-object builder against the real root pool gate.
//!
//! A component can be suspended while it holds this physical lock. Root must
//! return to its retained Reply owner instead of spinning inside a File build.

use std::{process::{Command, Stdio}, time::{Duration, Instant}};

const POOL: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem/root_pool.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/win32k_file_owners.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native start boundary");
    let last = source[first..].find(end).expect("native end boundary") + first;
    &source[first..last]
}

fn fixture_source() -> String {
    let memory = between(POOL, "impl shared_pool::PoolMemory for ProviderPoolMemory {",
        "struct ProviderPoolLockGuard(");
    let lock = between(POOL, "struct ProviderPoolLockGuard(",
        "unsafe fn provider_metadata_pool_lock()");
    let types = between(ROOT,
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) enum RootPoolError",
        "unsafe fn validate_packet_range(");
    let try_allocate = between(ROOT, "pub(crate) unsafe fn try_allocate_root_provider_pool_allocation(",
        "/// Only `Ok` consumes the caller's owned receipt");
    let allocate_file_body = format!("{}\n}}", between(FILE,
        "unsafe fn try_allocate_file_body(id: u64)", "\n}\n"));
    let shared_pool = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    format!(
        "#[path = {:?}] mod shared_pool;\n#[path = {:?}] mod nt_hosted_runtime;\n{MOCKS}\n{POOL_HOST}\n{memory}\n{lock}\n{types}\n{try_allocate}\n{allocate_file_body}\n{CASE}",
        shared_pool, hosted_lock,
    )
}

#[test]
fn building_file_does_not_wait_on_a_suspended_component_pool_holder() {
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-file-build-pool-contention-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "live native File builder fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));

    let mut child = Command::new(&binary).stdout(Stdio::piped())
        .stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&directory);
            panic!("live win32k File allocation spun while a suspended component held the physical pool lock");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "live File build lost Busy or duplicated its pool effect:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const POOL_HOST: &str = include_str!("support/provider_pool_lock_host.rs");
const MOCKS: &str = r#"
use std::ptr::{read_volatile, write_volatile};
use std::sync::atomic::{AtomicU64, Ordering};

static mut WIN32K_POOL_VADDR: u64 = 0;
const WIN32K_POOL_FRAMES: u64 = 4;
const WDM_X64_FILE_OBJECT_SIZE: usize = 0x100;
struct ProviderPoolMemory;
fn current_stack_pointer() -> u64 { 0x1234_5678 }
fn yield_now() { std::thread::yield_now(); }
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
fn current_win32k_provider_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
mod provider_bugcheck {
    pub fn report(_: u64, _: [u64; 4]) -> ! { panic!("pool effect became indeterminate") }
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
struct LockPoll;
impl LockPoll {
    fn new(_: &'static [u8]) -> Self { Self }
    fn yield_once(&mut self) { std::thread::yield_now(); }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { Building, Live }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BuildError { BusyNoEffect, Indeterminate, Status(i32) }
struct Row {
    file_id: u64,
    device_id: u64,
    address: u64,
    allocation: Option<RootProviderPoolAllocation>,
    identity: Option<u64>,
    projection: Option<u64>,
    phase: Phase,
    retained_file: u64,
}
static mut ROW: Row = Row {
    file_id: 11, device_id: 12, address: 0, allocation: None,
    identity: None, projection: None, phase: Phase::Building,
    retained_file: 11,
};
unsafe fn row(id: u64) -> Option<&'static mut Row> {
    (id == 5).then(|| &mut *std::ptr::addr_of_mut!(ROW))
}
mod win32k_subsystem {
    pub(crate) use crate::try_allocate_root_provider_pool_allocation;
    pub(crate) use crate::RootPoolError;
}
const STATUS_INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
"#;

const CASE: &str = r#"
fn main() {
    use shared_pool::PoolMemory;
    let words = vec![0u64; (WIN32K_POOL_FRAMES * 0x1000 / 8) as usize].into_boxed_slice();
    unsafe { WIN32K_POOL_VADDR = words.as_ptr() as u64; }
    let mut memory = ProviderPoolMemory;
    shared_pool::initialize(&mut memory).unwrap();
    let lock = unsafe {
        &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64)
    };
    let holder = nt_hosted_runtime::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    nt_hosted_runtime::try_acquire_hosted_pool_lock(lock, holder).unwrap();
    let before = shared_pool::census(&memory).unwrap();

    // This is the exact native allocation step used by the retained File builder.
    // It must yield Busy with the original owner and Building row intact.
    let first = unsafe { try_allocate_file_body(5) };
    assert_eq!(first, Err(BuildError::BusyNoEffect));
    assert_eq!(unsafe { ROW.retained_file }, 11, "Busy lost the admitted File owner");
    assert!(unsafe { ROW.allocation.is_none() && ROW.projection.is_none()
        && ROW.phase == Phase::Building }, "Busy partially published a File object");
    let after = shared_pool::census(&memory).unwrap();
    assert_eq!((after.allocations, after.live_bytes),
        (before.allocations, before.live_bytes), "Busy changed the actual shared pool");
    assert_eq!(lock.load(Ordering::Acquire), holder.word());

    nt_hosted_runtime::release_hosted_pool_lock(lock, holder).unwrap();
    unsafe { try_allocate_file_body(5) }.expect("same retained File owner allocates after the gate opens");
    assert_eq!(unsafe { ROW.retained_file }, 11);
    assert!(unsafe { ROW.allocation.is_some() && ROW.projection.is_none()
        && ROW.phase == Phase::Building });
    let final_census = shared_pool::census(&memory).unwrap();
    assert_eq!(final_census.allocations, before.allocations + 1,
        "one File projection must own exactly one new pool allocation");
}
"#;
