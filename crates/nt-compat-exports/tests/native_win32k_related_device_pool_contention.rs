//! A newly attached top Device may need its first win32k projection while a component owns
//! the shared provider-pool gate. The root FileObject service must retain its physical Reply
//! and return to the scheduler; it cannot spin inside the synchronous RELATED_DEVICE call.

use std::{process::{Command, Stdio}, time::{Duration, Instant}};

const POOL: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem/root_pool.rs");
const DEVICE: &str = include_str!("../../../components/ntos-executive/src/win32k_device_consumer.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/provider_file_objects.rs");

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
    let related = between(DEVICE, "pub(crate) unsafe fn try_related_file_device_address(",
        "/// Exact receipt retirement remains available");
    let shared_pool = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    format!(
        "#[path = {:?}] mod shared_pool;\n#[path = {:?}] mod nt_hosted_runtime;\n{MOCKS}\n{POOL_HOST}\n{memory}\n{lock}\n{types}\n{try_allocate}\n{related}\n{CASE}",
        shared_pool, hosted_lock,
    )
}

#[test]
fn related_device_root_call_yields_before_a_component_held_pool_gate() {
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-related-device-pool-contention-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "live RELATED_DEVICE fixture compile:\n{}",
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
            panic!("RELATED_DEVICE spun root while the physical Reply's component held the pool gate");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "RELATED_DEVICE changed the pool or returned a false pointer:\n{}{}",
        String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
}

#[test]
fn related_device_is_not_dispatched_through_the_synchronous_reply_arm() {
    let synchronous = between(SERVICE,
        "unsafe fn service_win32k_retained_file_object_request(",
        "pub(crate) unsafe fn service_win32k_file_object_request(");
    assert!(!synchronous.contains("W32_FILE_OBJECT_RELATED_DEVICE if"),
        "RELATED_DEVICE must park its exact Reply before a first top-Device pool allocation");
    let entry = &SERVICE[SERVICE.find("pub(crate) unsafe fn service_win32k_file_object_request(")
        .expect("live FileObject ingress")..];
    let early = between(entry, "if matches!(\n        op,", "    ) {");
    assert!(!early.contains("W32_FILE_OBJECT_RELATED_DEVICE"),
        "RELATED_DEVICE cannot return Some from the synchronous FileObject path");
}

#[test]
fn both_pointer_routes_keep_exact_reply_and_file_owner_through_busy_and_ack() {
    let submit = between(SERVICE, "unsafe fn submit_related_device(", "impl RelatedDeviceWork {");
    for owner in ["reference_video_file_pointer", "reference_pointer"] {
        assert!(submit.contains(owner), "{owner} must pin the exact existing FileObject");
    }
    assert!(submit.find("reference_pointer").unwrap() < submit.find("park_retained_service").unwrap(),
        "ordinary File pointer ownership must precede Reply parking");
    assert!(submit.find("reference_video_file_pointer").unwrap() < submit.find("park_retained_service").unwrap(),
        "video File pointer ownership must precede Reply parking");
    assert!(!submit.contains("try_ensure_projection"), "admission cannot enter the pool before parking");
    let work = between(SERVICE, "impl RelatedDeviceWork {", "/// Complete typed handle admission");
    for contract in ["physical_source", "parked_service_wait_identity",
        "try_video_related_device_object", "try_related_device_address",
        "ProjectionError::BusyNoEffect", "ProjectionError::Indeterminate",
        "retained_service_cancelled", "reconcile_retained_service_reply",
        "retire_stopped_acknowledged_retained_service", "wake_file_object_related_device_service",
        "release_video_file_projection", "dereference_pointer"] {
        assert!(work.contains(contract), "retained RELATED_DEVICE Work missing {contract}");
    }
}

const POOL_HOST: &str = include_str!("support/provider_pool_lock_host.rs");
const MOCKS: &str = r#"
use std::ptr::{read_volatile, write_volatile};
use std::sync::atomic::{AtomicU64, Ordering};

static mut WIN32K_POOL_VADDR: u64 = 0;
const WIN32K_POOL_FRAMES: u64 = 4;
struct ProviderPoolMemory;
fn current_stack_pointer() -> u64 { 0x1234_5678 }
fn yield_now() { std::thread::yield_now(); }
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> { Some(7) }
fn current_win32k_provider_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> { Some(7) }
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

const STATUS_DEVICE_NOT_READY: i32 = 0xc000_00a3u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xc000_0022u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xc000_0010u32 as i32;
struct NtStatus(i32);
impl NtStatus { fn raw(self) -> i32 { self.0 } }
mod nt_io_manager {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DeviceId(pub u64);
    impl DeviceId { pub fn raw(self) -> u64 { self.0 } }
    pub type HostedDomainIdentity = u64;
    pub mod consumer_file_projection {
        use super::super::{Io, NtStatus};
        #[derive(Clone, Copy)] pub struct FileIdentity;
        impl FileIdentity { pub fn domain(self) -> u64 { 3 } pub fn file_id(self) -> u64 { 11 } }
        pub struct ConsumerFileProjection;
        impl ConsumerFileProjection {
            pub fn identity(&self) -> FileIdentity { FileIdentity }
            pub fn related_top_device_address(&self, _: &Io, registration: u64)
                -> Result<u64, NtStatus> { Ok(registration) }
        }
    }
}
struct Projection { device: nt_io_manager::DeviceId, address: u64, bound: bool, registration: Option<u64> }
struct Consumer { domain: u64, projections: Vec<Projection> }
static mut CONSUMER: Consumer = Consumer { domain: 3, projections: Vec::new() };
unsafe fn live_consumer() -> Result<&'static mut Consumer, i32> {
    Ok(&mut *std::ptr::addr_of_mut!(CONSUMER))
}
struct Io;
impl Io {
    fn related_device_for_file(&self, file: u64) -> Result<nt_io_manager::DeviceId, NtStatus> {
        assert_eq!(file, 11);
        Ok(nt_io_manager::DeviceId(12))
    }
}
static mut IO: Io = Io;
unsafe fn io_manager_mut() -> &'static mut Io { &mut *std::ptr::addr_of_mut!(IO) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProjectionError { BusyNoEffect, Indeterminate, Status(i32) }
mod win32k_subsystem {
    pub(crate) use crate::try_allocate_root_provider_pool_allocation;
    pub(crate) use crate::RootPoolError;
}
unsafe fn try_ensure_projection(device: nt_io_manager::DeviceId) -> Result<u64, ProjectionError> {
    assert_eq!(device, nt_io_manager::DeviceId(12));
    let allocation = win32k_subsystem::try_allocate_root_provider_pool_allocation(0x100)
        .map_err(|error| match error {
            RootPoolError::BusyNoEffect => ProjectionError::BusyNoEffect,
            RootPoolError::Indeterminate => ProjectionError::Indeterminate,
            RootPoolError::InvalidIdentity | RootPoolError::InsufficientResources =>
                ProjectionError::Status(STATUS_DEVICE_NOT_READY),
        })?;
    let address = allocation.address();
    CONSUMER.projections.push(Projection {
        device, address, bound: true, registration: Some(address),
    });
    Ok(address)
}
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
    let file = nt_io_manager::consumer_file_projection::ConsumerFileProjection;

    // This is the verbatim root RELATED_DEVICE step and its real pool allocation.
    let first = unsafe { try_related_file_device_address(&file) };
    assert_eq!(first, Err(ProjectionError::BusyNoEffect));
    assert!(unsafe { CONSUMER.projections.is_empty() }, "Busy published a Device projection");
    let after = shared_pool::census(&memory).unwrap();
    assert_eq!((after.allocations, after.live_bytes),
        (before.allocations, before.live_bytes), "Busy changed the actual shared pool");
    assert_eq!(lock.load(Ordering::Acquire), holder.word());
    nt_hosted_runtime::release_hosted_pool_lock(lock, holder).unwrap();
    let pointer = unsafe { try_related_file_device_address(&file) }
        .expect("the retained File owner resolves the same top Device after the gate opens");
    assert_ne!(pointer, 0);
    assert_eq!(unsafe { CONSUMER.projections.len() }, 1);
    let final_census = shared_pool::census(&memory).unwrap();
    assert_eq!(final_census.allocations, before.allocations + 1,
        "one top Device must own exactly one new projection");
}
"#;
