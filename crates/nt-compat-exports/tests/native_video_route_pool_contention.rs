//! The hosted PnP start owner can publish or retire a win32k video File projection while
//! its component is suspended. Root must retain that start work and exact pool receipts when
//! the physical provider gate is held; Busy cannot turn into a fake status or a root spin.

use std::{process::{Command, Stdio}, time::{Duration, Instant}};

const POOL: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem/root_pool.rs");
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/video_projection_owners.rs");
const VIDEO: &str = include_str!("../../../components/ntos-executive/src/video_device.rs");
const START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");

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
    let validation = between(ROOT, "unsafe fn validate_packet_range(",
        "unsafe fn capture_packet_preflight(");
    let pool_effects = between(ROOT, "pub(crate) unsafe fn try_allocate_root_provider_pool_allocation(",
        "/// Root catalog admission precedes");
    let rows = between(OWNERS, "struct Row {", "/// Establish a durable owner");
    let prepare = between(OWNERS, "unsafe fn prepare_inner(",
        "pub(super) unsafe fn pointer_reference_count(");
    let retire_inner = between(OWNERS, "unsafe fn retire_inner(",
        "pub(super) unsafe fn pending_count(");
    let metadata_types = between(VIDEO, "#[derive(Clone, Copy)]\nstruct VideoRegistrationMetadata {",
        "impl VideoRegistrationMetadata {");
    let metadata_retire = between(VIDEO, "unsafe fn metadata_owner_index(",
        "unsafe fn video_state_snapshot(");
    let shared_pool = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    format!(
        "#[path = {:?}] mod shared_pool;\n#[path = {:?}] mod nt_hosted_runtime;\n{MOCKS}\n{POOL_HOST}\n{memory}\n{lock}\n{types}\n{validation}\n{pool_effects}\n{rows}\n{prepare}\n{retire_inner}\n{metadata_types}\n{metadata_retire}\n{CASE}",
        shared_pool, hosted_lock,
    )
}

fn run_case(case: &str) {
    let directory = std::env::temp_dir().join(format!(
        "nt-video-route-pool-contention-{}-{case}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native video owner fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let mut child = Command::new(&binary).arg(case).stdout(Stdio::piped())
        .stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&directory);
            panic!("video {case} spun root while a suspended component held the provider pool gate");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "video {case} lost its exact owner or fabricated a result:\n{}{}",
        String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
}

#[test]
fn publication_preserves_the_retained_start_owner_on_pool_busy() { run_case("publication"); }

#[test]
fn retirement_keeps_the_exact_allocation_until_pool_lock_available() { run_case("retirement"); }

#[test]
fn unpublished_metadata_retains_its_exact_receipt_across_pool_busy() { run_case("metadata"); }

#[test]
fn pnp_start_and_video_owners_do_not_use_the_blocking_root_callback() {
    let registration = between(START,
        "let published = crate::video_device::publish_hosted_video_device_route(",
        "VIDEO_ROUTE_STAGE.store(5");
    assert!(registration.contains("::try_allocate_root_provider_pool_allocation,"),
        "retained hosted PnP start must receive typed one-attempt Busy from video publication");
    let publication = between(VIDEO, "pub(crate) unsafe fn publish_hosted_video_device_route(",
        "pub(crate) unsafe fn resume_hosted_video_device_route(");
    let finish = between(VIDEO, "unsafe fn finish_hosted_video_device_route(",
        "unsafe fn ensure_video_objects(");
    assert!(publication.contains("ensure_video_objects")
        && finish.contains("video_projection_owners::prepare"),
        "the regression must cover the actual video route publication call graph");
    let retirement = between(OWNERS, "unsafe fn retire_inner(",
        "pub(super) unsafe fn pending_count(");
    assert!(retirement.contains("::try_retire_root_provider_pool_allocation("),
        "video retirement must use a one-attempt exact receipt and retry Busy later");
}

#[test]
fn failed_device_map_write_retains_rollback_until_exact_retirement() {
    let projection = between(VIDEO, "unsafe fn progress_video_projection(",
        "unsafe fn video_pool_publication_error(");
    let rollback = between(VIDEO, "unsafe fn progress_video_rollback(",
        "unsafe fn video_pool_publication_error(");
    assert!(projection.contains("PendingVideoStage::RollingBack"),
        "a DeviceMap failure needs its own retained cleanup phase after route commit");
    assert!(rollback.contains("teardown_video_io_route()")
        && rollback.contains("VideoPublicationProgress::Pending")
        && rollback.contains("VideoPublicationProgress::Uncertain"),
        "Busy and uncertain retirement must retain the exact PnP publication owner");
}

#[test]
fn unpublished_video_metadata_has_a_checked_exact_retirement_owner() {
    let allocation = between(VIDEO, "unsafe fn video_registration_metadata_from_paths(",
        "unsafe fn video_state_snapshot(");
    assert!(allocation.contains("VIDEO_METADATA_ALLOCATIONS")
        && VIDEO.contains("retire_unpublished_video_metadata("),
        "failed reserve or CREATE must not leave a pinned unpublished metadata allocation");
    let retry = between(OWNERS, "pub(super) unsafe fn prepare(",
        "unsafe fn prepare_inner(");
    assert!(retry.contains("owned.allocation") && retry.contains("allocation.address()"),
        "a projection retry must verify its physical allocation receipt");
}

const POOL_HOST: &str = include_str!("support/provider_pool_lock_host.rs");
const MOCKS: &str = r#"
use std::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use std::sync::atomic::{AtomicU64, Ordering};

static mut WIN32K_POOL_VADDR: u64 = 0;
const WIN32K_POOL_FRAMES: u64 = 4;
fn provider_pool_contains(address: u64) -> bool {
    unsafe { address >= WIN32K_POOL_VADDR && address < WIN32K_POOL_VADDR + WIN32K_POOL_FRAMES * 0x1000 }
}
const WDM_X64_FILE_OBJECT_SIZE: usize = 0x100;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NtStatus(i32);
impl NtStatus {
    const INSUFFICIENT_RESOURCES: Self = Self(0xc000_009au32 as i32);
    const DELETE_PENDING: Self = Self(0xc000_0056u32 as i32);
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VideoPoolError { BusyNoEffect, Indeterminate, Status(NtStatus) }
impl From<RootPoolError> for VideoPoolError {
    fn from(error: RootPoolError) -> Self {
        match error {
            RootPoolError::BusyNoEffect => Self::BusyNoEffect,
            RootPoolError::Indeterminate => Self::Indeterminate,
            RootPoolError::InvalidIdentity => Self::Status(NtStatus::DELETE_PENDING),
            RootPoolError::InsufficientResources => Self::Status(NtStatus::INSUFFICIENT_RESOURCES),
        }
    }
}
#[derive(Clone, Copy)] struct FileId(u64);
type HostedFileIdentity = u64;
mod nt_io_manager { #[derive(Clone, Copy)] pub struct DeviceId(pub u64); }
struct ConsumerFileProjection;
impl ConsumerFileProjection { fn handle_closed(&mut self, _: u64) -> Result<(), NtStatus> { Ok(()) } }
mod win32k_subsystem {
    pub(crate) use crate::{RootProviderPoolAllocation, try_allocate_root_provider_pool_allocation,
        try_retire_root_provider_pool_allocation};
}
mod driver_launch {
    use super::*;
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct HostedVideoPublicationIdentity { pub device_id: u64 }
    pub fn close_io_handle(_: u64) -> Result<(), NtStatus> { Ok(()) }
    pub mod win32k_device_consumer {
        use super::*;
        pub fn bind_file_projection(address: u64, _: FileId, _: nt_io_manager::DeviceId)
            -> Result<u64, i32> { Ok(address) }
        pub fn write_file_projection(_: u64, _: nt_io_manager::DeviceId)
            -> Result<(), i32> { Ok(()) }
        pub fn create_file_projection(_: u64, _: nt_io_manager::DeviceId)
            -> Result<ConsumerFileProjection, i32> { Ok(ConsumerFileProjection) }
        pub fn retire_file_owner(_: &mut ConsumerFileProjection) -> Result<(), i32> { Ok(()) }
        pub fn retire_file_projection(_: u64) -> Result<(), i32> { Ok(()) }
    }
}
"#;

const CASE: &str = r#"
fn main() {
    use shared_pool::PoolMemory;
    let words = vec![0u64; (WIN32K_POOL_FRAMES * 0x1000 / 8) as usize].into_boxed_slice();
    unsafe { WIN32K_POOL_VADDR = words.as_ptr() as u64; }
    let mut memory = ProviderPoolMemory;
    shared_pool::initialize(&mut memory).unwrap();
    unsafe { OWNERS.push(Some(Row {
        id: 5, handle: 0x77, file: 11, address: 0, allocation: None,
        identity: None, projection: None, handle_closed: false,
        retiring: false, in_flight: true, uncertain: false,
    })); }
    let lock = unsafe {
        &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64)
    };
    let holder = nt_hosted_runtime::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    let case = std::env::args().nth(1).unwrap();
    if case == "metadata" {
        let allocation = unsafe { try_allocate_root_provider_pool_allocation(48).unwrap() };
        unsafe { VIDEO_METADATA_ALLOCATIONS.push(VideoMetadataOwner {
            identity: driver_launch::HostedVideoPublicationIdentity { device_id: 12 },
            metadata: VideoRegistrationMetadata {
                object_number: 0, driver_object_path_ptr: allocation.address(),
                driver_object_path_len: 16, device_path_ptr: allocation.address() + 16,
                device_path_len: 16, service_registry_path_ptr: allocation.address() + 32,
                service_registry_path_len: 16,
            },
            allocation, published: false, uncertain: false,
        }); }
    }
    if case == "retirement" {
        unsafe {
            prepare_inner(0, 12, try_allocate_root_provider_pool_allocation)
                .expect("video owner acquires one exact File projection before retirement");
            let row = OWNERS[0].as_mut().unwrap();
            row.handle = 0;
            row.handle_closed = true;
            row.identity = None;
            row.projection = None;
            row.retiring = true;
        }
    }
    let before = shared_pool::census(&memory).unwrap();
    nt_hosted_runtime::try_acquire_hosted_pool_lock(lock, holder).unwrap();
    if case == "metadata" {
        let (identity, metadata, address) = unsafe {
            let owner = &VIDEO_METADATA_ALLOCATIONS[0];
            (owner.identity, owner.metadata, owner.allocation.address())
        };
        let outcome = unsafe { retire_unpublished_video_metadata(identity, metadata) };
        assert_eq!(outcome, Err(VideoPoolError::BusyNoEffect));
        assert_eq!(unsafe { VIDEO_METADATA_ALLOCATIONS[0].allocation.address() }, address);
    } else if case == "publication" {
        let outcome = unsafe { prepare_inner(0, 12, try_allocate_root_provider_pool_allocation) };
        assert_eq!(outcome, Err(VideoPoolError::BusyNoEffect),
            "a held gate must report no-effect Busy to the retained PnP start");
        let row = unsafe { OWNERS[0].as_ref().unwrap() };
        assert_eq!((row.handle, row.file, row.address), (0x77, 11, 0));
        assert!(row.allocation.is_none() && row.identity.is_none() && row.projection.is_none(),
            "Busy changed the retained video File owner");
    } else {
        assert!(!unsafe { retire_inner(0) }, "held gate cannot retire the File allocation");
        let row = unsafe { OWNERS[0].as_ref().unwrap() };
        assert!(row.allocation.is_some() && row.address != 0,
            "Busy discarded the exact owned allocation");
    }
    let after = shared_pool::census(&memory).unwrap();
    assert_eq!((after.allocations, after.live_bytes),
        (before.allocations, before.live_bytes), "Busy changed the actual provider pool");
    assert_eq!(lock.load(Ordering::Acquire), holder.word());
    nt_hosted_runtime::release_hosted_pool_lock(lock, holder).unwrap();
    if case == "metadata" {
        let (identity, metadata) = unsafe {
            let owner = &VIDEO_METADATA_ALLOCATIONS[0];
            (owner.identity, owner.metadata)
        };
        assert_eq!(unsafe { retire_unpublished_video_metadata(identity, metadata) }, Ok(()));
        assert!(unsafe { VIDEO_METADATA_ALLOCATIONS.is_empty() });
        let final_census = shared_pool::census(&memory).unwrap();
        assert_eq!(final_census.allocations, before.allocations);
        assert_eq!(final_census.frees, before.frees + 1);
        assert_eq!(final_census.live_bytes, 0);
    }
    if case == "retirement" {
        assert!(unsafe { retire_inner(0) }, "same receipt retires after the gate opens");
        assert!(unsafe { OWNERS[0].as_ref().unwrap().allocation.is_none() });
        let final_census = shared_pool::census(&memory).unwrap();
        assert_eq!(final_census.allocations, before.allocations);
        assert_eq!(final_census.frees, before.frees + 1);
        assert_eq!(final_census.live_bytes, 0);
    }
}
"#;
