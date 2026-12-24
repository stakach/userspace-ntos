//! Execute root packet pinning against the native shared pool with its physical lock held by a
//! suspended component. Component-side lock acquisition is deliberately outside this contract.

use nt_hosted_runtime::{try_acquire_hosted_pool_lock, HostedPoolLockHolder};
use std::{process::{Command, Stdio}, sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant}};

const NATIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem/root_pool.rs");

fn native_root_sources() -> String {
    let lock_start = NATIVE.find("struct ProviderPoolLockGuard(")
        .expect("native provider pool lock guard");
    let lock_end = NATIVE[lock_start..].find("unsafe fn provider_metadata_pool_lock()")
        .map(|offset| lock_start + offset)
        .expect("native metadata lock follows physical lock boundary");
    let memory_start = NATIVE.find("impl shared_pool::PoolMemory for ProviderPoolMemory {")
        .expect("native shared pool memory mapping");
    let memory_end = NATIVE[memory_start..].find("struct ProviderPoolLockGuard(")
        .map(|offset| memory_start + offset).unwrap();
    let root_start = ROOT.find("#[derive(Clone, Copy, Debug, Eq, PartialEq)]")
        .expect("root pool error and owner definitions");
    let capture_end = ROOT[root_start..]
        .find("pub(crate) unsafe fn try_capture_root_provider_pool_packet(")
        .map(|offset| root_start + offset).unwrap();
    let release_start = ROOT.find("pub(crate) unsafe fn try_release_root_provider_pool_packet_pin(")
        .expect("nonblocking exact pin release");
    let release_end = ROOT[release_start..]
        .find("pub(crate) unsafe fn try_allocate_root_provider_pool_allocation(")
        .map(|offset| release_start + offset).unwrap();
    format!("{}\n{}\nmod root_pool {{ use super::*;\n{}\n{}\n}}",
        &NATIVE[memory_start..memory_end],
        &NATIVE[lock_start..lock_end],
        &ROOT[root_start..capture_end], &ROOT[release_start..release_end])
}

#[test]
fn root_packet_pin_retains_exact_work_when_a_suspended_component_holds_the_pool() {
    let component_word = AtomicU64::new(0);
    let holder = HostedPoolLockHolder::Component { stack_pointer: 0x1234_5678 };
    try_acquire_hosted_pool_lock(&component_word, holder)
        .expect("component acquires exact physical lock");
    let exact_holder_word = component_word.load(Ordering::Acquire);
    assert_eq!(HostedPoolLockHolder::decode(exact_holder_word), Some(holder));

    let shared_pool_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let lock_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let fixture = format!(
        "#[path = {:?}] mod shared_pool;\n#[path = {:?}] mod nt_hosted_runtime;\n{MOCKS}\n{}\n{CASE}",
        shared_pool_path, lock_path, native_root_sources(),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-native-provider-pool-root-busy-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native root packet fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));

    let mut child = Command::new(&binary).arg(exact_holder_word.to_string())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("native root packet pin blocked on a suspended component holder");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "native root packet pin did not retain Busy:\n{}{}",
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
static ON_LANE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn on_provider_lane_stack() -> bool { ON_LANE.load(Ordering::Relaxed) }
/// The physical lanes. A suspended lane refuses a dispatch; a runnable one releases its lock.
mod win32k_glue {
    use super::*;
    pub static RUNNABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub unsafe fn hand_off_to_lane_stack(stack_pointer: u64) -> nt_hosted_runtime::HolderHandoff {
        if !RUNNABLE.load(Ordering::Relaxed) {
            return nt_hosted_runtime::HolderHandoff::NotRunnable;
        }
        let lock = &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64);
        nt_hosted_runtime::release_hosted_pool_lock(
            lock, nt_hosted_runtime::HostedPoolLockHolder::Component { stack_pointer }).unwrap();
        nt_hosted_runtime::HolderHandoff::Dispatched
    }
}
mod driver_launch { pub mod hosted_pool_lock {
    pub fn trace_root_busy(_: u64, _: crate::nt_hosted_runtime::RootPoolRefusal,
        _: &'static std::panic::Location<'static>) {}
} }
fn provider_pool_contains(pointer: u64) -> bool {
    let base = unsafe { WIN32K_POOL_VADDR };
    pointer >= base + shared_pool::DATA_OFFSET + shared_pool::HEADER_SIZE
        && pointer < base + WIN32K_POOL_FRAMES * 0x1000
}
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}

#[derive(Clone, Copy)]
struct ProviderPoolPacketLease {
    pointer: u64,
    length: usize,
    provider: nt_provider_wait::ProviderDomainIdentity,
    allocation: shared_pool::AllocationIdentity,
    capacity: u64,
}
#[derive(Clone, Copy)]
struct SharedPoolPin {
    provider: nt_provider_wait::ProviderDomainIdentity,
    allocation: shared_pool::AllocationIdentity,
    native: shared_pool::ExclusivePin,
}
impl ProviderPoolPacketLease {
    fn address(self) -> u64 { self.pointer }
}
fn current_win32k_provider_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
mod provider_bugcheck {
    pub fn report(_: u64, _: [u64; 4]) -> ! { panic!("unexpected corrupt pool") }
}

struct LockPoll;
impl LockPoll {
    fn new(_: &'static [u8]) -> Self { Self }
    fn yield_once(&mut self) -> ! {
        panic!("root yielded while the suspended component held the physical pool lock")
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
    let allocation = shared_pool::allocate(&mut memory, 32, false).unwrap();
    let pointer = unsafe { WIN32K_POOL_VADDR } + allocation.payload_offset;
    unsafe { std::ptr::write_bytes(pointer as *mut u8, 0x5a, 32); }
    let generation = allocation.identity.allocation_generation;
    let lock = unsafe {
        &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64)
    };
    let exact_component = std::env::args().nth(1).unwrap().parse::<u64>().unwrap();
    lock.compare_exchange(0, exact_component, Ordering::Acquire, Ordering::Relaxed).unwrap();
    let before = words.to_vec();

    // Root may not run the suspended component. Busy must leave the packet and pool intact.
    let busy = unsafe { root_pool::try_capture_and_pin_root_provider_pool_packet(pointer, 32, generation) };
    assert!(matches!(busy, Err(root_pool::RootPoolError::BusyNoEffect)),
        "root captured or pinned a packet while the component owned the pool");
    assert_eq!(lock.load(Ordering::Acquire), exact_component);
    assert_eq!(&*words, before.as_slice(), "Busy mutated physical packet ownership");

    // The exact holder releases; the same packet generation can then be captured and pinned.
    lock.compare_exchange(exact_component, 0, Ordering::Release, Ordering::Relaxed).unwrap();
    let (lease, bytes, pin) = unsafe {
        root_pool::try_capture_and_pin_root_provider_pool_packet(pointer, 32, generation)
    }.expect("released pool admits retained packet");
    assert_eq!(bytes, [0x5a; 32]);
    assert_eq!(lease.pointer, pointer);
    assert_eq!(lease.allocation, allocation.identity);
    assert_eq!(pin.provider, lease.provider);
    assert_eq!(pin.allocation, lease.allocation);
    assert!(shared_pool::pin_live(&memory, pin.native));
    lock.compare_exchange(0, exact_component, Ordering::Acquire, Ordering::Relaxed).unwrap();
    let pinned = words.to_vec();
    let release_busy = unsafe { root_pool::try_release_root_provider_pool_packet_pin(lease, pin) };
    assert!(matches!(release_busy, Err(root_pool::RootPoolError::BusyNoEffect)),
        "root released a packet pin while the component owned the pool");
    assert_eq!(&*words, pinned.as_slice(), "Busy changed the exact pin");
    lock.compare_exchange(exact_component, 0, Ordering::Release, Ordering::Relaxed).unwrap();
    unsafe { root_pool::try_release_root_provider_pool_packet_pin(lease, pin) }
        .expect("released pool admits exact pin retirement");
    assert!(!shared_pool::pin_live(&memory, pin.native));
    assert_eq!(shared_pool::allocation_identity(&memory, allocation.payload_offset),
        Ok(lease.allocation));

    // The explicit component path records its physical stack holder, while a root claim
    // records Root. Neither guard may clear a different holder's word on a failed release.
    let component_guard = unsafe { component_provider_pool_lock() }
        .expect("component acquires its own pool lock");
    assert_eq!(nt_hosted_runtime::HostedPoolLockHolder::decode(lock.load(Ordering::Acquire)),
        Some(nt_hosted_runtime::HostedPoolLockHolder::Component {
            stack_pointer: current_stack_pointer(),
        }));
    drop(component_guard);
    assert_eq!(lock.load(Ordering::Acquire), 0);
    let root_guard = unsafe { try_provider_pool_lock() }
        .expect("root claims an idle pool once");
    assert_eq!(lock.load(Ordering::Acquire),
        nt_hosted_runtime::HostedPoolLockHolder::Root.word());
    drop(root_guard);

    // #732: a runnable holder gets its own dispatch, so root admits the pool in one call.
    win32k_glue::RUNNABLE.store(true, Ordering::Relaxed);
    lock.store(exact_component, Ordering::Release);
    drop(unsafe { try_provider_pool_lock() }.expect("the runnable holder ran and released"));
    win32k_glue::RUNNABLE.store(false, Ordering::Relaxed);
    assert_eq!(lock.load(Ordering::Acquire), 0);

    // The untyped acquisition names its side too: root could not resolve an anonymous word.
    let named = unsafe { provider_pool_lock() }.unwrap();
    assert_eq!(lock.load(Ordering::Acquire),
        nt_hosted_runtime::HostedPoolLockHolder::Root.word());
    drop(named);
    ON_LANE.store(true, Ordering::Relaxed);
    let named = unsafe { provider_pool_lock() }.unwrap();
    assert_eq!(nt_hosted_runtime::HostedPoolLockHolder::decode(lock.load(Ordering::Acquire)),
        Some(nt_hosted_runtime::HostedPoolLockHolder::Component {
            stack_pointer: current_stack_pointer(),
        }));
    drop(named);
    ON_LANE.store(false, Ordering::Relaxed);

    let root_guard = unsafe { try_provider_pool_lock() }.unwrap();
    lock.store(exact_component, Ordering::Release);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(root_guard))).is_err(),
        "a foreign release must be reported");
    assert_eq!(lock.load(Ordering::Acquire), exact_component,
        "root guard cleared a different physical holder");
}
"#;
