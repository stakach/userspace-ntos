//! Root image handles must acquire their native allocation and exclusive pin in one pool lock.
//! The provider-side GDI request path has a separate execution and contention contract.

use std::{process::{Command, Stdio}, time::{Duration, Instant}};
use syn::{visit::Visit, Item};

const POOL: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem/root_pool.rs");
const IMAGE: &str = include_str!("../../../components/ntos-executive/src/win32k_image_loader.rs");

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
    let types = between(ROOT, "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) enum RootPoolError",
        "unsafe fn validate_packet_range(");
    let allocate = between(ROOT, "pub(crate) unsafe fn try_allocate_root_provider_pool_allocation(",
        "/// Only `Ok` consumes the caller's owned receipt");
    let shared_pool = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    format!("#[path = {:?}] mod shared_pool;\n#[path = {:?}] mod nt_hosted_runtime;\n{MOCKS}\n{POOL_HOST}\n{memory}\n{lock}\n{types}\n{allocate}\n{CASE}",
        shared_pool, hosted_lock)
}

#[test]
fn native_root_allocation_retains_busy_then_publishes_only_an_exclusive_pin() {
    let directory = std::env::temp_dir().join(format!(
        "nt-root-image-atomic-allocation-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native atomic allocation fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));

    let mut child = Command::new(&binary).stdout(Stdio::piped())
        .stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("root allocation waited for a suspended component pool holder");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "native atomic allocation violated Busy or pin ownership:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(last) = path.path.segments.last() {
                self.0.push(last.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

#[test]
fn root_image_loader_uses_atomic_typed_allocation_instead_of_two_lock_gap() {
    let source = syn::parse_file(IMAGE).expect("native image loader parses");
    let load = source.items.iter().find_map(|item| match item {
        Item::Fn(function) if function.sig.ident == "load_one_driver_result_with_catalog" =>
            Some(function),
        _ => None,
    }).expect("root driver image loading operation");
    let mut calls = Calls::default();
    calls.visit_item_fn(load);
    assert!(calls.0.iter().any(|name| name == "try_allocate_root_provider_pool_allocation_with"),
        "root image handle must initialize under its typed, atomic allocate+pin lock before mapping");
    for legacy in ["allocate_root_provider_pool_packet", "pin_root_provider_pool_packet"] {
        assert!(!calls.0.iter().any(|name| name == legacy),
            "root image load must not expose an unpinned allocation across {legacy}");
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
fn yield_now() { panic!("component lock holder was unexpectedly busy") }
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
fn current_win32k_provider_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
mod provider_bugcheck {
    pub fn report(_: u64, _: [u64; 4]) -> ! { panic!("native pool effect became indeterminate") }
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
    fn yield_once(&mut self) -> ! { panic!("root yielded with physical pool lock held") }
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
    lock.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).unwrap();
    let before = words.to_vec();
    let busy = unsafe { try_allocate_root_provider_pool_allocation(64) };
    assert!(matches!(busy, Err(RootPoolError::BusyNoEffect)),
        "held physical lock must report a typed no-effect Busy");
    assert_eq!(lock.load(Ordering::Acquire), 1);
    assert_eq!(&*words, before.as_slice(), "Busy changed native allocation state");

    lock.store(0, Ordering::Release);
    let owned = unsafe { try_allocate_root_provider_pool_allocation(64) }
        .expect("released pool admits exact root owner");
    assert_eq!(owned.packet.provider, 7);
    assert_eq!(owned.packet.length, 64);
    assert_eq!(owned.pin.allocation, owned.packet.allocation);
    assert!(shared_pool::pin_live(&memory, owned.pin.native));
    assert_eq!(shared_pool::validate_private_admission(&memory, owned.packet.allocation),
        Err(shared_pool::PoolError::Pinned), "root packet was exposed without exclusive ownership");
    shared_pool::retire_pinned(&mut memory, owned.pin.native).unwrap();

    let initialized = unsafe { try_allocate_root_provider_pool_allocation_with(64, |packet| {
        assert_eq!(lock.load(Ordering::Acquire),
            nt_hosted_runtime::HostedPoolLockHolder::Root.word(),
            "packet initialization must remain inside the allocation and pin lock");
        unsafe { write_volatile(packet.address() as *mut u64, 0x4744_494d_4f44_554c) };
    }) }.expect("root handle allocation and initialization");
    assert_eq!(unsafe { read_volatile(initialized.address() as *const u64) },
        0x4744_494d_4f44_554c);
    shared_pool::retire_pinned(&mut memory, initialized.pin.native).unwrap();
}
"#;
