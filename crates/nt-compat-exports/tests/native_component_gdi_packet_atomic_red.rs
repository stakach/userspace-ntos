//! A GDI request packet must acquire its exclusive pin before the pool lock is released.

use nt_kernel_exec::provider_pool::{self, PoolError, PoolMemory};
use std::process::Command;
use syn::{visit::Visit, Item};

const GDI: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/gdi_image_call.rs");
const POOL: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

struct Arena(Vec<u8>);

impl PoolMemory for Arena {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_u64(&self, offset: u64) -> Option<u64> {
        let bytes = self.0.get(offset as usize..offset as usize + 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    fn write_u64(&mut self, offset: u64, value: u64) -> bool {
        let Some(bytes) = self.0.get_mut(offset as usize..offset as usize + 8) else {
            return false;
        };
        bytes.copy_from_slice(&value.to_le_bytes());
        true
    }

    fn zero(&mut self, offset: u64, length: u64) -> bool {
        let Some(bytes) = self
            .0
            .get_mut(offset as usize..offset as usize + length as usize)
        else {
            return false;
        };
        bytes.fill(0);
        true
    }
}

#[test]
fn old_two_lock_gap_exposes_a_privately_admissible_packet() {
    let mut arena = Arena(vec![0; 0x4000]);
    provider_pool::initialize(&mut arena).unwrap();

    // This is the state after legacy allocation releases the physical lock,
    // before the separate GDI pin operation reacquires it.
    let packet = provider_pool::allocate(&mut arena, 96, true).unwrap();
    assert_eq!(
        provider_pool::validate_private_admission(&arena, packet.identity),
        Ok(()),
        "the old allocation/pin gap admits a competing private owner"
    );

    let pin = provider_pool::pin_exclusive(&mut arena, packet.identity).unwrap();
    assert_eq!(
        provider_pool::validate_private_admission(&arena, packet.identity),
        Err(PoolError::Pinned)
    );
    provider_pool::retire_pinned(&mut arena, pin).unwrap();
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(name) = path.path.segments.last() {
                self.0.push(name.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source)
        .unwrap()
        .items
        .into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing native function {name}"))
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native source start");
    let last = source[first..].find(end).expect("native source end") + first;
    &source[first..last]
}

#[test]
fn native_component_helper_keeps_the_pin_and_initialization_under_one_lock() {
    let memory = between(
        POOL,
        "impl shared_pool::PoolMemory for ProviderPoolMemory {",
        "struct ProviderPoolLockGuard(",
    );
    let lock = between(
        POOL,
        "struct ProviderPoolLockGuard(",
        "unsafe fn provider_metadata_pool_lock()",
    );
    let helper = between(
        POOL,
        "#[derive(Clone, Copy)]\npub(crate) struct ProviderPoolPacketLease",
        "mod root_pool;",
    );
    let shared_pool = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let source = format!(
        "#[path = {shared_pool:?}] mod shared_pool;\n\
         #[path = {hosted_lock:?}] mod nt_hosted_runtime;\n\
         {MOCKS}\n{memory}\n{lock}\n{helper}\n{CASE}",
    );
    let directory =
        std::env::temp_dir().join(format!("nt-gdi-packet-atomic-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source_file = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&source_file, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&source_file)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native component helper did not compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native component packet ownership failed:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const MOCKS: &str = r#"
use std::ptr::{read_volatile, write_volatile};
use std::sync::atomic::{AtomicU64, Ordering};
static mut WIN32K_POOL_VADDR: u64 = 0;
const WIN32K_POOL_FRAMES: u64 = 4;
struct ProviderPoolMemory;
fn current_stack_pointer() -> u64 { 0x1234_5678 }
fn on_provider_lane_stack() -> bool { true }
mod win32k_glue {
    pub unsafe fn hand_off_to_lane_stack(_: u64) -> crate::nt_hosted_runtime::HolderHandoff {
        unreachable!("root takes no lock here")
    }
}
mod driver_launch { pub mod hosted_pool_lock {
    pub fn trace_root_busy(_: u64, _: crate::nt_hosted_runtime::RootPoolRefusal,
        _: &'static std::panic::Location<'static>) {}
} }
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> {
    Some(7)
}
fn provider_pool_contains(p: u64) -> bool {
    let base = unsafe { WIN32K_POOL_VADDR };
    p >= base + shared_pool::DATA_OFFSET + shared_pool::HEADER_SIZE
        && p < base + WIN32K_POOL_FRAMES * 0x1000
}
mod provider_bugcheck {
    pub fn report(_: u64, _: [u64; 4]) -> ! { panic!("uncertain component packet effect") }
}
struct LockPoll;
impl LockPoll {
    fn new(_: &'static [u8]) -> Self { Self }
    fn yield_once(&mut self) -> ! { panic!("unexpected legacy pool lock wait") }
}
"#;

const CASE: &str = r#"
fn main() {
    use shared_pool::PoolMemory;
    let words = vec![0u64; (WIN32K_POOL_FRAMES * 0x1000 / 8) as usize].into_boxed_slice();
    unsafe { WIN32K_POOL_VADDR = words.as_ptr() as u64; }
    let mut memory = ProviderPoolMemory;
    shared_pool::initialize(&mut memory).unwrap();
    let lock = unsafe { &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64) };
    let owned = unsafe { allocate_pinned_component_provider_pool_packet_with(64, |packet| {
        assert_eq!(lock.load(Ordering::Acquire),
            nt_hosted_runtime::HostedPoolLockHolder::Component {
                stack_pointer: 0x1234_5678,
            }.word(), "initialization escaped the component's physical lock");
        assert_eq!(shared_pool::validate_private_admission(&memory, packet.allocation),
            Err(shared_pool::PoolError::Pinned), "packet was exposed before its pin");
        unsafe { write_volatile(packet.address() as *mut u64, 0x4744_495f_5041_434b) };
    }) }.unwrap();
    assert_eq!(lock.load(Ordering::Acquire), 0);
    assert_eq!(unsafe { read_volatile(owned.0.address() as *const u64) },
        0x4744_495f_5041_434b);
    assert_eq!(shared_pool::validate_private_admission(&memory, owned.0.allocation),
        Err(shared_pool::PoolError::Pinned));
    unsafe { retire_pinned_component_provider_pool_packet(owned.0, owned.1) }.unwrap();
    assert_eq!(shared_pool::census(&memory).unwrap().live_bytes, 0);

    let replacement = shared_pool::allocate(&mut memory, 64, true).unwrap();
    let replacement_pin = shared_pool::pin_exclusive(&mut memory, replacement.identity).unwrap();
    assert_ne!(replacement.identity, owned.0.allocation);
    assert_eq!(unsafe { retire_pinned_component_provider_pool_packet(owned.0, owned.1) },
        Err(ComponentProviderPacketError::InvalidIdentity),
        "a recycled address cannot retire the old packet's pin");
    assert!(shared_pool::pin_live(&memory, replacement_pin));
    shared_pool::retire_pinned(&mut memory, replacement_pin).unwrap();

    // Exhaust the pin token so the next allocation succeeds but pinning is
    // known to have had no effect. It must be freed before releasing the lock.
    assert!(memory.write_u64(0x70, u64::MAX));
    let refused = unsafe { allocate_pinned_component_provider_pool_packet_with(64, |_| {
        panic!("initializer ran after a refused pin")
    }) };
    assert!(matches!(refused, Err(ComponentProviderPacketError::NoEffect)));
    assert_eq!(lock.load(Ordering::Acquire), 0);
    assert_eq!(shared_pool::census(&memory).unwrap().live_bytes, 0,
        "known pin refusal leaked the allocation after rollback");
}
"#;

#[test]
fn component_gdi_packet_has_no_unpinned_release_boundary() {
    let mut calls = Calls::default();
    calls.visit_item_fn(&function(GDI, "set_information_inner"));
    for split in [
        "allocate_root_provider_pool_packet",
        "pin_root_provider_pool_packet",
        "publish_provider_pool_packet",
    ] {
        assert!(
            !calls.0.iter().any(|call| call == split),
            "GDI still exposes an unpinned packet through split {split}"
        );
    }
    assert!(
        calls
            .0
            .iter()
            .any(|call| call == "allocate_pinned_component_provider_pool_packet_with"),
        "GDI must use one component-side allocate, pin, initialize operation"
    );

    let mut helper = Calls::default();
    helper.visit_item_fn(&function(
        POOL,
        "allocate_pinned_component_provider_pool_packet_with",
    ));
    for required in ["component_provider_pool_lock", "allocate", "pin_exclusive"] {
        assert!(
            helper.0.iter().any(|call| call == required),
            "component packet helper must {required} under one physical lock"
        );
    }
}
