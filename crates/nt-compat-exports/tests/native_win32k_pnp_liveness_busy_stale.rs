//! A retained PnP completion must distinguish a held provider-pool gate from a stale
//! physical allocation. This executes the native liveness helper and the decision prefix
//! of `Work::prepare_relation` against a real shared pool and tagged lock word.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const POOL: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/root_pool.rs");
const PNP: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_pnp.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native source start");
    let last = source[first..].find(end).expect("native source end") + first;
    &source[first..last]
}

fn fixture_source() -> String {
    let shared_pool = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-kernel-exec/src/provider_pool.rs");
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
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
    let lease = between(
        POOL,
        "#[derive(Clone, Copy)]\npub(crate) struct ProviderPoolPacketLease",
        "pub(crate) unsafe fn pin_root_provider_pool_packet(",
    );
    let old_liveness = if POOL.contains("pub(crate) unsafe fn provider_pool_packet_lease_live(") {
        between(
            POOL,
            "pub(crate) unsafe fn provider_pool_packet_lease_live(",
            "struct ProviderPoolRetirement {",
        )
    } else {
        ""
    };
    let root_types = between(
        ROOT,
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub(crate) enum RootPoolError",
        "unsafe fn validate_packet_range(",
    );
    let validation = between(
        ROOT,
        "unsafe fn validate_packet_range(",
        "unsafe fn capture_packet_preflight(",
    );
    let typed_liveness = between(
        ROOT,
        "pub(crate) unsafe fn try_provider_pool_packet_lease_live(",
        "pub(crate) unsafe fn try_publish_root_provider_pool_packet(",
    );
    let source_liveness = between(
        PNP,
        "unsafe fn source_live(&self)",
        "unsafe fn enter(&mut self) -> bool {",
    );
    let relation_prefix = between(
        PNP,
        "unsafe fn prepare_relation(&mut self) -> bool {",
        "self.relation_claimed = true;",
    );
    let mut source = format!(
        "#[path = {:?}] mod shared_pool;\n#[path = {:?}] mod nt_hosted_runtime;\n",
        shared_pool, hosted_lock
    );
    for part in [MOCKS, memory, lock, lease, old_liveness, root_types, validation,
        typed_liveness, "mod win32k_subsystem { pub(crate) use crate::{RootPoolError, provider_pool_packet_lease_live, try_provider_pool_packet_lease_live}; }\n",
        "mod pnp { use super::*; impl Work {\n", source_liveness, relation_prefix,
        "self.relation_claimed = true; true }\n}\npub(super) unsafe fn prepare_relation(work: &mut Work) -> bool { work.prepare_relation() }\n}\n", CASE] {
        source.push_str(part);
        source.push('\n');
    }
    source
}

#[test]
fn retained_pnp_completion_quarantines_stale_source_after_pool_busy() {
    let directory =
        std::env::temp_dir().join(format!("nt-win32k-pnp-liveness-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "PnP liveness fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let mut child = Command::new(&binary)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&directory);
            panic!("root waited for the suspended component's provider-pool lock");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        output.status.success(),
        "retained PnP liveness decision failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

const MOCKS: &str = r#"
use std::ptr::{read_volatile, write_volatile};
use std::sync::atomic::{AtomicU64, Ordering};

static mut WIN32K_POOL_VADDR: u64 = 0;
const WIN32K_POOL_FRAMES: u64 = 4;
struct ProviderPoolMemory;
fn current_stack_pointer() -> u64 { 0x1234_5678 }
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);
fn yield_now() {
    ROOT_YIELDS.fetch_add(1, Ordering::Relaxed);
    panic!("root yielded while a component held the pool");
}
struct LockPoll;
impl LockPoll {
    fn new(_: &'static [u8]) -> Self { Self }
    fn yield_once(&mut self) { yield_now() }
}
mod nt_provider_wait { pub type ProviderDomainIdentity = u64; }
fn registered_provider_wait_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> { Some(7) }
fn current_win32k_provider_domain() -> Option<nt_provider_wait::ProviderDomainIdentity> { Some(7) }
fn provider_pool_contains(pointer: u64) -> bool {
    let base = unsafe { WIN32K_POOL_VADDR };
    pointer >= base + shared_pool::DATA_OFFSET + shared_pool::HEADER_SIZE
        && pointer < base + WIN32K_POOL_FRAMES * 0x1000
}
mod provider_bugcheck {
    pub fn report(_: u64, _: [u64; 4]) -> ! { panic!("uncertain provider-pool effect") }
}
#[derive(Clone, Copy)]
struct Status(i32);
impl Status { fn is_success(self) -> bool { self.0 >= 0 } fn raw(self) -> i32 { self.0 } }
#[derive(Clone, Copy)]
struct Receipt { status: Status, information: u64 }
impl Receipt {
    fn status(&self) -> Status { self.status }
    fn information(&self) -> u64 { self.information }
}
struct Target;
impl Target { fn validate(&self, _: &mut IoManager) -> Result<(), ()> { Ok(()) } }
struct IoManager;
static mut IO_MANAGER: IoManager = IoManager;
unsafe fn io_manager_mut() -> &'static mut IoManager { &mut *core::ptr::addr_of_mut!(IO_MANAGER) }
struct Work {
    source: ProviderPoolPacketLease,
    source_generation: u64,
    relation_allocation: ProviderPoolPacketLease,
    relation_generation: u64,
    target: Target,
    receipt: Option<Receipt>,
    terminal: Option<(u32, u64)>,
    relation_claimed: bool,
    indeterminate: bool,
    canonical_irp: Option<u64>,
    reply: u64,
    token: u64,
}
"#;

const CASE: &str = r#"
fn lease(allocation: shared_pool::Allocation) -> ProviderPoolPacketLease {
    ProviderPoolPacketLease {
        pointer: unsafe { WIN32K_POOL_VADDR } + allocation.payload_offset,
        length: 64, provider: 7, allocation: allocation.identity,
        capacity: allocation.capacity,
    }
}

fn main() {
    let words = vec![0u64; (WIN32K_POOL_FRAMES * 0x1000 / 8) as usize].into_boxed_slice();
    unsafe { WIN32K_POOL_VADDR = words.as_ptr() as u64; }
    let mut memory = ProviderPoolMemory;
    shared_pool::initialize(&mut memory).unwrap();
    let relation = shared_pool::allocate(&mut memory, 64, true).unwrap();
    let source = shared_pool::allocate(&mut memory, 64, true).unwrap();
    let mut work = Work {
        source: lease(source), source_generation: source.identity.allocation_generation,
        relation_allocation: lease(relation),
        relation_generation: relation.identity.allocation_generation,
        target: Target, receipt: Some(Receipt { status: Status(0), information: 0x8000 }),
        terminal: None, relation_claimed: false, indeterminate: false,
        canonical_irp: Some(31), reply: 37, token: 41,
    };
    let mut stale_work = Work {
        source: work.source, source_generation: work.source_generation,
        relation_allocation: work.relation_allocation,
        relation_generation: work.relation_generation,
        target: Target, receipt: work.receipt,
        terminal: None, relation_claimed: false, indeterminate: false,
        canonical_irp: Some(43), reply: 47, token: 53,
    };
    let lock = unsafe { &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET) as *const AtomicU64) };
    let component = nt_hosted_runtime::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    nt_hosted_runtime::try_acquire_hosted_pool_lock(lock, component).unwrap();
    let before = words.to_vec();
    assert!(!unsafe { pnp::prepare_relation(&mut work) });
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
    assert_eq!(lock.load(Ordering::Acquire), component.word());
    assert_eq!(&*words, before.as_slice(), "Busy changed pool bytes");
    assert!(!work.indeterminate, "Busy was misclassified as stale");
    assert!(!work.relation_claimed);
    assert_eq!(work.canonical_irp, Some(31));
    assert_eq!((work.reply, work.token), (37, 41));
    assert!(work.receipt.is_some());

    nt_hosted_runtime::release_hosted_pool_lock(lock, component).unwrap();
    assert!(unsafe { pnp::prepare_relation(&mut work) });
    assert!(work.relation_claimed, "the retained live relation did not resume");
    assert!(!work.indeterminate);
    shared_pool::free(&mut memory, source.payload_offset).unwrap();
    let replacement = shared_pool::allocate(&mut memory, 64, true).unwrap();
    assert_eq!(replacement.payload_offset, source.payload_offset);
    assert_ne!(replacement.identity, source.identity);
    assert!(!unsafe { pnp::prepare_relation(&mut stale_work) });
    assert!(stale_work.indeterminate, "stale post-completion source stayed an unclassified retry");
    assert_eq!(stale_work.canonical_irp, Some(43));
    assert_eq!((stale_work.reply, stale_work.token), (47, 53));
    assert!(stale_work.receipt.is_some());
    assert!(!stale_work.relation_claimed);
    assert!(stale_work.terminal.is_none());
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
}
"#;
