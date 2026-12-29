//! Execute native SG flush and PutScatterGatherList bodies with exact record ownership.

use std::process::Command;

#[test]
fn put_sg_preserves_copyback_and_releases_guard_before_provider_effects() {
    let source = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let start = source
        .find("extern \"win64\" fn s_dma_put_scatter_gather_list(")
        .expect("native PutScatterGatherList");
    let end = source[start..]
        .find("\n/// `NTSTATUS IoCreateSymbolicLink")
        .expect("following native export");
    let body = &source[start..start + end];
    syn::parse_str::<syn::ItemFn>(body).expect("complete native PutScatterGatherList body");
    let host_body = body.replacen(
        "extern \"win64\" fn s_dma_put_scatter_gather_list(",
        // Let the modeled native protocol wall unwind the test thread.
        "fn s_dma_put_scatter_gather_list(",
        1,
    );
    let claim_start = source
        .find("static HOSTED_DMA_RETIRE_NEXT_EPOCH:")
        .expect("native retirement claim and exact record clear");
    let claim_end = source[claim_start..]
        .find("\nunsafe fn dma_retire_claimed_map(")
        .expect("following FreeMapRegisters retirement");
    let claim_helpers = &source[claim_start..claim_start + claim_end];
    syn::parse_file(claim_helpers).expect("complete native claim and clear bodies");
    let helpers_start = source
        .find("unsafe fn dma_reserve_sg_records_under_gate(")
        .expect("short SG record transitions");
    let helpers_end = source[helpers_start..]
        .find("\nextern \"win64\" fn s_dma_allocate_adapter_channel(")
        .expect("following native export");
    let helpers = &source[helpers_start..helpers_start + helpers_end];
    syn::parse_file(helpers).expect("complete short SG record transitions");
    let copy_start = source
        .find("unsafe fn dma_copy_bytes(")
        .expect("native DMA byte copy");
    let copy_end = source[copy_start..]
        .find("\nunsafe fn dma_allocate_private_graph(")
        .expect("following private DMA graph allocation");
    let copy = &source[copy_start..copy_start + copy_end];
    syn::parse_file(copy).expect("complete native DMA byte copy");
    let flush_start = source
        .find("unsafe fn dma_find_map_record(")
        .expect("native active map lookup");
    let flush_end = source[flush_start..]
        .find("\nextern \"win64\" fn s_dma_free_map_registers(")
        .expect("following native FreeMapRegisters");
    let flush = &source[flush_start..flush_start + flush_end];
    syn::parse_file(flush).expect("complete native DMA flush and map lookup");
    let flush = flush.replacen(
        "extern \"win64\" fn s_dma_flush_adapter_buffers(",
        "fn s_dma_flush_adapter_buffers(",
        1,
    );
    let gate_start = source.find("    unsafe fn acquire_for_put_sg(")
        .expect("native PutSG gate admission");
    let gate_end = source[gate_start..].find("\n    }\n}\nconst HOSTED_DMA_RECORD_FLAG")
        .map(|offset| gate_start + offset + "\n    }".len())
        .expect("end of native PutSG gate admission");
    let gate_method = &source[gate_start..gate_end];
    syn::parse_str::<syn::ImplItemFn>(gate_method)
        .expect("complete native PutSG gate admission body");
    let ports = PORTS.replace("/* NATIVE_PUT_SG_GATE_ADMISSION */", gate_method);
    let fixture = format!("{ports}\n{copy}\n{flush}\n{claim_helpers}\n{helpers}\n{host_body}\n{CASES}");
    let directory =
        std::env::temp_dir().join(format!("nt-native-dma-sg-put-lock-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native DMA fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(
        result.status.success(),
        "native DMA lock regression:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn typed_provider_import_and_callback_share_native_argument_and_result_contract() {
    let source = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let start = source.find("unsafe fn hosted_irq_lane_invoke(").unwrap();
    let body = &source[start..];
    let start = body.find("nt_hosted_runtime::HostedIrqDispatchKind::ProviderCallback").unwrap();
    let end = body[start..].find("nt_hosted_runtime::HostedIrqDispatchKind::ClassServiceCallback").unwrap();
    let provider_arm = &body[start..start + end];
    let fixture = format!("{INVOKE_SUPPORT}\n\
        unsafe fn invoke(command: nt_hosted_runtime::HostedIrqDispatchCommand) -> Option<nt_hosted_runtime::HostedIrqArenaResult> {{\n\
            Some(match command.kind {{ {provider_arm} _ => return None, }})\n}}\n{INVOKE_CASES}");
    let directory = std::env::temp_dir().join(format!("nt-irq-provider-invoke-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native invoke fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(ran.status.success(), "native invoke fixture:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const INVOKE_SUPPORT: &str = r#"
const STATUS_SUCCESS: i32 = 0;
mod nt_hosted_runtime {
    #[derive(Clone, Copy)] pub enum HostedIrqDispatchKind { ProviderCallback, ProviderImport, ClassServiceCallback }
    pub struct HostedIrqDispatchCommand { pub kind: HostedIrqDispatchKind, pub routine: u64, pub arguments: [u64; 12] }
    #[derive(Debug, PartialEq, Eq)] pub struct HostedIrqArenaResult { pub status: i32, pub faulted: bool, pub value_count: u8, pub values: [u64; 4] }
}
fn call_hosted_pe(routine: u64, args: &[u64]) -> u64 {
    assert_eq!(routine, 0x1234);
    assert_eq!(args, &[1,2,3,4,5,6,7,8,9,10,11,12]);
    0xabcdef
}
"#;
const INVOKE_CASES: &str = r#"
#[test]
fn callback_uses_existing_native_abi() {
    use nt_hosted_runtime::*;
    let result = unsafe { invoke(HostedIrqDispatchCommand { kind: HostedIrqDispatchKind::ProviderCallback, routine: 0x1234, arguments: [1,2,3,4,5,6,7,8,9,10,11,12] }) };
    assert_eq!(result, Some(HostedIrqArenaResult { status: 0, faulted: false, value_count: 1, values: [0xabcdef,0,0,0] }));
}
#[test]
fn import_uses_same_native_abi() {
    use nt_hosted_runtime::*;
    let result = unsafe { invoke(HostedIrqDispatchCommand { kind: HostedIrqDispatchKind::ProviderImport, routine: 0x1234, arguments: [1,2,3,4,5,6,7,8,9,10,11,12] }) };
    assert_eq!(result, Some(HostedIrqArenaResult { status: 0, faulted: false, value_count: 1, values: [0xabcdef,0,0,0] }));
}
"#;

const PORTS: &str = r#"
use std::ptr::{read_unaligned, read_volatile, write_volatile};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const HOSTED_DMA_RECORD_KIND_MAP_TRANSFER: u64 = 2;
const HOSTED_DMA_RECORD_KIND_COHERENT_MAP: u64 = 3;
const HOSTED_DMA_MAP_REGISTER_SIGNATURE: u64 = 0x4D41_5052_4547_3031;
const DMA_RECORD_RESERVED: u64 = u64::MAX;
const SH_DMA_ALLOC_RECORD_COUNT: u64 = 0x20;
const SH_DMA_ALLOC_RECORDS: u64 = 0x100;
const SH_DMA_ALLOC_RECORD_SIZE: u64 = 0x50;
const SH_DMA_ALLOC_RECORD_LOGICAL: u64 = 0;
const SH_DMA_ALLOC_RECORD_LEN: u64 = 8;
const SH_DMA_ALLOC_RECORD_VA: u64 = 16;
const SH_DMA_ALLOC_RECORD_KIND: u64 = 24;
const SH_DMA_ALLOC_RECORD_SOURCE_VA: u64 = 32;
const SH_DMA_ALLOC_RECORD_MAP_REGISTER: u64 = 48;
const SH_DMA_ALLOC_RECORD_ADAPTER_ID: u64 = 56;
const SH_DMA_ALLOC_RECORD_PENDING_EXTENT: u64 = 64;
const SH_DMA_ALLOC_RECORD_RETIREMENT_EPOCH: u64 = 72;
const HOSTED_SG_CONTEXT_MDL: u64 = 0x10;
const HOSTED_SG_CONTEXT_CURRENT_VA: u64 = 0x18;
const HOSTED_SG_CONTEXT_LENGTH: u64 = 0x20;
const HOSTED_SG_CONTEXT_WRITE_TO_DEVICE: u64 = 0x28;
static LOCKED: AtomicBool = AtomicBool::new(false);
static GATE_BUSY_OBSERVED: AtomicBool = AtomicBool::new(false);
static SERVICE_WAITS: AtomicUsize = AtomicUsize::new(0);
static HOSTED_DMA_GATE_WAIT_WORKER_SERVICE_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static HOSTED_DMA_GATE_WAIT_WORKER_ADMITTED: AtomicU64 = AtomicU64::new(0);
static HOSTED_DMA_GATE_WAIT_NESTED_WALLED: AtomicU64 = AtomicU64::new(0);
thread_local! { static CURRENT_THREAD_GUARD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static IRQ_CONTEXT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static IRQ_DEPTH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
thread_local! { static IRQ_SEQUENCE: std::cell::Cell<u64> = const { std::cell::Cell::new(31) }; }
thread_local! { static IRQ_KIND: std::cell::Cell<nt_hosted_runtime::HostedIrqDispatchKind> = const {
    std::cell::Cell::new(nt_hosted_runtime::HostedIrqDispatchKind::InterruptService)
}; }
static REFUSE_GATE_SERVICE: AtomicBool = AtomicBool::new(false);
static IRQ_PROTOCOL_FAULTS: AtomicUsize = AtomicUsize::new(0);
static RETIRE_SUCCEEDS: AtomicBool = AtomicBool::new(false);
static INVALIDATE_ON_LAST_ALIAS: AtomicBool = AtomicBool::new(false);
static RETIRED_ALIASES: AtomicUsize = AtomicUsize::new(0);
static QUERIES: AtomicUsize = AtomicUsize::new(0);
static RETIRES: AtomicUsize = AtomicUsize::new(0);
static HOSTED_DMA_RECORD_CLEARED_COUNT: AtomicU64 = AtomicU64::new(0);
static HOSTED_DMA_PUT_SG_ENTER_COUNT: AtomicUsize = AtomicUsize::new(0);
static HOSTED_DMA_PUT_SG_QUERY_FAILED_COUNT: AtomicUsize = AtomicUsize::new(0);
static HOSTED_DMA_PUT_SG_RESERVE_FAILED_COUNT: AtomicUsize = AtomicUsize::new(0);
static mut CONTEXT: [u64; 8] = [0; 8];
static mut TOKEN: [u64; 4] = [0x4D41_5052_4547_3031, 1, 7, 0];
static mut FSD_SHARED_VADDR: u64 = 0;

const FSD_SERVICE_DMA_ADAPTER_LABEL: u64 = 19;
const STATUS_SUCCESS: i32 = 0;
struct FixtureGate;
static HOSTED_DMA_ALLOCATION_GATE: FixtureGate = FixtureGate;
mod nt_dma_manager {
    pub mod allocation_gate {
        pub struct AllocationWaiter;
        impl AllocationWaiter { pub fn observed_epoch(&self) -> u64 { 0 } }
        pub enum AllocationWaitAdmission {
            Acquired(()),
            Busy { waiter: AllocationWaiter, holder: u64 },
            InvalidOwner,
        }
    }
}
impl FixtureGate {
    fn try_acquire_or_register(&self, _: u64) -> nt_dma_manager::allocation_gate::AllocationWaitAdmission {
        use nt_dma_manager::allocation_gate::{AllocationWaitAdmission, AllocationWaiter};
        if LOCKED.swap(true, Ordering::AcqRel) {
            GATE_BUSY_OBSERVED.store(true, Ordering::Release);
            AllocationWaitAdmission::Busy { waiter: AllocationWaiter, holder: 1 }
        } else {
            CURRENT_THREAD_GUARD.with(|held| assert!(!held.replace(true)));
            AllocationWaitAdmission::Acquired(())
        }
    }
}
mod nt_hosted_runtime {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum HostedIrqServiceKind { DmaGateWait }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum HostedIrqDispatchKind {
        InterruptService, DeferredProcedure, ProviderCallback, ClassServiceCallback, IrpDispatch,
        ProviderImport,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum HostedIrqTransactionClass { Interrupt, Dpc, Callback }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum HostedIrqLaneDirection { Dispatch, Service }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct HostedIrqArenaToken {
        pub lane_generation: u64,
        pub transaction: u64,
        pub sequence: u64,
        pub depth: u8,
        pub direction: HostedIrqLaneDirection,
    }
    pub const HOSTED_IRQ_ARENA_ARGUMENT_CAP: usize = 12;
    pub struct HostedIrqServiceCommand {
        pub kind: HostedIrqServiceKind,
        pub service_id: u64,
        pub target_domain_id: u64,
        pub target_domain_cookie: u64,
        pub authority_cookie: u64,
        pub grant: u64,
        pub argument_count: u8,
        pub arguments: [u64; HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    }
    pub struct HostedIrqArenaResult {
        pub status: i32,
        pub faulted: bool,
        pub value_count: u8,
    }
}
thread_local! { static IRQ_CLASS: std::cell::Cell<nt_hosted_runtime::HostedIrqTransactionClass> =
    std::cell::Cell::new(nt_hosted_runtime::HostedIrqTransactionClass::Interrupt); }
const HOSTED_IRQ_LANE_KPCR_SEQUENCE_OFFSET: u64 = 0x50;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity { domain_id: u64, domain_cookie: u64, lane_generation: u64 }
#[derive(Clone, Copy)]
struct Transaction { transaction: u64, class: nt_hosted_runtime::HostedIrqTransactionClass }
#[derive(Clone, Copy)]
struct DispatchPage { depth: u8 }
struct Arena { control: (), dispatch: [DispatchPage; 2] }
static IRQ_ARENA: Arena = Arena { control: (), dispatch: [DispatchPage { depth: 0 }, DispatchPage { depth: 1 }] };
impl DispatchPage {
    fn running_kind(&self, _: &(), identity: Identity, token: nt_hosted_runtime::HostedIrqArenaToken)
        -> Result<nt_hosted_runtime::HostedIrqDispatchKind, ()> {
        let expected = nt_hosted_runtime::HostedIrqArenaToken {
            lane_generation: 17, transaction: 23, sequence: 31, depth: self.depth,
            direction: nt_hosted_runtime::HostedIrqLaneDirection::Dispatch,
        };
        if identity != (Identity { domain_id: 7, domain_cookie: 11, lane_generation: 17 })
            || token != expected
        {
            return Err(());
        }
        Ok(IRQ_KIND.with(|kind| kind.get()))
    }
}
unsafe fn hosted_irq_lane_context() -> Option<(&'static Arena, Identity, Transaction, u8, u64)> {
    IRQ_CONTEXT.with(|active| active.get().then_some((&IRQ_ARENA, Identity {
        domain_id: 7, domain_cookie: 11, lane_generation: 17,
    }, Transaction { transaction: 23, class: IRQ_CLASS.with(|class| class.get()) }, IRQ_DEPTH.with(|depth| depth.get()), 13)))
}
unsafe fn hosted_irq_lane_gs_read(offset: u64) -> u64 {
    assert_eq!(offset, HOSTED_IRQ_LANE_KPCR_SEQUENCE_OFFSET);
    IRQ_SEQUENCE.with(|sequence| sequence.get())
}
fn hosted_irq_lane_protocol_fault(_: u64) -> ! {
    IRQ_PROTOCOL_FAULTS.fetch_add(1, Ordering::SeqCst);
    panic!("IRQ gate protocol fault")
}
unsafe fn hosted_irq_lane_service(
    command: nt_hosted_runtime::HostedIrqServiceCommand,
) -> nt_hosted_runtime::HostedIrqArenaResult {
    assert_eq!(command.kind, nt_hosted_runtime::HostedIrqServiceKind::DmaGateWait);
    assert_eq!((command.service_id, command.target_domain_id,
        command.target_domain_cookie, command.authority_cookie, command.grant,
        command.argument_count), (19, 7, 11, 0, 13, 4));
    assert_eq!((command.arguments[1], command.arguments[2]), (7, 11));
    assert!(matches!(command.arguments[0], 1 | 2));
    SERVICE_WAITS.fetch_add(1, Ordering::SeqCst);
    assert!(!REFUSE_GATE_SERVICE.load(Ordering::Acquire), "unsupported gate wait reached broker");
    while LOCKED.load(Ordering::Acquire) { std::thread::yield_now(); }
    nt_hosted_runtime::HostedIrqArenaResult { status: 0, faulted: false, value_count: 0 }
}
struct HostedDmaAllocationGuard { _lease: () }
impl HostedDmaAllocationGuard {
    fn stamp() -> u64 { 1 }
    fn acquire() -> Self {
        if LOCKED.load(Ordering::Acquire) {
            GATE_BUSY_OBSERVED.store(true, Ordering::Release);
        }
        assert!(!LOCKED.swap(true, Ordering::AcqRel), "recursive spin guard");
        CURRENT_THREAD_GUARD.with(|held| {
            assert!(!held.replace(true), "recursive guard on the current lane");
        });
        Self { _lease: () }
    }
    /* NATIVE_PUT_SG_GATE_ADMISSION */
}
impl Drop for HostedDmaAllocationGuard {
    fn drop(&mut self) {
        CURRENT_THREAD_GUARD.with(|held| held.set(false));
        LOCKED.store(false, Ordering::Release);
    }
}
fn token() -> u64 { core::ptr::addr_of!(TOKEN) as u64 }
struct HostedDmaAdapterMetadata { adapter_id: u64 }
mod hosted_dma_bounce {
    pub unsafe fn collect(source: u64, bounce: u64, length: u64) {
        super::dma_copy_bytes(source, bounce, length);
    }
}
unsafe fn dma_adapter_metadata(adapter: u64) -> Option<HostedDmaAdapterMetadata> {
    (adapter == 7).then_some(HostedDmaAdapterMetadata { adapter_id: 7 })
}
unsafe fn dma_allocation_record_capacity(_: u64) -> u64 { 2 }
unsafe fn dma_allocation_record(sh: u64, index: u64) -> Option<u64> {
    (index < 2).then_some(sh + SH_DMA_ALLOC_RECORDS + index * SH_DMA_ALLOC_RECORD_SIZE)
}
unsafe fn dma_record_load(record: u64, offset: u64) -> u64 {
    read_volatile((record + offset) as *const u64)
}
unsafe fn dma_record_store(record: u64, offset: u64, value: u64) {
    write_volatile((record + offset) as *mut u64, value)
}
struct FixtureDmaRecord(u64);
impl FixtureDmaRecord {
    fn retirement_epoch(&self) -> u64 {
        unsafe { dma_record_load(self.0, SH_DMA_ALLOC_RECORD_RETIREMENT_EPOCH) }
    }
}
unsafe fn dma_shared_record(record: u64) -> FixtureDmaRecord { FixtureDmaRecord(record) }
unsafe fn begin_dma_allocation_record(record: u64) {
    assert!(CURRENT_THREAD_GUARD.with(|held| held.get()), "begin without allocation guard");
    let previous = dma_record_load(record, SH_DMA_ALLOC_RECORD_LEN);
    dma_record_store(record, SH_DMA_ALLOC_RECORD_LEN, DMA_RECORD_RESERVED);
    if previous != DMA_RECORD_RESERVED {
        dma_record_store(record, SH_DMA_ALLOC_RECORD_PENDING_EXTENT, previous);
    }
}
unsafe fn begin_dma_record_retirement(record: u64, epoch: u64) {
    assert!(CURRENT_THREAD_GUARD.with(|held| held.get()), "retirement without allocation guard");
    assert_ne!(epoch, 0);
    assert_eq!(dma_shared_record(record).retirement_epoch(), 0);
    begin_dma_allocation_record(record);
    dma_record_store(record, SH_DMA_ALLOC_RECORD_RETIREMENT_EPOCH, epoch);
}
unsafe fn clear_dma_allocation_record(record: u64) {
    assert!(CURRENT_THREAD_GUARD.with(|held| held.get()), "clear without allocation guard");
    for offset in [SH_DMA_ALLOC_RECORD_LOGICAL, SH_DMA_ALLOC_RECORD_LEN,
        SH_DMA_ALLOC_RECORD_VA, SH_DMA_ALLOC_RECORD_KIND, SH_DMA_ALLOC_RECORD_SOURCE_VA,
        SH_DMA_ALLOC_RECORD_MAP_REGISTER, SH_DMA_ALLOC_RECORD_ADAPTER_ID,
        SH_DMA_ALLOC_RECORD_PENDING_EXTENT, SH_DMA_ALLOC_RECORD_RETIREMENT_EPOCH] {
        dma_record_store(record, offset, 0);
    }
}
unsafe fn first_free_dma_allocation_record(sh: u64) -> Option<u64> {
    (0..2).filter_map(|index| dma_allocation_record(sh, index))
        .find(|&record| dma_record_load(record, SH_DMA_ALLOC_RECORD_LEN) == 0)
}
unsafe fn dma_query_sg_members(adapter: u64, list: u64) -> Option<(u64, u64)> {
    assert!(!CURRENT_THREAD_GUARD.with(|held| held.get()), "provider query under spin guard");
    assert_eq!((adapter, list), (7, 11));
    QUERIES.fetch_add(1, Ordering::Relaxed);
    Some((token(), core::ptr::addr_of!(CONTEXT) as u64))
}
unsafe fn dma_retire_sg_list(adapter: u64, list: u64) -> bool {
    assert!(!CURRENT_THREAD_GUARD.with(|held| held.get()), "provider retirement under spin guard");
    assert_eq!((adapter, list), (7, 11));
    let old = dma_allocation_record(FSD_SHARED_VADDR, 0).unwrap();
    assert_eq!(dma_record_load(old, SH_DMA_ALLOC_RECORD_LEN), DMA_RECORD_RESERVED,
        "effect before exact local reservation");
    assert_ne!(dma_shared_record(old).retirement_epoch(), 0);
    RETIRES.fetch_add(1, Ordering::Relaxed);
    if !RETIRE_SUCCEEDS.load(Ordering::Relaxed) { return false; }
    if INVALIDATE_ON_LAST_ALIAS.load(Ordering::Acquire)
        && RETIRED_ALIASES.fetch_add(1, Ordering::AcqRel) == 15 {
        // Fifteen aliases have already retired. The root frees this token on the
        // sixteenth success, before its reply reaches the caller.
        let _guard = HostedDmaAllocationGuard::acquire();
        TOKEN[0] = 0;
        TOKEN[2] = 8;
        let fresh = dma_allocation_record(FSD_SHARED_VADDR, 1).unwrap();
        begin_dma_allocation_record(fresh);
        dma_record_store(fresh, SH_DMA_ALLOC_RECORD_LOGICAL, 0x2000);
        dma_record_store(fresh, SH_DMA_ALLOC_RECORD_VA, 0x5000);
        dma_record_store(fresh, SH_DMA_ALLOC_RECORD_KIND, HOSTED_DMA_RECORD_KIND_MAP_TRANSFER);
        dma_record_store(fresh, SH_DMA_ALLOC_RECORD_SOURCE_VA, 0x6000);
        dma_record_store(fresh, SH_DMA_ALLOC_RECORD_MAP_REGISTER, token());
        dma_record_store(fresh, SH_DMA_ALLOC_RECORD_ADAPTER_ID, 8);
        dma_record_store(fresh, SH_DMA_ALLOC_RECORD_LEN, 64);
        write_volatile((FSD_SHARED_VADDR + SH_DMA_ALLOC_RECORD_COUNT) as *mut u64, 2);
    }
    true
}
"#;

const CASES: &str = r#"
struct FixtureMemory {
    _shared: Vec<u64>,
    source: Vec<u8>,
    bounce: Vec<u8>,
}

fn reset_with(kind: u64, write_to_device: u8) -> FixtureMemory {
    LOCKED.store(false, Ordering::Release);
    GATE_BUSY_OBSERVED.store(false, Ordering::Release);
    SERVICE_WAITS.store(0, Ordering::Release);
    HOSTED_DMA_GATE_WAIT_WORKER_SERVICE_ATTEMPTS.store(0, Ordering::Relaxed);
    HOSTED_DMA_GATE_WAIT_WORKER_ADMITTED.store(0, Ordering::Relaxed);
    HOSTED_DMA_GATE_WAIT_NESTED_WALLED.store(0, Ordering::Relaxed);
    CURRENT_THREAD_GUARD.with(|held| held.set(false));
    IRQ_CONTEXT.with(|active| active.set(false));
    IRQ_KIND.with(|kind| kind.set(nt_hosted_runtime::HostedIrqDispatchKind::InterruptService));
    IRQ_CLASS.with(|class| class.set(nt_hosted_runtime::HostedIrqTransactionClass::Interrupt));
    IRQ_DEPTH.with(|depth| depth.set(0));
    IRQ_SEQUENCE.with(|sequence| sequence.set(31));
    IRQ_PROTOCOL_FAULTS.store(0, Ordering::Relaxed);
    REFUSE_GATE_SERVICE.store(false, Ordering::Relaxed);
    RETIRE_SUCCEEDS.store(false, Ordering::Release);
    INVALIDATE_ON_LAST_ALIAS.store(false, Ordering::Release);
    RETIRED_ALIASES.store(0, Ordering::Relaxed);
    QUERIES.store(0, Ordering::Relaxed);
    RETIRES.store(0, Ordering::Relaxed);
    HOSTED_DMA_RECORD_CLEARED_COUNT.store(0, Ordering::Relaxed);
    HOSTED_DMA_RETIRE_NEXT_EPOCH.store(0, Ordering::Relaxed);
    HOSTED_DMA_PUT_SG_ENTER_COUNT.store(0, Ordering::Relaxed);
    HOSTED_DMA_PUT_SG_QUERY_FAILED_COUNT.store(0, Ordering::Relaxed);
    HOSTED_DMA_PUT_SG_RESERVE_FAILED_COUNT.store(0, Ordering::Relaxed);
    let mut shared = vec![0u64; 64];
    let source = vec![0x11u8; 64];
    let bounce = vec![0xA5u8; 64];
    let source_va = if kind == HOSTED_DMA_RECORD_KIND_COHERENT_MAP {
        bounce.as_ptr() as u64
    } else {
        source.as_ptr() as u64
    };
    unsafe {
        FSD_SHARED_VADDR = shared.as_mut_ptr() as u64;
        TOKEN[0] = 0x4D41_5052_4547_3031;
        TOKEN[2] = 7;
        CONTEXT[2] = 17; // MDL
        CONTEXT[3] = source_va; // exact current VA
        CONTEXT[4] = 31; // length
        CONTEXT[5] = write_to_device as u64;
        let row = dma_allocation_record(FSD_SHARED_VADDR, 0).unwrap();
        dma_record_store(row, SH_DMA_ALLOC_RECORD_LOGICAL, 0x1000);
        dma_record_store(row, SH_DMA_ALLOC_RECORD_LEN, 64);
        dma_record_store(row, SH_DMA_ALLOC_RECORD_VA, bounce.as_ptr() as u64);
        dma_record_store(row, SH_DMA_ALLOC_RECORD_KIND, kind);
        dma_record_store(row, SH_DMA_ALLOC_RECORD_SOURCE_VA, source_va);
        dma_record_store(row, SH_DMA_ALLOC_RECORD_MAP_REGISTER, token());
        dma_record_store(row, SH_DMA_ALLOC_RECORD_ADAPTER_ID, 7);
        write_volatile((FSD_SHARED_VADDR + SH_DMA_ALLOC_RECORD_COUNT) as *mut u64, 1);
    }
    FixtureMemory { _shared: shared, source, bounce }
}

fn reset() -> FixtureMemory {
    reset_with(HOSTED_DMA_RECORD_KIND_MAP_TRANSFER, 1)
}

#[test]
fn contended_put_sg_retains_its_graph_until_the_map_transfer_gate_releases() {
    assert_contended_put_sg(nt_hosted_runtime::HostedIrqDispatchKind::InterruptService,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt);
}

#[test]
fn contended_dpc_put_sg_retains_its_graph_until_the_map_transfer_gate_releases() {
    assert_contended_put_sg(nt_hosted_runtime::HostedIrqDispatchKind::DeferredProcedure,
        nt_hosted_runtime::HostedIrqTransactionClass::Dpc);
}

#[test]
fn contended_typed_provider_import_from_irq_retains_graph_until_gate_release() {
    assert_contended_put_sg(nt_hosted_runtime::HostedIrqDispatchKind::ProviderImport,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt);
}

#[test]
fn contended_typed_provider_import_from_dpc_retains_graph_until_gate_release() {
    assert_contended_put_sg(nt_hosted_runtime::HostedIrqDispatchKind::ProviderImport,
        nt_hosted_runtime::HostedIrqTransactionClass::Dpc);
}

fn assert_contended_put_sg(kind: nt_hosted_runtime::HostedIrqDispatchKind,
    class: nt_hosted_runtime::HostedIrqTransactionClass) {
    let _memory = reset();
    RETIRE_SUCCEEDS.store(true, Ordering::Release);
    // A different map-transfer lane holds the shared-record gate. The IRQ callback
    // may query its exact SG graph but must neither spin forever nor return void
    // before its local reservation and root retirement are complete.
    LOCKED.store(true, Ordering::Release);
    let worker = std::thread::spawn(move || {
        IRQ_CONTEXT.with(|active| active.set(true));
        IRQ_KIND.with(|actual| actual.set(kind));
        IRQ_CLASS.with(|actual| actual.set(class));
        s_dma_put_scatter_gather_list(7, 11, 0)
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while QUERIES.load(Ordering::Acquire) == 0 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(QUERIES.load(Ordering::Acquire), 1, "the exact SG query must enter");
    while !GATE_BUSY_OBSERVED.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(GATE_BUSY_OBSERVED.load(Ordering::Acquire), "PutSG must observe the busy local gate");
    while SERVICE_WAITS.load(Ordering::Acquire) == 0
        && !worker.is_finished() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    if SERVICE_WAITS.load(Ordering::Acquire) == 0 {
        LOCKED.store(false, Ordering::Release);
        let result = worker.join();
        panic!("{kind:?}/{class:?} failed to publish the exact gate wait; native wall={}, worker returned normally={}",
            IRQ_PROTOCOL_FAULTS.load(Ordering::Acquire), result.is_ok());
    }
    assert_eq!(SERVICE_WAITS.load(Ordering::Acquire), 1,
        "one entered IRQ callback must publish a no-effect gate wait");
    assert_eq!(HOSTED_DMA_GATE_WAIT_WORKER_SERVICE_ATTEMPTS.load(Ordering::Relaxed), 1);
    assert_eq!(HOSTED_DMA_GATE_WAIT_WORKER_ADMITTED.load(Ordering::Relaxed), 0);
    assert_eq!(RETIRES.load(Ordering::Acquire), 0, "no root effect before gate admission");
    assert!(!worker.is_finished(), "void PutSG cannot lose the SG owner on Busy");
    LOCKED.store(false, Ordering::Release);
    worker.join().expect("the retained IRQ callback must complete after gate release");
    assert_eq!(HOSTED_DMA_GATE_WAIT_WORKER_ADMITTED.load(Ordering::Relaxed), 1,
        "worker admission is counted only after the gate CAS succeeds");
    assert_eq!(RETIRES.load(Ordering::Acquire), 1, "root SG retirement enters exactly once");
    assert_eq!(HOSTED_DMA_RECORD_CLEARED_COUNT.load(Ordering::Acquire), 1);
    let row = unsafe { dma_allocation_record(FSD_SHARED_VADDR, 0).unwrap() };
    assert_eq!(unsafe { dma_record_load(row, SH_DMA_ALLOC_RECORD_LEN) }, 0);
}

fn assert_busy_dispatch_walls_without_gate_service(
    kind: nt_hosted_runtime::HostedIrqDispatchKind,
    class: nt_hosted_runtime::HostedIrqTransactionClass, depth: u8, sequence: u64,
) {
    let _memory = reset();
    LOCKED.store(true, Ordering::Release);
    REFUSE_GATE_SERVICE.store(true, Ordering::Release);
    IRQ_CONTEXT.with(|active| active.set(true));
    IRQ_KIND.with(|actual| actual.set(kind));
    IRQ_CLASS.with(|actual| actual.set(class));
    IRQ_DEPTH.with(|actual| actual.set(depth));
    IRQ_SEQUENCE.with(|actual| actual.set(sequence));

    // Invoke the actual Rust admission helper so the fixture can observe the nonreturning
    // worker wall as an unwind. Sending a DmaGateWait to the stub broker instead also
    // unwinds, making the historical failure deterministic without hanging on a busy gate.
    let result = std::panic::catch_unwind(|| unsafe {
        HostedDmaAllocationGuard::acquire_for_put_sg(7, 11, 1)
    });
    assert!(result.is_err());
    assert!(GATE_BUSY_OBSERVED.load(Ordering::Acquire));
    assert_eq!(SERVICE_WAITS.load(Ordering::Acquire), 0,
        "nested or stale dispatch {kind:?} at depth {depth} must not send a gate wait");
    assert_eq!(IRQ_PROTOCOL_FAULTS.load(Ordering::Acquire), 1);
    assert_eq!(HOSTED_DMA_GATE_WAIT_WORKER_SERVICE_ATTEMPTS.load(Ordering::Relaxed), 0);
    assert_eq!(HOSTED_DMA_GATE_WAIT_WORKER_ADMITTED.load(Ordering::Relaxed), 0);
    assert_eq!(RETIRES.load(Ordering::Acquire), 0);
    assert!(LOCKED.load(Ordering::Acquire), "the contender must preserve the original holder");
}

#[test]
fn freshly_entered_cross_lane_nested_dispatch_at_depth_zero_keeps_the_native_wall() {
    use nt_hosted_runtime::HostedIrqDispatchKind::*;
    for kind in [ProviderCallback, ClassServiceCallback, IrpDispatch] {
        assert_busy_dispatch_walls_without_gate_service(kind,
            nt_hosted_runtime::HostedIrqTransactionClass::Interrupt, 0, 31);
    }
}

#[test]
fn same_lane_nested_dispatch_at_depth_one_keeps_the_native_wall() {
    assert_busy_dispatch_walls_without_gate_service(
        nt_hosted_runtime::HostedIrqDispatchKind::ProviderCallback,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt, 1, 31,
    );
    assert_busy_dispatch_walls_without_gate_service(
        nt_hosted_runtime::HostedIrqDispatchKind::ProviderImport,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt, 1, 31,
    );
}

#[test]
fn typed_provider_import_in_callback_transaction_keeps_native_wall() {
    assert_busy_dispatch_walls_without_gate_service(
        nt_hosted_runtime::HostedIrqDispatchKind::ProviderImport,
        nt_hosted_runtime::HostedIrqTransactionClass::Callback, 0, 31,
    );
}

#[test]
fn stale_depth_zero_dispatch_sequence_cannot_publish_a_gate_wait() {
    assert_busy_dispatch_walls_without_gate_service(
        nt_hosted_runtime::HostedIrqDispatchKind::InterruptService,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt, 0, 32,
    );
    assert_busy_dispatch_walls_without_gate_service(
        nt_hosted_runtime::HostedIrqDispatchKind::ProviderImport,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt, 0, 32,
    );
}

#[test]
fn uncertain_retirement_keeps_the_claim_and_refuses_replay() {
    let mut memory = reset_with(HOSTED_DMA_RECORD_KIND_MAP_TRANSFER, 0);
    s_dma_put_scatter_gather_list(7, 11, 0);
    assert_eq!(QUERIES.load(Ordering::Relaxed), 1);
    assert_eq!(RETIRES.load(Ordering::Relaxed), 1);
    assert_eq!(HOSTED_DMA_RECORD_CLEARED_COUNT.load(Ordering::Relaxed), 0);
    assert_eq!(HOSTED_DMA_PUT_SG_ENTER_COUNT.load(Ordering::Relaxed), 1);
    assert_eq!(HOSTED_DMA_PUT_SG_QUERY_FAILED_COUNT.load(Ordering::Relaxed), 0);
    let row = unsafe { dma_allocation_record(FSD_SHARED_VADDR, 0).unwrap() };
    assert_eq!(unsafe { dma_record_load(row, SH_DMA_ALLOC_RECORD_LEN) }, DMA_RECORD_RESERVED);
    assert_eq!(unsafe { dma_record_load(row, SH_DMA_ALLOC_RECORD_PENDING_EXTENT) }, 64);
    assert_ne!(unsafe { dma_shared_record(row).retirement_epoch() }, 0);
    assert!(!LOCKED.load(Ordering::Acquire));

    // A second entry cannot replay the uncertain provider effect.
    let source_after_first = memory.source.clone();
    memory.bounce.fill(0x5A);
    s_dma_put_scatter_gather_list(7, 11, 0);
    assert_eq!(RETIRES.load(Ordering::Relaxed), 1);
    assert_eq!(HOSTED_DMA_PUT_SG_ENTER_COUNT.load(Ordering::Relaxed), 2);
    assert_eq!(HOSTED_DMA_PUT_SG_RESERVE_FAILED_COUNT.load(Ordering::Relaxed), 1);
    assert_eq!(unsafe { dma_record_load(row, SH_DMA_ALLOC_RECORD_LEN) }, DMA_RECORD_RESERVED);
    assert_eq!(memory.source, source_after_first,
        "duplicate PutSG must not copy bytes after an uncertain retirement");
}

#[test]
fn device_to_memory_put_copies_exact_bounce_bytes_before_retirement() {
    let mut memory = reset_with(HOSTED_DMA_RECORD_KIND_MAP_TRANSFER, 0);
    let source_va = memory.source.as_ptr() as u64;
    assert_eq!(s_dma_flush_adapter_buffers(7, 17, token(), source_va, 31, 0), 1,
        "the production flush must find a published active map");
    assert_eq!(&memory.source[..31], &memory.bounce[..31]);
    memory.source.fill(0x11);

    RETIRE_SUCCEEDS.store(true, Ordering::Release);
    s_dma_put_scatter_gather_list(7, 11, 0);

    assert_eq!(&memory.source[..31], &memory.bounce[..31],
        "PutSG must copy the completed device bytes before retiring its exact map");
    assert_eq!(memory.source[31], 0x11, "copyback must respect the requested length");
    assert_eq!(RETIRES.load(Ordering::Relaxed), 1);
}

#[test]
fn write_to_device_and_coherent_maps_do_not_copy_back() {
    let write_memory = reset();
    let source_va = write_memory.source.as_ptr() as u64;
    assert_eq!(s_dma_flush_adapter_buffers(7, 17, token(), source_va, 31, 1), 1);
    RETIRE_SUCCEEDS.store(true, Ordering::Release);
    s_dma_put_scatter_gather_list(7, 11, 1);
    assert!(write_memory.source.iter().all(|byte| *byte == 0x11));
    assert!(write_memory.bounce.iter().all(|byte| *byte == 0xA5));

    let coherent_memory = reset_with(HOSTED_DMA_RECORD_KIND_COHERENT_MAP, 0);
    let coherent_va = coherent_memory.bounce.as_ptr() as u64;
    assert_eq!(s_dma_flush_adapter_buffers(7, 17, token(), coherent_va, 31, 0), 1);
    RETIRE_SUCCEEDS.store(true, Ordering::Release);
    s_dma_put_scatter_gather_list(7, 11, 0);
    assert!(coherent_memory.source.iter().all(|byte| *byte == 0x11));
    assert!(coherent_memory.bounce.iter().all(|byte| *byte == 0xA5));
}

#[test]
fn successful_retirement_clears_its_claim_once() {
    let _shared = reset();
    RETIRE_SUCCEEDS.store(true, Ordering::Relaxed);
    s_dma_put_scatter_gather_list(7, 11, 0);
    assert_eq!(QUERIES.load(Ordering::Relaxed), 1);
    assert_eq!(RETIRES.load(Ordering::Relaxed), 1);
    assert_eq!(HOSTED_DMA_RECORD_CLEARED_COUNT.load(Ordering::Relaxed), 1);
    assert_eq!(HOSTED_DMA_PUT_SG_ENTER_COUNT.load(Ordering::Relaxed), 1);
    assert_eq!(HOSTED_DMA_PUT_SG_RESERVE_FAILED_COUNT.load(Ordering::Relaxed), 0);
    let row = unsafe { dma_allocation_record(FSD_SHARED_VADDR, 0).unwrap() };
    assert_eq!(unsafe { dma_record_load(row, SH_DMA_ALLOC_RECORD_LEN) }, 0);
    assert_eq!(unsafe { dma_shared_record(row).retirement_epoch() }, 0);
    assert!(!LOCKED.load(Ordering::Acquire));
}

#[test]
fn sixteenth_alias_retirement_clears_only_pre_effect_row_after_token_invalidation() {
    let _shared = reset();
    RETIRE_SUCCEEDS.store(true, Ordering::Release);
    INVALIDATE_ON_LAST_ALIAS.store(true, Ordering::Release);
    RETIRED_ALIASES.store(15, Ordering::Release);
    s_dma_put_scatter_gather_list(7, 11, 0);

    assert_eq!(RETIRED_ALIASES.load(Ordering::Acquire), 16);
    assert_eq!(RETIRES.load(Ordering::Relaxed), 1);
    let old = unsafe { dma_allocation_record(FSD_SHARED_VADDR, 0).unwrap() };
    let fresh = unsafe { dma_allocation_record(FSD_SHARED_VADDR, 1).unwrap() };
    assert_eq!(unsafe { dma_record_load(old, SH_DMA_ALLOC_RECORD_LEN) }, 0,
        "the authenticated claim must clear without rereading an invalidated token");
    assert_eq!(unsafe { dma_shared_record(old).retirement_epoch() }, 0);
    assert_eq!(unsafe { dma_record_load(fresh, SH_DMA_ALLOC_RECORD_LEN) }, 64,
        "a row published after the root effect must remain live");
    assert_eq!(unsafe { dma_record_load(fresh, SH_DMA_ALLOC_RECORD_ADAPTER_ID) }, 8);
    assert_eq!(HOSTED_DMA_RECORD_CLEARED_COUNT.load(Ordering::Relaxed), 1);
    assert!(!LOCKED.load(Ordering::Acquire));
}
"#;
