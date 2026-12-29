//! Execute the native holder readiness and service against the entered physical slot.
//! The actual retained IRP READY selector, holder policy and terminal/ACK body run here.
//! Native driver memory, canonical manager publication, guard admission and terminal
//! consumer are controlled fixture boundaries. An occupied slot cannot claim new work.

const BLOCK: &str = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

#[test]
fn an_exact_entered_foreground_terminal_can_release_the_blocked_batch_slot() {
    let policy = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/outer_native_io.rs");
    let mut fixture = format!("{SUPPORT}\n#[path={policy:?}] mod outer_native_io;\n");
    for marker in ["unsafe fn nested_irp_completion_ready_exact(",
        "unsafe fn nested_device_control_completion_ready_exact("] {
        fixture.push_str(block(DRIVER, marker));
        fixture.push('\n');
    }
    for marker in ["unsafe fn pending_settleable_for_holder(", "fn sector_ahead_of_holder(", "pub(super) unsafe fn background_holder_ready(",
        "unsafe fn observe_holder_settle(", "unsafe fn poll_pending(",
        "fn trace_holder_foreground_settled(", "fn trace_holder_parked_retry_parent(",
        "pub(super) unsafe fn service_background_holder("] {
        fixture.push_str(&block(BLOCK, marker).replace("pub(super) ", ""));
        fixture.push('\n');
    }
    fixture.push_str("impl WorkClaim {\n");
    fixture.push_str(block(BLOCK, "fn census_kind(&self)"));
    fixture.push_str("\n}\n");
    for marker in ["static HOLDER_SETTLE_POLLS:", "static HOLDER_SETTLE_PROGRESS:",
        "static HOLDER_VISIBLE_BEFORE_PUMP:", "static HOLDER_OTHER_PUMP_BETWEEN:",
        "static HOLDER_LAST_PUMP:", "static HOLDER_GUARD_BUSY:", "static HOLDER_STEP_NONE:",
        "static HOLDER_CLAIM_MISS:", "static HOLDER_DISPATCH_ZERO:",
        "static HOLDER_FOREGROUND_SETTLED_TRACE_N:"] {
        fixture.push_str(BLOCK.lines().find(|line| line.starts_with(marker)).unwrap());
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("nt-batch-foreground-terminal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let built = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&source).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(built.status.success(), "foreground terminal fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "foreground terminal holder fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, AtomicBool, Ordering};
use outer_native_io::BackgroundHolderScope;
const IO_MANAGER_COMPONENT_ID: u64 = 9;
const IRP: u64 = 702587930148864;
const TICKET: u64 = 7;
const PDO: u64 = 1099511627858;
const DRIVER: u64 = 11;
const TID: u64 = 13;
static SERVICE_ACTIVE: AtomicBool = AtomicBool::new(false);
static ROUTE: AtomicBool = AtomicBool::new(true);
static RESERVE: AtomicBool = AtomicBool::new(true);
static ENTERABLE: AtomicBool = AtomicBool::new(true);
static SECTOR: AtomicBool = AtomicBool::new(false);
static SECTOR_KNOWN: AtomicBool = AtomicBool::new(true);
/// A driver's registry write waits for the reserve that the holder has.
static WRITE_WAITS: AtomicBool = AtomicBool::new(false);
static RUNNING_LANE: AtomicBool = AtomicBool::new(false);
static NATIVE_PENDING_IRP: AtomicU64 = AtomicU64::new(0);
static IO_MANAGER_PUMPS: AtomicU64 = AtomicU64::new(0);
static COPIES: AtomicU64 = AtomicU64::new(0);
static ACKS: AtomicU64 = AtomicU64::new(0);
static SETTLED: AtomicU64 = AtomicU64::new(0);
static DISPATCHED: AtomicU64 = AtomicU64::new(0);
static ACK_REFUSED: AtomicBool = AtomicBool::new(false);
static BAD_IDENTITY: AtomicBool = AtomicBool::new(false);
static PUBLISHED: AtomicU64 = AtomicU64::new(0);
static HEAD: AtomicU64 = AtomicU64::new(1);
static NODE_LINK: u64 = 0;
static NODE_STATE: AtomicU64 = AtomicU64::new(0x100);
static NODE_CANONICAL: AtomicU64 = AtomicU64::new(IRP);
const HOSTED_IRP_READY: u64 = 3;
const FSD_PENDING_IRP_HEAD_OFF: u64 = 0;
const POOL_FREE_LIST_MAX: usize = 32;
fn hosted_irp_state_kind(state: u64) -> u64 { state & 0xff }
#[derive(Clone, Copy)] struct ExecVaWindow { data_va: u64 }
impl ExecVaWindow {
    fn try_for_instance(index: usize) -> Option<Self> {
        (index == 0).then_some(Self { data_va: (&HEAD as *const AtomicU64) as u64 })
    }
}
fn pending_irp_node_exec_va(_: ExecVaWindow, node: u64) -> Option<u64> {
    (node == 1).then_some((&NODE_LINK as *const u64) as u64)
}
fn pending_irp_owner_state(_: u64) -> &'static AtomicU64 { &NODE_STATE }
fn pending_irp_canonical_id(_: u64) -> &'static AtomicU64 { &NODE_CANONICAL }
unsafe fn read_volatile<T: Copy>(address: *const T) -> T { std::ptr::read_volatile(address) }
#[derive(Clone, Copy)] struct DriverInstance { ready: bool }
fn instance_by_driver_id(id: u64) -> Option<(usize, DriverInstance)> {
    (id == DRIVER).then_some((0, DriverInstance { ready: true }))
}
fn instance(index: usize) -> Option<DriverInstance> { (index == 0).then_some(DriverInstance { ready: true }) }
fn instance_domain_identity(_: DriverInstance) -> Option<u64> { Some(1) }
fn hosted_completion_storage_instance(index: usize) -> usize { index }
struct NativeServiceGuard;
impl NativeServiceGuard {
    fn enter() -> Option<Self> {
        SERVICE_ACTIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok().map(|_| Self)
    }
}
impl Drop for NativeServiceGuard { fn drop(&mut self) { SERVICE_ACTIVE.store(false, Ordering::Release); } }
#[derive(Clone, Copy)] struct Id(u64);
impl Id { fn raw(self) -> u64 { self.0 } }
use Id as IrpId;
pub mod major {
    pub const IRP_MJ_INTERNAL_DEVICE_CONTROL: u8 = 15;
    pub const IRP_MJ_DEVICE_CONTROL: u8 = 14;
}
mod nt_io_abi { pub use crate::major; }
mod nt_status {
    #[derive(Clone, Copy)] pub struct NtStatus(pub i32);
    impl NtStatus { pub fn is_success(self) -> bool { self.0 >= 0 } }
}
mod completion_retry { pub fn retried<T, E>(value: Result<T, E>) -> Result<T, E> { value } }
#[derive(Clone, Copy)] struct Stack { driver_id: Id }
struct Irp { file_id: Option<Id>, origin_major: u8 }
impl Irp { fn current_stack(&self) -> Option<Stack> { Some(Stack { driver_id: Id(DRIVER) }) } }
struct Completion {
    client_id: u64, driver_id: u64, completion_driver_id: u64,
    device_id: u64, completion_device_id: u64, requestor_tid: u64, major: u8, status: u32,
}
struct Manager;
static mut MANAGER: Manager = Manager;
fn io_manager_mut() -> &'static mut Manager { unsafe { &mut *core::ptr::addr_of_mut!(MANAGER) } }
impl Manager {
    fn irp(&self, id: IrpId) -> Option<Irp> {
        (id.raw() == IRP && NATIVE_PENDING_IRP.load(Ordering::Acquire) == IRP)
            .then_some(Irp { file_id: None, origin_major: major::IRP_MJ_INTERNAL_DEVICE_CONTROL })
    }
    fn completed_irp(&self, id: IrpId) -> Option<Completion> {
        (id.raw() == IRP && PUBLISHED.load(Ordering::Acquire) == IRP).then(|| Completion {
            client_id: IO_MANAGER_COMPONENT_ID, driver_id: DRIVER, completion_driver_id: DRIVER,
            device_id: PDO, completion_device_id: if BAD_IDENTITY.load(Ordering::Acquire) { PDO + 1 } else { PDO },
            requestor_tid: TID, major: major::IRP_MJ_INTERNAL_DEVICE_CONTROL, status: 0,
        })
    }
}
// This is the existing canonical manager publication boundary. The real READY scan above
// is exercised without calling it. Once the holder owns a guard, poll_pending may pump.
unsafe fn completed_device_control_irp_exact(id: u64) -> Option<Completion> {
    assert!(SERVICE_ACTIVE.load(Ordering::Acquire));
    IO_MANAGER_PUMPS.fetch_add(1, Ordering::Relaxed);
    if hosted_irp_state_kind(NODE_STATE.load(Ordering::Acquire)) == HOSTED_IRP_READY
        && NODE_CANONICAL.load(Ordering::Acquire) == IRP && id == IRP
    {
        PUBLISHED.store(IRP, Ordering::Release);
    }
    io_manager_mut().completed_irp(IrpId(id))
}
fn copy_completed_irp_output_exact(id: u64, offset: u64, packet: &mut [u8]) -> Result<usize, ()> {
    assert_eq!((id, offset, packet.len()), (IRP, 0, 512));
    assert!(SERVICE_ACTIVE.load(Ordering::Acquire));
    COPIES.fetch_add(1, Ordering::Relaxed);
    packet.fill(0xaa);
    Ok(packet.len())
}
fn acknowledge_completed_irp_strict(id: u64) -> Result<(), ()> {
    assert_eq!(id, IRP);
    assert!(SERVICE_ACTIVE.load(Ordering::Acquire));
    ACKS.fetch_add(1, Ordering::Relaxed);
    if ACK_REFUSED.load(Ordering::Acquire) { return Err(()); }
    PUBLISHED.store(0, Ordering::Release);
    NODE_STATE.store(0x100, Ordering::Release);
    Ok(())
}
#[derive(Clone, Copy)] struct Scsi { pdo: Id }
mod native_disk_relation {
    use super::*;
    #[derive(Clone, Copy)] pub struct NativeStorageRoute { pub(super) driver_id: Id, pub(super) scsi: Scsi }
    pub fn native_storage_route() -> Option<NativeStorageRoute> {
        ROUTE.load(Ordering::Acquire).then_some(NativeStorageRoute { driver_id: Id(DRIVER), scsi: Scsi { pdo: Id(PDO) } })
    }
}
unsafe fn registry_storage_route() -> Option<(native_disk_relation::NativeStorageRoute, Option<()>)> {
    native_disk_relation::native_storage_route().map(|route| (route, None))
}
mod registry_mutation_work {
    pub fn provider_write_awaits_reserve() -> bool {
        crate::WRITE_WAITS.load(crate::Ordering::Acquire)
    }
}
mod mounted_volume {
    pub fn mounted_sector_claimable() -> Option<bool> {
        use super::*;
        SECTOR_KNOWN.load(Ordering::Acquire).then(|| SECTOR.load(Ordering::Acquire))
    }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub fn running_lane() -> Option<()> {
        crate::RUNNING_LANE.load(crate::Ordering::Acquire).then_some(())
    }
}}}}
mod writable_fs { pub mod native_snapshot_io {
    use super::super::*;
    pub fn background_owner_holds_reserve() -> bool { RESERVE.load(Ordering::Acquire) }
    pub fn background_outer_io_queued() -> bool { ENTERABLE.load(Ordering::Acquire) }
    pub fn claim_background_snapshot_io() -> Option<SnapshotClaim> {
        ENTERABLE.load(Ordering::Acquire).then_some(SnapshotClaim(6))
    }
}}
struct SnapshotClaim(usize);
impl SnapshotClaim { fn is_background(&self) -> bool { self.0 == 6 } fn owner_index(&self) -> usize { self.0 } }
enum SectorClaim { Create(()), Overlay(()), Read(()), Directory(()) }
#[allow(dead_code)]
enum WorkClaim { Sector(SectorClaim), Snapshot(SnapshotClaim), DiskFile { mount: u64 } }
const NATIVE_DISK_FILE_KIND: usize = 11;
struct DispatchProgress;
impl DispatchProgress { fn progress(self) -> usize { 1 } }
fn dispatch_claim(_: native_disk_relation::NativeStorageRoute, claim: WorkClaim, _: Option<()>) -> DispatchProgress {
    assert!(unsafe { (&*core::ptr::addr_of!(PENDING)).is_none() });
    assert!(matches!(claim, WorkClaim::Snapshot(SnapshotClaim(6))));
    DISPATCHED.fetch_add(1, Ordering::Relaxed);
    DispatchProgress
}
struct Command;
fn packet_capacity(_: &Command) -> Option<usize> { Some(512) }
struct Terminal { status: nt_status::NtStatus, packet: Vec<u8> }
struct Stage { terminal_at: Option<u64> }
impl Stage { fn complete(self, _: Option<u64>, _: Option<u64>) -> Option<Self> { Some(self) } }
struct Ticket { sequence: u64 }
struct Pending {
    claim: WorkClaim, ticket: Ticket, route: native_disk_relation::NativeStorageRoute,
    command: Command, irp: IrpId, requestor_tid: u64, terminal: Option<Terminal>,
    started_ticks: u64, dispatch_returned_ticks: u64, terminal_ticks: u64, stage: Option<Stage>,
}
static mut PENDING: Option<Pending> = None;
fn diagnostic_time_100ns() -> Option<u64> { Some(100) }
fn disk_census_ticks() -> u64 { 1 }
struct Phase;
impl Phase { fn record(&self, _: u64, _: u64) {} }
static NATIVE_DISPATCH_TERMINAL_PHASE: Phase = Phase;
static NATIVE_DISPATCH_RETURN_TERMINAL_PHASE: Phase = Phase;
fn observe_native_block_stage(_: Stage) {}
fn settle(pending: Pending, terminal: Terminal) {
    assert_eq!((pending.irp.raw(), pending.ticket.sequence, terminal.status.0), (IRP, TICKET, 0));
    assert_eq!(terminal.packet, vec![0xaa; 512]);
    SETTLED.fetch_add(1, Ordering::Relaxed);
}
fn reset() {
    for counter in [&IO_MANAGER_PUMPS, &COPIES, &ACKS, &SETTLED, &DISPATCHED, &PUBLISHED,
        &HOLDER_SETTLE_POLLS, &HOLDER_SETTLE_PROGRESS, &HOLDER_VISIBLE_BEFORE_PUMP,
        &HOLDER_OTHER_PUMP_BETWEEN, &HOLDER_LAST_PUMP, &HOLDER_GUARD_BUSY,
        &HOLDER_STEP_NONE, &HOLDER_CLAIM_MISS, &HOLDER_DISPATCH_ZERO,
        &HOLDER_FOREGROUND_SETTLED_TRACE_N] {
        counter.store(0, Ordering::Relaxed);
    }
    serial_records::RECORDS.lock().unwrap().clear();
    for flag in [&SERVICE_ACTIVE, &SECTOR, &ACK_REFUSED, &BAD_IDENTITY, &RUNNING_LANE,
        &WRITE_WAITS] { flag.store(false, Ordering::Release); }
    for flag in [&ROUTE, &RESERVE, &ENTERABLE, &SECTOR_KNOWN] { flag.store(true, Ordering::Release); }
    NODE_CANONICAL.store(IRP, Ordering::Release);
    NODE_STATE.store(0x100, Ordering::Release);
    // The actual recorded foreground class: source=Fat, WorkClaim::Sector(Create), ticket=7.
    unsafe { PENDING = Some(Pending {
        claim: WorkClaim::Sector(SectorClaim::Create(())), ticket: Ticket { sequence: TICKET },
        route: native_disk_relation::native_storage_route().unwrap(), command: Command,
        irp: IrpId(IRP), requestor_tid: TID, terminal: None,
        started_ticks: 1, dispatch_returned_ticks: 1, terminal_ticks: 0, stage: None,
    }); }
    NATIVE_PENDING_IRP.store(IRP, Ordering::Release);
}
mod serial_records {
    use super::*;
    pub(super) static RECORDS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    pub fn print_exact_line(args: std::fmt::Arguments<'_>) {
        assert_eq!(NATIVE_PENDING_IRP.load(Ordering::Acquire), 0);
        let record = args.to_string();
        if record.starts_with("[native-holder-parked-retry-parent]") {
            assert_eq!(DISPATCHED.load(Ordering::Relaxed), 1);
        } else {
            assert_eq!(SETTLED.load(Ordering::Relaxed), 1);
        }
        RECORDS.lock().unwrap().push(record);
    }
}
fn pending() -> &'static Pending { unsafe { (&*core::ptr::addr_of!(PENDING)).as_ref().unwrap() } }
fn foreground_receipts() -> Vec<String> { serial_records::RECORDS.lock().unwrap().clone() }
fn expect_foreground_receipt() {
    assert_eq!(foreground_receipts(), [format!(
        "[native-holder-foreground-settled] irp={IRP} ticket={TICKET} kind=0 progress=1")]);
}
fn expect_idle_effects() {
    for counter in [&IO_MANAGER_PUMPS, &COPIES, &ACKS, &SETTLED, &DISPATCHED] {
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }
    assert!(foreground_receipts().is_empty());
}
fn expect_settled_once() {
    assert!(unsafe { (&*core::ptr::addr_of!(PENDING)).is_none() });
    assert_eq!(NATIVE_PENDING_IRP.load(Ordering::Acquire), 0);
    assert_eq!(SETTLED.load(Ordering::Relaxed), 1);
    assert_eq!(COPIES.load(Ordering::Relaxed), 1);
    assert_eq!(ACKS.load(Ordering::Relaxed), 1);
    assert_eq!(DISPATCHED.load(Ordering::Relaxed), 0, "settlement cannot dispatch a new claim");
}
"#;

const CASES: &str = r#"
#[test]
fn exact_retained_ready_foreground_create_can_settle_before_manager_publication() {
    reset();
    NODE_STATE.store(0x100 | HOSTED_IRP_READY, Ordering::Release);
    assert_eq!(pending().claim.census_kind(), 0);
    assert_eq!(PUBLISHED.load(Ordering::Acquire), 0);
    assert!(unsafe { nested_device_control_completion_ready_exact(IRP) });
    expect_idle_effects();
    let ready = unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) };
    expect_idle_effects();
    let serviced = unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) };
    assert_eq!((ready, serviced), (true, 1), "exact READY foreground Create strands the reserve holder");
    expect_settled_once();
    expect_foreground_receipt();
    // The reserve owner may claim its own command on a later turn only.
    assert!(unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    assert_eq!(unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) }, 1);
    assert_eq!(DISPATCHED.load(Ordering::Relaxed), 1);
}
#[test]
fn exact_published_foreground_terminal_settles_even_with_a_queued_sector() {
    reset();
    PUBLISHED.store(IRP, Ordering::Release);
    SECTOR.store(true, Ordering::Release);
    assert!(unsafe { nested_device_control_completion_ready_exact(IRP) });
    let ready = unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) };
    let serviced = unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) };
    assert_eq!((ready, serviced), (true, 1));
    expect_settled_once();
    expect_foreground_receipt();
    assert!(!unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    assert_eq!(unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) }, 0);
    assert_eq!(DISPATCHED.load(Ordering::Relaxed), 0);
}
#[test]
fn nonterminal_or_foreign_ready_id_cannot_admit_foreground_settlement() {
    for ready_wrong_id in [false, true] {
        reset();
        if ready_wrong_id {
            NODE_STATE.store(0x100 | HOSTED_IRP_READY, Ordering::Release);
            NODE_CANONICAL.store(IRP + 1, Ordering::Release);
        }
        assert!(!unsafe { nested_device_control_completion_ready_exact(IRP) });
        assert!(!unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
        assert_eq!(unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) }, 0);
        expect_idle_effects();
        assert_eq!(pending().ticket.sequence, TICKET);
    }
}
#[test]
fn scoped_root_holder_enters_only_after_vacancy_and_known_sector() {
    reset();
    let scope = BackgroundHolderScope::ParkedTurn;
    SECTOR.store(true, Ordering::Release);
    assert!(!unsafe { background_holder_ready(scope) });
    assert_eq!(unsafe { service_background_holder(scope) }, 0);
    expect_idle_effects();
    PUBLISHED.store(IRP, Ordering::Release);
    assert!(unsafe { background_holder_ready(scope) });
    assert_eq!(unsafe { service_background_holder(scope) }, 1);
    expect_settled_once();
    expect_foreground_receipt();
    assert!(!unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    assert!(unsafe { background_holder_ready(scope) });
    assert_eq!(unsafe { service_background_holder(scope) }, 1);
    assert_eq!(DISPATCHED.load(Ordering::Relaxed), 1);
    assert!(SECTOR.load(Ordering::Acquire));
    assert_eq!(foreground_receipts().last().unwrap(),
        "[native-holder-parked-retry-parent] queued-sector=1 progress=1");
}
#[test]
fn a_driver_write_waiting_for_the_reserve_takes_the_holder_past_a_queued_sector() {
    // cdrom's DriverEntry wrote a registry value while a batch held the reserve and a process's
    // file open had a sector queued. The sector's owner runs only after DriverEntry returns.
    let scope = BackgroundHolderScope::YieldToOuter;
    reset();
    unsafe { PENDING = None; }
    NATIVE_PENDING_IRP.store(0, Ordering::Release);
    SECTOR.store(true, Ordering::Release);
    assert!(!unsafe { background_holder_ready(scope) }, "nobody waits: the sector goes first");
    assert_eq!(unsafe { service_background_holder(scope) }, 0);
    WRITE_WAITS.store(true, Ordering::Release);
    assert!(unsafe { background_holder_ready(scope) }, "the write and the sector wait for good");
    assert_eq!(unsafe { service_background_holder(scope) }, 1);
    assert_eq!(DISPATCHED.load(Ordering::Relaxed), 1);
    assert!(SECTOR.load(Ordering::Acquire), "the sector stays with its own owner");
    // The write is no reason to look past a volume that is borrowed, or a taken slot.
    reset();
    WRITE_WAITS.store(true, Ordering::Release);
    SECTOR_KNOWN.store(false, Ordering::Release);
    unsafe { PENDING = None; }
    NATIVE_PENDING_IRP.store(0, Ordering::Release);
    assert!(!unsafe { background_holder_ready(BackgroundHolderScope::ParkedTurn) });
    reset();
    WRITE_WAITS.store(true, Ordering::Release);
    SECTOR.store(true, Ordering::Release);
    assert!(!unsafe { background_holder_ready(scope) });
}
#[test]
fn scoped_root_holder_rechecks_known_sector_running_lane_and_reserve() {
    let scope = BackgroundHolderScope::ParkedTurn;
    for case in 0..6 {
        reset();
        unsafe { PENDING = None; }
        NATIVE_PENDING_IRP.store(0, Ordering::Release);
        SECTOR.store(true, Ordering::Release);
        match case {
            0 => SECTOR_KNOWN.store(false, Ordering::Release),
            1 => RUNNING_LANE.store(true, Ordering::Release),
            2 => RESERVE.store(false, Ordering::Release),
            3 => ROUTE.store(false, Ordering::Release),
            4 => ENTERABLE.store(false, Ordering::Release),
            _ => SERVICE_ACTIVE.store(true, Ordering::Release),
        }
        assert!(!unsafe { background_holder_ready(scope) });
        assert_eq!(unsafe { service_background_holder(scope) }, 0);
        expect_idle_effects();
    }
}
#[test]
fn wrong_published_identity_cannot_consume_the_slot_even_if_hint_is_ready() {
    reset();
    PUBLISHED.store(IRP, Ordering::Release);
    BAD_IDENTITY.store(true, Ordering::Release);
    assert!(unsafe { nested_device_control_completion_ready_exact(IRP) });
    assert!(unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    expect_idle_effects();
    assert_eq!(unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) }, 0);
    assert_eq!(IO_MANAGER_PUMPS.load(Ordering::Relaxed), 1);
    assert_eq!(pending().ticket.sequence, TICKET);
    assert!(pending().terminal.is_none());
    assert_eq!((COPIES.load(Ordering::Relaxed), ACKS.load(Ordering::Relaxed),
        SETTLED.load(Ordering::Relaxed), DISPATCHED.load(Ordering::Relaxed)), (0,0,0,0));
    assert!(foreground_receipts().is_empty());
}
#[test]
fn cached_exact_terminal_retries_ack_without_recopy_or_new_dispatch() {
    reset();
    PUBLISHED.store(IRP, Ordering::Release);
    ACK_REFUSED.store(true, Ordering::Release);
    // Use the existing exact slot owner's path to retain a validated terminal after ACK refusal.
    unsafe { let _guard = NativeServiceGuard::enter().unwrap(); assert_eq!(poll_pending(), 0); }
    assert!(pending().terminal.is_some());
    assert_eq!((COPIES.load(Ordering::Relaxed), ACKS.load(Ordering::Relaxed)), (1,1));
    assert!(foreground_receipts().is_empty());
    PUBLISHED.store(0, Ordering::Release);
    ACK_REFUSED.store(false, Ordering::Release);
    assert!(!unsafe { nested_device_control_completion_ready_exact(IRP) });
    let ready = unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) };
    let serviced = unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) };
    assert_eq!((ready, serviced), (true, 1));
    assert_eq!((COPIES.load(Ordering::Relaxed), ACKS.load(Ordering::Relaxed),
        SETTLED.load(Ordering::Relaxed), DISPATCHED.load(Ordering::Relaxed)), (1,2,1,0));
    expect_foreground_receipt();
}
#[test]
fn guard_or_absent_route_or_reserve_blocks_selection() {
    for gate in [&SERVICE_ACTIVE, &ROUTE, &RESERVE] {
        reset();
        NODE_STATE.store(0x100 | HOSTED_IRP_READY, Ordering::Release);
        gate.store(std::ptr::eq(gate, &SERVICE_ACTIVE), Ordering::Release);
        assert!(!unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
        assert_eq!(unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) }, 0);
        expect_idle_effects();
        assert_eq!(pending().ticket.sequence, TICKET);
    }
}
#[test]
fn existing_background_owner_can_settle_its_entered_slot() {
    reset();
    unsafe { (&mut *core::ptr::addr_of_mut!(PENDING)).as_mut().unwrap().claim = WorkClaim::Snapshot(SnapshotClaim(6)); }
    PUBLISHED.store(IRP, Ordering::Release);
    assert!(unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    assert_eq!(unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) }, 1);
    expect_settled_once();
    assert!(foreground_receipts().is_empty());
}
#[test]
fn successful_foreground_receipt_is_bounded_without_changing_settlement() {
    for previous_successes in [7, 8] {
        reset();
        HOLDER_FOREGROUND_SETTLED_TRACE_N.store(previous_successes, Ordering::Relaxed);
        PUBLISHED.store(IRP, Ordering::Release);
        assert_eq!(unsafe { service_background_holder(BackgroundHolderScope::YieldToOuter) }, 1);
        expect_settled_once();
        if previous_successes == 7 { expect_foreground_receipt(); }
        else { assert!(foreground_receipts().is_empty()); }
    }
}
"#;
