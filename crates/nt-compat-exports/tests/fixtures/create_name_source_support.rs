use std::sync::atomic::{AtomicU64, Ordering};
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_HANDLE: i32 = 0xc0000008u32 as i32;
const FSD_SERVICE_SOURCE_IRP_LABEL: u64 = 0x799;
const IO_MANAGER_COMPONENT_ID: u64 = 1;
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x80000011u32 as i32);
        pub const DELETE_PENDING: Self = Self(0xc0000056u32 as i32);
        pub const PENDING: Self = Self(0x103);
        pub const INVALID_HANDLE: Self = Self(super::STATUS_INVALID_HANDLE);
        pub fn raw(self) -> i32 {
            self.0
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedDomainIdentity(u64);
const DOMAIN: HostedDomainIdentity = HostedDomainIdentity(5);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DriverInstance {
    used: bool,
    exec_pool_va: u64,
    domain: HostedDomainIdentity,
    pml4: u64,
    pool_frame_base: u64,
}
const INST: DriverInstance = DriverInstance {
    used: true,
    exec_pool_va: 1,
    domain: DOMAIN,
    pml4: 9,
    pool_frame_base: 10,
};
fn instance(index: usize) -> Option<DriverInstance> {
    (index == 2).then_some(INST)
}
fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    inst.used.then_some(inst.domain)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileId(pub u64);
impl FileId {
    fn raw(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IrpId(pub u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientId(pub u64);
mod major {
    pub const IRP_MJ_CREATE: u8 = 0;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IrpState {
    Dispatched,
    Pending,
}
mod nt_io_manager {
    pub use crate::IrpState;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerRoute(u64);
impl PeerRoute {
    fn badge(self) -> u64 {
        self.0
    }
    fn endpoint(self) -> u64 {
        100
    }
    fn identity(self) -> RouteIdentity {
        RouteIdentity { lane: self.0 }
    }
}
struct RouteIdentity {
    lane: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneDispatchIdentity(u64, u64);
impl LaneDispatchIdentity {
    fn lane(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysicalSource {
    pub tcb: u64,
    pub pml4: u64,
    pub domain: runtime::PhysicalDomain,
}
const ROUTE: PeerRoute = PeerRoute(21);
const DISPATCH: LaneDispatchIdentity = LaneDispatchIdentity(21, 31);
const PHYSICAL: PhysicalSource = PhysicalSource {
    tcb: 41,
    pml4: 42,
    domain: runtime::PhysicalDomain::Hosted(DOMAIN),
};
const NAME: u64 = 0x1000;
const FILE: u64 = 0x2000;
const IRP: u64 = 0x3000;
const RAW: u64 = 0x4000;
const FILE_ID: FileId = FileId(77);
const BIND: u64 = 9;
const REPLY: u64 = 51;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedCreateSourceProof {
    route: PeerRoute,
    source: PhysicalSource,
    dispatch: LaneDispatchIdentity,
}
const ORIGIN: HostedCreateSourceProof = HostedCreateSourceProof {
    route: ROUTE,
    source: PHYSICAL,
    dispatch: DISPATCH,
};
#[derive(Clone, Copy)]
pub struct PumpChannel {
    pub shared_va: u64,
    pub tcb: u64,
    pub pml4: u64,
    pub fault_ep: u64,
}
const CHANNEL: PumpChannel = PumpChannel {
    shared_va: 61,
    tcb: 41,
    pml4: 42,
    fault_ep: 100,
};
mod spawn_hosts {
    pub use crate::PumpChannel;
    pub mod shared_ingress {
        pub mod owner {
            pub use crate::runtime;
        }
    }
}
pub mod runtime {
    use super::*;
    pub use crate::{LaneDispatchIdentity, PeerRoute, PhysicalSource};
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum PhysicalDomain {
        Hosted(HostedDomainIdentity),
    }
    pub unsafe fn channel_route(_: &PumpChannel) -> Result<Option<PeerRoute>, ()> {
        Ok(Some(CURRENT.route))
    }
    pub unsafe fn physical_source(_: PeerRoute) -> Result<PhysicalSource, ()> {
        Ok(CURRENT.source)
    }
    pub unsafe fn dispatch(_: PeerRoute) -> Result<LaneDispatchIdentity, ()> {
        Ok(CURRENT.dispatch)
    }
    pub unsafe fn current_reply(_: PeerRoute) -> Result<u64, ()> {
        Ok(CURRENT.reply)
    }
    pub unsafe fn stored_reply_acknowledged(
        _: PeerRoute,
        _: LaneDispatchIdentity,
        reply: u64,
    ) -> Result<bool, ()> {
        if reply != CURRENT.reply || CURRENT.uncertain {
            return Err(());
        }
        Ok(CURRENT.acked)
    }
    pub unsafe fn stored_current_message(_: PeerRoute) -> Result<Message, ()> {
        Ok(CURRENT.message)
    }
}
#[derive(Clone, Copy)]
struct Message {
    badge: u64,
    info: u64,
    words: [u64; 4],
}
impl Message {
    fn badge(self) -> u64 {
        self.badge
    }
    fn info(self) -> u64 {
        self.info
    }
    fn message_len(self) -> Option<usize> {
        Some(4)
    }
    fn word(self, index: usize) -> Option<u64> {
        self.words.get(index).copied()
    }
}
#[derive(Clone, Copy)]
struct Current {
    route: PeerRoute,
    source: PhysicalSource,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    uncertain: bool,
    acked: bool,
    message: Message,
}
static mut CURRENT: Current = Current {
    route: ROUTE,
    source: PHYSICAL,
    dispatch: DISPATCH,
    reply: REPLY,
    uncertain: false,
    acked: false,
    message: Message {
        badge: ROUTE.0,
        info: (FSD_SERVICE_SOURCE_IRP_LABEL << 12) | 4,
        words: [3, NAME, 0, 0],
    },
};
#[derive(Clone, Copy)]
struct Transfer {
    shared_va: u64,
    transfer_id: u64,
    source_instance: usize,
    source_domain: Option<HostedDomainIdentity>,
    source_registered: bool,
    file_create: Option<(FileId, HostedDomainIdentity)>,
    create_registration: Option<HostedCreateSourceProof>,
}
struct Transfers {
    active: Option<Transfer>,
}
impl Transfers {
    fn active(&self) -> Option<&Transfer> {
        self.active.as_ref()
    }
}
static mut ACTIVE_HOSTED_IRP_TRANSFERS: Option<Transfers> = None;
struct HostedDriverCaller {
    route: PeerRoute,
}
fn hosted_driver_caller(_: usize, _: DriverInstance, badge: u64) -> Option<HostedDriverCaller> {
    (badge == unsafe { CURRENT.route.badge() }).then_some(HostedDriverCaller {
        route: unsafe { CURRENT.route },
    })
}
fn instance_for_pump_channel(_: &PumpChannel, _: u64) -> Option<(usize, DriverInstance)> {
    Some((2, INST))
}
fn hosted_driver_pump_caller_tcb(ch: &PumpChannel, _: u64, badge: u64) -> Option<u64> {
    (hosted_driver_caller(2, INST, badge).is_some() && ch.tcb == unsafe { CURRENT.source.tcb })
        .then_some(ch.tcb)
}
struct IrpRecord {
    file_id: Option<FileId>,
    origin_major: u8,
    state: IrpState,
    client_id: ClientId,
}
struct FileRecord {
    client_id: ClientId,
}
#[derive(Clone, Copy)]
struct FileIdentity {
    address: u64,
    generation: u64,
}
impl FileIdentity {
    fn address(self) -> u64 {
        self.address
    }
    fn binding_generation(self) -> u64 {
        self.generation
    }
}
struct Manager {
    irp: Option<IrpRecord>,
    file: Option<FileRecord>,
    address: Option<u64>,
    identity: Option<FileIdentity>,
}
impl Manager {
    fn irp(&self, id: IrpId) -> Option<&IrpRecord> {
        if id.0 == IRP {
            self.irp.as_ref()
        } else {
            None
        }
    }
    fn file(&self, id: FileId) -> Option<&FileRecord> {
        if id == FILE_ID {
            self.file.as_ref()
        } else {
            None
        }
    }
    fn owned_hosted_file_address(
        &self,
        d: HostedDomainIdentity,
        f: FileId,
    ) -> Result<Option<u64>, ()> {
        Ok(if d == DOMAIN && f == FILE_ID {
            self.address
        } else {
            None
        })
    }
    fn hosted_file_identity_at(
        &self,
        d: HostedDomainIdentity,
        f: FileId,
        a: u64,
    ) -> Result<Option<FileIdentity>, ()> {
        Ok(self
            .identity
            .filter(|i| d == DOMAIN && f == FILE_ID && i.address == a))
    }
}
static mut MANAGER: Manager = Manager {
    irp: None,
    file: None,
    address: None,
    identity: None,
};
fn io_manager_mut() -> &'static mut Manager {
    unsafe { &mut *core::ptr::addr_of_mut!(MANAGER) }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourcePoolAllocationIdentity {
    pub component_address: u64,
    pub capacity: u64,
    pub pool_generation: u64,
}
const NAME_ALLOCATION: SourcePoolAllocationIdentity = SourcePoolAllocationIdentity {
    component_address: NAME,
    capacity: 64,
    pool_generation: 25,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceIrpOwner {
    HostedDriver(usize),
    HostedCaller(usize),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SourceIrpAllocation {
    owner: SourceIrpOwner,
    domain: HostedDomainIdentity,
    component_address: u64,
    bytes: u64,
    stack_count: u8,
    pool_generation: u64,
}
const REGISTERED: SourceIrpAllocation = SourceIrpAllocation {
    owner: SourceIrpOwner::HostedCaller(2),
    domain: DOMAIN,
    component_address: RAW,
    bytes: 128,
    stack_count: 1,
    pool_generation: 27,
};
type SourceIrpTicket = u64;
#[derive(Clone, Copy)]
struct ForwardIdentity {
    ticket: SourceIrpTicket,
    allocation: SourceIrpAllocation,
}
impl ForwardIdentity {
    fn ticket(self) -> SourceIrpTicket {
        self.ticket
    }
    fn allocation(self) -> SourceIrpAllocation {
        self.allocation
    }
}
struct Graph(ForwardIdentity);
impl Graph {
    fn source(&self) -> ForwardIdentity {
        self.0
    }
}
struct CallerProjection {
    ticket: SourceIrpTicket,
    allocation: SourceIrpAllocation,
    canonical_irp_id: u64,
    graph: Graph,
    terminal_started: bool,
    terminal_finished: bool,
}
static mut PROJECTIONS: Vec<CallerProjection> = Vec::new();
fn caller_projections() -> &'static mut Vec<CallerProjection> {
    unsafe { &mut *core::ptr::addr_of_mut!(PROJECTIONS) }
}
enum SourcePoolFreeAdmission {
    Unregistered,
    DriverOwned(SourceIrpAllocation),
    Protected(SourceIrpAllocation),
}
struct Ledger;
impl Ledger {
    fn registered(
        &self,
        owner: SourceIrpOwner,
        domain: HostedDomainIdentity,
        address: u64,
    ) -> Option<(SourceIrpTicket, SourceIrpAllocation)> {
        unsafe {
            if REGISTERED_LIVE && owner == REGISTERED.owner && domain == DOMAIN && address == RAW {
                Some((85, REGISTERED))
            } else {
                None
            }
        }
    }
    fn pool_free_admission(
        &self,
        _: usize,
        _: HostedDomainIdentity,
        _: u64,
    ) -> Result<SourcePoolFreeAdmission, ()> {
        if GATE.load(Ordering::Relaxed) == 4 {
            Ok(SourcePoolFreeAdmission::Protected(REGISTERED))
        } else {
            Ok(SourcePoolFreeAdmission::Unregistered)
        }
    }
}
static mut REGISTERED_LIVE: bool = true;
fn ledger() -> Ledger {
    Ledger
}
struct Guard;
fn lock() -> Guard {
    Guard
}
fn hosted_instance_pool_lock(_: u64) -> Option<Guard> {
    if GATE.load(Ordering::Relaxed) == 12 {
        return None;
    }
    Some(Guard)
}
mod nt_hosted_runtime {
    pub const HOSTED_POOL_BUSY: i32 = 0xC000_022D_u32 as i32;
}
static GATE: AtomicU64 = AtomicU64::new(0);
static DEFERRED: AtomicU64 = AtomicU64::new(0);
static FREED: AtomicU64 = AtomicU64::new(0);
mod hosted_device_allocations {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct CreateNameOwner {
        pub file_id: u64,
        pub binding_generation: u64,
        pub file_address: u64,
        pub canonical_irp: u64,
    }
    pub fn generic_free_admission(
        _: DriverInstance,
        address: u64,
    ) -> Result<Guard, nt_status::NtStatus> {
        if address == FILE || (NAME..NAME + 64).contains(&address) {
            Err(nt_status::NtStatus::DEVICE_BUSY)
        } else {
            Ok(Guard)
        }
    }
    pub fn source_create_name_free_admission(
        inst: DriverInstance,
        address: u64,
        owner: Option<CreateNameOwner>,
    ) -> Result<(Guard, bool), nt_status::NtStatus> {
        if address == NAME && owner == Some(EXACT) && GATE.load(Ordering::Relaxed) != 7 {
            Ok((Guard, true))
        } else {
            generic_free_admission(inst, address).map(|g| (g, false))
        }
    }
    // The physical adoption/free is tested by device_pool_adapter.
    pub fn reconcile_create_name(
        _: DriverInstance,
        file: u64,
        address: u64,
        generation: u64,
        canonical: Option<u64>,
        retiring: bool,
        mut can_retire: impl FnMut(SourcePoolAllocationIdentity) -> bool,
    ) -> Result<(), nt_status::NtStatus> {
        assert_eq!((file, address, generation), (77, FILE, BIND));
        assert!(canonical == Some(IRP) || canonical.is_none() && retiring);
        let replacement = SourcePoolAllocationIdentity {
            component_address: NAME + 0x900,
            pool_generation: NAME_ALLOCATION.pool_generation
                + u64::from(GATE.load(Ordering::Relaxed) == 11),
            ..NAME_ALLOCATION
        };
        if !can_retire(replacement) || !can_retire(NAME_ALLOCATION) {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        FREED.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    pub fn defer_create_name_free_unlocked(
        _: &Guard,
        _: DriverInstance,
        owner: CreateNameOwner,
        expected: SourcePoolAllocationIdentity,
    ) -> Result<(), nt_status::NtStatus> {
        assert_eq!(owner, EXACT);
        assert_eq!(expected, NAME_ALLOCATION);
        DEFERRED.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
use hosted_device_allocations::CreateNameOwner;
const EXACT: CreateNameOwner = CreateNameOwner {
    file_id: 77,
    binding_generation: BIND,
    file_address: FILE,
    canonical_irp: IRP,
};
mod hosted_driver_dynamic_type {
    use super::*;
    pub fn owns_type_allocation(_: usize, _: u64) -> bool {
        GATE.load(Ordering::Relaxed) == 6
    }
    pub fn owns_object_allocation(_: usize, _: u64) -> bool {
        false
    }
}
mod hosted_mmio_broker {
    pub mod hosted_pool_owned_mmio {
        use crate::*;
        pub fn has_source_rows(_: DriverInstance, _: u64) -> bool {
            GATE.load(Ordering::Relaxed) == 1
        }
    }
}
unsafe fn caller_graph_protects_current_member_unlocked(
    _: DriverInstance,
    _: HostedDomainIdentity,
    _: u64,
) -> bool {
    GATE.load(Ordering::Relaxed) == 2
}
struct Aux;
impl Aux {
    fn protected_pool_child(&self, _: SourceIrpOwner, _: HostedDomainIdentity, _: u64) -> bool {
        GATE.load(Ordering::Relaxed) == 3
    }
    fn protects_pool(&self, _: SourceIrpOwner, _: HostedDomainIdentity, _: SourcePoolAllocationIdentity) -> bool {
        false
    }
}
fn auxiliary() -> Aux {
    Aux
}
fn scsi_children() -> Aux {
    Aux
}
unsafe fn exact_pool_identity_unlocked(
    _: DriverInstance,
    address: u64,
    _: u64,
) -> Option<SourcePoolAllocationIdentity> {
    if address == RAW {
        Some(SourcePoolAllocationIdentity {
            component_address: RAW,
            capacity: REGISTERED.bytes,
            pool_generation: if GATE.load(Ordering::Relaxed) == 8 {
                REGISTERED.pool_generation + 1
            } else {
                REGISTERED.pool_generation
            },
        })
    } else {
        Some(SourcePoolAllocationIdentity {
            component_address: address,
            ..NAME_ALLOCATION
        })
    }
}
mod hosted_driver_kmutex {
    use super::*;
    pub fn has_pool_registration(_: HostedDomainIdentity, _: (u64, u64)) -> bool {
        matches!(GATE.load(Ordering::Relaxed), 5 | 9)
    }
    pub fn pool_free_admission(_: HostedDomainIdentity, _: (u64, u64)) -> bool {
        GATE.load(Ordering::Relaxed) != 5
    }
    pub fn pool_freed(_: HostedDomainIdentity, _: (u64, u64)) {}
}
mod hosted_driver_guarded_mutex {
    use super::*;
    pub fn has_pool_registration(_: HostedDomainIdentity, _: (u64, u64)) -> bool {
        GATE.load(Ordering::Relaxed) == 10
    }
    pub fn pool_free_admission(_: HostedDomainIdentity, _: (u64, u64)) -> bool {
        true
    }
    pub fn pool_freed(_: HostedDomainIdentity, _: (u64, u64)) {}
}
unsafe fn hosted_instance_pool_allocation_is_free_unlocked(
    _: DriverInstance,
    _: u64,
) -> Option<bool> {
    Some(false)
}
unsafe fn trace_free_of_unallocated(_: u64, _: u64) {}
unsafe fn hosted_instance_pool_free_unlocked(_: DriverInstance, _: u64) -> bool {
    FREED.fetch_add(1, Ordering::Relaxed);
    true
}
type RequestorRelease = ();
fn release_current_requestor(_: u64, _: RequestorRelease) {
    panic!("no source IRP retirement")
}
mod provider_bugcheck {
    pub fn report(_: u64, _: [u64; 4]) {
        panic!("unexpected provider fault")
    }
}
mod hosted_irp_lifecycle_exports {
    pub const REUSE: u64 = 99;
}
#[derive(Default)]
struct IrpMutationDiagnostic {
    stage: &'static [u8],
}
fn trace_ioreuse_refusal(_: usize, _: u64, _: &IrpMutationDiagnostic) {}
mod hosted_dxg_registration {
    use super::*;
    pub fn defer_allocation_cookie_free(
        _: &PumpChannel,
        _: usize,
        _: DriverInstance,
        _: HostedDomainIdentity,
        _: u64,
        _: u64,
        _: u64,
    ) -> Option<i32> {
        None
    }
    pub fn defer_context_cookie_free(
        _: &PumpChannel,
        _: usize,
        _: DriverInstance,
        _: HostedDomainIdentity,
        _: u64,
        _: u64,
        _: u64,
    ) -> Option<i32> {
        None
    }
    pub fn defer_device_cookie_free(
        _: &PumpChannel,
        _: usize,
        _: DriverInstance,
        _: HostedDomainIdentity,
        _: u64,
        _: u64,
        _: u64,
    ) -> Option<i32> {
        None
    }
    pub fn defer_process_cookie_free(
        _: &PumpChannel,
        _: usize,
        _: DriverInstance,
        _: HostedDomainIdentity,
        _: u64,
        _: u64,
        _: u64,
    ) -> Option<i32> {
        None
    }
}
