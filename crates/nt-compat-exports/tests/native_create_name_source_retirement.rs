//! #910: actual ordinary source op3 admission and retirement selection.
//! Execute the production source ingress arm, exact active CREATE selector,
//! and unregistered-pool retirement path. The pool/catalog and canonical
//! ingress observations are explicit controlled sinks; device_pool_adapter
//! tests their actual physical name and generation retention.
use std::process::Command;
const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
fn item<'a>(source: &'a str, sig: &str) -> &'a str {
    let start = source.find(sig).expect(sig);
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        if *byte == b'{' {
            depth += 1;
        }
        if *byte == b'}' {
            depth -= 1;
            if depth == 0 {
                return &source[start..=open + offset];
            }
        }
    }
    panic!("unterminated {sig}");
}

#[test]
fn actual_ordinary_create_name_source_authority_and_pool_gates() {
    let mut fixture = String::from(SUPPORT);
    for sig in [
        "unsafe fn capture_create_source_call(",
        "unsafe fn active_hosted_create_name_owner(",
    ] {
        if DRIVER.contains(sig) {
            fixture.push_str(item(DRIVER, sig));
            fixture.push('\n');
        }
    }
    if SOURCE.contains("fn registered_create_name_source(") {
        fixture.push_str(item(SOURCE, "fn registered_create_name_source("));
        fixture.push('\n');
    }
    // The actual native entry verifies its physical caller before selecting
    // the ordinary op3 arm. Other operation arms are outside this test.
    let service = item(SOURCE, "pub(super) fn service(");
    let prefix = service.split_once("match op {").unwrap().0;
    fixture.push_str(&prefix.replace("pub(super) ", "pub(crate) "));
    fixture.push_str("match op {\n");
    fixture.push_str(item(service, "2 | 3 if bytes == 0 && stack_count == 0 =>"));
    fixture.push_str("\n_ => (STATUS_INVALID_HANDLE,0,0),\n}\n}\n");
    fixture.push_str(
        &item(SOURCE, "pub(super) fn retire_allocation(").replace("pub(super) ", "pub(crate) "),
    );
    fixture.push('\n');
    let inner = item(SOURCE, "fn retire_allocation_inner(");
    // The selected constructor name is unregistered pool storage; the source
    // registered-driver-IRP retirement body is not reached in these cases.
    let (prefix,_)=inner.split_once("    if allocation_unlocked(instance_index, inst, component_address, owner.bytes, owner.stack_count)").unwrap();
    fixture.push_str(prefix);
    fixture.push_str("panic!(\"registered driver IRP retirement is outside this fixture\")\n}\n");
    fixture.push_str(&item(SOURCE, "pub(super) unsafe fn reconcile_file_create_name(")
        .replace("pub(super) ", "pub(crate) "));
    fixture.push('\n');
    fixture.push_str(item(SOURCE, "unsafe fn create_name_source_allocation_unowned("));
    fixture.push('\n');
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!(
        "ntos-create-name-source-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    let result = compiled.status.success().then(|| {
        Command::new(&binary)
            .arg("--test-threads=1")
            .output()
            .unwrap()
    });
    let _ = std::fs::remove_dir_all(dir);
    assert!(
        compiled.status.success(),
        "source adapter compilation:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = result.unwrap();
    assert!(
        result.status.success(),
        "source adapter cases:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn registration_origin_is_captured_before_effects_and_committed_after_source_registration() {
    let service=item(SOURCE,"pub(super) fn service(");
    let register=item(service,"6 => {\n            let node = component_address;");
    assert!(register.find("capture_create_source_call(").unwrap() < register.find("prepare_projected_requestor(").unwrap());
    let commit=item(SOURCE,"fn register_projected_packet(");
    assert!(commit.find("caller_acks().publish_node(").unwrap() < commit.find("active.create_registration = create_registration").unwrap());
    let irq=item(DRIVER,"pub(crate) unsafe fn service_hosted_irq_lane_pool_retirement(");
    assert!(irq.contains("retire_allocation(instance_index, inst, domain, operation, address, None)"));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64,Ordering};
const STATUS_SUCCESS:i32=0;
const STATUS_INVALID_HANDLE:i32=0xc0000008u32 as i32;
const FSD_SERVICE_SOURCE_IRP_LABEL:u64=0x799;
const IO_MANAGER_COMPONENT_ID:u64=1;
mod nt_status {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const DEVICE_BUSY:Self=Self(0x80000011u32 as i32);
        pub const DELETE_PENDING:Self=Self(0xc0000056u32 as i32);
        pub const PENDING:Self=Self(0x103);
        pub const INVALID_HANDLE:Self=Self(super::STATUS_INVALID_HANDLE);
        pub fn raw(self)->i32{self.0}
    }
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct HostedDomainIdentity(u64);
const DOMAIN:HostedDomainIdentity=HostedDomainIdentity(5);
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct DriverInstance {used:bool,exec_pool_va:u64,domain:HostedDomainIdentity,pml4:u64,pool_frame_base:u64}
const INST:DriverInstance=DriverInstance{used:true,exec_pool_va:1,domain:DOMAIN,pml4:9,pool_frame_base:10};
fn instance(index:usize)->Option<DriverInstance>{(index==2).then_some(INST)}
fn instance_domain_identity(inst:DriverInstance)->Option<HostedDomainIdentity>{inst.used.then_some(inst.domain)}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct FileId(pub u64);
impl FileId {fn raw(self)->u64{self.0}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct IrpId(pub u64);
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct ClientId(pub u64);
mod major {pub const IRP_MJ_CREATE:u8=0;}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum IrpState{Dispatched,Pending}
mod nt_io_manager {pub use crate::IrpState;}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct PeerRoute(u64);
impl PeerRoute {
    fn badge(self)->u64{self.0}
    fn endpoint(self)->u64{100}
    fn identity(self)->RouteIdentity{RouteIdentity{lane:self.0}}
}
struct RouteIdentity{lane:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct LaneDispatchIdentity(u64,u64);
impl LaneDispatchIdentity {fn lane(self)->u64{self.0}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct PhysicalSource {pub tcb:u64,pub pml4:u64,pub domain:runtime::PhysicalDomain}
const ROUTE:PeerRoute=PeerRoute(21);
const DISPATCH:LaneDispatchIdentity=LaneDispatchIdentity(21,31);
const PHYSICAL:PhysicalSource=PhysicalSource{tcb:41,pml4:42,domain:runtime::PhysicalDomain::Hosted(DOMAIN)};
const NAME:u64=0x1000; const FILE:u64=0x2000; const IRP:u64=0x3000; const RAW:u64=0x4000;
const FILE_ID:FileId=FileId(77); const BIND:u64=9; const REPLY:u64=51;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]struct HostedCreateSourceProof{route:PeerRoute,source:PhysicalSource,dispatch:LaneDispatchIdentity}
const ORIGIN:HostedCreateSourceProof=HostedCreateSourceProof{route:ROUTE,source:PHYSICAL,dispatch:DISPATCH};
#[derive(Clone,Copy)]pub struct PumpChannel {pub shared_va:u64,pub tcb:u64,pub pml4:u64,pub fault_ep:u64}
const CHANNEL:PumpChannel=PumpChannel{shared_va:61,tcb:41,pml4:42,fault_ep:100};
mod spawn_hosts {pub use crate::PumpChannel; pub mod shared_ingress {pub mod owner {pub use crate::runtime;}}}
pub mod runtime {
    pub use crate::{PeerRoute,LaneDispatchIdentity,PhysicalSource};
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum PhysicalDomain{Hosted(HostedDomainIdentity)}
    pub unsafe fn channel_route(_: &PumpChannel)->Result<Option<PeerRoute>,()>{Ok(Some(CURRENT.route))}
    pub unsafe fn physical_source(_:PeerRoute)->Result<PhysicalSource,()>{Ok(CURRENT.source)}
    pub unsafe fn dispatch(_:PeerRoute)->Result<LaneDispatchIdentity,()>{Ok(CURRENT.dispatch)}
    pub unsafe fn current_reply(_:PeerRoute)->Result<u64,()>{Ok(CURRENT.reply)}
    pub unsafe fn stored_reply_acknowledged(_:PeerRoute,_:LaneDispatchIdentity,reply:u64)->Result<bool,()>{
        if reply!=CURRENT.reply || CURRENT.uncertain {return Err(())} Ok(CURRENT.acked)
    }
    pub unsafe fn stored_current_message(_:PeerRoute)->Result<Message,()>{Ok(CURRENT.message)}
}
#[derive(Clone,Copy)]struct Message{badge:u64,info:u64,words:[u64;4]}
impl Message{fn badge(self)->u64{self.badge}fn info(self)->u64{self.info}
    fn message_len(self)->Option<usize>{Some(4)}
    fn word(self,index:usize)->Option<u64>{self.words.get(index).copied()}}
#[derive(Clone,Copy)]struct Current{route:PeerRoute,source:PhysicalSource,dispatch:LaneDispatchIdentity,
    reply:u64,uncertain:bool,acked:bool,message:Message}
static mut CURRENT:Current=Current{route:ROUTE,source:PHYSICAL,dispatch:DISPATCH,reply:REPLY,
    uncertain:false,acked:false,message:Message{badge:ROUTE.0,info:(FSD_SERVICE_SOURCE_IRP_LABEL<<12)|4,words:[3,NAME,0,0]}};
#[derive(Clone,Copy)]struct Transfer{shared_va:u64,transfer_id:u64,source_instance:usize,source_domain:Option<HostedDomainIdentity>,
    source_registered:bool,file_create:Option<(FileId,HostedDomainIdentity)>,create_registration:Option<HostedCreateSourceProof>}
struct Transfers{active:Option<Transfer>}
impl Transfers{fn active(&self)->Option<&Transfer>{self.active.as_ref()}}
static mut ACTIVE_HOSTED_IRP_TRANSFERS:Option<Transfers>=None;
struct HostedDriverCaller{route:PeerRoute}
fn hosted_driver_caller(_:usize,_:DriverInstance,badge:u64)->Option<HostedDriverCaller>{
    (badge==unsafe{CURRENT.route.badge()}).then_some(HostedDriverCaller{route:unsafe{CURRENT.route}})
}
fn instance_for_pump_channel(_: &PumpChannel,_:u64)->Option<(usize,DriverInstance)>{Some((2,INST))}
fn hosted_driver_pump_caller_tcb(ch:&PumpChannel,_:u64,badge:u64)->Option<u64>{
    (hosted_driver_caller(2,INST,badge).is_some() && ch.tcb==unsafe{CURRENT.source.tcb}).then_some(ch.tcb)
}
struct IrpRecord {file_id:Option<FileId>,origin_major:u8,state:IrpState,client_id:ClientId}
struct FileRecord {client_id:ClientId}
#[derive(Clone,Copy)]struct FileIdentity {address:u64,generation:u64}
impl FileIdentity{fn address(self)->u64{self.address} fn binding_generation(self)->u64{self.generation}}
struct Manager {irp:Option<IrpRecord>, file:Option<FileRecord>, address:Option<u64>, identity:Option<FileIdentity>}
impl Manager{
    fn irp(&self,id:IrpId)->Option<&IrpRecord>{if id.0==IRP{self.irp.as_ref()}else{None}}
    fn file(&self,id:FileId)->Option<&FileRecord>{if id==FILE_ID{self.file.as_ref()}else{None}}
    fn owned_hosted_file_address(&self,d:HostedDomainIdentity,f:FileId)->Result<Option<u64>,()>{
        Ok(if d==DOMAIN&&f==FILE_ID{self.address}else{None})
    }
    fn hosted_file_identity_at(&self,d:HostedDomainIdentity,f:FileId,a:u64)->Result<Option<FileIdentity>,()>{
        Ok(self.identity.filter(|i|d==DOMAIN&&f==FILE_ID&&i.address==a))
    }
}
static mut MANAGER:Manager=Manager{irp:None,file:None,address:None,identity:None};
fn io_manager_mut()->&'static mut Manager{unsafe{&mut *core::ptr::addr_of_mut!(MANAGER)}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct SourcePoolAllocationIdentity{pub component_address:u64,pub capacity:u64,pub pool_generation:u64}
const NAME_ALLOCATION:SourcePoolAllocationIdentity=SourcePoolAllocationIdentity{component_address:NAME,capacity:64,pool_generation:25};
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum SourceIrpOwner{HostedDriver(usize),HostedCaller(usize)}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]struct SourceIrpAllocation{owner:SourceIrpOwner,domain:HostedDomainIdentity,component_address:u64,bytes:u64,stack_count:u8,pool_generation:u64}
const REGISTERED:SourceIrpAllocation=SourceIrpAllocation{owner:SourceIrpOwner::HostedCaller(2),domain:DOMAIN,component_address:RAW,bytes:128,stack_count:1,pool_generation:27};
type SourceIrpTicket=u64;
#[derive(Clone,Copy)]struct ForwardIdentity{ticket:SourceIrpTicket,allocation:SourceIrpAllocation}
impl ForwardIdentity{fn ticket(self)->SourceIrpTicket{self.ticket}fn allocation(self)->SourceIrpAllocation{self.allocation}}
struct Graph(ForwardIdentity);
impl Graph{fn source(&self)->ForwardIdentity{self.0}}
struct CallerProjection{ticket:SourceIrpTicket,allocation:SourceIrpAllocation,canonical_irp_id:u64,graph:Graph,terminal_started:bool,terminal_finished:bool}
static mut PROJECTIONS:Vec<CallerProjection>=Vec::new();
fn caller_projections()->&'static mut Vec<CallerProjection>{unsafe{&mut *core::ptr::addr_of_mut!(PROJECTIONS)}}
enum SourcePoolFreeAdmission{Unregistered,DriverOwned(SourceIrpAllocation),Protected(SourceIrpAllocation)}
struct Ledger;
impl Ledger{
    fn registered(&self,owner:SourceIrpOwner,domain:HostedDomainIdentity,address:u64)->Option<(SourceIrpTicket,SourceIrpAllocation)>{
        unsafe{if REGISTERED_LIVE && owner==REGISTERED.owner&&domain==DOMAIN&&address==RAW{Some((85,REGISTERED))}else{None}}
    }
    fn pool_free_admission(&self,_:usize,_:HostedDomainIdentity,_:u64)->Result<SourcePoolFreeAdmission,()>{
        if GATE.load(Ordering::Relaxed)==4{Ok(SourcePoolFreeAdmission::Protected(REGISTERED))}else{Ok(SourcePoolFreeAdmission::Unregistered)}
    }
}
static mut REGISTERED_LIVE:bool=true;
fn ledger()->Ledger{Ledger}
struct Guard;
fn lock()->Guard{Guard}
fn hosted_instance_pool_lock(_:u64)->Option<Guard>{Some(Guard)}
static GATE:AtomicU64=AtomicU64::new(0);
static DEFERRED:AtomicU64=AtomicU64::new(0);
static FREED:AtomicU64=AtomicU64::new(0);
mod hosted_device_allocations {
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct CreateNameOwner{pub file_id:u64,pub binding_generation:u64,pub file_address:u64,pub canonical_irp:u64}
    pub fn generic_free_admission(_:DriverInstance,address:u64)->Result<Guard,nt_status::NtStatus>{
        if address==FILE||(NAME..NAME+64).contains(&address){Err(nt_status::NtStatus::DEVICE_BUSY)}else{Ok(Guard)}
    }
    pub fn source_create_name_free_admission(inst:DriverInstance,address:u64,owner:Option<CreateNameOwner>)->Result<(Guard,bool),nt_status::NtStatus>{
        if address==NAME&&owner==Some(EXACT)&&GATE.load(Ordering::Relaxed)!=7{Ok((Guard,true))}
        else{generic_free_admission(inst,address).map(|g|(g,false))}
    }
    // The physical adoption/free is tested by device_pool_adapter.
    pub fn reconcile_create_name(_:DriverInstance,file:u64,address:u64,generation:u64,canonical:Option<u64>,retiring:bool,
        mut can_retire:impl FnMut(SourcePoolAllocationIdentity)->bool)->Result<(),nt_status::NtStatus>{
        assert_eq!((file,address,generation),(77,FILE,BIND));
        assert!(canonical==Some(IRP)||canonical.is_none()&&retiring);
        let replacement=SourcePoolAllocationIdentity{component_address:NAME+0x900,
            pool_generation:NAME_ALLOCATION.pool_generation+u64::from(GATE.load(Ordering::Relaxed)==11),..NAME_ALLOCATION};
        if !can_retire(replacement)||!can_retire(NAME_ALLOCATION){return Err(nt_status::NtStatus::DEVICE_BUSY);}
        FREED.fetch_add(1,Ordering::Relaxed);Ok(())
    }
    pub fn defer_create_name_free_unlocked(_: &Guard,_:DriverInstance,owner:CreateNameOwner,expected:SourcePoolAllocationIdentity)->Result<(),nt_status::NtStatus>{
        assert_eq!(owner,EXACT);assert_eq!(expected,NAME_ALLOCATION);
        DEFERRED.fetch_add(1,Ordering::Relaxed);Ok(())
    }
}
use hosted_device_allocations::CreateNameOwner;
const EXACT:CreateNameOwner=CreateNameOwner{file_id:77,binding_generation:BIND,file_address:FILE,canonical_irp:IRP};
mod hosted_driver_dynamic_type{use super::*;pub fn owns_type_allocation(_:usize,_:u64)->bool{GATE.load(Ordering::Relaxed)==6}
    pub fn owns_object_allocation(_:usize,_:u64)->bool{false}}
mod hosted_mmio_broker{pub mod hosted_pool_owned_mmio{use crate::*;pub fn has_source_rows(_:DriverInstance,_:u64)->bool{GATE.load(Ordering::Relaxed)==1}}}
unsafe fn caller_graph_protects_current_member_unlocked(_:DriverInstance,_:HostedDomainIdentity,_:u64)->bool{GATE.load(Ordering::Relaxed)==2}
struct Aux;
impl Aux{fn protected_pool_child(&self,_:SourceIrpOwner,_:HostedDomainIdentity,_:u64)->bool{GATE.load(Ordering::Relaxed)==3}
    fn protects_pool(&self,_:SourceIrpOwner,_:HostedDomainIdentity,_:u64)->bool{false}}
fn auxiliary()->Aux{Aux}fn scsi_children()->Aux{Aux}
unsafe fn exact_pool_identity_unlocked(_:DriverInstance,address:u64,_:u64)->Option<SourcePoolAllocationIdentity>{
    if address==RAW {
        Some(SourcePoolAllocationIdentity{component_address:RAW,capacity:REGISTERED.bytes,
            pool_generation:if GATE.load(Ordering::Relaxed)==8{REGISTERED.pool_generation+1}else{REGISTERED.pool_generation}})
    } else { Some(SourcePoolAllocationIdentity{component_address:address,..NAME_ALLOCATION}) }
}
mod hosted_driver_kmutex{use super::*;pub fn has_pool_registration(_:HostedDomainIdentity,_:(u64,u64))->bool{matches!(GATE.load(Ordering::Relaxed),5|9)}
    pub fn pool_free_admission(_:HostedDomainIdentity,_:(u64,u64))->bool{GATE.load(Ordering::Relaxed)!=5}
    pub fn pool_freed(_:HostedDomainIdentity,_:(u64,u64)){}}
mod hosted_driver_guarded_mutex{use super::*;pub fn has_pool_registration(_:HostedDomainIdentity,_:(u64,u64))->bool{GATE.load(Ordering::Relaxed)==10}
    pub fn pool_free_admission(_:HostedDomainIdentity,_:(u64,u64))->bool{true}
    pub fn pool_freed(_:HostedDomainIdentity,_:(u64,u64)){}}
unsafe fn hosted_instance_pool_allocation_is_free_unlocked(_:DriverInstance,_:u64)->Option<bool>{Some(false)}
unsafe fn hosted_instance_pool_free_unlocked(_:DriverInstance,_:u64)->bool{FREED.fetch_add(1,Ordering::Relaxed);true}
type RequestorRelease=();
fn release_current_requestor(_:u64,_:RequestorRelease){panic!("no source IRP retirement")}
mod provider_bugcheck{pub fn report(_:u64,_:[u64;4]){panic!("unexpected provider fault")}}
mod hosted_irp_lifecycle_exports {pub const REUSE:u64=99;}
#[derive(Default)]struct IrpMutationDiagnostic{stage:&'static [u8]}
fn trace_ioreuse_refusal(_:usize,_:u64,_:&IrpMutationDiagnostic){}
mod hosted_dxg_registration{
    use super::*;
    pub fn defer_allocation_cookie_free(_: &PumpChannel,_:usize,_:DriverInstance,_:HostedDomainIdentity,_:u64,_:u64,_:u64)->Option<i32>{None}
    pub fn defer_context_cookie_free(_: &PumpChannel,_:usize,_:DriverInstance,_:HostedDomainIdentity,_:u64,_:u64,_:u64)->Option<i32>{None}
    pub fn defer_device_cookie_free(_: &PumpChannel,_:usize,_:DriverInstance,_:HostedDomainIdentity,_:u64,_:u64,_:u64)->Option<i32>{None}
    pub fn defer_process_cookie_free(_: &PumpChannel,_:usize,_:DriverInstance,_:HostedDomainIdentity,_:u64,_:u64,_:u64)->Option<i32>{None}
}
"#;

const CASES: &str = r#"
unsafe fn reset(address:u64){
    CURRENT=Current{route:ROUTE,source:PHYSICAL,dispatch:DISPATCH,reply:REPLY,
        uncertain:false,acked:false,message:Message{badge:ROUTE.0,info:(FSD_SERVICE_SOURCE_IRP_LABEL<<12)|4,words:[3,address,0,0]}};
    ACTIVE_HOSTED_IRP_TRANSFERS=Some(Transfers{active:Some(Transfer{shared_va:CHANNEL.shared_va,transfer_id:IRP,
        source_instance:2,source_domain:Some(DOMAIN),source_registered:true,file_create:Some((FILE_ID,DOMAIN)),create_registration:Some(ORIGIN)})});
    MANAGER=Manager{irp:Some(IrpRecord{file_id:Some(FILE_ID),origin_major:major::IRP_MJ_CREATE,state:IrpState::Dispatched,
        client_id:ClientId(IO_MANAGER_COMPONENT_ID)}),file:Some(FileRecord{client_id:ClientId(IO_MANAGER_COMPONENT_ID)}),
        address:Some(FILE),identity:Some(FileIdentity{address:FILE,generation:BIND})};
    REGISTERED_LIVE=true;
    caller_projections().clear();
    caller_projections().push(CallerProjection{ticket:85,allocation:REGISTERED,canonical_irp_id:IRP,
        graph:Graph(ForwardIdentity{ticket:85,allocation:REGISTERED}),terminal_started:false,terminal_finished:false});
    GATE.store(0,Ordering::Relaxed);DEFERRED.store(0,Ordering::Relaxed);FREED.store(0,Ordering::Relaxed);
}
fn run(ch:&PumpChannel,address:u64)->i32{service(ch,3,address,0,0,ROUTE.0,REPLY).0}
fn assert_no_effect(){assert_eq!(DEFERRED.load(Ordering::Relaxed),0);assert_eq!(FREED.load(Ordering::Relaxed),0);}
#[test]
fn exact_registered_active_create_earns_one_deferred_name_retirement(){unsafe{
    reset(NAME);
    assert_eq!(run(&CHANNEL,NAME),nt_status::NtStatus::PENDING.raw());
    assert_eq!(DEFERRED.load(Ordering::Relaxed),1);
    assert_eq!(FREED.load(Ordering::Relaxed),0,"old allocation must remain physically pinned");
}}
#[test]
fn foreign_or_unregistered_active_create_cannot_exempt_name(){unsafe{
    for which in 0..20 {
        reset(NAME);
        let active=ACTIVE_HOSTED_IRP_TRANSFERS.as_mut().unwrap().active.as_mut().unwrap();
        match which {
            0=>active.source_registered=false,
            1=>active.create_registration=None,
            2=>active.create_registration=Some(HostedCreateSourceProof{dispatch:LaneDispatchIdentity(21,32),..ORIGIN}),
            3=>active.shared_va+=1,
            4=>active.source_domain=Some(HostedDomainIdentity(6)),
            5=>active.file_create=None,
            6=>CURRENT.acked=true,
            7=>CURRENT.uncertain=true,
            8=>CURRENT.message.words[1]=NAME+8,
            9=>MANAGER.irp.as_mut().unwrap().state=IrpState::Pending,
            10=>REGISTERED_LIVE=false,
            11=>caller_projections()[0].terminal_started=true,
            12=>MANAGER.identity.as_mut().unwrap().generation+=1,
            13=>caller_projections()[0].canonical_irp_id+=1,
            14=>CURRENT.source.domain=runtime::PhysicalDomain::Hosted(HostedDomainIdentity(6)),
            15=>CURRENT.dispatch=LaneDispatchIdentity(21,32),
            16=>CURRENT.reply+=1,
            17=>MANAGER.irp.as_mut().unwrap().file_id=Some(FileId(78)),
            18=>caller_projections()[0].graph.0.ticket+=1,
            19=>caller_projections()[0].terminal_finished=true,
            _=>unreachable!(),
        }
        assert_eq!(run(&CHANNEL,NAME),nt_status::NtStatus::DEVICE_BUSY.raw(),"case {which}");
        assert_no_effect();
    }
}}
#[test]
fn exact_create_never_exempts_foreign_or_interior_or_file_object(){unsafe{
    for address in [NAME+8,FILE]{
        reset(address);
        assert_eq!(run(&CHANNEL,address),nt_status::NtStatus::DEVICE_BUSY.raw());
        assert_no_effect();
    }
    reset(NAME);
    assert_eq!(run(&CHANNEL,NAME+0x800),STATUS_SUCCESS,"ordinary unrelated unregistered free unchanged");
    assert_eq!((FREED.load(Ordering::Relaxed),DEFERRED.load(Ordering::Relaxed)),(1,0));
}}
#[test]
fn exact_name_still_obeys_other_source_pool_gates(){unsafe{
    for (gate,status) in [
        (1,nt_status::NtStatus::DEVICE_BUSY.raw()),
        (2,nt_status::NtStatus::DEVICE_BUSY.raw()),
        (3,nt_status::NtStatus::DEVICE_BUSY.raw()),
        (4,STATUS_INVALID_HANDLE),
        (5,nt_status::NtStatus::DELETE_PENDING.raw()),
        (6,nt_status::NtStatus::DELETE_PENDING.raw()),
        (7,nt_status::NtStatus::DEVICE_BUSY.raw()),
        (8,STATUS_INVALID_HANDLE),
    ] {
        reset(NAME);GATE.store(gate,Ordering::Relaxed);
        assert_eq!(run(&CHANNEL,NAME),status,"gate {gate}");
        assert_no_effect();
    }
    // A generic request still returns its existing source-owned pending
    // receipt; only the conflicting selected-name path refuses.
    for gate in [2,3] {
        reset(NAME+0x800);GATE.store(gate,Ordering::Relaxed);
        assert_eq!(run(&CHANNEL,NAME+0x800),nt_status::NtStatus::PENDING.raw());
        assert_no_effect();
    }
}}
#[test]
fn capture_registration_call_is_exact_and_read_only(){unsafe{
    reset(NAME);
    CURRENT.message.words=[6,100,IRP,RAW];
    assert_eq!(capture_create_source_call(&CHANNEL,2,INST,DOMAIN,ROUTE.0,REPLY,[6,100,IRP,RAW]),Some(ORIGIN));
    assert_eq!(capture_create_source_call(&CHANNEL,2,INST,DOMAIN,ROUTE.0,REPLY,[6,100,IRP+1,RAW]),None);
    CURRENT.acked=true;
    assert_eq!(capture_create_source_call(&CHANNEL,2,INST,DOMAIN,ROUTE.0,REPLY,[6,100,IRP,RAW]),None);
    assert_no_effect();
}}
#[test]
fn terminal_reconciliation_keeps_all_other_source_owners_excluded(){unsafe{
    reset(NAME);
    assert_eq!(reconcile_file_create_name(2,INST,77,FILE,BIND,Some(IRP),false),Ok(()));
    assert_eq!(FREED.load(Ordering::Relaxed),1);
    for gate in [1,2,3,4,5,6,9,10,11] {
        reset(NAME);GATE.store(gate,Ordering::Relaxed);
        assert_eq!(reconcile_file_create_name(2,INST,77,FILE,BIND,Some(IRP),false),Err(nt_status::NtStatus::DEVICE_BUSY),"gate {gate}");
        assert_no_effect();
    }
    reset(NAME);
    assert_eq!(reconcile_file_create_name(2,INST,77,FILE,BIND,None,true),Ok(()));
    assert_eq!(FREED.load(Ordering::Relaxed),1);
}}
#[test]
fn terminal_reconciliation_refuses_stale_physical_instance_without_entry(){unsafe{
    for (index,inst) in [(3,INST),(2,DriverInstance{used:false,..INST}),
        (2,DriverInstance{domain:HostedDomainIdentity(6),..INST}),
        (2,DriverInstance{pml4:12,..INST}),(2,DriverInstance{exec_pool_va:2,..INST}),
        (2,DriverInstance{pool_frame_base:11,..INST})] {
        reset(NAME);
        assert_eq!(reconcile_file_create_name(index,inst,77,FILE,BIND,Some(IRP),false),Err(nt_status::NtStatus::INVALID_HANDLE));
        assert_no_effect();
    }
}}
"#;
