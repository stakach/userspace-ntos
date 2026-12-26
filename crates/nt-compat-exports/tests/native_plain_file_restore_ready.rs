//! #382: a plain File's exact restore may become ready after its turn in the same
//! root pass. Extract native selectors/order and the actual shared pure state machines.
//! Native mapping/receive and semantic service work are explicit effect sinks.
use std::process::Command;

const ROOT: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const DISPATCH: &str = include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");
const WAKE: &str = include_str!("../../nt-driver-start/src/parked_turn_wake.rs");
const KEPT: &str = include_str!("../../nt-hosted-runtime/src/file_pump_return.rs");
const SERVICES: &str = include_str!("../../nt-component-suspension/src/service_continuation.rs");
const YIELD: &str = include_str!("../../nt-component-suspension/src/scheduler_yield_restore.rs");

fn item(source: &str, signature: &str, end: &str) -> String {
    let start = source.find(signature).expect(signature);
    let stop = source[start..].find(end).expect(signature) + start + end.len() - 1;
    source[start..stop].replace("pub(super) ", "pub(crate) ")
}
fn model(source: &str) -> &str { source.split("\n#[cfg(test)]").next().unwrap() }

#[test]
fn actual_plain_file_restore_ready_now_after_service_settlement() {
    let mut fixture = format!(
        "mod nt_driver_start {{ {}\n#[derive(PartialEq, Eq)] pub enum ParkedAddDeviceDisposition {{RunChild}} }}\nmod nt_hosted_runtime {{ {} }}\nmod nt_component_suspension {{ {}\npub mod scheduler {{ {} }} pub use scheduler::*; }}\n{SUPPORT}",
        WAKE.split("\n/// What a parked turn waits on when it blocks.").next().unwrap(),
        model(KEPT), model(SERVICES), model(YIELD));
    for (source, signature) in [
        (ROOT, "unsafe fn root_work_ready_now("),
        (SERVICE, "unsafe fn drive_unguarded("),
        (SERVICE, "unsafe fn drive_kept_pumps("),
        (FILE, "unsafe fn redrive_plain_suspended_pumps("),
        (NESTED, "fn ticket_matches("),
        (NESTED, "fn restore_refusal_is_retryable("),
        (NESTED, "unsafe fn pending_ticket_phase("),
        (NESTED, "pub(crate) unsafe fn pending_ticket("),
        (NESTED, "pub(crate) unsafe fn restore_ready_ticket("),
        (NESTED, "pub(crate) unsafe fn ticket_matches_channel("),
        (FILE, "pub(super) unsafe fn plain_restore_ready_identity("),
        (DRIVER, "pub(crate) unsafe fn plain_file_restore_ready_identity("),
        (NESTED, "pub(crate) unsafe fn finish_service_await("),
        (NESTED, "pub(crate) unsafe fn restore_pending_ticket("),
        (NESTED, "fn claim_refused("),
        (SCHEDULER, "unsafe fn redrive_autonomous_restore_dependency("),
        (SCHEDULER, "unsafe fn retry_scheduler_yield_restore("),
    ] {
        fixture.push_str("\n");
        fixture.push_str(&item(source, signature, "\n}\n"));
    }
    fixture.push_str("\nimpl PendingSchedulerYield {\n");
    for signature in ["pub(super) const fn retryable(", "pub(super) fn retry_progress("] {
        fixture.push_str(&item(SCHEDULER.split("impl PendingSchedulerYield {").nth(1).unwrap(),
            signature, "\n    }\n"));
        fixture.push('\n');
    }
    fixture.push_str("}\nimpl HostedPumpRestore {\n");
    for signature in ["pub(super) fn child_work_identity(", "pub(super) unsafe fn retained_scheduler_restore(", "pub(super) unsafe fn ready_scheduler_restore(",
        "pub(super) unsafe fn ready_identity("] {
        fixture.push_str(&item(SCHEDULER, signature, "\n    }\n"));
        fixture.push('\n');
    }
    fixture.push_str("}\nimpl NativeContinuation {\n");
    fixture.push_str(&item(DRIVER, "pub(super) unsafe fn ready_continuation_identity(", "\n    }\n"));
    fixture.push_str("\n}\nimpl Continuation {\n");
    fixture.push_str(&item(DISPATCH, "pub(super) unsafe fn ready_continuation_identity(", "\n    }\n"));
    fixture.push_str("\n}\n");
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("ntos-plain-restore-ready-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compile.status.success(), "actual plain File fixture compile:\n{}", String::from_utf8_lossy(&compile.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(), "actual plain File fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
extern crate alloc;
use nt_component_suspension::{ServiceContinuations, Completion, PumpProgress, SettledParent};
use nt_driver_start::{ReadyNow, ParkedTurnWake, ParkedReceive, WakeEpochs, WakeSource};
use nt_hosted_runtime::KeptFilePump;
use std::sync::atomic::{AtomicU64, Ordering};
fn load(counter:&AtomicU64)->u64 {counter.load(Ordering::Relaxed)}
fn set(counter:&AtomicU64,value:u64){counter.store(value,Ordering::Relaxed);}
fn inc(counter:&AtomicU64){counter.fetch_add(1,Ordering::Relaxed);}
static ATTEMPTS:AtomicU64=AtomicU64::new(0);
static ENTERED:AtomicU64=AtomicU64::new(0);
static REPLIES:AtomicU64=AtomicU64::new(0);
static SERVICE_EFFECTS:AtomicU64=AtomicU64::new(0);
static REFUSE:AtomicU64=AtomicU64::new(0);
static ACTIVE_SCOPE:AtomicU64=AtomicU64::new(0);
static MODE:AtomicU64=AtomicU64::new(0);
static AUTH_ROUTE:AtomicU64=AtomicU64::new(0);
static AUTH_DISPATCH:AtomicU64=AtomicU64::new(0);
static AUTH_REPLY:AtomicU64=AtomicU64::new(0);
static RUNNING_LANE:AtomicU64=AtomicU64::new(0);

#[derive(Clone,Copy,Eq,PartialEq,Debug)]
struct Identity {route:u64,dispatch:u64}
impl Identity {
    fn identity(&self)->Self{*self}
    fn route(self)->u64{self.route}
    fn dispatch(self)->u64{self.dispatch}
}
type NestedExecutionScope=Identity;
type PeerRoute=u64;
#[derive(Clone,Copy,Eq,PartialEq,Debug)]
pub(crate) struct NestedRestoreTicket {index:usize,generation:u64,identity:Identity}
#[derive(Debug)]
struct ParkedParentHandle {index:usize,generation:u64,identity:Identity}
impl NestedRestoreTicket {
    fn identity(self)->Identity{self.identity}
    fn trace_selector(self)->(usize,u64){(self.index,self.generation)}
}
impl ParkedParentHandle {fn into_ticket(self)->NestedRestoreTicket{
    NestedRestoreTicket {index:self.index,generation:self.generation,identity:self.identity}
}}
#[derive(Clone,Copy,Eq,PartialEq,Debug)]
enum ParentPhase {RestorePending,ServiceAwait,Quarantined}
#[derive(Clone,Copy,Eq,PartialEq,Debug)]
enum RestoreStep {Canonical,Projection,Finalize,UncertainRelease}
struct Physical {held:bool,step:RestoreStep}
impl Physical {
    fn held(&self)->bool{self.held}
    fn restore_step(&self)->Result<RestoreStep,()>{Ok(self.step)}
}
struct Parent {generation:u64,scope:Option<Identity>,route:u64,dispatch:u64,
    phase:ParentPhase,physical:Physical,claimed_receive:Option<u64>,reply:u64}
static mut PARENTS:Vec<Option<Parent>>=Vec::new();
#[derive(Debug)] enum Error {Admission}
type Ticket = NestedRestoreTicket;
const TICKET:Ticket=Ticket{index:0,generation:8,identity:Identity{route:71,dispatch:81}};
const OTHER:Ticket=Ticket{index:1,generation:9,identity:Identity{route:72,dispatch:82}};
fn parent(ticket:Ticket,phase:ParentPhase)->Parent{
    Parent{generation:ticket.generation,scope:Some(ticket.identity),route:ticket.identity.route,
        dispatch:ticket.identity.dispatch,phase,physical:Physical{held:true,step:RestoreStep::Canonical},
        claimed_receive:None,reply:ticket.identity.route+1000}
}
fn handle(t:Ticket)->ParkedParentHandle{ParkedParentHandle{index:t.index,generation:t.generation,identity:t.identity}}
mod spawn_hosts {
    pub fn autonomous_continuation_parent_fenced(_: super::Ticket) -> bool { false }
    pub fn autonomous_continuation_parent_current(_: super::Ticket) -> bool { false }
    pub fn autonomous_continuation_parent_due(_: super::Ticket) -> bool { false }
    pub fn redrive_autonomous_continuation(_: Option<super::Ticket>) -> bool { panic!("legacy wait cannot redrive an autonomous child") }
    pub mod shared_ingress {pub mod owner {pub mod runtime {
        use crate::{PumpChannel,AUTH_ROUTE,AUTH_DISPATCH,AUTH_REPLY,RUNNING_LANE};
        use std::sync::atomic::Ordering;
        // The native receiver/catalog is a physical source sink. Its independent route,
        // dispatch and Reply can drift from the retained channel without changing the row.
        pub fn channel_route(channel:&PumpChannel)->Result<Option<u64>,()>{
            let Some(route)=channel.ingress_route else{return Ok(None)};
            if channel.tcb!=route+2000 || channel.pml4!=route+3000 || channel.shared_va!=route+4000
                || AUTH_ROUTE.load(Ordering::Relaxed)==route {return Err(());}
            Ok(Some(route))
        }
        pub fn dispatch(route:u64)->Result<u64,()>{
            if AUTH_DISPATCH.load(Ordering::Relaxed)==route {Err(())} else {Ok(route+10)}
        }
        pub fn current_reply(route:u64)->Result<u64,()>{
            Ok(route+1000+u64::from(AUTH_REPLY.load(Ordering::Relaxed)==route))
        }
        pub fn running_lane()->Option<u64>{
            let lane=RUNNING_LANE.load(Ordering::Relaxed);(lane!=0).then_some(lane)
        }
        pub mod nested {
            pub(crate) use crate::{NestedRestoreTicket,restore_pending_ticket,pending_ticket,
                restore_ready_ticket,ticket_matches_channel};
        }
    }}}
}
mod nested { pub(crate) use crate::finish_service_await; }
unsafe fn retained_ticket_matches_channel(ticket:Ticket,route:u64,reply:u64)->bool{
    route==ticket.identity.route && reply!=0
        && (&*core::ptr::addr_of!(PARENTS)).get(ticket.index).and_then(Option::as_ref)
            .is_some_and(|row| ticket_matches(ticket,row) && row.reply==reply)
        && spawn_hosts::shared_ingress::owner::runtime::dispatch(route).ok()==Some(ticket.identity.dispatch)
        && spawn_hosts::shared_ingress::owner::runtime::current_reply(route).ok()==Some(reply)
}
// This is the physical-effect sink behind the actual restore_pending_ticket selector.
// ServiceAwait cannot enter. A certified no-effect refusal preserves the exact row.
unsafe fn restore_or_retain(owner:&mut Option<ParkedParentHandle>)->Result<(),Error>{
    let ticket=owner.as_ref().map(|h|Ticket{index:h.index,generation:h.generation,identity:h.identity})
        .ok_or(Error::Admission)?;
    if !restore_ready_ticket(ticket) || load(&REFUSE)!=0 {return Err(Error::Admission);}
    inc(&ENTERED);
    (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket.index]=None;
    let _=owner.take();
    Ok(())
}
type SchedulerYieldStep=nt_component_suspension::SchedulerYieldStep<Ticket>;
#[derive(Clone,Copy,Eq,PartialEq)]
enum SchedulerYieldOrigin{NestedRestore,PhysicalParkRetained}
#[derive(Clone,Copy)]
struct Entered{step:SchedulerYieldStep,route:Option<u64>,channel:PumpChannel,result:PumpResult}
#[derive(Clone,Copy)]
struct PumpChannel{ingress_route:Option<u64>,reply_cap:u64,tcb:u64,pml4:u64,shared_va:u64}
#[derive(Clone,Copy)]
struct Wait{route:u64,dispatch:u64,reply:u64,token:u64}
#[derive(Clone,Copy)]
struct PumpResult{reply_cap:u64,service_wait_yield:Option<Wait>}
impl PumpResult{
    fn is_nested_acknowledged_wait_yield(&self)->bool{false}
    fn is_service_wait_yield(&self)->bool{false}
}
#[derive(Clone,Copy)]
struct PendingSchedulerYield{entered:Entered,dispatch:Option<u64>,origin:SchedulerYieldOrigin,
    waiting_for_projection:bool,waiting_for_page:bool}
#[derive(Clone,Copy)]
enum PendingSchedulerProgress{Service,Restore(Ticket)}
impl PendingSchedulerYield{
    fn new(ticket:Ticket)->Self{
        let route=ticket.identity.route;
        let channel=PumpChannel{ingress_route:Some(route),reply_cap:route+1000,
            tcb:route+2000,pml4:route+3000,shared_va:route+4000};
        Self{entered:Entered{step:SchedulerYieldStep::Restore(ticket),route:Some(route),
            channel,result:PumpResult{reply_cap:channel.reply_cap,service_wait_yield:None}},
            dispatch:Some(ticket.identity.dispatch),origin:SchedulerYieldOrigin::NestedRestore,
            waiting_for_projection:false,waiting_for_page:false}
    }
}
#[derive(Clone,Copy)]
struct ChildWorkPhysicalIdentity{route:u64,dispatch:u64,reply_cap:u64,tcb:u64,pml4:u64,shared_va:u64}
struct PendingChild{channel:PumpChannel,dispatch:u64,result:PumpResult}
struct PendingWait{entered:Entered,wait:Wait,retryable:bool}
enum HostedPumpRestore{
    SchedulerYieldRetained(PendingSchedulerYield),
    ChildWorkReady{result:PumpResult,channel:PumpChannel,dispatch:u64},
    ChildWorkPending(PendingChild),
    ParkedDispatchWait(PendingWait),
    NestedAcknowledgedWait(PendingWait),
    Other,
}
// The native continuation owns only SchedulerYieldRetained in this fixture. Other
// variants exist for the actual shared channel selector, never as fictitious ready work.
impl HostedPumpRestore{
    // The real selector is covered by `native_kept_start_wait_ready.rs`.
    fn ready_service_wait(&self)->Option<Wait>{match self{
        Self::ParkedDispatchWait(pending)|Self::NestedAcknowledgedWait(pending)=>pending.retryable.then_some(pending.wait),
        _=>None}}
}
fn service_wait_identity(wait:Wait)->u64{wait.token}
struct NativeContinuation{pump:Option<HostedPumpRestore>}
impl NativeContinuation{
    fn pending(&self)->&PendingSchedulerYield{
        let Some(HostedPumpRestore::SchedulerYieldRetained(pending))=self.pump.as_ref() else{panic!()};
        pending
    }
    fn pending_mut(&mut self)->&mut PendingSchedulerYield{
        let Some(HostedPumpRestore::SchedulerYieldRetained(pending))=self.pump.as_mut() else{panic!()};
        pending
    }
}
struct Continuation{native:NativeContinuation}
impl Continuation{
    fn retry_without_new_child(&self)->bool{self.native.pending().retryable()}
    fn child_work_ready(&self)->bool{false}
    fn awaiting_own_wake(&self)->bool{false}
}

struct Invocation{key:u64}
impl Invocation{fn key(&self)->u64{self.key}}
struct Pump{invocation:Invocation,continuation:Continuation}
enum Payload{PumpSuspended(Pump)}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Flight{PumpSuspended,PumpReturned,Blocked}
struct Row{id:u64,irp_id:Option<u64>,flight:Flight,plain_pump:Option<KeptFilePump<u64,u64>>,
    payload:Option<Payload>,proof_scope:Option<u64>,live:bool}
impl Row{fn live_route(&self)->bool{self.live}}
trait RawIrp{fn raw(self)->u64;}
impl RawIrp for u64{fn raw(self)->u64{self}}
mod hosted_file_owners{pub(crate) use crate::plain_restore_ready_identity;}
static mut ROWS:Vec<Row>=Vec::new();
static mut ORPHANS:Vec<(u64,u64,())>=Vec::new();
static mut PLAIN_REFUSALS:Vec<()>=Vec::new();
fn rows()->&'static mut Vec<Row>{unsafe{&mut *core::ptr::addr_of_mut!(ROWS)}}
fn row(id:u64)->&'static mut Row{rows().iter_mut().find(|row|row.id==id).unwrap()}
fn find(irp:u64)->Option<u64>{rows().iter().find(|row|row.irp_id==Some(irp)).map(|row|row.id)}
fn plain_pump_fault()->Option<()>{(load(&MODE)==1).then_some(())}
fn redrive_plain_child_step_orphans(){}
fn plain_child_step_orphans()->&'static mut Vec<(u64,u64,())>{unsafe{&mut *core::ptr::addr_of_mut!(ORPHANS)}}
fn suspended_pump_child_ready(_irp:u64,_key:u64)->bool{false}
fn record_suspended_pump_child_step(_irp:u64,_key:u64,_step:())->Result<(),()>{panic!("no child may enter")}
fn trace_plain_pump(_stage:&[u8],_irp:u64){}
fn pending_scsi_proof_slot()->Option<u64>{let s=load(&ACTIVE_SCOPE);(s!=0).then_some(s)}
fn restore_pending_scsi_proof_scope(_scope:u64)->Result<(),()>{Err(())}
enum Drive{Retained,Returned,Blocked}
// Physical File continuation sink. The real plain-row selector invokes this by its exact
// current native key. The real scheduler retry step and ticket phase choose effect entry.
unsafe fn resume_suspended_port_connect_pump(irp:u64,key:u64)->Drive{
    let Some(id)=find(irp) else{return Drive::Blocked;};
    let owner=row(id);
    if !owner.live || owner.flight!=Flight::PumpSuspended{return Drive::Blocked;}
    let Some(Payload::PumpSuspended(pump))=owner.payload.as_mut() else{return Drive::Blocked;};
    if pump.invocation.key()!=key{return Drive::Blocked;}
    // The actual scheduler refuses a foreign running lane before retrying the ticket.
    if spawn_hosts::shared_ingress::owner::runtime::running_lane().is_some(){return Drive::Retained;}
    inc(&ATTEMPTS);
    let step=retry_scheduler_yield_restore(pump.continuation.native.pending().entered.step);
    pump.continuation.native.pending_mut().entered.step=step;
    match step{
        SchedulerYieldStep::Receive=>{
            let ticket=if id==101{TICKET}else{OTHER};
            let reply=services().take_reply(ticket).expect("only the settled service can reply");
            assert_eq!(reply,(900+id,700+id));inc(&REPLIES);
            owner.flight=Flight::PumpReturned;owner.payload=None;Drive::Returned
        }
        SchedulerYieldStep::Quarantined(_)=>{owner.flight=Flight::Blocked;Drive::Blocked}
        _=>Drive::Retained,
    }
}
fn settle_plain_drive(irp:u64,caller_key:Option<u64>,result:Drive)->bool{
    // install_file deliberately distinguishes the original selector (id+1)
    // from the current native continuation (id+2). Forward the original pair.
    assert_eq!(caller_key,Some(irp-1000+1));!matches!(result,Drive::Retained)
}

type Svc = ServiceContinuations<Ticket,ParkedParentHandle,u64,u64,u64,u64>;
static mut SERVICES:Option<Svc>=None;
fn services()->&'static mut Svc{unsafe{(&mut *core::ptr::addr_of_mut!(SERVICES)).as_mut().unwrap()}}
fn retry_with_reason(pump:u64)->(PumpProgress<u64,u64>,u64){
    inc(&SERVICE_EFFECTS);(PumpProgress::Finished(pump),0)
}
fn finish_kept_service_step(_key:Ticket,step:u64,result:u64)->Completion<u64,u64,u64>{
    assert_eq!(step,result);Completion::Reply(result)
}
fn trace_kept_service(_stage:&[u8],_key:Ticket,_kind:u64,_settled:u64,_reason:u64){}
fn trace(_stage:&[u8],_key:Ticket){}
fn clear_kept_service_sample(_key:Ticket){}
fn drive_tails()->Option<usize>{Some(0)}
fn retry_fenced()->usize{0}
mod driver_launch{
    use super::*;
    pub fn nested_hosted_hook_class_startup_retry_identity()->Option<u64>{None}
    pub fn with_service_continuations<T>(f:impl FnOnce(&mut Svc)->T)->T{f(services())}
    pub unsafe fn redrive_plain_file_pumps()->usize{redrive_plain_suspended_pumps()}
    pub(crate) use crate::plain_file_restore_ready_identity;
    pub fn kept_receive_ready_identity()->Option<u64>{None}
}
struct ExecNtHandler;
struct ParkedTurns;
impl ParkedTurns{fn add_device(&self)->Option<u64>{None}}
fn root_add_device_disposition(_handler:&ExecNtHandler,_owner:u64)
    ->Option<(nt_driver_start::ParkedAddDeviceDisposition,u64)>{None}
fn nested_hosted_file_work_ready()->bool{false}
fn nested_runner_deadlines()->Vec<Option<u64>>{Vec::new()}
mod parked_turns{pub fn deferred_start_ready()->bool{false}}
fn queued_settlement_ready()->Option<u64>{None}
mod kernel_provider_activation{pub fn process_exit_retry_ready_identity()->Option<u64>{None}}
mod service_sec_image{pub fn drive_one_nested_file_child_step()->(){panic!("unexpected child")}}
"#;

const CASES: &str = r#"
fn install_file(id:u64,ticket:Ticket){
    rows().push(Row{id,irp_id:Some(id+1000),flight:Flight::PumpSuspended,
        plain_pump:Some(KeptFilePump::Suspended(id+1)),
        payload:Some(Payload::PumpSuspended(Pump{invocation:Invocation{key:id+2},
            continuation:Continuation{native:NativeContinuation{pump:Some(
                HostedPumpRestore::SchedulerYieldRetained(PendingSchedulerYield::new(ticket)))}}})),
        proof_scope:None,live:true});
}
fn install_service(id:u64,ticket:Ticket){
    assert!(services().register(ticket,handle(ticket),700+id,700+id).is_ok());
    assert_eq!(services().intercept(|candidate|candidate==ticket,900+id),Ok(ticket));
}
unsafe fn reset(){
    (&mut *core::ptr::addr_of_mut!(PARENTS)).clear();
    (&mut *core::ptr::addr_of_mut!(PARENTS)).extend([Some(parent(TICKET,ParentPhase::ServiceAwait)),None]);
    *core::ptr::addr_of_mut!(SERVICES)=Some(Svc::new());
    rows().clear();plain_child_step_orphans().clear();
    for counter in [&ATTEMPTS,&ENTERED,&REPLIES,&SERVICE_EFFECTS,&REFUSE,&ACTIVE_SCOPE,&MODE,
        &AUTH_ROUTE,&AUTH_DISPATCH,&AUTH_REPLY,&RUNNING_LANE]{set(counter,0);}
}
unsafe fn ready()->ReadyNow{root_work_ready_now(&ExecNtHandler,&ParkedTurns)}
unsafe fn after_same_pass(){
    reset();install_file(101,TICKET);install_service(101,TICKET);
    assert!(pending_ticket(TICKET));assert!(!restore_ready_ticket(TICKET));
    assert_eq!(ready().source(),Some(WakeSource::KeptPump));
    assert_eq!(drive_unguarded(),1,"only the service made progress");
    assert_eq!(load(&ATTEMPTS),1,"the exact plain row tried first");
    assert_eq!(load(&ENTERED),0);assert_eq!(load(&REPLIES),0);
    assert_eq!(load(&SERVICE_EFFECTS),1);
    assert!(restore_ready_ticket(TICKET),"real service completion hands back the exact ticket");
    assert!(services().settled(TICKET));assert_eq!(services().ready_identity(),None);
}
fn pending_mut(id:u64)->&'static mut PendingSchedulerYield{
    let Some(Payload::PumpSuspended(pump))=row(id).payload.as_mut() else{panic!()};
    pump.continuation.native.pending_mut()
}
#[test]
fn a_plain_row_whose_parked_wait_holds_its_next_message_requests_one_poll(){unsafe{
    reset();install_file(101,TICKET);
    let wait=Wait{route:71,dispatch:81,reply:1071,token:5};
    let entered=pending_mut(101).entered;
    let mut wake=ParkedTurnWake::new();let epoch=WakeEpochs::default();wake.observe_park(epoch);
    let mut keep=|retryable|{
        let Some(Payload::PumpSuspended(pump))=row(101).payload.as_mut() else{panic!()};
        pump.continuation.native.pump=Some(HostedPumpRestore::ParkedDispatchWait(PendingWait{entered,wait,retryable}));
    };
    keep(false);assert_eq!(ready(),ReadyNow::NONE);
    keep(true);
    assert!(matches!(wake.before_receive(epoch,ready()),ParkedReceive::Poll(_)));
    assert_eq!(wake.before_receive(epoch,ready()),ParkedReceive::Block);
}}
#[test]
fn older_late_ready_and_removal_change_the_exact_set_identity(){unsafe{
    reset();
    (&mut *core::ptr::addr_of_mut!(PARENTS))[1]=Some(parent(OTHER,ParentPhase::ServiceAwait));
    install_file(102,OTHER);install_service(102,OTHER);
    assert_eq!(drive_unguarded(),1);
    let newer=ready();assert!(newer.plain_file_restore.is_some());
    let epoch=WakeEpochs::default();let mut wake=ParkedTurnWake::new();wake.observe_park(epoch);
    assert!(matches!(wake.before_receive(epoch,newer),ParkedReceive::Poll(_)));
    assert_eq!(wake.before_receive(epoch,newer),ParkedReceive::Block);

    // The newer owner refuses without effect while the older service settles on the same pass.
    set(&REFUSE,1);install_file(101,TICKET);install_service(101,TICKET);
    assert_eq!(drive_unguarded(),1);assert!(restore_ready_ticket(TICKET));
    assert!(restore_ready_ticket(OTHER));assert_eq!(services().ready_identity(),None);
    let both=ready();assert_ne!(both.plain_file_restore,newer.plain_file_restore);
    assert!(matches!(wake.before_receive(epoch,both),ParkedReceive::Poll(_)));
    rows().swap(0,1);
    assert_eq!(ready(),both,"Vec order cannot create a wake");
    assert_eq!(wake.before_receive(epoch,both),ParkedReceive::Block);

    // The older owner is removed from the ready set while the newer one remains.
    row(101).flight=Flight::PumpReturned;
    let remaining=ready();assert_eq!(remaining,newer);
    assert!(matches!(wake.before_receive(epoch,remaining),ParkedReceive::Poll(_)));
    assert_eq!(wake.before_receive(epoch,remaining),ParkedReceive::Block);
}}

#[test]
fn stale_physical_channel_dispatch_and_reply_do_not_publish_a_ready_identity(){unsafe{
    for case in 0..10{
        after_same_pass();assert!(ready().plain_file_restore.is_some());
        let pending=pending_mut(101);
        match case{
            0=>set(&AUTH_ROUTE,TICKET.identity.route),
            1=>set(&AUTH_DISPATCH,TICKET.identity.route),
            2=>set(&AUTH_REPLY,TICKET.identity.route),
            3=>pending.entered.route=Some(OTHER.identity.route),
            4=>pending.entered.channel.ingress_route=Some(OTHER.identity.route),
            5=>pending.entered.channel.tcb+=1,
            6=>pending.entered.channel.pml4+=1,
            7=>pending.dispatch=Some(OTHER.identity.dispatch),
            8=>pending.entered.result.reply_cap+=1,
            9=>pending.entered.channel.reply_cap+=1,
            _=>unreachable!(),
        }
        assert_eq!(ready(),ReadyNow::NONE,"stale physical case {case}");
        assert_eq!(load(&ENTERED),0,"readiness must not enter a restore");
        assert_eq!(load(&REPLIES),0);
    }
}}

#[test]
fn same_pass_service_settlement_requests_a_root_poll_for_the_exact_plain_restore(){unsafe{
    after_same_pass();
    let mut wake=ParkedTurnWake::new();let epoch=WakeEpochs::default();
    wake.observe_park(epoch);
    let observed=ready();
    // Show the next pass can actually finish the same owner, independent of how it wakes.
    assert_eq!(drive_unguarded(),1);
    assert_eq!(load(&ENTERED),1);assert_eq!(load(&REPLIES),1);
    assert_eq!(load(&SERVICE_EFFECTS),1);assert_eq!(drive_unguarded(),0);
    assert!(matches!(wake.before_receive(epoch,observed),ParkedReceive::Poll(_)),
        "the newly actionable plain File restore must not wait for an unrelated event");
}}
#[test]
fn an_unchanged_no_effect_restore_can_poll_once_and_then_wait(){unsafe{
    after_same_pass();set(&REFUSE,1);
    let mut wake=ParkedTurnWake::new();let epoch=WakeEpochs::default();wake.observe_park(epoch);
    let first=ready();
    let selected=wake.before_receive(epoch,first);
    assert_eq!(drive_unguarded(),0);assert_eq!(load(&ATTEMPTS),2);
    assert_eq!(load(&ENTERED),0);assert!(restore_ready_ticket(TICKET));
    let second=ready();assert_eq!(first,second,"a no-effect refusal cannot republish readiness");
    assert_eq!(wake.before_receive(epoch,second),ParkedReceive::Block);
    assert!(matches!(selected,ParkedReceive::Poll(_)),"ready restore gets its one poll");
}}
#[test]
fn a_held_service_without_an_intercepted_terminal_is_not_ready(){unsafe{
    reset();install_file(101,TICKET);
    assert!(pending_ticket(TICKET));assert!(!restore_ready_ticket(TICKET));
    assert_eq!(ready(),ReadyNow::NONE);
    assert_eq!(drive_unguarded(),0);assert_eq!(load(&ENTERED),0);
}}
#[test]
fn other_ready_service_stays_visible_while_a_foreign_plain_row_is_ineligible(){unsafe{
    reset();install_file(101,TICKET);row(101).live=false;
    (&mut *core::ptr::addr_of_mut!(PARENTS))[0].as_mut().unwrap().phase=ParentPhase::Quarantined;
    (&mut *core::ptr::addr_of_mut!(PARENTS))[1]=Some(parent(OTHER,ParentPhase::ServiceAwait));
    install_service(102,OTHER);
    assert!(!restore_ready_ticket(TICKET));
    let before=ready();assert_eq!(before.source(),Some(WakeSource::KeptPump));
    assert_eq!(load(&ENTERED),0);
}}
#[test]
fn a_saved_scope_refusal_does_not_republish_the_same_restore(){unsafe{
    after_same_pass();
    set(&ACTIVE_SCOPE,10);
    assert_eq!(ready(),ReadyNow::NONE,"a live scope excludes the root resume");
    set(&ACTIVE_SCOPE,0);
    row(101).proof_scope=Some(11);
    let mut wake=ParkedTurnWake::new();let epoch=WakeEpochs::default();wake.observe_park(epoch);
    let first=ready();assert!(first.plain_file_restore.is_some());
    assert!(matches!(wake.before_receive(epoch,first),ParkedReceive::Poll(_)));
    // The real scoped_resume policy attempts to restore the exact saved scope; our
    // scope-effect sink certifies no effect. No File restore is attempted or consumed.
    assert_eq!(drive_unguarded(),0);assert_eq!(load(&ATTEMPTS),1);
    assert_eq!(load(&ENTERED),0);assert!(restore_ready_ticket(TICKET));
    assert_eq!(ready(),first);
    assert_eq!(wake.before_receive(epoch,ready()),ParkedReceive::Block);
}}
#[test]
fn ineligible_and_uncertain_plain_rows_do_not_publish_ready_work(){unsafe{
    for case in 0..10{
        after_same_pass();
        match case{
            0=>row(101).flight=Flight::Blocked,
            1=>row(101).plain_pump=Some(KeptFilePump::Returned(102,5)),
            2=>row(101).live=false,
            3=>{let Some(Payload::PumpSuspended(pump))=row(101).payload.as_mut() else{panic!()};
                pump.continuation.native.pending_mut().entered.step=SchedulerYieldStep::Quarantined(TICKET);}
            4=>(&mut *core::ptr::addr_of_mut!(PARENTS))[0].as_mut().unwrap().generation+=1,
            5=>set(&ACTIVE_SCOPE,10),
            6=>(&mut *core::ptr::addr_of_mut!(PARENTS))[0].as_mut().unwrap().physical.step=RestoreStep::UncertainRelease,
            7=>set(&RUNNING_LANE,1),
            8=>set(&MODE,1),
            9=>plain_child_step_orphans().push((1101,103,())),
            _=>unreachable!(),
        }
        assert_eq!(ready(),ReadyNow::NONE,"ineligible case {case}");
        let entered=load(&ENTERED);
        let _=drive_unguarded();
        assert_eq!(load(&ENTERED),entered);
    }
}}
"#;
