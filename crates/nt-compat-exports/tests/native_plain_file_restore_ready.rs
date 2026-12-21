//! #382: a plain File's exact restore may become ready after its turn in the same
//! root pass. Extract native selectors/order and the actual shared pure state machines.
//! Native mapping/receive and semantic service work are explicit effect sinks.
use std::process::Command;

const ROOT: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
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
        (NESTED, "unsafe fn restore_ready_ticket("),
        (NESTED, "pub(crate) unsafe fn finish_service_await("),
        (NESTED, "pub(crate) unsafe fn restore_pending_ticket("),
        (NESTED, "fn claim_refused("),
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
    fixture.push_str("}\n");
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

#[derive(Clone,Copy,Eq,PartialEq,Debug)]
struct Identity {route:u64,dispatch:u64}
impl Identity {
    fn identity(&self)->Self{*self}
    fn route(self)->u64{self.route}
    fn dispatch(self)->u64{self.dispatch}
}
type NestedExecutionScope=Identity;
#[derive(Clone,Copy,Eq,PartialEq,Debug)]
pub(crate) struct NestedRestoreTicket {index:usize,generation:u64,identity:Identity}
#[derive(Debug)]
struct ParkedParentHandle {index:usize,generation:u64,identity:Identity}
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
    phase:ParentPhase,physical:Physical,claimed_receive:Option<u64>}
static mut PARENTS:Vec<Option<Parent>>=Vec::new();
#[derive(Debug)] enum Error {Admission}
type Ticket = NestedRestoreTicket;
const TICKET:Ticket=Ticket{index:0,generation:8,identity:Identity{route:71,dispatch:81}};
const OTHER:Ticket=Ticket{index:1,generation:9,identity:Identity{route:72,dispatch:82}};
fn parent(ticket:Ticket,phase:ParentPhase)->Parent{
    Parent{generation:ticket.generation,scope:Some(ticket.identity),route:ticket.identity.route,
        dispatch:ticket.identity.dispatch,phase,physical:Physical{held:true,step:RestoreStep::Canonical},
        claimed_receive:None}
}
fn handle(t:Ticket)->ParkedParentHandle{ParkedParentHandle{index:t.index,generation:t.generation,identity:t.identity}}
mod spawn_hosts {pub mod shared_ingress {pub mod owner {pub mod runtime {
    pub mod nested {
        pub(crate) use crate::{NestedRestoreTicket,restore_pending_ticket,pending_ticket};
    }
}}}}
mod nested { pub(crate) use crate::finish_service_await; }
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
struct Entered{step:SchedulerYieldStep}
#[derive(Clone,Copy)]
struct PendingSchedulerYield{entered:Entered,origin:SchedulerYieldOrigin,waiting_for_projection:bool,waiting_for_page:bool}
#[derive(Clone,Copy)]
enum PendingSchedulerProgress{Service,Restore(Ticket)}
impl PendingSchedulerYield{
    fn new(ticket:Ticket)->Self{Self{entered:Entered{step:SchedulerYieldStep::Restore(ticket)},
        origin:SchedulerYieldOrigin::NestedRestore,waiting_for_projection:false,waiting_for_page:false}}
}
// The native continuation owns only SchedulerYieldRetained in this fixture. Its retryable
// predicate is the actual PendingSchedulerYield policy, with no new child/wake kind.
struct Continuation{pending:PendingSchedulerYield}
impl Continuation{
    fn retry_without_new_child(&self)->bool{self.pending.retryable()}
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
    inc(&ATTEMPTS);
    let step=retry_scheduler_yield_restore(pump.continuation.pending.entered.step);
    pump.continuation.pending.entered.step=step;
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
fn settle_plain_drive(_irp:u64,result:Drive)->bool{!matches!(result,Drive::Retained)}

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
            continuation:Continuation{pending:PendingSchedulerYield::new(ticket)}})),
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
    for counter in [&ATTEMPTS,&ENTERED,&REPLIES,&SERVICE_EFFECTS,&REFUSE,&ACTIVE_SCOPE,&MODE]{set(counter,0);}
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
fn ineligible_and_uncertain_plain_rows_do_not_publish_ready_work(){unsafe{
    for case in 0..7{
        after_same_pass();
        match case{
            0=>row(101).flight=Flight::Blocked,
            1=>row(101).plain_pump=Some(KeptFilePump::Returned(102,5)),
            2=>row(101).live=false,
            3=>{let Some(Payload::PumpSuspended(pump))=row(101).payload.as_mut() else{panic!()};
                pump.continuation.pending.entered.step=SchedulerYieldStep::Quarantined(TICKET);}
            4=>(&mut *core::ptr::addr_of_mut!(PARENTS))[0].as_mut().unwrap().generation+=1,
            5=>set(&ACTIVE_SCOPE,10),
            6=>(&mut *core::ptr::addr_of_mut!(PARENTS))[0].as_mut().unwrap().physical.step=RestoreStep::UncertainRelease,
            _=>unreachable!(),
        }
        assert_eq!(ready(),ReadyNow::NONE,"ineligible case {case}");
        let entered=load(&ENTERED);
        let _=drive_unguarded();assert_eq!(load(&ENTERED),entered);
    }
}}
"#;
