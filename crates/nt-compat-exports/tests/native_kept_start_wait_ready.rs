//! An acknowledged nested START remains in the backend kept-pump table, even after
//! its source Reply has been sent. A later exact receive arrival may make it drivable
//! after the ordinary root pass checked it. Physical receive, provider resumption and
//! completion are controlled sinks; the real selectors, row ledger and wake record run.

use std::process::Command;
const BACKEND: &str = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");
const SCHED: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LEDGER: &str = include_str!("../../../components/ntos-executive/src/component_ingress_services.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TURNS: &str = include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
const WAKE: &str = include_str!("../../nt-driver-start/src/parked_turn_wake.rs");
const KEPT_ROWS: &str = include_str!("../../nt-hosted-runtime/src/backend_pump_rows.rs");
const FILE_ROWS: &str = include_str!("../../nt-hosted-runtime/src/file_pump_return.rs");

fn item(source: &str, signature: &str, end: &str) -> String {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let stop = source[start..].find(end).unwrap_or_else(|| panic!("unclosed {signature}")) + start + end.len() - 1;
    source[start..stop].replace("pub(super) ", "pub(crate) ")
}
fn model(source: &str) -> &str { source.split("\n#[cfg(test)]").next().unwrap() }

#[test]
fn exact_kept_start_acknowledged_wait_can_wake_an_ordinary_root_pass() {
    let mut fixture = format!(
        "extern crate alloc;\nmod file_pump_return {{ {} }}\nmod nt_hosted_runtime {{\n{}\npub use crate::file_pump_return::{{ScopedResume,scoped_resume}};\n}}\n#[derive(Clone,Copy,Debug,Eq,PartialEq)] struct ParkedTurn;\nmod nt_driver_start {{ {}\n{}\n{}\n#[derive(Clone,Copy,Eq,PartialEq)] pub enum ParkedAddDeviceDisposition {{ RunChild }}\n}}\n{SUPPORT}",
        model(FILE_ROWS), model(KEPT_ROWS), WAKE.split("\n/// What a parked turn waits on when it blocks.").next().unwrap(),
        item(WAKE, "pub enum RootHold {", "\n}\n"),
        item(WAKE, "pub const fn wake_record_consulted(", "\n}\n"));
    // RootHold's derive is just above the extracted enum.
    fixture = fixture.replace("pub enum RootHold {", "#[derive(Clone,Copy)] pub enum RootHold {");
    for (source, signature) in [
        (ROOT, "pub(crate) unsafe fn root_work_ready_now("),
        (LEDGER, "pub(crate) unsafe fn service_wait_resume_ready_exact("),
        (BACKEND, "unsafe fn backend_resume_scope_available("),
        (BACKEND, "unsafe fn ordinary_start_fences("),
        (BACKEND, "pub(super) unsafe fn ready_receive_identity("),
        (DRIVER, "pub(crate) unsafe fn kept_receive_ready_identity("),
        (LEDGER, "pub(crate) unsafe fn acknowledged_service_wait_identity("),
        (SCHED, "unsafe fn entry_file_wait_current("),
        (SCHED, "pub(super) fn service_wait_identity("),
        (BACKEND, "pub(super) unsafe fn redrive()"),
        (BACKEND, "unsafe fn resume_claimed_backend("),
    ] {
        fixture.push_str(&item(source, signature, "\n}\n"));
        fixture.push('\n');
    }
    for (ty, source, signatures) in [
        ("PendingNestedAcknowledgedWait", SCHED.split("impl PendingNestedAcknowledgedWait {").nth(1).unwrap(),
            &["fn ready("][..]),
        ("HostedPumpRestore", SCHED, &["pub(super) fn nested_wait_identity(", "pub(super) unsafe fn ready_nested_acknowledged_wait(", "pub(super) unsafe fn ready_service_wait(", "pub(crate) fn retryable_continuation("][..]),
        ("FileIrpPumpContinuation", DRIVER, &["pub(super) fn restore_retryable(", "pub(super) fn retry_without_new_child("][..]),
        ("Continuation", BACKEND, &["fn nested_wait_identity(", "fn retryable(", "unsafe fn resume(self, output:"][..]),
        ("ParkedTurns", TURNS, &["pub(super) unsafe fn receive_blocks("][..]),
    ] {
        fixture.push_str(&format!("\nimpl {ty} {{\n"));
        for signature in signatures {
            fixture.push_str(&item(source, signature, "\n    }\n"));
            fixture.push('\n');
        }
        fixture.push_str("}\n");
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("ntos-kept-start-wake-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary).output().unwrap();
    let result = if compile.status.success() {
        Some(Command::new(&binary).arg("--test-threads=1").output().unwrap())
    } else { None };
    let _ = std::fs::remove_dir_all(&directory);
    assert!(compile.status.success(), "actual backend START fixture compile:\n{}", String::from_utf8_lossy(&compile.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "actual backend START fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use nt_driver_start::{ReadyNow,ParkedTurnWake,WakeEpochs};
use nt_hosted_runtime::{KeptBackendPumps,BackendTicket,BackendCollect};
use std::sync::atomic::{AtomicU64, AtomicBool, Ordering};
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct LaneHandle { index:u32, generation:u64 }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct PhysicalIdentity { domain:u64, domain_generation:u64, lane:LaneHandle, executor:u64 }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) struct PeerRoute { badge:u64, owner:PhysicalIdentity }
impl PeerRoute { fn identity(self)->PhysicalIdentity { self.owner } fn badge(self)->u64{self.badge}
    fn endpoint(self)->u64{82545} }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) struct LaneDispatchIdentity { lane:LaneHandle, epoch:u64 }
impl LaneDispatchIdentity { fn epoch(self)->u64{self.epoch} }
mod nt_component_suspension {
    pub(crate) use crate::LaneDispatchIdentity;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub enum LanePhase{Suspended}
    pub mod peer_registry { pub(crate) use crate::PeerRoute; }
}
mod win32k_glue {
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct ServiceWaitYield { pub route:PeerRoute, pub dispatch:LaneDispatchIdentity, pub reply:u64, pub token:u64 }
}
use win32k_glue::ServiceWaitYield;
const ROUTE:PeerRoute = PeerRoute { badge:1152921504606846997, owner:PhysicalIdentity {
    domain:58,domain_generation:59,lane:LaneHandle{index:17,generation:1},executor:220146} };
const WAIT:ServiceWaitYield = ServiceWaitYield { route:ROUTE,
    dispatch:LaneDispatchIdentity{lane:ROUTE.owner.lane,epoch:1849}, reply:82768, token:144 };
const OTHER_ROUTE:PeerRoute = PeerRoute {badge:1152921504606846996,owner:PhysicalIdentity {
    domain:55,domain_generation:56,lane:LaneHandle{index:16,generation:1},executor:212570}};
const OTHER_WAIT:ServiceWaitYield = ServiceWaitYield {route:OTHER_ROUTE,
    dispatch:LaneDispatchIdentity{lane:OTHER_ROUTE.owner.lane,epoch:1856},reply:82773,token:145};
const IRP:u64 = 8796093022211;
const OTHER_IRP:u64 = 8796093022212;
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum WaitPhase { Parked, Acknowledged }
struct WaitRow { route:PeerRoute, dispatch:LaneDispatchIdentity, reply:u64, token:u64, phase:WaitPhase }
impl WaitRow { fn new(wait:ServiceWaitYield)->Self{Self{route:wait.route,dispatch:wait.dispatch,
    reply:wait.reply,token:wait.token,phase:WaitPhase::Acknowledged}} }
#[derive(Clone,Copy)]
struct Physical { route:PeerRoute, dispatch:LaneDispatchIdentity, reply:u64, token:u64,
    successor:Option<PeerRoute>, running:bool }
impl Physical {const fn new(wait:ServiceWaitYield)->Self{Self{route:wait.route,dispatch:wait.dispatch,
    reply:wait.reply,token:wait.token,successor:None,running:false}}}
static mut PHYSICAL:Physical = Physical::new(WAIT);
static mut OTHER_PHYSICAL:Option<Physical>=None;
static mut WAITS:Vec<WaitRow> = Vec::new();
#[derive(Debug,Eq,PartialEq)] enum Error { Admission }
fn physical(route:PeerRoute)->Option<Physical>{unsafe{
    if PHYSICAL.route==route {Some(PHYSICAL)} else {OTHER_PHYSICAL.filter(|row|row.route==route)}
}}
pub(crate) fn dispatch(route:PeerRoute)->Result<LaneDispatchIdentity,Error>{physical(route).map(|row|row.dispatch).ok_or(Error::Admission)}
pub(crate) fn current_reply(route:PeerRoute)->Result<u64,Error>{physical(route).map(|row|row.reply).ok_or(Error::Admission)}
// Physical receiver/route/lane sinks. The exact ledger predicate selecting a held
// successor is extracted unchanged; neither an arbitrary route nor stale Reply is ready.
fn next_message(route:PeerRoute)->Result<Option<()>,Error>{
    Ok((physical(route).ok_or(Error::Admission)?.successor==Some(route)).then_some(()))
}
struct Lanes;
impl Lanes {
    fn phase(&self,lane:LaneHandle)->Result<nt_component_suspension::LanePhase,()>{unsafe{
        [Some(PHYSICAL),OTHER_PHYSICAL].into_iter().flatten().find(|row|row.route.identity().lane==lane)
            .map(|_|nt_component_suspension::LanePhase::Suspended).ok_or(())
    }}
    fn external_top(&self,lane:LaneHandle)->Result<Option<u64>,()>{unsafe{
        Ok([Some(PHYSICAL),OTHER_PHYSICAL].into_iter().flatten().find(|row|row.route.identity().lane==lane).map(|row|row.token))
    }}
    fn can_resume_external(&self,lane:LaneHandle,reply:u64,token:u64)->Result<bool,()>{unsafe{
    Ok([Some(PHYSICAL),OTHER_PHYSICAL].into_iter().flatten().any(|row| !row.running
        && row.route.identity().lane==lane && row.reply==reply && row.token==token))
}} }
fn lanes()->Lanes{Lanes}
#[derive(Clone,Copy)] struct EntryFileWaitOwner;
impl EntryFileWaitOwner {fn parent_is(self,_:u64)->bool{false}
    fn current_child(self,_:PeerRoute,_:LaneDispatchIdentity)->bool{false}}
#[derive(Clone,Copy)] struct Caps{nested_acknowledged_wait_yield:bool,entry_file_wait:Option<EntryFileWaitOwner>}
#[derive(Clone,Copy)] pub(crate) struct PumpChannel{ingress_route:PeerRoute,reply_cap:u64,tcb:u64,caps:Caps}
#[derive(Clone,Copy)] pub(crate) struct PumpResult{reply_cap:u64,service_wait_yield:Option<ServiceWaitYield>,nested:bool}
impl PumpResult{fn is_nested_acknowledged_wait_yield(&self)->bool{self.nested}}
#[derive(Clone,Copy)] pub(crate) struct ParkedParentHandle;
impl ParkedParentHandle {fn ticket(self)->u64{1}}
#[derive(Clone,Copy)] struct Entered{channel:PumpChannel,result:PumpResult,route:Option<PeerRoute>,parent:Option<ParkedParentHandle>}
pub(crate) fn channel_route(channel:&PumpChannel)->Result<Option<PeerRoute>,Error>{
    let row=physical(channel.ingress_route).ok_or(Error::Admission)?;
    if row.route.identity().executor!=channel.tcb{return Err(Error::Admission);}
    Ok(Some(row.route))
}
mod spawn_hosts {
    pub(crate) use crate::{PumpChannel,PumpResult};
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        pub(crate) use crate::{service_wait_resume_ready_exact,channel_route,dispatch,current_reply,
            acknowledged_service_wait_identity};
        pub fn running_lane()->Option<crate::LaneHandle>{unsafe{
            [Some(crate::PHYSICAL),crate::OTHER_PHYSICAL].into_iter().flatten()
                .find(|row|row.running).map(|row|row.route.identity().lane)
        }}
        pub mod nested {pub(crate) use crate::ParkedParentHandle;}
    }}}
}
struct PendingNestedAcknowledgedWait { wait:ServiceWaitYield, retryable:bool, entered:Entered }
fn trace_nested_ack_wait(_: &[u8],_:&PendingNestedAcknowledgedWait,_:u64,_:Option<Option<LaneHandle>>){}
struct NoWork;
impl NoWork { fn retryable(&self)->bool{false} fn ready(&self)->bool{false} }
pub(crate) enum HostedPumpRestore { NestedAcknowledgedWait(PendingNestedAcknowledgedWait), ChildWorkPending(NoWork),
    SchedulerYieldRetained(NoWork), ParkedDispatchWait(ParkedWait), Other }
struct ParkedWait{wait:ServiceWaitYield,ready:bool}
impl ParkedWait{fn ready(&self)->bool{self.ready}}
mod component_scheduler { pub(crate) use crate::{HostedPumpRestore,service_wait_identity}; }

type HostedIrpTransportResult = u64;
struct FileIrpPumpContinuation { pump:Option<HostedPumpRestore>, child_step:Option<()>, ingress_route:PeerRoute, canonical_irp_id:u64 }
enum FileIrpResumeProgress { Completed(HostedIrpTransportResult), ChildWorkYield(FileIrpPumpContinuation) }
impl FileIrpPumpContinuation {
    unsafe fn resume_after_child(self,_:&mut[u8])->Result<FileIrpResumeProgress,Self>{
        let Some(HostedPumpRestore::NestedAcknowledgedWait(pending))=self.pump.as_ref() else {panic!("foreign pump entered")};
        assert!(pending.ready(),"only its exact retained receive may enter");
        ATTEMPTS.fetch_add(1,Ordering::SeqCst);
        if REFUSE.load(Ordering::SeqCst) {return Err(self);}
        assert_eq!(pending.wait.route,self.ingress_route);
        if pending.wait==WAIT{PHYSICAL.successor=None;}
        else if pending.wait==OTHER_WAIT{OTHER_PHYSICAL.as_mut().unwrap().successor=None;}
        else{panic!("foreign wait entered");}
        RESUMES.fetch_add(1,Ordering::SeqCst);
        Ok(FileIrpResumeProgress::Completed(self.canonical_irp_id))
    }
}
mod hosted_video_find_adapter { pub struct Kept; impl Kept {pub fn retryable(&self)->bool{false} pub unsafe fn resume(self)->Result<u64,Self>{panic!("video entered")} } }
enum Continuation {File(FileIrpPumpContinuation),VideoFindAdapter(hosted_video_find_adapter::Kept)}
struct BackendTail;
impl BackendTail {fn finish_returned(self,result:u64)->u64{result}}
struct KeptBackend{continuation:Continuation,output:Vec<u8>,tail:BackendTail,start_irp_id:Option<u64>,refused_child_epoch:Option<u64>}
type Returned=(HostedIrpTransportResult,Vec<u8>);
static mut KEPT:KeptBackendPumps<KeptBackend,Returned>=KeptBackendPumps::new();
fn kept()->&'static mut KeptBackendPumps<KeptBackend,Returned>{unsafe{&mut *core::ptr::addr_of_mut!(KEPT)}}
fn trace(_:&[u8],_:u64){}
fn trace_start_nested_wait_owner(_:u64,_:u64,_:ServiceWaitYield){}
mod completion_retry { pub fn returned(){} }
static ATTEMPTS:AtomicU64=AtomicU64::new(0);
static RESUMES:AtomicU64=AtomicU64::new(0);
static REFUSE:AtomicBool=AtomicBool::new(false);
static FENCE:AtomicU64=AtomicU64::new(0);
type ActivePendingScsiProofAuthority=u64;
fn pending_scsi_proof_slot()->Option<u64>{(FENCE.load(Ordering::SeqCst)==1).then_some(1)}
mod service_sec_image {
    use super::*;
    pub static FILE_IO_DELIVERY_RETRY_PENDING:AtomicBool=AtomicBool::new(false);
    pub struct Turns {pub queued_callback_exclusive:bool,pub add_device_exclusive:bool}
    pub fn parked_turn_snapshot()->Turns{let f=FENCE.load(Ordering::SeqCst);Turns{queued_callback_exclusive:f==3,add_device_exclusive:f==5}}
}
mod hosted_backend_pumps {pub(crate) use crate::ready_receive_identity;}
mod hosted_driver_reinitialization {pub unsafe fn ready_identity()->Option<u64>{None}}
mod hosted_driver_pnp_notification {pub unsafe fn ready_identity()->Option<u64>{None}}
mod hosted_driver_fs_change {pub unsafe fn ready_identity()->Option<u64>{None}}
mod hosted_volume_mount_request {pub unsafe fn ready_identity()->Option<u64>{None}}
mod driver_launch {
    use super::*;
    pub(crate) use crate::kept_receive_ready_identity;
    pub fn unsettled_queued_callback()->bool{FENCE.load(Ordering::SeqCst)==2}
    pub fn generic_file_pump_unsettled_after(_:u64)->bool{FENCE.load(Ordering::SeqCst)==4}
    pub fn nested_hosted_hook_class_startup_retry_identity()->Option<u64>{None}
    pub fn plain_file_restore_ready_identity()->Option<u64>{None}
    pub struct Services;
    impl Services{pub fn ready_identity(&self)->Option<u64>{None}}
    pub fn with_service_continuations<T>(f:impl FnOnce(&Services)->T)->T{f(&Services)}
}
struct ExecNtHandler;
struct ParkedTurns {add_device:Option<u64>,queued_callbacks:Vec<()>,wake:ParkedTurnWake,wakes:u64}
impl ParkedTurns {fn new()->Self{Self{add_device:None,queued_callbacks:Vec::new(),wake:ParkedTurnWake::new(),wakes:0}}
    fn add_device(&self)->Option<u64>{self.add_device}}
fn held_settlement_owner()->Option<ParkedTurn>{None}
fn wake_epochs()->WakeEpochs{WakeEpochs::default()}
fn print_str(_:&[u8]){} fn print_u64(_:u64){}
fn root_add_device_disposition(_: &ExecNtHandler,_:u64)->Option<(nt_driver_start::ParkedAddDeviceDisposition,u64)>{None}
fn nested_hosted_file_work_ready()->bool{false}
fn nested_runner_deadlines()->Vec<Option<u64>>{Vec::new()}
mod parked_turns{pub fn deferred_start_ready()->bool{false}}
fn queued_settlement_ready()->Option<u64>{None}
mod kernel_provider_activation{pub fn process_exit_retry_ready_identity()->Option<u64>{None}}
"#;

const CASES:&str=r#"
fn parked(wait:ServiceWaitYield,retryable:bool)->HostedPumpRestore{
    HostedPumpRestore::NestedAcknowledgedWait(PendingNestedAcknowledgedWait{wait,retryable,
        entered:Entered{channel:PumpChannel{ingress_route:wait.route,reply_cap:wait.reply,
            tcb:wait.route.identity().executor,caps:Caps{nested_acknowledged_wait_yield:true,entry_file_wait:None}},
            result:PumpResult{reply_cap:wait.reply,service_wait_yield:Some(wait),nested:true},route:Some(wait.route),parent:None}})
}
unsafe fn install(wait:ServiceWaitYield,irp:u64,retryable:bool)->BackendTicket{
    kept().reserve().unwrap();
    kept().keep(KeptBackend{continuation:Continuation::File(FileIrpPumpContinuation {
        pump:Some(parked(wait,retryable)),child_step:None,ingress_route:wait.route,canonical_irp_id:irp
    }),output:Vec::new(),tail:BackendTail,start_irp_id:Some(irp),refused_child_epoch:None})
}
// A dispatch other than START: its row names no START.
unsafe fn install_other(pump:HostedPumpRestore,irp:u64)->BackendTicket{
    kept().reserve().unwrap();
    kept().keep(KeptBackend{continuation:Continuation::File(FileIrpPumpContinuation {
        pump:Some(pump),child_step:None,ingress_route:WAIT.route,canonical_irp_id:irp
    }),output:Vec::new(),tail:BackendTail,start_irp_id:None,refused_child_epoch:None})
}
#[test]
fn a_dispatch_other_than_start_also_polls_for_the_message_already_held(){unsafe{
    // The START fences (2..=5) do not hold back this row's resume, so they hide no message.
    for fence in [0,2,3,4,5] {
        let _=reset(true);KEPT=KeptBackendPumps::new();FENCE.store(fence,Ordering::SeqCst);
        let ticket=install_other(parked(WAIT,true),OTHER_IRP);let mut turns=ParkedTurns::new();
        assert_eq!(redrive(),0);assert!(turns.receive_blocks(ready(&turns)));
        PHYSICAL.successor=Some(ROUTE);
        assert!(!turns.receive_blocks(ready(&turns)),"no new event comes for a held message, fence {fence}");
        assert_eq!(redrive(),1);assert!(kept().collectable(&ticket));
        assert!(turns.receive_blocks(ready(&turns)));
    }
    // The proof scope holds every row back.
    let _=reset(true);KEPT=KeptBackendPumps::new();FENCE.store(1,Ordering::SeqCst);
    let _=install_other(parked(WAIT,true),OTHER_IRP);PHYSICAL.successor=Some(ROUTE);
    let mut turns=ParkedTurns::new();assert!(turns.receive_blocks(ready(&turns)));
}}
#[test]
fn a_dispatch_parked_in_its_own_wait_also_polls(){unsafe{
    let _=reset(true);KEPT=KeptBackendPumps::new();
    let _=install_other(HostedPumpRestore::ParkedDispatchWait(ParkedWait{wait:WAIT,ready:false}),OTHER_IRP);
    let mut turns=ParkedTurns::new();assert!(turns.receive_blocks(ready(&turns)));
    KEPT=KeptBackendPumps::new();
    let _=install_other(HostedPumpRestore::ParkedDispatchWait(ParkedWait{wait:WAIT,ready:true}),OTHER_IRP);
    assert!(!turns.receive_blocks(ready(&turns)));assert!(turns.receive_blocks(ready(&turns)));
}}
unsafe fn reset(retryable:bool)->BackendTicket{
    KEPT=KeptBackendPumps::new();
    PHYSICAL=Physical::new(WAIT);OTHER_PHYSICAL=None;WAITS=vec![WaitRow::new(WAIT)];
    ATTEMPTS.store(0,Ordering::SeqCst);RESUMES.store(0,Ordering::SeqCst);
    REFUSE.store(false,Ordering::SeqCst);FENCE.store(0,Ordering::SeqCst);
    service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.store(false,Ordering::SeqCst);
    install(WAIT,IRP,retryable)
}
unsafe fn ready(turns:&ParkedTurns)->ReadyNow{root_work_ready_now(&ExecNtHandler,turns)}
fn count(counter:&AtomicU64)->u64{counter.load(Ordering::SeqCst)}
#[test]
fn exact_next_call_after_initial_pass_requires_root_poll_and_same_ticket_drive(){unsafe{
    let ticket=reset(true); let mut turns=ParkedTurns::new();
    assert_eq!(redrive(),0);assert_eq!(count(&ATTEMPTS),0);
    assert!(turns.receive_blocks(ready(&turns)));
    // A later same-pass receiver arrival is already stored, so no new endpoint event
    // is required to run the ordinary root selector again.
    PHYSICAL.successor=Some(ROUTE);
    assert!(service_wait_resume_ready_exact(ROUTE,WAIT.dispatch,WAIT.reply,WAIT.token).unwrap());
    let observation=ready(&turns);let blocks=turns.receive_blocks(observation);
    // An independently entered ordinary pass proves that the selected real kept row is drivable.
    assert_eq!(redrive(),1);assert_eq!(count(&RESUMES),1);assert_eq!(count(&ATTEMPTS),1);
    assert!(kept().collectable(&ticket));
    assert_eq!(kept().collect(ticket),Some(BackendCollect::Collected((IRP,Vec::new()))));
    assert_eq!(redrive(),0);
    assert!(turns.receive_blocks(ready(&turns)));
    assert!(!blocks,"the exact already-held START successor has no additional arrival to wake it");
}}
#[test]
fn unchanged_no_effect_refusal_requests_only_one_poll(){unsafe{
    let ticket=reset(true);let mut turns=ParkedTurns::new();
    assert_eq!(redrive(),0);PHYSICAL.successor=Some(ROUTE);REFUSE.store(true,Ordering::SeqCst);
    let first=ready(&turns);let blocks=turns.receive_blocks(first);
    assert_eq!(redrive(),0);assert_eq!(count(&ATTEMPTS),1);assert_eq!(count(&RESUMES),0);
    assert!(!kept().collectable(&ticket));assert_eq!(ready(&turns),first);
    assert!(turns.receive_blocks(ready(&turns)),"unchanged exact refusal must not spin");
    assert!(!blocks,"the first eligible observation needs one root poll");
}}
#[test]
fn stale_uncertain_foreign_held_call_and_scope_fences_do_not_poll_or_enter(){unsafe{
    for case in 0..13 {
        let ticket=reset(case!=0);let mut turns=ParkedTurns::new();PHYSICAL.successor=Some(ROUTE);
        match case {
            0=>{},1=>PHYSICAL.route.owner.domain_generation+=1,2=>PHYSICAL.dispatch.epoch+=1,
            3=>PHYSICAL.reply+=1,4=>PHYSICAL.token+=1,5=>PHYSICAL.running=true,
            6=>PHYSICAL.successor=Some(PeerRoute{badge:ROUTE.badge+1,..ROUTE}),
            7=>WAITS[0].phase=WaitPhase::Parked,
            8..=12=>FENCE.store(case-7,Ordering::SeqCst),_=>unreachable!(),
        }
        assert!(turns.receive_blocks(ready(&turns)),"case {case} must remain blocked");
        assert_eq!(redrive(),0,"case {case} must not enter");
        assert_eq!(count(&ATTEMPTS),0);assert_eq!(count(&RESUMES),0);
        assert!(!kept().collectable(&ticket));
    }
}}
#[test]
fn exact_saved_wait_and_channel_are_required_for_a_ready_observation(){unsafe{
    for case in 0..11 {
        let ticket=reset(true);let mut turns=ParkedTurns::new();PHYSICAL.successor=Some(ROUTE);
        let id=ticket.id();let mut owner=kept().take_pump(id).unwrap();
        let Continuation::File(file)=&mut owner.continuation else{panic!()};
        let Some(HostedPumpRestore::NestedAcknowledgedWait(pending))=file.pump.as_mut() else{panic!()};
        match case {
            0=>pending.entered.result.service_wait_yield.as_mut().unwrap().token+=1,
            1=>pending.entered.channel.reply_cap+=1,
            2=>pending.entered.channel.tcb+=1,
            3=>pending.entered.route=Some(OTHER_ROUTE),
            4=>pending.entered.result.reply_cap+=1,
            5=>pending.entered.result.nested=false,
            6=>pending.entered.channel.caps.nested_acknowledged_wait_yield=false,
            7=>pending.entered.channel.caps.entry_file_wait=Some(EntryFileWaitOwner),
            8=>file.ingress_route=OTHER_ROUTE,
            9=>file.canonical_irp_id=OTHER_IRP,
            10=>WAITS.push(WaitRow::new(WAIT)),
            _=>unreachable!(),
        }
        assert!(kept().unfinished(id,owner).is_ok());
        assert!(turns.receive_blocks(ready(&turns)),"stale retained evidence {case} cannot wake root");
        assert_eq!(count(&ATTEMPTS),0);assert_eq!(count(&RESUMES),0);
    }
}}
#[test]
fn ready_set_changes_and_reappears_without_counting_an_unchanged_refusal_twice(){unsafe{
    let first=reset(true); let mut turns=ParkedTurns::new();
    PHYSICAL.successor=Some(ROUTE);REFUSE.store(true,Ordering::SeqCst);
    let one=ready(&turns);assert!(one.kept_receive.is_some());
    assert!(!turns.receive_blocks(one));assert!(turns.receive_blocks(one));
    assert_eq!(redrive(),0);assert_eq!(count(&ATTEMPTS),1);
    OTHER_PHYSICAL=Some(Physical{successor:Some(OTHER_ROUTE),..Physical::new(OTHER_WAIT)});
    WAITS.push(WaitRow::new(OTHER_WAIT));let second=install(OTHER_WAIT,OTHER_IRP,true);
    let both=ready(&turns);assert_ne!(both,one);assert!(!turns.receive_blocks(both));
    assert!(turns.receive_blocks(both));
    // A removed member changes the set, even with the older eligible row unchanged.
    OTHER_PHYSICAL.as_mut().unwrap().successor=None;
    assert_eq!(ready(&turns),one);assert!(!turns.receive_blocks(one));assert!(turns.receive_blocks(one));
    PHYSICAL.successor=None;assert_eq!(ready(&turns),ReadyNow::NONE);
    assert!(turns.receive_blocks(ready(&turns)));
    PHYSICAL.successor=Some(ROUTE);assert_eq!(ready(&turns),one);
    assert!(!turns.receive_blocks(one));assert!(turns.receive_blocks(one));
    REFUSE.store(false,Ordering::SeqCst);assert_eq!(redrive(),1);
    assert!(kept().collectable(&first));assert!(!kept().collectable(&second));
    assert_eq!(count(&RESUMES),1);
}}

"#;
