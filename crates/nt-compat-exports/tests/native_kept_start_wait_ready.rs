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
        (BACKEND, "pub(super) unsafe fn redrive()"),
        (BACKEND, "unsafe fn resume_claimed_backend("),
    ] {
        fixture.push_str(&item(source, signature, "\n}\n"));
        fixture.push('\n');
    }
    for (ty, source, signatures) in [
        ("PendingNestedAcknowledgedWait", SCHED.split("impl PendingNestedAcknowledgedWait {").nth(1).unwrap(),
            &["fn ready("][..]),
        ("HostedPumpRestore", SCHED, &["pub(super) fn nested_wait_identity(", "pub(crate) fn retryable_continuation("][..]),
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
struct PhysicalIdentity { domain:u64, generation:u64, lane:u64, executor:u64 }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) struct PeerRoute { badge:u64, owner:PhysicalIdentity }
impl PeerRoute { fn identity(self)->PhysicalIdentity { self.owner } fn badge(self)->u64{self.badge} }
type LaneDispatchIdentity = u64;
mod win32k_glue {
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct ServiceWaitYield { pub route:PeerRoute, pub dispatch:u64, pub reply:u64, pub token:u64 }
}
use win32k_glue::ServiceWaitYield;
const ROUTE:PeerRoute = PeerRoute { badge:1152921504606846997, owner:PhysicalIdentity {domain:58,generation:59,lane:17,executor:220146} };
const WAIT:ServiceWaitYield = ServiceWaitYield { route:ROUTE, dispatch:1849, reply:82768, token:144 };
const IRP:u64 = 8796093022211;
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum WaitPhase { Parked, Acknowledged }
struct WaitRow { route:PeerRoute, dispatch:u64, reply:u64, token:u64, phase:WaitPhase }
static mut WAITS:Vec<WaitRow> = Vec::new();
#[derive(Clone,Copy)]
struct Physical { route:PeerRoute, dispatch:u64, reply:u64, token:u64,
    successor:Option<PeerRoute>, running:bool }
static mut PHYSICAL:Physical = Physical {route:ROUTE,dispatch:WAIT.dispatch,reply:WAIT.reply,token:WAIT.token,successor:None,running:false};
#[derive(Debug,Eq,PartialEq)] enum Error { Admission }
fn dispatch(route:PeerRoute)->Result<u64,Error>{unsafe{
    if PHYSICAL.route==route { Ok(PHYSICAL.dispatch) } else { Err(Error::Admission) }
}}
fn current_reply(route:PeerRoute)->Result<u64,Error>{unsafe{
    if PHYSICAL.route==route { Ok(PHYSICAL.reply) } else { Err(Error::Admission) }
}}
// Physical receiver/route/lane sinks. The exact ledger predicate selecting a held
// successor is extracted unchanged; neither an arbitrary route nor stale Reply is ready.
fn next_message(route:PeerRoute)->Result<Option<()>,Error>{unsafe{
    if PHYSICAL.route!=route { return Err(Error::Admission); }
    Ok((PHYSICAL.successor==Some(route)).then_some(()))
}}
struct Lanes;
impl Lanes { fn can_resume_external(&self,lane:u64,reply:u64,token:u64)->Result<bool,()>{unsafe{
    Ok(!PHYSICAL.running && PHYSICAL.route.identity().lane==lane
        && PHYSICAL.reply==reply && PHYSICAL.token==token)
}} }
fn lanes()->Lanes{Lanes}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub(crate) use crate::service_wait_resume_ready_exact;
    pub fn running_lane()->Option<u64>{unsafe{crate::PHYSICAL.running.then_some(crate::PHYSICAL.route.identity().lane)}}
}}}}
struct PendingNestedAcknowledgedWait { wait:ServiceWaitYield, retryable:bool }
fn trace_nested_ack_wait(_: &[u8],_:&PendingNestedAcknowledgedWait,_:u64,_:Option<Option<u64>>){}
struct NoWork;
impl NoWork { fn retryable(&self)->bool{false} fn ready(&self)->bool{false} }
pub(crate) enum HostedPumpRestore { NestedAcknowledgedWait(PendingNestedAcknowledgedWait), ChildWorkPending(NoWork),
    SchedulerYieldRetained(NoWork), ParkedDispatchWait(NoWork), Other }
mod component_scheduler { pub(crate) use crate::HostedPumpRestore; }

type HostedIrpTransportResult = u64;
struct FileIrpPumpContinuation { pump:Option<HostedPumpRestore>, child_step:Option<()> }
enum FileIrpResumeProgress { Completed(HostedIrpTransportResult), ChildWorkYield(FileIrpPumpContinuation) }
impl FileIrpPumpContinuation {
    unsafe fn resume_after_child(self,_:&mut[u8])->Result<FileIrpResumeProgress,Self>{
        let Some(HostedPumpRestore::NestedAcknowledgedWait(pending))=self.pump.as_ref() else {panic!("foreign pump entered")};
        assert!(pending.ready(),"only its exact retained receive may enter");
        ATTEMPTS.fetch_add(1,Ordering::SeqCst);
        if REFUSE.load(Ordering::SeqCst) {return Err(self);}
        assert_eq!(pending.wait,WAIT);
        PHYSICAL.successor=None;
        RESUMES.fetch_add(1,Ordering::SeqCst);
        Ok(FileIrpResumeProgress::Completed(IRP))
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
mod driver_launch {
    use super::*;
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
    HostedPumpRestore::NestedAcknowledgedWait(PendingNestedAcknowledgedWait{wait,retryable})
}
unsafe fn reset(retryable:bool)->BackendTicket{
    KEPT=KeptBackendPumps::new();
    PHYSICAL=Physical{route:ROUTE,dispatch:WAIT.dispatch,reply:WAIT.reply,token:WAIT.token,successor:None,running:false};
    WAITS=vec![WaitRow{route:ROUTE,dispatch:WAIT.dispatch,reply:WAIT.reply,token:WAIT.token,phase:WaitPhase::Acknowledged}];
    ATTEMPTS.store(0,Ordering::SeqCst);RESUMES.store(0,Ordering::SeqCst);
    REFUSE.store(false,Ordering::SeqCst);FENCE.store(0,Ordering::SeqCst);
    service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.store(false,Ordering::SeqCst);
    kept().reserve().unwrap();
    kept().keep(KeptBackend{continuation:Continuation::File(FileIrpPumpContinuation {
        pump:Some(parked(WAIT,retryable)),child_step:None
    }),output:Vec::new(),tail:BackendTail,start_irp_id:Some(IRP),refused_child_epoch:None})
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
            0=>{},1=>PHYSICAL.route.owner.generation+=1,2=>PHYSICAL.dispatch+=1,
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
"#;
