//! The actual autonomous owner must restore its parent once transport retirement
//! is confirmed, even when the worker's independent semantic cleanup is retained.
use std::process::Command;
const PUMP:&str=include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const DRIVER:&str=include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const RESOURCES:&str=include_str!("../../../components/ntos-executive/src/hosted_thread_resources.rs");
fn item<'a>(source:&'a str,signature:&str)->&'a str{
    let start=source.find(signature).expect(signature);
    let end=start+source[start..].find("\n}\n").expect(signature)+2;
    &source[start..end]
}
#[test]
fn actual_autonomous_parent_restore_is_distinct_from_thread_cleanup(){
    let retry = item(DRIVER,"unsafe fn retry_exited_hosted_system_thread_after_publication(")
        .replacen("unsafe fn", "pub(super) unsafe fn", 1);
    let driver_outcome = item(DRIVER,"pub(crate) enum AutonomousRetirementOutcome {");
    let driver_scoped = item(DRIVER,"pub(crate) unsafe fn terminate_failed_autonomous_service_scoped(");
    let match_enrollment = item(RESOURCES,"fn autonomous_enrollment_matches(");
    let failed = item(RESOURCES,"pub(super) unsafe fn retire_failed_autonomous_thread(");
    let retire = item(RESOURCES,"pub(super) unsafe fn retire_thread(");
    let pump_scoped = item(PUMP,"unsafe fn service_autonomous_scoped(");
    let pump = item(PUMP,"pub(super) unsafe fn service_autonomous(").replace("pub(super)","pub(crate)");
    let fixture=format!("{SUPPORT}\nmod driver_launch {{use super::*; pub fn autonomous_pump_channel(route:Route)->Option<PumpChannel>{{ (route==CHILD).then_some(PumpChannel{{reply_cap:92}}) }} #[derive(Clone,Copy,Debug,PartialEq,Eq)] {driver_outcome}\n{driver_scoped}\n{retry}\nmod hosted_thread_resources {{use super::*; {RESOURCE_SUPPORT}\n{failed}\n{match_enrollment}\n{retire} }} }}\n{pump_scoped}\n{pump}\n{CASES}");
    let directory=std::env::temp_dir().join(format!("ntos-autonomous-shared-retirement-{}",std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source=directory.join("fixture.rs");
    let binary=directory.join("fixture-tests");
    std::fs::write(&source,fixture).unwrap();
    let compiled=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"])
        .arg(&source).arg("-o").arg(&binary).output().unwrap();
    let result=if compiled.status.success(){
        Some(Command::new(&binary).arg("--test-threads=1").output().unwrap())
    }else{None};
    let _=std::fs::remove_dir_all(directory);
    assert!(compiled.status.success(),"shared retirement fixture compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let result=result.unwrap();
    assert!(result.status.success(),"shared retirement fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

const SUPPORT:&str=r#"
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Route(u64);
type PeerRoute=Route;
mod nt_component_suspension { pub mod peer_registry { pub type PeerRoute=super::super::Route; } }
#[derive(Clone,Copy)]
struct Identity{lane:u64}
impl Route{fn identity(self)->Identity{Identity{lane:self.0}}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error{PhysicalIdentity,Retirement,Protocol}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct HostedDriverThreadRuntime{
    instance:usize,handle:u64,domain:u64,tcb:u64,pml4:u64,
    ingress_route:Option<Route>,construction:usize,
}
const CHILD:Route=Route(11);
const PARENT:u64=12;
const EXACT:HostedDriverThreadRuntime=HostedDriverThreadRuntime{
    instance:2,handle:71,domain:72,tcb:73,pml4:74,ingress_route:Some(CHILD),construction:3,
};
static mut HOSTED_DRIVER_THREAD_RUNTIMES:Option<Vec<HostedDriverThreadRuntime>>=None;
struct Waiter{instance:usize,thread_handle:u64}
static mut HOSTED_DRIVER_WAITERS:Option<Vec<Waiter>>=None;
#[derive(Clone,Copy)]
struct Thread{exit_status:Option<i32>}
struct Table{thread:Option<Thread>}
static mut HOSTED_DRIVER_THREAD_TABLES:Option<Vec<Table>>=None;
impl Table{
    fn get(&self,handle:u64)->Option<Thread>{if handle==EXACT.handle{self.thread}else{None}}
    fn terminate(&mut self,handle:u64,status:i32)->Result<(),()>{
        assert_eq!(handle,EXACT.handle); self.thread.as_mut().unwrap().exit_status=Some(status);Ok(())
    }
    fn remove(&mut self,handle:u64)->Result<Thread,()>{
        assert_eq!(handle,EXACT.handle);self.thread.take().ok_or(())
    }
}
unsafe fn hosted_driver_thread_table_mut(instance:usize)->Option<&'static mut Table>{
    (&mut *core::ptr::addr_of_mut!(HOSTED_DRIVER_THREAD_TABLES)).as_mut()?.get_mut(instance)
}
unsafe fn hosted_driver_thread_runtimes_mut()->&'static mut Vec<HostedDriverThreadRuntime>{
    (&mut *core::ptr::addr_of_mut!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_mut().unwrap()
}
struct Construction{
    shared_retired:bool,finished:bool,
    autonomous_retirement:Option<hosted_ingress_sources::Enrollment>,
}
static mut CONSTRUCTION:Construction=Construction{shared_retired:false,finished:false,autonomous_retirement:None};
static mut ENROLLMENT_DRIFT:bool=false;
static mut RETIRE_WAKE:usize=0;
static mut TRANSPORT_REFUSAL:bool=false;
static mut SEMANTIC_PENDING:bool=false;
static mut TRANSPORT_RETIRED:bool=false;
static mut STOP_ATTEMPTS:usize=0;
static mut DRAIN_ATTEMPTS:usize=0;
static mut CLEANUP_ATTEMPTS:usize=0;
static mut FINISHED_PHYSICAL:usize=0;
static mut RESTORES:usize=0;
static mut RUNNING:Option<u64>=None;
mod nt_status{
    pub struct NtStatus(i32);
    impl NtStatus{pub const UNSUCCESSFUL:Self=Self(-1);pub fn raw(self)->i32{self.0}}
}
unsafe fn wake_hosted_driver_waiters_for_instance(instance:usize,reason:&[u8])->u64{
    assert_eq!(instance,EXACT.instance);assert_eq!(reason,b"thread-retire");
    RETIRE_WAKE+=1;1
}
unsafe fn cancel_hosted_driver_waits_for_thread(instance:usize,handle:u64)->u64{
    assert_eq!((instance,handle),(EXACT.instance,EXACT.handle));0
}
mod hosted_ingress_sources{use super::*;
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum EnrollmentPhase{Published,Retired}
    #[derive(Clone,Copy)]
    pub struct Enrollment{
        pub route:Option<Route>,pub physical:runtime::PhysicalSource,
        pub cnode:u64,pub reply:u64,pub phase:EnrollmentPhase,
    }
    pub fn thread_enrollment(instance:usize,handle:u64)->Option<Enrollment>{
        if instance!=EXACT.instance||handle!=EXACT.handle{return None}
        Some(Enrollment{
            route:Some(CHILD),physical:unsafe{runtime::PhysicalSource{
                tcb:EXACT.tcb+u64::from(ENROLLMENT_DRIFT),..runtime::EXACT_SOURCE}},
            cnode:91,reply:92,phase:EnrollmentPhase::Published,
        })
    }
    pub unsafe fn finish_physical_retirement(physical:runtime::PhysicalSource)->bool{
        assert_eq!(physical,runtime::EXACT_SOURCE);
        assert!(TRANSPORT_RETIRED);
        FINISHED_PHYSICAL+=1;true
    }
}
mod executive_ingress {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum AutonomousServiceProgress { Idle, Progressed, RootContained }
    pub fn ordinary_autonomous_retirement_scope() -> bool { false }
}
pub mod runtime{
    use super::*;
    #[derive(Clone,Copy)] pub struct AutonomousRetirementKey;
    pub fn prepare_root_autonomous_retirement(_:Route,_:PhysicalSource,_:usize)->Result<AutonomousRetirementKey,Error>{
        panic!("held-parent service cannot use root-only containment")
    }
    pub fn contain_root_autonomous_retirement(_:AutonomousRetirementKey)->bool{unreachable!()}
    pub fn root_autonomous_transport_stopped(_:Route,_:usize,_:PhysicalSource)->bool{false}
    pub fn note_autonomous_service_cancelled(_:Route,_:usize){}
    pub use super::Error;
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum PhysicalDomain{Hosted(u64),Other}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum PhysicalSourceKind{SystemThread{handle:u64},Primary}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub struct PhysicalSource{pub domain:PhysicalDomain,pub kind:PhysicalSourceKind,pub tcb:u64,pub pml4:u64}
    pub const EXACT_SOURCE:PhysicalSource=PhysicalSource{
        domain:PhysicalDomain::Hosted(EXACT.domain),kind:PhysicalSourceKind::SystemThread{handle:EXACT.handle},tcb:EXACT.tcb,pml4:EXACT.pml4,
    };
    pub unsafe fn physical_source(route:Route)->Result<PhysicalSource,Error>{
        if route!=CHILD||TRANSPORT_RETIRED{return Err(Error::PhysicalIdentity)}
        Ok(EXACT_SOURCE)
    }
    pub unsafe fn running_lane()->Option<u64>{RUNNING}
    pub fn note_autonomous_attempt(route:Route){assert_eq!(route,CHILD)}
    pub fn autonomous_acknowledged_wait_identity(_:Route)->Result<Option<(u64,u64,u64)>,Error>{Ok(None)}
    pub fn resume_service_exact(_:Route,_:u64,_:u64,_:u64)->Result<bool,Error>{unreachable!()}
    pub unsafe fn admit_named(route:Route)->Result<u64,Option<u32>>{
        assert_eq!(route,CHILD);RUNNING=Some(route.identity().lane);Ok(1)
    }
    pub fn stored_current_message(route:Route)->Result<u64,Error>{assert_eq!(route,CHILD);Ok(1)}
    // Controlled physical Stop/drain receipts. The actual source owns all phase
    // changes and decides whether semantic cleanup can begin.
    pub unsafe fn quarantine(route:Route)->Result<(),Error>{
        assert_eq!(route,CHILD);STOP_ATTEMPTS+=1;Ok(())
    }
    pub unsafe fn cancel_parked_service(route:Route)->Result<(),Error>{assert_eq!(route,CHILD);Ok(())}
    pub unsafe fn retire(route:Route)->Result<(),Error>{
        assert_eq!(route,CHILD);DRAIN_ATTEMPTS+=1;
        if TRANSPORT_REFUSAL{return Err(Error::Retirement)}
        TRANSPORT_RETIRED=true;RUNNING=None;Ok(())
    }
    pub mod nested{
        use super::*;
        pub struct Parent(u64);
        pub unsafe fn park_current()->Result<Option<Parent>,Error>{
            let saved=RUNNING;RUNNING=None;Ok(saved.map(Parent))
        }
        pub unsafe fn restore(parent:&mut Option<Parent>)->Result<(),Error>{
            assert!(TRANSPORT_RETIRED,"do not restore a parent behind a live transport owner");
            if let Some(Parent(lane))=parent.take(){RESTORES+=1;RUNNING=Some(lane);}
            Ok(())
        }
    }
}
mod spawn_hosts{pub mod shared_ingress{pub mod owner{pub use super::super::super::runtime;}}}
struct PumpChannel{reply_cap:u64}
struct PumpMessage;
impl PumpMessage{fn from_received(_:u64)->Self{Self}}
struct PumpLoopOutcome{callback_suspended:bool,provider_wait_suspended:bool,lpc_wait_suspended:bool,completed:bool}
mod hosted_seh_pump{use super::*;
    pub struct SehLease{pub pump:()}
    impl SehLease{
        pub fn claim(_: &PumpChannel,_:u64,_:bool)->Option<Self>{Some(Self{pump:()})}
        pub fn finish(self,_:&PumpChannel,_:u64,_:bool)->bool{true}
    }
}
mod nt_user_host{pub mod component_pump{
    pub struct ComponentPumpAccounting;
    impl ComponentPumpAccounting{pub fn new(_:bool)->Self{Self}}
}}
fn component_pump_loop(_:&PumpChannel,_:PumpMessage,_:&mut u64,_:nt_user_host::component_pump::ComponentPumpAccounting,_:&mut (),_:bool)->PumpLoopOutcome{
    PumpLoopOutcome{callback_suspended:false,provider_wait_suspended:false,lpc_wait_suspended:false,completed:false}
}
fn trace_ps_create_event(_: &[u8],_:Route,_:u64,_:u64){}
fn autonomous_failure_diag(_:Route,_:&[u8]){}
fn pump_wall_state_diag(_:&PumpChannel,_:PumpLoopOutcome){}
mod service_sec_image{pub fn component_execution_lane_is_idle(_:u64)->bool{false}}
unsafe fn reset(transport_refusal:bool,semantic_pending:bool){
    HOSTED_DRIVER_THREAD_RUNTIMES=Some(vec![EXACT]);
    HOSTED_DRIVER_WAITERS=Some(vec![]);
    HOSTED_DRIVER_THREAD_TABLES=Some(vec![Table{thread:None},Table{thread:None},Table{thread:Some(Thread{exit_status:None})}]);
    CONSTRUCTION=Construction{shared_retired:false,finished:false,autonomous_retirement:None};
    ENROLLMENT_DRIFT=false;RETIRE_WAKE=0;
    TRANSPORT_REFUSAL=transport_refusal;SEMANTIC_PENDING=semantic_pending;
    TRANSPORT_RETIRED=false;STOP_ATTEMPTS=0;DRAIN_ATTEMPTS=0;
    CLEANUP_ATTEMPTS=0;FINISHED_PHYSICAL=0;RESTORES=0;RUNNING=Some(PARENT);
}
"#;

const RESOURCE_SUPPORT:&str=r#"
    unsafe fn matches(id:usize,runtime:HostedDriverThreadRuntime)->bool{
        // Construction matching already authenticates these immutable fields; the
        // autonomous capture must additionally validate the enrollment and route.
        id==EXACT.construction&&runtime.instance==EXACT.instance&&runtime.handle==EXACT.handle
            &&runtime.domain==EXACT.domain&&runtime.tcb==EXACT.tcb&&runtime.pml4==EXACT.pml4
    }
    unsafe fn owner(id:usize)->&'static mut Construction{
        assert_eq!(id,EXACT.construction);&mut *core::ptr::addr_of_mut!(CONSTRUCTION)
    }
    // A pending publication prevents semantic resource retirement. This is a
    // controlled cleanup refusal, not a fabricated transport success.
    unsafe fn retire(id:usize,shared_retired:bool)->bool{
        assert_eq!(id,EXACT.construction);
        assert!(shared_retired&&owner(id).shared_retired);
        CLEANUP_ATTEMPTS+=1;
        if SEMANTIC_PENDING{return false}
        owner(id).finished=true;true
    }
"#;

const CASES:&str=r#"
#[test]
fn confirmed_transport_retirement_restores_parent_while_semantic_cleanup_is_pending(){unsafe{
    reset(false,true);
    let result=service_autonomous(CHILD);
    assert!(CONSTRUCTION.shared_retired,"actual retire_thread recorded the transport receipt");
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL),(1,1,1,0));
    assert_eq!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().as_slice(),&[EXACT]);
    assert_eq!(result,Ok(true),"transport retirement progressed without claiming resource cleanup");
    assert_eq!(RESTORES,1,"a creator may own the outstanding publication that blocks cleanup");
    assert_eq!(RUNNING,Some(PARENT));
    let captured=CONSTRUCTION.autonomous_retirement.unwrap();
    assert_eq!((captured.physical,captured.route),(runtime::EXACT_SOURCE,Some(CHILD)));
    assert!(runtime::physical_source(CHILD).is_err(),"transport no longer resolves after retirement");
    SEMANTIC_PENDING=false;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES,RETIRE_WAKE),(1,1,2,1,1,1));
    assert!(CONSTRUCTION.finished);
    assert!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().is_empty());
}}
#[test]
fn retained_transport_does_not_permit_parent_restore_or_semantic_cleanup(){unsafe{
    reset(true,true);
    assert_eq!(service_autonomous(CHILD),Err(Error::Retirement));
    assert!(!CONSTRUCTION.shared_retired);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES),(1,1,0,0,0));
    assert_eq!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().as_slice(),&[EXACT]);
}}
#[test]
fn captured_transport_cannot_authorize_a_replacement_route_or_enrollment(){unsafe{
    reset(false,true);
    assert_eq!(service_autonomous(CHILD),Ok(true));
    SEMANTIC_PENDING=false;
    hosted_driver_thread_runtimes_mut()[0].ingress_route=Some(Route(99));
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RETIRE_WAKE),(1,1,1,0,0));
    hosted_driver_thread_runtimes_mut()[0].ingress_route=Some(CHILD);
    ENROLLMENT_DRIFT=true;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RETIRE_WAKE),(1,1,1,0,0));
    ENROLLMENT_DRIFT=false;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RETIRE_WAKE),(1,1,2,1,1));
}}
#[test]
fn foreign_enrollment_cannot_start_autonomous_retirement(){unsafe{
    reset(false,false);
    ENROLLMENT_DRIFT=true;
    assert_eq!(service_autonomous(CHILD),Err(Error::Retirement));
    assert!(CONSTRUCTION.autonomous_retirement.is_none());
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,RESTORES),(0,0,0,0));
}}
#[test]
fn fully_retired_worker_restores_exact_parent_and_removes_its_owner(){unsafe{
    reset(false,false);
    assert_eq!(service_autonomous(CHILD),Ok(true));
    assert!(CONSTRUCTION.shared_retired);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES),(1,1,1,1,1));
    assert!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().is_empty());
    assert_eq!(RUNNING,Some(PARENT));
}}
"#;
