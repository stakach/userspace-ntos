//! The actual autonomous owner must restore its parent once transport retirement
//! is confirmed, even when the worker's independent semantic cleanup is retained.
use std::process::Command;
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
    let driver = ["pub(crate) enum AutonomousRetirementOutcome {", "pub(crate) enum HeldAutonomousRetirement {",
        "unsafe fn failed_autonomous_thread(", "pub(crate) unsafe fn terminate_failed_autonomous_service_scoped(",
        "pub(crate) unsafe fn terminate_failed_autonomous_service_held(", "pub(crate) unsafe fn retry_held_autonomous_retirement("]
        .into_iter().map(|signature| {
            let item = item(DRIVER,signature);
            if signature.starts_with("pub(crate) enum") { format!("#[derive(Clone,Copy,Debug,PartialEq,Eq)] {item}") }
            else { item.to_owned() }
        }).collect::<Vec<_>>().join("\n");
    let resources = ["pub(super) unsafe fn retire_failed_autonomous_thread(",
        "pub(super) unsafe fn retire_failed_held_autonomous_thread(", "unsafe fn start_failed_autonomous_thread(",
        "pub(super) unsafe fn retry_stopped_autonomous_retirement(", "fn autonomous_enrollment_matches(",
        "pub(super) unsafe fn retire_thread(", "unsafe fn retire_thread_scoped("]
        .into_iter().map(|signature| item(RESOURCES,signature)).collect::<Vec<_>>().join("\n");
    let fixture=format!("{SUPPORT}\nmod driver_launch {{use super::*; {driver}\n{retry}\nmod hosted_thread_resources {{use super::*; {RESOURCE_SUPPORT}\n{resources} }} }}\n{CASES}");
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
#[derive(Clone,Copy)]
struct Construction{
    instance:usize,handle:u64,shared_retired:bool,finished:bool,
    autonomous_retirement:Option<hosted_ingress_sources::Enrollment>,
    held_autonomous_retirement:Option<runtime::AutonomousRetirementKey>,
}
static mut OWNERS:Vec<Construction>=Vec::new();
static mut HELD_PARENT:Option<runtime::nested::Parent>=None;
static mut HELD_KEY:Option<runtime::AutonomousRetirementKey>=None;
static mut ROOT_KEY:Option<runtime::AutonomousRetirementKey>=None;
static mut CONTAINMENT_REFUSAL:bool=false;
static mut HELD_DUE:bool=false;
static mut ENROLLMENT_DRIFT:bool=false;
static mut RETIRE_WAKE:usize=0;
static mut TRANSPORT_REFUSAL:bool=false;
static mut SEMANTIC_PENDING:bool=false;
static mut PENDING_OUTPUT_PUBLICATION:bool=false;
static mut TRANSPORT_RETIRED:bool=false;
static mut SOURCE_ACKED:bool=false;
static mut HEAP_CONTRADICTION:bool=false;
static mut SERVICE_CANCEL_ATTEMPTS:usize=0;
static mut HEAP_TAIL_ATTEMPTS:usize=0;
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
mod driver_thread_projection{use super::*;
    pub unsafe fn retire_stopped(route:Route,tcb:u64,pml4:u64)->Result<(),u32>{
        assert_eq!((route,tcb,pml4),(CHILD,EXACT.tcb,EXACT.pml4));
        Ok(())
    }
}
mod hosted_ingress_sources{use super::*;
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum EnrollmentPhase{Published,Retired}
    #[derive(Clone,Copy)]
    pub struct Enrollment{
        pub route:Option<Route>,pub physical:runtime::PhysicalSource,
        pub cnode:u64,pub first_reply:u64,pub phase:EnrollmentPhase,
    }
    pub fn thread_enrollment(instance:usize,handle:u64)->Option<Enrollment>{
        if instance!=EXACT.instance||handle!=EXACT.handle{return None}
        Some(Enrollment{
            route:Some(CHILD),physical:unsafe{runtime::PhysicalSource{
                tcb:EXACT.tcb+u64::from(ENROLLMENT_DRIFT),..runtime::EXACT_SOURCE}},
            cnode:91,first_reply:92,phase:EnrollmentPhase::Published,
        })
    }
    pub unsafe fn finish_physical_retirement(physical:runtime::PhysicalSource)->bool{
        assert_eq!(physical,runtime::EXACT_SOURCE);
        assert!(TRANSPORT_RETIRED);
        FINISHED_PHYSICAL+=1;true
    }
}
pub mod runtime{
    use super::*;
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum AutonomousRetirementOrigin { OrdinaryRoot, HeldParent(nested::NestedRestoreTicket) }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub struct AutonomousRetirementKey { pub origin:AutonomousRetirementOrigin, pub construction:usize,pub route:Route,pub source:PhysicalSource }
    pub unsafe fn prepare_root_autonomous_retirement(route:Route,source:PhysicalSource,construction:usize)->Result<AutonomousRetirementKey,Error>{
        assert_eq!(RUNNING,Some(CHILD.0));assert!(HELD_PARENT.is_none());
        let key=AutonomousRetirementKey{origin:AutonomousRetirementOrigin::OrdinaryRoot,construction,route,source};
        ROOT_KEY=Some(key);Ok(key)
    }
    pub unsafe fn prepare_held_autonomous_retirement(route:Route,source:PhysicalSource,construction:usize,parent:nested::NestedRestoreTicket)->Result<AutonomousRetirementKey,Error>{
        assert!(nested::held_autonomous_parent(parent));
        let key=AutonomousRetirementKey{origin:AutonomousRetirementOrigin::HeldParent(parent),construction,route,source};
        HELD_KEY=Some(key);Ok(key)
    }
    pub unsafe fn contain_root_autonomous_retirement(key:AutonomousRetirementKey)->bool{
        ROOT_KEY==Some(key)&&SOURCE_ACKED&&RUNNING.is_none()
    }
    pub unsafe fn contain_held_autonomous_retirement(key:AutonomousRetirementKey,parent:nested::NestedRestoreTicket)->bool{
        assert_eq!(HELD_KEY,Some(key));assert!(nested::held_autonomous_parent(parent));
        if CONTAINMENT_REFUSAL{return false} RUNNING=None;
        !(SOURCE_ACKED&&HEAP_CONTRADICTION)
    }
    pub unsafe fn root_autonomous_transport_stopped(route:Route,construction:usize,source:PhysicalSource)->bool{
        ROOT_KEY==Some(AutonomousRetirementKey{origin:AutonomousRetirementOrigin::OrdinaryRoot,construction,route,source})
            &&SOURCE_ACKED&&RUNNING.is_none()
    }
    pub unsafe fn held_autonomous_transport_stopped(key:AutonomousRetirementKey)->bool{HELD_KEY==Some(key)&&RUNNING.is_none()&&!CONTAINMENT_REFUSAL}
    pub unsafe fn held_autonomous_retirement_next_deadline(key:AutonomousRetirementKey,parent:nested::NestedRestoreTicket)->Option<u64>{
        (HELD_KEY==Some(key)&&key.origin==AutonomousRetirementOrigin::HeldParent(parent)&&nested::held_autonomous_parent(parent)
            &&!(SOURCE_ACKED&&HEAP_CONTRADICTION)).then_some(1)
    }
    pub unsafe fn held_autonomous_retirement_due(key:AutonomousRetirementKey,parent:nested::NestedRestoreTicket)->bool{
        held_autonomous_retirement_next_deadline(key,parent).is_some()&&HELD_DUE
    }
    pub unsafe fn finish_held_autonomous_retry(_:AutonomousRetirementKey,_:nested::NestedRestoreTicket,result:Option<bool>)->bool{result==Some(false)}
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
        if route!=CHILD||TRANSPORT_RETIRED||SOURCE_ACKED{return Err(Error::PhysicalIdentity)}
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
    pub unsafe fn cancel_parked_service(route:Route)->Result<(),Error>{
        assert_eq!(route,CHILD);SERVICE_CANCEL_ATTEMPTS+=1;
        // Native cancel_parked_service begins with resolve(route,true). The tombstone
        // cannot authenticate a fresh cancellation once SourceRegistry completed.
        if SOURCE_ACKED {return Err(Error::PhysicalIdentity)}
        Ok(())
    }
    pub unsafe fn retire(route:Route)->Result<(),Error>{
        assert_eq!(route,CHILD);DRAIN_ATTEMPTS+=1;
        if TRANSPORT_REFUSAL{return Err(Error::Retirement)}
        if HEAP_CONTRADICTION||SOURCE_ACKED {
            SOURCE_ACKED=true;
            RUNNING=None;
            HEAP_TAIL_ATTEMPTS+=1;
            if HEAP_CONTRADICTION{return Err(Error::Retirement)}
        }
        TRANSPORT_RETIRED=true;RUNNING=None;Ok(())
    }
    // Expected later native exact receipt boundary. The separate native DRAIN fixture
    // verifies actual source-generation/physical identity and ledger settlement.
    pub unsafe fn source_retirement_acknowledged(route:Route,source:PhysicalSource)->Result<bool,Error>{
        if !SOURCE_ACKED{return Ok(false)}
        if route!=CHILD||source!=EXACT_SOURCE{return Err(Error::PhysicalIdentity)}
        if HEAP_CONTRADICTION{return Err(Error::Retirement)}
        Ok(true)
    }
    pub unsafe fn retire_held_autonomous_transport(key:AutonomousRetirementKey)->Result<(),Error>{
        assert_eq!(HELD_KEY,Some(key));retire(key.route)
    }
    pub mod nested{
        use super::*;
        #[derive(Clone,Copy,Debug,PartialEq,Eq)] pub struct NestedRestoreTicket(pub u64);
        pub struct Parent(u64);
        impl Parent{pub fn ticket(&self)->NestedRestoreTicket{NestedRestoreTicket(self.0)}}
        pub unsafe fn held_autonomous_parent(ticket:NestedRestoreTicket)->bool{ticket==NestedRestoreTicket(PARENT)}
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
// Physical parent park/restore is a fixture boundary. The actual autonomous pump
// continuation dispatch and retained-owner mapping run in native_autonomous_admission.
unsafe fn service_autonomous(route:Route)->Result<bool,Error>{
    let mut parent=runtime::nested::park_current()?;
    runtime::admit_named(route).map_err(|_|Error::PhysicalIdentity)?;
    let ticket=parent.as_ref().unwrap().ticket();
    match driver_launch::terminate_failed_autonomous_service_held(route,ticket){
        driver_launch::HeldAutonomousRetirement::SharedRetired=>{runtime::nested::restore(&mut parent)?;Ok(true)}
        _=>{HELD_PARENT=parent;Err(Error::Retirement)}
    }
}
unsafe fn reset(transport_refusal:bool,semantic_pending:bool){
    HOSTED_DRIVER_THREAD_RUNTIMES=Some(vec![EXACT]);
    HOSTED_DRIVER_WAITERS=Some(vec![]);
    HOSTED_DRIVER_THREAD_TABLES=Some(vec![Table{thread:None},Table{thread:None},Table{thread:Some(Thread{exit_status:None})}]);
    OWNERS=vec![Construction{instance:EXACT.instance,handle:EXACT.handle,shared_retired:false,finished:false,autonomous_retirement:None,held_autonomous_retirement:None};EXACT.construction+1];
    HELD_PARENT=None;HELD_KEY=None;ROOT_KEY=None;CONTAINMENT_REFUSAL=false;HELD_DUE=false;
    ENROLLMENT_DRIFT=false;RETIRE_WAKE=0;
    TRANSPORT_REFUSAL=transport_refusal;SEMANTIC_PENDING=semantic_pending;PENDING_OUTPUT_PUBLICATION=false;
    TRANSPORT_RETIRED=false;SOURCE_ACKED=false;HEAP_CONTRADICTION=false;STOP_ATTEMPTS=0;DRAIN_ATTEMPTS=0;
    SERVICE_CANCEL_ATTEMPTS=0;HEAP_TAIL_ATTEMPTS=0;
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
        assert_eq!(id,EXACT.construction);&mut (&mut *core::ptr::addr_of_mut!(OWNERS))[id]
    }
    // A pending publication prevents semantic resource retirement. This is a
    // controlled cleanup refusal, not a fabricated transport success.
    unsafe fn retire(id:usize,shared_retired:bool)->bool{
        assert_eq!(id,EXACT.construction);
        assert!(shared_retired&&owner(id).shared_retired);
        CLEANUP_ATTEMPTS+=1;
        if SEMANTIC_PENDING||PENDING_OUTPUT_PUBLICATION{return false}
        owner(id).finished=true;true
    }
"#;

const CASES:&str=r#"
#[test]
fn confirmed_transport_retirement_restores_parent_while_semantic_cleanup_is_pending(){unsafe{
    reset(false,true);
    let result=service_autonomous(CHILD);
    assert!(OWNERS[EXACT.construction].shared_retired,"actual retire_thread recorded the transport receipt");
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL),(1,1,1,0));
    assert_eq!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().as_slice(),&[EXACT]);
    assert_eq!(result,Ok(true),"transport retirement progressed without claiming resource cleanup");
    assert_eq!(RESTORES,1,"a creator may own the outstanding publication that blocks cleanup");
    assert_eq!(RUNNING,Some(PARENT));
    let captured=OWNERS[EXACT.construction].autonomous_retirement.unwrap();
    assert_eq!((captured.physical,captured.route),(runtime::EXACT_SOURCE,Some(CHILD)));
    assert!(runtime::physical_source(CHILD).is_err(),"transport no longer resolves after retirement");
    SEMANTIC_PENDING=false;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES,RETIRE_WAKE),(1,1,2,1,1,1));
    assert!(OWNERS[EXACT.construction].finished);
    assert!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().is_empty());
}}
#[test]
fn retained_transport_does_not_permit_parent_restore_or_semantic_cleanup(){unsafe{
    reset(true,true);
    CONTAINMENT_REFUSAL=true;
    assert_eq!(service_autonomous(CHILD),Err(Error::Retirement));
    assert!(!OWNERS[EXACT.construction].shared_retired);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES),(1,1,0,0,0));
    assert_eq!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().as_slice(),&[EXACT]);
}}
#[test]
fn held_retry_refuses_ordinary_cleanup_and_foreign_parent_before_exact_due(){unsafe{
    use driver_launch::HeldAutonomousRetirement;
    use runtime::nested::NestedRestoreTicket;
    reset(true,true);
    assert_eq!(service_autonomous(CHILD),Err(Error::Retirement));
    let key=HELD_KEY.unwrap();
    let ticket=NestedRestoreTicket(PARENT);
    assert!(HELD_PARENT.is_some());
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS),(1,1,0));
    assert_eq!(driver_launch::retry_held_autonomous_retirement(key,NestedRestoreTicket(PARENT+1)),HeldAutonomousRetirement::Quarantined(key));
    assert_eq!(driver_launch::retry_held_autonomous_retirement(key,ticket),HeldAutonomousRetirement::Retryable(key));
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS),(1,1,0));
    TRANSPORT_REFUSAL=false;HELD_DUE=true;
    assert_eq!(driver_launch::retry_held_autonomous_retirement(key,ticket),HeldAutonomousRetirement::SharedRetired);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,RESTORES),(1,2,1,0));
    runtime::nested::restore(&mut HELD_PARENT).unwrap();
    SEMANTIC_PENDING=false;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,RESTORES,FINISHED_PHYSICAL),(1,2,2,1,1));
}}
#[test]
fn exact_ordinary_construction_resumes_only_after_eligible_heap_proof_changes(){unsafe{
    use driver_launch::AutonomousRetirementOutcome;
    reset(false,false);RUNNING=Some(CHILD.0);
    HEAP_CONTRADICTION=true;
    assert_eq!(driver_launch::terminate_failed_autonomous_service_scoped(CHILD,true),AutonomousRetirementOutcome::RootContained);
    assert!(SOURCE_ACKED&&!TRANSPORT_RETIRED);
    assert!(runtime::physical_source(CHILD).is_err());
    assert!(!OWNERS[EXACT.construction].shared_retired);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,SERVICE_CANCEL_ATTEMPTS,HEAP_TAIL_ATTEMPTS,CLEANUP_ATTEMPTS),(1,1,1,1,0));
    // The exact Construction cannot retry while the independent heap proof contradicts
    // the retained source receipt. This is a controlled proof gate, not a transient error.
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((DRAIN_ATTEMPTS,HEAP_TAIL_ATTEMPTS,CLEANUP_ATTEMPTS),(1,1,0));
    HEAP_CONTRADICTION=false;
    // Independent exact ledger proof has changed. Existing authenticated lifecycle
    // cleanup may now resume the heap tail without another cancellation/Stop.
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert!(TRANSPORT_RETIRED&&OWNERS[EXACT.construction].shared_retired);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,SERVICE_CANCEL_ATTEMPTS,HEAP_TAIL_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES),(1,2,1,2,1,1,0));
    assert!(OWNERS[EXACT.construction].finished);
    assert_eq!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().len(),0);
}}
#[test]
fn completed_heap_tail_cannot_discard_the_workers_independent_output_publication(){unsafe{
    use driver_launch::AutonomousRetirementOutcome;
    reset(false,false);RUNNING=Some(CHILD.0);
    PENDING_OUTPUT_PUBLICATION=true;
    HEAP_CONTRADICTION=true;
    assert_eq!(driver_launch::terminate_failed_autonomous_service_scoped(CHILD,true),AutonomousRetirementOutcome::RootContained);
    HEAP_CONTRADICTION=false;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert!(OWNERS[EXACT.construction].shared_retired);
    assert!(!OWNERS[EXACT.construction].finished);
    assert!(PENDING_OUTPUT_PUBLICATION);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,SERVICE_CANCEL_ATTEMPTS,HEAP_TAIL_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES),
        (1,2,1,2,1,0,0));
    PENDING_OUTPUT_PUBLICATION=false;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert!(OWNERS[EXACT.construction].finished);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,SERVICE_CANCEL_ATTEMPTS,HEAP_TAIL_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES),
        (1,2,1,2,2,1,0));
}}
#[test]
fn held_contradiction_has_no_retry_or_generic_parent_admission(){unsafe{
    use driver_launch::HeldAutonomousRetirement;
    use runtime::nested::NestedRestoreTicket;
    reset(false,false);
    HEAP_CONTRADICTION=true;
    assert_eq!(service_autonomous(CHILD),Err(Error::Retirement));
    let key=HELD_KEY.unwrap();
    let ticket=NestedRestoreTicket(PARENT);
    assert!(HELD_PARENT.is_some()&&SOURCE_ACKED&&!TRANSPORT_RETIRED);
    assert_eq!(driver_launch::retry_held_autonomous_retirement(key,ticket),HeldAutonomousRetirement::Quarantined(key));
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,SERVICE_CANCEL_ATTEMPTS,HEAP_TAIL_ATTEMPTS,CLEANUP_ATTEMPTS,RESTORES),(1,1,1,1,0,0));
}}
#[test]
fn stale_construction_cannot_take_an_exact_source_acknowledged_heap_tail(){unsafe{
    use driver_launch::AutonomousRetirementOutcome;
    reset(false,false);RUNNING=Some(CHILD.0);
    HEAP_CONTRADICTION=true;
    assert_eq!(driver_launch::terminate_failed_autonomous_service_scoped(CHILD,true),AutonomousRetirementOutcome::RootContained);
    HEAP_CONTRADICTION=false;ENROLLMENT_DRIFT=true;
    driver_launch::retry_exited_hosted_system_thread_after_publication(EXACT.instance,EXACT.handle);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,SERVICE_CANCEL_ATTEMPTS,HEAP_TAIL_ATTEMPTS,CLEANUP_ATTEMPTS,RESTORES),(1,1,1,1,0,0));
    assert!(SOURCE_ACKED&&!TRANSPORT_RETIRED);
    assert!(!OWNERS[EXACT.construction].shared_retired);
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
    assert!(OWNERS[EXACT.construction].autonomous_retirement.is_none());
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,RESTORES),(0,0,0,0));
}}
#[test]
fn fully_retired_worker_restores_exact_parent_and_removes_its_owner(){unsafe{
    reset(false,false);
    assert_eq!(service_autonomous(CHILD),Ok(true));
    assert!(OWNERS[EXACT.construction].shared_retired);
    assert_eq!((STOP_ATTEMPTS,DRAIN_ATTEMPTS,CLEANUP_ATTEMPTS,FINISHED_PHYSICAL,RESTORES),(1,1,1,1,1));
    assert!((&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_RUNTIMES)).as_ref().unwrap().is_empty());
    assert_eq!(RUNNING,Some(PARENT));
}}
"#;
