//! Execute the real hosted ZwWaitForSingleObject submission, File lookup and
//! retained wait state machine with explicit PM and physical Reply sinks.
//! The separate real PM control checks typed Thread identity and lifetime.
use std::process::Command;
const CONTROL: &str = include_str!("../../../components/ntos-executive/src/hosted_kernel_file_control.rs");
const TIME: &str = include_str!("../../nt-time/src/lib.rs");
fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start=source.find(signature).expect(signature);
    let end=start+source[start..].find("\n}").expect(signature)+2;
    &source[start..end]
}
#[test]
fn actual_hosted_thread_wait_and_file_custody() {
    let mut fixture=format!("{SUPPORT}\nmod nt_kernel_exec {{ #[derive(Clone,Copy)] {} #[derive(Clone,Copy)] {} {} }}",
        item(TIME,"pub struct TimeSnapshot {"),item(TIME,"pub enum Deadline {").replace("    #[default]\n", ""),
        item(TIME,"impl Deadline {"));
    fixture.push_str("\nmod hosted_kernel_file_control { use super::*;\n");
    fixture.push_str(item(CONTROL,"fn lookup_file("));
    fixture.push('\n');
    let start=CONTROL.find("enum WaitTarget {").unwrap();
    let end=CONTROL[start..].find("pub(super) extern \"win64\" fn s_zw_wait_for_single_object(").unwrap()+start;
    fixture.push_str(&CONTROL[start..end]);
    fixture.push_str(&item(CONTROL,"pub(super) extern \"win64\" fn s_zw_wait_for_single_object(").replace("extern \"win64\"","extern \"C\""));
    fixture.push_str("\npub unsafe fn receive_ready(wait:win32k_glue::ServiceWaitYield)->Result<bool,()> { wait_receive_ready_for_owner(wait, true) }");
    fixture.push_str("\npub fn pending()->usize { unsafe { (&*core::ptr::addr_of!(WAITS)).iter().flatten().count() } }\n}\n");
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-thread-handle-wait-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let source=dir.join("fixture.rs");let binary=dir.join("fixture-tests");
    std::fs::write(&source,fixture).unwrap();
    let result=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(source).arg("-o").arg(&binary).output().unwrap();
    assert!(result.status.success(),"native wait fixture compilation:\n{}",String::from_utf8_lossy(&result.stderr));
    let result=Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _=std::fs::remove_dir_all(dir);
    assert!(result.status.success(),"native wait fixture:\n{}\n{}",String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

#[test]
fn real_pm_thread_reference_survives_handle_close_and_observes_termination() {
    use nt_process::{HandleObject,native_handle::PsHandleType};
    const SYNCHRONIZE:u32=0x0010_0000;
    let mut pm=nt_process::ProcessManager::new();
    let system=pm.create_process("System",None,None);
    let system_tid=pm.create_thread(system,0,0,true).unwrap();
    pm.designate_initial_system(system,system_tid).unwrap();
    assert!(pm.publish_process_kernel_object(system,0x1000));
    assert!(pm.publish_thread_kernel_object(system_tid,0x2000));
    let creator=pm.create_process("creator.exe",None,None);
    let creator_tid=pm.create_thread(creator,0,0,false).unwrap();
    assert!(pm.publish_process_kernel_object(creator,0x3000));
    assert!(pm.publish_thread_kernel_object(creator_tid,0x4000));
    let thread=pm.create_thread(system,0x5000,0,true).unwrap();
    assert!(pm.publish_thread_kernel_object(thread,0x6000));
    let lifetime=pm.thread_lifetime(thread).unwrap();
    let actor=pm.thread_lifetime(creator_tid).unwrap();
    let kernel=pm.capture_native_handle_caller(actor,nt_types::AccessMode::KernelMode).unwrap();
    let user=pm.capture_native_handle_caller(actor,nt_types::AccessMode::UserMode).unwrap();
    let reduced=pm.insert_handle(creator,HandleObject::Thread(thread),0).unwrap();
    assert_eq!(pm.reference_native_ps_handle(user,u64::from(reduced),Some(PsHandleType::Thread),SYNCHRONIZE).unwrap_err(),nt_process::STATUS_ACCESS_DENIED);
    // The existing canonical native reference policy uses authenticated mode.
    let mut kernel_reference=pm.reference_native_ps_handle(kernel,u64::from(reduced),Some(PsHandleType::Thread),SYNCHRONIZE).unwrap();
    kernel_reference.release(&mut pm).unwrap();
    pm.close_handle(creator,reduced).unwrap();
    assert_eq!(pm.reference_native_requestor(user).unwrap_err(),nt_process::STATUS_ACCESS_DENIED);
    let mut actor_reference=pm.reference_native_requestor(kernel).unwrap();
    actor_reference.release(&mut pm).unwrap();
    let public=pm.insert_handle(creator,HandleObject::Thread(thread),SYNCHRONIZE).unwrap();
    let mut reference=pm.reference_native_ps_handle(kernel,u64::from(public),Some(PsHandleType::Thread),SYNCHRONIZE).unwrap();
    assert_eq!((reference.object(),reference.body()),(HandleObject::Thread(thread),0x6000));
    assert!(!reference.thread_wait_signaled(&pm).unwrap());
    let mut process_reference=pm.reference_native_ps_handle(kernel,u64::MAX,Some(PsHandleType::Process),0).unwrap();
    assert_eq!(process_reference.thread_wait_signaled(&pm).unwrap_err(),
        nt_process::native_handle::STATUS_OBJECT_TYPE_MISMATCH);
    process_reference.release(&mut pm).unwrap();
    let tagged=pm.insert_authorized_native_ps_handle(kernel,&reference,SYNCHRONIZE,
        nt_process::native_handle::OBJ_KERNEL_HANDLE).unwrap();
    assert_eq!(tagged & nt_process::native_handle::KERNEL_HANDLE_TAG,
        nt_process::native_handle::KERNEL_HANDLE_TAG);
    assert_eq!(pm.reference_native_ps_handle(user,tagged,Some(PsHandleType::Thread),SYNCHRONIZE).unwrap_err(),
        nt_process::STATUS_INVALID_HANDLE);
    let mut tagged_reference=pm.reference_native_ps_handle(kernel,tagged,Some(PsHandleType::Thread),SYNCHRONIZE).unwrap();
    assert_eq!(tagged_reference.object(),HandleObject::Thread(thread));
    assert_eq!(pm.close_native_ps_handle(kernel,tagged).unwrap().object(),HandleObject::Thread(thread));
    tagged_reference.release(&mut pm).unwrap();
    let closed=pm.close_native_handle(kernel,u64::from(public)).unwrap();
    assert_eq!((closed.table_owner(),closed.handle(),closed.into_object()),
        (creator,public,HandleObject::Thread(thread)));
    assert_eq!(pm.lookup_handle(creator,public),None);
    assert_eq!(pm.reference_native_ps_handle(kernel,u64::from(public),Some(PsHandleType::Thread),SYNCHRONIZE).unwrap_err(),
        nt_process::STATUS_INVALID_HANDLE,"the old slot is invalid before any reuse");
    let reused=pm.insert_handle(creator,HandleObject::Thread(creator_tid),SYNCHRONIZE).unwrap();
    assert_eq!(reused,public,"fixture reuses the closed handle-table slot");
    assert_eq!(pm.lookup_handle(creator,reused),Some(HandleObject::Thread(creator_tid)));
    assert_eq!(reference.object(),HandleObject::Thread(thread));
    assert!(!reference.thread_wait_signaled(&pm).unwrap());
    assert!(!pm.is_thread_signaled(creator_tid));
    pm.terminate_thread(thread,0).unwrap();
    assert!(reference.thread_wait_signaled(&pm).unwrap());
    assert!(pm.validate_thread_lifetime(lifetime));
    reference.release(&mut pm).unwrap();
    assert!(!reference.is_held());
    assert_eq!(reference.thread_wait_signaled(&pm).unwrap_err(),nt_process::STATUS_INVALID_HANDLE);
    assert_eq!(pm.lookup_handle(creator,reused),Some(HandleObject::Thread(creator_tid)));
    pm.close_handle(creator,reused).unwrap();
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
const STATUS_ACCESS_DENIED:i32=0xc0000022u32 as i32;
const STATUS_INVALID_HANDLE:i32=0xc0000008u32 as i32;
const STATUS_INVALID_PARAMETER:i32=0xc000000du32 as i32;
const STATUS_INSUFFICIENT_RESOURCES:i32=0xc000009au32 as i32;
const STATUS_SUCCESS:i32=0;
const STATUS_TIMEOUT_LOCAL:u32=0x102;
const STATUS_NOT_SUPPORTED_LOCAL:u32=0xc00000bb;
const STATUS_OBJECT_TYPE_MISMATCH:u32=0xc0000024;
const SYNCHRONIZE_ACCESS:u32=0x00100000;
const FSD_SERVICE_ZW_WAIT_FILE_LABEL:u64=0x79e;
const HANDLE:u64=7;
const KERNEL_HANDLE_TAG:u64=0xffff_ffff_8000_0000;
const FILE:u64=8;
const DEVICE:u64=9;
const THREAD:u32=10;
const ROUTE:u64=11;
const DISPATCH:u64=12;
const REPLY:u64=13;
const TOKEN:u64=14;
const CREATOR:u64=15;
static HANDLE_KIND:AtomicU64=AtomicU64::new(0);
static GRANT:AtomicU64=AtomicU64::new(SYNCHRONIZE_ACCESS as u64);
static ACTORS:AtomicU64=AtomicU64::new(0);
static FILE_REFS:AtomicU64=AtomicU64::new(0);
static THREAD_REFS:AtomicU64=AtomicU64::new(0);
static THREAD_SIGNALED:AtomicBool=AtomicBool::new(false);
static FILE_SIGNALED:AtomicBool=AtomicBool::new(false);
static USER_MODE:AtomicBool=AtomicBool::new(false);
static PARKS:AtomicU64=AtomicU64::new(0);
static PARK_FAIL:AtomicBool=AtomicBool::new(false);
static WAKES:AtomicU64=AtomicU64::new(0);
// Explicit native Reply effect observations, independent of the local WaitWork flag.
static WAKE_ATTEMPTS:AtomicU64=AtomicU64::new(0);
static WAKE_REFUSAL:AtomicU64=AtomicU64::new(0);
static REPLY_ENTERED:AtomicBool=AtomicBool::new(false);
static CURRENT_TOKEN:AtomicU64=AtomicU64::new(TOKEN);
static CURRENT_REPLY:AtomicU64=AtomicU64::new(REPLY);
static RETAINED:AtomicBool=AtomicBool::new(false);
static CANON_ACK:AtomicBool=AtomicBool::new(false);
static SUCCESSOR:AtomicBool=AtomicBool::new(false);
static RUNNING:AtomicBool=AtomicBool::new(false);

static WAKE_STATUS:AtomicU64=AtomicU64::new(u64::MAX);
static ACK:AtomicBool=AtomicBool::new(false);
static CANCEL:AtomicBool=AtomicBool::new(false);
static CANCEL_ROUTE:AtomicU64=AtomicU64::new(ROUTE);
static CANCEL_TOKEN:AtomicU64=AtomicU64::new(TOKEN);
static RETIRES:AtomicU64=AtomicU64::new(0);
static NOW:AtomicU64=AtomicU64::new(1000);
mod nt_component_suspension {
    pub mod peer_registry { pub type PeerRoute=u64; }
    pub type LaneDispatchIdentity=u64;
    #[derive(PartialEq, Eq)] pub enum NestedRetainedReplyPhase { Parked, ReplyEntered, Acknowledged }
}
mod nt_time {pub use crate::nt_kernel_exec::TimeSnapshot;}
mod win32k_glue {
    #[derive(Clone,Copy)] pub struct ServiceWaitYield {pub route:u64,pub dispatch:u64,pub reply:u64,pub token:u64}
}
fn nt_time_snapshot()->nt_kernel_exec::TimeSnapshot {
    let now=NOW.load(Ordering::Relaxed);nt_kernel_exec::TimeSnapshot{monotonic_100ns:now,system_time_100ns:now,clock_generation:0}
}
fn monotonic_time_100ns()->u64{NOW.load(Ordering::Relaxed)}
mod allocator {pub fn enter_durable() {}}
mod nt_types {#[derive(Clone,Copy,Eq,PartialEq)] pub enum AccessMode{UserMode,KernelMode}}
mod nt_process {
    use super::*;
    pub const STATUS_INVALID_HANDLE:u32=super::STATUS_INVALID_HANDLE as u32;
    pub type ProcessManager=super::Pm;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub enum HandleObject {RoutedFile{file_id:u64,device_id:u64},Thread(u32),Process(u32)}
    pub mod native_handle {
        use super::*;
        pub const STATUS_OBJECT_TYPE_MISMATCH:u32=super::super::STATUS_OBJECT_TYPE_MISMATCH;
        #[derive(Clone,Copy)] pub struct NativeHandleCaller(pub u64,pub nt_types::AccessMode);
        impl NativeHandleCaller {pub fn mode(self)->nt_types::AccessMode{self.1}}
        #[derive(Clone,Copy,Eq,PartialEq)] pub enum PsHandleType{Thread,Process}
        pub struct NativeThreadProcessReference(bool);
        impl NativeThreadProcessReference {
            pub fn new()->Self{ACTORS.fetch_add(1,Ordering::Relaxed);Self(true)}
            pub fn validate(&self,_:&Pm)->Result<(),u32>{assert!(self.0);Ok(())}
            pub fn release(&mut self,_:&mut Pm)->Result<(),u32>{assert!(self.0);self.0=false;ACTORS.fetch_sub(1,Ordering::Relaxed);Ok(())}
        }
        pub struct NativeObjectReference(bool);
        impl NativeObjectReference {
            pub fn new()->Self{THREAD_REFS.fetch_add(1,Ordering::Relaxed);Self(true)}
            pub fn object(&self)->HandleObject{HandleObject::Thread(THREAD)}
            pub fn body(&self)->u64{0x6000}
            pub fn information(&self)->Info{Info{granted_access:Some(GRANT.load(Ordering::Relaxed) as u32)}}
            pub fn thread_wait_signaled(&self,pm:&Pm)->Result<bool,u32>{assert!(self.0);Ok(pm.is_thread_signaled(THREAD))}
            pub fn release(&mut self,_:&mut Pm)->Result<(),u32>{assert!(self.0);self.0=false;THREAD_REFS.fetch_sub(1,Ordering::Relaxed);Ok(())}
        }
    }
}
use nt_process::native_handle::{NativeHandleCaller,NativeThreadProcessReference,NativeObjectReference,PsHandleType};
use nt_process::HandleObject;
struct Info {granted_access:Option<u32>}
struct Target(HandleObject);
impl Target {fn object(&self)->HandleObject{self.0} fn information(&self)->Info{Info{granted_access:Some(GRANT.load(Ordering::Relaxed) as u32)}}}
struct Pm;
impl Pm {
    fn validate_native_handle_caller(&self,caller:NativeHandleCaller)->Result<(),u32>{if caller.0==CREATOR{Ok(())}else{Err(STATUS_INVALID_HANDLE as u32)}}
    fn inspect_native_close_target(&self,caller:NativeHandleCaller,handle:u64)->Result<Target,u32>{
        self.validate_native_handle_caller(caller)?;
        if handle!=HANDLE && (handle!=(HANDLE|KERNEL_HANDLE_TAG) || caller.mode()!=nt_types::AccessMode::KernelMode){
            return Err(STATUS_INVALID_HANDLE as u32)
        }
        match HANDLE_KIND.load(Ordering::Relaxed){1=>Ok(Target(HandleObject::RoutedFile{file_id:FILE,device_id:DEVICE})),2=>Ok(Target(HandleObject::Thread(THREAD))),3=>Ok(Target(HandleObject::Process(77))),_=>Err(STATUS_INVALID_HANDLE as u32)}
    }
    fn lookup_native_routed_file_handle(&self,caller:NativeHandleCaller,handle:u64,_:u32)->Result<(u64,u64),u32>{
        if matches!(handle,u64::MAX) || handle==u64::MAX-1 {return Err(STATUS_OBJECT_TYPE_MISMATCH)}
        match self.inspect_native_close_target(caller,handle)?.object(){HandleObject::RoutedFile{file_id,device_id}=>Ok((file_id,device_id)),_=>Err(STATUS_OBJECT_TYPE_MISMATCH)}
    }
    fn reference_native_requestor(&mut self,caller:NativeHandleCaller)->Result<NativeThreadProcessReference,u32>{
        self.validate_native_handle_caller(caller)?;
        if caller.mode()!=nt_types::AccessMode::KernelMode{return Err(STATUS_ACCESS_DENIED as u32)}
        Ok(NativeThreadProcessReference::new())
    }
    fn reference_native_ps_handle(&mut self,caller:NativeHandleCaller,handle:u64,expected:Option<PsHandleType>,desired:u32)->Result<NativeObjectReference,u32>{
        let target=self.inspect_native_close_target(caller,handle)?;
        if target.object()!=HandleObject::Thread(THREAD)||expected!=Some(PsHandleType::Thread){return Err(STATUS_OBJECT_TYPE_MISMATCH)}
        if caller.mode()==nt_types::AccessMode::UserMode&&desired&!(GRANT.load(Ordering::Relaxed) as u32)!=0{return Err(STATUS_ACCESS_DENIED as u32)}
        assert_eq!(desired,SYNCHRONIZE_ACCESS);
        Ok(NativeObjectReference::new())
    }
    fn is_thread_signaled(&self,tid:u32)->bool{assert_eq!(tid,THREAD);assert!(THREAD_REFS.load(Ordering::Relaxed)>0);THREAD_SIGNALED.load(Ordering::Relaxed)}
}
mod service_sec_image {use super::*;pub fn with_provider_process_manager<T>(f:impl FnOnce(&mut Pm)->Result<T,u32>)->Result<T,u32>{f(&mut Pm)}}
mod provider_registry_caller {use super::*;pub fn resolve(_:&spawn_hosts::PumpChannel)->Result<NativeHandleCaller,u32>{Ok(NativeHandleCaller(CREATOR,if USER_MODE.load(Ordering::Relaxed){nt_types::AccessMode::UserMode}else{nt_types::AccessMode::KernelMode}))}}
mod spawn_hosts {pub struct PumpChannel;}
fn instance_for_pump_channel(_:&spawn_hosts::PumpChannel,reply:u64)->Option<()> {(reply==REPLY).then_some(())}
fn control_access(_:u32,_:u32)->bool{panic!("not a File control request")}
mod hosted_file_capture {
    use super::*;
    pub struct Capture;
    impl Capture {pub fn file_id(&self)->u64{FILE}}
    impl Drop for Capture{fn drop(&mut self){FILE_REFS.fetch_sub(1,Ordering::Relaxed);}}
    pub fn capture(id:u64,device:u64,_:u32)->Result<Capture,u32>{assert_eq!((id,device),(FILE,DEVICE));FILE_REFS.fetch_add(1,Ordering::Relaxed);Ok(Capture)}
}
struct FileCompletion;
impl FileCompletion{fn is_signaled(&self,id:u64)->Result<bool,u32>{assert_eq!(id,FILE);assert!(FILE_REFS.load(Ordering::Relaxed)>0);Ok(FILE_SIGNALED.load(Ordering::Relaxed))}}
unsafe fn with_provider_process_manager<R>(f: impl FnOnce(&mut Pm)->Result<R,u32>)->Result<R,u32>{f(&mut Pm)}
unsafe fn with_file_completion<R>(f: impl FnOnce(&mut FileCompletion)->R)->R{f(&mut FileCompletion)}
mod runtime {
    use super::*;
    fn check(route:u64,dispatch:u64,reply:u64,token:u64){assert_eq!((route,dispatch,reply,token),(ROUTE,DISPATCH,REPLY,TOKEN));}
    pub fn channel_route(_:&spawn_hosts::PumpChannel)->Result<Option<u64>,()>{Ok(Some(ROUTE))}
    pub fn dispatch(route:u64)->Result<u64,()>{assert_eq!(route,ROUTE);Ok(DISPATCH)}
    pub fn current_reply(route:u64)->Result<u64,()>{assert_eq!(route,ROUTE);Ok(REPLY)}
    pub fn next_service_wait_token()->Result<u64,()>{Ok(TOKEN)}
    pub fn park_retained_service(route:u64,token:u64)->Result<(),()>{
        assert_eq!((route,token),(ROUTE,TOKEN));
        PARKS.fetch_add(1,Ordering::Relaxed);
        if PARK_FAIL.load(Ordering::Relaxed){Err(())}else{RETAINED.store(true,Ordering::Relaxed);Ok(())}
    }
    pub fn retained_service_cancelled(r:u64,d:u64,p:u64,t:u64)->bool{check(r,d,p,t);CANCEL.load(Ordering::Relaxed)&&CANCEL_ROUTE.load(Ordering::Relaxed)==r&&CANCEL_TOKEN.load(Ordering::Relaxed)==t}
    pub fn reconcile_retained_service_reply(r:u64,d:u64,p:u64,t:u64)->Result<bool,()>{
        check(r,d,p,t);
        let acknowledged=REPLY_ENTERED.load(Ordering::Relaxed)&&ACK.load(Ordering::Relaxed);
        if acknowledged{CANON_ACK.store(true,Ordering::Relaxed);}
        Ok(acknowledged)
    }
    pub fn parked_service_wait_identity(r:u64,d:u64)->Result<Option<(u64,u64)>,()>{
        assert_eq!((r,d),(ROUTE,DISPATCH));
        let token=CURRENT_TOKEN.load(Ordering::Relaxed);
        let reply=CURRENT_REPLY.load(Ordering::Relaxed);
        Ok((RETAINED.load(Ordering::Relaxed) && token!=0 && reply!=0
            && !REPLY_ENTERED.load(Ordering::Relaxed)).then_some((reply,token)))
    }
    pub fn retained_service_wait_current_exact(r:u64,d:u64,p:u64,t:u64)->Result<bool,()>{
        Ok(RETAINED.load(Ordering::Relaxed) && (r,d,p,t)==(ROUTE,DISPATCH,REPLY,TOKEN)
            && CURRENT_TOKEN.load(Ordering::Relaxed)==t && CURRENT_REPLY.load(Ordering::Relaxed)==p)
    }
    pub fn acknowledged_service_wait_identity(r:u64,d:u64)->Result<Option<(u64,u64)>,()>{
        if (r,d)!=(ROUTE,DISPATCH){return Ok(None)}
        Ok((RETAINED.load(Ordering::Relaxed)&&CANON_ACK.load(Ordering::Relaxed))
             .then_some((REPLY,TOKEN)))
    }
    pub fn running_lane()->Option<u64>{RUNNING.load(Ordering::Relaxed).then_some(91)}
    pub fn service_wait_resume_ready_exact(r:u64,d:u64,p:u64,t:u64)->Result<bool,()>{
        Ok(retained_service_wait_current_exact(r,d,p,t)? && CANON_ACK.load(Ordering::Relaxed)
            && SUCCESSOR.load(Ordering::Relaxed) && !RUNNING.load(Ordering::Relaxed))
    }
    pub fn retained_service_reply_owned_phase(r:u64,d:u64,p:u64,t:u64)
        ->Result<nt_component_suspension::NestedRetainedReplyPhase,()>{
        use nt_component_suspension::NestedRetainedReplyPhase as Phase;
        check(r,d,p,t);
        if ACK.load(Ordering::Relaxed){Ok(Phase::Acknowledged)}
        else if REPLY_ENTERED.load(Ordering::Relaxed){Ok(Phase::ReplyEntered)}
        else{Ok(Phase::Parked)}
    }
    pub fn retained_service_reply_acknowledged(r:u64,d:u64,p:u64,t:u64)->Result<bool,()>{check(r,d,p,t);unreachable!("this fixture runs no nested pass")}
    pub fn retained_service_reply_not_entered(r:u64,d:u64,p:u64,t:u64)->Result<bool,()>{check(r,d,p,t);Ok(!REPLY_ENTERED.load(Ordering::Relaxed))}
    pub fn acknowledge_retained_service_cancellation(r:u64,d:u64,p:u64,t:u64)->Result<(),()>{
        check(r,d,p,t);assert!(retained_service_cancelled(r,d,p,t));
        RETAINED.store(false,Ordering::Relaxed);RETIRES.fetch_add(1,Ordering::Relaxed);Ok(())
    }
    pub fn retire_stopped_acknowledged_retained_service(r:u64,d:u64,p:u64,t:u64)->Result<(),()>{
        check(r,d,p,t);assert!(CANON_ACK.load(Ordering::Relaxed));
        RETAINED.store(false,Ordering::Relaxed);RETIRES.fetch_add(1,Ordering::Relaxed);Ok(())
    }
    pub fn wake_service(r:u64,d:u64,p:u64,t:u64,status:i32)->Result<(),()>{
        check(r,d,p,t);
        WAKE_ATTEMPTS.fetch_add(1,Ordering::Relaxed);
        let refusal=WAKE_REFUSAL.load(Ordering::Relaxed);
        if refusal==1 {return Err(())}
        assert!(!REPLY_ENTERED.swap(true,Ordering::Relaxed),"an entered Reply effect cannot replay");
        WAKES.fetch_add(1,Ordering::Relaxed);WAKE_STATUS.store(status as u32 as u64,Ordering::Relaxed);
        if refusal==2 {Err(())} else {
            // Success represents the certified ACK, independently of the local owner.
            ACK.store(true,Ordering::Relaxed);CANON_ACK.store(true,Ordering::Relaxed);Ok(())
        }
    }
}
unsafe fn hosted_wait_timeout_payload(_:u64)->(u64,u64){panic!("alertable path must decline before reading timeout")}
unsafe fn call_on4(_:u64,_:u64,_:u64,_:u64,_:u64)->(u64,u64,u64,u64,u64){panic!("unsupported alertable path must not enter IPC")}
"#;

const CASES: &str = r#"
use hosted_kernel_file_control::{submit_wait,redrive_waits,pending,s_zw_wait_for_single_object};
fn reset(kind:u64,signaled:bool){
    assert_eq!(pending(),0);
    assert_eq!((ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed),THREAD_REFS.load(Ordering::Relaxed)),(0,0,0));
    HANDLE_KIND.store(kind,Ordering::Relaxed);GRANT.store(SYNCHRONIZE_ACCESS as u64,Ordering::Relaxed);
    THREAD_SIGNALED.store(signaled,Ordering::Relaxed);FILE_SIGNALED.store(signaled,Ordering::Relaxed);
    USER_MODE.store(false,Ordering::Relaxed);PARKS.store(0,Ordering::Relaxed);PARK_FAIL.store(false,Ordering::Relaxed);WAKES.store(0,Ordering::Relaxed);
    WAKE_STATUS.store(u64::MAX,Ordering::Relaxed);ACK.store(false,Ordering::Relaxed);
    WAKE_ATTEMPTS.store(0,Ordering::Relaxed);WAKE_REFUSAL.store(0,Ordering::Relaxed);REPLY_ENTERED.store(false,Ordering::Relaxed);
    CURRENT_TOKEN.store(TOKEN,Ordering::Relaxed);CURRENT_REPLY.store(REPLY,Ordering::Relaxed);
    RETAINED.store(false,Ordering::Relaxed);CANON_ACK.store(false,Ordering::Relaxed);
    SUCCESSOR.store(false,Ordering::Relaxed);RUNNING.store(false,Ordering::Relaxed);
    CANCEL.store(false,Ordering::Relaxed);CANCEL_ROUTE.store(ROUTE,Ordering::Relaxed);CANCEL_TOKEN.store(TOKEN,Ordering::Relaxed);RETIRES.store(0,Ordering::Relaxed);NOW.store(1000,Ordering::Relaxed);
}
fn wait(handle:u64,code:u64,arg:u64)->Option<i32>{unsafe{submit_wait(&spawn_hosts::PumpChannel,handle,code,arg,REPLY)}}
fn redrive(){unsafe{redrive_waits()}}
fn no_effect(){assert_eq!((pending(),PARKS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed),
    ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed),THREAD_REFS.load(Ordering::Relaxed)),(0,0,0,0,0,0));}
#[test]
fn signaled_thread_wait_is_immediate_even_with_zero_timeout(){
    for (code,arg) in [(0,0),(1,0),(2,500)] {
        reset(2,true);
        assert_eq!(wait(HANDLE,code,arg),Some(STATUS_SUCCESS));
        no_effect();
    }
}
#[test]
fn unsignaled_thread_poll_and_expired_deadline_timeout_without_parking(){
    for (code,arg) in [(1,0),(2,500)] {
        reset(2,false);
        assert_eq!(wait(HANDLE,code,arg),Some(STATUS_TIMEOUT_LOCAL as i32));
        no_effect();
    }
}
#[test]
fn thread_wait_does_not_admit_malformed_timeout_or_wrong_user_grant(){
    reset(2,true);
    assert_eq!(wait(HANDLE,3,0),Some(STATUS_INVALID_PARAMETER));
    no_effect();
    reset(2,true);USER_MODE.store(true,Ordering::Relaxed);GRANT.store(0,Ordering::Relaxed);
    assert_eq!(wait(HANDLE,1,0),Some(STATUS_ACCESS_DENIED));
    no_effect();
    reset(2,true);USER_MODE.store(true,Ordering::Relaxed);
    assert_eq!(wait(HANDLE,1,0),Some(STATUS_ACCESS_DENIED),"hosted Zw requestor authority is KernelMode");
    no_effect();
}
#[test]
fn kernel_thread_wait_uses_actual_typed_reference_policy_for_public_and_tagged_handles(){
    for handle in [HANDLE,HANDLE|KERNEL_HANDLE_TAG] {
        reset(2,true);GRANT.store(0,Ordering::Relaxed);
        assert_eq!(wait(handle,1,0),Some(STATUS_SUCCESS));
        no_effect();
    }
    reset(2,true);USER_MODE.store(true,Ordering::Relaxed);
    assert_eq!(wait(HANDLE|KERNEL_HANDLE_TAG,1,0),Some(STATUS_INVALID_HANDLE));
    no_effect();
}
#[test]
fn file_wait_preserves_retained_actor_file_and_exact_ack(){
    reset(1,false);
    assert_eq!(wait(HANDLE,0,0),None);
    assert_eq!((pending(),PARKS.load(Ordering::Relaxed),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(1,1,1,1));
    redrive();assert_eq!(WAKES.load(Ordering::Relaxed),0);
    FILE_SIGNALED.store(true,Ordering::Relaxed);WAKE_REFUSAL.store(2,Ordering::Relaxed);redrive();
    assert_eq!((WAKES.load(Ordering::Relaxed),WAKE_STATUS.load(Ordering::Relaxed)),(1,0));
    redrive();assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(1,1,1));
    ACK.store(true,Ordering::Relaxed);redrive();
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed),RETIRES.load(Ordering::Relaxed)),(0,0,0,1));
}
#[test]
fn file_wait_preserves_expired_deadline_and_cancel_custody(){
    reset(1,false);
    assert_eq!(wait(HANDLE,2,500),None);
    redrive();assert_eq!(WAKE_STATUS.load(Ordering::Relaxed),u64::from(STATUS_TIMEOUT_LOCAL));
    ACK.store(true,Ordering::Relaxed);redrive();assert_eq!(pending(),0);
    reset(1,false);
    assert_eq!(wait(HANDLE,0,0),None);
    CANCEL.store(true,Ordering::Relaxed);redrive();
    assert_eq!((pending(),WAKES.load(Ordering::Relaxed),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed),RETIRES.load(Ordering::Relaxed)),(0,0,0,0,1));
}
#[test]
fn wrong_type_invalid_handle_and_unsupported_alertable_preserve_no_effect(){
    reset(3,true);assert_eq!(wait(HANDLE,1,0),Some(STATUS_OBJECT_TYPE_MISMATCH as i32));no_effect();
    reset(2,true);assert_eq!(wait(99,1,0),Some(STATUS_INVALID_HANDLE));no_effect();
    for pseudo in [u64::MAX,u64::MAX-1] {
        assert_eq!(wait(pseudo,1,0),Some(STATUS_OBJECT_TYPE_MISMATCH as i32));no_effect();
    }
    assert_eq!(s_zw_wait_for_single_object(HANDLE,1,0),STATUS_NOT_SUPPORTED_LOCAL as i32);no_effect();
}
fn thread_wait_owned(){
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),THREAD_REFS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(1,1,1,0));
}
fn thread_wait_retired(){
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),THREAD_REFS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(0,0,0,0));
    assert_eq!(RETIRES.load(Ordering::Relaxed),1);
}
#[test]
fn blocking_thread_close_before_exit_retains_reference_until_exact_reply_ack(){
    reset(2,false);
    assert_eq!(wait(HANDLE,0,0),None);
    assert_eq!(PARKS.load(Ordering::Relaxed),1);
    thread_wait_owned();
    redrive();thread_wait_owned();assert_eq!(WAKES.load(Ordering::Relaxed),0);
    // Close and reuse the public handle in the PM sink; only the held Thread
    // reference remains authority for the already-parked wait's target.
    HANDLE_KIND.store(3,Ordering::Relaxed);
    THREAD_SIGNALED.store(true,Ordering::Relaxed);
    WAKE_REFUSAL.store(2,Ordering::Relaxed);
    redrive();thread_wait_owned();
    assert_eq!((WAKES.load(Ordering::Relaxed),WAKE_STATUS.load(Ordering::Relaxed)),(1,0));
    redrive();thread_wait_owned();assert_eq!(WAKES.load(Ordering::Relaxed),1);
    ACK.store(true,Ordering::Relaxed);redrive();thread_wait_retired();
}
#[test]
fn blocking_thread_relative_deadline_wakes_once_and_retains_until_ack(){
    reset(2,false);
    assert_eq!(wait(HANDLE,2,(-100i64) as u64),None);
    thread_wait_owned();
    NOW.store(1099,Ordering::Relaxed);redrive();assert_eq!(WAKES.load(Ordering::Relaxed),0);
    NOW.store(1100,Ordering::Relaxed);redrive();thread_wait_owned();
    assert_eq!((WAKES.load(Ordering::Relaxed),WAKE_STATUS.load(Ordering::Relaxed)),(1,u64::from(STATUS_TIMEOUT_LOCAL)));
    ACK.store(true,Ordering::Relaxed);redrive();thread_wait_retired();
}
#[test]
fn blocking_thread_only_exact_cancel_retires_before_or_after_wake(){
    for entered in [false,true] {
        reset(2,false);
        assert_eq!(wait(HANDLE,0,0),None);
        thread_wait_owned();
        if entered {THREAD_SIGNALED.store(true,Ordering::Relaxed);WAKE_REFUSAL.store(2,Ordering::Relaxed);redrive();}
        CANCEL.store(true,Ordering::Relaxed);
        CANCEL_ROUTE.store(ROUTE+1,Ordering::Relaxed);redrive();thread_wait_owned();
        CANCEL_ROUTE.store(ROUTE,Ordering::Relaxed);
        CANCEL_TOKEN.store(TOKEN+1,Ordering::Relaxed);redrive();thread_wait_owned();
        CANCEL_TOKEN.store(TOKEN,Ordering::Relaxed);redrive();thread_wait_retired();
        assert_eq!(WAKES.load(Ordering::Relaxed),u64::from(entered));
    }
}
#[test]
fn blocking_thread_prepark_refusal_releases_exact_owned_reference_and_actor(){
    for kind in [1,2] {
        reset(kind,false);
        PARK_FAIL.store(true,Ordering::Relaxed);
        assert_eq!(wait(HANDLE,0,0),Some(STATUS_INSUFFICIENT_RESOURCES));
        assert_eq!((pending(),PARKS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed),
            ACTORS.load(Ordering::Relaxed),THREAD_REFS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(0,1,0,0,0,0));
        assert_eq!(RETIRES.load(Ordering::Relaxed),0,"unentered wait has no retained Reply to retire");
    }
}

#[test]
fn held_thread_wait_deadline_and_late_ack_keep_local_owner_until_ordinary_retirement(){
    use hosted_kernel_file_control::{redrive_wait_for_owner, reconcile_wait_for_owner,
        retains_wait_for_owner, wait_deadline_for_owner, receive_ready};
    let exact=win32k_glue::ServiceWaitYield {route:ROUTE,dispatch:DISPATCH,reply:REPLY,token:TOKEN};
    let stale=win32k_glue::ServiceWaitYield {token:TOKEN+1,..exact};
    reset(2,false);
    assert_eq!(wait(HANDLE,2,(-100i64) as u64),None);
    thread_wait_owned();
    unsafe{
        assert_eq!(wait_deadline_for_owner(exact,nt_time_snapshot()),Some(1100));
        assert_eq!(wait_deadline_for_owner(stale,nt_time_snapshot()),None);
        NOW.store(1100,Ordering::Relaxed);
        assert_eq!(redrive_wait_for_owner(stale),0);
        assert_eq!(WAKES.load(Ordering::Relaxed),0);
        WAKE_REFUSAL.store(2,Ordering::Relaxed);
        assert_eq!(redrive_wait_for_owner(exact),0);
        assert_eq!(WAKES.load(Ordering::Relaxed),1);
        assert_eq!(WAKE_STATUS.load(Ordering::Relaxed),u64::from(STATUS_TIMEOUT_LOCAL));
        assert_eq!(wait_deadline_for_owner(exact,nt_time_snapshot()),None);
        assert!(retains_wait_for_owner(exact));
        assert!(!retains_wait_for_owner(stale));
        assert_eq!(receive_ready(exact),Ok(false));
        assert_eq!(reconcile_wait_for_owner(exact),0);
        ACK.store(true,Ordering::Relaxed);
        assert_eq!(receive_ready(exact),Ok(true));
        assert_eq!(reconcile_wait_for_owner(stale),0);
        assert_eq!(reconcile_wait_for_owner(exact),1);
        thread_wait_owned();
        assert_eq!(receive_ready(exact),Ok(false),"ACK alone has no new successor");
        SUCCESSOR.store(true,Ordering::Relaxed);
        RUNNING.store(true,Ordering::Relaxed);
        assert_eq!(receive_ready(exact),Ok(false),"running owner precludes receive-ready handoff");
        RUNNING.store(false,Ordering::Relaxed);
        assert_eq!(receive_ready(exact),Ok(true));
        assert_eq!(redrive_wait_for_owner(exact),0,"entered Reply cannot replay");
        assert_eq!(WAKES.load(Ordering::Relaxed),1);
        redrive_waits();
    }
    thread_wait_retired();
}

#[test]
fn selected_thread_timeout_remains_terminal_across_no_entry_and_later_signal(){
    reset(2,false);
    assert_eq!(wait(HANDLE,2,(-100i64) as u64),None);
    NOW.store(1100,Ordering::Relaxed);
    WAKE_REFUSAL.store(1,Ordering::Relaxed);redrive();thread_wait_owned();
    assert_eq!((WAKE_ATTEMPTS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed)),(1,0));
    THREAD_SIGNALED.store(true,Ordering::Relaxed);
    WAKE_REFUSAL.store(0,Ordering::Relaxed);redrive();
    assert_eq!(WAKE_ATTEMPTS.load(Ordering::Relaxed),1);
    NOW.store(1_001_100,Ordering::Relaxed);
    CURRENT_TOKEN.store(TOKEN+1,Ordering::Relaxed);redrive();
    CURRENT_TOKEN.store(TOKEN,Ordering::Relaxed);
    CURRENT_REPLY.store(REPLY+1,Ordering::Relaxed);redrive();
    CURRENT_REPLY.store(REPLY,Ordering::Relaxed);
    assert_eq!(WAKE_ATTEMPTS.load(Ordering::Relaxed),1);
    redrive();thread_wait_owned();
    assert_eq!((WAKE_ATTEMPTS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed),WAKE_STATUS.load(Ordering::Relaxed)),
        (2,1,u64::from(STATUS_TIMEOUT_LOCAL)));
    ACK.store(true,Ordering::Relaxed);redrive();thread_wait_retired();
}

#[test]
fn retained_file_wait_certified_no_effect_reply_refusal_retries_same_terminal(){
    reset(1,false);
    assert_eq!(wait(HANDLE,0,0),None);
    FILE_SIGNALED.store(true,Ordering::Relaxed);
    WAKE_REFUSAL.store(1,Ordering::Relaxed);
    redrive();
    assert_eq!((WAKE_ATTEMPTS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed)),(1,0));
    assert!(!REPLY_ENTERED.load(Ordering::Relaxed));
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(1,1,1));
    // The exact retained Reply is now admissible. A later time allows a bounded
    // no-effect retry deadline. The already selected completion remains owned.
    WAKE_REFUSAL.store(0,Ordering::Relaxed);
    FILE_SIGNALED.store(false,Ordering::Relaxed); // a later File operation can change readiness
    NOW.store(10_001_000,Ordering::Relaxed);
    redrive();
    assert_eq!((WAKE_ATTEMPTS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed),WAKE_STATUS.load(Ordering::Relaxed)),(2,1,0));
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(1,1,1));
    ACK.store(true,Ordering::Relaxed);redrive();
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed),RETIRES.load(Ordering::Relaxed)),(0,0,0,1));
}
#[test]
fn retained_file_wait_uncertain_entered_reply_never_replays_before_ack(){
    reset(1,false);
    assert_eq!(wait(HANDLE,0,0),None);
    FILE_SIGNALED.store(true,Ordering::Relaxed);
    WAKE_REFUSAL.store(2,Ordering::Relaxed);redrive();
    assert!(REPLY_ENTERED.load(Ordering::Relaxed));
    assert_eq!((WAKE_ATTEMPTS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed)),(1,1));
    WAKE_REFUSAL.store(0,Ordering::Relaxed);NOW.store(10_001_000,Ordering::Relaxed);redrive();
    assert_eq!((WAKE_ATTEMPTS.load(Ordering::Relaxed),WAKES.load(Ordering::Relaxed)),(1,1));
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed)),(1,1,1));
    ACK.store(true,Ordering::Relaxed);NOW.store(20_001_000,Ordering::Relaxed);redrive();
    assert_eq!((pending(),ACTORS.load(Ordering::Relaxed),FILE_REFS.load(Ordering::Relaxed),RETIRES.load(Ordering::Relaxed)),(0,0,0,1));
}

"#;
