//! Source-execute the actual root authentication, publication owner transitions and
//! status disposition. The shared Call ledger and ProcessManager effects have dedicated
//! real-crate tests; their runtime query/commit boundaries are controlled here.
use std::process::Command;
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const RESOURCES: &str = include_str!("../../../components/ntos-executive/src/hosted_thread_resources.rs");
const RUNTIME: &str = include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).expect(marker);
    let end = start + source[start..].find("\n}").expect(marker) + 2;
    &source[start..end]
}

#[test]
fn actual_root_system_thread_publication_requires_the_exact_current_call_and_predecessor() {
    let mut fixture = SUPPORT.to_owned();
    fixture.push_str("\nmod hosted_thread_resources { use super::*;\n#[derive(Clone,Copy,Debug,PartialEq,Eq)]\n");
    for marker in ["pub(super) struct SystemThreadHandlePublicationOrigin {",
        "struct PendingPublicHandlePublication {", "pub(super) enum PublicHandlePublicationResult {",
        "unsafe fn abort_publication(", "pub(super) unsafe fn prepared_reply_for(",
        "unsafe fn publication_owner(", "pub(super) unsafe fn acknowledge_prepared_reply(",
        "pub(super) unsafe fn finish_public_handle_publication("] {
        fixture.push_str(item(RESOURCES, marker)); fixture.push('\n');
    }
    fixture.push_str(RESOURCE_SUPPORT);
    fixture.push_str("\n}\n");
    for marker in ["unsafe fn capture_system_thread_publication_call(",
        "unsafe fn capture_new_system_thread_create_call(",
        "pub(crate) unsafe fn prepared_system_thread_reply_at(",
        "pub(crate) unsafe fn acknowledge_prepared_system_thread_reply(",
        "pub(crate) fn service_hosted_driver_ps_publish_system_thread_handle("] {
        fixture.push_str(item(DRIVER, marker)); fixture.push('\n');
    }
    // Exercise the native runtime observer inside the actual adapter's namespace.
    fixture.push_str("\nmod reply_observer { use super::*;\n");
    fixture.push_str(item(RUNTIME, "pub(crate) unsafe fn stored_reply_acknowledged("));
    fixture.push_str("\n}\n");
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("ntos-system-thread-pub-service-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary).output().unwrap();
    let result = compile.status.success().then(|| Command::new(&binary)
        .arg("--test-threads=1").output().unwrap());
    let _ = std::fs::remove_dir_all(dir);
    assert!(compile.status.success(), "publication service fixture compile:\n{}",
        String::from_utf8_lossy(&compile.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "publication service fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn a_duplicate_create_is_rejected_before_any_new_worker_or_binding() {
    let body = item(DRIVER, "pub(crate) fn service_hosted_driver_ps_create_system_thread(");
    let guard = body.find("capture_new_system_thread_create_call(").unwrap();
    assert!(guard < body.find("build_hosted_driver_thread(").unwrap());
    assert!(guard < body.find("hosted_thread_resources::publish_object(").unwrap());
}

const SUPPORT: &str = r#"
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
const STATUS_SUCCESS:i32=0;
const STATUS_INVALID_PARAMETER:i32=0xc000000du32 as i32;
const STATUS_INVALID_HANDLE:i32=0xc0000008u32 as i32;
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL:u64=0x772;
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL:u64=0x7f3;
const CREATE_INFO:u64=(FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6;
const PUBLISH_INFO:u64=(FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL<<12)|4;
const CREATE:[u64;6]=[0x1000,0x2000,0,0,0,0x40];
const VALUE:u64=0x44;
const SELECTOR:u64=1;
const EPOCH:u64=71;
const BADGE:u64=15;
const FIRST_REPLY:u64=40;
const NEXT_REPLY:u64=41;
const CREATOR:u64=23;
type NativeHandleCaller=u64;
mod nt_process { pub const STATUS_INSUFFICIENT_RESOURCES:u32=0xc000009a; pub const STATUS_INVALID_HANDLE:u32=super::STATUS_INVALID_HANDLE as u32; }
mod nt_component_suspension {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub enum LanePhase { Running, Suspended }
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)] struct Lane { index:u64, generation:u64 }
const LANE:Lane=Lane{index:3,generation:8};
#[derive(Clone,Copy,Debug,Eq,PartialEq)] struct LaneDispatchIdentity { lane:Lane, epoch:u64 }
impl LaneDispatchIdentity { fn lane(self)->Lane{self.lane} fn epoch(self)->u64{self.epoch} }
#[derive(Clone,Copy,Debug,Eq,PartialEq)] struct Identity { lane:Lane, executor:u64 }
#[derive(Clone,Copy,Debug,Eq,PartialEq)] struct PeerRoute { badge:u64, identity:Identity, endpoint:u64 }
impl PeerRoute { fn badge(self)->u64{self.badge} fn identity(self)->Identity{self.identity} fn endpoint(self)->u64{self.endpoint} }
const ROUTE:PeerRoute=PeerRoute{badge:BADGE,identity:Identity{lane:LANE,executor:29},endpoint:31};
const FOREIGN:PeerRoute=PeerRoute{badge:BADGE+1,identity:Identity{lane:Lane{index:4,generation:8},executor:32},endpoint:31};
const DISPATCH:LaneDispatchIdentity=LaneDispatchIdentity{lane:LANE,epoch:EPOCH};
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum PhysicalSourceKind { Primary, SystemThread{handle:u64} }
#[derive(Clone,Copy,Debug,Eq,PartialEq)] struct PhysicalSource { domain:u64, tcb:u64, pml4:u64, kind:PhysicalSourceKind }
const SOURCE:PhysicalSource=PhysicalSource{domain:27,tcb:29,pml4:33,kind:PhysicalSourceKind::Primary};
#[derive(Clone,Copy)] pub(crate) struct PumpChannel { ingress_route:Option<PeerRoute>,tcb:u64,pml4:u64 }
fn channel()->PumpChannel { let s=STATE.get(); PumpChannel{ingress_route:Some(s.route),tcb:s.source.tcb,pml4:s.source.pml4} }
#[derive(Clone,Copy)] struct DriverInstance;
struct Caller { route:PeerRoute }
#[derive(Clone,Copy,Eq,PartialEq)] enum ReplyPhase { Held, Acknowledged, Uncertain }
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum Error { PhysicalIdentity, Reply, Initialization }
#[derive(Clone,Copy)] struct Message { badge:u64, info:u64, words:[u64;6] }
impl Message {
    fn badge(&self)->u64{self.badge}
    fn info(&self)->u64{self.info}
    fn message_len(&self)->Option<usize>{Some((self.info&0x7f) as usize)}
    fn word(&self,i:usize)->Option<u64>{(i<self.message_len().unwrap()).then(||self.words[i])}
}
#[derive(Clone,Copy)] struct State { route:PeerRoute, source:PhysicalSource, dispatch:LaneDispatchIdentity,
    reply:u64, phase:ReplyPhase, message:Message, creator:u64, running:bool, lane_binding:bool,
    refuse_start:bool, uncertain:bool, publish_refusal:bool, abort_refusal:bool }
const BASE:State=State{route:ROUTE,source:SOURCE,dispatch:DISPATCH,reply:FIRST_REPLY,
    phase:ReplyPhase::Held,message:Message{badge:BADGE,info:CREATE_INFO,words:CREATE},creator:CREATOR,
    running:true,lane_binding:true,refuse_start:false,uncertain:false,publish_refusal:false,abort_refusal:false};
#[derive(Clone,Copy,Debug,Eq,PartialEq,Default)] struct Effects { starts:u64, resumes:u64, cancellations:u64, publishes:u64, aborts:u64,
    retries:u64, visible:bool, creator_queries:u64 }
thread_local! {
    static STATE:Cell<State>=const{Cell::new(BASE)};
    static EFFECTS:Cell<Effects>=Cell::new(Effects::default());
}
fn change(f:impl FnOnce(&mut State)){let mut s=STATE.get();f(&mut s);STATE.set(s);}
fn effect(f:impl FnOnce(&mut Effects)){let mut e=EFFECTS.get();f(&mut e);EFFECTS.set(e);}
fn instance_for_pump_channel(ch:&PumpChannel,reply:u64)->Option<(usize,DriverInstance)>{
    channel_route(ch).ok().flatten()?;
    (STATE.get().reply==reply).then_some((2,DriverInstance))
}
fn hosted_driver_caller(_:usize,_:DriverInstance,badge:u64)->Option<Caller>{
    let route=STATE.get().route;
    if badge==route.badge(){Some(Caller{route})}else if badge==FOREIGN.badge(){Some(Caller{route:FOREIGN})}else{None}
}
mod provider_registry_caller {
    use super::*;
    pub fn resolve(_: &PumpChannel)->Result<NativeHandleCaller,u32>{effect(|e|e.creator_queries+=1);Ok(STATE.get().creator)}
}
pub(crate) fn channel_route(ch:&PumpChannel)->Result<Option<PeerRoute>,Error>{
    let s=STATE.get();
    if ch.ingress_route!=Some(s.route)||ch.tcb!=s.source.tcb||ch.pml4!=s.source.pml4{return Err(Error::PhysicalIdentity)}
    Ok(ch.ingress_route)
}
pub(crate) fn physical_source(route:PeerRoute)->Result<PhysicalSource,Error>{
    (STATE.get().route==route).then_some(STATE.get().source).ok_or(Error::PhysicalIdentity)
}
pub(crate) fn dispatch(route:PeerRoute)->Result<LaneDispatchIdentity,Error>{
    (STATE.get().route==route).then_some(STATE.get().dispatch).ok_or(Error::PhysicalIdentity)
}
fn current_reply(route:PeerRoute)->Result<u64,Error>{
    (STATE.get().route==route).then_some(STATE.get().reply).ok_or(Error::PhysicalIdentity)
}
fn running_lane()->Option<Lane>{let s=STATE.get();s.running.then_some(s.dispatch.lane)}
pub(crate) fn stored_current_message(route:PeerRoute)->Result<Message,Error>{
    (STATE.get().route==route).then_some(STATE.get().message).ok_or(Error::Reply)
}
struct Binding { executor_id:u64, receive_endpoint:u64, reply_object:u64 }
struct Lanes;
impl Lanes {
    fn peer_route(&self,lane:Lane)->Result<Option<PeerRoute>,Error>{
        let s=STATE.get();if lane==s.dispatch.lane{Ok(Some(s.route))}else{Err(Error::PhysicalIdentity)}
    }
    fn phase(&self,lane:Lane)->Result<nt_component_suspension::LanePhase,Error>{
        self.peer_route(lane)?;
        Ok(if STATE.get().running{nt_component_suspension::LanePhase::Running}else{nt_component_suspension::LanePhase::Suspended})
    }
    fn binding(&self,lane:Lane)->Result<Binding,Error>{
        self.peer_route(lane)?;
        let s=STATE.get();
        Ok(Binding{executor_id:s.route.identity.executor+u64::from(!s.lane_binding),
            receive_endpoint:s.route.endpoint,reply_object:s.reply})
    }
}
fn lanes()->Lanes{Lanes}
struct Receiver;
impl Receiver {
    fn exact(route:PeerRoute,dispatch:LaneDispatchIdentity,reply:u64)->bool {
        let s=STATE.get(); s.route==route&&s.dispatch==dispatch&&s.reply==reply
    }
    fn stored_reply_acknowledged(&self,route:PeerRoute,dispatch:LaneDispatchIdentity,reply:u64)->Result<bool,Error>{
        if !Self::exact(route,dispatch,reply){return Err(Error::Reply)}
        Ok(STATE.get().phase==ReplyPhase::Acknowledged)
    }
    fn stored_reply_admitted_held(&self,route:PeerRoute,dispatch:LaneDispatchIdentity,reply:u64)->Result<bool,Error>{
        if !Self::exact(route,dispatch,reply){return Err(Error::Reply)}
        Ok(STATE.get().phase==ReplyPhase::Held)
    }
}
struct Owner { receiver:Option<Receiver> }
static OWNER:Owner=Owner{receiver:Some(Receiver)};
fn owner()->&'static Owner{&OWNER}
mod spawn_hosts {
    pub(crate) use crate::PumpChannel;
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        pub(crate) use crate::{channel_route,physical_source,dispatch,stored_current_message};
        pub(crate) use crate::reply_observer::stored_reply_acknowledged;
    }}}
}
mod serial_records { pub fn print_exact_line(_:core::fmt::Arguments<'_>){} }
unsafe fn retry_exited_hosted_system_thread_after_publication(instance:usize,handle:u64){
    assert_eq!((instance,handle),(2,99));effect(|e|e.retries+=1);
}
struct ProcessManager;
impl ProcessManager {
    fn validate_native_handle_caller(&self,caller:NativeHandleCaller)->Result<(),u32>{
        (caller==CREATOR).then_some(()).ok_or(nt_process::STATUS_INVALID_HANDLE)
    }
}
mod service_sec_image {
    use super::*;
    pub fn with_provider_process_manager<T>(f:impl FnOnce(&mut ProcessManager)->T)->T{f(&mut ProcessManager)}
}
struct NativePsHandlePublication { value:u64 }
impl NativePsHandlePublication {
    fn value(&self)->u64{self.value}
    fn publish(&mut self,_:&mut ProcessManager)->Result<(),u32>{
        effect(|e|e.publishes+=1);
        if STATE.get().publish_refusal{return Err(nt_process::STATUS_INVALID_HANDLE)}
        effect(|e|e.visible=true);Ok(())
    }
    fn abort(&mut self,_:&mut ProcessManager)->Result<(),u32>{
        effect(|e|e.aborts+=1);
        if STATE.get().abort_refusal{return Err(nt_process::STATUS_INVALID_HANDLE)}
        Ok(())
    }
}
"#;

const RESOURCE_SUPPORT: &str = r#"
enum ProtocolStartFailure { NoEffect(()), CommitRefused(u32), ResumeUncertain(u64) }
fn mark_unstarted_cancelled(_: &mut Construction) {effect(|e|e.cancellations+=1);}
fn defer_unstarted_abort(_: &mut Construction) {}
unsafe fn start_prepared_worker(selector:u64,instance:usize,handle:u64,commit:impl FnOnce()->Result<(),u32>)
    -> Option<Result<(), ProtocolStartFailure>> {
    assert_eq!((selector,instance,handle),(SELECTOR,2,99));
    assert!(!EFFECTS.get().visible);
    effect(|e|e.starts+=1);
    if STATE.get().refuse_start {return Some(Err(ProtocolStartFailure::NoEffect(())))}
    if let Err(status)=commit(){return Some(Err(ProtocolStartFailure::CommitRefused(status)))}
    assert!(EFFECTS.get().visible);
    effect(|e|e.resumes+=1);
    Some(if STATE.get().uncertain {Err(ProtocolStartFailure::ResumeUncertain(123))}else{Ok(())})
}
struct Construction { instance:usize, handle:u64, pending_publication:Option<PendingPublicHandlePublication> }
static mut OWNERS:Vec<Construction>=Vec::new();
static mut PENDING_PUBLICATIONS:usize=0;
pub(super) unsafe fn reset(){OWNERS.clear();PENDING_PUBLICATIONS=0;}
pub(super) unsafe fn prepare(origin:SystemThreadHandlePublicationOrigin,client_id_word:u64){
    assert!(OWNERS.is_empty());
    OWNERS.push(Construction{instance:2,handle:99,pending_publication:Some(PendingPublicHandlePublication{
        origin,publication:NativePsHandlePublication{value:VALUE},client_id_word,
        prepared_reply_acknowledged:false,publication_attempted:false,
    })});
    PENDING_PUBLICATIONS=1;
}
pub(super) unsafe fn pending()->bool{PENDING_PUBLICATIONS==1}
"#;

const CASES: &str = r#"
unsafe fn prepare(kind:PhysicalSourceKind) { prepare_result(kind,0); }
unsafe fn prepare_result(kind:PhysicalSourceKind,word:u64) {
    STATE.set(State{source:PhysicalSource{kind,..SOURCE},..BASE});
    EFFECTS.set(Effects::default());
    hosted_thread_resources::reset();
    let mut request=CREATE;
    request[4]=u64::from(word!=0);
    change(|s|s.message.words=request);
    let origin=capture_new_system_thread_create_call(&channel(),BADGE,FIRST_REPLY,&request).unwrap().2;
    hosted_thread_resources::prepare(origin,word);
    assert!(hosted_thread_resources::pending());
}
unsafe fn acknowledge() {
    assert_eq!(prepared_system_thread_reply_at(&channel(),FIRST_REPLY),Ok(Some([0,VALUE,SELECTOR,EPOCH])));
    change(|s|s.phase=ReplyPhase::Acknowledged);
    assert!(acknowledge_prepared_system_thread_reply(&channel(),FIRST_REPLY,[0,VALUE,SELECTOR,EPOCH]));
    assert!(hosted_thread_resources::pending());
    assert!(!EFFECTS.get().visible);
}
fn publish_call(epoch:u64,reply:u64){
    change(|s|{
        s.dispatch.epoch=epoch;s.reply=reply;s.phase=ReplyPhase::Held;
        s.message=Message{badge:s.route.badge,info:PUBLISH_INFO,words:[VALUE,SELECTOR,EPOCH,0,0,0]};
    });
}
fn publish()->Option<(i32,u64,u64,u64)>{
    let s=STATE.get();
    service_hosted_driver_ps_publish_system_thread_handle(&channel(),VALUE,SELECTOR,EPOCH,0,s.route.badge,s.reply)
}
#[test]
fn activation_requires_copyout_and_visibility_and_never_replays_resume(){unsafe{
    for uncertain in [false,true] {
        prepare(PhysicalSourceKind::Primary);
        acknowledge();
        assert_eq!(EFFECTS.get().starts,0);
        publish_call(EPOCH,NEXT_REPLY);
        change(|s|s.uncertain=uncertain);
        assert_eq!(publish(),(!uncertain).then_some((0,0,0,0)));
        assert_eq!(publish(),None);
        let e=EFFECTS.get();
        assert_eq!((e.starts,e.publishes,e.resumes,e.aborts,e.visible),(1,1,1,0,true));
        assert_eq!(hosted_thread_resources::pending(),uncertain);
    }
}}
#[test]
fn no_effect_startup_refusal_cancels_before_publication(){unsafe{
    prepare(PhysicalSourceKind::Primary);acknowledge();publish_call(EPOCH,NEXT_REPLY);
    change(|s|s.refuse_start=true);
    assert_eq!(publish(),Some((nt_process::STATUS_INSUFFICIENT_RESOURCES as i32,0,0,0)));
    let e=EFFECTS.get();
    assert_eq!((e.starts,e.publishes,e.resumes,e.aborts,e.cancellations,e.visible),(1,0,0,1,1,false));
    assert!(!hosted_thread_resources::pending());
}}
fn unchanged(){
    assert_eq!(EFFECTS.get().starts,0);
    let e=EFFECTS.get();
    assert_eq!((e.publishes,e.aborts,e.retries,e.visible),(0,0,0,false));
    assert!(unsafe{hosted_thread_resources::pending()});
}
#[test]
fn exact_preparation_ack_uses_fresh_and_acknowledged_distinct_states(){unsafe{
    prepare(PhysicalSourceKind::Primary);
    assert!(capture_new_system_thread_create_call(&channel(),BADGE,FIRST_REPLY,&CREATE).is_err(),
        "same admitted Call already owns a bound preparation");
    assert!(!acknowledge_prepared_system_thread_reply(&channel(),FIRST_REPLY,[0,VALUE,SELECTOR,EPOCH]));
    change(|s|s.phase=ReplyPhase::Uncertain);
    assert!(reply_observer::stored_reply_acknowledged(ROUTE,DISPATCH,FIRST_REPLY).is_err());
    assert!(prepared_system_thread_reply_at(&channel(),FIRST_REPLY).is_err());
    assert!(!acknowledge_prepared_system_thread_reply(&channel(),FIRST_REPLY,[0,VALUE,SELECTOR,EPOCH]));
    unchanged();
    prepare(PhysicalSourceKind::Primary);
    acknowledge();
    assert!(!acknowledge_prepared_system_thread_reply(&channel(),FIRST_REPLY,[0,VALUE,SELECTOR,EPOCH]));
    assert_eq!(prepared_system_thread_reply_at(&channel(),FIRST_REPLY),Ok(None));
    unchanged();
}}
#[test]
fn authenticated_publish_echo_must_match_the_prepared_worker(){unsafe{
    let word=(4u64<<32)|32;
    prepare_result(PhysicalSourceKind::Primary,word);
    let words=[word,VALUE,SELECTOR,EPOCH];
    assert_eq!(prepared_system_thread_reply_at(&channel(),FIRST_REPLY),Ok(Some(words)));
    change(|s|s.phase=ReplyPhase::Acknowledged);
    assert!(!acknowledge_prepared_system_thread_reply(&channel(),FIRST_REPLY,[word+4,VALUE,SELECTOR,EPOCH]));
    assert!(acknowledge_prepared_system_thread_reply(&channel(),FIRST_REPLY,words));
    publish_call(EPOCH,NEXT_REPLY);
    for echo in [0,word+4,word+(4<<32)] {
        change(|s|s.message.words[3]=echo);
        assert_eq!(service_hosted_driver_ps_publish_system_thread_handle(
            &channel(),VALUE,SELECTOR,EPOCH,echo,BADGE,NEXT_REPLY),None);
        unchanged();
    }
    // A matching argument alone cannot substitute for the retained Call.
    let exact=||service_hosted_driver_ps_publish_system_thread_handle(
        &channel(),VALUE,SELECTOR,EPOCH,word,BADGE,NEXT_REPLY);
    assert_eq!(exact(),None);
    unchanged();
    change(|s|s.message.words[3]=word);
    assert_eq!(exact(),Some((0,0,0,0)));
    assert_eq!(exact(),None);
    assert_eq!(EFFECTS.get().publishes,1);
}}
#[test]
fn exact_same_dispatch_interim_and_autonomous_successor_publish_once(){unsafe{
    for (kind,epoch,reply) in [(PhysicalSourceKind::Primary,EPOCH,NEXT_REPLY),
        (PhysicalSourceKind::SystemThread{handle:88},EPOCH+9,FIRST_REPLY)] {
        prepare(kind);acknowledge();publish_call(epoch,reply);
        assert_eq!(publish(),Some((0,0,0,0)));
        assert_eq!(publish(),None,"duplicate cannot adopt the consumed publication");
        let e=EFFECTS.get();
        assert_eq!((e.publishes,e.aborts,e.retries,e.visible),(1,0,1,true));
        assert!(!hosted_thread_resources::pending());
    }
}}
#[test]
fn prior_ack_and_exact_successor_classification_are_required(){unsafe{
    prepare(PhysicalSourceKind::SystemThread{handle:88});
    publish_call(EPOCH+4,NEXT_REPLY);assert_eq!(publish(),None); unchanged();
    for (kind,epoch,reply) in [(PhysicalSourceKind::Primary,EPOCH+1,NEXT_REPLY),
        (PhysicalSourceKind::SystemThread{handle:88},EPOCH-1,NEXT_REPLY)]{
        prepare(kind);acknowledge();publish_call(epoch,reply);
        assert_eq!(publish(),None); unchanged();
    }
}}
#[test]
fn reused_primary_reply_requires_a_new_held_publish_after_create_ack(){unsafe{
    // The same physical Reply can be returned to the pool during one dispatch.
    // Its slot neither establishes nor disproves that another Call is now admitted.
    prepare(PhysicalSourceKind::Primary);
    publish_call(EPOCH,FIRST_REPLY);
    assert_eq!(publish(),None,"CREATE was never acknowledged");
    unchanged();

    prepare(PhysicalSourceKind::Primary);
    acknowledge();
    assert_eq!(publish(),None,"old acknowledged CREATE");
    unchanged();
    change(|s|s.phase=ReplyPhase::Held);
    assert_eq!(publish(),None,"held CREATE is not a PUBLISH");
    unchanged();

    publish_call(EPOCH,FIRST_REPLY);
    for phase in [ReplyPhase::Acknowledged,ReplyPhase::Uncertain] {
        change(|s|s.phase=phase);
        assert_eq!(publish(),None);
        unchanged();
    }
    publish_call(EPOCH,FIRST_REPLY);
    change(|s|s.message.words[2]+=1);
    assert_eq!(publish(),None,"foreign origin epoch in stored PUBLISH");
    unchanged();
}}
#[test]
fn primary_can_publish_on_a_recycled_reply_in_the_same_dispatch(){unsafe{
    let word=(4u64<<32)|32;
    prepare_result(PhysicalSourceKind::Primary,word);
    let words=[word,VALUE,SELECTOR,EPOCH];
    assert_eq!(prepared_system_thread_reply_at(&channel(),FIRST_REPLY),Ok(Some(words)));
    change(|s|s.phase=ReplyPhase::Acknowledged);
    assert!(acknowledge_prepared_system_thread_reply(&channel(),FIRST_REPLY,words));
    // An intervening service Call temporarily occupies a different Reply.
    change(|s|{
        s.reply=NEXT_REPLY;
        s.phase=ReplyPhase::Held;
        s.message=Message{badge:BADGE,info:1,words:[0;6]};
    });
    assert_eq!(publish(),None);
    unchanged();
    change(|s|s.phase=ReplyPhase::Acknowledged);
    publish_call(EPOCH,FIRST_REPLY);
    change(|s|s.message.words[3]=word);
    let exact=||service_hosted_driver_ps_publish_system_thread_handle(
        &channel(),VALUE,SELECTOR,EPOCH,word,BADGE,FIRST_REPLY);
    assert_eq!(exact(),Some((STATUS_SUCCESS,0,0,0)));
    assert_eq!(exact(),None,"consumed preparation cannot publish twice");
    let e=EFFECTS.get();
    assert_eq!((e.publishes,e.aborts,e.retries,e.visible),(1,0,1,true));
    assert!(!hosted_thread_resources::pending());
}}
#[test]
fn malformed_foreign_stale_or_unowned_current_call_cannot_publish(){unsafe{
    let mutations:[fn(&mut State);11]=[
        |s|s.message.info=PUBLISH_INFO-1,
        |s|s.message.badge+=1,
        |s|s.message.words[0]+=1,
        |s|s.creator+=1,
        |s|s.source.domain+=1,
        |s|{s.route=FOREIGN;s.source.tcb=FOREIGN.identity.executor;s.dispatch.lane=FOREIGN.identity.lane;s.message.badge=FOREIGN.badge;},
        |s|s.dispatch.lane.generation+=1,
        |s|s.phase=ReplyPhase::Acknowledged,
        |s|s.phase=ReplyPhase::Uncertain,
        |s|s.running=false,
        |s|s.lane_binding=false,
    ];
    for mutate in mutations{
        prepare(PhysicalSourceKind::Primary);acknowledge();publish_call(EPOCH,NEXT_REPLY);
        change(mutate);assert_eq!(publish(),None);unchanged();
    }
    prepare(PhysicalSourceKind::Primary);acknowledge();publish_call(EPOCH,NEXT_REPLY);
    for (value,selector,epoch,op,badge,reply) in [
        (0,SELECTOR,EPOCH,0,BADGE,NEXT_REPLY),
        (VALUE,0,EPOCH,0,BADGE,NEXT_REPLY),
        (VALUE,SELECTOR+1,EPOCH,0,BADGE,NEXT_REPLY),
        (VALUE,SELECTOR,EPOCH-1,0,BADGE,NEXT_REPLY),
        (VALUE,SELECTOR,EPOCH,1,BADGE,NEXT_REPLY),
        (VALUE,SELECTOR,EPOCH,0,FOREIGN.badge,NEXT_REPLY),
        (VALUE,SELECTOR,EPOCH,0,BADGE,FIRST_REPLY),
    ]{
        assert_eq!(service_hosted_driver_ps_publish_system_thread_handle(&channel(),
            value,selector,epoch,op,badge,reply),None);
        unchanged();
    }
    // Current request with exact wrong selector/epoch still cannot consume another row.
    for (selector,epoch) in [(SELECTOR+1,EPOCH),(SELECTOR,EPOCH-1)]{
        change(|s|s.message.words=[VALUE,selector,epoch,0,0,0]);
        assert_eq!(service_hosted_driver_ps_publish_system_thread_handle(&channel(),
            VALUE,selector,epoch,0,BADGE,NEXT_REPLY),None);
        unchanged();
    }
}}
#[test]
fn exact_refusal_requires_confirmed_abort_and_uncertainty_never_replays(){unsafe{
    prepare(PhysicalSourceKind::Primary);acknowledge();publish_call(EPOCH,NEXT_REPLY);
    change(|s|s.publish_refusal=true);
    assert_eq!(publish(),Some((STATUS_INVALID_HANDLE,0,0,0)));
    let e=EFFECTS.get();
    assert_eq!((e.publishes,e.aborts,e.retries,e.visible),(1,1,1,false));
    assert!(!hosted_thread_resources::pending());
    prepare(PhysicalSourceKind::Primary);acknowledge();publish_call(EPOCH,NEXT_REPLY);
    change(|s|{s.publish_refusal=true;s.abort_refusal=true;});
    assert_eq!(publish(),None);
    assert_eq!(publish(),None);
    let e=EFFECTS.get();
    assert_eq!((e.publishes,e.aborts,e.retries,e.visible),(1,1,0,false));
    assert!(hosted_thread_resources::pending());
}}
#[test]
fn empty_prepared_lookup_has_no_creator_resolution_and_wrong_original_call_refuses(){unsafe{
    STATE.set(BASE);EFFECTS.set(Effects::default());hosted_thread_resources::reset();
    assert_eq!(prepared_system_thread_reply_at(&channel(),FIRST_REPLY),Ok(None));
    assert_eq!(EFFECTS.get().creator_queries,0);
    let mut words=CREATE;words[5]=0x80;
    assert!(capture_new_system_thread_create_call(&channel(),BADGE,FIRST_REPLY,&words).is_err());
    assert_eq!(EFFECTS.get().creator_queries,0);
    prepare(PhysicalSourceKind::Primary);
    change(|s|s.creator+=1);
    assert!(prepared_system_thread_reply_at(&channel(),FIRST_REPLY).is_err());
    change(|s|s.creator=CREATOR);
    assert!(prepared_system_thread_reply_at(&channel(),NEXT_REPLY).unwrap().is_none());
    unchanged();
}}
"#;

#[test]
fn create_only_stages_the_worker() {
    let create = item(DRIVER, "pub(crate) fn service_hosted_driver_ps_create_system_thread(");
    assert!(create.contains("enroll_hosted_driver_thread("));
    let enroll = item(DRIVER, "unsafe fn enroll_hosted_driver_thread(");
    assert!(enroll.contains("enroll_system_thread("));
    let build = item(DRIVER, "unsafe fn build_hosted_driver_thread(");
    assert!([create, enroll, build].iter().all(|part| !part.contains("start_autonomous(")), "worker may run before handle and ClientId copyout");
}
