//! #908: query-path direct admission refusal retains the exact source and renews
//! its provider graph only after readiness changes. A kept dispatch owns its graph.
use std::process::Command;
const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_query_path_work.rs");
fn item<'a>(sig: &str) -> &'a str {
    let start = NATIVE.find(sig).expect(sig);
    let end = start + NATIVE[start..].find("\n    }").expect(sig) + 6;
    &NATIVE[start..end]
}
#[test]
fn actual_query_path_busy_and_kept_dispatch_preserve_owner() {
    let mut fixture = SUPPORT.to_owned();
    fixture.push_str("\nimpl Work {\n");
    for sig in [
        "unsafe fn ready_for_nested_step(",
        "unsafe fn dispatch(",
        "unsafe fn advance(",
        "unsafe fn advance_stopped_source(",
        "unsafe fn release_unentered_owners(",
    ] {
        fixture.push_str(item(sig));
        fixture.push('\n');
    }
    if NATIVE.contains("unsafe fn busy_retry_ready(") {
        for sig in [
            "unsafe fn observe_busy_retry(",
            "unsafe fn busy_retry_ready(",
        ] {
            fixture.push_str(item(sig));
            fixture.push('\n');
        }
    }
    if NATIVE.contains("unsafe fn busy_observation(") {
        for sig in ["unsafe fn busy_observation(", "fn busy_provider_retired("] {
            fixture.push_str(item(sig));
            fixture.push('\n');
        }
    }
    fixture.push_str("}\n");
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("ntos-query-path-busy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    let src = dir.join("fixture.rs");
    let bin = dir.join("tests");
    std::fs::write(&src, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(src)
        .arg("-o")
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(bin).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(stdout.contains("test result: ok. 20 passed"), "{stdout}");
}
const SUPPORT: &str = r#"
use std::num::NonZeroU64;
use std::sync::Mutex;
use std::cell::Cell;
use std::alloc::{GlobalAlloc,Layout,System};
use std::sync::atomic::{AtomicBool,Ordering};
static FAIL_QUERY_RESPONSE:AtomicBool=AtomicBool::new(false);
struct QueryResponseAllocator;
unsafe impl GlobalAlloc for QueryResponseAllocator {
    unsafe fn alloc(&self,layout:Layout)->*mut u8{
        // The actual query-path reserve is Vec<u8>::try_reserve_exact(4).
        // Only the next exact-size reservation is refused, with no allocation.
        if layout.size()==4 && layout.align()==1
            && FAIL_QUERY_RESPONSE.swap(false,Ordering::SeqCst){
            return std::ptr::null_mut();
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self,ptr:*mut u8,layout:Layout){System.dealloc(ptr,layout)}
}
#[global_allocator] static QUERY_ALLOC:QueryResponseAllocator=QueryResponseAllocator;

mod nt_status {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct NtStatus(pub i32);
    impl NtStatus{pub const DEVICE_BUSY:Self=Self(0x80000011u32 as i32);
        pub fn raw(self)->i32{self.0} pub fn is_success(self)->bool{self.0>=0}}
}
use nt_status::NtStatus;
const STATUS_INSUFFICIENT_RESOURCES_LOCAL:i32=0xc000009au32 as i32;
const STATUS_INVALID_DEVICE_REQUEST_LOCAL:i32=0xc0000010u32 as i32;
const STATUS_DEVICE_BUSY_LOCAL:i32=0x80000011u32 as i32;
const STATUS_PENDING:u32=0x103;
#[derive(Clone,Copy)]struct Caller;
impl Caller {
    fn original_thread(self)->Self{self}
    fn thread_id(self)->u32{11}
}
struct Actor;
#[derive(Clone,Copy)]struct DriverInstance{exec_pool_va:u64}
thread_local!{static POOL_HELD:Cell<bool>=Cell::new(false);}
unsafe fn hosted_instance_pool_quiescent(pool:u64)->bool{assert_eq!(pool,2);!POOL_HELD.with(Cell::get)}
impl Actor {
    fn validate(&self,_:&())->Result<(),u32>{Ok(())}
    fn is_held(&self)->bool{ACTOR_HELD.with(Cell::get)}
}
struct ExecNtHandler{pm:()}
#[derive(Clone,Copy)]struct Provider{pml4:u64,tcb:u64}
const PROVIDER:Provider=Provider{pml4:53,tcb:73};
fn instance_domain_identity(provider:Provider)->Option<u64>{
    assert_eq!((provider.pml4,provider.tcb),(53,73));Some(8)
}
#[derive(Clone,Copy)]struct Source;
#[derive(Clone,Copy)]struct TargetRequest;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]struct IrpId(u64);
impl IrpId{fn raw(self)->u64{self.0}}
#[derive(Clone,Copy)]enum DispatchMode{Busy,Error,Terminal,Keep,Outstanding}
thread_local!{
    static MODE:Cell<DispatchMode>=Cell::new(DispatchMode::Busy);
    static TARGET_READY:Cell<bool>=Cell::new(false);
    static TARGET_EPOCH:Cell<Option<u64>>=Cell::new(Some(1));
    static TARGET_ROUTE:Cell<Option<u64>>=Cell::new(Some(80));
    static TARGET_RETIRED:Cell<bool>=Cell::new(false);
    static TARGET_DIVERTIBLE:Cell<bool>=Cell::new(false);
    static WORKER_READY:Cell<bool>=Cell::new(false);
    static EXACT_PROVIDER:Cell<bool>=Cell::new(true);
    static ABORT_REFUSE:Cell<bool>=Cell::new(false);
    static KEPT_READY:Cell<bool>=Cell::new(false);
    static KEPT_RESULT:Cell<DispatchMode>=Cell::new(DispatchMode::Terminal);
    static TARGET_TERMINAL_READY:Cell<bool>=Cell::new(false);
    static RETIRE_REFUSE:Cell<bool>=Cell::new(false);
    static ACTOR_HELD:Cell<bool>=Cell::new(true);
    static COLLECTS:Cell<u64>=Cell::new(0);
    static TARGET_RETIRES:Cell<u64>=Cell::new(0);
    static GRAPH_RETIRES:Cell<u64>=Cell::new(0);
    static IRP_CANCELS:Cell<u64>=Cell::new(0);
    static IRP_ACKS:Cell<u64>=Cell::new(0);
    static ACTOR_RELEASES:Cell<u64>=Cell::new(0);
    static CANCELLED:Cell<bool>=Cell::new(false);
    static MATERIALIZED:Cell<u64>=Cell::new(0);
    static GRAPH_ABORTS:Cell<u64>=Cell::new(0);
    static ATTEMPTS:Cell<u64>=Cell::new(0);
    static SOURCE_PUBLISH:Cell<u64>=Cell::new(0);
    static WAKE_ACCEPTED:Cell<u64>=Cell::new(0);
    static WAKE_REJECTED:Cell<u64>=Cell::new(0);
    static CANCEL_ACK:Cell<u64>=Cell::new(0);
    static RELEASES:Cell<u64>=Cell::new(0);
}
fn bump(counter:&'static std::thread::LocalKey<Cell<u64>>){counter.with(|v|v.set(v.get()+1));}
fn count(counter:&'static std::thread::LocalKey<Cell<u64>>)->u64{counter.with(Cell::get)}
impl Source{
    fn validate_source(self)->Result<(),()>{Ok(())}
    fn request(self){}
    fn device_id(self)->u64{33}
    fn target_request(self,_:&[u8],tid:u64)->TargetRequest{assert_eq!(tid,11);TargetRequest}
    fn prepare(self)->Result<Prepared,()>{Ok(Prepared)}
    fn retire_target_after_source_stop(&mut self,terminal:u64)->Result<u64,((),u64)>{
        assert_eq!(terminal,71);bump(&TARGET_RETIRES);Ok(71)
    }
    fn release(&mut self)->Result<(),()>{bump(&RELEASES);Ok(())}
}
impl TargetRequest{
    fn dispatch_primary(self,_:Caller)->Result<hosted_file_owners::PlainDispatch,NtStatus>{
        use hosted_file_owners::{PlainDispatch as P,DispatchResult as D};
        bump(&ATTEMPTS);
        match MODE.with(Cell::get){
            DispatchMode::Busy=>Err(NtStatus::DEVICE_BUSY),
            DispatchMode::Error=>Err(NtStatus(STATUS_INSUFFICIENT_RESOURCES_LOCAL)),
            DispatchMode::Terminal=>Ok(P::Ready(D::Returned{status:NtStatus(0),information:4,buffers:Buffers})),
            DispatchMode::Keep=>Ok(P::Keep),
            DispatchMode::Outstanding=>Ok(P::Ready(D::Outstanding{irp_id:IrpId(91)})),
        }
    }
}
struct Buffers;
impl Buffers{fn output(&self)->&[u8]{&[4,0,0,0]}}
mod hosted_file_owners {
    use super::*;
    pub enum DispatchResult{Returned{status:NtStatus,information:u64,buffers:Buffers},Outstanding{irp_id:IrpId}}
    pub enum PlainDispatch{Ready(DispatchResult),Keep}
    pub enum KeptCollect{Pending,Collected(Result<DispatchResult,NtStatus>),Absent}
    // Controlled File-row sink. Actual readiness/collection predicate is tested
    // independently at the File owner; mismatched selectors must not reach it.
    pub fn kept_pump_ready(selector:u64)->bool{selector==17 && KEPT_READY.with(Cell::get)}
    pub fn collect_kept(kept:&mut Option<u64>)->KeptCollect{
        let Some(selector)=*kept else{return KeptCollect::Absent;};
        bump(&COLLECTS);
        if selector!=17 {
            kept.take();return KeptCollect::Collected(Err(NtStatus(0xc0000008u32 as i32)));
        }
        if !KEPT_READY.with(Cell::get){return KeptCollect::Pending;}
        kept.take();
        KeptCollect::Collected(match KEPT_RESULT.with(Cell::get){
            DispatchMode::Terminal=>Ok(DispatchResult::Returned{status:NtStatus(0),information:4,buffers:Buffers}),
            DispatchMode::Outstanding=>Ok(DispatchResult::Outstanding{irp_id:IrpId(91)}),
            DispatchMode::Error=>Err(NtStatus(STATUS_INSUFFICIENT_RESOURCES_LOCAL)),
            _=>panic!("unexpected collected result"),
        })
    }
    pub fn keep_or_ready(kept:&mut Option<u64>,result:Result<PlainDispatch,NtStatus>)->Option<Result<DispatchResult,NtStatus>>{
        match result{
            Ok(PlainDispatch::Keep)=>{*kept=Some(17);None},
            Ok(PlainDispatch::Ready(result))=>Some(Ok(result)),
            Err(status)=>Some(Err(status)),
        }
    }
    pub fn current_admission_observation_for_provider(provider:Provider,route:u64)->Option<(Option<u64>,bool)>{
        assert_eq!((provider.pml4,provider.tcb,route),(53,73,80));
        Some((TARGET_EPOCH.with(Cell::get), TARGET_READY.with(Cell::get)
            || (TARGET_DIVERTIBLE.with(Cell::get)&&WORKER_READY.with(Cell::get))))
    }
}
mod hosted_forward_projection {
    use super::*;
    pub fn target_provider_is(device:u64,provider:Provider)->Option<usize>{
        assert_eq!((device,provider.pml4,provider.tcb),(33,53,73));EXACT_PROVIDER.with(Cell::get).then_some(8)
    }
}
mod hosted_ingress_sources {
    use super::*;
    #[derive(PartialEq,Eq)] pub enum EnrollmentPhase{Retired,Published}
    pub struct Enrollment{pub phase:EnrollmentPhase}
    pub fn primary_route(index:usize)->Option<u64>{assert_eq!(index,8);TARGET_ROUTE.with(Cell::get)}
    pub fn enrollment(source:runtime::PhysicalSource)->Option<Enrollment>{
        assert_eq!((source.pml4,source.tcb),(53,73));
        assert!(matches!(source.domain,runtime::PhysicalDomain::Hosted(8))
            && matches!(source.kind,runtime::PhysicalSourceKind::Primary));
        Some(Enrollment{phase:if TARGET_RETIRED.with(Cell::get){EnrollmentPhase::Retired}else{EnrollmentPhase::Published}})
    }
}
struct Graph(u64);
impl Graph {
    fn io_security_context_address(&self)->u64{self.0}
    fn abort_unentered(self)->Result<(),(i32,Self)>{
        bump(&GRAPH_ABORTS);
        if ABORT_REFUSE.with(Cell::get){Err((STATUS_DEVICE_BUSY_LOCAL,self))}else{Ok(())}
    }
    fn retire(self)->Result<(),(i32,Self)>{
        bump(&GRAPH_RETIRES);
        if RETIRE_REFUSE.with(Cell::get){Err((STATUS_DEVICE_BUSY_LOCAL,self))}else{Ok(())}
    }
}
mod hosted_create_security_graph{
    use super::*;
    pub fn materialize(source:DriverInstance,security:u64,provider:Provider)->Result<Graph,i32>{
        assert_eq!((source.exec_pool_va,security,provider.pml4,provider.tcb),(2,7,53,73));bump(&MATERIALIZED);
        Ok(Graph(100+count(&MATERIALIZED)))
    }
}
mod nt_io_manager{pub mod query_path_wire{
    use super::super::*;
    pub fn materialize_provider_input(_:(),address:NonZeroU64)->Result<Vec<u8>,()>{Ok(vec![address.get() as u8])}
}}
struct Prepared;struct Invocation;struct Returned(QueryPathForwardOutcome);
enum QueryPathForwardOutcome{Returned{status:u32,information:u64,response:Vec<u8>},Pending}
enum QueryPathForwardResult{Terminal(u64),Retained(u64),Rejected{error:(),retained:u64}}
impl Prepared{
    fn identity(&self)->u64{71}
    fn begin(self,_:(),id:u64)->Result<Invocation,()>{assert_eq!(id,71);Ok(Invocation)}
}
impl Invocation{fn returned(self,outcome:QueryPathForwardOutcome)->Returned{Returned(outcome)}}
impl Returned{
    fn finish(self,_:(),id:u64)->QueryPathForwardResult{
        assert_eq!(id,71);
        match self.0{
            QueryPathForwardOutcome::Returned{status,information,response}=>{
                assert_eq!((status,information),(0,4));assert_eq!(response,[4,0,0,0]);
                QueryPathForwardResult::Terminal(71)
            }
            QueryPathForwardOutcome::Pending=>QueryPathForwardResult::Retained(71),
        }
    }
}
fn io_manager_mut(){}
fn completed_irp_exact(irp:u64)->Option<()>{
    assert_eq!(irp,91);TARGET_TERMINAL_READY.with(Cell::get).then_some(())
}
fn cancel_irp_if_pending(irp:u64)->Result<(),()>{assert_eq!(irp,91);bump(&IRP_CANCELS);Ok(())}
fn acknowledge_completed_irp(irp:u64)->Result<(),()>{assert_eq!(irp,91);bump(&IRP_ACKS);Ok(())}
mod completion_retry{pub fn retried(result:Result<(),()>)->Result<(),()>{result}}
#[derive(Clone,Copy)]struct Ack{reply_entered:bool}
#[derive(Clone,Copy)]struct BusyRetry{route:Option<u64>,epoch:Option<u64>,ready:bool}
struct Work{
    ack:Option<Ack>,kept_pump:Option<u64>,source:Source, source_instance:DriverInstance,security:u64,provider_instance:Provider,
    caller:Caller,actor:Actor,route:u64,dispatch:u64,reply:u64,token:u64,
    graph:Option<Graph>,retained:Option<u64>,terminal:Option<u64>,canonical_irp:Option<IrpId>,
    had_canonical_irp:bool,source_released:bool,initial_status:Option<i32>,response:[u8;4],
    cancel_requested:bool,completion:Option<u64>,
    abort_pending:bool,reply_entered:bool,busy_retry:Option<BusyRetry>,
}
impl Work {
    fn provider_still_exact(&self)->bool{EXACT_PROVIDER.with(Cell::get)}
    fn cancelled(&self)->bool{CANCELLED.with(Cell::get)}
    fn advance_ack(&mut self)->bool{panic!("unexpected new ACK")}
    fn actor_release(&mut self)->Result<(),u32>{
        assert!(ACTOR_HELD.with(|held|held.replace(false)));bump(&ACTOR_RELEASES);Ok(())
    }
    fn poll_provider(&mut self){
        if TARGET_TERMINAL_READY.with(Cell::get){
            assert_eq!(self.canonical_irp,Some(IrpId(91)));
            assert_eq!(self.retained.take(),Some(71));self.terminal=Some(71);
        }
    }
    fn publish_source(&mut self){assert!(self.terminal.is_some());bump(&SOURCE_PUBLISH)}
    fn reconcile_rejected_completion(&mut self,_:(),_:u64){panic!("not modeled")}
}
mod runtime{
    use super::*;
    pub enum PhysicalDomain{Hosted(u64)}
    pub enum PhysicalSourceKind{Primary}
    pub struct PhysicalSource{pub domain:PhysicalDomain,pub kind:PhysicalSourceKind,pub pml4:u64,pub tcb:u64}
    pub fn ready_for_admission(route:u64)->Result<bool,()>{assert_eq!(route,80);Ok(TARGET_READY.with(Cell::get))}
    pub fn reconcile_retained_service_reply(_:u64,_:u64,_:u64,_:u64)->Result<bool,()>{Ok(true)}
    pub fn retire_stopped_acknowledged_retained_service(_:u64,_:u64,_:u64,_:u64)->Result<(),()>{Ok(())}
    pub fn acknowledge_retained_service_cancellation(r:u64,d:u64,p:u64,t:u64)->Result<(),()>{
        assert_eq!((r,d,p,t),(1,2,3,4));bump(&CANCEL_ACK);Ok(())
    }
    pub fn wake_query_path_service(r:u64,d:u64,p:u64,t:u64,s:i32)->Result<(),()>{
        assert_eq!((r,d,p,t,s),(1,2,3,4,0));bump(&WAKE_ACCEPTED);Ok(())
    }
    pub fn wake_query_path_rejected_service(r:u64,d:u64,p:u64,t:u64,_:i32)->Result<(),()>{
        assert_eq!((r,d,p,t),(1,2,3,4));bump(&WAKE_REJECTED);Ok(())
    }
}
"#;
const CASES: &str = r#"
fn work()->Work{
    MODE.with(|v|v.set(DispatchMode::Busy));TARGET_READY.with(|v|v.set(false));
    TARGET_EPOCH.with(|v|v.set(Some(1)));TARGET_ROUTE.with(|v|v.set(Some(80)));
    TARGET_RETIRED.with(|v|v.set(false));TARGET_DIVERTIBLE.with(|v|v.set(false));WORKER_READY.with(|v|v.set(false));
    EXACT_PROVIDER.with(|v|v.set(true));ABORT_REFUSE.with(|v|v.set(false));
    KEPT_READY.with(|v|v.set(false));CANCELLED.with(|v|v.set(false));
    KEPT_RESULT.with(|v|v.set(DispatchMode::Terminal));
    TARGET_TERMINAL_READY.with(|v|v.set(false));RETIRE_REFUSE.with(|v|v.set(false));
    ACTOR_HELD.with(|v|v.set(true));
    for counter in [&COLLECTS,&TARGET_RETIRES,&GRAPH_RETIRES,&IRP_CANCELS,&IRP_ACKS,&ACTOR_RELEASES]{
        counter.with(|v|v.set(0));
    }
    for counter in [&MATERIALIZED,&GRAPH_ABORTS,&ATTEMPTS,&SOURCE_PUBLISH,&WAKE_ACCEPTED,&WAKE_REJECTED,&CANCEL_ACK,&RELEASES]{
        counter.with(|v|v.set(0));
    }
    Work{ack:None,kept_pump:None,source:Source,source_instance:DriverInstance{exec_pool_va:2},security:7,provider_instance:PROVIDER,
        caller:Caller,actor:Actor,route:1,dispatch:2,reply:3,token:4,
        graph:None,retained:None,terminal:None,canonical_irp:None,had_canonical_irp:false,
        source_released:false,initial_status:None,response:[0;4],abort_pending:false,reply_entered:false,
        cancel_requested:false,completion:None,
        busy_retry:None}
}
fn advance(w:&mut Work)->bool{unsafe{w.advance(&mut ExecNtHandler{pm:()})}}
fn ready(w:&Work)->bool{unsafe{w.ready_for_nested_step()}}
fn assert_retained(w:&Work){
    assert!(!w.reply_entered && !w.source_released);
    assert_eq!(count(&WAKE_REJECTED),0);assert_eq!(count(&WAKE_ACCEPTED),0);
    assert_eq!(count(&RELEASES),0);assert_eq!(count(&SOURCE_PUBLISH),0);
}
#[test]fn direct_busy_keeps_source_and_retries_after_exact_lane_ready(){
    let mut w=work();
    assert!(!advance(&mut w));
    assert_retained(&w);
    assert!(w.graph.is_none()&&!w.abort_pending);
    assert_eq!(count(&GRAPH_ABORTS),1);assert_eq!(count(&ATTEMPTS),1);
    assert!(!ready(&w));
    assert!(!advance(&mut w));assert_eq!(count(&ATTEMPTS),1);assert_eq!(count(&MATERIALIZED),1);
    TARGET_READY.with(|v|v.set(true));TARGET_EPOCH.with(|v|v.set(Some(2)));
    MODE.with(|v|v.set(DispatchMode::Terminal));
    assert!(ready(&w));assert!(!advance(&mut w));
    assert_eq!(count(&ATTEMPTS),2);assert_eq!(count(&MATERIALIZED),2);
    assert_eq!(count(&WAKE_ACCEPTED),1);assert_eq!(count(&SOURCE_PUBLISH),1);
    assert_eq!(count(&WAKE_REJECTED),0);assert!(w.reply_entered);
}
#[test]fn an_answer_waits_while_a_source_thread_holds_the_pool(){
    let mut w=work();MODE.with(|v|v.set(DispatchMode::Terminal));POOL_HELD.with(|v|v.set(true));
    for _ in 0..3 {assert!(!advance(&mut w));assert_retained(&w);assert!(ready(&w));}
    assert_eq!(count(&ATTEMPTS),1);
    POOL_HELD.with(|v|v.set(false));assert!(!advance(&mut w));
    assert_eq!((count(&SOURCE_PUBLISH),count(&WAKE_ACCEPTED),count(&ATTEMPTS)),(1,1,1));
}
#[test]fn locally_ready_native_refusal_requires_new_exact_provider_epoch(){
    let mut w=work();TARGET_READY.with(|v|v.set(true));
    assert!(!advance(&mut w));assert_retained(&w);
    assert!(!ready(&w));assert!(!advance(&mut w));assert_eq!(count(&ATTEMPTS),1);
    TARGET_EPOCH.with(|v|v.set(Some(2)));MODE.with(|v|v.set(DispatchMode::Terminal));
    assert!(ready(&w));assert!(!advance(&mut w));assert_eq!(count(&WAKE_ACCEPTED),1);
}
#[test]fn busy_graph_abort_refusal_preserves_graph_and_never_redispatches(){
    let mut w=work();ABORT_REFUSE.with(|v|v.set(true));
    assert!(!advance(&mut w));assert_retained(&w);
    assert!(w.abort_pending&&w.graph.is_some());
    let graph=w.graph.as_ref().unwrap().0;
    assert!(ready(&w));assert!(!advance(&mut w));
    assert_eq!(w.graph.as_ref().unwrap().0,graph);assert_eq!(count(&ATTEMPTS),1);
    ABORT_REFUSE.with(|v|v.set(false));
    assert!(!advance(&mut w));assert_retained(&w);assert!(w.graph.is_none()&&!w.abort_pending);
    assert_eq!(count(&ATTEMPTS),1);assert!(!ready(&w));
}
#[test]fn exact_divertible_primary_and_ready_worker_can_retry(){
    let mut w=work();assert!(!advance(&mut w));assert_retained(&w);
    TARGET_DIVERTIBLE.with(|v|v.set(true));assert!(!ready(&w));
    WORKER_READY.with(|v|v.set(true));MODE.with(|v|v.set(DispatchMode::Terminal));
    assert!(ready(&w));assert!(!advance(&mut w));assert_eq!(count(&WAKE_ACCEPTED),1);
}
#[test]fn changed_missing_route_gets_one_revalidation_not_repeated_retry(){
    let mut w=work();assert!(!advance(&mut w));assert_retained(&w);
    TARGET_ROUTE.with(|v|v.set(None));
    assert!(ready(&w));assert!(!advance(&mut w));assert_retained(&w);
    assert_eq!(count(&ATTEMPTS),2);assert!(!ready(&w));assert!(!advance(&mut w));
    assert_eq!(count(&ATTEMPTS),2);
}
#[test]fn missing_epoch_change_is_one_retry_without_spin(){
    let mut w=work();TARGET_READY.with(|v|v.set(true));
    assert!(!advance(&mut w));assert_retained(&w);
    TARGET_EPOCH.with(|v|v.set(None));
    assert!(ready(&w));assert!(!advance(&mut w));assert_retained(&w);
    assert_eq!(count(&ATTEMPTS),2);assert!(!ready(&w));assert!(!advance(&mut w));
    TARGET_EPOCH.with(|v|v.set(Some(2)));MODE.with(|v|v.set(DispatchMode::Terminal));
    assert!(ready(&w));assert!(!advance(&mut w));assert_eq!(count(&WAKE_ACCEPTED),1);
}
#[test]fn exact_retired_primary_rejects_without_new_provider_entry(){
    let mut w=work();assert!(!advance(&mut w));assert_retained(&w);
    TARGET_ROUTE.with(|v|v.set(None));TARGET_RETIRED.with(|v|v.set(true));
    assert!(ready(&w));assert!(!advance(&mut w));
    assert_eq!(w.initial_status,Some(STATUS_INVALID_DEVICE_REQUEST_LOCAL));
    assert_eq!(count(&ATTEMPTS),1);assert_eq!(count(&WAKE_REJECTED),1);
    assert!(advance(&mut w));assert_eq!(count(&RELEASES),1);
}
#[test]fn terminal_response_reservation_failure_before_graph_has_no_graph_abort(){
    let mut w=work();
    FAIL_QUERY_RESPONSE.store(true,Ordering::SeqCst);
    assert!(!advance(&mut w));
    assert!(!FAIL_QUERY_RESPONSE.load(Ordering::SeqCst));
    assert_eq!(w.initial_status,Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL));
    assert!(w.reply_entered&&w.graph.is_none()&&!w.abort_pending);
    assert_eq!(count(&GRAPH_ABORTS),0);assert_eq!(count(&MATERIALIZED),0);assert_eq!(count(&ATTEMPTS),0);
    assert_eq!(count(&WAKE_REJECTED),1);assert!(advance(&mut w));assert_eq!(count(&RELEASES),1);
}
#[test]fn terminal_response_reservation_failure_keeps_entered_graph_and_pump(){
    let mut w=work();MODE.with(|v|v.set(DispatchMode::Keep));
    assert!(!advance(&mut w));
    let graph=w.graph.as_ref().expect("entered graph").0;
    KEPT_READY.with(|v|v.set(true));FAIL_QUERY_RESPONSE.store(true,Ordering::SeqCst);
    assert!(!advance(&mut w));assert!(!FAIL_QUERY_RESPONSE.load(Ordering::SeqCst));
    assert_retained(&w);assert_eq!(w.graph.as_ref().unwrap().0,graph);assert!(w.kept_pump.is_some());
    assert_eq!(count(&ATTEMPTS),1);assert_eq!(count(&GRAPH_ABORTS),0);
    assert!(!advance(&mut w));assert_eq!(count(&WAKE_ACCEPTED),1);assert_eq!(count(&ATTEMPTS),1);
}
#[test]fn entered_kept_query_preserves_same_graph_until_real_collection(){
    let mut w=work();MODE.with(|v|v.set(DispatchMode::Keep));
    assert!(!advance(&mut w));
    let graph=w.graph.as_ref().expect("entered kept graph").0;
    assert!(w.kept_pump.is_some());assert_retained(&w);
    assert!(!advance(&mut w));
    assert_eq!(w.graph.as_ref().unwrap().0,graph);assert_eq!(count(&ATTEMPTS),1);
    assert_eq!(count(&MATERIALIZED),1);assert_eq!(count(&GRAPH_ABORTS),0);
    KEPT_READY.with(|v|v.set(true));
    assert!(!advance(&mut w));
    assert_eq!(count(&WAKE_ACCEPTED),1);assert_eq!(count(&SOURCE_PUBLISH),1);
    assert_eq!(w.graph.as_ref().unwrap().0,graph);assert_eq!(count(&ATTEMPTS),1);
}
#[test]fn nonbusy_direct_rejection_preserves_old_terminal_policy(){
    let mut w=work();MODE.with(|v|v.set(DispatchMode::Error));
    assert!(!advance(&mut w));assert_eq!(w.initial_status,Some(STATUS_INSUFFICIENT_RESOURCES_LOCAL));
    assert!(w.reply_entered&&w.graph.is_none());
    assert_eq!(count(&WAKE_REJECTED),1);assert_eq!(count(&GRAPH_ABORTS),1);assert_eq!(count(&ATTEMPTS),1);
    assert!(advance(&mut w));assert_eq!(count(&RELEASES),1);
}
#[test]fn cancellation_after_busy_retires_retained_source_without_reply(){
    let mut w=work();assert!(!advance(&mut w));assert_retained(&w);
    CANCELLED.with(|v|v.set(true));
    assert!(ready(&w));assert!(advance(&mut w));
    assert_eq!(count(&CANCEL_ACK),1);assert_eq!(count(&RELEASES),1);assert_eq!(count(&ATTEMPTS),1);
    assert_eq!(count(&WAKE_REJECTED),0);assert_eq!(count(&WAKE_ACCEPTED),0);
}
#[test]fn entered_outstanding_query_keeps_canonical_irp_and_graph(){
    let mut w=work();MODE.with(|v|v.set(DispatchMode::Outstanding));
    assert!(!advance(&mut w));assert_retained(&w);
    assert_eq!(w.canonical_irp,Some(IrpId(91)));assert!(w.retained.is_some()&&w.graph.is_some());
    assert!(!advance(&mut w));assert_eq!(count(&ATTEMPTS),1);assert_eq!(count(&GRAPH_ABORTS),0);
}

fn kept_work()->Work{
    let mut w=work();MODE.with(|v|v.set(DispatchMode::Keep));
    assert!(!advance(&mut w));assert!(w.kept_pump.is_some());assert_retained(&w);
    w
}
fn assert_canceled_cleanup(w:&Work){
    assert!(!w.reply_entered);assert!(w.source_released);
    assert!(w.kept_pump.is_none() && w.graph.is_none() && w.canonical_irp.is_none());
    assert_eq!(count(&CANCEL_ACK),1);assert_eq!(count(&RELEASES),1);
    assert_eq!(count(&ACTOR_RELEASES),1);assert_eq!(count(&ATTEMPTS),1);
    assert_eq!(count(&MATERIALIZED),1);assert_eq!(count(&SOURCE_PUBLISH),0);
    assert_eq!(count(&WAKE_ACCEPTED),0);assert_eq!(count(&WAKE_REJECTED),0);
}
#[test]fn suspended_kept_query_is_not_nested_ready_until_exact_return(){
    let mut w=kept_work();let before=count(&COLLECTS);
    assert!(!ready(&w));assert!(!advance(&mut w));assert_eq!(count(&COLLECTS),before);
    KEPT_READY.with(|v|v.set(true));assert!(ready(&w));
    assert!(!advance(&mut w));assert_eq!(count(&WAKE_ACCEPTED),1);
    assert_eq!(count(&ATTEMPTS),1);assert_eq!(count(&MATERIALIZED),1);
}
#[test]fn stopped_query_collects_terminal_then_retires_exact_existing_owners(){
    let mut w=kept_work();let graph=w.graph.as_ref().unwrap().0;
    CANCELLED.with(|v|v.set(true));
    assert!(!advance(&mut w));assert_retained(&w);assert_eq!(w.graph.as_ref().unwrap().0,graph);
    KEPT_READY.with(|v|v.set(true));
    assert!(ready(&w));assert!(advance(&mut w));assert_canceled_cleanup(&w);
    assert_eq!(count(&TARGET_RETIRES),1);assert_eq!(count(&GRAPH_RETIRES),1);
    assert_eq!(count(&GRAPH_ABORTS),0);assert_eq!(count(&IRP_CANCELS),0);
}
#[test]fn stopped_query_collects_outstanding_then_waits_for_real_pending_terminal(){
    let mut w=kept_work();let graph=w.graph.as_ref().unwrap().0;
    CANCELLED.with(|v|v.set(true));KEPT_READY.with(|v|v.set(true));
    KEPT_RESULT.with(|v|v.set(DispatchMode::Outstanding));
    assert!(!advance(&mut w));assert_retained(&w);
    assert_eq!(w.graph.as_ref().unwrap().0,graph);assert!(w.kept_pump.is_none());
    assert_eq!(w.canonical_irp,Some(IrpId(91)));assert!(w.retained.is_some());
    assert_eq!(count(&IRP_CANCELS),1);assert_eq!(count(&TARGET_RETIRES),0);
    assert!(!advance(&mut w));assert_eq!(count(&IRP_CANCELS),1);assert_eq!(count(&IRP_ACKS),0);
    TARGET_TERMINAL_READY.with(|v|v.set(true));assert!(ready(&w));
    assert!(advance(&mut w));assert_canceled_cleanup(&w);assert_eq!(count(&IRP_ACKS),1);
    assert_eq!(count(&TARGET_RETIRES),1);assert_eq!(count(&GRAPH_RETIRES),1);
}
#[test]fn stopped_query_mismatched_kept_selector_never_aborts_or_releases(){
    let mut w=kept_work();let graph=w.graph.as_ref().unwrap().0;let before=count(&COLLECTS);
    w.kept_pump=Some(18);CANCELLED.with(|v|v.set(true));KEPT_READY.with(|v|v.set(true));
    assert!(!ready(&w));assert!(!advance(&mut w));assert_retained(&w);
    assert_eq!(w.kept_pump,Some(18));assert_eq!(w.graph.as_ref().unwrap().0,graph);
    assert_eq!(count(&COLLECTS),before);assert_eq!(count(&GRAPH_ABORTS),0);
}
#[test]fn stopped_query_certified_no_entry_aborts_one_unentered_graph(){
    let mut w=kept_work();CANCELLED.with(|v|v.set(true));KEPT_READY.with(|v|v.set(true));
    KEPT_RESULT.with(|v|v.set(DispatchMode::Error));
    let done=advance(&mut w);if !done {assert!(advance(&mut w));}
    assert_canceled_cleanup(&w);assert_eq!(count(&GRAPH_ABORTS),1);
    assert_eq!(count(&GRAPH_RETIRES),0);assert_eq!(count(&TARGET_RETIRES),0);
}
#[test]fn stopped_query_retains_graph_across_exact_terminal_cleanup_refusal(){
    let mut w=kept_work();let graph=w.graph.as_ref().unwrap().0;
    CANCELLED.with(|v|v.set(true));KEPT_READY.with(|v|v.set(true));
    RETIRE_REFUSE.with(|v|v.set(true));assert!(!advance(&mut w));assert_retained(&w);
    assert!(w.kept_pump.is_none());assert_eq!(w.graph.as_ref().unwrap().0,graph);
    assert_eq!(w.completion,Some(71));assert_eq!(count(&TARGET_RETIRES),1);
    assert_eq!(count(&GRAPH_RETIRES),1);assert_eq!(count(&CANCEL_ACK),0);
    RETIRE_REFUSE.with(|v|v.set(false));assert!(advance(&mut w));assert_canceled_cleanup(&w);
    assert_eq!(count(&TARGET_RETIRES),1);assert_eq!(count(&GRAPH_RETIRES),2);
}
"#;
