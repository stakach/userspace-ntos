//! #895: current queue owner and newer retained Hook File have distinct
//! wait tokens; an acknowledged callback cannot restore over a waiting child.
use std::process::Command;
const DRIVER:&str=include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const HOOK:&str=include_str!("../../../components/ntos-executive/src/hosted_input_hook_live.rs");
const CONTROL:&str=include_str!("../../../components/ntos-executive/src/hosted_kernel_file_control.rs");
fn item<'a>(source:&'a str,signature:&str)->&'a str{
    let start=source.find(signature).expect(signature);
    let end=start+source[start..].find("\n}").expect(signature)+2;
    &source[start..end]
}
#[test]
fn actual_queued_successor_selection_preserves_child_priority_and_receipt(){
    let mut fixture=SUPPORT.to_owned();
    for signature in ["fn source_after_floor(",
        "pub(super) fn returned_hook_pump_ready_after(",
        "pub(super) fn hook_source_unsettled_after("] {
        fixture.push_str(&item(HOOK,signature).replace("pub(super) ",""));
        fixture.push('\n');
    }
    fixture.push_str("\nmod hosted_kernel_file_control {use super::*;\n");
    fixture.push_str(item(CONTROL,"pub(super) unsafe fn wait_receive_ready_for_owner("));
    fixture.push_str("\npub(super) unsafe fn retains_wait_for_owner(wait:Wait)->bool { exact(wait) }\n");
    fixture.push_str("pub(super) fn has_wait_owner(wait:Wait)->bool { LOCAL.with(|rows|rows.borrow().iter().any(|r|r.wait==wait)) }\n}\n");
    if DRIVER.contains("unsafe fn select_queued_zw_wait_receive("){
        for signature in ["struct QueuedZwWaitReceiveSelection {",
            "unsafe fn select_queued_zw_wait_receive(",
            "pub(crate) unsafe fn queued_zw_wait_receive_scope("]{
            fixture.push_str(item(DRIVER,signature));
            fixture.push('\n');
        }
        fixture.push_str("unsafe fn scope(s:QueuedCallbackSelector)->Result<Option<ReceiveScope>,()> { queued_zw_wait_receive_scope(s) }\n");
    }else{
        fixture.push_str(item(DRIVER,"pub(crate) unsafe fn queued_zw_wait_receive_token("));
        fixture.push_str("\nunsafe fn scope(s:QueuedCallbackSelector)->Result<Option<ReceiveScope>,()> { Ok(queued_zw_wait_receive_token(s).map(ReceiveScope::QueuedZwWait)) }\n");
    }
    fixture.push_str(item(DRIVER,"pub(crate) unsafe fn retained_zw_wait_receive_ready("));
    fixture.push('\n');
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-queued-zw-successor-{}",std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    let _cleanup=Cleanup(dir.clone());
    let src=dir.join("fixture.rs");let bin=dir.join("test");
    std::fs::write(&src,fixture).unwrap();
    let compiled=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(src).arg("-o").arg(&bin).output().unwrap();
    assert!(compiled.status.success(),"fixture compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let result=Command::new(bin).arg("--test-threads=1").output().unwrap();
    let stdout=String::from_utf8_lossy(&result.stdout);
    assert!(result.status.success(),"{stdout}\n{}",String::from_utf8_lossy(&result.stderr));
    assert!(stdout.contains("test result: ok. 13 passed"),"{stdout}");
}
const SUPPORT:&str=r#"
use std::cell::{Cell,RefCell};
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub(crate) struct Wait{route:u64,dispatch:u64,reply:u64,token:u64}
mod win32k_glue{pub(crate) type ServiceWaitYield=super::Wait;}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ReceiveScope{Isolated,OrdinaryExecutor,FileEntryZwWait(u64),QueuedZwWait(u64),
    QueuedFileEntryZwWait{claim:u64,file:u64,queued:Option<u64>}}
mod executive_ingress{pub(crate) use super::ReceiveScope;}
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub(crate) struct QueuedCallbackSelector(u64);
impl QueuedCallbackSelector{fn sequence(self)->u64{self.0}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum QueuedCallbackRootAction{NeedsChild(QueuedCallbackSelector),ResumeRecordedStep(QueuedCallbackSelector),
    ServiceOwnedWait(QueuedCallbackSelector),RetryRestore(QueuedCallbackSelector)}
#[derive(Clone,Copy)] struct FileSelector(Wait);
impl FileSelector {fn wait(self)->Wait{self.0}}
enum GenericFileEntryReceiveScope {Absent,Exact(FileSelector),Fenced}
unsafe fn generic_file_entry_receive_scope()->GenericFileEntryReceiveScope{
    FILE_WAIT.with(Cell::get).filter(|w|exact(*w))
        .map_or(GenericFileEntryReceiveScope::Absent,|w|GenericFileEntryReceiveScope::Exact(FileSelector(w)))
}
#[derive(Clone,Copy)] struct Local{wait:Wait,reply_entered:bool}
#[derive(Clone,Copy)] struct Physical{wait:Wait,ack:bool,late:bool,next:bool}
const OWN:Wait=Wait{route:1,dispatch:11,reply:21,token:31};
const FILE:Wait=Wait{route:2,dispatch:12,reply:22,token:32};
thread_local!{
    static SELECTED:Cell<u64>=Cell::new(9);
    static OWN_WAIT:Cell<Option<Wait>>=Cell::new(Some(OWN));
    static FILE_WAIT:Cell<Option<Wait>>=Cell::new(None);
    static NEWER:Cell<bool>=Cell::new(false);
    static CLASS_SOURCES:RefCell<Vec<HookSource>>=RefCell::new(vec![]);
    static PORT_SOURCES:RefCell<Vec<HookSource>>=RefCell::new(vec![]);
    static LOCAL:RefCell<Vec<Local>>=RefCell::new(vec![]);
    static PHYSICAL:RefCell<Vec<Physical>>=RefCell::new(vec![]);
    static RUNNING:Cell<bool>=Cell::new(false);
}
static mut WAITS:[Option<Local>;2]=[None,None];
fn exact(wait:Wait)->bool{LOCAL.with(|r|r.borrow().iter().any(|r|r.wait==wait)) &&
    PHYSICAL.with(|r|r.borrow().iter().any(|r|r.wait==wait))}
unsafe fn wait_index_for_exact_key(wait:Wait)->Option<usize>{
    (&*core::ptr::addr_of!(WAITS)).iter().position(|row|row.is_some_and(|r|r.wait==wait))
}
fn queued_callback_root_action()->Option<QueuedCallbackRootAction>{
    let selector=QueuedCallbackSelector(SELECTED.with(Cell::get));
    Some(if let Some(wait)=OWN_WAIT.with(Cell::get){
        if PHYSICAL.with(|rows|rows.borrow().iter().any(|p|p.wait==wait&&p.ack&&p.next)){
            QueuedCallbackRootAction::RetryRestore(selector)
        }else{QueuedCallbackRootAction::ServiceOwnedWait(selector)}
    }else{QueuedCallbackRootAction::NeedsChild(selector)})
}
fn queued_callback_file_floor(selector:QueuedCallbackSelector)->Option<u64>{
    (selector.0==SELECTED.with(Cell::get)).then_some(100)
}
fn generic_file_pump_unsettled_after(floor:u64)->bool{assert_eq!(floor,100);NEWER.with(Cell::get)}
#[derive(Clone,Copy)]
struct HookSource {
    file_owner_row_id:Option<u64>,quarantine:Option<()>,pump_return_consumed:bool,
    published:bool,pending:Option<u64>,pump_key:Option<u64>,owner_id:u64,
    port_device:HookDevice,source:HookDevice,
}
#[derive(Clone,Copy)] struct HookDevice(u64);
impl HookDevice {
    fn device_id(self)->u64 { self.0 }
    fn class_target_registration(self)->Self { self }
}
fn class_sources()->Vec<HookSource> { CLASS_SOURCES.with(|r|r.borrow().clone()) }
fn port_sources()->Vec<HookSource> { PORT_SOURCES.with(|r|r.borrow().clone()) }
// Controlled exact returned terminal observation, after source/row selection.
fn returned_hook_pump_ready_for(pending:Option<u64>,key:Option<u64>,owner:u64,device:u64)->bool{
    (pending,key,owner,device)==(Some(7),Some(8),9,10)
}
fn hook(id:u64,returned:bool,consumed:bool,published:bool,quarantined:bool)->HookSource{
    HookSource{file_owner_row_id:Some(id),quarantine:quarantined.then_some(()),
        pump_return_consumed:consumed,published,pending:returned.then_some(7),
        pump_key:returned.then_some(8),owner_id:9,port_device:HookDevice(10),source:HookDevice(10)}
}
mod hosted_work_queue_owner{use super::*;
    pub unsafe fn queued_callback_retained_service_wait(selector:QueuedCallbackSelector)->Option<Wait>{
        if selector.0!=SELECTED.with(Cell::get){return None;}
        OWN_WAIT.with(Cell::get)
    }
}
mod hosted_file_owners{use super::*;
    pub fn entry_file_wait_candidate_after(floor:u64)->Option<Wait>{
        assert_eq!(floor,100);FILE_WAIT.with(Cell::get)
    }
    pub unsafe fn retained_entry_file_wait_after(floor:u64)->Option<FileSelector>{
        assert_eq!(floor,100);FILE_WAIT.with(Cell::get).filter(|w|exact(*w)).map(FileSelector)
    }
}
mod nt_component_suspension{
    #[derive(PartialEq,Eq)] pub enum NestedRetainedReplyPhase{Parked,ReplyEntered,Acknowledged}
}
mod runtime{use super::*;use nt_component_suspension::NestedRetainedReplyPhase as Phase;
    pub fn running_lane()->Option<u64>{RUNNING.with(Cell::get).then_some(1)}
    fn find(route:u64,dispatch:u64,reply:u64,token:u64)->Option<Physical>{
        PHYSICAL.with(|rows|rows.borrow().iter().copied().find(|r|
            (r.wait.route,r.wait.dispatch,r.wait.reply,r.wait.token)==(route,dispatch,reply,token)))
    }
    pub fn retained_service_wait_current_exact(r:u64,d:u64,p:u64,t:u64)->Result<bool,()>{
        Ok(find(r,d,p,t).is_some())
    }
    pub fn service_wait_resume_ready_exact(r:u64,d:u64,p:u64,t:u64)->Result<bool,()>{
        Ok(find(r,d,p,t).ok_or(())?.ack && find(r,d,p,t).ok_or(())?.next)
    }
    pub fn acknowledged_service_wait_identity(r:u64,d:u64)->Result<Option<(u64,u64)>,()>{
        Ok(PHYSICAL.with(|rows|rows.borrow().iter().find(|p|p.wait.route==r&&p.wait.dispatch==d&&p.ack)
            .map(|p|(p.wait.reply,p.wait.token))))
    }
    pub fn retained_service_reply_owned_phase(r:u64,d:u64,p:u64,t:u64)->Result<Phase,()>{
        let v=find(r,d,p,t).ok_or(())?;
        Ok(if v.ack||v.late{Phase::Acknowledged}else{Phase::ReplyEntered})
    }
}
fn setup(own:Option<Physical>,file:Option<Physical>,newer:bool){
    CLASS_SOURCES.with(|r|r.borrow_mut().clear());PORT_SOURCES.with(|r|r.borrow_mut().clear());
    SELECTED.with(|v|v.set(9));OWN_WAIT.with(|v|v.set(own.map(|p|p.wait)));
    FILE_WAIT.with(|v|v.set(file.map(|p|p.wait)));NEWER.with(|v|v.set(newer));
    let physical:Vec<_>=[own,file].into_iter().flatten().collect();
    let local:Vec<_>=physical.iter().map(|p|Local{wait:p.wait,reply_entered:true}).collect();
    unsafe{WAITS=[local.first().copied(),local.get(1).copied()];}
    LOCAL.with(|r|*r.borrow_mut()=local);PHYSICAL.with(|r|*r.borrow_mut()=physical);
}
fn p(wait:Wait,ack:bool,late:bool,next:bool)->Physical{Physical{wait,ack,late,next}}
"#;
const CASES:&str=r#"
static LOCK:std::sync::Mutex<()>=std::sync::Mutex::new(());
fn scoped_child(queued:Option<u64>)->ReceiveScope{
    ReceiveScope::QueuedFileEntryZwWait{claim:9,file:FILE.token,queued}
}
#[test]fn child_only_scope_selected_and_ready(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(None,Some(p(FILE,true,false,true)),true);
    assert_eq!(unsafe{scope(QueuedCallbackSelector(9))},Ok(Some(scoped_child(None))));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(scoped_child(None))},Ok(true));
}
#[test]fn dual_scope_child_ready_even_while_callback_waits(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,false,false,false)),Some(p(FILE,true,false,true)),true);
    assert_eq!(unsafe{scope(QueuedCallbackSelector(9))},Ok(Some(scoped_child(Some(OWN.token)))));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(scoped_child(Some(OWN.token)))},Ok(true));
}
#[test]fn queue_own_acknowledged_successor_cannot_restore_over_newer_file(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,true,false,true)),None,true);
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(OWN.token))},Ok(false));
}
#[test]fn queue_late_ack_can_reconcile_before_child(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,false,true,false)),None,true);
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(OWN.token))},Ok(true));
}
#[test]fn returned_hook_terminal_blocks_acknowledged_callback_restore(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,true,false,true)),None,false);
    CLASS_SOURCES.with(|rows|rows.borrow_mut().push(hook(101,true,false,false,false)));
    assert!(returned_hook_pump_ready_after(100));
    assert!(!hook_source_unsettled_after(100));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(OWN.token))},Ok(false));
}
#[test]fn consumed_unpublished_source_blocks_after_file_row_retired(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,true,false,true)),None,false);
    PORT_SOURCES.with(|rows|rows.borrow_mut().push(hook(101,false,true,false,false)));
    assert!(returned_hook_pump_ready_after(100));
    assert!(hook_source_unsettled_after(100));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(OWN.token))},Ok(false));
}
#[test]fn older_quarantined_and_published_sources_do_not_block_callback(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,true,false,true)),None,false);
    CLASS_SOURCES.with(|rows|rows.borrow_mut().extend([
        hook(100,true,false,false,false),hook(101,true,false,false,true),hook(102,false,true,true,false)]));
    assert!(!returned_hook_pump_ready_after(100));
    assert!(!hook_source_unsettled_after(100));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(OWN.token))},Ok(true));
}
#[test]fn returned_hook_source_does_not_block_callback_late_ack_reconciliation(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,false,true,false)),Some(p(FILE,true,false,true)),true);
    PORT_SOURCES.with(|rows|rows.borrow_mut().push(hook(101,false,true,false,false)));
    assert!(returned_hook_pump_ready_after(100));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(scoped_child(Some(OWN.token)))},Ok(true));
}
#[test]fn queued_file_successor_and_late_ack_wait_for_returned_source(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    for file in [p(FILE,true,false,true),p(FILE,false,true,false)]{
        setup(None,Some(file),true);
        PORT_SOURCES.with(|rows|rows.borrow_mut().push(hook(101,false,true,false,false)));
        assert!(returned_hook_pump_ready_after(100));
        assert_eq!(unsafe{retained_zw_wait_receive_ready(scoped_child(None))},Ok(false));
        PORT_SOURCES.with(|rows|rows.borrow_mut().clear());
        assert_eq!(unsafe{retained_zw_wait_receive_ready(scoped_child(None))},Ok(true));
    }
}
#[test]fn nonqueued_file_successor_and_late_ack_wait_for_returned_source(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    for file in [p(FILE,true,false,true),p(FILE,false,true,false)]{
        setup(None,Some(file),true);
        CLASS_SOURCES.with(|rows|rows.borrow_mut().push(hook(3,true,false,false,false)));
        assert!(returned_hook_pump_ready_after(0));
        let scope=ReceiveScope::FileEntryZwWait(FILE.token);
        assert_eq!(unsafe{retained_zw_wait_receive_ready(scope)},Ok(false));
        CLASS_SOURCES.with(|rows|rows.borrow_mut().clear());
        assert_eq!(unsafe{retained_zw_wait_receive_ready(scope)},Ok(true));
    }
}
#[test]fn ordinary_owned_successor_still_ready(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,true,false,true)),None,false);
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(OWN.token))},Ok(true));
}
#[test]fn foreign_token_or_changed_claim_refused(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(None,Some(p(FILE,true,false,true)),true);
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(99))},Err(()));
    SELECTED.with(|v|v.set(10));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(scoped_child(None))},Err(()));
}
#[test]fn no_successor_no_selection(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(OWN,false,false,false)),None,false);
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::QueuedZwWait(OWN.token))},Ok(false));
}
"#;
