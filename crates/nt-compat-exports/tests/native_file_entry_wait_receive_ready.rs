//! #895: a retained Hook File entry's own Zw wait makes the root's receive ready only after its
//! Reply is acknowledged and every returned Hook terminal was published.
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
fn a_file_entry_wait_is_ready_only_after_its_reply_and_returned_hooks(){
    let mut fixture=SUPPORT.to_owned();
    for signature in ["pub(super) fn returned_hook_pump_ready(",
        "pub(super) fn hook_source_unsettled("] {
        fixture.push_str(&item(HOOK,signature).replace("pub(super) ",""));
        fixture.push('\n');
    }
    fixture.push_str("\nmod hosted_kernel_file_control {use super::*;\n");
    fixture.push_str(item(CONTROL,"pub(super) unsafe fn wait_receive_ready_for_owner("));
    fixture.push_str("\npub(super) unsafe fn retains_wait_for_owner(wait:Wait)->bool { exact(wait) }\n");
    fixture.push_str("pub(super) fn has_wait_owner(wait:Wait)->bool { LOCAL.with(|rows|rows.borrow().iter().any(|r|r.wait==wait)) }\n}\n");
    fixture.push_str(item(DRIVER,"pub(crate) unsafe fn retained_zw_wait_receive_ready("));
    fixture.push('\n');
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-file-entry-wait-ready-{}",std::process::id()));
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
    assert!(stdout.contains("test result: ok. 5 passed"),"{stdout}");
}
const SUPPORT:&str=r#"
use std::cell::{Cell,RefCell};
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub(crate) struct Wait{route:u64,dispatch:u64,reply:u64,token:u64}
mod win32k_glue{pub(crate) type ServiceWaitYield=super::Wait;}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ReceiveScope{Isolated,OrdinaryExecutor,FileEntryZwWait(u64)}
mod executive_ingress{pub(crate) use super::ReceiveScope;}
#[derive(Clone,Copy)] struct FileSelector(Wait);
impl FileSelector {fn wait(self)->Wait{self.0}}
enum GenericFileEntryReceiveScope {Absent,Exact(FileSelector),Fenced}
unsafe fn generic_file_entry_receive_scope()->GenericFileEntryReceiveScope{
    FILE_WAIT.with(Cell::get).filter(|w|exact(*w))
        .map_or(GenericFileEntryReceiveScope::Absent,|w|GenericFileEntryReceiveScope::Exact(FileSelector(w)))
}
#[derive(Clone,Copy)] struct Local{wait:Wait,reply_entered:bool}
#[derive(Clone,Copy)] struct Physical{wait:Wait,ack:bool,late:bool,next:bool}
const FILE:Wait=Wait{route:2,dispatch:12,reply:22,token:32};
thread_local!{
    static FILE_WAIT:Cell<Option<Wait>>=Cell::new(None);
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
#[derive(Clone,Copy)]
struct HookSource {
    quarantine:Option<()>,pump_return_consumed:bool,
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
fn hook(returned:bool,consumed:bool,published:bool,quarantined:bool)->HookSource{
    HookSource{quarantine:quarantined.then_some(()),
        pump_return_consumed:consumed,published,pending:returned.then_some(7),
        pump_key:returned.then_some(8),owner_id:9,port_device:HookDevice(10),source:HookDevice(10)}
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
fn setup(file:Option<Physical>){
    CLASS_SOURCES.with(|r|r.borrow_mut().clear());PORT_SOURCES.with(|r|r.borrow_mut().clear());
    RUNNING.with(|v|v.set(false));FILE_WAIT.with(|v|v.set(file.map(|p|p.wait)));
    let local=file.map(|p|Local{wait:p.wait,reply_entered:true});
    unsafe{WAITS=[local,None];}
    LOCAL.with(|r|*r.borrow_mut()=local.into_iter().collect());
    PHYSICAL.with(|r|*r.borrow_mut()=file.into_iter().collect());
}
fn p(wait:Wait,ack:bool,late:bool,next:bool)->Physical{Physical{wait,ack,late,next}}
"#;
const CASES:&str=r#"
static LOCK:std::sync::Mutex<()>=std::sync::Mutex::new(());
const SCOPE:ReceiveScope=ReceiveScope::FileEntryZwWait(FILE.token);
#[test]fn only_an_acknowledged_reply_makes_the_receive_ready(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(FILE,false,false,false)));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Ok(false));
    setup(Some(p(FILE,true,false,true)));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Ok(true));
    RUNNING.with(|v|v.set(true));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Ok(false),"a running lane goes first");
}
#[test]fn file_successor_and_late_ack_wait_for_returned_source(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    for file in [p(FILE,true,false,true),p(FILE,false,true,false)]{
        setup(Some(file));
        CLASS_SOURCES.with(|rows|rows.borrow_mut().push(hook(true,false,false,false)));
        assert!(returned_hook_pump_ready());
        assert!(!hook_source_unsettled());
        assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Ok(false));
        CLASS_SOURCES.with(|rows|rows.borrow_mut().clear());
        assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Ok(true));
    }
}
#[test]fn consumed_unpublished_source_blocks_after_file_row_retired(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(FILE,true,false,true)));
    PORT_SOURCES.with(|rows|rows.borrow_mut().push(hook(false,true,false,false)));
    assert!(returned_hook_pump_ready());
    assert!(hook_source_unsettled());
    assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Ok(false));
}
#[test]fn quarantined_and_published_sources_do_not_block_the_wait(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(FILE,true,false,true)));
    CLASS_SOURCES.with(|rows|rows.borrow_mut().extend([
        hook(true,false,false,true),hook(false,true,true,false)]));
    assert!(!returned_hook_pump_ready());
    assert!(!hook_source_unsettled());
    assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Ok(true));
}
#[test]fn a_foreign_token_or_a_lost_wait_is_refused(){
    let _lock=LOCK.lock().unwrap_or_else(|v|v.into_inner());
    setup(Some(p(FILE,true,false,true)));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::FileEntryZwWait(99))},Err(()));
    assert_eq!(unsafe{retained_zw_wait_receive_ready(ReceiveScope::OrdinaryExecutor)},Err(()));
    setup(None);
    assert_eq!(unsafe{retained_zw_wait_receive_ready(SCOPE)},Err(()));
}
"#;
