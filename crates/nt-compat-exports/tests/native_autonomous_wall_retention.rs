//! Common native pump finalizer must contain a retained autonomous retirement.
use std::process::Command;
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

#[test]
fn actual_wall_finalizer_retains_refused_autonomous_stop() {
    let start=PUMP.find("unsafe fn pump_suspend_walled_component(").unwrap();
    let end=start+PUMP[start..].find("\n}\n").unwrap()+2;
    let fixture=format!("{SUPPORT}\n{}\n{CASES}",&PUMP[start..end]);
    let directory=std::env::temp_dir().join(format!("ntos-autonomous-wall-{}",std::process::id()));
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
    assert!(compiled.status.success(),"wall fixture compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let result=result.unwrap();
    assert!(result.status.success(),"wall fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

const SUPPORT:&str=r#"
use shared_ingress::owner::runtime::{PhysicalSource,PhysicalSourceKind,Route};
const EXACT_ROUTE:Route=Route(71);
const EXACT_REPLY:u64=72;
#[derive(Clone,Copy)]
struct PumpChannel{route:Route}
#[derive(Clone,Copy,Default)]
struct PumpLoopOutcome{
    completed:bool,callback_suspended:bool,provider_wait_suspended:bool,
    provider_wait_capture_refusal:Option<()>,lpc_wait_suspended:bool,
    scheduler_yielded:bool,service_wait_yield:Option<()>,maintenance_yield:Option<()>,
    nested_restore_yield:Option<()>,nested_child_work:Option<()>,
    nested_restore_quarantined:Option<()>,gui_copyout_reply:Option<()>,
    gui_copyout_pending:Option<()>,
}
impl PumpLoopOutcome{fn receive_yield(&self)->Option<()>{None}}
// These are the physical termination and Stop sinks. Refusal retains the exact
// original source and Reply; neither sink claims an acknowledgement on failure.
static mut AUTONOMOUS:bool=true;
static mut RETIRE_SUCCESS:bool=false;
static mut TERMINATIONS:Vec<Route>=Vec::new();
static mut QUARANTINES:Vec<Route>=Vec::new();
static mut OWNED:Option<(Route,u64)>=Some((EXACT_ROUTE,EXACT_REPLY));
mod shared_ingress{pub mod owner{pub mod runtime{
    use super::super::super::*;
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub struct Route(pub u64);
    pub enum PhysicalSourceKind{SystemThread{handle:u64},Primary}
    pub struct PhysicalSource{pub kind:PhysicalSourceKind}
    pub fn channel_route(channel:&PumpChannel)->Result<Option<Route>,u32>{Ok(Some(channel.route))}
    pub unsafe fn quarantine(route:Route)->Result<(),u32>{
        QUARANTINES.push(route);Err(1)
    }
}}}
mod driver_launch{use super::*;
    pub unsafe fn terminate_failed_autonomous_service(route:Route)->bool{
        TERMINATIONS.push(route);
        assert_eq!(OWNED,Some((route,EXACT_REPLY)));
        if RETIRE_SUCCESS{OWNED=None;true}else{false}
    }
}
unsafe fn trace_pump_wall(_: &PumpChannel,_:PumpLoopOutcome,route:Route)->Result<PhysicalSource,u32>{
    assert_eq!(route,EXACT_ROUTE);
    Ok(PhysicalSource{kind:if AUTONOMOUS{PhysicalSourceKind::SystemThread{handle:99}}else{PhysicalSourceKind::Primary}})
}
fn print_str(_: &[u8]){}
unsafe fn reset(autonomous:bool,success:bool){
    AUTONOMOUS=autonomous;RETIRE_SUCCESS=success;
    TERMINATIONS=Vec::new();QUARANTINES=Vec::new();OWNED=Some((EXACT_ROUTE,EXACT_REPLY));
}
fn wall()->PumpLoopOutcome{PumpLoopOutcome::default()}
"#;

const CASES:&str=r#"
#[test]
fn refused_autonomous_retirement_returns_with_exact_owner_retained(){unsafe{
    reset(true,false);
    let result=std::panic::catch_unwind(||pump_suspend_walled_component(&PumpChannel{route:EXACT_ROUTE},wall()));
    assert!(result.is_ok(),"a retained native stop is not permission to panic the root");
    assert_eq!(&*core::ptr::addr_of!(TERMINATIONS),&[EXACT_ROUTE]);
    assert!((&*core::ptr::addr_of!(QUARANTINES)).is_empty());
    assert_eq!(OWNED,Some((EXACT_ROUTE,EXACT_REPLY)));
}}
#[test]
fn acknowledged_autonomous_retirement_has_one_exact_terminal_effect(){unsafe{
    reset(true,true);
    pump_suspend_walled_component(&PumpChannel{route:EXACT_ROUTE},wall());
    assert_eq!(&*core::ptr::addr_of!(TERMINATIONS),&[EXACT_ROUTE]);
    assert!((&*core::ptr::addr_of!(QUARANTINES)).is_empty());
    assert_eq!(OWNED,None);
}}
#[test]
fn other_provider_wall_keeps_existing_shared_stop_owner(){unsafe{
    reset(false,false);
    pump_suspend_walled_component(&PumpChannel{route:EXACT_ROUTE},wall());
    assert!((&*core::ptr::addr_of!(TERMINATIONS)).is_empty());
    assert_eq!(&*core::ptr::addr_of!(QUARANTINES),&[EXACT_ROUTE]);
    assert_eq!(OWNED,Some((EXACT_ROUTE,EXACT_REPLY)));
}}
#[test]
fn completed_or_retained_wait_outcomes_do_not_invoke_termination(){unsafe{
    for outcome in [
        PumpLoopOutcome{completed:true,..wall()},
        PumpLoopOutcome{provider_wait_suspended:true,..wall()},
        PumpLoopOutcome{nested_restore_yield:Some(()),..wall()},
        PumpLoopOutcome{nested_restore_quarantined:Some(()),..wall()},
        PumpLoopOutcome{nested_child_work:Some(()),..wall()},
    ]{
        reset(true,false);
        pump_suspend_walled_component(&PumpChannel{route:EXACT_ROUTE},outcome);
        assert!((&*core::ptr::addr_of!(TERMINATIONS)).is_empty());
        assert!((&*core::ptr::addr_of!(QUARANTINES)).is_empty());
    }
}}
"#;
