//! #895: the File-owned notification is consumed before ordinary root rearm,
//! but an actual independent hosted Call must keep its delivered Reply while
//! the selected File owner makes its existing settlement pass.
use std::process::Command;
const MAINTENANCE:&str=include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const IPC:&str=include_str!("../../../components/ntos-executive/src/ipc_message.rs");
const MESSAGE:&str=include_str!("../../nt-component-suspension/src/message.rs");
fn item<'a>(source:&'a str,signature:&str)->&'a str{
    let start=source.find(signature).expect(signature);
    let end=start+source[start..].find("\n}").expect(signature)+2;
    &source[start..end]
}
#[test]
fn selected_file_pass_preserves_the_current_event_owner(){
    let mut fixture=String::from(SUPPORT);
    fixture.push_str("\nextern crate alloc;\nmod nt_component_suspension {\n");
    fixture.push_str(&MESSAGE[..MESSAGE.find("/// A receive observation").unwrap()]);
    fixture.push_str("\n}\n");
    fixture.push_str("\nmod ipc_message { use super::*;\n");
    fixture.push_str(item(IPC,"pub(crate) unsafe fn preserving_received"));
    fixture.push_str("\n}\n");
    if MAINTENANCE.contains("unsafe fn settle_file_entry_receive_owner("){
        fixture.push_str(item(MAINTENANCE,"unsafe fn settle_file_entry_receive_owner("));
        fixture.push('\n');
    }else{
        // The existing generic settlement has no dedicated File-held arrival
        // receipt or raw Call witness at this early boundary.
        fixture.push_str(r#"
unsafe fn settle_file_entry_receive_owner(_:u64,_:bool)->Result<ConnectPumpSettlement,&'static [u8]> {
    Ok(ipc_message::preserving_received(||settle_suspended_file_pumps()))
}
"#);
    }
    fixture.push_str(CASES);
    let d=std::env::temp_dir().join(format!("ntos-file-entry-event-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&d).unwrap();
    let source=d.join("fixture.rs");let binary=d.join("fixture-tests");
    std::fs::write(&source,fixture).unwrap();
    let built=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(source).arg("-o").arg(&binary).output().unwrap();
    let run=built.status.success().then(||Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(d);
    assert!(built.status.success(),"File receipt event fixture compile:\n{}",String::from_utf8_lossy(&built.stderr));
    let run=run.unwrap();
    assert!(run.status.success(),"File receipt event fixture:\n{}\n{}",String::from_utf8_lossy(&run.stdout),String::from_utf8_lossy(&run.stderr));
}
const SUPPORT:&str=r#"
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum ConnectPumpSettlement { Retained, Settled }
static EVENTS:std::sync::Mutex<Vec<&'static str>>=std::sync::Mutex::new(Vec::new());
static mut BUFFER:[u64;128]=[0;128];
static PRESENT:AtomicBool=AtomicBool::new(true);
static CHANGE:AtomicBool=AtomicBool::new(false);
static SETTLES:AtomicBool=AtomicBool::new(false);
static DELIVERY:AtomicU64=AtomicU64::new(0);
static REPLY_MAIN:AtomicU64=AtomicU64::new(81955);
struct Local{reply_main_slot:AtomicU64,ipc_buffer:AtomicU64}
static LOCAL:Local=Local{reply_main_slot:AtomicU64::new(81955),ipc_buffer:AtomicU64::new(0)};
pub(crate) fn local()->&'static Local{&LOCAL}
mod executor { pub(super) use super::local; }
fn mr()->u64{unsafe{core::ptr::read_volatile(core::ptr::addr_of!(BUFFER).cast::<u64>())}}
fn set_mr(v:u64){unsafe{core::ptr::write_volatile(core::ptr::addr_of_mut!(BUFFER).cast::<u64>(),v)}}
mod spawn_hosts{pub mod shared_ingress{pub mod owner{pub mod runtime{
    use crate::*;
    #[derive(Clone,Copy)]pub enum CurrentUnexecutedHostedDelivery{Exact,None,ChangedReply,Refused}
    #[derive(Clone,Copy)]pub struct DeliveredCallWitness(u64);
    pub fn current_unexecuted_hosted_delivery(reply:u64,badge:u64)->CurrentUnexecutedHostedDelivery{
        EVENTS.lock().unwrap().push("delivery");assert_eq!(reply,81955);assert_eq!(badge,42);
        match DELIVERY.load(Ordering::Relaxed){
            0=>CurrentUnexecutedHostedDelivery::None,
            1=>CurrentUnexecutedHostedDelivery::Exact,
            2=>CurrentUnexecutedHostedDelivery::ChangedReply,
            _=>CurrentUnexecutedHostedDelivery::Refused,
        }
    }
    pub fn witness_delivered_badge(badge:u64)->Option<DeliveredCallWitness>{
        assert_eq!(badge,42);EVENTS.lock().unwrap().push("witness");
        PRESENT.load(Ordering::Relaxed).then_some(DeliveredCallWitness(REPLY_MAIN.load(Ordering::Relaxed)))
    }
    pub fn delivered_call_left_untouched(w:&DeliveredCallWitness)->bool{
        EVENTS.lock().unwrap().push("unchanged");w.0==REPLY_MAIN.load(Ordering::Relaxed)
    }
}}}}
unsafe fn settle_suspended_file_pumps()->ConnectPumpSettlement{
    EVENTS.lock().unwrap().push("selected-file");
    set_mr(99);
    if CHANGE.load(Ordering::Relaxed){REPLY_MAIN.store(82999,Ordering::Relaxed);}
    if SETTLES.load(Ordering::Relaxed){ConnectPumpSettlement::Settled}else{ConnectPumpSettlement::Retained}
}
fn init(delivery:u64){
    EVENTS.lock().unwrap().clear();DELIVERY.store(delivery,Ordering::Relaxed);LOCAL.ipc_buffer.store(core::ptr::addr_of_mut!(BUFFER).cast::<u64>() as u64,Ordering::Relaxed);
    set_mr(7);
    PRESENT.store(true,Ordering::Relaxed);CHANGE.store(false,Ordering::Relaxed);
    SETTLES.store(false,Ordering::Relaxed);REPLY_MAIN.store(81955,Ordering::Relaxed);
}
fn events()->Vec<&'static str>{EVENTS.lock().unwrap().clone()}
"#;
const CASES:&str=r#"
#[test]
fn consumed_notification_runs_selected_file_pass_without_raw_call_query(){unsafe{
    init(3);
    assert_eq!(settle_file_entry_receive_owner(42,true),Ok(ConnectPumpSettlement::Retained));
    assert_eq!(events(),vec!["selected-file"]);
    assert_eq!(mr(),7);
}}
#[test]
fn exact_independent_call_is_preserved_across_file_settlement(){unsafe{
    init(1);SETTLES.store(true,Ordering::Relaxed);
    assert_eq!(settle_file_entry_receive_owner(42,false),Ok(ConnectPumpSettlement::Settled));
    assert_eq!(events(),vec!["delivery","witness","selected-file","unchanged"]);
    assert_eq!(mr(),7);
}}
#[test]
fn changed_reply_or_unproved_delivered_call_stops_before_file_effect(){unsafe{
    for delivery in [2,3]{
        init(delivery);
        assert!(settle_file_entry_receive_owner(42,false).is_err());
        assert_eq!(events(),vec!["delivery"]);
    }
    init(1);PRESENT.store(false,Ordering::Relaxed);
    assert!(settle_file_entry_receive_owner(42,false).is_err());
    assert_eq!(events(),vec!["delivery","witness"]);
}}
#[test]
fn uncertain_current_call_after_selected_file_effect_cannot_fall_through(){unsafe{
    init(1);CHANGE.store(true,Ordering::Relaxed);
    assert!(settle_file_entry_receive_owner(42,false).is_err());
    assert_eq!(events(),vec!["delivery","witness","selected-file","unchanged"]);
    assert_eq!(mr(),7);
}}
#[test]
fn no_delivered_hosted_call_needs_no_raw_call_witness(){unsafe{
    init(0);
    assert_eq!(settle_file_entry_receive_owner(42,false),Ok(ConnectPumpSettlement::Retained));
    assert_eq!(events(),vec!["delivery","selected-file"]);
    assert_eq!(mr(),7);
}}
"#;
