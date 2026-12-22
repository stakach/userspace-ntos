//! #895: a nonqueued File's exact retained receive receipt has one root
//! event owner. Revalidate it before an ACK, and never reopen ordinary provider
//! work or replay an uncertain physical ACK. The actual wait/parent proof has
//! separate source-executed fixtures; the selector sink here models its result.
use std::process::Command;
const PARKED:&str=include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
const SERVICE:&str=include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const GATE:&str=include_str!("../../nt-time/src/delivery_gate.rs");
const TIMER:&str=include_str!("../../nt-kernel-exec/src/timer.rs");
const BADGE:&str=include_str!("../../nt-component-suspension/src/badge.rs");
const MAIN:&str=include_str!("../../../components/ntos-executive/src/main.rs");
fn item<'a>(source:&'a str,signature:&str)->&'a str{
    let start=source.find(signature).expect(signature);
    let open=start+source[start..].find('{').unwrap();
    let mut depth=0;
    for (offset,byte) in source.as_bytes()[open..].iter().enumerate(){
        match byte {
            b'{' => depth+=1,
            b'}' => { depth-=1;if depth==0{return &source[start..=open+offset];} }
            _=>{}
        }
    }
    panic!("unterminated {signature}");
}
fn constant<'a>(source:&'a str,signature:&str)->&'a str{
    let start=source.find(signature).expect(signature);
    let end=start+source[start..].find(';').unwrap()+1;
    &source[start..end]
}
#[test]
fn actual_file_receipt_validates_once_and_fences_uncertain_ack(){
    let mut fixture=String::from(SUPPORT);
    fixture.push_str("\nmod gate {\n");
    fixture.push_str(&GATE[..GATE.find("#[cfg(test)]").unwrap()]);
    fixture.push_str("\n}\n");
    for name in ["pub const PIT_INPUT_HZ:","const HUNDRED_NS_PER_SECOND:","const PIT_MAX_TICKS:"]{
        fixture.push_str(constant(TIMER,name));fixture.push('\n');
    }
    for name in ["pub struct PitOneShot {","pub fn pit_oneshot_for_deadline(",
        "pub const fn pit_oneshot_covers_deadline(","pub struct PitOneShotAuthority {",
        "impl PitOneShotAuthority {","fn div_ceil_u128("]{
        fixture.push_str(item(TIMER,name));fixture.push('\n');
    }
    fixture.push_str(constant(BADGE,"pub const TIMER_BADGE:"));fixture.push('\n');
    fixture.push_str(constant(BADGE,"pub const IRQ_BADGE:"));fixture.push('\n');
    fixture.push_str(item(MAIN,"pub(crate) const fn badge_has_delay_timer("));fixture.push('\n');
    if PARKED.contains("unsafe fn consume_file_entry_receive_event(")
        && SERVICE.contains("unsafe fn service_parked_file_entry_notification(")
    {
        fixture.push_str("\nimpl ParkedTurns {\n");
        fixture.push_str(item(PARKED,"unsafe fn consume_file_entry_receive_event("));
        fixture.push_str("\n}\n");
        fixture.push_str(item(SERVICE,"unsafe fn service_parked_file_entry_notification("));
        fixture.push('\n');
        fixture.push_str(item(SERVICE,"unsafe fn ack_parked_file_entry_notification("));
        fixture.push('\n');
    } else {
        // Actual existing receive/maintenance has no nonqueued exact File receipt
        // consumer; the root does not yet service that retained event here.
        fixture.push_str(r#"
unsafe fn service_parked_file_entry_notification(_: &mut ParkedTurns,_:u64,_:bool)
    -> Result<Option<bool>,nt_status::NtStatus> { Ok(None) }
"#);
    }
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-file-entry-receive-boundary-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let src=dir.join("fixture.rs");let bin=dir.join("fixture-tests");
    std::fs::write(&src,fixture).unwrap();
    let built=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(src).arg("-o").arg(&bin).output().unwrap();
    let run=built.status.success().then(||Command::new(&bin).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(dir);
    assert!(built.status.success(),"File receipt fixture compile:\n{}",String::from_utf8_lossy(&built.stderr));
    let run=run.unwrap();
    assert!(run.status.success(),"File receipt fixture:\n{}\n{}",String::from_utf8_lossy(&run.stdout),String::from_utf8_lossy(&run.stderr));
}
const SUPPORT:&str=r#"
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
static TIMER_DELIVERY_GATE:gate::TimerDeliveryGate=gate::TimerDeliveryGate::new();
static LAST_REARM_AUTHORITY:PitOneShotAuthority=PitOneShotAuthority::new();
static TIMER_TICKS_SEEN:AtomicU64=AtomicU64::new(0);
static ACK_FAIL:AtomicBool=AtomicBool::new(false);
static CHANGE_ON_IRQ:AtomicBool=AtomicBool::new(false);
const DELAY_TIMER_BADGE:u64=TIMER_BADGE;
const HOSTED_IRQ_EVENT_BADGE:u64=IRQ_BADGE;
const HOSTED_IRQ_EVENT_BADGE_MASK:u64=IRQ_BADGE-1;
fn hosted_irq_lines_from_badge(badge:u64)->u64{
    if badge&HOSTED_IRQ_EVENT_BADGE!=0{badge&HOSTED_IRQ_EVENT_BADGE_MASK}else{0}
}
static EVENTS:std::sync::Mutex<Vec<&'static str>>=std::sync::Mutex::new(Vec::new());
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct GenericFileEntryWaitSelector{row:u64,irp:u64,key:u64,parent:u64,parent_generation:u64,
    parent_reply:u64,route:u64,dispatch:u64,reply:u64,token:u64}
const EXACT:GenericFileEntryWaitSelector=GenericFileEntryWaitSelector{
    row:7,irp:11,key:81,parent:3,parent_generation:5,parent_reply:81926,
    route:22,dispatch:641,reply:81955,token:35};
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum GenericFileEntryReceiveScope{Absent,Exact(GenericFileEntryWaitSelector),Fenced}
static SCOPE:std::sync::Mutex<GenericFileEntryReceiveScope>=std::sync::Mutex::new(GenericFileEntryReceiveScope::Absent);
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum FileEntryReceiveState{Armed(GenericFileEntryWaitSelector),Fenced(GenericFileEntryWaitSelector)}
struct ParkedTurns{file_entry_receive:Option<FileEntryReceiveState>,add_device:Option<()>,queued_callbacks:Vec<()>}
mod nt_status{
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct NtStatus(pub u32);
    impl NtStatus{pub const DEVICE_BUSY:Self=Self(1);}
}
mod driver_launch{
    use super::*;
    pub(super) use super::GenericFileEntryReceiveScope;
    pub unsafe fn generic_file_entry_receive_scope()->GenericFileEntryReceiveScope{
        EVENTS.lock().unwrap().push("scope");*SCOPE.lock().unwrap()
    }
    pub fn latch_hosted_irq_badge(_:u64)->u64{EVENTS.lock().unwrap().push("latch");0}
    pub fn drain_pending_hosted_irqs()->u64{
        EVENTS.lock().unwrap().push("irq");
        if CHANGE_ON_IRQ.load(Ordering::Relaxed){
            *SCOPE.lock().unwrap()=GenericFileEntryReceiveScope::Exact(
                GenericFileEntryWaitSelector{token:EXACT.token+1,..EXACT});
        }
        0
    }
}
fn delay_timer_ack_irq()->Result<(),nt_status::NtStatus>{
    assert!(TIMER_DELIVERY_GATE.is_active());
    assert!(!LAST_REARM_AUTHORITY.is_armed());
    EVENTS.lock().unwrap().push("ack");
    if ACK_FAIL.load(Ordering::Relaxed){Err(nt_status::NtStatus(2))}else{Ok(())}
}
fn init()->ParkedTurns{
    LAST_REARM_AUTHORITY.publish(1500);TIMER_TICKS_SEEN.store(0,Ordering::Relaxed);
    ACK_FAIL.store(false,Ordering::Relaxed);CHANGE_ON_IRQ.store(false,Ordering::Relaxed);
    EVENTS.lock().unwrap().clear();
    *SCOPE.lock().unwrap()=GenericFileEntryReceiveScope::Exact(EXACT);
    ParkedTurns{file_entry_receive:Some(FileEntryReceiveState::Armed(EXACT)),add_device:None,queued_callbacks:Vec::new()}
}
fn events()->Vec<&'static str>{EVENTS.lock().unwrap().clone()}
"#;
const CASES:&str=r#"
#[test]
fn only_the_exact_receipt_consumes_one_notification(){unsafe{
    let mut turn=init();
    assert_eq!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE|IRQ_BADGE|1,false),Ok(Some(true)));
    assert_eq!(events(),vec!["scope","latch","irq","ack","scope"]);
    assert_eq!(turn.file_entry_receive,None);
    assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),1);
    assert_eq!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE,false),Ok(None));
    assert_eq!(events(),vec!["scope","latch","irq","ack","scope"],"the consumed receipt cannot ACK twice");
}}
#[test]
fn exact_retained_call_or_rescan_has_no_notification_effect(){unsafe{
    for (badge,rescan) in [(17,false),(TIMER_BADGE,true)]{
        let mut turn=init();
        assert_eq!(service_parked_file_entry_notification(&mut turn,badge,rescan),Ok(Some(false)));
        assert_eq!(events(),vec!["scope"]);
        assert!(LAST_REARM_AUTHORITY.is_armed());
        assert_eq!(turn.file_entry_receive,None);
    }
}}
#[test]
fn stale_foreign_or_unproved_owner_stays_fenced_before_any_ack(){unsafe{
    for scope in [
        GenericFileEntryReceiveScope::Absent,GenericFileEntryReceiveScope::Fenced,
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{row:8,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{irp:12,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{key:82,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{parent:4,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{parent_generation:6,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{parent_reply:81927,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{route:23,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{dispatch:642,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{reply:81956,..EXACT}),
        GenericFileEntryReceiveScope::Exact(GenericFileEntryWaitSelector{token:36,..EXACT}),
    ]{
        let mut turn=init();
        *SCOPE.lock().unwrap()=scope;
        assert!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE,false).is_err());
        assert_eq!(events(),vec!["scope"]);
        assert_eq!(turn.file_entry_receive,Some(FileEntryReceiveState::Fenced(EXACT)));
        *SCOPE.lock().unwrap()=GenericFileEntryReceiveScope::Exact(EXACT);
        assert!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE,false).is_err());
        assert_eq!(events(),vec!["scope"],"a fenced receipt cannot be rearmed");
        assert!(LAST_REARM_AUTHORITY.is_armed());
    }
}}
#[test]
fn refused_physical_ack_retains_fence_and_never_reissues(){unsafe{
    let mut turn=init();ACK_FAIL.store(true,Ordering::Relaxed);
    assert_eq!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE,false),Err(nt_status::NtStatus(2)));
    assert_eq!(events(),vec!["scope","latch","irq","ack"]);
    assert_eq!(turn.file_entry_receive,Some(FileEntryReceiveState::Fenced(EXACT)));
    ACK_FAIL.store(false,Ordering::Relaxed);
    assert!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE,false).is_err());
    assert_eq!(events(),vec!["scope","latch","irq","ack"]);
    assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),1);
    assert!(!TIMER_DELIVERY_GATE.is_active());
}}
#[test]
fn irq_only_receipt_keeps_timer_authority(){unsafe{
    let mut turn=init();
    assert_eq!(service_parked_file_entry_notification(&mut turn,IRQ_BADGE|1,false),Ok(Some(true)));
    assert_eq!(events(),vec!["scope","latch","irq","scope"]);
    assert!(LAST_REARM_AUTHORITY.is_armed());
    assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),0);
    assert_eq!(turn.file_entry_receive,None);
}}
#[test]
fn owner_changed_during_irq_keeps_consumed_notification_fenced(){unsafe{
    let mut turn=init();CHANGE_ON_IRQ.store(true,Ordering::Relaxed);
    assert!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE|IRQ_BADGE|1,false).is_err());
    assert_eq!(events(),vec!["scope","latch","irq","ack","scope"]);
    assert_eq!(turn.file_entry_receive,Some(FileEntryReceiveState::Fenced(EXACT)));
    assert!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE,false).is_err());
    assert_eq!(events(),vec!["scope","latch","irq","ack","scope"]);
    assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),1);
}}
#[test]
fn no_receipt_never_borrows_an_unrelated_event(){unsafe{
    let mut turn=init();turn.file_entry_receive=None;
    assert_eq!(service_parked_file_entry_notification(&mut turn,TIMER_BADGE,false),Ok(None));
    assert!(events().is_empty());
}}
"#;
