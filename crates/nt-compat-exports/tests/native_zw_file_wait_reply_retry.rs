//! Actual hosted Zw File wait settlement, with exact physical Reply outcomes supplied
//! by a controlled sink. This tests the existing owner independently of Thread admission.
use std::process::Command;
const CONTROL: &str = include_str!("../../../components/ntos-executive/src/hosted_kernel_file_control.rs");
const TIME: &str = include_str!("../../nt-time/src/lib.rs");
fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find("\n}").expect(signature) + 2;
    &source[start..end]
}
#[test]
fn actual_file_wait_retries_only_certified_no_effect() {
    let mut fixture = format!("{SUPPORT}\nmod nt_kernel_exec {{ #[derive(Clone,Copy)] {} #[derive(Clone,Copy)] {} {} }}",
        item(TIME,"pub struct TimeSnapshot {"), item(TIME,"pub enum Deadline {").replace("    #[default]\n", ""),
        item(TIME,"impl Deadline {"));
    fixture.push_str("\nmod hosted_kernel_file_control { use super::*;\n");
    fixture.push_str(item(CONTROL,"enum WaitTarget {"));
    fixture.push('\n');
    fixture.push_str(item(CONTROL,"fn release_wait_owners("));
    fixture.push('\n');
    fixture.push_str(item(CONTROL,"struct WaitWork {"));
    let start=CONTROL.find("const WAIT_REPLY_RETRY_100NS:").unwrap();
    let end=start+CONTROL[start..].find(';').unwrap()+1;
    fixture.push('\n'); fixture.push_str(&CONTROL[start..end]);
    fixture.push('\n');
    fixture.push_str(item(CONTROL,"enum WaitAdvance {"));
    fixture.push('\n');
    fixture.push_str(item(CONTROL,"impl WaitWork {"));
    fixture.push('\n');
    let nested=CONTROL.rfind("impl WaitWork {").unwrap();
    fixture.push_str(item(&CONTROL[nested..],"impl WaitWork {"));
    fixture.push('\n');
    fixture.push_str(CASES);
    fixture.push_str("\n}\n");
    let dir=std::env::temp_dir().join(format!("ntos-zw-file-wait-retry-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let source=dir.join("fixture.rs");
    let binary=dir.join("fixture-tests");
    std::fs::write(&source,fixture).unwrap();
    let compiled=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(source).arg("-o").arg(&binary).output().unwrap();
    let result=compiled.status.success().then(||Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(dir);
    assert!(compiled.status.success(),"actual File wait fixture compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let result=result.unwrap();
    assert!(result.status.success(),"actual File wait fixture:\n{}\n{}",String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
const ROUTE:u64=11;
const DISPATCH:u64=12;
const REPLY:u64=13;
const TOKEN:u64=14;
const FILE:u64=15;
const STATUS_SUCCESS:i32=0;
const STATUS_TIMEOUT_LOCAL:u32=0x102;
static NOW:AtomicU64=AtomicU64::new(1000);
static FILE_SIGNALED:AtomicBool=AtomicBool::new(false);
static ACTOR_HELD:AtomicBool=AtomicBool::new(false);
static FILE_HELD:AtomicBool=AtomicBool::new(false);
static CANCEL:AtomicBool=AtomicBool::new(false);
static ACK:AtomicBool=AtomicBool::new(false);
static ENTERED:AtomicBool=AtomicBool::new(false);
static CURRENT_TOKEN:AtomicU64=AtomicU64::new(TOKEN);
// 0 acknowledged/native send entered; 1 certified no-entry; 2 unknown after entry.
static REFUSAL:AtomicU64=AtomicU64::new(0);
static ATTEMPTS:AtomicU64=AtomicU64::new(0);
static ENTERED_SENDS:AtomicU64=AtomicU64::new(0);
static LAST_STATUS:AtomicU64=AtomicU64::new(u64::MAX);
static RETIRES:AtomicU64=AtomicU64::new(0);
mod nt_time { pub use crate::nt_kernel_exec::TimeSnapshot; }
mod nt_component_suspension { pub mod peer_registry { pub type PeerRoute=u64; } pub type LaneDispatchIdentity=u64; }
fn nt_time_snapshot()->nt_kernel_exec::TimeSnapshot {
    let now=NOW.load(Ordering::Relaxed);
    nt_kernel_exec::TimeSnapshot{monotonic_100ns:now,system_time_100ns:now,clock_generation:1}
}
fn monotonic_time_100ns()->u64 { NOW.load(Ordering::Relaxed) }
pub(crate) struct Pm;
mod nt_process { pub(crate) type ProcessManager = super::Pm; }
struct NativeObjectReference;
impl NativeObjectReference {
    fn thread_wait_signaled(&self,_:&Pm)->Result<bool,u32>{unreachable!("File fixture has no Thread owner")}
    fn release(&mut self,_:&mut Pm)->Result<(),u32>{unreachable!("File fixture has no Thread owner")}
}
struct NativeThreadProcessReference;
impl NativeThreadProcessReference {
    fn validate(&self,_:&Pm)->Result<(),u32> {
        assert!(ACTOR_HELD.load(Ordering::Relaxed)); Ok(())
    }
    fn release(&mut self,_:&mut Pm)->Result<(),u32> {
        assert!(ACTOR_HELD.swap(false,Ordering::Relaxed)); Ok(())
    }
}
mod hosted_file_capture {
    use super::*;
    pub struct Capture;
    impl Capture { pub fn file_id(&self)->u64 { FILE } }
    impl Drop for Capture { fn drop(&mut self) { assert!(FILE_HELD.swap(false,Ordering::Relaxed)); } }
}
struct Completion;
impl Completion { fn is_signaled(&self,file:u64)->Result<bool,u32>{
    assert_eq!(file,FILE);
    assert!(FILE_HELD.load(Ordering::Relaxed));
    Ok(FILE_SIGNALED.load(Ordering::Relaxed))
} }
unsafe fn with_provider_process_manager<R>(f: impl FnOnce(&mut Pm)->Result<R,u32>)->Result<R,u32>{f(&mut Pm)}
unsafe fn with_file_completion<R>(f: impl FnOnce(&mut Completion)->R)->R{f(&mut Completion)}
mod runtime {
    use super::*;
    fn check(r:u64,d:u64,p:u64,t:u64){ assert_eq!((r,d,p,t),(ROUTE,DISPATCH,REPLY,TOKEN)); }
    pub fn retained_service_cancelled(r:u64,d:u64,p:u64,t:u64)->bool {
        check(r,d,p,t); CANCEL.load(Ordering::Relaxed)
    }
    pub fn parked_service_wait_identity(r:u64,d:u64)->Result<Option<(u64,u64)>,()> {
        assert_eq!((r,d),(ROUTE,DISPATCH));
        let token=CURRENT_TOKEN.load(Ordering::Relaxed);
        Ok((!ENTERED.load(Ordering::Relaxed) && token!=0).then_some((REPLY,token)))
    }
    pub fn retained_service_reply_not_entered(r:u64,d:u64,p:u64,t:u64)->Result<bool,()> {
        check(r,d,p,t); Ok(!ENTERED.load(Ordering::Relaxed))
    }
    pub fn retained_service_reply_acknowledged(r:u64,d:u64,p:u64,t:u64)->Result<bool,()> {
        check(r,d,p,t); Ok(ACK.load(Ordering::Relaxed))
    }
    pub fn reconcile_retained_service_reply(r:u64,d:u64,p:u64,t:u64)->Result<bool,()> {
        check(r,d,p,t); Ok(ACK.load(Ordering::Relaxed))
    }
    pub fn acknowledge_retained_service_cancellation(r:u64,d:u64,p:u64,t:u64)->Result<(),()> {
        check(r,d,p,t); assert!(CANCEL.load(Ordering::Relaxed)); RETIRES.fetch_add(1,Ordering::Relaxed); Ok(())
    }
    pub fn retire_stopped_acknowledged_retained_service(r:u64,d:u64,p:u64,t:u64)->Result<(),()> {
        check(r,d,p,t); assert!(ACK.load(Ordering::Relaxed)); RETIRES.fetch_add(1,Ordering::Relaxed); Ok(())
    }
    pub fn wake_service(r:u64,d:u64,p:u64,t:u64,status:i32)->Result<(),()> {
        check(r,d,p,t); assert!(!ENTERED.load(Ordering::Relaxed));
        ATTEMPTS.fetch_add(1,Ordering::Relaxed);
        let refusal=REFUSAL.load(Ordering::Relaxed);
        if refusal==1 { return Err(()); }
        ENTERED.store(true,Ordering::Relaxed);
        ENTERED_SENDS.fetch_add(1,Ordering::Relaxed);
        LAST_STATUS.store(status as u32 as u64,Ordering::Relaxed);
        if refusal==2 { Err(()) } else { Ok(()) }
    }
}
"#;

const CASES: &str = r#"
fn work(deadline:nt_kernel_exec::Deadline)->WaitWork {
    NOW.store(1000,Ordering::Relaxed);
    FILE_SIGNALED.store(false,Ordering::Relaxed);
    ACTOR_HELD.store(true,Ordering::Relaxed); FILE_HELD.store(true,Ordering::Relaxed);
    CANCEL.store(false,Ordering::Relaxed); ACK.store(false,Ordering::Relaxed);
    ENTERED.store(false,Ordering::Relaxed); REFUSAL.store(0,Ordering::Relaxed);
    CURRENT_TOKEN.store(TOKEN,Ordering::Relaxed);
    ATTEMPTS.store(0,Ordering::Relaxed); ENTERED_SENDS.store(0,Ordering::Relaxed);
    LAST_STATUS.store(u64::MAX,Ordering::Relaxed); RETIRES.store(0,Ordering::Relaxed);
    WaitWork{route:ROUTE,dispatch:DISPATCH,reply:REPLY,token:TOKEN,
        actor:NativeThreadProcessReference,target:WaitTarget::File(crate::hosted_file_capture::Capture),deadline,
        selected_status:None,retry_at_100ns:None,reply_entered:false}
}
fn owners_held(){assert!(ACTOR_HELD.load(Ordering::Relaxed)&&FILE_HELD.load(Ordering::Relaxed));}
fn settled(w:WaitWork){drop(w); assert!(!ACTOR_HELD.load(Ordering::Relaxed)&&!FILE_HELD.load(Ordering::Relaxed)); assert_eq!(RETIRES.load(Ordering::Relaxed),1);}
#[test]
fn nested_pass_takes_a_wait_only_when_a_step_would_move_it(){ unsafe {
    let mut w=work(nt_kernel_exec::Deadline::Relative{monotonic_100ns:1500});
    assert!(!w.ready_for_nested_step(),"an unsatisfied wait must not spin the pump");
    NOW.store(1500,Ordering::Relaxed); assert!(w.ready_for_nested_step(),"a timeout needs no signal");
    NOW.store(1000,Ordering::Relaxed); FILE_SIGNALED.store(true,Ordering::Relaxed);
    assert!(w.ready_for_nested_step());
    REFUSAL.store(1,Ordering::Relaxed); w.advance();
    assert!(!w.ready_for_nested_step(),"a refused Reply waits for its retry");
    NOW.store(1000+WAIT_REPLY_RETRY_100NS,Ordering::Relaxed); assert!(w.ready_for_nested_step());
    REFUSAL.store(0,Ordering::Relaxed); w.advance();
    assert!(!w.ready_for_nested_step(),"an entered Reply waits for its ACK");
    ACK.store(true,Ordering::Relaxed); assert!(w.ready_for_nested_step());
    assert!(matches!(w.advance(),WaitAdvance::Finished)); settled(w);
} }
#[test]
fn certified_no_entry_preserves_selected_terminal_and_retries_exact_reply(){
    let mut w=work(nt_kernel_exec::Deadline::Infinite);
    FILE_SIGNALED.store(true,Ordering::Relaxed); REFUSAL.store(1,Ordering::Relaxed);
    assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished));
    owners_held(); assert_eq!((ATTEMPTS.load(Ordering::Relaxed),ENTERED_SENDS.load(Ordering::Relaxed)),(1,0));
    assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished));
    assert_eq!(ATTEMPTS.load(Ordering::Relaxed),1,"unchanged time must not spin on refusal");
    // A new File operation can change readiness, but the selected successful wait is already owned.
    FILE_SIGNALED.store(false,Ordering::Relaxed); REFUSAL.store(0,Ordering::Relaxed);
    NOW.store(10_001_000,Ordering::Relaxed);
    for token in [0,TOKEN+1] {
        CURRENT_TOKEN.store(token,Ordering::Relaxed);
        assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished));
        assert_eq!(ATTEMPTS.load(Ordering::Relaxed),1,"absent or foreign current owner cannot send");
        owners_held();
    }
    CURRENT_TOKEN.store(TOKEN,Ordering::Relaxed);
    assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished));
    assert_eq!((ATTEMPTS.load(Ordering::Relaxed),ENTERED_SENDS.load(Ordering::Relaxed),LAST_STATUS.load(Ordering::Relaxed)),(2,1,0));
    owners_held(); ACK.store(true,Ordering::Relaxed);
    assert!(matches!(unsafe{w.advance()}, WaitAdvance::Finished)); settled(w);
}
#[test]
fn uncertain_entered_reply_cannot_send_again_until_ack(){
    let mut w=work(nt_kernel_exec::Deadline::Infinite);
    FILE_SIGNALED.store(true,Ordering::Relaxed); REFUSAL.store(2,Ordering::Relaxed);
    assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished)); owners_held();
    REFUSAL.store(0,Ordering::Relaxed); NOW.store(10_001_000,Ordering::Relaxed);
    assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished));
    assert_eq!((ATTEMPTS.load(Ordering::Relaxed),ENTERED_SENDS.load(Ordering::Relaxed)),(1,1));
    ACK.store(true,Ordering::Relaxed); assert!(matches!(unsafe{w.advance()}, WaitAdvance::Finished)); settled(w);
}
#[test]
fn timeout_and_cancellation_preserve_exact_custody(){
    let mut w=work(nt_kernel_exec::Deadline::Relative{monotonic_100ns:1001});
    assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished)); assert_eq!(ATTEMPTS.load(Ordering::Relaxed),0);
    NOW.store(1001,Ordering::Relaxed); assert!(!matches!(unsafe{w.advance()}, WaitAdvance::Finished));
    assert_eq!(LAST_STATUS.load(Ordering::Relaxed),u64::from(STATUS_TIMEOUT_LOCAL)); owners_held();
    ACK.store(true,Ordering::Relaxed); assert!(matches!(unsafe{w.advance()}, WaitAdvance::Finished)); settled(w);
    let mut w=work(nt_kernel_exec::Deadline::Infinite);
    CANCEL.store(true,Ordering::Relaxed); assert!(matches!(unsafe{w.advance()}, WaitAdvance::Finished));
    assert_eq!(ATTEMPTS.load(Ordering::Relaxed),0); settled(w);
}
"#;
