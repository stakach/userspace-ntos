//! #895: select the parked File wait by its complete retained owner, not the ordinary cursor.
//! Execute the actual production WaitWork and ordinary redrive. Native Reply and file
//! signal observations are controlled separately; absence of a scoped entry is the RED.
use std::process::Command;
const CONTROL: &str = include_str!("../../../components/ntos-executive/src/hosted_kernel_file_control.rs");
const TIME: &str = include_str!("../../nt-time/src/lib.rs");
fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find("\n}").expect(signature) + 2;
    &source[start..end]
}
#[test]
fn actual_scoped_file_wait_does_not_drive_foreign_rows() {
    let mut fixture = format!("{SUPPORT}\nmod nt_kernel_exec {{ #[derive(Clone,Copy)] {} #[derive(Clone,Copy)] {} {} }}",
        item(TIME,"pub struct TimeSnapshot {"), item(TIME,"pub enum Deadline {").replace("    #[default]\n", ""),
        item(TIME,"impl Deadline {"));
    fixture.push_str("\nmod hosted_kernel_file_control { use super::*;\n");
    fixture.push_str(item(CONTROL, "enum WaitTarget {"));
    fixture.push('\n');
    fixture.push_str(item(CONTROL, "fn release_wait_owners("));
    fixture.push('\n');
    fixture.push_str(item(CONTROL, "struct WaitWork {"));
    let start = CONTROL.find("const WAIT_REPLY_RETRY_100NS:").unwrap();
    let end = CONTROL.find("pub(crate) unsafe fn submit_wait(").unwrap();
    fixture.push('\n'); fixture.push_str(&CONTROL[start..end]);
    fixture.push_str(item(CONTROL,"impl WaitWork {"));
    fixture.push('\n'); fixture.push_str(item(CONTROL,"pub(crate) unsafe fn redrive_waits("));
    fixture.push('\n');
    if CONTROL.contains("pub(crate) unsafe fn redrive_wait_for_owner(") {
        // The GREEN may factor a shared one-row drive out of the ordinary redrive.
        // Keep the fixture executing that actual helper and the actual scoped entry.
        if CONTROL.contains("unsafe fn drive_wait_at(") {
            fixture.push_str(item(CONTROL,"unsafe fn drive_wait_at("));
            fixture.push('\n');
        }
        if CONTROL.contains("enum WaitAdvance {") {
            fixture.push_str(item(CONTROL,"enum WaitAdvance {"));
            fixture.push('\n');
        }
        fixture.push_str(item(CONTROL,"pub(crate) unsafe fn redrive_wait_for_owner("));
        fixture.push_str("\nunsafe fn scoped(h: &mut ExecNtHandler, wait: Wait) -> u64 { redrive_wait_for_owner(h, wait) }\n");
    } else {
        // The current held owner has no WaitWork scoped entry. Do not treat the
        // ordinary cursor as an exact-owner admission or invent a Reply result.
        fixture.push_str("\nunsafe fn scoped(_: &mut ExecNtHandler, _: Wait) -> u64 { 0 }\n");
    }
    // The deadline entry points are independently testable before any root timer wiring.
    if CONTROL.contains("pub(crate) unsafe fn wait_next_deadline(")
        && CONTROL.contains("pub(crate) unsafe fn wait_deadline_for_owner(")
    {
        for declaration in ["unsafe fn wait_index_for_owner(",
            "pub(crate) unsafe fn wait_next_deadline(",
            "pub(crate) unsafe fn wait_deadline_for_owner("] {
            fixture.push_str(item(CONTROL,declaration));
            fixture.push('\n');
        }
        fixture.push_str(r#"
fn global_deadline() -> Option<u64> { unsafe { wait_next_deadline(nt_time_snapshot()) } }
fn exact_deadline(wait: Wait) -> Option<u64> { unsafe { wait_deadline_for_owner(wait, nt_time_snapshot()) } }
"#);
    } else {
        // No current retained Zw wait deadline is visible to the timer registry.
        fixture.push_str(r#"
fn global_deadline() -> Option<u64> { None }
fn exact_deadline(_: Wait) -> Option<u64> { None }
"#);
    }
    if CONTROL.contains("pub(crate) unsafe fn retains_wait_for_owner(")
        && CONTROL.contains("pub(crate) unsafe fn has_wait_owner(")
    {
        for declaration in ["unsafe fn wait_index_for_exact_key(",
            "pub(crate) unsafe fn has_wait_owner(",
            "pub(crate) unsafe fn retains_wait_for_owner("] {
            fixture.push_str(item(CONTROL,declaration));
            fixture.push('\n');
        }
        fixture.push_str(r#"
unsafe fn local_candidate(wait:Wait)->bool{has_wait_owner(wait)}
unsafe fn local_retained(wait:Wait)->bool{retains_wait_for_owner(wait)}
"#);
    }else{
        fixture.push_str(r#"
unsafe fn local_candidate(_:Wait)->bool{false}
unsafe fn local_retained(_:Wait)->bool{false}
"#);
    }
    if CONTROL.contains("pub(crate) unsafe fn reconcile_wait_for_owner(") {
        fixture.push_str(item(CONTROL,"pub(crate) unsafe fn reconcile_wait_for_owner("));
        fixture.push_str(r#"
unsafe fn scoped_reconcile(_: &mut ExecNtHandler,wait:Wait)->u64 { reconcile_wait_for_owner(wait) }
"#);
    } else {
        // The current actual scoped entry is Parked-only and leaves an entered
        // Reply with its ordinary semantic retirement owner, even when ACK is known.
        fixture.push_str(r#"
unsafe fn scoped_reconcile(h:&mut ExecNtHandler,wait:Wait)->u64 {
    if WAITS.iter().filter_map(Option::as_ref).any(|row|
        (row.route,row.dispatch,row.reply,row.token)==(wait.route,wait.dispatch,wait.reply,wait.token)
        && row.reply_entered)
    {
        redrive_wait_for_owner(h,wait)
    } else { 0 }
}
"#);
    }
    fixture.push_str(CASES);
    fixture.push_str("\n}\n");
    let dir=std::env::temp_dir().join(format!("ntos-zw-file-wait-exact-owner-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let source=dir.join("fixture.rs");
    let binary=dir.join("fixture-tests");
    std::fs::write(&source,fixture).unwrap();
    let compiled=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(source).arg("-o").arg(&binary).output().unwrap();
    let result=compiled.status.success().then(||Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(dir);
    assert!(compiled.status.success(),"actual File wait owner fixture compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let result=result.unwrap();
    assert!(result.status.success(),"actual File wait owner fixture:\n{}\n{}",String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64,Ordering};
const STATUS_SUCCESS:i32=0;
const STATUS_TIMEOUT_LOCAL:u32=0x102;
static NOW:AtomicU64=AtomicU64::new(1000);
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Wait { pub route:u64,pub dispatch:u64,pub reply:u64,pub token:u64 }
mod win32k_glue { pub type ServiceWaitYield = super::Wait; }
const FOREIGN:Wait=Wait{route:11,dispatch:12,reply:13,token:14};
const SELECTED:Wait=Wait{route:21,dispatch:22,reply:23,token:24};
const STALE:Wait=Wait{token:20,..SELECTED};
static LIVE:std::sync::Mutex<Vec<Wait>>=std::sync::Mutex::new(Vec::new());
static RETAINED:std::sync::Mutex<Vec<Wait>>=std::sync::Mutex::new(Vec::new());
static SIGNALS:std::sync::Mutex<Vec<u64>>=std::sync::Mutex::new(Vec::new());
static ATTEMPTS:std::sync::Mutex<Vec<(Wait,i32)>>=std::sync::Mutex::new(Vec::new());
static ACKS:std::sync::Mutex<Vec<Wait>>=std::sync::Mutex::new(Vec::new());
static CANON_ACKS:std::sync::Mutex<Vec<Wait>>=std::sync::Mutex::new(Vec::new());
static RECONCILIATIONS:AtomicU64=AtomicU64::new(0);
// 0 ACK; 1 certified no effect; 2 uncertain entry.
static OUTCOME:AtomicU64=AtomicU64::new(0);
static RELEASES:std::sync::Mutex<Vec<u64>>=std::sync::Mutex::new(Vec::new());
mod allocator { pub fn enter_durable() {} }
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
struct NativeThreadProcessReference(u64);
impl NativeThreadProcessReference {
    fn validate(&self,_:&Pm)->Result<(),u32> { Ok(()) }
    fn release(&mut self,_:&mut Pm)->Result<(),u32> {
        RELEASES.lock().unwrap().push(self.0); Ok(())
    }
}
mod hosted_file_capture {
    pub struct Capture(pub u64);
    impl Capture { pub fn file_id(&self)->u64 { self.0 } }
}
struct Completion;
impl Completion { fn is_signaled(&self,file:u64)->Result<bool,u32>{
    Ok(SIGNALS.lock().unwrap().contains(&file))
} }
struct ExecNtHandler { pm:Pm, file_completion:Completion }
mod runtime {
    use super::*;
    fn identity(route:u64,dispatch:u64,reply:u64,token:u64)->Wait { Wait{route,dispatch,reply,token} }
    pub fn parked_service_wait_identity(route:u64,dispatch:u64)->Result<Option<(u64,u64)>,()> {
        Ok(LIVE.lock().unwrap().iter().find(|w| (w.route,w.dispatch)==(route,dispatch))
            .map(|w|(w.reply,w.token)))
    }
    pub fn retained_service_wait_current_exact(r:u64,d:u64,p:u64,t:u64)->Result<bool,()> {
        Ok(RETAINED.lock().unwrap().contains(&identity(r,d,p,t)))
    }
    pub fn retained_service_reply_not_entered(r:u64,d:u64,p:u64,t:u64)->Result<bool,()> {
        Ok(LIVE.lock().unwrap().contains(&identity(r,d,p,t)))
    }
    pub fn retained_service_cancelled(_:u64,_:u64,_:u64,_:u64)->bool { false }
    pub fn acknowledged_service_wait_identity(r:u64,d:u64)->Result<Option<(u64,u64)>,()>{
        Ok(CANON_ACKS.lock().unwrap().iter().find(|w|(w.route,w.dispatch)==(r,d))
            .map(|w|(w.reply,w.token)))
    }
    pub fn reconcile_retained_service_reply(r:u64,d:u64,p:u64,t:u64)->Result<bool,()> {
        let wait=identity(r,d,p,t);
        RECONCILIATIONS.fetch_add(1,Ordering::Relaxed);
        let acknowledged=ACKS.lock().unwrap().contains(&wait);
        if acknowledged {
            let mut rows=CANON_ACKS.lock().unwrap();
            if !rows.contains(&wait){rows.push(wait);}
        }
        Ok(acknowledged)
    }
    pub fn acknowledge_retained_service_cancellation(_:u64,_:u64,_:u64,_:u64)->Result<(),()> {
        panic!("no source cancellation in this fixture")
    }
    pub fn retire_stopped_acknowledged_retained_service(r:u64,d:u64,p:u64,t:u64)->Result<(),()> {
        assert!(ACKS.lock().unwrap().contains(&identity(r,d,p,t))); Ok(())
    }
    pub fn wake_service(r:u64,d:u64,p:u64,t:u64,status:i32)->Result<(),()> {
        let wait=identity(r,d,p,t);
        ATTEMPTS.lock().unwrap().push((wait,status));
        let mut live=LIVE.lock().unwrap();
        if !live.contains(&wait) { return Err(()); }
        match OUTCOME.load(Ordering::Relaxed) {
            0=>{live.retain(|w|*w!=wait);ACKS.lock().unwrap().push(wait);CANON_ACKS.lock().unwrap().push(wait);Ok(())}
            1=>Err(()),
            2=>{live.retain(|w|*w!=wait);Err(())}
            _=>unreachable!(),
        }
    }
}
"#;

const CASES: &str = r#"
fn new_work(w:Wait)->WaitWork {
    WaitWork{route:w.route,dispatch:w.dispatch,reply:w.reply,token:w.token,
        actor:NativeThreadProcessReference(w.token),target:WaitTarget::File(crate::hosted_file_capture::Capture(w.token)),
        deadline:nt_kernel_exec::Deadline::Infinite, selected_status:None,
        retry_at_100ns:None,reply_entered:false}
}
unsafe fn init()->ExecNtHandler {
    WAITS=vec![Some(new_work(FOREIGN)),Some(new_work(STALE)),Some(new_work(SELECTED))];
    WAIT_EXECUTING.clear(); WAIT_CURSOR.store(0,Ordering::Relaxed);
    *LIVE.lock().unwrap()=vec![FOREIGN,SELECTED];
    *RETAINED.lock().unwrap()=vec![FOREIGN,SELECTED];
    *SIGNALS.lock().unwrap()=vec![FOREIGN.token,STALE.token,SELECTED.token];
    ATTEMPTS.lock().unwrap().clear(); ACKS.lock().unwrap().clear(); RELEASES.lock().unwrap().clear();
    CANON_ACKS.lock().unwrap().clear();RECONCILIATIONS.store(0,Ordering::Relaxed);
    NOW.store(1000,Ordering::Relaxed);OUTCOME.store(0,Ordering::Relaxed);
    ExecNtHandler{pm:Pm,file_completion:Completion}
}
fn attempts()->Vec<(Wait,i32)> { ATTEMPTS.lock().unwrap().clone() }
#[test]
fn global_and_scoped_deadlines_select_independent_live_owners() { unsafe {
    let _h=init();
    WAITS[0].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Relative{monotonic_100ns:1100};
    WAITS[1].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Relative{monotonic_100ns:900};
    WAITS[2].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Relative{monotonic_100ns:5000};
    assert_eq!(global_deadline(),Some(1100),"ordinary owner must not pick a stale retained token");
    assert_eq!(exact_deadline(SELECTED),Some(5000),"foreign earlier deadline cannot mask held owner");
    assert_eq!(exact_deadline(FOREIGN),Some(1100));
    assert_eq!(exact_deadline(STALE),None);
    for wait in [Wait{route:99,..SELECTED},Wait{dispatch:99,..SELECTED},
        Wait{reply:99,..SELECTED},Wait{token:99,..SELECTED}] {
        assert_eq!(exact_deadline(wait),None);
    }
    assert!(attempts().is_empty());
    assert_eq!(WAIT_CURSOR.load(Ordering::Relaxed),0);
} }
#[test]
fn canonical_selected_retry_deadline_replaces_the_spent_object_timeout() { unsafe {
    let mut h=init();
    WAITS[2].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Relative{monotonic_100ns:900};
    OUTCOME.store(1,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert_eq!(attempts().len(),1);
    assert_eq!(exact_deadline(SELECTED),Some(1000+WAIT_REPLY_RETRY_100NS),
        "certified refusal retains the selected result, not its expired original timeout");
    assert_eq!(global_deadline(),Some(1000+WAIT_REPLY_RETRY_100NS));
    WAITS[2].as_mut().unwrap().retry_at_100ns=None;
    assert_eq!(exact_deadline(SELECTED),None,"no finite retry is published");
    assert_eq!(global_deadline(),None);
} }
#[test]
fn future_absolute_timeout_uses_the_same_clock_conversion_as_waitwork() { unsafe {
    let _h=init();
    WAITS[2].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Absolute{system_time_100ns:5100};
    assert_eq!(exact_deadline(SELECTED),Some(5100));
    assert_eq!(global_deadline(),Some(5100));
    NOW.store(5100,Ordering::Relaxed);
    assert_eq!(exact_deadline(SELECTED),Some(5100));
    NOW.store(5200,Ordering::Relaxed);
    assert_eq!(exact_deadline(SELECTED),Some(5100),"unchanged overdue absolute owner stays stable");
    assert!(attempts().is_empty());
} }
#[test]
fn entered_stale_executing_and_duplicate_waits_are_not_timer_owners() { unsafe {
    let mut h=init();
    WAITS[2].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Relative{monotonic_100ns:900};
    for outcome in [0,2] {
        h=init();
        WAITS[2].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Relative{monotonic_100ns:900};
        OUTCOME.store(outcome,Ordering::Relaxed);
        assert_eq!(scoped(&mut h,SELECTED),u64::from(outcome==0));
        assert_eq!(attempts().len(),1);
        assert_eq!(exact_deadline(SELECTED),None);
        assert_eq!(global_deadline(),None);
    }
    h=init();
    WAITS[2].as_mut().unwrap().deadline=nt_kernel_exec::Deadline::Relative{monotonic_100ns:900};
    WAIT_EXECUTING.push(2);
    assert_eq!(exact_deadline(SELECTED),None);
    assert_eq!(global_deadline(),None);
    WAIT_EXECUTING.clear();
    WAITS.push(Some(new_work(SELECTED)));
    assert_eq!(exact_deadline(SELECTED),None);
    assert_eq!(global_deadline(),None);
    WAITS.pop();
    LIVE.lock().unwrap().retain(|w|*w!=SELECTED);
    assert_eq!(exact_deadline(SELECTED),None);
    assert_eq!(global_deadline(),None);
    assert!(attempts().is_empty());
} }
#[test]
fn exact_local_wait_retains_file_scope_after_ack_or_uncertain_entry(){unsafe{
    for outcome in [0,2] {
        let mut h=init();
        assert!(local_candidate(SELECTED));
        assert!(local_retained(SELECTED));
        OUTCOME.store(outcome,Ordering::Relaxed);
        assert_eq!(scoped(&mut h,SELECTED),u64::from(outcome==0));
        assert_eq!(attempts().len(),1);
        assert_eq!(exact_deadline(SELECTED),None);
        assert!(local_candidate(SELECTED));
        assert!(local_retained(SELECTED),"the entered local row still owns semantic retirement");
        assert_eq!(scoped(&mut h,SELECTED),0);
    }
}}
#[test]
fn local_candidate_never_authorizes_missing_foreign_duplicate_or_executing_receipt(){unsafe{
    let _h=init();
    assert!(!local_candidate(Wait{token:99,..SELECTED}));
    assert!(local_candidate(STALE),"stale local row is a candidate only");
    assert!(!local_retained(STALE));
    WAITS.push(Some(new_work(SELECTED)));
    assert!(local_candidate(SELECTED));
    assert!(!local_retained(SELECTED));
    WAITS.pop();
    WAIT_EXECUTING.push(2);
    assert!(!local_retained(SELECTED));
    WAIT_EXECUTING.clear();
    RETAINED.lock().unwrap().retain(|w|*w!=SELECTED);
    assert!(local_candidate(SELECTED));
    assert!(!local_retained(SELECTED));
    WAITS[2]=None;
    assert!(!local_candidate(SELECTED));
    assert!(!local_retained(SELECTED));
    assert!(attempts().is_empty());
}}
#[test]
fn ordinary_cursor_is_independent_of_held_owner() { unsafe {
    let mut h=init();
    redrive_waits(&mut h);
    assert_eq!(attempts(),vec![(FOREIGN,STATUS_SUCCESS)]);
    assert_eq!(WAIT_CURSOR.load(Ordering::Relaxed),1);
    assert!(!WAITS[1].as_ref().unwrap().reply_entered);
    assert!(!WAITS[2].as_ref().unwrap().reply_entered);
} }
#[test]
fn exact_owner_with_same_triple_as_stale_row_drives_only_selected_token() { unsafe {
    let mut h=init();
    assert_eq!(scoped(&mut h,SELECTED),1);
    assert_eq!(attempts(),vec![(SELECTED,STATUS_SUCCESS)]);
    assert_eq!(WAIT_CURSOR.load(Ordering::Relaxed),0);
    for i in [0,1] { assert!(!WAITS[i].as_ref().unwrap().reply_entered); }
    assert!(WAITS[2].as_ref().unwrap().reply_entered);
    assert!(WAIT_EXECUTING.is_empty());
    assert!(RELEASES.lock().unwrap().is_empty());
    assert_eq!(scoped(&mut h,SELECTED),0,"ACKed wait cannot send again");
    assert_eq!(attempts().len(),1);
} }
#[test]
fn absent_foreign_stale_or_executing_owner_has_no_effect() { unsafe {
    let mut h=init();
    for wait in [Wait{route:99,..SELECTED},Wait{dispatch:99,..SELECTED},
        Wait{reply:99,..SELECTED},STALE,Wait{token:99,..SELECTED}] {
        assert_eq!(scoped(&mut h,wait),0);
    }
    WAIT_EXECUTING.push(2);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert_eq!(WAIT_EXECUTING,vec![2]);
    WAIT_EXECUTING.clear();
    LIVE.lock().unwrap().retain(|w|*w!=SELECTED);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert!(attempts().is_empty());
    assert_eq!(WAIT_CURSOR.load(Ordering::Relaxed),0);
    assert_eq!(WAITS.iter().filter(|w|w.is_some()).count(),3);
} }
#[test]
fn unready_and_duplicate_owner_do_not_wake() { unsafe {
    let mut h=init();
    SIGNALS.lock().unwrap().retain(|id|*id!=SELECTED.token);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert!(attempts().is_empty());
    SIGNALS.lock().unwrap().push(SELECTED.token);
    WAITS.push(Some(new_work(SELECTED)));
    assert_eq!(scoped(&mut h,SELECTED),0,"duplicate exact ownership is contradictory");
    assert!(attempts().is_empty());
} }
#[test]
fn certified_no_effect_preserves_selection_and_only_actual_ack_counts_progress() { unsafe {
    let mut h=init();
    OUTCOME.store(1,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert_eq!(attempts(),vec![(SELECTED,STATUS_SUCCESS)]);
    assert!(!WAITS[2].as_ref().unwrap().reply_entered);
    assert_eq!(WAITS[2].as_ref().unwrap().selected_status,Some(STATUS_SUCCESS));
    SIGNALS.lock().unwrap().retain(|id|*id!=SELECTED.token);
    OUTCOME.store(0,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert_eq!(attempts().len(),1);
    NOW.store(1000+WAIT_REPLY_RETRY_100NS,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),1);
    assert_eq!(attempts(),vec![(SELECTED,STATUS_SUCCESS);2]);
    assert_eq!(WAIT_CURSOR.load(Ordering::Relaxed),0);
} }
#[test]
fn exact_held_late_ack_reconciles_without_releasing_the_waitwork_row(){unsafe{
    let mut h=init();
    OUTCOME.store(2,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert_eq!(attempts(),vec![(SELECTED,STATUS_SUCCESS)]);
    assert!(WAITS[2].as_ref().unwrap().reply_entered);
    assert_eq!(scoped_reconcile(&mut h,SELECTED),0,"unknown ACK is not progress");
    assert!(!CANON_ACKS.lock().unwrap().contains(&SELECTED));
    assert!(local_retained(SELECTED));
    assert!(RELEASES.lock().unwrap().is_empty());
    // Independent exact canonical receiver ACK becomes observable after refusal.
    ACKS.lock().unwrap().push(SELECTED);
    assert_eq!(scoped_reconcile(&mut h,SELECTED),1);
    assert!(CANON_ACKS.lock().unwrap().contains(&SELECTED));
    assert!(local_retained(SELECTED),"File and actor stay owned until normal semantic retirement");
    assert!(WAITS[2].as_ref().unwrap().reply_entered);
    assert!(RELEASES.lock().unwrap().is_empty());
    let observations=RECONCILIATIONS.load(Ordering::Relaxed);
    assert_eq!(scoped_reconcile(&mut h,SELECTED),0,"already acknowledged is not new progress");
    assert_eq!(RECONCILIATIONS.load(Ordering::Relaxed),observations);
    assert_eq!(attempts().len(),1,"never send the old Reply again");
    assert_eq!(WAIT_CURSOR.load(Ordering::Relaxed),0);
    assert_eq!(exact_deadline(SELECTED),None);
    WAIT_CURSOR.store(2,Ordering::Relaxed);
    redrive_waits(&mut h);
    assert!(WAITS[2].is_none());
    assert_eq!(*RELEASES.lock().unwrap(),vec![SELECTED.token]);
    assert_eq!(attempts().len(),1);
}}
#[test]
fn stale_foreign_executing_or_unentered_has_no_held_ack_reconciliation(){unsafe{
    let mut h=init();
    assert_eq!(scoped_reconcile(&mut h,SELECTED),0,"unentered row cannot reconcile ACK");
    assert_eq!(RECONCILIATIONS.load(Ordering::Relaxed),0);
    OUTCOME.store(2,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),0);
    ACKS.lock().unwrap().push(SELECTED);
    for wait in [Wait{route:99,..SELECTED},Wait{dispatch:99,..SELECTED},
        Wait{reply:99,..SELECTED},STALE,Wait{token:99,..SELECTED}]{
        assert_eq!(scoped_reconcile(&mut h,wait),0);
    }
    WAIT_EXECUTING.push(2);
    assert_eq!(scoped_reconcile(&mut h,SELECTED),0);
    WAIT_EXECUTING.clear();
    WAITS.push(Some(new_work(SELECTED)));
    assert_eq!(scoped_reconcile(&mut h,SELECTED),0);
    WAITS.pop();
    RETAINED.lock().unwrap().retain(|w|*w!=SELECTED);
    assert_eq!(scoped_reconcile(&mut h,SELECTED),0);
    assert_eq!(RECONCILIATIONS.load(Ordering::Relaxed),0);
    assert!(CANON_ACKS.lock().unwrap().is_empty());
    assert_eq!(attempts().len(),1);
    assert!(RELEASES.lock().unwrap().is_empty());
}}
#[test]
fn uncertain_entry_never_counts_as_ack_or_replays() { unsafe {
    let mut h=init();
    OUTCOME.store(2,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert_eq!(attempts(),vec![(SELECTED,STATUS_SUCCESS)]);
    assert!(WAITS[2].as_ref().unwrap().reply_entered);
    NOW.store(1000+WAIT_REPLY_RETRY_100NS,Ordering::Relaxed);
    assert_eq!(scoped(&mut h,SELECTED),0);
    assert_eq!(attempts().len(),1);
    assert!(RELEASES.lock().unwrap().is_empty());
} }
"#;
