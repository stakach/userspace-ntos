//! Every pass a timer wakes redrives hosted Zw WaitWork, so its deadline is an
//! ordinary registry owner. Exercise the actual root deadline mapping and stable ordinary receive poll, with the
//! unrelated owners absent. The scoped receive guards have their own tests.
use std::process::Command;
const MAIN:&str=include_str!("../../../components/ntos-executive/src/main.rs");
const TIMER:&str=include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
const TIME:&str=include_str!("../../nt-time/src/wake_deadline.rs");
fn item<'a>(source:&'a str, sig:&str)->&'a str{
    let start=source.find(sig).expect(sig);
    let open=start+source[start..].find('{').expect("body");
    let mut depth=0;
    for (off,b) in source.as_bytes()[open..].iter().enumerate(){
        if *b==b'{' {depth+=1;}
        if *b==b'}' {depth-=1;if depth==0{return &source[start..=open+off];}}
    }
    panic!("unterminated {sig}")
}
fn scalar<'a>(source:&'a str,sig:&str)->&'a str{
    let start=source.find(sig).expect(sig);
    &source[start..=start+source[start..].find(';').unwrap()]
}
#[test]
fn ordinary_rearm_includes_zw_waits_and_held_scope_keeps_deadlines(){
    let mut fixture=String::from(SUPPORT);
    fixture.push_str(&format!("\nmod nt_time {{#[derive(Clone,Copy)] pub struct TimeSnapshot {{pub monotonic_100ns:u64}} {} }}\n",
        item(TIME,"pub fn earliest_deadline")));
    fixture.push_str("\nmod timer_deadline {use super::*;\n");
    for sig in ["const QUEUED_WORK_RECEIVE_POLL_INTERVAL_100NS:","static QUEUED_WORK_RECEIVE_POLL_DEADLINE:"]{
        fixture.push_str(scalar(TIMER,sig));fixture.push('\n');
    }
    for sig in ["pub(super) fn arm_queued_work_receive_poll(","fn queued_work_receive_poll_deadline(",
        "pub(super) fn queued_work_receive_poll_wake_due(","pub(super) struct OwnerDeadlines"]{
        fixture.push_str(item(TIMER,sig));fixture.push('\n');
    }
    // The registry itself remains guarded by native_root_polled_owner_registry.
    // Here project only its two scoped Zw fields and the real poll deadline.
    let owners=item(TIMER,"pub(super) unsafe fn owners(");
    for row in ["(owner.hosted_zw_wait, DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT)",
        "(owner.hosted_file_entry_zw_wait, DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT)",
        "(queued_work_receive_poll_deadline(), DELAY_TIMER_SOURCE_QUEUED_WORK_RECEIVE_POLL)"]{
        assert!(owners.contains(row));
    }
    fixture.push_str(r#"
pub(super) const OWNER_COUNT:usize=3;
pub(super) unsafe fn owners(_:nt_time::TimeSnapshot,owner:OwnerDeadlines)->[(Option<u64>,u64);OWNER_COUNT]{
    [(owner.hosted_zw_wait,74),(owner.hosted_file_entry_zw_wait,75),(queued_work_receive_poll_deadline(),46)]
}
}
"#);
    for sig in ["unsafe fn delay_timer_next_deadline(","unsafe fn root_polled_owners("]{
        fixture.push_str(item(MAIN,sig));fixture.push('\n');
    }
    let root=item(MAIN,"unsafe fn root_polled_owners(");
    let explicit=if root.contains("scoped_zw_wait: Option<Option<u64>>"){"Some(Some(5000))"}else{"Some(5000)"};
    fixture.push_str(&format!("\nunsafe fn held(h:&ExecNtHandler,now:nt_time::TimeSnapshot)->[(Option<u64>,u64);3]{{root_polled_owners(h,now,{explicit},Some(6000))}}\n"));
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-zw-root-timer-scope-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let source=dir.join("fixture.rs");let binary=dir.join("fixture-tests");
    std::fs::write(&source,fixture).unwrap();
    let compiled=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(source).arg("-o").arg(&binary).output().unwrap();
    let result=compiled.status.success().then(||Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(dir);
    assert!(compiled.status.success(),"actual root owner fixture compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let result=result.unwrap();
    assert!(result.status.success(),"actual root owner fixture:\n{}\n{}",String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

const SUPPORT:&str=r#"
use std::sync::atomic::{AtomicU64,Ordering};
struct ExecNtHandler {provider_timers:Option<()>,pm:()}
impl ExecNtHandler {
    fn user_timer_next_deadline(&self,_:nt_time::TimeSnapshot)->Option<u64>{None}
    fn job_time_sample_next_deadline(&self)->Option<u64>{None}
}
mod nt_user_host {pub mod dispatcher_deadlines {
    pub struct DispatcherDeadlines;
    impl DispatcherDeadlines {
        pub fn collect(_:Option<u64>,_:Option<&()>,_:crate::nt_time::TimeSnapshot)->Self{Self}
    }
}}
mod spawn_hosts {pub mod shared_ingress {pub mod owner {pub mod runtime {
    pub fn timer_call_next_deadline(_:crate::nt_time::TimeSnapshot)->Option<u64>{None}
}}}}
mod driver_launch {
    pub static WAIT:std::sync::Mutex<Option<(u64,u64)>>=std::sync::Mutex::new(None);
    pub unsafe fn hosted_zw_wait_timer(_:crate::nt_time::TimeSnapshot)->Option<(u64,u64)>{*WAIT.lock().unwrap()}
}
mod service_sec_image {
    pub mod component_resume {pub fn next_deadline(_:&())->Option<u64>{None}}
    pub fn root_receive_restore_retry_deadline()->Option<u64>{None}
    pub fn primary_alias_retry_deadline()->Option<u64>{None}
}
mod hosted_spawn_uncertainty {pub fn next_deadline()->Option<u64>{None}}
"#;
const CASES:&str=r#"
fn now(value:u64)->nt_time::TimeSnapshot{nt_time::TimeSnapshot{monotonic_100ns:value}}
#[test]
fn a_finite_wait_arms_the_ordinary_receive(){unsafe{
    let h=ExecNtHandler{provider_timers:None,pm:()};
    assert_eq!(delay_timer_next_deadline(&h,now(1000)),None);
    *driver_launch::WAIT.lock().unwrap()=Some((1500,7));
    assert_eq!(delay_timer_next_deadline(&h,now(1000)),Some((1500,74)));
    *driver_launch::WAIT.lock().unwrap()=None;
}}
#[test]
fn ordinary_receive_poll_is_a_finite_one_shot_independent_of_unrelated_wait(){unsafe{
    let h=ExecNtHandler{provider_timers:None,pm:()};
    timer_deadline::arm_queued_work_receive_poll(1000);
    let due=2_501_000;
    assert_eq!(delay_timer_next_deadline(&h,now(1000)),Some((due,46)));
    timer_deadline::arm_queued_work_receive_poll(2000);
    assert_eq!(delay_timer_next_deadline(&h,now(2000)),Some((due,46)));
    assert_eq!(timer_deadline::queued_work_receive_poll_wake_due(due-1),0);
    assert_eq!(timer_deadline::queued_work_receive_poll_wake_due(due),1);
    assert_eq!(delay_timer_next_deadline(&h,now(due)),None);
    assert_eq!(timer_deadline::queued_work_receive_poll_wake_due(due),0);
}}
#[test]
fn exact_held_queued_and_file_receipts_keep_independent_deadlines(){unsafe{
    let h=ExecNtHandler{provider_timers:None,pm:()};
    let rows=held(&h,now(1000));
    assert_eq!(rows[0],(Some(5000),74));
    assert_eq!(rows[1],(Some(6000),75));
    assert_eq!(nt_time::earliest_deadline(rows),(Some((5000,74))));
}}
"#;
