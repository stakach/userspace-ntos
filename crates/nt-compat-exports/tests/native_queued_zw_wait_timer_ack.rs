//! #895: the selected queued wait's timer notification is still a physical ACK only.
//! Compile the actual notification and ACK bodies with real delivery exclusion and shot
//! authority. The IRQ/device sink may refuse; no WaitWork or other timer fanout is supplied.
use std::process::Command;
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const GATE: &str = include_str!("../../nt-time/src/delivery_gate.rs");
const TIMER: &str = include_str!("../../nt-kernel-exec/src/timer.rs");
const BADGE: &str = include_str!("../../nt-component-suspension/src/badge.rs");
fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start=source.find(signature).expect(signature);
    let open=start+source[start..].find('{').unwrap();
    let mut depth=0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth+=1,
            b'}' => { depth-=1; if depth==0 { return &source[start..=open+offset]; } }
            _=>{}
        }
    }
    panic!("unterminated {signature}");
}
fn constant<'a>(source: &'a str, signature: &str) -> &'a str {
    let start=source.find(signature).expect(signature);
    let end=start+source[start..].find(';').unwrap()+1;
    &source[start..end]
}
#[test]
fn actual_queued_notification_ack_never_admits_a_semantic_wait() {
    let mut fixture=String::from(SUPPORT);
    fixture.push_str("\nmod gate {\n");
    fixture.push_str(&GATE[..GATE.find("#[cfg(test)]").unwrap()]);
    fixture.push_str("\n}\n");
    for name in ["pub const PIT_INPUT_HZ:", "const HUNDRED_NS_PER_SECOND:", "const PIT_MAX_TICKS:"] {
        fixture.push_str(constant(TIMER,name));fixture.push('\n');
    }
    for name in ["pub struct PitOneShot {", "pub fn pit_oneshot_for_deadline(",
        "pub const fn pit_oneshot_covers_deadline(", "pub struct PitOneShotAuthority {",
        "impl PitOneShotAuthority {", "fn div_ceil_u128("] {
        fixture.push_str(item(TIMER,name));fixture.push('\n');
    }
    fixture.push_str(constant(BADGE,"pub const TIMER_BADGE:"));fixture.push('\n');
    fixture.push_str(constant(BADGE,"pub const IRQ_BADGE:"));fixture.push('\n');
    fixture.push_str(item(MAIN,"pub(crate) const fn badge_has_delay_timer("));fixture.push('\n');
    fixture.push_str(item(MAIN,"unsafe fn ack_parked_queued_callback_timer("));fixture.push('\n');
    fixture.push_str(item(SERVICE,"unsafe fn service_parked_queued_callback_notification("));fixture.push('\n');
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-queued-zw-timer-ack-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input=dir.join("fixture.rs");let binary=dir.join("fixture-tests");
    std::fs::write(&input,fixture).unwrap();
    let compiled=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(input).arg("-o").arg(&binary).output().unwrap();
    let run=compiled.status.success().then(||Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(dir);
    assert!(compiled.status.success(),"queued timer ACK fixture compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let run=run.unwrap();
    assert!(run.status.success(),"queued timer ACK fixture:\n{}\n{}",String::from_utf8_lossy(&run.stdout),String::from_utf8_lossy(&run.stderr));
}
const SUPPORT:&str=r#"
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
static TIMER_DELIVERY_GATE:gate::TimerDeliveryGate=gate::TimerDeliveryGate::new();
static LAST_REARM_AUTHORITY:PitOneShotAuthority=PitOneShotAuthority::new();
static LAST_REARM_SOURCE:AtomicU64=AtomicU64::new(0);
static TIMER_TICKS_SEEN:AtomicU64=AtomicU64::new(0);
static DELAY_TIMER_IRQ_STATE:AtomicU64=AtomicU64::new(1);
static ACK_FAIL:AtomicBool=AtomicBool::new(false);
const DELAY_TIMER_BADGE:u64=TIMER_BADGE;
static EVENTS:std::sync::Mutex<Vec<&'static str>>=std::sync::Mutex::new(Vec::new());
mod nt_status {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct NtStatus(pub u32);
    impl NtStatus { pub const DEVICE_BUSY:Self=Self(1); }
}
mod driver_launch {
    use super::*;
    pub fn latch_hosted_irq_badge(_:u64)->u64 {
        EVENTS.lock().unwrap().push("latch");0
    }
    pub fn drain_pending_hosted_irqs()->u64 {
        EVENTS.lock().unwrap().push("irq");0
    }
}
fn delay_timer_ack_irq()->Result<(),nt_status::NtStatus>{
    assert!(TIMER_DELIVERY_GATE.is_active(),"actual physical ACK requires delivery authority");
    assert!(!LAST_REARM_AUTHORITY.is_armed(),"the delivered shot must already be invalidated");
    EVENTS.lock().unwrap().push("ack");
    if ACK_FAIL.load(Ordering::Relaxed){Err(nt_status::NtStatus(2))}else{Ok(())}
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn init(source:u64){
    LAST_REARM_AUTHORITY.publish(1500);
    LAST_REARM_SOURCE.store(source,Ordering::Relaxed);
    TIMER_TICKS_SEEN.store(0,Ordering::Relaxed);
    ACK_FAIL.store(false,Ordering::Relaxed);
    EVENTS.lock().unwrap().clear();
}
fn events()->Vec<&'static str>{EVENTS.lock().unwrap().clone()}
"#;
const CASES:&str=r#"
#[test]
fn exact_queued_timer_ack_carries_no_semantic_fanout(){unsafe{
    for source in [74,9,71] {
        init(source);
        assert_eq!(service_parked_queued_callback_notification(TIMER_BADGE|IRQ_BADGE|1),Ok(()));
        assert_eq!(events(),vec!["latch","irq","ack"]);
        assert!(!LAST_REARM_AUTHORITY.is_armed());
        assert_eq!(LAST_REARM_AUTHORITY.physical_wake_100ns(),1500);
        assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),1);
        assert!(!TIMER_DELIVERY_GATE.is_active());
    }
}}
#[test]
fn busy_gate_has_no_physical_ack_or_shot_retirement(){unsafe{
    init(74);
    let guard=TIMER_DELIVERY_GATE.try_enter().unwrap();
    assert_eq!(service_parked_queued_callback_notification(TIMER_BADGE),Err(nt_status::NtStatus::DEVICE_BUSY));
    assert_eq!(events(),vec!["latch","irq"]);
    assert!(LAST_REARM_AUTHORITY.is_armed());
    assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),0);
    assert!(TIMER_DELIVERY_GATE.is_active());
    drop(guard);
    assert!(!TIMER_DELIVERY_GATE.is_active());
}}
#[test]
fn uncertain_physical_ack_returns_failure_without_an_extra_wait_effect(){unsafe{
    init(74);
    ACK_FAIL.store(true,Ordering::Relaxed);
    assert_eq!(service_parked_queued_callback_notification(TIMER_BADGE),Err(nt_status::NtStatus(2)));
    assert_eq!(events(),vec!["latch","irq","ack"]);
    assert!(!LAST_REARM_AUTHORITY.is_armed());
    assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),1);
    assert!(!TIMER_DELIVERY_GATE.is_active());
}}
#[test]
fn irq_only_does_not_consume_a_timer_shot(){unsafe{
    init(74);
    assert_eq!(service_parked_queued_callback_notification(IRQ_BADGE|1),Ok(()));
    assert_eq!(events(),vec!["latch","irq"]);
    assert!(LAST_REARM_AUTHORITY.is_armed());
    assert_eq!(TIMER_TICKS_SEEN.load(Ordering::Relaxed),0);
}}
"#;
