//! The actual GUI resume orchestration, with native effects and durable owner calls
//! replaced by strict identity/ordering sinks. Large payload layout is gated separately.
use std::process::Command;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/component_resume_maintenance.rs");

fn body(signature: &str) -> &str {
    let start = SOURCE.find(signature).expect(signature);
    let end = SOURCE[start..].find("\n}\n").expect("function end") + start + 2;
    &SOURCE[start..end]
}

#[test]
fn actual_gui_resume_preserves_return_custody_and_no_effect_refusals() {
    let mut fixture = SUPPORT.to_owned();
    for signature in [
        "enum RootMaintenanceStep {",
        "impl From<RootMaintenanceResumeOutcome> for RootMaintenanceStep {",
        "unsafe fn resume_gui_capture(",
        "unsafe fn resume_gui_reply(",
        "enum GuiReturnKind {",
        "unsafe fn finish_gui_pump(",
    ] {
        if SOURCE.contains(signature) {
            fixture.push_str(body(signature));
            fixture.push('\n');
        }
    }
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!(
        "ntos-gui-resume-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-test");
    std::fs::write(&input, fixture).unwrap();
    let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(output.status.success(), "compile actual GUI resume:\n{}", String::from_utf8_lossy(&output.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(), "GUI resume:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::cell::RefCell;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootMaintenanceResumeOutcome { DeferredRetry, RetainedFailure, Advanced }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind { Capture, Reply }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure { None, Owner, Busy, Identity, ForeignPage, Uncertain, Store }
struct Case {
    kind: Kind,
    failure: Failure,
    events: Vec<&'static str>,
}
thread_local! { static CASE: RefCell<Case> = RefCell::new(Case {kind: Kind::Capture, failure: Failure::None, events: Vec::new()}); }
fn event(value: &'static str) { CASE.with_borrow_mut(|c| c.events.push(value)); }
fn failure() -> Failure { CASE.with_borrow(|c| c.failure) }
fn kind() -> Kind { CASE.with_borrow(|c| c.kind) }
use root_maintenance_owner::RootMaintenanceTicket;
use spawn_hosts::{PumpChannel, PumpResult};
use win32k_glue::{PendingRootMaintenanceDispatch, RootMaintenancePumpReturn, Snapshot};
const TICKET: RootMaintenanceTicket = RootMaintenanceTicket { dispatch: 19 };
const PENDING: PendingRootMaintenanceDispatch = PendingRootMaintenanceDispatch(63);
const SNAPSHOT: Snapshot = Snapshot {
    channel: PumpChannel {reply_cap: 41, discriminator: 72},
    pump: PumpResult {reply_cap: 41, discriminator: 99},
};
fn assert_ticket(ticket: RootMaintenanceTicket) { assert_eq!(ticket,TICKET); }
fn trace_root_refusal(ticket: RootMaintenanceTicket, stage: &[u8], detail: u64) {
    assert_ticket(ticket); assert_eq!(detail, 0);
    let expected = match (kind(),failure()) {
        (Kind::Capture,Failure::Owner) => b"gui-capture-owner".as_slice(),
        (Kind::Capture,Failure::ForeignPage) => b"gui-capture-foreign-page".as_slice(),
        (Kind::Capture,Failure::Uncertain) => b"gui-capture-uncertain".as_slice(),
        (Kind::Reply,Failure::Owner) => b"gui-reply-owner".as_slice(),
        (Kind::Reply,Failure::Identity) => b"gui-reply-identity".as_slice(),
        (Kind::Reply,Failure::ForeignPage) => b"gui-reply-foreign-page".as_slice(),
        (Kind::Reply,Failure::Uncertain) => b"gui-reply-uncertain".as_slice(),
        other => panic!("unexpected trace: {other:?}"),
    };
    assert_eq!(stage,expected); event("trace");
}
mod spawn_hosts {
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct PumpChannel { pub reply_cap:u64, pub discriminator:u64 }
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct PumpResult { pub reply_cap:u64, pub discriminator:u64 }
    pub struct GuiCopyoutReplyClaim(u64);
    pub enum GuiCopyoutClaimError { BusyNoEffect, InvalidIdentity }
    pub unsafe fn claim_gui_copyout_reply(channel:&PumpChannel,pump:&PumpResult,dispatch:u64)
        -> Result<GuiCopyoutReplyClaim,GuiCopyoutClaimError>
    {
        assert_eq!(*channel,SNAPSHOT.channel); assert_eq!(*pump,SNAPSHOT.pump);
        assert_eq!(dispatch,TICKET.dispatch); assert_eq!(kind(),Kind::Reply); event("claim");
        match failure() {
            Failure::Busy => Err(GuiCopyoutClaimError::BusyNoEffect),
            Failure::Identity => Err(GuiCopyoutClaimError::InvalidIdentity),
            _ => Ok(GuiCopyoutReplyClaim(dispatch)),
        }
    }
    impl GuiCopyoutReplyClaim { pub fn validate(self) { assert_eq!(self.0,TICKET.dispatch); } }
}
mod win32k_glue {
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct PendingRootMaintenanceDispatch(pub u64);
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct Snapshot { pub channel:PumpChannel, pub pump:PumpResult }
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub enum RootMaintenancePagePhase { Active }
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct RootMaintenancePumpReturn { pub reply_cap:u64, pub discriminator:u64 }
    pub enum RootGuiCaptureError { ForeignPage, Uncertain }
    pub enum RootGuiReplyError { ForeignPage, Uncertain }
    pub unsafe fn resume_root_maintenance_gui_copyout_capture(snapshot:Snapshot)
        -> Result<Option<PumpResult>, RootGuiCaptureError>
    {
        assert_eq!(snapshot,SNAPSHOT); assert_eq!(kind(),Kind::Capture); event("capture");
        match failure() {
            Failure::Busy=>Ok(None),
            Failure::ForeignPage=>Err(RootGuiCaptureError::ForeignPage),
            Failure::Uncertain=>Err(RootGuiCaptureError::Uncertain),
            _=>Ok(Some(PumpResult { reply_cap:41, discriminator:101 })),
        }
    }
    pub unsafe fn resume_root_maintenance_gui_copyout_reply(snapshot:Snapshot,claim:spawn_hosts::GuiCopyoutReplyClaim)
        -> Result<PumpResult, RootGuiReplyError>
    {
        assert_eq!(snapshot,SNAPSHOT); assert_eq!(kind(),Kind::Reply); claim.validate(); event("reply");
        match failure() {
            Failure::ForeignPage=>Err(RootGuiReplyError::ForeignPage),
            Failure::Uncertain=>Err(RootGuiReplyError::Uncertain),
            _=>Ok(PumpResult { reply_cap:51, discriminator:102 }),
        }
    }
    pub unsafe fn classify_root_maintenance_returned_pump(
        pending:PendingRootMaintenanceDispatch,pump:PumpResult,channel:PumpChannel,phase:RootMaintenancePagePhase,
    )->RootMaintenancePumpReturn {
        assert_eq!(pending,PENDING); assert_eq!(phase,RootMaintenancePagePhase::Active);
        assert_eq!(channel.discriminator,SNAPSHOT.channel.discriminator);
        assert_eq!(channel.reply_cap,pump.reply_cap);
        assert_eq!(pump.discriminator,if kind()==Kind::Capture {101}else{102});
        event("classify"); RootMaintenancePumpReturn {reply_cap:pump.reply_cap,discriminator:pump.discriminator}
    }
}
mod root_maintenance_owner {
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct RootMaintenanceTicket { pub dispatch:u64 }
    fn begin(ticket:RootMaintenanceTicket,expected:Kind)->Option<Snapshot> {
        assert_ticket(ticket); assert_eq!(kind(),expected); event("begin");
        (failure()!=Failure::Owner).then_some(SNAPSHOT)
    }
    pub unsafe fn begin_gui_capture(ticket:RootMaintenanceTicket)->Option<Snapshot> {begin(ticket,Kind::Capture)}
    pub unsafe fn begin_gui_reply(ticket:RootMaintenanceTicket)->Option<Snapshot> {begin(ticket,Kind::Reply)}
    pub unsafe fn quarantine_gui_result(ticket:RootMaintenanceTicket)->bool {
        assert_ticket(ticket); assert_eq!(failure(),Failure::Owner); event("quarantine"); true
    }
    fn no_effect(ticket:RootMaintenanceTicket,expected:Kind)->bool {
        assert_ticket(ticket); assert_eq!(kind(),expected); assert_eq!(failure(),Failure::Busy);
        event("no-effect"); true
    }
    pub unsafe fn return_gui_capture_no_effect(ticket:RootMaintenanceTicket)->bool {no_effect(ticket,Kind::Capture)}
    pub unsafe fn return_gui_reply_no_effect(ticket:RootMaintenanceTicket)->bool {no_effect(ticket,Kind::Reply)}
    fn fence(ticket:RootMaintenanceTicket,expected:Kind)->bool {
        assert_ticket(ticket); assert_eq!(kind(),expected);
        assert!(matches!(failure(),Failure::Identity|Failure::ForeignPage|Failure::Uncertain));
        event("fence"); true
    }
    pub unsafe fn fence_gui_capture(ticket:RootMaintenanceTicket)->bool {fence(ticket,Kind::Capture)}
    pub unsafe fn fence_gui_reply(ticket:RootMaintenanceTicket)->bool {fence(ticket,Kind::Reply)}
    fn validate_return(returned:RootMaintenancePumpReturn) {
        let expected=if kind()==Kind::Capture { (41,101) } else { (51,102) };
        assert_eq!((returned.reply_cap,returned.discriminator),expected);
    }
    fn finish(ticket:RootMaintenanceTicket,returned:RootMaintenancePumpReturn,expected:Kind)
        -> Result<RootMaintenanceTicket,RootMaintenancePumpReturn>
    {
        assert_ticket(ticket); assert_eq!(kind(),expected); validate_return(returned); event("finish");
        if failure()==Failure::Store {Err(returned)} else {Ok(ticket)}
    }
    pub unsafe fn finish_gui_capture(ticket:RootMaintenanceTicket,returned:RootMaintenancePumpReturn)
        -> Result<RootMaintenanceTicket,RootMaintenancePumpReturn> {finish(ticket,returned,Kind::Capture)}
    pub unsafe fn finish_gui_reply(ticket:RootMaintenanceTicket,returned:RootMaintenancePumpReturn)
        -> Result<RootMaintenanceTicket,RootMaintenancePumpReturn> {finish(ticket,returned,Kind::Reply)}
    pub unsafe fn retain_refused_result(ticket:RootMaintenanceTicket,returned:RootMaintenancePumpReturn)->bool {
        assert_ticket(ticket); assert_eq!(failure(),Failure::Store); validate_return(returned);
        event("retain"); true
    }
}
"#;

const CASES: &str = r#"
#[test]
fn actual_gui_resume_controls() {
    use Failure::*; use Kind::*; use RootMaintenanceResumeOutcome::*;
    for (kind,fail,expected,events) in [
        (Capture,None,Advanced,&["begin","capture","classify","finish"][..]),
        (Capture,Owner,RetainedFailure,&["begin","quarantine","trace"]),
        (Capture,Busy,DeferredRetry,&["begin","capture","no-effect"]),
        (Capture,ForeignPage,RetainedFailure,&["begin","capture","fence","trace"]),
        (Capture,Uncertain,RetainedFailure,&["begin","capture","fence","trace"]),
        (Capture,Store,RetainedFailure,&["begin","capture","classify","finish","retain"]),
        (Reply,None,Advanced,&["begin","claim","reply","classify","finish"]),
        (Reply,Owner,RetainedFailure,&["begin","quarantine","trace"]),
        (Reply,Busy,DeferredRetry,&["begin","claim","no-effect"]),
        (Reply,Identity,RetainedFailure,&["begin","claim","fence","trace"]),
        (Reply,ForeignPage,RetainedFailure,&["begin","claim","reply","fence","trace"]),
        (Reply,Uncertain,RetainedFailure,&["begin","claim","reply","fence","trace"]),
        (Reply,Store,RetainedFailure,&["begin","claim","reply","classify","finish","retain"]),
    ] {
        CASE.with_borrow_mut(|c| *c=Case{kind,failure:fail,events:Vec::new()});
        let actual=unsafe {match kind {
            Capture=>resume_gui_capture(TICKET,&PENDING),
            Reply=>resume_gui_reply(TICKET,&PENDING),
        }};
        let actual=match actual {
            RootMaintenanceStep::Advanced(ticket)=>{assert_ticket(ticket); Advanced},
            RootMaintenanceStep::Finished(outcome)=>outcome,
        };
        assert_eq!(actual,expected,"{kind:?}/{fail:?}");
        CASE.with_borrow(|c| assert_eq!(c.events.as_slice(),events,"{kind:?}/{fail:?}"));
    }
}
"#;
