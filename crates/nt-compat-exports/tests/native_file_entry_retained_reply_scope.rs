//! #895: a File-held root receive may retain an exact semantic wait after ACK
//! or uncertain Reply entry. The observation grants no Reply or resume authority.
use std::process::Command;
const SERVICE:&str=include_str!("../../../components/ntos-executive/src/component_ingress_services.rs");
fn item<'a>(source:&'a str,declaration:&str)->&'a str {
    let start=source.find(declaration).expect(declaration);
    let end=start+source[start..].find("\n}").expect(declaration)+2;
    &source[start..end]
}
#[test]
fn actual_retained_reply_scope_is_distinct_from_send_eligibility() {
    let mut fixture=String::from(SUPPORT);
    for decl in ["enum WaitPhase {","enum WaitKind {","pub(crate) unsafe fn parked_service_wait_identity(",
        "pub(crate) unsafe fn acknowledged_service_wait_identity("] {
        if decl.starts_with("enum ") { fixture.push_str("#[derive(Clone,Copy,PartialEq,Eq)]\n"); }
        fixture.push_str(item(SERVICE,decl));
        fixture.push('\n');
    }
    if SERVICE.contains("pub(crate) unsafe fn retained_service_wait_current_exact(") {
        fixture.push_str(item(SERVICE,"pub(crate) unsafe fn retained_service_wait_current_exact("));
        fixture.push_str(r#"
unsafe fn retained(r:PeerRoute,d:LaneDispatchIdentity,p:u64,t:u64)->Result<bool,Error>{
    retained_service_wait_current_exact(r,d,p,t)
}
"#);
    } else {
        // The existing actual selectors cover Parked and acknowledged only.
        // They cannot establish the intermediate retained-but-uncertain phase.
        fixture.push_str(r#"
unsafe fn retained(r:PeerRoute,d:LaneDispatchIdentity,p:u64,t:u64)->Result<bool,Error>{
    Ok(parked_service_wait_identity(r,d)?==Some((p,t))
        || acknowledged_service_wait_identity(r,d)?==Some((p,t)))
}
"#);
    }
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-file-retained-reply-scope-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let src=dir.join("fixture.rs");let bin=dir.join("fixture-tests");
    std::fs::write(&src,fixture).unwrap();
    let built=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(src).arg("-o").arg(&bin).output().unwrap();
    let run=built.status.success().then(||Command::new(&bin).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(dir);
    assert!(built.status.success(),"retained wait scope compile:\n{}",String::from_utf8_lossy(&built.stderr));
    let run=run.unwrap();
    assert!(run.status.success(),"retained wait scope fixture:\n{}\n{}",String::from_utf8_lossy(&run.stdout),String::from_utf8_lossy(&run.stderr));
}
const SUPPORT:&str=r#"
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct PeerRoute(u64);
struct Identity { lane:u64 }
impl PeerRoute{fn identity(self)->Identity{Identity{lane:self.0}}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct LaneDispatchIdentity(u64);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error { Admission }
mod nt_component_suspension {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum LanePhase { Suspended, Running }
}
use nt_component_suspension::LanePhase;
const ROUTE:PeerRoute=PeerRoute(7);
const DISPATCH:LaneDispatchIdentity=LaneDispatchIdentity(81);
const REPLY:u64=81955;
const TOKEN:u64=114;
struct Live { dispatch:LaneDispatchIdentity,reply:u64,top:Option<u64>,phase:LanePhase }
static mut LIVE:Live=Live{dispatch:DISPATCH,reply:REPLY,top:Some(TOKEN),phase:LanePhase::Suspended};
#[derive(Clone,Copy)]
struct Wait {kind:WaitKind,route:PeerRoute,dispatch:LaneDispatchIdentity,reply:u64,token:u64,phase:WaitPhase}
static mut WAITS:Vec<Wait>=Vec::new();
fn dispatch(route:PeerRoute)->Result<LaneDispatchIdentity,Error>{
    if route!=ROUTE{return Err(Error::Admission);}unsafe{Ok(LIVE.dispatch)}
}
fn current_reply(route:PeerRoute)->Result<u64,Error>{
    if route!=ROUTE{return Err(Error::Admission);}unsafe{Ok(LIVE.reply)}
}
struct Lanes;
fn lanes()->Lanes{Lanes}
impl Lanes{
    fn phase(&self,lane:u64)->Result<LanePhase,()>{if lane!=ROUTE.0{return Err(());}unsafe{Ok(LIVE.phase)}}
    fn external_top(&self,lane:u64)->Result<Option<u64>,()>{if lane!=ROUTE.0{return Err(());}unsafe{Ok(LIVE.top)}}
}
"#;
const CASES:&str=r#"
unsafe fn init(phase:WaitPhase,kind:WaitKind){
    LIVE=Live{dispatch:DISPATCH,reply:REPLY,top:Some(TOKEN),phase:LanePhase::Suspended};
    WAITS=vec![Wait{kind,route:ROUTE,dispatch:DISPATCH,reply:REPLY,token:TOKEN,phase}];
}
unsafe fn exact()->bool{retained(ROUTE,DISPATCH,REPLY,TOKEN).unwrap_or(false)}
#[test]
fn parked_acknowledged_and_uncertain_retained_rows_each_keep_scope(){unsafe{
    for phase in [WaitPhase::Parked,WaitPhase::Acknowledged,WaitPhase::ReplyEntered]{
        init(phase,WaitKind::RetainedSemantic);
        assert!(exact(),"exact retained semantic row must preserve receive authority");
        assert_eq!(parked_service_wait_identity(ROUTE,DISPATCH).unwrap().is_some(),phase==WaitPhase::Parked);
        assert_eq!(acknowledged_service_wait_identity(ROUTE,DISPATCH).unwrap().is_some(),phase==WaitPhase::Acknowledged);
    }
}}
#[test]
fn foreign_reply_dispatch_token_or_lane_excludes_retained_scope(){unsafe{
    for phase in [WaitPhase::Parked,WaitPhase::Acknowledged,WaitPhase::ReplyEntered]{
        init(phase,WaitKind::RetainedSemantic);
        for (r,d,p,t) in [(PeerRoute(8),DISPATCH,REPLY,TOKEN),(ROUTE,LaneDispatchIdentity(82),REPLY,TOKEN),
            (ROUTE,DISPATCH,REPLY+1,TOKEN),(ROUTE,DISPATCH,REPLY,TOKEN+1)]{
            assert!(!retained(r,d,p,t).unwrap_or(false));
        }
        LIVE.reply+=1;assert!(!exact());
        LIVE.reply=REPLY;LIVE.top=Some(TOKEN+1);assert!(!exact());
        LIVE.top=Some(TOKEN);LIVE.phase=LanePhase::Running;assert!(!exact());
    }
}}
#[test]
fn ordinary_nonretained_or_duplicate_row_does_not_authorize_file_scope(){unsafe{
    init(WaitPhase::Parked,WaitKind::Ordinary);assert!(!exact());
    init(WaitPhase::Parked,WaitKind::RetainedSemantic);
    WAITS.push(WAITS[0]);assert!(!exact());
    init(WaitPhase::ReplyEntered,WaitKind::RetainedSemantic);
    WAITS.push(Wait{token:TOKEN+1,..WAITS[0]});assert!(!exact());
}}
#[test]
fn entering_cancelled_resumed_or_retired_wait_never_claims_receive_scope(){unsafe{
    for phase in [WaitPhase::Entering,WaitPhase::Cancelled,WaitPhase::Resumed,
        WaitPhase::CompletedAcknowledged,WaitPhase::StoppedAcknowledged,WaitPhase::Finished]{
        init(phase,WaitKind::RetainedSemantic);assert!(!exact());
    }
    init(WaitPhase::Parked,WaitKind::RetainedSemantic);WAITS.clear();assert!(!exact());
}}
"#;
