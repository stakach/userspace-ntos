//! #721: run the actual ordered filter drive/phase logic through explicit physical
//! projection, pump, ledger and rollback sinks. No synthetic native entry is asserted.
use std::process::Command;
const SOURCE: &str = include_str!("../../../components/ntos-executive/src/hosted_upper_filter_add_device.rs");

fn body(source: &str, marker: &str) -> String {
    let start = source.find(marker).expect(marker);
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 { return source[start..=open+offset].to_owned(); }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}
#[test]
fn actual_upper_filter_drive_keeps_the_exact_phase_and_bank() {
    let start=SOURCE.find("enum ActivePhase {").unwrap();
    let end=start+SOURCE[start..].find("\nimpl UpperFilterAttachContinuation {").unwrap();
    let owner=&SOURCE[start..end];
    let mut methods=String::new();
    for marker in ["fn projection_pump_phase(", "fn projection_terminal_phase(",
        "fn pump_phase(", "fn store_pump_progress(", "unsafe fn resume_pump_phase(",
        "unsafe fn mark_terminal_failure(", "unsafe fn block_unsettled(", "unsafe fn drive(mut self)"] {
        if SOURCE.contains(marker) { methods.push_str(&body(SOURCE,marker)); methods.push('\n'); }
    }
    let fixture=format!("{SUPPORT}\n{owner}\nimpl UpperFilterAttachContinuation {{\n{METHODS}\n{methods}\n}}\n{CASES}");
    let dir=std::env::temp_dir().join(format!("ntos-721-upper-filter-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input=dir.join("fixture.rs"); let binary=dir.join("fixture-tests");
    std::fs::write(&input,fixture).unwrap();
    let compile=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compile.status.success(),"upper filter fixture compile:\n{}",String::from_utf8_lossy(&compile.stderr));
    let result=Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _=std::fs::remove_dir_all(&dir);
    assert!(result.status.success(),"upper filter fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}
const SUPPORT: &str = r#"
extern crate alloc;
use std::sync::atomic::{AtomicU64,Ordering};
fn get(a:&AtomicU64)->u64 {a.load(Ordering::Relaxed)}
fn set(a:&AtomicU64,n:u64){a.store(n,Ordering::Relaxed)}
fn inc(a:&AtomicU64){a.fetch_add(1,Ordering::Relaxed);}
static PROJECTION_KIND:AtomicU64=AtomicU64::new(0);
static ACCEPTED:AtomicU64=AtomicU64::new(0);
static DISPATCHES:AtomicU64=AtomicU64::new(0);
static RESUMES:AtomicU64=AtomicU64::new(0);
static TRACE40:AtomicU64=AtomicU64::new(0);
static TRACE41:AtomicU64=AtomicU64::new(0);
static MODE:AtomicU64=AtomicU64::new(0);
static ROLLBACK_STAGE:AtomicU64=AtomicU64::new(0);
static BLOCKS:AtomicU64=AtomicU64::new(0);
static RETRIES:AtomicU64=AtomicU64::new(0);
static COMMITS:AtomicU64=AtomicU64::new(0);
static COMMIT_REFUSE:AtomicU64=AtomicU64::new(0);
static READY:AtomicU64=AtomicU64::new(0);
static BANK_RETIRES:AtomicU64=AtomicU64::new(0);
mod allocator { pub fn enter_durable()->(){} }
mod nt_status {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)] pub struct NtStatus(pub u32);
    impl NtStatus { pub const INSUFFICIENT_RESOURCES:Self=Self(0xc000009a); pub fn raw(self)->u32 { self.0 } }
}
use nt_status::NtStatus;
mod nt_pnp_manager {
    #[derive(Clone,Copy)] pub struct UpperFilterAttachmentKey;
    impl UpperFilterAttachmentKey { pub fn child(self)->Self { self } pub fn pdo_object_id(self)->u64 {55} }
    #[derive(Clone,Copy)] pub struct UpperFilterAttachmentClaim(pub u64);
    impl UpperFilterAttachmentClaim {
        pub fn key(self)->UpperFilterAttachmentKey {UpperFilterAttachmentKey}
        pub fn driver_id(self)->u64 {66}
    }
}
struct Ledger;
static mut LEDGER_FIXTURE:Ledger=Ledger;
fn ledger()->&'static mut Ledger { unsafe { &mut *core::ptr::addr_of_mut!(LEDGER_FIXTURE) } }
impl Ledger {
    fn mark_uncertain(&mut self,_:(),claim:nt_pnp_manager::UpperFilterAttachmentClaim)->Result<(),()> {
        assert_eq!(claim.0,31); Ok(())
    }
}
fn hosted_pnp_manager_mut()->(){}
#[derive(Clone,Copy)] struct DriverInstance;
struct AddDeviceDispatchResult { token:u64 }
struct AddDeviceBanks {held:bool}
impl AddDeviceBanks {
    unsafe fn transfer_to_rollback(&mut self, r:&hosted_add_device_rollback::Reservation)->Result<(),NtStatus> {
        assert_eq!(r.0,77); assert!(self.held); assert_eq!(get(&ROLLBACK_STAGE),1);
        set(&ROLLBACK_STAGE,2); self.held=false; Ok(())
    }
    unsafe fn retire(&mut self)->Result<(),NtStatus> {self.held=false; inc(&BANK_RETIRES); Ok(())}
}
enum ProjectionBankAuthority<'a> {AddDevice(&'a AddDeviceBanks)}
fn assert_bank(bank:ProjectionBankAuthority<'_>){let ProjectionBankAuthority::AddDevice(b)=bank;assert!(b.held);}
mod hosted_upper_filter_projection {
    use super::*;
    #[derive(Clone,Copy,Debug,PartialEq,Eq)] pub enum AliasKind {Pdo,Lower}
    #[derive(Clone,Copy)] pub struct PreparedUpperFilterProjection {pub class_domain:u64,pub pdo_object:u64,pub pdo_registration:u64}
    pub fn prepared()->PreparedUpperFilterProjection {PreparedUpperFilterProjection{class_domain:1,pdo_object:55,pdo_registration:32}}
    pub unsafe fn begin_alias_projection(owner:u64,kind:AliasKind)->Result<(),NtStatus>{
        assert_eq!(owner,19);set(&PROJECTION_KIND,if kind==AliasKind::Pdo{1}else{2});Ok(())
    }
    pub unsafe fn accept_alias_projection(owner:u64,kind:AliasKind,address:u64)->Result<(),NtStatus>{
        assert_eq!(owner,19);assert_eq!(address,0x44);set(&ACCEPTED,if kind==AliasKind::Pdo{1}else{2});Ok(())
    }
    pub unsafe fn finish_prepared(owner:u64)->Result<PreparedUpperFilterProjection,NtStatus>{assert_eq!(owner,19);Ok(prepared())}
    pub unsafe fn begin_local_chain(owner:u64)->Result<(),NtStatus>{assert_eq!(owner,19);Ok(())}
    pub unsafe fn complete_local_chain(owner:u64,address:u64)->Result<(),NtStatus>{assert_eq!((owner,address),(19,0x44));Ok(())}
    pub unsafe fn begin_add_device(owner:u64)->Result<(),NtStatus>{
        assert_eq!(owner,19); assert_eq!(get(&ROLLBACK_STAGE),4);set(&ROLLBACK_STAGE,5);Ok(())
    }
    pub unsafe fn block_uncertain(owner:u64){assert_eq!(owner,19);inc(&BLOCKS);}
}
use hosted_upper_filter_projection::AliasKind;
mod hosted_add_device_rollback {
    use super::*;
    pub struct Reservation(pub u64);
    pub struct AbortReceipt(pub Reservation);
    pub enum AbortProgress {Retired,Retiring(AbortReceipt),Blocked(AbortReceipt)}
    pub unsafe fn reserve(_:usize,domain:u64,pdo:u64,driver:u64)->Result<Reservation,NtStatus>{
        assert_eq!((domain,pdo,driver),(1,55,66));assert_eq!(get(&ROLLBACK_STAGE),0);
        set(&ROLLBACK_STAGE,1);Ok(Reservation(77))
    }
    pub unsafe fn set_pdo(r:&Reservation,pdo:u64,_:bool,registration:Option<u64>){
        assert_eq!((r.0,pdo,registration),(77,55,Some(32)));
        assert_eq!(get(&ROLLBACK_STAGE),2);set(&ROLLBACK_STAGE,3);
    }
    pub unsafe fn begin_dispatch(r:&Reservation){assert_eq!(r.0,77);assert_eq!(get(&ROLLBACK_STAGE),3);set(&ROLLBACK_STAGE,4);}
    pub unsafe fn block(r:Reservation,_:NtStatus){assert_eq!(r.0,77);inc(&BLOCKS);}
    pub unsafe fn abort_owned(r:Reservation)->AbortProgress{assert_eq!(r.0,77);AbortProgress::Retiring(AbortReceipt(r))}
    pub unsafe fn retry_abort_owned(r:AbortReceipt)->AbortProgress{assert_eq!(r.0.0,77);inc(&RETRIES);AbortProgress::Retiring(r)}
    pub unsafe fn commit_banked(r:Reservation)->Result<(),Reservation>{
        assert_eq!(r.0,77);inc(&COMMITS);if get(&COMMIT_REFUSE)!=0{Err(r)}else{Ok(())}
    }
}
fn initial_system_driver_caller()->(){}
fn print_str(_:&[u8]){}
fn print_hex(_:u32){}
fn register_instance_ready(index:usize,value:bool){assert_eq!(index,2);assert!(value);inc(&READY);}
struct AddDevicePumpContinuation { token:u64, child:bool, retry:bool, result:u64, owned:[u8;6544] }
impl AddDevicePumpContinuation {
    fn new(token:u64,child:bool,retry:bool,result:u64)->Self{Self{token,child,retry,result,owned:[0x5a;6544]}}
    fn child_work_ready(&self)->bool{self.child}
    fn retry_without_new_child(&self)->bool{self.retry}
    unsafe fn resume(mut self)->AddDevicePumpProgress{
        assert!(self.retry); assert_eq!(self.owned[0],0x5a);inc(&RESUMES);self.retry=false;
        match self.result {
            0=>AddDevicePumpProgress::RetainedRefusal(self),
            1=>AddDevicePumpProgress::ChildWorkYield(self),
            2=>AddDevicePumpProgress::ProjectionCompleted(Ok(0x44)),
            3=>AddDevicePumpProgress::Completed(Ok(AddDeviceDispatchResult{token:self.token})),
            _=>unreachable!()
        }
    }
}
enum AddDevicePumpProgress {
    Completed(Result<AddDeviceDispatchResult,NtStatus>),
    ProjectionCompleted(Result<u64,NtStatus>),
    ChildWorkYield(AddDevicePumpContinuation),
    RetainedRefusal(AddDevicePumpContinuation),
}
fn progress()->AddDevicePumpProgress {
    inc(&DISPATCHES);
    let token=100+get(&DISPATCHES);
    match get(&MODE) {
        0=>AddDevicePumpProgress::RetainedRefusal(AddDevicePumpContinuation::new(token,false,false,0)),
        1=>AddDevicePumpProgress::ChildWorkYield(AddDevicePumpContinuation::new(token,true,false,0)),
        2=>AddDevicePumpProgress::ProjectionCompleted(Ok(0x44)),
        3=>AddDevicePumpProgress::Completed(Ok(AddDeviceDispatchResult{token})),
        _=>unreachable!()
    }
}
unsafe fn dispatch_pdo_projection_progress(_:usize,_:(),bank:ProjectionBankAuthority<'_>)->AddDevicePumpProgress{
    assert_bank(bank);progress()
}
unsafe fn dispatch_class_lower_alias_progress(_:usize,_:hosted_upper_filter_projection::PreparedUpperFilterProjection,
    _:(),bank:ProjectionBankAuthority<'_>)->AddDevicePumpProgress{
    assert_bank(bank);progress()
}
unsafe fn dispatch_add_device_for_instance_progress(index:usize,_:DriverInstance,pdo:u64,_:())->AddDevicePumpProgress{
    assert_eq!((index,pdo),(2,55));assert_eq!(get(&ROLLBACK_STAGE),5);progress()
}
fn trace_add_device_resume_gate(stage:u64,value:u64){
    if stage==40{set(&TRACE40,value)}else{assert_eq!(stage,41);set(&TRACE41,value)}
}
"#;
const METHODS: &str = r#"
    // Native-plan acquisition and physical dispatch completion are fixture boundaries.
    unsafe fn begin_next(&mut self)->Result<bool,NtStatus>{Ok(false)}
    unsafe fn finish_dispatch(active:&mut ActiveFilter,dispatch:AddDeviceDispatchResult)->Result<(),NtStatus>{
        assert!(dispatch.token!=0);active.transferred=true;Ok(())
    }
"#;
const CASES: &str = r#"
fn reset(){
    for a in [&PROJECTION_KIND,&ACCEPTED,&DISPATCHES,&RESUMES,&TRACE40,&TRACE41,&MODE,&ROLLBACK_STAGE,
        &BLOCKS,&RETRIES,&COMMITS,&COMMIT_REFUSE,&READY,&BANK_RETIRES]{set(a,0);}
}
fn make_owner(phase:ActivePhase,rollback:bool)->UpperFilterAttachContinuation{
    UpperFilterAttachContinuation{
        key:nt_pnp_manager::UpperFilterAttachmentKey,instance_path:"fixture".into(),blocked_claim:None,blocked_plan:false,
        active:Some(Box::new(ActiveFilter{
            claim:nt_pnp_manager::UpperFilterAttachmentClaim(31),owner_id:19,
            prepared:Some(hosted_upper_filter_projection::prepared()),class_instance:1,driver_index:2,
            driver_inst:DriverInstance,rollback:rollback.then_some(hosted_add_device_rollback::Reservation(77)),
            banks:AddDeviceBanks{held:!rollback},transferred:false,phase
        }))
    }
}
fn address(owner:&UpperFilterAttachContinuation)->usize{owner.active.as_deref().unwrap() as *const _ as usize}
fn retained(result:UpperFilterAttachProgress)->UpperFilterAttachContinuation{
    match result{UpperFilterAttachProgress::RetainedRefusal(owner)=>owner,_=>panic!("expected retained owner")}
}
fn yielded(result:UpperFilterAttachProgress)->UpperFilterAttachContinuation{
    match result{UpperFilterAttachProgress::ChildWorkYield(owner)=>owner,_=>panic!("expected child work owner")}
}
fn pump(owner:&UpperFilterAttachContinuation)->&AddDevicePumpContinuation{
    match &owner.active.as_deref().unwrap().phase{
        ActivePhase::PdoProjectionPump(pump)|ActivePhase::LowerProjectionPump(pump)
        |ActivePhase::AliasPump(pump)|ActivePhase::AddDevicePump(pump)=>pump,
        _=>panic!("missing pump")
    }
}
#[test]
fn unchanged_retained_pump_never_enters_or_replays_a_projection() { unsafe {
    reset();
    let owner=make_owner(ActivePhase::PdoProjectionPump(AddDevicePumpContinuation::new(11,true,false,2)),false);
    let addr=address(&owner);
    let one=yielded(owner.drive());assert_eq!(address(&one),addr);assert_eq!(pump(&one).token,11);
    let two=yielded(one.drive());assert_eq!(address(&two),addr);assert_eq!(pump(&two).token,11);
    assert_eq!(get(&TRACE40),6);assert_eq!(get(&TRACE41),0);
    assert_eq!((get(&DISPATCHES),get(&RESUMES)),(0,0));
    for phase in [
        ActivePhase::LowerProjectionPump(AddDevicePumpContinuation::new(12,false,false,2)),
        ActivePhase::AliasPump(AddDevicePumpContinuation::new(13,false,false,2)),
        ActivePhase::AddDevicePump(AddDevicePumpContinuation::new(14,false,false,3))
    ] {
        let owner=make_owner(phase,false);let addr=address(&owner);let token=pump(&owner).token;
        let refused=retained(owner.drive());assert_eq!(address(&refused),addr);assert_eq!(pump(&refused).token,token);
    }
    assert_eq!((get(&DISPATCHES),get(&RESUMES)),(0,0));
} }
#[test]
fn exact_resume_classifies_child_receipt_before_retained_variant() { unsafe {
    reset();
    let owner=make_owner(ActivePhase::AliasPump(AddDevicePumpContinuation::new(21,true,true,0)),false);
    let addr=address(&owner);let owner=yielded(owner.drive());
    assert_eq!(address(&owner),addr);assert_eq!(pump(&owner).token,21);
    assert_eq!(get(&TRACE40),13);assert_eq!(get(&TRACE41),4);
    assert_eq!((get(&DISPATCHES),get(&RESUMES)),(0,1));
} }
#[test]
fn valid_projection_terminal_advances_only_the_next_ordered_alias() { unsafe {
    reset();
    let owner=make_owner(ActivePhase::PdoProjectionPump(AddDevicePumpContinuation::new(22,false,true,2)),false);
    let addr=address(&owner);let owner=retained(owner.drive());
    assert_eq!(address(&owner),addr);assert_eq!(get(&ACCEPTED),1);
    assert_eq!(get(&PROJECTION_KIND),2);
    assert!(matches!(&owner.active.as_ref().unwrap().phase,ActivePhase::LowerProjectionPump(_)));
    assert_eq!((get(&DISPATCHES),get(&RESUMES)),(1,1));
} }
#[test]
fn wrong_terminal_kind_remains_blocked_without_a_later_effect() { unsafe {
    reset();
    let owner=make_owner(ActivePhase::PdoProjectionPump(AddDevicePumpContinuation::new(23,false,true,3)),false);
    let addr=address(&owner);let owner=retained(owner.drive());
    assert_eq!(address(&owner),addr);
    assert!(matches!(&owner.active.as_ref().unwrap().phase,ActivePhase::Blocked));
    assert_eq!(get(&ACCEPTED),0);assert_eq!(get(&DISPATCHES),0);assert_eq!(get(&RESUMES),1);
    let owner=make_owner(ActivePhase::AddDevicePump(AddDevicePumpContinuation::new(24,false,true,2)),true);
    let addr=address(&owner);let owner=retained(owner.drive());
    assert_eq!(address(&owner),addr);
    assert!(matches!(&owner.active.as_ref().unwrap().phase,ActivePhase::Blocked));
    assert_eq!(owner.active.as_ref().unwrap().rollback.as_ref().unwrap().0,77);
    assert_eq!(get(&COMMITS),0);assert_eq!(get(&READY),0);
} }
#[test]
fn new_native_add_device_retains_its_reserved_bank_and_reply_before_yield() { unsafe {
    reset();set(&MODE,1);
    let owner=make_owner(ActivePhase::AddDeviceReady,false);let addr=address(&owner);
    let owner=yielded(owner.drive());
    assert_eq!(address(&owner),addr);
    assert_eq!(get(&ROLLBACK_STAGE),5);assert_eq!(get(&DISPATCHES),1);
    let active=owner.active.as_ref().unwrap();
    assert!(!active.banks.held);assert_eq!(active.rollback.as_ref().unwrap().0,77);
    assert!(matches!(&active.phase,ActivePhase::AddDevicePump(p) if p.token==101));
    assert_eq!(get(&COMMITS),0);assert_eq!(get(&READY),0);
} }
#[test]
fn terminal_error_and_commit_refusal_keep_exact_rollback_until_settled() { unsafe {
    reset();
    let status=NtStatus(0xc0000001);
    let owner=make_owner(ActivePhase::AddDeviceTerminal(Err(status)),true);
    let addr=address(&owner);let owner=retained(owner.drive());
    assert_eq!(address(&owner),addr);
    let active=owner.active.as_ref().unwrap();
    assert!(active.rollback.is_none());
    assert!(matches!(&active.phase,ActivePhase::AbortPending(s,receipt) if *s==status && receipt.0.0==77));
    assert_eq!(get(&RETRIES),1);assert_eq!(get(&READY),0);
    assert_eq!(get(&COMMITS),0);

    reset();set(&COMMIT_REFUSE,1);
    let owner=make_owner(ActivePhase::Finalized(Ok(())),true);let addr=address(&owner);
    let owner=retained(owner.drive());assert_eq!(address(&owner),addr);
    assert_eq!(owner.active.as_ref().unwrap().rollback.as_ref().unwrap().0,77);
    assert!(matches!(&owner.active.as_ref().unwrap().phase,ActivePhase::Finalized(Ok(()))));
    assert_eq!(get(&BANK_RETIRES),0);assert_eq!(get(&READY),0);
    set(&COMMIT_REFUSE,0);
    assert!(matches!(owner.drive(),UpperFilterAttachProgress::Completed(Ok(()))));
    assert_eq!(get(&COMMITS),2);assert_eq!(get(&BANK_RETIRES),1);assert_eq!(get(&READY),1);
} }
"#;
