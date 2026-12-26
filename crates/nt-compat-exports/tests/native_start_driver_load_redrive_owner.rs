//! #721: execute the actual START-load owner states, root redrive and generation-exact
//! publication table around physical reply and typed provider-poll sinks.
use std::process::Command;
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TABLE: &str = include_str!("../../nt-driver-start/src/lib.rs");

fn slice<'a>(source: &'a str, first: &str, last: &str) -> &'a str {
    let start = source.find(first).unwrap();
    let end = start + source[start..].find(last).unwrap();
    &source[start..end]
}
fn body(source: &str, marker: &str) -> String {
    let start = source.find(marker).expect(marker);
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 { return source[start..=open + offset].to_owned(); }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

#[test]
fn native_start_driver_load_redrive_preserves_owned_cells() {
    let actual_table = slice(TABLE,
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct PendingOperationReservation",
        "\n#[cfg(test)]");
    let owners = slice(MAIN, "enum PendingDriverStartTransfer {", "\nstruct PendingStartSyscallReply");
    let published = slice(SERVICE, "#[derive(Clone, Copy)]\nenum StartPublishedOwner {",
        "\nunsafe fn pending_pnp_operation_transfer(");
    let transfer = body(SERVICE, "unsafe fn pending_driver_start_transfer(");
    let mut redrive = body(SERVICE, "unsafe fn pending_start_driver_load_redrive_all(");
    // The outlined owner/transfer helpers, when present, still execute actual source.
    for marker in ["unsafe fn redrive_start_load_transfer(",
        "unsafe fn redrive_start_load_consuming("] {
        if SERVICE.contains(marker) { redrive.push_str(&body(SERVICE,marker)); }
    }
    let source = format!("mod nt_driver_start {{ {actual_table} }}\n{SUPPORT}\n{owners}\n{published}\n{transfer}\n{redrive}\n{CASES}");
    let dir = std::env::temp_dir().join(format!("ntos-721-driver-load-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let result = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(result.status.success(), "START-load fixture compile:\n{}", String::from_utf8_lossy(&result.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(), "START-load ownership fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
extern crate alloc;
use std::{alloc::{GlobalAlloc, Layout, System}, cell::Cell};
use nt_driver_start::{PendingOperationReservation, PendingOperationTable};
use nt_pnp_manager::StartDeviceRequestIdentity as Request;
thread_local! { static ALLOCATIONS: Cell<usize> = const { Cell::new(0) }; }
struct CountAllocator;
#[global_allocator]
static ALLOCATOR: CountAllocator = CountAllocator;
unsafe impl GlobalAlloc for CountAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count|count.set(count.get()+1));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe { System.dealloc(ptr,layout) } }
}
mod nt_pnp_manager { #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct StartDeviceRequestIdentity(pub u64); }
mod driver_launch { pub struct PendingDriverOperation(pub u64); }
mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct RootReplyIdentity(pub u64);
}
/// The root's selected Reply, and whether it is free for the next receive.
mod root_reply_park {
    use std::cell::Cell;
    use super::nt_component_suspension::RootReplyIdentity;
    thread_local! { pub static CURRENT: Cell<(u64,bool)> = const { Cell::new((0,false)) }; }
    pub unsafe fn current_receive_authority(retained:RootReplyIdentity)->Option<u64> {
        let (current,free)=CURRENT.with(Cell::get);
        (free && current!=retained.0).then_some(current)
    }
}
struct DriverServiceLaunchSpec(u64);
struct OwnedHostedPnpStartBatch { tag:u64, body:[u8;28_896] }
impl OwnedHostedPnpStartBatch {
    fn new(tag:u64)->Self { Self {tag,body:[0x5a;28_896]} }
}
struct PendingDriverStart {
    batch: OwnedHostedPnpStartBatch,
    reservation: PendingOperationReservation,
    owner: PendingDriverStartOwner,
}
enum PendingDriverStartOwner { User { request: Option<Request>, reply: Option<PendingStartSyscallReply> } }
struct PendingStartSyscallReply {
    slot:usize, token:u64, reply_identity:nt_component_suspension::RootReplyIdentity, receive_detached:bool, send_attempted:bool,
    send_succeeded:bool, abandoned:bool, delivery_retired:bool, selector_ready:bool,
    retire_ready:bool, send_ready:bool,
}
impl PendingStartSyscallReply {
    fn new(slot:usize,token:u64)->Self { Self {slot,token,
        reply_identity:nt_component_suspension::RootReplyIdentity(token),receive_detached:true,send_attempted:false,
        send_succeeded:false,abandoned:false,delivery_retired:false,selector_ready:true,retire_ready:true,send_ready:true} }
    unsafe fn publish_selector(&mut self)->bool {
        if self.selector_ready { self.receive_detached=true; true } else { false }
    }
    unsafe fn retire_delivery(&mut self) {
        if self.receive_detached && self.retire_ready { self.delivery_retired=true; }
    }
    unsafe fn send_once(&mut self, h:&ExecNtHandler, status:u32)->bool {
        assert!(matches!(h.pending_start_driver_loads[self.slot],StartDriverLoadSlot::Driving));
        if !self.receive_detached || self.send_attempted || self.abandoned { return false; }
        self.send_attempted=true;
        h.sends.set(h.sends.get()+1);
        h.last_send.set((self.token,status));
        self.send_succeeded=self.send_ready;
        self.send_succeeded
    }
}
struct ExecNtHandler {
    pending_driver_start_transfer:Option<PendingDriverStartTransfer>,
    pending_start_driver_loads:Vec<StartDriverLoadSlot>,
    pending_driver_starts:PendingOperationTable<PendingDriverStart>,
    sends:Cell<usize>, last_send:Cell<(u64,u32)>, record_ok:bool,
    records:Cell<usize>, polls:usize,
}
impl ExecNtHandler {
    fn new()->Self { Self {pending_driver_start_transfer:None,pending_start_driver_loads:Vec::with_capacity(8),
        pending_driver_starts:PendingOperationTable::with_capacity(8),sends:Cell::new(0),last_send:Cell::new((0,0)),
        record_ok:false,records:Cell::new(0),polls:0} }
    fn cell(&mut self, owner:PendingStartDriverLoad)->(usize,usize) {
        let idx=self.pending_start_driver_loads.len();
        let mut reserved=StartDriverLoadSlot::before_native().unwrap();
        let buffer=reserved.take_reserved().unwrap();
        let addr=buffer.as_ref() as *const _ as usize;
        self.pending_start_driver_loads.push(StartDriverLoadSlot::from_buffer(buffer,owner));
        (idx,addr)
    }
    fn redrive(&mut self)->u64 {
        let before=ALLOCATIONS.with(Cell::get);
        let progress=unsafe { pending_start_driver_load_redrive_all(self) };
        assert_eq!(ALLOCATIONS.with(Cell::get),before,"redrive must reuse pre-reserved owner storage");
        progress
    }
}
fn record_pending_start_reply(h:&mut ExecNtHandler, request:Request, status:u32, _:Option<()>)->bool {
    assert!(matches!(h.pending_start_driver_loads[0],StartDriverLoadSlot::Driving));
    assert_eq!(request,Request(17)); assert_eq!(status,0x55);
    h.records.set(h.records.get()+1); h.record_ok
}
unsafe fn retain_poll(h:&mut ExecNtHandler,slot:usize,buffer:alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>,owner:PendingStartDriverLoad)->u64 {
    assert!(matches!(h.pending_start_driver_loads[slot],StartDriverLoadSlot::Driving));
    h.polls+=1;
    h.pending_start_driver_loads[slot]=StartDriverLoadSlot::from_buffer(buffer,owner);
    0
}
unsafe fn redrive_start_batch_in_slot(h:&mut ExecNtHandler,slot:usize,batch:OwnedHostedPnpStartBatch,
    reservation:PendingOperationReservation,request:Option<Request>,reply:PendingStartSyscallReply,
    buffer:alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>)->u64 {
    retain_poll(h,slot,buffer,PendingStartDriverLoad::BatchDriving {batch,reservation,request,reply})
}
unsafe fn redrive_start_cancel_terminal(h:&mut ExecNtHandler,slot:usize,reservation:PendingOperationReservation,
    batch:Option<OwnedHostedPnpStartBatch>,status:u32,request:Option<Request>,reply:PendingStartSyscallReply,
    buffer:alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>)->u64 {
    retain_poll(h,slot,buffer,PendingStartDriverLoad::CancelTerminal {reservation,batch,status,request,reply})
}
unsafe fn redrive_pending_start_driver_load(h:&mut ExecNtHandler,slot:usize,operation:driver_launch::PendingDriverOperation,
    spec:DriverServiceLaunchSpec,reservation:PendingOperationReservation,request:Option<Request>,reply:PendingStartSyscallReply,
    buffer:alloc::boxed::Box<core::mem::MaybeUninit<PendingStartDriverLoad>>)->u64 {
    retain_poll(h,slot,buffer,PendingStartDriverLoad::Loading {operation,spec,reservation,request,reply})
}
"#;

const CASES: &str = r#"
fn pending(reservation:PendingOperationReservation,tag:u64)->PendingDriverStart {
    PendingDriverStart {batch:OwnedHostedPnpStartBatch::new(tag),reservation,
        owner:PendingDriverStartOwner::User {request:Some(Request(tag)),reply:Some(PendingStartSyscallReply::new(0,tag))}}
}
fn address(slot:&StartDriverLoadSlot)->usize {
    match slot {
        StartDriverLoadSlot::Pending(owner)=>owner.as_ref() as *const _ as usize,
        StartDriverLoadSlot::Reserved(buffer)=>buffer.as_ref() as *const _ as usize,
        _=>0,
    }
}
fn row(h:&ExecNtHandler,idx:usize)->&PendingStartDriverLoad {
    let StartDriverLoadSlot::Pending(owner)=&h.pending_start_driver_loads[idx] else {panic!("expected retained owner")};
    owner
}
#[test]
fn unchanged_and_stale_publication_keep_the_same_box_and_exact_owner() {
    let mut h=ExecNtHandler::new();
    let stale=h.pending_driver_starts.reserve().unwrap();
    h.pending_driver_starts.cancel(stale).unwrap();
    let replaced=h.pending_driver_starts.reserve().unwrap();
    let (_,a)=h.cell(PendingStartDriverLoad::Unpublished(Some(pending(stale,71))));
    let (_,b)=h.cell(PendingStartDriverLoad::Unpublished(None));
    let (_,c)=h.cell(PendingStartDriverLoad::EvidenceMissing {reservation:Some(stale),
        batch:OwnedHostedPnpStartBatch::new(73),status:0x55,request:Some(Request(73)),
        reply:PendingStartSyscallReply::new(2,73)});
    let (_,d)=h.cell(PendingStartDriverLoad::InvalidLoadOutcome {spec:DriverServiceLaunchSpec(74),
        reservation:stale,request:Some(Request(74)),reply:PendingStartSyscallReply::new(3,74)});
    let (_,e)=h.cell(PendingStartDriverLoad::BarrierTerminal {pending:Some(pending(stale,75)),
        status:0x55,request:Some(Request(75)),reply:PendingStartSyscallReply::new(4,75)});
    let (_,f)=h.cell(PendingStartDriverLoad::BarrierTerminal {pending:None,
        status:0x55,request:Some(Request(76)),reply:PendingStartSyscallReply::new(5,76)});
    h.pending_start_driver_loads.push(StartDriverLoadSlot::Vacant);
    h.pending_start_driver_loads.push(StartDriverLoadSlot::Driving);
    for _ in 0..2 {
        assert_eq!(h.redrive(),0);
        assert_eq!(h.sends.get(),0); assert_eq!(h.polls,0);
        for (i,addr) in [a,b,c,d,e,f].into_iter().enumerate() {
            assert_eq!(address(&h.pending_start_driver_loads[i]),addr);
        }
        assert!(matches!(row(&h,0),PendingStartDriverLoad::Unpublished(Some(p)) if p.batch.tag==71 && p.reservation==stale));
        assert!(matches!(row(&h,1),PendingStartDriverLoad::Unpublished(None)));
        assert!(matches!(row(&h,2),PendingStartDriverLoad::EvidenceMissing {batch,reply,..} if batch.tag==73 && batch.body[0]==0x5a && reply.token==73));
        assert!(matches!(row(&h,3),PendingStartDriverLoad::InvalidLoadOutcome {spec,reply,..} if spec.0==74 && reply.token==74));
        assert!(matches!(row(&h,4),PendingStartDriverLoad::BarrierTerminal {pending:Some(p),reply,..} if p.batch.tag==75 && reply.token==75));
        assert!(matches!(row(&h,5),PendingStartDriverLoad::BarrierTerminal {pending:None,reply,..} if reply.token==76));
        assert!(matches!(h.pending_start_driver_loads[6],StartDriverLoadSlot::Vacant));
        assert!(matches!(h.pending_start_driver_loads[7],StartDriverLoadSlot::Driving));
        assert!(h.pending_driver_starts.get_exact(stale).is_none());
        assert!(h.pending_driver_starts.get_exact(replaced).is_none());
    }
}
#[test]
fn successful_publication_reuses_exact_cell_and_barrier_does_not_send_early() {
    let mut h=ExecNtHandler::new();
    let reservation=h.pending_driver_starts.reserve().unwrap();
    let (_,addr)=h.cell(PendingStartDriverLoad::Unpublished(Some(pending(reservation,81))));
    assert_eq!(h.redrive(),1);
    assert!(matches!(h.pending_start_driver_loads[0],StartDriverLoadSlot::Reserved(_)));
    assert_eq!(address(&h.pending_start_driver_loads[0]),addr);
    assert_eq!(h.pending_driver_starts.get_exact(reservation).unwrap().batch.tag,81);
    assert_eq!(h.redrive(),0);

    let mut h=ExecNtHandler::new();
    let reservation=h.pending_driver_starts.reserve().unwrap();
    let (_,addr)=h.cell(PendingStartDriverLoad::BarrierTerminal {pending:Some(pending(reservation,82)),
        status:0x55,request:Some(Request(17)),reply:PendingStartSyscallReply::new(0,82)});
    assert_eq!(h.redrive(),1);
    assert_eq!(address(&h.pending_start_driver_loads[0]),addr);
    assert_eq!(h.pending_driver_starts.get_exact(reservation).unwrap().batch.tag,82);
    assert!(matches!(row(&h,0),PendingStartDriverLoad::Terminal {reply,..} if reply.token==82 && !reply.send_attempted));
    assert_eq!(h.sends.get(),0);
    assert_eq!(h.redrive(),0); // physical send succeeded; canonical receipt refused
    assert_eq!(h.sends.get(),1); assert_eq!(h.records.get(),1);
    assert_eq!(h.last_send.get(),(82,0x55));
    assert_eq!(address(&h.pending_start_driver_loads[0]),addr);
    assert!(matches!(row(&h,0),PendingStartDriverLoad::Terminal {reply,..} if reply.send_succeeded));
    h.record_ok=true;
    assert_eq!(h.redrive(),1);
    assert_eq!(h.sends.get(),1); assert_eq!(h.records.get(),2);
    assert!(matches!(h.pending_start_driver_loads[0],StartDriverLoadSlot::Vacant));
}
#[test]
fn abandoned_and_uncertain_reply_ownership_remain_exact() {
    let mut h=ExecNtHandler::new();
    let mut reply=PendingStartSyscallReply::new(0,91);
    reply.abandoned=true; reply.receive_detached=false; reply.selector_ready=false;
    let (_,addr)=h.cell(PendingStartDriverLoad::Terminal {status:0x55,request:None,reply});
    assert_eq!(h.redrive(),0);
    assert_eq!(h.sends.get(),0); assert_eq!(address(&h.pending_start_driver_loads[0]),addr);
    let StartDriverLoadSlot::Pending(owner)=&mut h.pending_start_driver_loads[0] else {panic!()};
    let PendingStartDriverLoad::Terminal {reply,..}=owner.as_mut() else {panic!()};
    reply.selector_ready=true;
    assert_eq!(h.redrive(),1);
    assert_eq!(h.sends.get(),0);
    assert!(matches!(h.pending_start_driver_loads[0],StartDriverLoadSlot::Vacant));

    let mut h=ExecNtHandler::new();
    let mut reply=PendingStartSyscallReply::new(0,92); reply.send_ready=false;
    let (_,addr)=h.cell(PendingStartDriverLoad::Terminal {status:0x55,request:None,reply});
    assert_eq!(h.redrive(),0); assert_eq!(h.redrive(),0);
    assert_eq!(h.sends.get(),1); assert_eq!(address(&h.pending_start_driver_loads[0]),addr);
    assert!(matches!(row(&h,0),PendingStartDriverLoad::Terminal {reply,..} if reply.send_attempted && !reply.send_succeeded));
}
#[test]
fn consuming_variants_keep_exact_buffer_and_driving_marker() {
    let mut h=ExecNtHandler::new();
    let reservation=h.pending_driver_starts.reserve().unwrap();
    let (_,a)=h.cell(PendingStartDriverLoad::BatchDriving {batch:OwnedHostedPnpStartBatch::new(101),
        reservation,request:None,reply:PendingStartSyscallReply::new(0,101)});
    let (_,b)=h.cell(PendingStartDriverLoad::CancelTerminal {batch:Some(OwnedHostedPnpStartBatch::new(102)),
        reservation,status:0x55,request:None,reply:PendingStartSyscallReply::new(1,102)});
    let (_,c)=h.cell(PendingStartDriverLoad::Loading {spec:DriverServiceLaunchSpec(103),
        operation:driver_launch::PendingDriverOperation(103),reservation,request:None,reply:PendingStartSyscallReply::new(2,103)});
    assert_eq!(h.redrive(),0); assert_eq!(h.polls,3);
    for (i,addr) in [a,b,c].into_iter().enumerate() { assert_eq!(address(&h.pending_start_driver_loads[i]),addr); }
    assert!(matches!(row(&h,0),PendingStartDriverLoad::BatchDriving {batch,reply,..} if batch.tag==101 && reply.token==101));
    assert!(matches!(row(&h,1),PendingStartDriverLoad::CancelTerminal {batch:Some(batch),reply,..} if batch.tag==102 && reply.token==102));
    assert!(matches!(row(&h,2),PendingStartDriverLoad::Loading {operation,reply,..} if operation.0==103 && reply.token==103));
}
#[test]
fn transfer_fallback_preserves_owner_until_exact_reserved_cell_is_available() {
    let mut h=ExecNtHandler::new();
    let reservation=h.pending_driver_starts.reserve().unwrap();
    h.pending_start_driver_loads.push(StartDriverLoadSlot::Driving);
    let mut reply=PendingStartSyscallReply::new(0,111); reply.receive_detached=false;
    h.pending_driver_start_transfer=Some(PendingDriverStartTransfer::Loading {slot:0,
        operation:driver_launch::PendingDriverOperation(111),spec:DriverServiceLaunchSpec(111),reservation,
        request:None,reply});
    assert_eq!(h.redrive(),0); assert_eq!(h.polls,0);
    assert!(matches!(h.pending_driver_start_transfer.as_ref(),Some(PendingDriverStartTransfer::Loading {reply,..}) if reply.token==111 && !reply.receive_detached));
    let reserved=StartDriverLoadSlot::before_native().unwrap(); let addr=address(&reserved);
    h.pending_start_driver_loads[0]=reserved;
    assert_eq!(h.redrive(),1); assert_eq!(h.polls,1);
    assert!(h.pending_driver_start_transfer.is_none());
    assert_eq!(address(&h.pending_start_driver_loads[0]),addr);
    assert!(matches!(row(&h,0),PendingStartDriverLoad::Loading {reply,..} if reply.token==111 && reply.receive_detached));
}
/// Publish a START as the syscall tail does. The caller's Reply is still the root's selection.
fn publish_existing(h:&mut ExecNtHandler,identity:u64)->StartPublishedOwner {
    root_reply_park::CURRENT.with(|current|current.set((identity,false)));
    unsafe { pending_driver_start_transfer(h,PendingDriverStartTransfer::ExistingSlot {
        slot:0,reply:nt_component_suspension::RootReplyIdentity(identity)}) }
}
/// The redrive before admission rotated the selector to a free Reply.
fn select_free_reply() { root_reply_park::CURRENT.with(|current|current.set((900,true))); }

#[test]
fn a_batch_that_moved_to_the_start_table_does_not_stop_the_root() {
    let mut h=ExecNtHandler::new();
    let reservation=h.pending_driver_starts.reserve().unwrap();
    h.cell(PendingStartDriverLoad::Unpublished(Some(pending(reservation,121))));
    let published=publish_existing(&mut h,121);
    assert_eq!(h.redrive(),1);
    assert!(matches!(h.pending_start_driver_loads[0],StartDriverLoadSlot::Reserved(_)));
    assert!(!unsafe { published.admit_receive(&mut h) },"the caller's own Reply is still selected");
    select_free_reply();
    assert!(unsafe { published.admit_receive(&mut h) });
}
#[test]
fn a_batch_that_moved_before_its_publication_does_not_stop_the_root() {
    let mut h=ExecNtHandler::new();
    let reservation=h.pending_driver_starts.reserve().unwrap();
    h.cell(PendingStartDriverLoad::Unpublished(Some(pending(reservation,125))));
    // The syscall epilogue drives the row before the tail publishes the transfer.
    assert_eq!(h.redrive(),1);
    assert!(matches!(h.pending_start_driver_loads[0],StartDriverLoadSlot::Reserved(_)));
    let published=publish_existing(&mut h,125);
    assert!(!unsafe { published.admit_receive(&mut h) },"the caller's own Reply is still selected");
    select_free_reply();
    assert!(unsafe { published.admit_receive(&mut h) });
}
#[test]
fn a_start_that_settled_before_admission_does_not_stop_the_root() {
    let mut h=ExecNtHandler::new();
    h.record_ok=true;
    h.cell(PendingStartDriverLoad::Terminal {status:0x55,request:Some(Request(17)),
        reply:PendingStartSyscallReply::new(0,122)});
    let published=publish_existing(&mut h,122);
    assert_eq!(h.redrive(),1);
    assert_eq!(h.sends.get(),1);
    assert!(matches!(h.pending_start_driver_loads[0],StartDriverLoadSlot::Vacant));
    select_free_reply();
    assert!(unsafe { published.admit_receive(&mut h) });
    assert_eq!(h.sends.get(),1);
}
#[test]
fn admission_never_publishes_the_selector_of_another_start() {
    let mut h=ExecNtHandler::new();
    h.cell(PendingStartDriverLoad::Terminal {status:0x55,request:None,
        reply:PendingStartSyscallReply::new(0,123)});
    let published=publish_existing(&mut h,123);
    h.pending_start_driver_loads.clear();
    let mut other=PendingStartSyscallReply::new(0,124); other.receive_detached=false;
    h.cell(PendingStartDriverLoad::Terminal {status:0x55,request:None,reply:other});
    assert!(!unsafe { published.admit_receive(&mut h) });
    assert!(matches!(row(&h,0),PendingStartDriverLoad::Terminal {reply,..} if !reply.receive_detached));
}
"#;
