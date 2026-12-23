//! A PsCreateSystemThread success must follow actual caller output publication.
//! Exercise the native wrapper through an explicit transport sink, without
//! pretending to perform native startup or a physical Reply.
#[path = "support/system_thread_attributes.rs"]
mod system_thread_attributes;

use std::process::Command;
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SHARED: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const LAYOUT: &str = include_str!("../../nt-ntdll-layout/src/lib.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find("\n}").expect(signature) + 2;
    &source[start..end]
}

#[test]
fn actual_system_thread_output_needs_exact_known_publication_ack() {
    let native = include_str!("../../nt-process/src/native_handle.rs");
    let process = include_str!("../../nt-process/src/lib.rs");
    let granularity = process.lines().find(|line|
        line.starts_with("pub const CLIENT_ID_GRANULARITY:")).unwrap();
    let mut fixture = format!(
        "{granularity}\nmod nt_ntdll_layout {{\n#[repr(C)]\n#[derive(Copy, Clone, Debug, Default)]\n{}\n#[repr(C)]\n{}\n}}\n{}",
        item(LAYOUT, "pub struct ObjectAttributes {"),
        item(LAYOUT, "pub struct ClientId {"),
        SUPPORT.replace("/* attributes */", &system_thread_attributes::policy()).replace("/* client-id codec */", item(native, "pub fn system_thread_client_id_word(")),
    );
    fixture.push_str(DRIVER.lines().find(|line|
        line.starts_with("pub const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL:"))
        .expect("actual publication label"));
    fixture.push('\n');
    for signature in [
        "unsafe fn capture_system_thread_object_attributes(",
        "unsafe fn call_on6_raw(",
        "unsafe fn call_on6(",
        "unsafe fn park_system_thread_output_uncertain(",
        "unsafe fn acknowledge_system_thread_handle_output(",
    ] {
        if DRIVER.contains(signature) {
            fixture.push_str(item(DRIVER, signature));
            fixture.push('\n');
        }
    }
    // Use Rust ABI so the containment sink can unwind in the host test.
    fixture.push_str(&item(DRIVER, "extern \"win64\" fn s_ps_create_system_thread(")
        .replace("extern \"win64\" ", ""));
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("ntos-system-thread-output-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source).arg("-o").arg(&binary).output().unwrap();
    let result = if compiled.status.success() {
        Some(Command::new(&binary).arg("--test-threads=1").output().unwrap())
    } else { None };
    let _ = std::fs::remove_dir_all(directory);
    assert!(compiled.status.success(), "actual System Thread output fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "actual System Thread output fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn native_create_service_does_not_mark_handle_delivered_before_reply() {
    // Supplementary integration guard for the actual old ownership-clearing call.
    // The executable wrapper tests above require a real follow-up PUBLISH request.
    let service = item(DRIVER, "pub(crate) fn service_hosted_driver_ps_create_system_thread(");
    assert!(!service.contains("hosted_thread_resources::deliver_public_handle("),
        "the create service cannot infer provider output delivery before sending its Reply");
}

#[test]
fn actual_prepared_reply_receipt_requires_physical_ack_and_exact_owner() {
    let fixture = format!("{REPLY_SUPPORT}\n{}\n{}\n{REPLY_CASES}",
        item(SHARED, "unsafe fn reply_with_info("),
        item(PUMP, "fn system_thread_create_reply_ready("));
    let directory = std::env::temp_dir().join(format!("ntos-system-thread-reply-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source).arg("-o").arg(&binary).output().unwrap();
    let result = if compiled.status.success() {
        Some(Command::new(&binary).arg("--test-threads=1").output().unwrap())
    } else { None };
    let _ = std::fs::remove_dir_all(directory);
    assert!(compiled.status.success(), "actual shared Reply fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "actual shared Reply fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn deferred_system_thread_reply_reaches_the_same_physical_ack_gate() {
    let reply = item(PUMP, "unsafe fn pump_reply_recv4_traced(");
    let deferred = reply.find("deferred.intercept(").expect("actual deferred Reply intercept");
    let service = reply.find("intercept_service_reply(").expect("actual service Reply intercept");
    let physical = reply.find("shared_pump::reply(").expect("actual shared Reply");
    assert!(deferred < physical && service < physical);
    assert!(!reply[..physical].contains("acknowledge_prepared_system_thread_reply("));
    let create = PUMP.split_once("} else if label == crate::driver_launch::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL")
        .unwrap().1.split_once("\n        } else if label").unwrap().0;
    assert!(create.find("system_thread_create_reply_ready(").unwrap()
        < create.find("pump_reply_recv4_traced(").unwrap());
    let resume = item(PUMP, "unsafe fn component_pump_continue_receive_half_scoped(");
    assert!(resume.contains("DEFERRED)).release(ticket)"));
    assert!(resume.contains("pump_reply_recv4_traced("));
}

const REPLY_SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64,Ordering};
const ROUTE:u64=77;
const REPLY:u64=88;
const WORDS:[u64;4]=[0,0x44,71,52];
static PUMP_REPLY_ERRORS:AtomicU64=AtomicU64::new(0);
struct PumpChannel { route:u64 }
static mut PREPARED:Result<Option<[u64;4]>,()>=Ok(None);
static mut TRANSPORT_OK:bool=true;
static mut RECORD_OK:bool=true;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Effect{Preflight,PhysicalReply,MarkAcknowledged}
static mut EFFECTS:Vec<Effect>=Vec::new();
fn reset(prepared:Result<Option<[u64;4]>,()>,sent:bool,recorded:bool){unsafe{
    PREPARED=prepared;TRANSPORT_OK=sent;RECORD_OK=recorded;EFFECTS.clear();
}}
fn effects()->Vec<Effect>{unsafe{(&*core::ptr::addr_of!(EFFECTS)).clone()}}
fn check(info:u64,words:[u64;4])->bool{unsafe{reply_with_info(&PumpChannel{route:ROUTE},REPLY,info,words,false)}}
fn print_str(_:&[u8]){}
mod ipc_message {
    pub struct Message{words:[u64;4]}
    impl Message{pub fn word(&self,index:usize)->Option<u64>{self.words.get(index).copied()}}
    pub fn capture_received(_:u64,_:u64,words:[u64;4])->Message{Message{words}}
}
mod runtime {
    use super::*;
    pub fn channel_route(ch:&PumpChannel)->Result<Option<u64>,()>{Ok(Some(ch.route))}
    pub unsafe fn reply_with_info(route:u64,reply:u64,info:u64,payload:&[u64])->Result<(),()>{
        assert_eq!((route,reply,info),(ROUTE,REPLY,4));
        assert_eq!(payload, &PREPARED.unwrap().unwrap_or(WORDS));
        EFFECTS.push(Effect::PhysicalReply);
        if TRANSPORT_OK{Ok(())}else{Err(())}
    }
}
mod driver_launch {
    use super::*;
    pub unsafe fn prepared_system_thread_reply_at(ch:&PumpChannel,reply:u64)->Result<Option<[u64;4]>,()>{
        assert_eq!((ch.route,reply),(ROUTE,REPLY));
        EFFECTS.push(Effect::Preflight); PREPARED
    }
    pub unsafe fn acknowledge_prepared_system_thread_reply(ch:&PumpChannel,reply:u64,words:[u64;4])->bool{
        assert_eq!((ch.route,reply,words),(ROUTE,REPLY,PREPARED.unwrap().unwrap()));
        assert!(TRANSPORT_OK,"cannot mark acknowledgement before actual canonical Reply");
        EFFECTS.push(Effect::MarkAcknowledged); RECORD_OK
    }
}
"#;
const REPLY_CASES: &str = r#"
#[test]
fn create_cannot_return_known_failure_while_bound_owner_remains(){
    let pending=Ok(Some(WORDS));
    let failure=0xc0000008u32 as i32;
    assert_eq!(system_thread_create_reply_ready(0,WORDS[1],WORDS[2],WORDS[3],0,pending),Some(0));
    assert_eq!(system_thread_create_reply_ready(0,WORDS[1],WORDS[2],WORDS[3],0,Ok(None)),None);
    assert_eq!(system_thread_create_reply_ready(0,0,0,0,0,Ok(Some([0;4]))),None);
    assert_eq!(system_thread_create_reply_ready(failure,0,0,0,0,Ok(None)),Some(failure as u32 as u64));
    assert_eq!(system_thread_create_reply_ready(failure,0,0,0,1,Ok(None)),Some(failure as u32 as u64));
    assert_eq!(system_thread_create_reply_ready(failure,0,0,0,0,pending),None);
    assert_eq!(system_thread_create_reply_ready(failure,0,0,0,0,Err(())),None);
    assert_eq!(system_thread_create_reply_ready(failure,WORDS[1],0,0,0,Ok(None)),None);
    assert_eq!(system_thread_create_reply_ready(1,0,0,0,0,Ok(None)),None);
}
#[test]
fn requested_result_is_part_of_the_prepared_physical_reply(){
    let mut words=WORDS;
    words[0]=(4u64<<32)|0x8000_0014;
    let pending=Ok(Some(words));
    let ready=|flag,owner|system_thread_create_reply_ready(0,WORDS[1],WORDS[2],WORDS[3],flag,owner);
    assert_eq!(ready(1,pending),Some(words[0]));
    assert_eq!(ready(0,pending),None);
    assert_eq!(ready(1,Ok(Some(WORDS))),None);
    assert_eq!(ready(2,pending),None);
    for wrong in [0, words[0]+4, words[0]+(4<<32)] {
        reset(pending,true,true);
        assert!(!check(4,[wrong,words[1],words[2],words[3]]));
        assert_eq!(effects(),[Effect::Preflight]);
    }
    reset(pending,true,true);
    assert!(check(4,words));
    assert_eq!(effects(),[Effect::Preflight,Effect::PhysicalReply,Effect::MarkAcknowledged]);
}

#[test]
fn unrelated_numeric_words_cannot_indicate_publication(){
    reset(Ok(None),true,true);
    assert!(check(4,WORDS));
    assert_eq!(effects(),[Effect::Preflight,Effect::PhysicalReply]);
}
#[test]
fn exact_owner_with_refused_physical_reply_is_not_acknowledged(){
    reset(Ok(Some(WORDS)),false,true);
    assert!(!check(4,WORDS));
    assert_eq!(effects(),[Effect::Preflight,Effect::PhysicalReply]);
}
#[test]
fn exact_owner_ack_follows_successful_physical_reply_once(){
    reset(Ok(Some(WORDS)),true,true);
    assert!(check(4,WORDS));
    assert_eq!(effects(),[Effect::Preflight,Effect::PhysicalReply,Effect::MarkAcknowledged]);
}
#[test]
fn bad_prepared_payload_or_ambiguous_owner_never_enters_physical_reply(){
    reset(Ok(Some(WORDS)),true,true);
    assert!(!check(4,[0,0x44,72,52]));
    assert_eq!(effects(),[Effect::Preflight]);
    reset(Err(()),true,true);
    assert!(!check(4,WORDS));
    assert_eq!(effects(),[Effect::Preflight]);
}
#[test]
fn acknowledged_transport_with_unsettled_owner_fences_caller(){
    reset(Ok(Some(WORDS)),true,false);
    assert!(!check(4,WORDS));
    assert_eq!(effects(),[Effect::Preflight,Effect::PhysicalReply,Effect::MarkAcknowledged]);
}
"#;

const SUPPORT: &str = r#"
use std::ptr::{read_unaligned, write_unaligned};
use nt_ntdll_layout::ObjectAttributes;
mod nt_process { pub mod native_handle {
    /* client-id codec */
    /* attributes */
    pub const KERNEL_HANDLE_TAG:u64=0xffff_ffff_8000_0000;
} }
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL:u64=0x772;
const STATUS_SUCCESS:i32=0;
const STATUS_INVALID_PARAMETER:i32=0xc000000du32 as i32;
const STATUS_INVALID_HANDLE:i32=0xc0000008u32 as i32;
const STATUS_NOT_SUPPORTED:i32=0xc00000bbu32 as i32;
const STATUS_NOT_IMPLEMENTED:i32=0xc0000002u32 as i32;
const STATUS_ACCESS_VIOLATION:i32=0xc0000005u32 as i32;
const OBJ_KERNEL_HANDLE:u32=0x200;
const OBJ_INHERIT:u32=2;
const VALUE:u64=0x44;
const SELECTOR:u64=71;
const ORIGIN_EPOCH:u64=52;
type Reply=(u64,u64,u64,u64,u64);
const PREPARED:Reply=(4,0,VALUE,SELECTOR,ORIGIN_EPOCH);
const PUBLISHED:Reply=(4,0,0,0,0);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Call { info:u64, words:[u64;6], output_at_entry:u64, ids_at_entry:Option<[u64; 2]> }
static mut IPC:[u64;128]=[0;128];
static mut CALLS:Vec<Call>=Vec::new();
static mut OUTPUT:*mut u64=core::ptr::null_mut();
static mut IDS:u64=0;
static mut ALLOW_CALL:bool=true;
static mut FIRST:Reply=PREPARED;
static mut ACK:Reply=PUBLISHED;
static mut CONTAINED:bool=false;
mod nt_kernel_exec { pub mod provider_park {
    // Existing canonical PARK wire shape. The native sink below never replies to it.
    pub const PARK_MESSAGE_INFO:u64=(0x7e2<<12)|2;
} }
unsafe fn component_call_ipc_buffer()->u64{std::ptr::addr_of_mut!(IPC) as u64}
unsafe fn call_on4_raw(info:u64,a:u64,b:u64,c:u64,d:u64)->Reply{
    if info==nt_kernel_exec::provider_park::PARK_MESSAGE_INFO {
        assert!(a>0 && a<=u64::from(u32::MAX));
        assert_ne!(b,0); assert_eq!([c,d],[0,0]);
        CONTAINED=true;
        // The actual canonical park transport is nonreturning. Unwind the host fixture
        // from its wire sink only, without modelling a kernel panic or NTSTATUS.
        panic!("contained uncertain provider lane");
    }
    let base=component_call_ipc_buffer();
    let words=[a,b,c,d,
        if info&0x7f>=5 {core::ptr::read_volatile((base+40) as *const u64)} else {0},
        if info&0x7f>=6 {core::ptr::read_volatile((base+48) as *const u64)} else {0}];
    let calls=&mut *std::ptr::addr_of_mut!(CALLS);
    assert!(ALLOW_CALL, "invalid caller ranges cannot enter the transport");
    let ids_at_entry = (IDS != 0).then(|| read_unaligned(IDS as *const [u64; 2]));
    calls.push(Call{info,words,output_at_entry:core::ptr::read_volatile(OUTPUT),ids_at_entry});
    if calls.len()==1 {FIRST} else {ACK}
}
unsafe fn call_on4(info:u64,a:u64,b:u64,c:u64,d:u64)->Reply{
    let (raw,x,y,z,w)=call_on4_raw(info,a,b,c,d);
    (raw>>12,x,y,z,w)
}
fn run(output:&mut u64,first:Reply,ack:Reply)->Result<i32,Box<dyn std::any::Any+Send>>{
    run_attributes(output,0,first,ack)
}
fn run_attributes(output:&mut u64,attributes:u64,first:Reply,ack:Reply)->Result<i32,Box<dyn std::any::Any+Send>>{
    run_outputs(output as *mut u64 as u64, attributes, 0, first, ack, true)
}
fn run_outputs(
    output:u64, attributes:u64, ids:u64, first:Reply, ack:Reply, allow_call:bool,
)->Result<i32,Box<dyn std::any::Any+Send>>{
    unsafe {
        (&mut *std::ptr::addr_of_mut!(CALLS)).clear();
        FIRST=first; ACK=ack; CONTAINED=false; OUTPUT=output as *mut u64;
        IDS=ids; ALLOW_CALL=allow_call;
        IPC=[u64::MAX;128];
    }
    std::panic::catch_unwind(||s_ps_create_system_thread(
        output,0x40,attributes,0,ids,0x1000,0x2000))
}
fn calls()->Vec<Call>{unsafe{(&*std::ptr::addr_of!(CALLS)).clone()}}
fn contained()->bool{unsafe{CONTAINED}}
fn assert_publication_call(call:Call){
    assert_eq!(call.info,(FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL<<12)|4);
    assert_eq!(call.words,[VALUE,SELECTOR,ORIGIN_EPOCH,0,0,0]);
    assert_eq!(call.output_at_entry,VALUE,"provider must copy the value before acknowledging");
}
"#;

const CASES: &str = r#"
// Deliberately set both high bits. A valid low word can also look like a failure NTSTATUS.
const PID: u64 = 0x8000_0004;
const TID: u64 = 0xc000_0008;
const RESULT: u64 = (PID << 32) | TID;
const WITH_ID: Reply = (4, RESULT, VALUE, SELECTOR, ORIGIN_EPOCH);

fn run_client_id(
    output: &mut u64, ids: &mut [u64; 2], first: Reply, ack: Reply,
) -> Result<i32, Box<dyn std::any::Any+Send>> {
    let ptr = ids.as_mut_ptr() as u64;
    run_outputs(output as *mut u64 as u64, 0, ptr, first, ack, true)
}

#[test]
fn client_id_is_local_and_copied_before_the_only_publication_call() {
    let mut output = 0;
    let mut ids = [u64::MAX; 2];
    assert_eq!(run_client_id(&mut output, &mut ids, WITH_ID, PUBLISHED).unwrap(), STATUS_SUCCESS);
    assert_eq!((output, ids), (VALUE, [PID, TID]));
    let wire = calls();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0].words, [0x1000, 0x2000, 0, 0, 1, 0x40]);
    assert_eq!(wire[0].ids_at_entry, Some([u64::MAX; 2]));
    assert_eq!(wire[1].info, (FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL << 12) | 4);
    assert_eq!(wire[1].words, [VALUE, SELECTOR, ORIGIN_EPOCH, RESULT, 0, 0]);
    assert_eq!((wire[1].output_at_entry, wire[1].ids_at_entry), (VALUE, Some([PID, TID])));
}

#[test]
fn malformed_or_missing_requested_id_cannot_publish_or_overwrite_either_output() {
    for bad in [0, PID << 32, TID, (PID << 32) | PID, RESULT | 1, RESULT | (2 << 32)] {
        let mut output = 0x55;
        let mut ids = [0x66; 2];
        let first = (4, bad, VALUE, SELECTOR, ORIGIN_EPOCH);
        assert!(run_client_id(&mut output, &mut ids, first, PUBLISHED).is_err());
        assert!(contained());
        assert_eq!((output, ids), (0x55, [0x66; 2]));
        assert_eq!(calls().len(), 1);
    }
    let mut output = 0x55;
    assert!(run(&mut output, WITH_ID, PUBLISHED).is_err());
    assert_eq!(output, 0x55);
    assert!(contained());
    assert_eq!(calls().len(), 1);
}

#[test]
fn client_id_custody_distinguishes_initial_failure_abort_and_lost_ack() {
    let mut output = 0x55;
    let mut ids = [0x66; 2];
    let refused = (4, u64::from(STATUS_INVALID_HANDLE as u32), 0, 0, 0);
    assert_eq!(run_client_id(&mut output, &mut ids, refused, PUBLISHED).unwrap(), STATUS_INVALID_HANDLE);
    assert_eq!((output, ids), (0, [0x66; 2]));
    assert_eq!(calls().len(), 1);
    assert_eq!(run_client_id(&mut output, &mut ids, WITH_ID, refused).unwrap(), STATUS_INVALID_HANDLE);
    assert_eq!((output, ids), (0, [0; 2]));
    assert_eq!(calls().len(), 2);
    assert_eq!(calls()[1].ids_at_entry, Some([PID, TID]));
    for uncertain in [(3, 0, 0, 0, 0), (4, RESULT, 0, 0, 0), (4, 0, 0, 0, RESULT)] {
        assert!(run_client_id(&mut output, &mut ids, WITH_ID, uncertain).is_err());
        assert!(contained());
        assert_eq!((output, ids), (VALUE, [PID, TID]));
        assert_eq!(calls().len(), 2);
    }
}

#[test]
fn overlapping_or_overflowing_outputs_do_not_enter_the_transport() {
    let mut storage = [0x55u64; 5];
    let handle = unsafe { storage.as_mut_ptr().add(2) as u64 };
    for (out, ids) in [(handle, handle), (handle, handle - 15), (handle, handle + 7),
        (handle, u64::MAX - 15), (u64::MAX - 7, handle)] {
        assert_eq!(run_outputs(out, 0, ids, WITH_ID, PUBLISHED, false).unwrap(), STATUS_INVALID_PARAMETER);
        assert!(calls().is_empty());
        assert_eq!(storage, [0x55; 5]);
    }
    // Both touching endpoints are valid, non-overlapping output ranges.
    for ids in [handle - 16, handle + 8] {
        assert_eq!(run_outputs(handle, 0, ids, WITH_ID, PUBLISHED, true).unwrap(), STATUS_SUCCESS);
    }
    assert_eq!(storage, [PID, TID, VALUE, PID, TID]);
}

fn anonymous_oa(flags:u32)->ObjectAttributes {
    let mut attributes=ObjectAttributes::default();
    attributes.length=core::mem::size_of::<ObjectAttributes>() as u32;
    attributes.attributes=flags;
    attributes
}
#[test]
fn anonymous_oa_transports_flags_and_preserves_exact_copyout_ack(){
    // Use the actual x64 structure and real wrapper. The transport owns only
    // scalar flags; a local native driver address must never enter the broker.
    assert_eq!(core::mem::size_of::<ObjectAttributes>(),0x30);
    for flags in [0, OBJ_KERNEL_HANDLE, OBJ_INHERIT, 0x40, 0x42, 0x202, 0x240, 0x242] {
        let oa=anonymous_oa(flags);
        let mut output=0;
        let value=if flags & OBJ_KERNEL_HANDLE != 0 { 0xffff_ffff_8000_0044 } else { VALUE };
        let first=(4,0,value,SELECTOR,ORIGIN_EPOCH);
        assert_eq!(run_attributes(&mut output,&oa as *const _ as u64,first,PUBLISHED).unwrap(),STATUS_SUCCESS);
        assert_eq!(output,value);
        let wire=calls();
        assert_eq!(wire.len(),2);
        assert_eq!(wire[0].info,(FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6);
        assert_eq!(wire[0].words,[0x1000,0x2000,u64::from(flags & !0x40),0,0,0x40]);
        assert_eq!(wire[0].output_at_entry,0);
        assert_eq!(wire[1].info,(FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL<<12)|4);
        assert_eq!(wire[1].words,[value,SELECTOR,ORIGIN_EPOCH,0,0,0]);
        assert_eq!(wire[1].output_at_entry,value);
    }
}
#[test]
fn malformed_or_unimplemented_oa_has_no_broker_or_publication_effect(){
    let mut wrong_length=anonymous_oa(0); wrong_length.length-=1;
    let mut named=anonymous_oa(0); named.object_name=0x1000;
    let mut rooted=anonymous_oa(0); rooted.root_directory=0x20;
    let mut secured=anonymous_oa(0); secured.security_descriptor=0x1000;
    let mut qos=anonymous_oa(0); qos.security_quality_of_service=0x1000;
    for (oa,status) in [
        (wrong_length,STATUS_INVALID_PARAMETER),
        (anonymous_oa(1),STATUS_INVALID_PARAMETER),
        (anonymous_oa(OBJ_KERNEL_HANDLE|0x80),STATUS_INVALID_PARAMETER),
        (anonymous_oa(0x10),STATUS_INVALID_PARAMETER),
        (named,STATUS_NOT_SUPPORTED),(rooted,STATUS_NOT_SUPPORTED),
        (secured,STATUS_NOT_SUPPORTED),(qos,STATUS_NOT_SUPPORTED),
    ] {
        let mut output=u64::MAX;
        assert_eq!(run_attributes(&mut output,&oa as *const _ as u64,PREPARED,PUBLISHED).unwrap(),status);
        assert_eq!(output,0);
        assert!(calls().is_empty());
        assert!(!contained());
    }
}
#[test]
fn overflowing_oa_range_clears_output_without_entering_the_broker(){
    let mut output=u64::MAX;
    assert_eq!(run_attributes(&mut output,u64::MAX,PREPARED,PUBLISHED).unwrap(),STATUS_INVALID_PARAMETER);
    assert_eq!(output,0);
    assert!(calls().is_empty());
    assert!(!contained());
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn short_oa_length_is_rejected_before_reading_body() {
    use core::ffi::{c_int, c_void};
    unsafe extern "C" {
        fn getpagesize() -> c_int;
        fn mmap(address: *mut c_void, len: usize, prot: c_int, flags: c_int,
            fd: c_int, offset: i64) -> *mut c_void;
        fn mprotect(address: *mut c_void, len: usize, prot: c_int) -> c_int;
        fn munmap(address: *mut c_void, len: usize) -> c_int;
    }
    #[cfg(target_os = "linux")]
    const MAP_ANON: c_int = 0x20;
    #[cfg(target_os = "macos")]
    const MAP_ANON: c_int = 0x1000;
    unsafe {
        let page = getpagesize() as usize;
        let address = mmap(core::ptr::null_mut(), 2 * page, 3, 2 | MAP_ANON, -1, 0);
        assert_ne!(address as usize, usize::MAX);
        let end = address.cast::<u8>().add(page);
        assert_eq!(mprotect(end.cast(), page, 0), 0);
        let length = end.sub(core::mem::size_of::<u32>()).cast::<u32>();
        write_unaligned(length, 4);
        let mut output = u64::MAX;
        assert_eq!(run_attributes(&mut output,length as u64,PREPARED,PUBLISHED).unwrap(),
            STATUS_INVALID_PARAMETER);
        assert_eq!(munmap(address, 2 * page), 0);
        assert_eq!(output,0);
        assert!(calls().is_empty());
    }
}
#[test]
fn unaligned_anonymous_oa_transports_only_the_captured_flags(){
    let mut storage=[0u64;7];
    let pointer=unsafe{storage.as_mut_ptr().cast::<u8>().add(1).cast::<ObjectAttributes>()};
    unsafe{write_unaligned(pointer,anonymous_oa(OBJ_KERNEL_HANDLE));}
    let mut output=0;
    let value=0xffff_ffff_8000_0044;
    assert_eq!(run_attributes(&mut output,pointer as u64,(4,0,value,SELECTOR,ORIGIN_EPOCH),PUBLISHED).unwrap(),STATUS_SUCCESS);
    assert_eq!(output,value);
    let wire=calls();
    assert_eq!(wire.len(),2);
    assert_eq!(wire[0].words[2],u64::from(OBJ_KERNEL_HANDLE));
    assert_eq!(wire[1].words,[value,SELECTOR,ORIGIN_EPOCH,0,0,0]);
    assert_eq!(wire[1].output_at_entry,value);
}
#[test]
fn returned_success_requires_exact_after_copyout_publication_call(){
    let mut output=0;
    assert_eq!(run(&mut output,PREPARED,PUBLISHED).unwrap(),STATUS_SUCCESS);
    assert_eq!(output,VALUE);
    let wire=calls();
    assert_eq!(wire.len(),2,"prepared handle alone is not publication");
    assert_eq!(wire[0].info,(FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6);
    assert_eq!(wire[0].output_at_entry,0);
    assert_publication_call(wire[1]);
}
#[test]
fn known_initial_failure_never_publishes(){
    let mut output=0x77;
    let first=(4,u64::from(STATUS_INVALID_PARAMETER as u32),0,0,0);
    assert_eq!(run(&mut output,first,PUBLISHED).unwrap(),STATUS_INVALID_PARAMETER);
    assert_eq!(output,0);
    assert_eq!(calls().len(),1);
    assert!(!contained());
}
#[test]
fn exact_known_publication_refusal_clears_output(){
    let mut output=0;
    let ack=(4,u64::from(STATUS_INVALID_HANDLE as u32),0,0,0);
    assert_eq!(run(&mut output,PREPARED,ack).unwrap(),STATUS_INVALID_HANDLE);
    assert_eq!(output,0);
    let wire=calls();
    assert_eq!(wire.len(),2,"root owns exact rollback; no speculative retry");
    assert_publication_call(wire[1]);
    assert!(!contained());
}
#[test]
fn malformed_ack_is_uncertain_and_never_replays_or_clears_published_value(){
    let mut output=0;
    let uncertain=(3,0,0,0,0);
    assert!(run(&mut output,PREPARED,uncertain).is_err());
    assert!(contained());
    assert_eq!(output,VALUE);
    let wire=calls();
    assert_eq!(wire.len(),2);
    assert_publication_call(wire[1]);
}
#[test]
fn prepared_handle_must_match_requested_table_and_canonical_slot_before_copyout(){
    let tag=0xffff_ffff_8000_0000u64;
    for (flags, value) in [
        (0,tag|VALUE), (0,VALUE|(1<<32)), (0,VALUE|1),
        (OBJ_KERNEL_HANDLE,VALUE), (OBJ_KERNEL_HANDLE,tag),
        (OBJ_KERNEL_HANDLE,u64::MAX), (OBJ_KERNEL_HANDLE,u64::MAX-1),
        (OBJ_KERNEL_HANDLE,tag|VALUE|2),
    ] {
        let oa=anonymous_oa(flags);
        let mut output=0x77;
        let first=(4,0,value,SELECTOR,ORIGIN_EPOCH);
        assert!(run_attributes(&mut output,&oa as *const _ as u64,first,PUBLISHED).is_err(),
                "flags={flags:#x} handle={value:#x}");
        assert_eq!(output,0x77);
        assert_eq!(calls().len(),1);
        assert!(contained());
    }
}
#[test]
fn malformed_prepared_reply_never_touches_output_or_publishes(){
    for first in [(3,0,VALUE,SELECTOR,ORIGIN_EPOCH),
        ((1<<12)|4,0,VALUE,SELECTOR,ORIGIN_EPOCH),
        (4,1u64<<32,0,0,0), (4,1,0,0,0),
        (4,STATUS_INVALID_HANDLE as u32 as u64,VALUE,SELECTOR,ORIGIN_EPOCH)] {
        let mut output=0x77;
        assert!(run(&mut output,first,PUBLISHED).is_err());
        assert_eq!(output,0x77);
        assert_eq!(calls().len(),1);
        assert!(contained());
    }
}
#[test]
fn only_canonical_terminal_publication_status_may_return(){
    for ack in [(5,0,0,0,0),((1<<12)|4,0,0,0,0),(4,1u64<<32,0,0,0),
        (4,1,0,0,0),(4,0,VALUE,0,0),(4,STATUS_INVALID_HANDLE as u32 as u64,0,SELECTOR,0)] {
        let mut output=0;
        assert!(run(&mut output,PREPARED,ack).is_err());
        assert!(contained());
        assert_eq!(output,VALUE);
        assert_eq!(calls().len(),2);
        assert_publication_call(calls()[1]);
    }
}
#[test]
fn missing_prepared_owner_selector_never_publishes(){
    let mut output=0;
    let malformed=(4,0,VALUE,0,ORIGIN_EPOCH);
    assert!(run(&mut output,malformed,PUBLISHED).is_err());
    assert!(contained());
    assert_eq!(output,0);
    assert_eq!(calls().len(),1);
}
"#;
