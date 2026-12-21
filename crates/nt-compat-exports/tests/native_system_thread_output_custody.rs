//! A PsCreateSystemThread success must follow actual caller output publication.
//! Exercise the native wrapper through an explicit transport sink, without
//! pretending to perform native startup or a physical Reply.
use std::process::Command;
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find("\n}").expect(signature) + 2;
    &source[start..end]
}

#[test]
fn actual_system_thread_output_needs_exact_known_publication_ack() {
    let mut fixture = String::from(SUPPORT);
    for signature in [
        "unsafe fn capture_system_thread_object_attributes(",
        "unsafe fn call_on6_raw(",
        "unsafe fn call_on6(",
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

const SUPPORT: &str = r#"
use std::ptr::write_unaligned;
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL:u64=0x772;
// Fixture-only selector. The implementation must choose its own noncolliding label.
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL:u64=0xABC;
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
struct Call { info:u64, words:[u64;6], output_at_entry:u64 }
static mut IPC:[u64;128]=[0;128];
static mut CALLS:Vec<Call>=Vec::new();
static mut OUTPUT:*mut u64=core::ptr::null_mut();
static mut FIRST:Reply=PREPARED;
static mut ACK:Reply=PUBLISHED;
static mut CONTAINED:bool=false;
mod provider_park {
    // Host-only representation of the existing nonreturning scoped provider park.
    // It never models root panic or a returned NTSTATUS.
    pub fn park()->!{
        unsafe { super::CONTAINED=true; }
        panic!("contained uncertain provider lane")
    }
}
unsafe fn component_call_ipc_buffer()->u64{std::ptr::addr_of_mut!(IPC) as u64}
unsafe fn call_on4_raw(info:u64,a:u64,b:u64,c:u64,d:u64)->Reply{
    let base=component_call_ipc_buffer();
    let words=[a,b,c,d,
        if info&0x7f>=5 {core::ptr::read_volatile((base+40) as *const u64)} else {0},
        if info&0x7f>=6 {core::ptr::read_volatile((base+48) as *const u64)} else {0}];
    let calls=&mut *std::ptr::addr_of_mut!(CALLS);
    calls.push(Call{info,words,output_at_entry:core::ptr::read_volatile(OUTPUT)});
    if calls.len()==1 {FIRST} else {ACK}
}
unsafe fn call_on4(info:u64,a:u64,b:u64,c:u64,d:u64)->Reply{
    let (raw,x,y,z,w)=call_on4_raw(info,a,b,c,d);
    (raw>>12,x,y,z,w)
}
fn run(output:&mut u64,first:Reply,ack:Reply)->Result<i32,Box<dyn std::any::Any+Send>>{
    unsafe {
        (&mut *std::ptr::addr_of_mut!(CALLS)).clear();
        FIRST=first; ACK=ack; CONTAINED=false; OUTPUT=output;
        IPC=[u64::MAX;128];
    }
    std::panic::catch_unwind(||s_ps_create_system_thread(
        unsafe {OUTPUT as u64},0x40,0,0,0,0x1000,0x2000))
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
fn missing_prepared_owner_selector_never_publishes(){
    let mut output=0;
    let malformed=(4,0,VALUE,0,ORIGIN_EPOCH);
    assert!(run(&mut output,malformed,PUBLISHED).is_err());
    assert!(contained());
    assert_eq!(output,0);
    assert_eq!(calls().len(),1);
}
"#;
