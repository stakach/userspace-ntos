//! Exercise the actual hosted PsCreateSystemThread caller, owned receive branch,
//! publication call and canonical object publication. Physical spawn/IPC and
//! the PM adapter are deterministic sinks; a separate real PM test checks grant storage.
use std::process::Command;
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const RESOURCES: &str = include_str!("../../../components/ntos-executive/src/hosted_thread_resources.rs");
const MESSAGE: &str = include_str!("../../nt-component-suspension/src/message.rs");
const OBJECT: &str = include_str!("../../nt-hosted-runtime/src/hosted_driver_thread_object.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find("\n}").expect(signature) + 2;
    &source[start..end]
}

#[test]
fn actual_hosted_system_thread_path_preserves_requested_access() {
    let service = item(DRIVER, "pub(crate) fn service_hosted_driver_ps_create_system_thread(");
    assert!(service.contains("if object_attributes != 0 || process_handle != 0 || client_id != 0"));
    let grant = service.split_once("let granted_access = match unsafe {").unwrap().1
        .split_once("\n    } {").unwrap().0;
    assert!(grant.contains("prepare_thread_creation_handle_grant("));
    assert!(service.find("let granted_access =").unwrap() < service.find("try_reserve(1)").unwrap());
    for signature in ["pub(crate) unsafe fn call_on5_raw(", "unsafe fn call_on6("] {
        assert!(item(DRIVER, signature).contains("component_call_ipc_buffer()"));
    }
    let resolver = item(DRIVER, "unsafe fn component_call_ipc_buffer(");
    for selector in ["ipc_buffer_for_stack_pointer", "hosted_worker_component_base_from_rsp", "FSD_WORKER_IPCBUF_OFFSET"] {
        assert!(resolver.contains(selector));
    }
    let publication = service.split_once("match unsafe { hosted_thread_resources::publish_object(")
        .expect("actual canonical publication").1.split_once(" } {").unwrap().0;
    let pump = PUMP.split_once("} else if label == crate::driver_launch::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL")
        .unwrap().1.split_once("\n        } else if label").unwrap().0;
    let pump_body = pump.split_once("\n        {\n").unwrap().1;
    let mut fixture = format!("mod nt_component_suspension {{ {} }}\nmod nt_hosted_runtime {{ {OBJECT} }}\n{SUPPORT}",
        MESSAGE.split("\n#[cfg(test)]").next().unwrap());
    fixture.push_str("\nmod hosted_thread_resources { use super::*;\n");
    fixture.push_str(item(RESOURCES, "pub(super) unsafe fn publish_object("));
    fixture.push_str("\n}\n");
    fixture.push_str(item(DRIVER, "unsafe fn call_on6("));
    fixture.push('\n');
    // The host fixture is portable. Native code retains its Win64 calling convention.
    fixture.push_str(&item(DRIVER, "extern \"win64\" fn s_ps_create_system_thread(")
        .replace("extern \"win64\"", "extern \"C\""));
    fixture.push_str(&format!("\nfn dispatch(ch: &PumpChannel, mut msg: PumpMessage, reply_cap: &mut u64) -> PumpMessage {{ {} }}\n",
        pump_body.replace("continue;", "return msg;")));
    fixture.push_str(&format!("\nfn grant(creator: nt_process::native_handle::NativeHandleCaller, desired_access: u32) -> Result<u32,u32> {{ unsafe {{ {grant} }} }}\n"));
    fixture.push_str(&format!("\nfn publish(runtime: HostedDriverThreadRuntime, creator: nt_process::native_handle::NativeHandleCaller, granted_access:u32) -> Result<u64, u32> {{ unsafe {{ hosted_thread_resources::publish_object({publication} }} }}\n"));
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("ntos-system-thread-access-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let result = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(source).arg("-o").arg(&binary).output().unwrap();
    assert!(result.status.success(), "actual thread access fixture compilation:\n{}", String::from_utf8_lossy(&result.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(dir);
    assert!(result.status.success(), "actual thread access fixture:\n{}\n{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn real_pm_stores_the_requested_thread_handle_grant() {
    let mut pm = nt_process::ProcessManager::new();
    let caller = pm.create_process("creator.exe", None, None);
    let target = pm.create_process("worker.exe", None, None);
    let tid = pm.create_thread(target, 0x1000, 0, true).unwrap();
    let grant = nt_process::map_thread_access(0x40);
    assert_eq!(grant, 0x40);
    let handle = pm.open_thread_by_client_id(caller, nt_process::ClientId {
        unique_process: target, unique_thread: tid,
    }, grant).unwrap();
    assert_eq!(pm.handle_access(caller, handle), Some(grant));
    assert_eq!(pm.lookup_handle(caller, handle), Some(nt_process::HandleObject::Thread(tid)));
}

#[test]
fn real_pm_stores_zero_access_thread_handle() {
    let mut pm = nt_process::ProcessManager::new();
    let caller = pm.create_process("creator.exe", None, None);
    let target = pm.create_process("worker.exe", None, None);
    let tid = pm.create_thread(target, 0x1000, 0, true).unwrap();
    let grant = nt_process::map_thread_access(0);
    assert_eq!(grant, 0);
    let handle = pm.open_thread_by_client_id(caller, nt_process::ClientId {
        unique_process: target, unique_thread: tid,
    }, grant).unwrap();
    assert_eq!(pm.handle_access(caller, handle), Some(0));
    assert_eq!(pm.lookup_handle(caller, handle), Some(nt_process::HandleObject::Thread(tid)));
    pm.close_handle(caller, handle).unwrap();
}

const SUPPORT: &str = r#"
use std::ptr::write_unaligned;
use nt_component_suspension::{ReceivedMessage, IpcBufferSnapshot};
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL: u64 = 0x772;
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xc000000du32 as i32;
mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const INVALID_PARAMETER: Self=Self(super::STATUS_INVALID_PARAMETER);
        pub fn raw(self) -> i32 { self.0 }
    }
}

const REQUESTED_ACCESS: u32 = 0x40;
const CREATOR: u32 = 41;
const WORKER_PID: u32 = 42;
const WORKER_TID: u32 = 43;
const PUBLIC: u32 = 44;
const BODY: u64 = 0x10000;
const BADGE: u64 = 15;
const REPLY: u64 = 17;
mod nt_process {
    // This sink preserves the exact mask it is asked to store. The independent
    // real PM test checks storage in the actual handle table.
    pub const STATUS_INVALID_HANDLE: u32 = 0xc0000008;
    pub const THREAD_ALL_ACCESS: u32 = 0x1fffff;
    pub struct ClientId { pub unique_process: u32, pub unique_thread: u32 }
    pub mod native_handle {
        #[derive(Clone, Copy)]
        pub struct NativeHandleCaller(pub u32);
        impl NativeHandleCaller { pub fn effective_process(self) -> u32 { self.0 } }
    }
}
"#;

const CASES: &str = r#"
#[derive(Clone, Copy, PartialEq, Eq)]
struct DomainId(u64);
impl DomainId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, PartialEq, Eq)]
struct Domain { domain_id: DomainId, cookie: u64 }
#[derive(Clone, Copy)]
struct HostedDriverThreadRuntime {
    construction: u64, instance: usize, handle: u64, domain: Domain, pml4: u64, tcb: u64,
}
const RUNTIME: HostedDriverThreadRuntime = HostedDriverThreadRuntime {
    construction: 71, instance: 2, handle: 72, domain: Domain { domain_id: DomainId(73), cookie: 74 },
    pml4: 75, tcb: 76,
};
#[derive(Clone, Copy)]
struct Lifetime;
impl Lifetime {
    fn process_id(self) -> u32 { WORKER_PID }
    fn thread_id(self) -> u32 { WORKER_TID }
}
struct Owner {
    instance: usize, handle: u64, domain: Domain, pml4: u64, tcb: u64,
    ready: bool, shared_entered: bool, thread: Option<Lifetime>,
    object: Option<nt_hosted_runtime::HostedDriverThreadObjectRecord>,
    stopped: bool, finished: bool, unreturned_public_handle: Option<(u32,u32)>,
}
static mut OWNER: Option<Owner> = None;
static mut PM_ACCESS: Option<u32> = None;
// Model the visible insertion contract of open_thread_by_client_id. The real
// PM tests independently exercise Bound invisibility and exact publication.
static mut PM_VISIBLE: bool = false;
static mut WIRE: Option<(usize,Option<u64>)> = None;
static mut IPC_BUFFER: [u64;nt_component_suspension::IPC_BUFFER_WORDS] = [0;nt_component_suspension::IPC_BUFFER_WORDS];
static mut EXPECTED_GRANT: Option<(u32,u32)> = None;
static mut GRANT_CALLS: u32=0;
fn expect_grant(desired:u32,granted:u32) { unsafe { EXPECTED_GRANT=Some((desired,granted)); } }

unsafe fn owner(construction: u64) -> &'static mut Owner {
    assert_eq!(construction, RUNTIME.construction);
    (&mut *std::ptr::addr_of_mut!(OWNER)).as_mut().unwrap()
}
fn reset() { unsafe {
    OWNER = Some(Owner { instance:RUNTIME.instance, handle:RUNTIME.handle, domain:RUNTIME.domain,
        pml4:RUNTIME.pml4, tcb:RUNTIME.tcb, ready:true, shared_entered:false,
        thread:Some(Lifetime), object:None, stopped:false, finished:false, unreturned_public_handle:None });
    PM_ACCESS = None;
    PM_VISIBLE = false;
    WIRE = None;
    IPC_BUFFER = [u64::MAX;nt_component_suspension::IPC_BUFFER_WORDS];
    EXPECTED_GRANT = None;
    GRANT_CALLS = 0;
} }
struct Pm;
impl Pm {
    fn validate_native_handle_caller(&self, caller:nt_process::native_handle::NativeHandleCaller) -> Result<(),u32> {
        assert_eq!(caller.effective_process(), CREATOR); Ok(())
    }
    fn thread_kernel_object(&self, tid:u32) -> Option<u64> { (tid==WORKER_TID).then_some(BODY) }
    fn open_thread_by_client_id(&mut self, pid:u32, target:nt_process::ClientId, access:u32) -> Result<u32,u32> {
        assert_eq!((pid,target.unique_process,target.unique_thread),(CREATOR,WORKER_PID,WORKER_TID));
        unsafe {
            assert!((*std::ptr::addr_of!(PM_ACCESS)).is_none());
            PM_ACCESS=Some(access);
            PM_VISIBLE=true;
        }
        Ok(PUBLIC)
    }
    fn close_handle(&mut self, pid:u32, handle:u32) -> Result<(),u32> {
        assert_eq!((pid,handle),(CREATOR,PUBLIC)); unsafe { PM_ACCESS=None; PM_VISIBLE=false; } Ok(())
    }
}
mod service_sec_image {
    use super::*;
    pub fn with_provider_process_manager<T>(f:impl FnOnce(&mut Pm)->Result<T,u32>)->Result<T,u32> { f(&mut Pm) }
    pub fn with_provider_security_managers<T>(f:impl FnOnce(&mut Pm,&mut ())->Result<T,u32>)->Result<T,u32> { f(&mut Pm,&mut ()) }
}
mod nt_user_host { pub mod ps_object_security {
    use super::super::*;
    // These are the admitted policy inputs and its expected output for each fixture.
    // The real caller/mode/access decision has independent nt-user-host tests.
    pub fn prepare_thread_creation_handle_grant(pm:&Pm,_:&mut (),creator:nt_process::native_handle::NativeHandleCaller,desired:u32)->Result<u32,u32> {
        pm.validate_native_handle_caller(creator)?;
        let (expected,grant)=unsafe { (&mut *std::ptr::addr_of_mut!(EXPECTED_GRANT)).take().expect("exact grant preparation") };
        assert_eq!(desired,expected);
        unsafe { GRANT_CALLS+=1; }
        Ok(grant)
    }
} }

struct PumpChannel;
struct PumpMessage { received: Option<ReceivedMessage>, badge:u64, mi:u64, m0:u64,m1:u64,m2:u64,m3:u64,m4:u64 }
fn captured(info:u64, args:[u64;6]) -> PumpMessage {
    let mut buffer = [0; nt_component_suspension::IPC_BUFFER_WORDS];
    buffer[5]=args[4];
    buffer[6]=args[5];
    let received=ReceivedMessage::new(BADGE,info,[args[0],args[1],args[2],args[3]],IpcBufferSnapshot::capture(|i|buffer[i]));
    // A subsequent IPC buffer use cannot change the owned message's access word.
    buffer.fill(u64::MAX);
    let [m0,m1,m2,m3]=received.registers();
    PumpMessage { badge:received.badge(), mi:received.info(), m0,m1,m2,m3,m4:received.word(4).unwrap_or(0), received:Some(received) }
}
mod driver_launch {
    use super::*;
    pub const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL:u64=super::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL;
    pub fn service_hosted_driver_ps_create_system_thread(_: &PumpChannel, start:u64, context:u64, attrs:u64,
        process:u64, client:u64, desired_access:u32, badge:u64, reply:u64) -> (i32,u64) {
        assert_eq!((start,context,attrs,process,client,badge,reply),(0x1000,0x2000,0,0,0,BADGE,REPLY));
        // Physical worker creation is replaced by the already-ready owner;
        // the actual service's publication expression is inserted by the harness.
        let creator=nt_process::native_handle::NativeHandleCaller(CREATOR);
        let granted_access=match grant(creator,desired_access) { Ok(value)=>value,Err(status)=>return (status as i32,0) };
        match publish(RUNTIME, creator, granted_access) {
            Ok(handle)=>(0,handle), Err(status)=>(status as i32,0),
        }
    }
}
fn pump_reply_recv4_traced(_: &PumpChannel, reply:u64, n:u64, status:u64, handle:u64,
    _:u64,_:u64,_:Option<()>,_:bool,_:Option<()>,_:Option<()>) -> PumpMessage {
    assert_eq!((reply,n),(REPLY,2));
    PumpMessage{received:None,badge:BADGE,mi:0,m0:status,m1:handle,m2:0,m3:0,m4:0}
}
unsafe fn component_call_ipc_buffer()->u64 { std::ptr::addr_of_mut!(IPC_BUFFER) as u64 }
unsafe fn call_on4_raw(info:u64,start:u64,context:u64,attrs:u64,process:u64) -> (u64,u64,u64,u64,u64) {
    let base=component_call_ipc_buffer();
    let client=core::ptr::read_volatile((base+8+4*8) as *const u64);
    let desired=core::ptr::read_volatile((base+8+5*8) as *const u64);
    let msg=captured(info,[start,context,attrs,process,client,desired]);
    let received=msg.received.as_ref().unwrap();
    WIRE=Some((received.message_len().unwrap(),received.word(5)));
    let result=dispatch(&PumpChannel,msg,&mut {REPLY});
    (0,result.m0,result.m1,0,0)
}
fn assert_published(access:u32) {
    unsafe {
        let row=owner(RUNTIME.construction);
        let object=row.object.expect("canonical Thread record");
        assert_eq!(object.canonical(),Some((u64::from(WORKER_PID),u64::from(WORKER_TID),u64::from(PUBLIC),access)));
        assert_eq!(object.key().body(),BODY);
        assert_eq!(row.unreturned_public_handle,Some((CREATOR,PUBLIC)));
        assert_eq!(*std::ptr::addr_of!(PM_ACCESS),Some(access));
    }
}
#[test]
fn native_create_prepares_invisible_handle_before_any_reply_or_copyout() {
    reset();
    // Execute the actual root publish_object before any transport sink can
    // issue a Reply. The creator has not written its output or sent PUBLISH.
    let creator=nt_process::native_handle::NativeHandleCaller(CREATOR);
    let value=publish(RUNTIME, creator, REQUESTED_ACCESS).unwrap();
    assert_eq!(value,u64::from(PUBLIC));
    unsafe {
        let row=owner(RUNTIME.construction);
        assert!(row.object.is_some(), "canonical worker object must stay retained");
        assert_eq!(row.unreturned_public_handle,Some((CREATOR,PUBLIC)));
        assert_eq!(*std::ptr::addr_of!(PM_ACCESS),Some(REQUESTED_ACCESS));
        assert!(!*std::ptr::addr_of!(PM_VISIBLE),
            "native preparation must not invoke visible open before provider publication");
    }
}
#[test]
fn native_create_refuses_foreign_runtime_before_any_table_effect() {
    reset();
    let creator=nt_process::native_handle::NativeHandleCaller(CREATOR);
    let foreign=HostedDriverThreadRuntime { handle:RUNTIME.handle+1,..RUNTIME };
    assert_eq!(publish(foreign,creator,REQUESTED_ACCESS),Err(nt_process::STATUS_INVALID_HANDLE));
    unsafe {
        let row=owner(RUNTIME.construction);
        assert!(row.object.is_none());
        assert!(row.unreturned_public_handle.is_none());
        assert_eq!(*std::ptr::addr_of!(PM_ACCESS),None);
        assert!(!*std::ptr::addr_of!(PM_VISIBLE));
    }
}
#[test]
fn caller_transports_desired_access_as_owned_sixth_word() {
    reset();
    expect_grant(REQUESTED_ACCESS,REQUESTED_ACCESS);
    let mut output=0u64;
    let status=s_ps_create_system_thread(&mut output as *mut u64 as u64,REQUESTED_ACCESS,0,0,0,0x1000,0x2000);
    assert_eq!((status,output),(STATUS_SUCCESS,u64::from(PUBLIC)));
    unsafe { assert_eq!(*std::ptr::addr_of!(WIRE),Some((6,Some(u64::from(REQUESTED_ACCESS))))); }
}
#[test]
fn owned_requested_mask_reaches_canonical_record_and_pm() {
    reset();
    expect_grant(REQUESTED_ACCESS,REQUESTED_ACCESS);
    let msg=captured((FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6,[0x1000,0x2000,0,0,0,u64::from(REQUESTED_ACCESS)]);
    assert_eq!(msg.received.as_ref().unwrap().word(5),Some(u64::from(REQUESTED_ACCESS)));
    let result=dispatch(&PumpChannel,msg,&mut {REPLY});
    assert_eq!((result.m0,result.m1),(0,u64::from(PUBLIC)));
    assert_published(REQUESTED_ACCESS);
}
#[test]
fn explicit_full_grant_legacy_control() {
    reset();
    expect_grant(nt_process::THREAD_ALL_ACCESS,nt_process::THREAD_ALL_ACCESS);
    let msg=captured((FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6,[0x1000,0x2000,0,0,0,u64::from(nt_process::THREAD_ALL_ACCESS)]);
    let result=dispatch(&PumpChannel,msg,&mut {REPLY});
    assert_eq!((result.m0,result.m1),(0,u64::from(PUBLIC)));
    assert_published(nt_process::THREAD_ALL_ACCESS);
}
#[test]
fn zero_output_rejected_without_owner_or_ipc() {
    reset();
    assert_eq!(s_ps_create_system_thread(0,REQUESTED_ACCESS,0,0,0,0x1000,0x2000),STATUS_INVALID_PARAMETER);
    unsafe { assert_eq!(*std::ptr::addr_of!(WIRE),None); assert_eq!(*std::ptr::addr_of!(PM_ACCESS),None); assert!(owner(RUNTIME.construction).object.is_none()); }
}
#[test]
fn malformed_owned_access_never_prepares_grant_or_publishes_handle() {
    for (length,access,owned) in [(5,0x40,true),(7,0x40,true),(0,0x40,true),(6,0x1_0000_0040,true),(6,0x40,false)] {
        reset();
        let mut msg=captured((FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|length,[0x1000,0x2000,0,0,0,access]);
        if !owned { msg.received=None; }
        let result=dispatch(&PumpChannel,msg,&mut {REPLY});
        assert_eq!((result.m0,result.m1),(u64::from(STATUS_INVALID_PARAMETER as u32),0));
        unsafe {
            assert_eq!(*std::ptr::addr_of!(GRANT_CALLS),0);
            assert_eq!(*std::ptr::addr_of!(PM_ACCESS),None);
            assert!(owner(RUNTIME.construction).object.is_none());
        }
    }
}
#[test]
fn mismatched_owned_access_identity_never_prepares_a_grant() {
    let info=(FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6;
    for mismatch_badge in [false,true] {
        reset();
        let mut msg=captured(info,[0x1000,0x2000,0,0,0,0x40]);
        if mismatch_badge { msg.badge+=1; } else {
            msg.received=Some(ReceivedMessage::new(BADGE,info|0x80,[0x1000,0x2000,0,0],
                IpcBufferSnapshot::capture(|_|0x40)));
        }
        let result=dispatch(&PumpChannel,msg,&mut {REPLY});
        assert_eq!((result.m0,result.m1),(u64::from(STATUS_INVALID_PARAMETER as u32),0));
        unsafe {
            assert_eq!(*std::ptr::addr_of!(GRANT_CALLS),0);
            assert_eq!(*std::ptr::addr_of!(PM_ACCESS),None);
            assert!(owner(RUNTIME.construction).object.is_none());
        }
    }
}
#[test]
fn canonical_publication_stores_exact_prepared_grant_including_zero() {
    for (desired,granted) in [(0,0),(0x8000_0000,0x0002_0048),(0x0200_0000,nt_process::THREAD_ALL_ACCESS),
        (0x0800_0040,REQUESTED_ACCESS),(0x0100_0040,0x0100_0040)] {
        reset();
        expect_grant(desired,granted);
        let mut output=0u64;
        assert_eq!(s_ps_create_system_thread(&mut output as *mut u64 as u64,desired,0,0,0,0x1000,0x2000),STATUS_SUCCESS);
        assert_eq!(output,u64::from(PUBLIC));
        assert_published(granted);
        unsafe { assert_eq!(*std::ptr::addr_of!(GRANT_CALLS),1); }
    }
}

"#;
