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
    // The host fixture is portable. Native code retains its Win64 calling convention.
    fixture.push_str(&item(DRIVER, "extern \"win64\" fn s_ps_create_system_thread(")
        .replace("extern \"win64\"", "extern \"C\""));
    fixture.push_str(&format!("\nfn dispatch(ch: &PumpChannel, mut msg: PumpMessage, reply_cap: &mut u64) -> PumpMessage {{ {} }}\n",
        pump_body.replace("continue;", "return msg;")));
    fixture.push_str(&format!("\nfn publish(runtime: HostedDriverThreadRuntime, creator: nt_process::native_handle::NativeHandleCaller) -> Result<u64, u32> {{ unsafe {{ hosted_thread_resources::publish_object({publication} }} }}\n"));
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
static mut WIRE: Option<(usize,Option<u64>)> = None;
unsafe fn owner(construction: u64) -> &'static mut Owner {
    assert_eq!(construction, RUNTIME.construction);
    (&mut *std::ptr::addr_of_mut!(OWNER)).as_mut().unwrap()
}
fn reset() { unsafe {
    OWNER = Some(Owner { instance:RUNTIME.instance, handle:RUNTIME.handle, domain:RUNTIME.domain,
        pml4:RUNTIME.pml4, tcb:RUNTIME.tcb, ready:true, shared_entered:false,
        thread:Some(Lifetime), object:None, stopped:false, finished:false, unreturned_public_handle:None });
    PM_ACCESS = None;
    WIRE = None;
} }
struct Pm;
impl Pm {
    fn validate_native_handle_caller(&self, caller:nt_process::native_handle::NativeHandleCaller) -> Result<(),u32> {
        assert_eq!(caller.effective_process(), CREATOR); Ok(())
    }
    fn thread_kernel_object(&self, tid:u32) -> Option<u64> { (tid==WORKER_TID).then_some(BODY) }
    fn open_thread_by_client_id(&mut self, pid:u32, target:nt_process::ClientId, access:u32) -> Result<u32,u32> {
        assert_eq!((pid,target.unique_process,target.unique_thread),(CREATOR,WORKER_PID,WORKER_TID));
        unsafe { assert!((*std::ptr::addr_of!(PM_ACCESS)).is_none()); PM_ACCESS=Some(access); }
        Ok(PUBLIC)
    }
    fn close_handle(&mut self, pid:u32, handle:u32) -> Result<(),u32> {
        assert_eq!((pid,handle),(CREATOR,PUBLIC)); unsafe { PM_ACCESS=None; } Ok(())
    }
}
mod service_sec_image {
    use super::*;
    pub fn with_provider_process_manager<T>(f:impl FnOnce(&mut Pm)->Result<T,u32>)->Result<T,u32> { f(&mut Pm) }
}
struct PumpChannel;
struct PumpMessage { received: Option<ReceivedMessage>, badge:u64, m0:u64,m1:u64,m2:u64,m3:u64,m4:u64 }
fn captured(info:u64, args:[u64;6]) -> PumpMessage {
    let mut buffer = [0; nt_component_suspension::IPC_BUFFER_WORDS];
    buffer[5]=args[4];
    buffer[6]=args[5];
    let received=ReceivedMessage::new(BADGE,info,[args[0],args[1],args[2],args[3]],IpcBufferSnapshot::capture(|i|buffer[i]));
    // A subsequent IPC buffer use cannot change the owned message's access word.
    buffer.fill(u64::MAX);
    let [m0,m1,m2,m3]=received.registers();
    PumpMessage { badge:received.badge(), m0,m1,m2,m3,m4:received.word(4).unwrap_or(0), received:Some(received) }
}
mod driver_launch {
    use super::*;
    pub fn service_hosted_driver_ps_create_system_thread(_: &PumpChannel, start:u64, context:u64, attrs:u64,
        process:u64, client:u64, badge:u64, reply:u64) -> (i32,u64) {
        assert_eq!((start,context,attrs,process,client,badge,reply),(0x1000,0x2000,0,0,0,BADGE,REPLY));
        // Physical worker creation is replaced by the already-ready owner;
        // the actual service's publication expression is inserted by the harness.
        match publish(RUNTIME, nt_process::native_handle::NativeHandleCaller(CREATOR)) {
            Ok(handle)=>(0,handle), Err(status)=>(status as i32,0),
        }
    }
}
fn pump_reply_recv4_traced(_: &PumpChannel, reply:u64, n:u64, status:u64, handle:u64,
    _:u64,_:u64,_:Option<()>,_:bool,_:Option<()>,_:Option<()>) -> PumpMessage {
    assert_eq!((reply,n),(REPLY,2));
    PumpMessage{received:None,badge:BADGE,m0:status,m1:handle,m2:0,m3:0,m4:0}
}
unsafe fn call_on5(info:u64,start:u64,context:u64,attrs:u64,process:u64,client:u64) -> (u64,u64,u64,u64,u64) {
    let msg=captured(info,[start,context,attrs,process,client,0]);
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
fn caller_transports_desired_access_as_owned_sixth_word() {
    reset();
    let mut output=0u64;
    let status=s_ps_create_system_thread(&mut output as *mut u64 as u64,REQUESTED_ACCESS,0,0,0,0x1000,0x2000);
    assert_eq!((status,output),(STATUS_SUCCESS,u64::from(PUBLIC)));
    unsafe { assert_eq!(*std::ptr::addr_of!(WIRE),Some((6,Some(u64::from(REQUESTED_ACCESS))))); }
}
#[test]
fn owned_requested_mask_reaches_canonical_record_and_pm() {
    reset();
    let msg=captured((FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6,[0x1000,0x2000,0,0,0,u64::from(REQUESTED_ACCESS)]);
    assert_eq!(msg.received.as_ref().unwrap().word(5),Some(u64::from(REQUESTED_ACCESS)));
    let result=dispatch(&PumpChannel,msg,&mut {REPLY});
    assert_eq!((result.m0,result.m1),(0,u64::from(PUBLIC)));
    assert_published(REQUESTED_ACCESS);
}
#[test]
fn explicit_full_grant_legacy_control() {
    reset();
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
"#;
