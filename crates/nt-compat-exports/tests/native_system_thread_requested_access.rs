//! Exercise the actual hosted PsCreateSystemThread caller, owned receive branch,
//! publication call and canonical object publication. Physical spawn/IPC and
//! the PM adapter are deterministic sinks; a separate real PM test checks grant storage.
#[path = "support/system_thread_attributes.rs"]
mod system_thread_attributes;

use std::process::Command;
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const RESOURCES: &str = include_str!("../../../components/ntos-executive/src/hosted_thread_resources.rs");
const MESSAGE: &str = include_str!("../../nt-component-suspension/src/message.rs");
const OBJECT: &str = include_str!("../../nt-hosted-runtime/src/hosted_driver_thread_object.rs");
const LAYOUT: &str = include_str!("../../nt-ntdll-layout/src/lib.rs");
const NATIVE_HANDLE: &str = include_str!("../../nt-process/src/native_handle.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find("\n}").expect(signature) + 2;
    &source[start..end]
}

#[test]
fn actual_hosted_system_thread_path_preserves_requested_access() {
    let service = item(DRIVER, "pub(crate) fn service_hosted_driver_ps_create_system_thread(");
    let target = service.find("resolve_system_thread_target(creator, process_handle)").unwrap();
    assert!(service.find("validate_native_system_thread_handle_scope(").unwrap() < target);
    assert!(target < service.find("let granted_access =").unwrap());
    let scope = service.split_once("let handle_attributes = match unsafe {").unwrap().1
        .split_once("\n    } {").unwrap().0;
    assert!(scope.contains("validate_native_system_thread_handle_scope("));
    let grant = service.split_once("let granted_access = match unsafe {").unwrap().1
        .split_once("\n    } {").unwrap().0;
    assert!(grant.contains("prepare_thread_creation_handle_grant("));
    assert!(service.find("let handle_attributes =").unwrap() < service.find("let granted_access =").unwrap());
    assert!(service.find("let granted_access =").unwrap() < service.find("build_hosted_driver_thread(").unwrap());
    for signature in ["pub(crate) unsafe fn call_on5_raw(", "unsafe fn call_on6_raw("] {
        assert!(item(DRIVER, signature).contains("component_call_ipc_buffer()"));
    }
    let resolver = item(DRIVER, "unsafe fn component_call_ipc_buffer(");
    for selector in ["ipc_buffer_for_stack_pointer", "hosted_worker_component_base_from_rsp", "FSD_WORKER_IPCBUF_OFFSET"] {
        assert!(resolver.contains(selector));
    }
    let publication = service.split_once("hosted_thread_resources::publish_object(")
        .expect("actual canonical publication").1.split_once("\n    } {").unwrap().0;
    let create = PUMP.split_once("} else if label == crate::driver_launch::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL")
        .unwrap().1.split_once("\n        } else if label").unwrap().0;
    let publish = PUMP.split_once("} else if label == crate::driver_launch::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL")
        .unwrap().1.split_once("\n        } else if label").unwrap().0;
    let kernel_flag = NATIVE_HANDLE.lines().find(|line| line.starts_with("pub const OBJ_KERNEL_HANDLE:")).unwrap();
    let kernel_tag = NATIVE_HANDLE.lines().find(|line| line.starts_with("pub const KERNEL_HANDLE_TAG:")).unwrap();
    let granularity = include_str!("../../nt-process/src/lib.rs").lines()
        .find(|line| line.starts_with("pub const CLIENT_ID_GRANULARITY:")).unwrap();
    let mut fixture = format!("extern crate alloc;\n{granularity}\nmod nt_component_suspension {{ {} }}\nmod nt_hosted_runtime {{ {OBJECT} }}\nmod nt_ntdll_layout {{\n#[repr(C)]\n#[derive(Copy, Clone, Debug, Default)]\n{}\n#[repr(C)]\n{}\n}}\n{kernel_flag}\n{kernel_tag}\n{}",
        MESSAGE.split("\n#[cfg(test)]").next().unwrap(), item(LAYOUT, "pub struct ObjectAttributes {"),
        item(LAYOUT, "pub struct ClientId {"),
        SUPPORT.replace("/* attributes */", &system_thread_attributes::policy()).replace("/* client-id codec */", item(NATIVE_HANDLE, "pub fn system_thread_client_id_word(")));
    fixture.push_str("\nmod hosted_thread_resources { use super::*;\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n");
    fixture.push_str(item(RESOURCES, "pub(super) struct SystemThreadHandlePublicationOrigin"));
    fixture.push('\n');
    // Test-only visibility so the harness can inspect the actual retained row's phase.
    fixture.push_str(&item(RESOURCES, "struct PendingPublicHandlePublication")
        .replace("struct Pending", "pub(super) struct Pending")
        .replace("    origin:", "    pub(super) origin:")
        .replace("    publication:", "    pub(super) publication:")
        .replace("    prepared_reply_acknowledged:", "    pub(super) prepared_reply_acknowledged:")
        .replace("    publication_attempted:", "    pub(super) publication_attempted:"));
    fixture.push('\n');
    fixture.push_str(item(RESOURCES, "pub(super) enum PublicHandlePublicationResult"));
    fixture.push('\n');
    for signature in [
        "pub(super) unsafe fn publish_object(", "unsafe fn abort_publication(",
        "pub(super) unsafe fn withdraw_unreturned_public_handle(", "pub(super) unsafe fn prepared_reply_for(",
        "unsafe fn publication_owner(", "pub(super) unsafe fn acknowledge_prepared_reply(",
        "pub(super) unsafe fn finish_public_handle_publication(", "pub(super) unsafe fn retire_confirmed_publications(",
    ] {
        fixture.push_str(item(RESOURCES, signature));
        fixture.push('\n');
    }
    fixture.push_str("\n}\n");
    for signature in ["unsafe fn capture_system_thread_object_attributes(", "unsafe fn call_on6_raw(",
        "unsafe fn park_system_thread_output_uncertain(", "unsafe fn acknowledge_system_thread_handle_output("] {
        fixture.push_str(item(DRIVER, signature));
        fixture.push('\n');
    }
    // Use Rust ABI so an unexpected scoped wall becomes a host test failure.
    fixture.push_str(&item(DRIVER, "extern \"win64\" fn s_ps_create_system_thread(")
        .replace("extern \"win64\" ", ""));
    fixture.push_str(item(PUMP, "fn system_thread_create_reply_ready("));
    fixture.push('\n');
    for (name, branch) in [("dispatch", create), ("dispatch_publish", publish)] {
        let body = branch.split_once("\n        {\n").unwrap().1;
        fixture.push_str(&format!("\nfn {name}(ch: &PumpChannel, mut msg: PumpMessage, reply_cap: &mut u64) -> PumpMessage {{ let label=msg.mi>>12; {} }}\n",
            body.replace("outcome.wall(msg);\n                break;", "return wall(msg);")
                .replace("continue;", "return msg;")));
    }
    fixture.push_str(&format!("\nfn scope(creator: nt_process::native_handle::NativeHandleCaller, object_attributes: u64) -> Result<u32,u32> {{ unsafe {{ {scope} }} }}\n"));
    fixture.push_str(&format!("\nfn grant(creator: nt_process::native_handle::NativeHandleCaller, desired_access: u32) -> Result<u32,u32> {{ unsafe {{ {grant} }} }}\n"));
    fixture.push_str(&format!("\nfn publish_requested(runtime: HostedDriverThreadRuntime, origin: SystemThreadHandlePublicationOrigin, granted_access:u32, handle_attributes:u32, client_id:u64) -> Result<(u64,u64), u32> {{ unsafe {{ hosted_thread_resources::publish_object({publication} }} }}\n"));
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
use std::ptr::{read_unaligned, write_unaligned};
use nt_ntdll_layout::ObjectAttributes;
use nt_component_suspension::{ReceivedMessage, IpcBufferSnapshot};
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL: u64 = 0x772;
const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL: u64 = 0x7f3;
const STATUS_SUCCESS: i32 = 0;
const STATUS_SUCCESS_I32: i32 = 0;
const PUBLISH_REPLY: u64 = 18;
mod nt_kernel_exec { pub mod provider_park { pub const PARK_MESSAGE_INFO:u64=0xffff_ffff_ffff_f000; } }
const STATUS_INVALID_PARAMETER: i32 = 0xc000000du32 as i32;
const STATUS_NOT_SUPPORTED: i32 = 0xc00000bbu32 as i32;
mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const INVALID_PARAMETER: Self=Self(super::STATUS_INVALID_PARAMETER);
        pub fn raw(self) -> i32 { self.0 }
    }
}

const REQUESTED_ACCESS: u32 = 0x40;
const CREATOR: u32 = 41;
const WORKER_PID: u32 = 48;
const WORKER_TID: u32 = 52;
const PUBLIC: u32 = 44;
const BODY: u64 = 0x10000;
const BADGE: u64 = 15;
const REPLY: u64 = 17;
mod nt_process {
    // This sink preserves the exact mask it is asked to store. The independent
    // real PM test checks storage in the actual handle table.
    pub const STATUS_INVALID_HANDLE: u32 = 0xc0000008;
    pub const THREAD_ALL_ACCESS: u32 = 0x1fffff;
    pub const STATUS_INSUFFICIENT_RESOURCES: u32=0xc000009a;
    pub struct ClientId { pub unique_process: u32, pub unique_thread: u32 }
    pub mod native_handle {
        use super::super::*;
        /* client-id codec */
        pub use super::super::KERNEL_HANDLE_TAG;
        /* attributes */
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct NativeHandleCaller(pub u32);
        impl NativeHandleCaller { pub fn effective_process(self) -> u32 { self.0 } }
        pub struct NativeThreadProcessReference;
        impl NativeThreadProcessReference {
            pub fn thread_lifetime(&self)->Lifetime { Lifetime }
            pub fn thread_body(&self)->Option<u64> { Some(BODY) }
        }
        pub struct NativePsHandlePublication { pub bound:bool, pub value:u64 }
        impl NativePsHandlePublication {
            pub fn value(&self)->u64 { self.value }
            pub fn publish(&mut self,_:&mut Pm)->Result<u64,u32> {
                unsafe {
                    assert!(self.bound && !PM_VISIBLE && PM_ACCESS.is_some());
                    PM_PUBLISH_CALLS+=1;
                    if PM_REFUSE_PUBLISH { return Err(nt_process::STATUS_INVALID_HANDLE); }
                    self.bound=false; PM_VISIBLE=true; Ok(self.value())
                }
            }
            pub fn abort(&mut self,_:&mut Pm)->Result<(),u32> {
                unsafe {
                    assert!(self.bound && !PM_VISIBLE && PM_ACCESS.is_some());
                    PM_ABORT_CALLS+=1;
                    if PM_REFUSE_ABORT { return Err(nt_process::STATUS_INVALID_HANDLE); }
                    self.bound=false; PM_ACCESS=None; PM_ATTRIBUTES=None; Ok(())
                }
            }
        }
    }
}
"#;

const CASES: &str = r#"
use hosted_thread_resources::{SystemThreadHandlePublicationOrigin, PendingPublicHandlePublication, PublicHandlePublicationResult};
use nt_process::native_handle::{NativeHandleCaller,NativeThreadProcessReference,NativePsHandlePublication};
// Physical identities are deterministic sinks here; the real ingress crate separately
// tests canonical admitted Call/Reply and successive dispatch epochs.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct PeerRoute(u64);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct LaneDispatchIdentity(u64,u64);
impl LaneDispatchIdentity { fn lane(self)->u64{self.0} fn epoch(self)->u64{self.1} }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum PhysicalSourceKind { Primary, SystemThread { handle:u64 } }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct PhysicalSource { kind:PhysicalSourceKind, tcb:u64 }
const ORIGIN:SystemThreadHandlePublicationOrigin=SystemThreadHandlePublicationOrigin{
    creator:NativeHandleCaller(CREATOR), route:PeerRoute(10),
    source:PhysicalSource{kind:PhysicalSourceKind::SystemThread{handle:11},tcb:12},
    dispatch:LaneDispatchIdentity(13,29), reply:REPLY, is_publish:false,
};
const CURRENT:SystemThreadHandlePublicationOrigin=SystemThreadHandlePublicationOrigin{
    dispatch:LaneDispatchIdentity(13,32),reply:PUBLISH_REPLY,is_publish:true,..ORIGIN
};
const SELECTOR:u64=1;
#[derive(Clone, Copy, PartialEq, Eq)]
struct DomainId(u64);
impl DomainId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, PartialEq, Eq)]
struct Domain { domain_id: DomainId, cookie: u64 }
#[derive(Clone, Copy)]
struct HostedDriverThreadRuntime {
    construction: usize, instance: usize, handle: u64, domain: Domain, pml4: u64, tcb: u64,
}
const RUNTIME: HostedDriverThreadRuntime = HostedDriverThreadRuntime {
    construction: 0, instance: 2, handle: 72, domain: Domain { domain_id: DomainId(73), cookie: 74 },
    pml4: 75, tcb: 76,
};
#[derive(Clone, Copy, PartialEq, Eq)]
struct Lifetime;
impl Lifetime {
    fn process_id(self) -> u32 { WORKER_PID }
    fn thread_id(self) -> u32 { WORKER_TID }
}
enum ProtocolStartFailure { NoEffect(()), CommitRefused(u32), ResumeUncertain(u64) }
unsafe fn start_prepared_worker(selector:u64,instance:usize,handle:u64,commit:impl FnOnce()->Result<(),u32>)
    -> Option<Result<(), ProtocolStartFailure>> {
    assert_eq!((selector,instance,handle),(SELECTOR,RUNTIME.instance,RUNTIME.handle));
    assert!(!PM_VISIBLE);
    let result=commit();
    assert_eq!(PM_VISIBLE,result.is_ok());
    if result.is_ok() && RESUME_UNCERTAIN {
        return Some(Err(ProtocolStartFailure::ResumeUncertain(123)));
    }
    Some(result.map_err(ProtocolStartFailure::CommitRefused))
}
fn mark_unstarted_cancelled(row:&mut Construction) {row.unstarted_cleanup=Some(true);}
fn defer_unstarted_abort(row:&mut Construction) {row.unstarted_cleanup=Some(false);}
struct Construction {
    unstarted_cleanup:Option<bool>,
    instance: usize, handle: u64, domain: Domain, pml4: u64, tcb: u64,
    ready: bool, shared_entered: bool, shared_retired:bool, thread: Option<Lifetime>,
    reference:Option<NativeThreadProcessReference>,
    object: Option<nt_hosted_runtime::HostedDriverThreadObjectRecord>,
    stopped: bool, finished: bool, pending_publication: Option<PendingPublicHandlePublication>,
}
static mut OWNERS:Vec<Construction>=Vec::new();
static mut PENDING_PUBLICATIONS:usize=0;
static mut PM_ACCESS: Option<u32> = None;
static mut PM_ATTRIBUTES: Option<u32> = None;
// The actual PM helper's independence, invisible bound generation and grants are
// separately exercised with the real ProcessManager below.
static mut RESUME_UNCERTAIN: bool = false;
static mut PM_VISIBLE: bool = false;
static mut PM_REFUSE_PUBLISH:bool=false;
static mut PM_REFUSE_ABORT:bool=false;
static mut PM_PUBLISH_CALLS:usize=0;
static mut PM_ABORT_CALLS:usize=0;
static mut CLEANUPS:usize=0;
static mut WIRE: Option<(usize,Option<u64>,Option<u64>)> = None;
static mut IPC_BUFFER: [u64;nt_component_suspension::IPC_BUFFER_WORDS] = [0;nt_component_suspension::IPC_BUFFER_WORDS];
static mut EXPECTED_GRANT: Option<(u32,u32)> = None;
static mut GRANT_CALLS: u32=0;
fn expect_grant(desired:u32,granted:u32) { unsafe { EXPECTED_GRANT=Some((desired,granted)); } }

unsafe fn owner(construction: usize) -> &'static mut Construction {
    (&mut *std::ptr::addr_of_mut!(OWNERS)).get_mut(construction).unwrap()
}
fn reset() { unsafe {
    OWNERS=vec![Construction { unstarted_cleanup:None, instance:RUNTIME.instance, handle:RUNTIME.handle, domain:RUNTIME.domain,
        pml4:RUNTIME.pml4, tcb:RUNTIME.tcb, ready:true, shared_entered:false, shared_retired:false,
        thread:Some(Lifetime), reference:Some(NativeThreadProcessReference), object:None,
        stopped:false, finished:false, pending_publication:None }];
    PENDING_PUBLICATIONS=0;
    PM_ACCESS=None;
    PM_ATTRIBUTES=None;
    PM_VISIBLE=false;
    RESUME_UNCERTAIN=false;
    PM_REFUSE_PUBLISH=false;
    PM_REFUSE_ABORT=false;
    PM_PUBLISH_CALLS=0;
    PM_ABORT_CALLS=0;
    CLEANUPS=0;
    WIRE=None;
    IPC_BUFFER=[u64::MAX;nt_component_suspension::IPC_BUFFER_WORDS];
    EXPECTED_GRANT=None;
    GRANT_CALLS=0;
} }
struct Pm;
impl Pm {
    fn validate_native_handle_caller(&self, caller:NativeHandleCaller) -> Result<(),u32> {
        assert_eq!(caller.effective_process(),CREATOR); Ok(())
    }
    // The real caller/mode/scope policy is independently exercised against ProcessManager.
    // Exercise the shared attribute decoder on the stored wire value.
    fn validate_native_system_thread_handle_scope(&self,caller:NativeHandleCaller,attributes:u64)->Result<u32,u32> {
        self.validate_native_handle_caller(caller)?;
        nt_process::native_handle::system_thread_handle_attributes(
            u32::try_from(attributes).map_err(|_|STATUS_INVALID_PARAMETER as u32)?)
    }
    fn thread_kernel_object(&self, tid:u32) -> Option<u64> { (tid==WORKER_TID).then_some(BODY) }
    fn prepare_authorized_native_thread_handle(&mut self,caller:NativeHandleCaller,
        reference:&NativeThreadProcessReference,access:u32,attributes:u32)->Result<NativePsHandlePublication,u32> {
        assert_eq!(caller.effective_process(),CREATOR);
        assert_eq!(reference.thread_body(),Some(BODY));
        assert_eq!(attributes & !(OBJ_KERNEL_HANDLE | 2),0);
        unsafe {
            assert!(PM_ACCESS.is_none() && PM_ATTRIBUTES.is_none() && !PM_VISIBLE);
            PM_ACCESS=Some(access); PM_ATTRIBUTES=Some(attributes);
        }
        let value=u64::from(PUBLIC) | if attributes & OBJ_KERNEL_HANDLE != 0 { KERNEL_HANDLE_TAG } else { 0 };
        Ok(NativePsHandlePublication{bound:true,value})
    }
}
// A semantic retry sink proves an already-shared-retired worker can be handed
// off only after exact publication ownership clears; it never sends or stops.
unsafe fn retry_exited_hosted_system_thread_after_publication(instance:usize,handle:u64) {
    assert_eq!((instance,handle),(RUNTIME.instance,RUNTIME.handle));
    assert!(owner(RUNTIME.construction).pending_publication.is_none());
    CLEANUPS+=1;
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
fn publish(runtime:HostedDriverThreadRuntime,origin:SystemThreadHandlePublicationOrigin,
    granted_access:u32,handle_attributes:u32)->Result<(u64,u64),u32>{
    publish_requested(runtime,origin,granted_access,handle_attributes,0)
}
mod driver_launch {
    use super::*;
    pub const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL:u64=super::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL;
    pub const FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL:u64=super::FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL;
    pub fn service_hosted_driver_ps_create_system_thread(_: &PumpChannel, start:u64, context:u64, attrs:u64,
        process:u64, client:u64, desired_access:u32, badge:u64, reply:u64) -> (i32,u64,u64,u64) {
        assert_eq!((start,context,process,badge,reply),(0x1000,0x2000,0,BADGE,REPLY));
        assert!(client<=1);
        let handle_attributes=match scope(ORIGIN.creator,attrs) {
            Ok(value)=>value,Err(status)=>return (status as i32,0,0,0),
        };
        let granted_access=match grant(ORIGIN.creator,desired_access) {
            Ok(value)=>value,Err(status)=>return (status as i32,0,0,0),
        };
        match publish_requested(RUNTIME, ORIGIN, granted_access, handle_attributes, client) {
            Ok((value,selector))=>(0,value,selector,ORIGIN.dispatch.epoch()),
            Err(status)=>(status as i32,0,0,0),
        }
    }
    pub fn prepared_system_thread_reply_at(_: &PumpChannel,reply:u64)->Result<Option<[u64;4]>,()> {
        unsafe { hosted_thread_resources::prepared_reply_for(ORIGIN.route,reply).map(|row|
            row.map(|(origin,words)|{ assert_eq!(origin,ORIGIN); words })) }
    }
    pub fn service_hosted_driver_ps_publish_system_thread_handle(_: &PumpChannel,value:u64,selector:u64,
        epoch:u64,echo:u64,badge:u64,reply:u64)->Option<(i32,u64,u64,u64)> {
        assert_eq!((badge,reply),(BADGE,PUBLISH_REPLY));
        // Simulate only the already authenticated current Call, not a publication decision.
        match unsafe { hosted_thread_resources::finish_public_handle_publication(CURRENT,value,selector,epoch,echo) } {
            PublicHandlePublicationResult::Published{instance,handle}=>{
                unsafe { retry_exited_hosted_system_thread_after_publication(instance,handle); } Some((0,0,0,0))
            }
            PublicHandlePublicationResult::Refused{status,instance,handle}=>{
                unsafe { retry_exited_hosted_system_thread_after_publication(instance,handle); } Some((status as i32,0,0,0))
            }
            PublicHandlePublicationResult::Uncertain=>None,
        }
    }
}
fn wall(_:PumpMessage)->PumpMessage { panic!("unexpected retained publication wall") }
fn pump_reply_recv4_traced(_: &PumpChannel, reply:u64, n:u64, status:u64, handle:u64,
    selector:u64,epoch:u64,_:Option<()>,prepare:bool,_:Option<()>,_:Option<()>) -> PumpMessage {
    assert_eq!(n,4);
    assert_eq!(reply,if prepare{REPLY}else{PUBLISH_REPLY});
    if prepare && handle!=0 {
        // The physical Reply sink acknowledges only the exact retained prepared owner.
        unsafe {
            assert!(!PM_VISIBLE);
            assert!(hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[status,handle,selector,epoch]));
        }
    }
    PumpMessage{received:None,badge:BADGE,mi:n,m0:status,m1:handle,m2:selector,m3:epoch,m4:0}
}
unsafe fn component_call_ipc_buffer()->u64 { std::ptr::addr_of_mut!(IPC_BUFFER) as u64 }
unsafe fn call_on4_raw(info:u64,a:u64,b:u64,c:u64,d:u64)->(u64,u64,u64,u64,u64) {
    let result=match info>>12 {
        FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL=>{
            let base=component_call_ipc_buffer();
            let client=core::ptr::read_volatile((base+8+4*8) as *const u64);
            let desired=core::ptr::read_volatile((base+8+5*8) as *const u64);
            let msg=captured(info,[a,b,c,d,client,desired]);
            let received=msg.received.as_ref().unwrap();
            WIRE=Some((received.message_len().unwrap(),received.word(2),received.word(5)));
            dispatch(&PumpChannel,msg,&mut {REPLY})
        }
        FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_PUBLISH_LABEL=>{
            let msg=captured(info,[a,b,c,d,0,0]);
            dispatch_publish(&PumpChannel,msg,&mut {PUBLISH_REPLY})
        }
        _=>panic!("unexpected provider park"),
    };
    (result.mi,result.m0,result.m1,result.m2,result.m3)
}
fn assert_published(access:u32, attributes:u32, value:u64) {
    unsafe {
        let row=owner(RUNTIME.construction);
        let object=row.object.expect("canonical Thread record");
        assert_eq!(object.canonical(),Some((u64::from(WORKER_PID),u64::from(WORKER_TID),value,access)));
        assert_eq!(object.key().body(),BODY);
        assert_eq!(*std::ptr::addr_of!(PM_ACCESS),Some(access));
        assert_eq!(*std::ptr::addr_of!(PM_ATTRIBUTES),Some(attributes));
    }
}
#[test]
fn native_create_prepares_invisible_handle_before_any_reply_or_copyout() {
    reset();
    // Execute the actual root publish_object before any transport sink can
    // issue a Reply. The creator has not written its output or sent PUBLISH.
    let value=publish(RUNTIME, ORIGIN, REQUESTED_ACCESS,0).unwrap();
    assert_eq!(value,(u64::from(PUBLIC),SELECTOR));
    unsafe {
        let row=owner(RUNTIME.construction);
        assert!(row.object.is_some(), "canonical worker object must stay retained");
        let pending=row.pending_publication.as_ref().unwrap();
        assert_eq!(pending.origin,ORIGIN);
        assert!(!pending.prepared_reply_acknowledged);
        assert_eq!(*std::ptr::addr_of!(PM_ACCESS),Some(REQUESTED_ACCESS));
        assert!(!*std::ptr::addr_of!(PM_VISIBLE),
            "native preparation must not invoke visible open before provider publication");
    }
}
#[test]
fn native_create_refuses_foreign_runtime_before_any_table_effect() {
    reset();
    let foreign=HostedDriverThreadRuntime { handle:RUNTIME.handle+1,..RUNTIME };
    assert_eq!(publish(foreign,ORIGIN,REQUESTED_ACCESS,0),Err(nt_process::STATUS_INVALID_HANDLE));
    unsafe {
        let row=owner(RUNTIME.construction);
        assert!(row.object.is_none());
        assert!(row.pending_publication.is_none());
        assert_eq!(*std::ptr::addr_of!(PM_ACCESS),None);
        assert!(!*std::ptr::addr_of!(PM_VISIBLE));
    }
}
#[test]
fn exact_owner_requires_ack_current_source_and_origin_epoch() {
    reset();
    let (value,selector)=publish(RUNTIME,ORIGIN,REQUESTED_ACCESS,0).unwrap();
    let epoch=ORIGIN.dispatch.epoch();
    unsafe {
        assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),1);
        assert_eq!(hosted_thread_resources::prepared_reply_for(ORIGIN.route,ORIGIN.reply),Ok(Some((ORIGIN,[0,value,selector,epoch]))));
        assert!(matches!(hosted_thread_resources::finish_public_handle_publication(CURRENT,value,selector,epoch,0),PublicHandlePublicationResult::Uncertain));
        assert!(!hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[0,value+4,selector,ORIGIN.dispatch.epoch()]));
        assert!(!hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[0,value,selector+1,ORIGIN.dispatch.epoch()]));
        assert!(hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[0,value,selector,ORIGIN.dispatch.epoch()]));
        assert!(!hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[0,value,selector,ORIGIN.dispatch.epoch()]));
        assert_eq!(hosted_thread_resources::prepared_reply_for(ORIGIN.route,ORIGIN.reply),Ok(None));
        for current in [
            ORIGIN,
            SystemThreadHandlePublicationOrigin{creator:NativeHandleCaller(CREATOR+1),..CURRENT},
            SystemThreadHandlePublicationOrigin{route:PeerRoute(99),..CURRENT},
            SystemThreadHandlePublicationOrigin{source:PhysicalSource{tcb:99,..CURRENT.source},..CURRENT},
            SystemThreadHandlePublicationOrigin{dispatch:LaneDispatchIdentity(99,32),..CURRENT},
            SystemThreadHandlePublicationOrigin{dispatch:LaneDispatchIdentity(13,28),..CURRENT},
        ] {
            assert!(matches!(hosted_thread_resources::finish_public_handle_publication(current,value,selector,epoch,0),PublicHandlePublicationResult::Uncertain));
        }
        assert!(matches!(hosted_thread_resources::finish_public_handle_publication(CURRENT,value,selector,epoch-1,0),PublicHandlePublicationResult::Uncertain));
        assert_eq!(*std::ptr::addr_of!(PM_PUBLISH_CALLS),0);
        assert!(!PM_VISIBLE);
        let row=owner(RUNTIME.construction);
        row.shared_retired=true; row.stopped=true;
        assert!(matches!(hosted_thread_resources::finish_public_handle_publication(CURRENT,value,selector,epoch,0),
            PublicHandlePublicationResult::Published{instance:2,handle:72}));
        assert!(PM_VISIBLE);
        assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),0);
        assert!(matches!(hosted_thread_resources::finish_public_handle_publication(CURRENT,value,selector,epoch,0),PublicHandlePublicationResult::Uncertain));
        assert_eq!(*std::ptr::addr_of!(PM_PUBLISH_CALLS),1);
        hosted_thread_resources::retire_confirmed_publications(ORIGIN.route,ORIGIN.source);
        assert!(PM_VISIBLE);
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),0);
    }
}
#[test]
fn ordinary_interim_publication_requires_same_dispatch_new_reply() {
    reset();
    let origin=SystemThreadHandlePublicationOrigin{source:PhysicalSource{kind:PhysicalSourceKind::Primary,..ORIGIN.source},..ORIGIN};
    let (value,selector)=publish(RUNTIME,origin,REQUESTED_ACCESS,0).unwrap();
    unsafe {
        assert!(hosted_thread_resources::acknowledge_prepared_reply(origin,[0,value,selector,origin.dispatch.epoch()]));
        let later=SystemThreadHandlePublicationOrigin{dispatch:CURRENT.dispatch,reply:PUBLISH_REPLY,is_publish:true,..origin};
        assert!(matches!(hosted_thread_resources::finish_public_handle_publication(later,value,selector,origin.dispatch.epoch(),0),PublicHandlePublicationResult::Uncertain));
        let interim=SystemThreadHandlePublicationOrigin{reply:PUBLISH_REPLY,is_publish:true,..origin};
        assert!(matches!(hosted_thread_resources::finish_public_handle_publication(interim,value,selector,origin.dispatch.epoch(),0),PublicHandlePublicationResult::Published{..}));
    }
}
#[test]
fn refusal_needs_exact_abort_and_uncertain_attempt_is_not_replayed() {
    for refuse_abort in [false,true] {
        reset();
        let (value,selector)=publish(RUNTIME,ORIGIN,REQUESTED_ACCESS,0).unwrap();
        unsafe {
            assert!(hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[0,value,selector,ORIGIN.dispatch.epoch()]));
            PM_REFUSE_PUBLISH=true;
            PM_REFUSE_ABORT=refuse_abort;
            let result=hosted_thread_resources::finish_public_handle_publication(CURRENT,value,selector,ORIGIN.dispatch.epoch(),0);
            if refuse_abort {
                assert!(matches!(result,PublicHandlePublicationResult::Uncertain));
                assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),1);
                assert!(owner(RUNTIME.construction).pending_publication.is_some());
            } else {
                assert!(matches!(result,PublicHandlePublicationResult::Refused{status:nt_process::STATUS_INVALID_HANDLE,instance:2,handle:72}));
                assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),0);
                assert!(owner(RUNTIME.construction).pending_publication.is_none());
            }
            assert!(!PM_VISIBLE);
            assert_eq!(*std::ptr::addr_of!(PM_PUBLISH_CALLS),1);
            assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),1);
            assert!(matches!(hosted_thread_resources::finish_public_handle_publication(CURRENT,value,selector,ORIGIN.dispatch.epoch(),0),PublicHandlePublicationResult::Uncertain));
            assert_eq!(*std::ptr::addr_of!(PM_PUBLISH_CALLS),1);
            assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),1);
        }
    }
}
#[test]
fn creator_retirement_cannot_abort_an_entered_activation() {
    reset();
    let (value,selector)=publish(RUNTIME,ORIGIN,REQUESTED_ACCESS,0).unwrap();
    unsafe {
        let epoch=ORIGIN.dispatch.epoch();
        assert!(hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[0,value,selector,epoch]));
        RESUME_UNCERTAIN=true;
        assert!(matches!(hosted_thread_resources::finish_public_handle_publication(
            CURRENT,value,selector,epoch,0),PublicHandlePublicationResult::Uncertain));
        assert!(PM_VISIBLE);
        hosted_thread_resources::retire_confirmed_publications(ORIGIN.route,ORIGIN.source);
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),0);
        assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),1);
        assert!(owner(RUNTIME.construction).unstarted_cleanup.is_none());
    }
}
#[test]
fn retirement_reclaims_only_creator_exact_bound_owner_and_defers_worker_cleanup() {
    reset();
    let (value,selector)=publish(RUNTIME,ORIGIN,REQUESTED_ACCESS,0).unwrap();
    unsafe {
        owner(RUNTIME.construction).shared_retired=true;
        hosted_thread_resources::retire_confirmed_publications(PeerRoute(99),ORIGIN.source);
        hosted_thread_resources::retire_confirmed_publications(ORIGIN.route,PhysicalSource{tcb:99,..ORIGIN.source});
        assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),1);
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),0);
        assert!(hosted_thread_resources::acknowledge_prepared_reply(ORIGIN,[0,value,selector,ORIGIN.dispatch.epoch()]));
        assert!(hosted_thread_resources::withdraw_unreturned_public_handle(RUNTIME,ORIGIN,value).is_err());
        hosted_thread_resources::retire_confirmed_publications(ORIGIN.route,ORIGIN.source);
        assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),0);
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),1);
        assert_eq!(*std::ptr::addr_of!(CLEANUPS),0);
        assert_eq!(owner(RUNTIME.construction).unstarted_cleanup,Some(true));
        hosted_thread_resources::retire_confirmed_publications(ORIGIN.route,ORIGIN.source);
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),1);
        assert_eq!(*std::ptr::addr_of!(CLEANUPS),0);
        assert_eq!(owner(RUNTIME.construction).unstarted_cleanup,Some(true));
    }
}
#[test]
fn pre_reply_withdrawal_requires_same_origin_and_preserves_failed_abort() {
    reset();
    let (value,_)=publish(RUNTIME,ORIGIN,REQUESTED_ACCESS,0).unwrap();
    unsafe {
        assert!(hosted_thread_resources::withdraw_unreturned_public_handle(RUNTIME,CURRENT,value).is_err());
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),0);
        PM_REFUSE_ABORT=true;
        assert!(hosted_thread_resources::withdraw_unreturned_public_handle(RUNTIME,ORIGIN,value).is_err());
        assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),1);
        assert!(owner(RUNTIME.construction).pending_publication.is_some());
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),1);
        PM_REFUSE_ABORT=false;
        hosted_thread_resources::retire_confirmed_publications(ORIGIN.route,ORIGIN.source);
        assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),0);
        assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),2);
        assert!(!PM_VISIBLE);
        assert_eq!(*std::ptr::addr_of!(CLEANUPS),0);
    }
}
#[test]
fn requested_client_id_uses_the_bound_worker_and_independent_handle() {
    reset();
    expect_grant(REQUESTED_ACCESS,REQUESTED_ACCESS);
    let mut output=0u64;
    let mut client=[u64::MAX;2];
    let status=s_ps_create_system_thread(&mut output as *mut u64 as u64,REQUESTED_ACCESS,0,0,
        client.as_mut_ptr() as u64,0x1000,0x2000);
    assert_eq!((status,output),(STATUS_SUCCESS,u64::from(PUBLIC)));
    assert_eq!(client,[u64::from(WORKER_PID),u64::from(WORKER_TID)]);
    assert_published(REQUESTED_ACCESS,0,output);
    unsafe { assert!(PM_VISIBLE); assert_eq!(*std::ptr::addr_of!(PM_PUBLISH_CALLS),1); }
}
#[test]
fn caller_transports_desired_access_as_owned_sixth_word() {
    reset();
    expect_grant(REQUESTED_ACCESS,REQUESTED_ACCESS);
    let mut output=0u64;
    let status=s_ps_create_system_thread(&mut output as *mut u64 as u64,REQUESTED_ACCESS,0,0,0,0x1000,0x2000);
    assert_eq!((status,output),(STATUS_SUCCESS,u64::from(PUBLIC)));
    unsafe { assert_eq!(*std::ptr::addr_of!(WIRE),Some((6,Some(0),Some(u64::from(REQUESTED_ACCESS))))); assert!(PM_VISIBLE); }
}
#[test]
fn caller_transports_anonymous_kernel_attributes_to_exact_tagged_publication() {
    for flags in [OBJ_KERNEL_HANDLE, 0x42, 0x242] {
        reset();
        expect_grant(REQUESTED_ACCESS,REQUESTED_ACCESS);
        let mut attributes=ObjectAttributes::default();
        attributes.length=core::mem::size_of::<ObjectAttributes>() as u32;
        attributes.attributes=flags;
        let mut output=0u64;
        let status=s_ps_create_system_thread(&mut output as *mut u64 as u64,REQUESTED_ACCESS,
            &attributes as *const ObjectAttributes as u64,0,0,0x1000,0x2000);
        let expected=u64::from(PUBLIC) | if flags & OBJ_KERNEL_HANDLE != 0 { KERNEL_HANDLE_TAG } else { 0 };
        assert_eq!((status,output),(STATUS_SUCCESS,expected));
        assert_published(REQUESTED_ACCESS,flags & !0x40,expected);
        unsafe {
            assert_eq!(*std::ptr::addr_of!(WIRE),Some((6,Some(u64::from(flags & !0x40)),Some(u64::from(REQUESTED_ACCESS)))));
            assert_eq!(*std::ptr::addr_of!(GRANT_CALLS),1);
            assert_eq!(*std::ptr::addr_of!(PM_PUBLISH_CALLS),1);
            assert_eq!(*std::ptr::addr_of!(PM_ABORT_CALLS),0);
            assert_eq!(*std::ptr::addr_of!(PENDING_PUBLICATIONS),0);
            assert!(PM_VISIBLE);
            assert!(owner(RUNTIME.construction).pending_publication.is_none());
        }
    }
}
#[test]
fn owned_requested_mask_reaches_canonical_record_and_pm() {
    reset();
    expect_grant(REQUESTED_ACCESS,REQUESTED_ACCESS);
    let msg=captured((FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6,[0x1000,0x2000,0,0,0,u64::from(REQUESTED_ACCESS)]);
    assert_eq!(msg.received.as_ref().unwrap().word(5),Some(u64::from(REQUESTED_ACCESS)));
    let result=dispatch(&PumpChannel,msg,&mut {REPLY});
    assert_eq!((result.m0,result.m1),(0,u64::from(PUBLIC)));
    assert_published(REQUESTED_ACCESS,0,u64::from(PUBLIC));
    unsafe { assert!(!PM_VISIBLE); assert!(owner(RUNTIME.construction).pending_publication.as_ref().unwrap().prepared_reply_acknowledged); }
}
#[test]
fn explicit_full_grant_legacy_control() {
    reset();
    expect_grant(nt_process::THREAD_ALL_ACCESS,nt_process::THREAD_ALL_ACCESS);
    let msg=captured((FSD_SERVICE_PS_CREATE_SYSTEM_THREAD_LABEL<<12)|6,[0x1000,0x2000,0,0,0,u64::from(nt_process::THREAD_ALL_ACCESS)]);
    let result=dispatch(&PumpChannel,msg,&mut {REPLY});
    assert_eq!((result.m0,result.m1),(0,u64::from(PUBLIC)));
    assert_published(nt_process::THREAD_ALL_ACCESS,0,u64::from(PUBLIC));
    unsafe { assert!(!PM_VISIBLE); }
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
        assert_published(granted,0,u64::from(PUBLIC));
        unsafe { assert_eq!(*std::ptr::addr_of!(GRANT_CALLS),1); assert!(PM_VISIBLE); assert!(owner(RUNTIME.construction).pending_publication.is_none()); }
    }
}

"#;
