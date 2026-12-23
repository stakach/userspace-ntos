//! Execute the existing authenticated CREATE's pre-grant/pre-construction
//! policy. The physical Call is already admitted by the transport; the sink
//! models only its captured caller and System process identity. The actual
//! PM scope helper (once implemented) is extracted alongside the admission.
#[path = "support/system_thread_attributes.rs"]
mod system_thread_attributes;

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const NATIVE: &str = include_str!("../../nt-process/src/native_handle.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find("\n}").expect(signature) + 2;
    &source[start..end]
}

#[test]
fn actual_create_admission_requires_explicit_kernel_scope_outside_system() {
    let service = item(DRIVER, "pub(crate) fn service_hosted_driver_ps_create_system_thread(");
    let admission = service.split_once("let creator = origin.creator;").unwrap().1
        .split_once("// The new Thread's descriptor is assigned separately").unwrap().0;
    let mut policy = String::new();
    for signature in ["pub fn validate_native_system_thread_handle_scope(",
                      "pub fn resolve_system_thread_target("] {
        let rest = NATIVE.split_once(signature).expect("actual PM policy").1;
        policy.push_str(signature);
        let end = rest.find("\n    }").expect("real PM method") + 6;
        policy.push_str(&rest[..end]);
    }
    let flags = system_thread_attributes::policy();
    let fixture = format!("{SUPPORT}\nmod native_policy {{ use super::*; {flags} const STATUS_INVALID_HANDLE:u32=super::STATUS_INVALID_HANDLE as u32; impl Pm {{ {policy} }} }}\nfn admit(creator:NativeHandleCaller,start_routine:u64,object_attributes:u64,process_handle:u64,client_id:u64)->(i32,u64,u64,u64) {{\nlet instance=1usize; let inst=(); let request=1u64;\n{admission}\n(STATUS_SUCCESS,0,0,0)\n}}\n{CASES}");
    let directory = std::env::temp_dir().join(format!("ntos-system-thread-oa-admission-{}", std::process::id()));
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
    assert!(compiled.status.success(), "actual CREATE admission fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "actual CREATE admission fixture:\n{}\n{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64,Ordering};
const STATUS_SUCCESS:i32=0;
const STATUS_INVALID_HANDLE:i32=0xc0000008u32 as i32;
const STATUS_INVALID_PARAMETER:i32=0xc000000du32 as i32;
const STATUS_NOT_IMPLEMENTED:i32=0xc0000002u32 as i32;
const OBJ_KERNEL_HANDLE:u32=0x200;
mod nt_process { pub mod native_handle { pub const OBJ_KERNEL_HANDLE:u32=0x200; } }
mod nt_types {
    #[derive(Clone,Copy,PartialEq,Eq)] pub enum AccessMode { KernelMode, UserMode }
}
use nt_types::AccessMode;
const SYSTEM:u32=4;
const OUTSIDE:u32=8;
#[derive(Clone,Copy)]struct SystemIdentity(u32);
impl SystemIdentity { fn process_id(self)->u32{self.0} }
#[derive(Clone,Copy)]struct NativeHandleCaller { system:SystemIdentity,effective_process:u32,mode:AccessMode }
impl NativeHandleCaller {
    fn effective_process(self)->u32{self.effective_process}
    fn mode(self)->AccessMode{self.mode}
}
const KERNEL_SYSTEM:NativeHandleCaller=NativeHandleCaller{system:SystemIdentity(SYSTEM),effective_process:SYSTEM,mode:AccessMode::KernelMode};
const KERNEL_OUTSIDE:NativeHandleCaller=NativeHandleCaller{effective_process:OUTSIDE,..KERNEL_SYSTEM};
const USER_SYSTEM:NativeHandleCaller=NativeHandleCaller{mode:AccessMode::UserMode,..KERNEL_SYSTEM};
type InitialSystemIdentity=SystemIdentity;
const STATUS_NOT_SUPPORTED:u32=0xc00000bb;
#[derive(PartialEq, Eq)]
enum HandleObject { Process(u32) }
enum PsHandleType { Process }
struct ResolvedPsHandle { object:HandleObject }
struct Pm;
impl Pm {
    fn validate_native_handle_caller(&self, caller:NativeHandleCaller)->Result<(),u32>{
        if caller.system.process_id()==SYSTEM {Ok(())}else{Err(STATUS_INVALID_HANDLE as u32)}
    }
    fn validate_initial_system_caller(&self, system:SystemIdentity)->bool{system.0==SYSTEM}
    // Table resolution has independent real PM coverage. Control only its result here.
    fn resolve_native_ps_handle(&self, caller:NativeHandleCaller, value:u64,
        expected:Option<PsHandleType>, access:u32)->Result<ResolvedPsHandle,u32>{
        assert!(matches!(expected,Some(PsHandleType::Process)));
        assert_eq!(access,2);
        let pid=match value {
            u64::MAX=>caller.effective_process(),
            0x44|0xffff_ffff_8000_0044=>SYSTEM,
            v if v==u64::MAX-1=>return Err(0xc0000024),
            _=>return Err(STATUS_INVALID_HANDLE as u32),
        };
        Ok(ResolvedPsHandle{object:HandleObject::Process(pid)})
    }
}
mod service_sec_image {
    use super::*;
    pub fn with_provider_process_manager<T>(f:impl FnOnce(&mut Pm)->Result<T,u32>)->Result<T,u32>{f(&mut Pm)}
}
static HOSTED_DRIVER_SYSTEM_THREAD_CREATE_REJECTS:AtomicU64=AtomicU64::new(0);
fn instance_domain_identity(_:())->Option<()>{Some(())}
fn print_str(_:&[u8]){}
fn print_u64(_:u64){}
fn print_hex(_:u32){}
fn status(caller:NativeHandleCaller,attrs:u64)->i32{
    admit(caller,0x1000,attrs,0,0).0
}
"#;
const CASES: &str = r#"
#[test]
fn inheritance_and_name_comparison_do_not_select_a_kernel_table(){
    for flags in [2,0x40,0x42] {
        assert_eq!(status(KERNEL_SYSTEM,flags),STATUS_SUCCESS);
        assert_eq!(status(KERNEL_OUTSIDE,flags),STATUS_INVALID_PARAMETER);
        for caller in [KERNEL_SYSTEM,KERNEL_OUTSIDE] {
            assert_eq!(status(caller,flags|0x200),STATUS_SUCCESS);
        }
        assert_eq!(status(USER_SYSTEM,flags|0x200),STATUS_INVALID_PARAMETER);
    }
}
#[test]
fn implicit_system_legacy_shape_remains_supported(){
    assert_eq!(status(KERNEL_SYSTEM,0),STATUS_SUCCESS);
}
#[test]
fn explicit_kernel_flag_is_admitted_for_authenticated_kernel_callers(){
    for caller in [KERNEL_SYSTEM,KERNEL_OUTSIDE] {
        assert_eq!(status(caller,u64::from(OBJ_KERNEL_HANDLE)),STATUS_SUCCESS);
    }
}
#[test]
fn outside_system_requires_explicit_kernel_flag(){
    assert_eq!(status(KERNEL_OUTSIDE,0),STATUS_INVALID_PARAMETER);
}
#[test]
fn unsupported_scalar_bits_and_non_kernel_mode_refuse_before_grant(){
    for attrs in [1,0x204,0x10,0x1_0000_0200] {
        assert_eq!(status(KERNEL_SYSTEM,attrs),STATUS_INVALID_PARAMETER);
    }
    assert_eq!(status(USER_SYSTEM,u64::from(OBJ_KERNEL_HANDLE)),STATUS_INVALID_PARAMETER);
}
#[test]
fn initial_system_target_is_selected_before_grant(){
    assert_eq!(admit(KERNEL_SYSTEM,0x1000,0,u64::MAX,0).0,STATUS_SUCCESS);
    assert_eq!(admit(KERNEL_SYSTEM,0x1000,0,0x44,0).0,STATUS_SUCCESS);
    assert_eq!(admit(KERNEL_OUTSIDE,0x1000,0x200,0xffff_ffff_8000_0044,0).0,STATUS_SUCCESS);
}
#[test]
fn explicit_target_refusals_preserve_precise_status_before_any_grant(){
    assert_eq!(admit(KERNEL_SYSTEM,0x1000,0,u64::MAX-1,0).0,0xc0000024u32 as i32);
    assert_eq!(admit(KERNEL_OUTSIDE,0x1000,0x200,u64::MAX,0).0,0xc00000bbu32 as i32);
    assert_eq!(admit(KERNEL_SYSTEM,0x1000,0,0x1_0000_0044,0).0,STATUS_INVALID_HANDLE);
    assert_eq!(admit(KERNEL_OUTSIDE,0x1000,0,0xffff_ffff_8000_0044,0).0,STATUS_INVALID_PARAMETER);
}
#[test]
fn client_id_accepts_only_the_request_bit_before_any_effect(){
    assert_eq!(admit(KERNEL_SYSTEM,0x1000,0,1,0).0,STATUS_INVALID_HANDLE);
    assert_eq!(admit(KERNEL_SYSTEM,0x1000,0,0,1).0,STATUS_SUCCESS);
    for malformed in [2,0x1000,u64::MAX] {
        assert_eq!(admit(KERNEL_SYSTEM,0x1000,0,0,malformed).0,STATUS_INVALID_PARAMETER);
    }
    assert_eq!(admit(KERNEL_SYSTEM,0,0,0,0).0,STATUS_INVALID_PARAMETER);
}
"#;
