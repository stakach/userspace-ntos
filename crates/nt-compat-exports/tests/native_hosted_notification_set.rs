//! Execute the hosted SET entry, class 41 arm and original immediate IOSB policy.
//! File acquisition, user copies and event changes are observed at the adapter boundaries.
#[path = "support/create_name_fixture.rs"]
mod fixture;

const SET: &str = include_str!("../../../components/ntos-executive/src/exec_hosted_file_set.rs");
const MODES: &str = include_str!("../../nt-io-completion/src/lib.rs");
const COMPLETION: &str = include_str!("../../nt-io-manager/src/set_information_completion.rs");

#[test]
fn hosted_notification_set_preserves_synchronous_file_and_iosb() {
    let contract = nt_io_manager::set_information_contract(41).unwrap();
    assert_eq!(contract.minimum_length(), 4);
    assert!(contract.access_granted(nt_types::AccessMask::from_bits_retain(0)));
    let start = SET.find("pub(super) unsafe fn set_hosted_file_information(").unwrap();
    let end = SET[start..].find("    unsafe fn execute_acquired_file_set(").unwrap();
    let entry = &SET[start..start + end];
    let acquired = &SET[start + end..];
    let arm = acquired.split_once("            41 => {").unwrap().1
        .split_once("\n            _ => {").unwrap().0;
    let policy = COMPLETION.split_once("const FILE_POSITION_INFORMATION:").unwrap().1
        .split_once("#[cfg(test)]").unwrap().0;
    let mode_start = MODES.find("pub const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS:").unwrap();
    let mode_end = MODES.find("pub enum FileIoAcquireResult").unwrap();
    let mode = MODES[mode_start..mode_end].rsplit_once("#[derive(").unwrap().0;
    let setter = MODES.split_once("    pub fn set_notification_modes(").unwrap().1
        .split_once("\n    pub fn notification_modes(").unwrap().0;
    fixture::run(&format!("{SUPPORT}
mod nt_io_manager {{
    use super::nt_status::NtStatus;
    const FILE_POSITION_INFORMATION:{policy}
}}
mod nt_io_completion {{
    use super::*;
    pub const STATUS_SUCCESS:u32=0;
    {mode}
    type FileCompletionId=u64;
    impl File {{ pub fn set_notification_modes({setter} }}
}}
mod native {{
    use super::*;
    impl Handler {{
        {entry}
        fn execute_acquired_file_set(&mut self,_:u64,capture:&file_capture::HostedFileCapture,
            _:bool,class:u32,payload:Vec<u8>)->Result<(u32,u64),u32> {{
            let length=payload.len();
            let status=match class {{ 41 => {{{arm} _ => panic!() }};
            Ok((status,0))
        }}
    }}
}}
{CASES}"));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64,Ordering};
use nt_io_completion::FileIoMode;
const STATUS_INVALID_HANDLE:u32=0xc0000008;
const STATUS_INVALID_PARAMETER:u32=0xc000000d;
const STATUS_PENDING:u32=0x103;
const STATUS_INSUFFICIENT_RESOURCES:u32=0xc000009a;
const STATUS_PRIVILEGE_NOT_HELD:u32=0xc0000061;
static REPLY_MAIN_SLOT:AtomicU64=AtomicU64::new(0);
mod nt_fs { pub const FILE_POSITION_INFORMATION:u32=14; pub const FILE_SHORT_NAME_INFORMATION:u32=40; }
mod nt_security { pub const SE_RESTORE:u32=18; }
mod nt_status {
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const SUCCESS:Self=Self(0);
        pub const PENDING:Self=Self(0x103);
        pub const ACCESS_VIOLATION:Self=Self(0xc0000005u32 as i32);
        pub const INVALID_PARAMETER:Self=Self(super::STATUS_INVALID_PARAMETER as i32);
        pub const INSUFFICIENT_RESOURCES:Self=Self(super::STATUS_INSUFFICIENT_RESOURCES as i32);
        pub const fn raw(self)->i32 { self.0 }
    }
}
#[derive(Clone,Copy)]
struct Route { file_id:u64 }
mod file_capture { pub struct HostedFileCapture { pub route:super::Route, pub granted_access:u32 } }
struct File { io_mode:FileIoMode, notification_modes:u32, resets:usize }
impl File {
    fn is_synchronous(&self,id:u64)->Result<bool,u32> {
        (id==7).then_some(self.io_mode.is_synchronous()).ok_or(STATUS_INVALID_HANDLE)
    }
    fn entry_mut(&mut self,id:impl Into<u64>)->Option<&mut Self> {
        (id.into()==7).then_some(self)
    }
    fn set_signaled(&mut self,id:u64,value:bool)->Result<(),u32> {
        assert_eq!((id,value),(7,false)); self.resets+=1; Ok(())
    }
    fn signal_on_completion_association(&mut self,_:u64)->Result<bool,u32>{panic!()}
}
struct Handler {
    file_completion:File, iosb:[u8;16], input:u32, acquisitions:usize, releases:usize, signals:usize,
    pending_file_io_transfer:Option<()>, pending_file_io_wait:bool,
}
fn wait_reply_pool_has_free()->bool { panic!() }
fn wait_wake_dispatcher_set(_: &mut Handler) { panic!() }
impl Handler {
    fn reserve_pending_file_io_owner(&mut self)->bool { panic!() }
    fn prepare_hosted_file_io(&mut self,_:Route,_:u64,_:u32)->Result<bool,u32> {
        self.acquisitions+=1; Ok(true)
    }
    fn release_file_reference(&mut self,_:u64) { self.releases+=1; }
    // Only the position class is answered without the driver, and no test here sets it.
    fn file_position_is_local(&self,_:u64,_:bool,class:u32)->bool { assert_ne!(class,14); false }
    fn set_file_position(&mut self,_:u64,_:u64,_:u64,_:&file_capture::HostedFileCapture)->u32 { panic!() }
    fn signal_file_completion(&mut self,_:u64,_:u32) { self.signals+=1; }
    fn capture_user_into(&self,_:u64,buf:&mut [u8])->Result<(),u32> {
        buf.copy_from_slice(&self.input.to_le_bytes()); Ok(())
    }
    fn current_token_has_privilege(&self,_:u32)->bool { panic!() }
    fn trace_set_information_payload(&self,_:u64,_:u32,_:&[u8]) {}
    fn xas_try_write_buf(&mut self,address:u64,bytes:&[u8])->bool {
        let offset=(address-0x1000) as usize;
        self.iosb[offset..offset+bytes.len()].copy_from_slice(bytes); true
    }
    fn new(io_mode:FileIoMode)->Self {
        Self { file_completion:File{io_mode,notification_modes:0,resets:0},iosb:[0xcc;16],input:0,
            acquisitions:0,releases:0,signals:0,pending_file_io_transfer:None,pending_file_io_wait:false }
    }
    fn set(&mut self,file_id:u64,flags:u32)->u32 {
        self.input=flags;
        self.iosb=[0xcc;16];
        let capture=file_capture::HostedFileCapture{route:Route{file_id},granted_access:0};
        unsafe { self.set_hosted_file_information(8,0x1000,0x2000,4,41,&capture) }
    }
}
"#;

const CASES: &str = r#"
#[test]
fn sync_zero_unknown_and_low_bits_refuse_before_acquisition() {
    for mode in [FileIoMode::SynchronousAlertable,FileIoMode::SynchronousNonAlertable] {
        for flags in [0,1,2,4,7,0x100,0x80000000,0xfffffff8,0x101,u32::MAX] {
            let mut h=Handler::new(mode);
            let status=h.set(7,flags);
            assert_eq!((status,h.iosb),(STATUS_INVALID_PARAMETER,[0xcc;16]));
            assert_eq!((h.acquisitions,h.releases,h.file_completion.resets,h.signals),(0,0,0,0));
            assert_eq!(h.file_completion.notification_modes,0);
        }
    }
}
#[test]
fn asynchronous_modes_are_sticky_and_set_publishes_zero_information() {
    let mut h=Handler::new(FileIoMode::Asynchronous);
    for (flags,expected) in [(0,0),(0xfffffff8,0),(0x101,1),(2,3),(4,7),(0,7)] {
        assert_eq!(h.set(7,flags),0);
        assert_eq!(h.file_completion.notification_modes,expected);
        assert_eq!(&h.iosb[..4],&[0;4]);
        assert_eq!(&h.iosb[8..],&[0;8]);
    }
    assert_eq!((h.acquisitions,h.releases,h.file_completion.resets),(6,6,6));
}
#[test]
fn stale_completion_owner_still_fails_before_mode_check() {
    let mut h=Handler::new(FileIoMode::SynchronousAlertable);
    assert_eq!(h.set(99,0),STATUS_INVALID_HANDLE);
    assert_eq!((h.acquisitions,h.iosb),(0,[0xcc;16]));
}
"#;
