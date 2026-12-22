//! The actual DriverEntry ZwClose routing must reach its owning manager exactly once.
#[path = "support/create_name_fixture.rs"]
mod fixture;

#[test]
fn early_ps_close_uses_bootstrap_owner_only_until_live_handoff() {
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let arm = driver.split_once("fn service_hosted_driver_registry_sync(").unwrap().1
        .split_once("HOSTED_REGISTRY_OP_CLOSE => {").unwrap().1
        .split_once("HOSTED_REGISTRY_OP_ENUMERATE_KEY =>").unwrap().0;
    fixture::run(&HARNESS.replace("/* close */",arm));
}

const HARNESS: &str = r#"
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
const STATUS_SUCCESS:i32=0;
const STATUS_DEVICE_NOT_READY:i32=0xc00000a3u32 as i32;
const STATUS_INVALID_HANDLE:i32=-2;
static LIVE:AtomicBool=AtomicBool::new(false);
static EFFECT:AtomicU64=AtomicU64::new(0);
mod nt_process { pub mod native_handle {
    pub const STATUS_OBJECT_TYPE_MISMATCH:u32=0xc0000024;
    pub enum NativePsCloseError { Status(u32), BugCheck }
}}
use nt_process::native_handle::*;
fn close_driver_registry_handle(_:u64,v:u64)->Result<(),NativePsCloseError>{
    if v==1 { Ok(()) } else { Err(NativePsCloseError::Status(STATUS_OBJECT_TYPE_MISMATCH)) }
}
fn finish_driver_registry_close(_:(),res:Result<(),NativePsCloseError>)->(i32,u64,u64){
    (match res {Ok(())=>0, Err(NativePsCloseError::Status(s))=>s as i32, Err(_)=>-3},0,0)
}
mod ps_bootstrap {
    use super::*;
    pub fn close_bootstrap_ps_handle(caller:u64,value:u64)->Result<(),NativePsCloseError>{
        assert_eq!(caller,9);
        EFFECT.fetch_add(1,Ordering::SeqCst);
        match value {2=>Ok(()), 3=>Err(NativePsCloseError::BugCheck), _=>Err(NativePsCloseError::Status(7))}
    }
}
struct Handler;
impl Handler {
    fn close_native_table_handle(&mut self,caller:u64,value:u64)->Result<bool,u32>{
        assert_eq!((caller,value),(9,2));
        EFFECT.fetch_add(10,Ordering::SeqCst);
        Ok(true)
    }
}
mod service_sec_image {
    use super::*;
    pub fn registry_live_handler_pointer()->Result<*mut Handler,u32>{
        static mut OWNER:Handler=Handler;
        if LIVE.load(Ordering::SeqCst) { Ok(std::ptr::addr_of_mut!(OWNER)) } else { Err(0xc00000a3) }
    }
}
fn close(a1:u64)->(i32,u64,u64){
    let caller=9;
    let ch=();
    unsafe { /* close */
}
#[test]
fn ownership_is_exclusive(){
    assert_eq!(close(1).0,0);
    assert_eq!(EFFECT.load(Ordering::SeqCst),0);
    assert_eq!(close(2).0,0);
    assert_eq!(close(3).0,-3);
    assert_eq!(close(4).0,7);
    assert_eq!(EFFECT.load(Ordering::SeqCst),3);
    LIVE.store(true,Ordering::SeqCst);
    assert_eq!(close(2).0,0);
    assert_eq!(EFFECT.load(Ordering::SeqCst),13);
}
"#;
