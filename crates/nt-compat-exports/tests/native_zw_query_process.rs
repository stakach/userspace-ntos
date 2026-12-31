//! #1463: `btrfs.sys` asks what process it works for. Runs the production module of
//! `ZwQueryInformationProcess`, driver side and root side.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_zw_query_process.rs");

#[test]
fn the_answer_is_that_of_the_process_the_driver_works_for() {
    compiled_module::run("zw-query-process", &[], SUPPORT, MODULE, CASES);
}

const SUPPORT: &str = r##"
use std::cell::Cell;
use std::ptr::{read_volatile, write_volatile};

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_ACCESS_VIOLATION: i32 = 0xc000_0005u32 as i32;
pub const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
pub const FSD_ARG_BYTES: u64 = 0x1000;
mod nt_process {
    pub const STATUS_INVALID_INFO_CLASS: u32 = 0xc000_0003;
    pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
    pub const PROCESS_QUERY_INFORMATION: u32 = 0x400;
    pub mod native_handle {
        #[derive(Clone, Copy)]
        pub struct NativeHandleCaller;
        impl NativeHandleCaller { pub fn effective_process(self) -> u32 { 88 } }
    }
}
use nt_process::native_handle::NativeHandleCaller;
pub struct Basic(u8);
impl Basic { pub fn encode(&self) -> [u8; 0x30] { [self.0; 0x30] } }
pub struct Processes;
impl Processes {
    pub fn validate_native_handle_caller(&self, _: NativeHandleCaller) -> Result<(), u32> { Ok(()) }
    pub fn query_process_basic(&self, caller: u32, handle: u64) -> Result<Basic, u32> {
        self.resolve_process_handle(caller, handle, 0x400).map(|pid| Basic(pid as u8))
    }
    pub fn resolve_process_handle(&self, caller: u32, handle: u64, _: u32) -> Result<u32, u32> {
        if handle == u64::MAX { Ok(caller) } else { Err(0xc000_0008) }
    }
    pub fn process_wow64_pointer(&self, _: u32) -> Result<u64, u32> { Ok(0) }
}
pub mod service_sec_image {
    pub fn with_provider_process_manager<R>(run: impl FnOnce(&mut crate::Processes) -> R) -> R {
        run(&mut crate::Processes)
    }
}
pub mod spawn_hosts { pub struct PumpChannel { pub shared_va: u64 } }
pub struct DriverInstance { pub exec_arg_va: u64 }
pub struct DriverExportRegistry;
impl DriverExportRegistry { pub fn bind(&mut self, _: &str, _: u64) {} }
thread_local! {
    pub static PAGE: u64 = Box::leak(vec![0u64; 512].into_boxed_slice()).as_ptr() as u64;
    pub static LOCKED: Cell<bool> = const { Cell::new(false) };
    pub static ASKED: Cell<u32> = const { Cell::new(0) };
}
pub struct Guard;
impl Drop for Guard { fn drop(&mut self) { LOCKED.set(false) } }
pub fn component_device_reply_lock() -> Guard { assert!(!LOCKED.replace(true)); Guard }
pub mod hosted_lane_window {
    pub fn component_arg() -> u64 { crate::PAGE.with(|page| *page) }
    pub unsafe fn executive_arg(_: u64, main: u64) -> u64 { main }
}
pub mod hosted_driver_process_identity {
    pub const QUERY_INFORMATION: u64 = 11;
    pub unsafe fn request(op: u64, value: u64) -> (i32, u64) {
        assert!(crate::LOCKED.get(), "the argument page is this call's");
        assert_eq!((op, value), (QUERY_INFORMATION, 0));
        crate::ASKED.set(crate::ASKED.get() + 1);
        let inst = crate::DriverInstance { exec_arg_va: crate::hosted_lane_window::component_arg() };
        (crate::module::service(&crate::spawn_hosts::PumpChannel { shared_va: 0 }, inst,
            crate::nt_process::native_handle::NativeHandleCaller), 0)
    }
}
"##;

const CASES: &str = r##"
use module::*;
fn ask(handle: u64, class: u32, length: u32) -> (i32, [u8; 0x40], u32) {
    let (mut output, mut returned) = ([0xeeu8; 0x40], 0xeeeeu32);
    let status = unsafe {
        query_information_process(handle, class, output.as_mut_ptr(), length, &mut returned)
    };
    (status, output, returned)
}

#[test]
fn the_current_process_is_the_requestors() {
    let (status, output, returned) = ask(u64::MAX, 0, 0x30);
    assert_eq!((status, returned), (0, 0x30));
    assert_eq!(output[..0x30], [88; 0x30]);
    assert_eq!(output[0x30..], [0xee; 0x10], "no byte more than asked for");
}

#[test]
fn a_native_process_has_no_wow64_pointer() {
    let (status, output, returned) = ask(u64::MAX, 26, 8);
    assert_eq!((status, returned), (0, 8));
    assert_eq!(output[..9], [0, 0, 0, 0, 0, 0, 0, 0, 0xee]);
}

#[test]
fn a_refusal_leaves_the_callers_memory() {
    for (handle, class, length, expected, asked) in [
        (u64::MAX, 0, 0x2f, 0xc000_0004u32, 0),
        (u64::MAX, 0, 0x38, 0xc000_0004, 0),
        (u64::MAX, 26, 4, 0xc000_0004, 0),
        (u64::MAX, 3, 0x58, 0xc000_0003, 0),
        (0x44, 0, 0x30, 0xc000_0008, 1),
    ] {
        ASKED.set(0);
        let (status, output, returned) = ask(handle, class, length);
        assert_eq!((status as u32, ASKED.get()), (expected, asked));
        assert_eq!((output, returned), ([0xee; 0x40], 0xeeee));
    }
    let nowhere = unsafe { query_information_process(u64::MAX, 0, std::ptr::null_mut(), 0x30, std::ptr::null_mut()) };
    assert_eq!(nowhere, STATUS_ACCESS_VIOLATION);
}

#[test]
fn the_returned_length_is_optional() {
    let mut output = [0u8; 0x30];
    let status = unsafe {
        query_information_process(u64::MAX, 0, output.as_mut_ptr(), 0x30, std::ptr::null_mut())
    };
    assert_eq!((status, output), (0, [88; 0x30]));
}
"##;
