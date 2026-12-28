//! #620: tcpip.sys and afd.sys ask `IoIs32bitProcess` for every device control with a user
//! structure (#1141). As in NT, the process body answers.

use nt_io_manager::{WDM_X64_IRP_REQUESTOR_MODE_OFFSET, WDM_X64_IRP_THREAD_OFFSET};
use nt_kernel_abi::ps_hosted_x64::{EPROCESS_BODY_BYTES, EPROCESS_WOW64_PROCESS};
use std::cell::Cell;

#[path = "../../../components/ntos-executive/src/hosted_driver_process_bitness.rs"]
mod hosted_driver_process_bitness;
use hosted_driver_process_bitness::is_32bit_process;

thread_local! {
    static CURRENT: Cell<u64> = const { Cell::new(0) };
}

mod hosted_driver_current_identity {
    pub fn current_process() -> u64 {
        super::CURRENT.get()
    }
}

/// The packets here carry their process where a real one has its thread.
mod hosted_driver_requestor_process {
    pub fn requestor_process(irp: u64) -> u64 {
        unsafe { *((irp + super::WDM_X64_IRP_THREAD_OFFSET as u64) as *const u64) }
    }
}

type Body = [u64; EPROCESS_BODY_BYTES / 8];

fn process(wow64: u64) -> Body {
    let mut body = [0; EPROCESS_BODY_BYTES / 8];
    body[EPROCESS_WOW64_PROCESS / 8] = wow64;
    body
}

fn ask(process: Option<&Body>, mode: u8) -> bool {
    let mut packet = [0u64; 0xd0 / 8];
    packet[WDM_X64_IRP_THREAD_OFFSET / 8] = process.map_or(0, |body| body.as_ptr() as u64);
    let irp = packet.as_mut_ptr() as *mut u8;
    unsafe { irp.add(WDM_X64_IRP_REQUESTOR_MODE_OFFSET).write(mode) };
    is_32bit_process(irp as u64)
}

#[test]
fn an_irp_answers_for_its_own_requestor() {
    let (native, wow64) = (process(0), process(0x1000));
    CURRENT.set(native.as_ptr() as u64);
    assert!(ask(Some(&wow64), 1));
    CURRENT.set(wow64.as_ptr() as u64);
    assert!(!ask(Some(&native), 1));
    assert!(!ask(Some(&wow64), 0), "a kernel-mode request has no 32-bit caller");
}

#[test]
fn without_a_requestor_the_current_process_answers() {
    for (body, expected) in [(process(0), false), (process(0x1000), true)] {
        CURRENT.set(body.as_ptr() as u64);
        assert_eq!(is_32bit_process(0), expected);
        assert_eq!(ask(None, 1), expected);
    }
}
