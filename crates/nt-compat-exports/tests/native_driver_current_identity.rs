//! #620: a driver asks for the current process, process id and thread id on every device control.
//! NT reads them from the current thread's own body, which the driver's address space maps. Only
//! a lane whose processor block does not name its thread asks root.

use nt_kernel_abi::ps_hosted_x64::{
    ETHREAD_BODY_BYTES, ETHREAD_CLIENT_ID_PROCESS, ETHREAD_CLIENT_ID_THREAD,
    KTHREAD_APC_STATE_PROCESS,
};
use std::cell::RefCell;

#[path = "../../../components/ntos-executive/src/hosted_driver_current_identity.rs"]
mod hosted_driver_current_identity;
use hosted_driver_current_identity::{current_process, current_process_id, current_thread_id};

thread_local! {
    static THREAD: RefCell<Option<u64>> = const { RefCell::new(None) };
    static ASKED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

fn projected_current_thread_from_kpcr() -> Option<u64> {
    THREAD.with_borrow(|thread| *thread)
}

fn current_ps_value(selector: u64) -> u64 {
    ASKED.with_borrow_mut(|asked| asked.push(selector));
    0x1000 + selector
}

fn answers() -> [u64; 3] {
    [current_thread_id(), current_process_id(), current_process()]
}

#[test]
fn a_named_thread_answers_from_its_own_body() {
    let mut body = [0u64; ETHREAD_BODY_BYTES / 8];
    body[ETHREAD_CLIENT_ID_THREAD / 8] = 0x2a4;
    body[ETHREAD_CLIENT_ID_PROCESS / 8] = 0x2a0;
    body[KTHREAD_APC_STATE_PROCESS / 8] = 0xffff_8000_1234_5000;
    THREAD.set(Some(body.as_ptr() as u64));
    assert_eq!(answers(), [0x2a4, 0x2a0, 0xffff_8000_1234_5000]);
    assert!(ASKED.take().is_empty(), "root is not asked");
}

#[test]
fn a_lane_that_names_no_thread_asks_root() {
    assert_eq!(answers(), [0x1001, 0x1002, 0x1004]);
    assert_eq!(ASKED.take(), [1, 2, 4]);
}
