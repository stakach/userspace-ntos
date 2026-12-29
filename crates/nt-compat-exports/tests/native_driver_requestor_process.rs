//! #620: a driver asks for the requestor of nearly every device control. As in NT, the packet's
//! thread names its own process. Only the process a thread was attached to when it built the
//! packet is known to root alone: the thread may have detached since.

use nt_io_manager::{WDM_X64_IRP_APC_ENVIRONMENT_OFFSET, WDM_X64_IRP_THREAD_OFFSET};
use nt_kernel_abi::ps_hosted_x64::{
    EPROCESS_BODY_BYTES, EPROCESS_UNIQUE_PROCESS_ID, ETHREAD_BODY_BYTES, KTHREAD_APC_STATE_PROCESS, KTHREAD_PROCESS,
};
use std::cell::RefCell;

#[path = "../../../components/ntos-executive/src/hosted_driver_requestor_process.rs"]
mod hosted_driver_requestor_process;
use hosted_driver_requestor_process::{requestor_process, requestor_process_id};

const OWN: u64 = 0xffff_8000_1111_0000;
const ATTACHED: u64 = 0xffff_8000_2222_0000;

thread_local! {
    static ASKED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

fn attached_requestor_process(irp: u64) -> u64 {
    ASKED.with_borrow_mut(|asked| asked.push(irp));
    ATTACHED
}

#[repr(align(8))]
struct Packet([u8; 0xd0]);

fn packet(thread: u64, environment: u8) -> Packet {
    let mut packet = Packet([0; 0xd0]);
    packet.0[WDM_X64_IRP_THREAD_OFFSET..][..8].copy_from_slice(&thread.to_le_bytes());
    packet.0[WDM_X64_IRP_APC_ENVIRONMENT_OFFSET] = environment;
    packet
}

fn thread() -> [u64; ETHREAD_BODY_BYTES / 8] {
    let mut body = [0u64; ETHREAD_BODY_BYTES / 8];
    body[KTHREAD_PROCESS / 8] = OWN;
    // The thread is attached somewhere else by now, which says nothing about the packet.
    body[KTHREAD_APC_STATE_PROCESS / 8] = 0xdead;
    body
}

#[test]
fn the_thread_of_the_packet_names_its_process() {
    let body = thread();
    let packet = packet(body.as_ptr() as u64, 0);
    assert_eq!(requestor_process(packet.0.as_ptr() as u64), OWN);
    assert!(ASKED.take().is_empty(), "root is not asked");
}

#[test]
fn a_packet_without_a_thread_has_no_requestor() {
    assert_eq!(requestor_process(packet(0, 0).0.as_ptr() as u64), 0);
    assert_eq!(requestor_process(packet(0, 1).0.as_ptr() as u64), 0);
    assert!(ASKED.take().is_empty());
}

#[test]
fn an_attached_packet_asks_root() {
    let body = thread();
    let packet = packet(body.as_ptr() as u64, 1);
    let irp = packet.0.as_ptr() as u64;
    assert_eq!(requestor_process(irp), ATTACHED);
    assert_eq!(ASKED.take(), [irp]);
}

#[test]
fn the_process_of_a_packet_names_its_id() {
    let mut process = [0u64; EPROCESS_BODY_BYTES / 8];
    process[EPROCESS_UNIQUE_PROCESS_ID / 8] = 0x1c4;
    let mut body = thread();
    body[KTHREAD_PROCESS / 8] = process.as_ptr() as u64;
    let sent = packet(body.as_ptr() as u64, 0);
    assert_eq!(requestor_process_id(sent.0.as_ptr() as u64), 0x1c4);
    assert_eq!(requestor_process_id(packet(0, 0).0.as_ptr() as u64), 0);
}
