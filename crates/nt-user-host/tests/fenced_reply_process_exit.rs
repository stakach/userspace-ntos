//! #707: a contained caller hangs like an NT thread stuck in the kernel. Its process is not
//! terminated for it. When something else terminates the process, the process object signals
//! with that status, and the fenced Reply stays with its fence.

use nt_process::ProcessManager;
use nt_user_host::fenced_reply::{FenceRefusal, FencedCaller, FencedReply, FencedReplyTable};
use nt_user_host::process_identity::{ProcessGeneration, ProcessIdentity};

const REPLY: u64 = 0x77;

fn caller(pid: u32, tid: u32, generation: u64) -> FencedCaller {
    FencedCaller {
        pi: 3,
        process: ProcessIdentity { pid, generation: ProcessGeneration::Hosted(generation) },
        tid: u64::from(tid),
        tcb: 0x900,
    }
}

#[test]
fn a_fenced_caller_neither_ends_its_process_nor_loses_its_reply_when_it_ends() {
    let mut processes = ProcessManager::new();
    let pid = processes.create_process("hung.exe", None, None);
    let hung = processes.create_thread(pid, 0x1000, 0, false).unwrap();
    let other = processes.create_thread(pid, 0x2000, 0, false).unwrap();
    let mut fence = FencedReplyTable::<1>::new();
    let caller = caller(pid, hung, 1);
    let reservation = fence.reserve(caller).unwrap();
    fence.commit(reservation, REPLY).unwrap();

    // The other thread's exit is not the process's: the hung thread still belongs to it.
    processes.terminate_thread(other, 0).unwrap();
    assert!(!processes.is_process_signaled(pid));

    // Another process terminates it, and picks the status every waiter sees.
    processes.terminate_process(pid, 0xC000_013A).unwrap();
    assert!(processes.is_process_signaled(pid));
    assert_eq!(processes.wait_process(pid), Some(0xC000_013A));

    // The Reply is still owned, so it can be neither answered nor lent to another caller.
    assert_eq!(fence.fenced(caller), Some(FencedReply { caller, reply: REPLY }));
    assert_eq!(fence.reserve(caller), Err(FenceRefusal::CallerAlreadyFenced));
    let next = FencedCaller {
        process: ProcessIdentity { pid, generation: ProcessGeneration::Hosted(2) },
        ..caller
    };
    assert_eq!(fence.fenced(next), None);
    assert_eq!(fence.reserve(next), Err(FenceRefusal::Capacity));
}
