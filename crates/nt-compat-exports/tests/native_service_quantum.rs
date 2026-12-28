//! A thread that calls root again and again must let its peers run (#620).

use std::cell::RefCell;

thread_local! {
    static NOW: RefCell<u64> = const { RefCell::new(0) };
    static PRIORITY_SETS: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
}

mod exec_handler {
    pub(crate) const SYSTEM_TIME_INCREMENT_100NS: u32 = 10_000;
}

#[derive(Clone, Copy)]
pub(crate) struct HostedThreadRuntime {
    pub(crate) tid: u64,
    pub(crate) tcb: u64,
}
pub(crate) struct Runtimes(pub(crate) Vec<HostedThreadRuntime>);
impl Runtimes {
    pub(crate) fn executable_by_tid(&self, tid: u64) -> Option<HostedThreadRuntime> {
        self.0.iter().find(|runtime| runtime.tid == tid).copied()
    }
}
pub(crate) struct ExecNtHandler {
    pub(crate) pm: nt_process::ProcessManager,
    pub(crate) thread_runtime: Runtimes,
    pub(crate) priority_transition_owner: Option<()>,
}
pub(crate) mod native_thread_priority {
    pub(crate) fn initial_priority(pm: &nt_process::ProcessManager, tid: u64) -> Result<u8, u32> {
        nt_user_host::hosted_priority::hosted_tcb_priority(
            pm.thread_scheduling_state(tid as _)?.priority)
    }
}
pub(crate) fn monotonic_time_100ns() -> u64 {
    NOW.with_borrow(|now| *now)
}
pub(crate) unsafe fn tcb_set_priority_r(tcb: u64, priority: u64) -> u64 {
    PRIORITY_SETS.with_borrow_mut(|sets| sets.push((tcb, priority)));
    0
}

#[path = "../../../components/ntos-executive/src/executor/service_quantum.rs"]
pub(crate) mod service_quantum;

pub(crate) fn serve(handler: &mut ExecNtHandler, runtime: HostedThreadRuntime, took: u64) {
    let call = service_quantum::ServedCall::new(&runtime, monotonic_time_100ns());
    NOW.with_borrow_mut(|now| *now += took);
    unsafe { service_quantum::charge(handler, call) };
}

const TCB: u64 = 0x77;

fn fixture() -> (ExecNtHandler, HostedThreadRuntime) {
    let mut pm = nt_process::ProcessManager::new();
    let pid = pm.create_process("busy.exe", None, None);
    pm.set_process_base_priority(pid, 8).unwrap();
    let tid = u64::from(pm.create_thread(pid, 0, 0, false).unwrap());
    let runtime = HostedThreadRuntime { tid, tcb: TCB };
    (ExecNtHandler { pm, thread_runtime: Runtimes(vec![runtime]), priority_transition_owner: None }, runtime)
}

fn sets() -> Vec<(u64, u64)> {
    PRIORITY_SETS.with_borrow_mut(std::mem::take)
}

#[test]
fn a_busy_caller_goes_behind_its_peers_once_per_quantum() {
    let (mut handler, runtime) = fixture();
    for _ in 0..40 { serve(&mut handler, runtime, 1_000); }
    // Its own priority both times: 87 + 8.
    assert_eq!(sets(), [(TCB, 95), (TCB, 95)]);
}

#[test]
fn a_priority_change_under_way_and_a_thread_that_ended_are_left_alone() {
    let (mut handler, runtime) = fixture();
    handler.priority_transition_owner = Some(());
    serve(&mut handler, runtime, 1_000_000);
    handler.priority_transition_owner = None;
    handler.thread_runtime.0[0].tcb = TCB + 1;
    serve(&mut handler, runtime, 1_000_000);
    handler.thread_runtime.0.clear();
    serve(&mut handler, runtime, 1_000_000);
    assert_eq!(sets(), []);
}

/// The thread must be ready, so its answer comes first; and root must not wait in between, or
/// the thread is already running again.
#[test]
fn the_charge_lies_between_the_answer_and_the_next_receive() {
    let ingress = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
    let body = ingress.split("pub(crate) unsafe fn reply_receive_waiting(").nth(1).unwrap()
        .split("\n}\n").next().unwrap();
    let answer = body.find("client_reply_on(").unwrap();
    let hook = body.find("if delivered { after_delivery(); }").unwrap();
    let receive = body.find("receive_after_reply(").unwrap();
    assert!(answer < hook && hook < receive);
    let receive = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
    assert_eq!(receive.matches("service_quantum::charge(nt_handler, call)").count(), 2);
}
