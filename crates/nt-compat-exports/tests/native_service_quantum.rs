//! A thread that calls root again and again must let its peers run (#620), and the boost of a woken
//! thread lasts until its quantum ends (#1356).

use std::cell::RefCell;

thread_local! {
    static NOW: RefCell<u64> = const { RefCell::new(0) };
    static PRIORITY_SETS: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
    static RUNTIME_US: RefCell<u64> = const { RefCell::new(0) };
}

const OBJ_KIND_EVENT: u8 = 1;
const OBJ_KIND_SEMAPHORE: u8 = 2;
const OBJ_KIND_MUTANT: u8 = 3;
const OBJ_KIND_TIMER: u8 = 4;
#[derive(Clone, Copy)]
pub(crate) struct WaitObject(u64, u64);
impl WaitObject {
    pub(crate) const KIND_DISPATCHER: u64 = 0;
    pub(crate) fn kind(self) -> u64 { self.0 }
    pub(crate) fn id(self) -> u64 { self.1 }
}
pub(crate) struct Entry { pub(crate) kind: u8 }
pub(crate) mod allocator { pub(crate) fn enter_durable() {} }
#[derive(Clone, Copy)]
pub(crate) struct Mechanism { pub(crate) sched_context: u64 }
mod sel4_rt {
    pub(crate) struct Runtime { pub(crate) bound_time_us: u64 }
    pub(crate) fn sched_context_read_runtime(sc: u64) -> Result<Runtime, u64> {
        assert_eq!(sc, super::SC);
        Ok(Runtime { bound_time_us: super::RUNTIME_US.with_borrow(|time| *time) })
    }
}

mod exec_handler {
    pub(crate) const SYSTEM_TIME_INCREMENT_100NS: u32 = 10_000;
}

#[derive(Clone, Copy)]
pub(crate) struct HostedThreadRuntime {
    pub(crate) tid: u64,
    pub(crate) tcb: u64,
    pub(crate) mechanism: Mechanism,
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
    pub(crate) obj_ns: Vec<Entry>,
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
#[path = "../../../components/ntos-executive/src/wake_boost.rs"]
#[allow(static_mut_refs)]
pub(crate) mod wake_boost;

pub(crate) fn serve(handler: &mut ExecNtHandler, runtime: HostedThreadRuntime, took: u64) {
    let call = service_quantum::ServedCall::new(&runtime, monotonic_time_100ns());
    NOW.with_borrow_mut(|now| *now += took);
    unsafe { service_quantum::charge(handler, call) };
}

const TCB: u64 = 0x77;
const SC: u64 = 0x78;

fn fixture() -> (ExecNtHandler, HostedThreadRuntime) {
    let mut pm = nt_process::ProcessManager::new();
    let pid = pm.create_process("busy.exe", None, None);
    let tid = u64::from(pm.create_thread(pid, 0, 0, false).unwrap());
    let runtime = HostedThreadRuntime { tid, tcb: TCB, mechanism: Mechanism { sched_context: SC } };
    let obj_ns = [OBJ_KIND_EVENT, OBJ_KIND_TIMER].map(|kind| Entry { kind }).into();
    (ExecNtHandler { pm, thread_runtime: Runtimes(vec![runtime]), priority_transition_owner: None, obj_ns }, runtime)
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

/// The wake gives the boost, and a thread that only computes loses it to its own processor time.
/// One test, because the watched threads are a static of the root's only thread.
#[test]
fn a_woken_thread_is_boosted_until_its_quantum_ends() {
    use nt_process::WakeBoost::Increment;
    let (mut handler, runtime) = fixture();
    let event = WaitObject(WaitObject::KIND_DISPATCHER, 0);
    let timer = WaitObject(WaitObject::KIND_DISPATCHER, 1);
    let process = WaitObject(1, 0);
    assert_eq!(wake_boost::of_object(&handler, event), Increment(1));
    assert_eq!(wake_boost::of_object(&handler, timer), Increment(0));
    assert_eq!(wake_boost::of_object(&handler, process), Increment(0));
    unsafe {
        wake_boost::apply(&mut handler, runtime.tid, Increment(0));
        assert_eq!((sets(), wake_boost::next_deadline()), (vec![], None), "nothing to give");
        handler.priority_transition_owner = Some(());
        wake_boost::apply(&mut handler, runtime.tid, Increment(2));
        assert_eq!(sets(), [], "a priority change under way owns the priority");
        handler.priority_transition_owner = None;
        wake_boost::apply(&mut handler, runtime.tid, Increment(2));
        assert_eq!(sets(), [(TCB, 97)]);
        let mut now = wake_boost::next_deadline().expect("a boosted thread is sampled");
        assert_eq!(wake_boost::wake_due(&mut handler, now - 1), 0);
        // The first sample has nothing to compare with; then each quantum takes one level.
        for expected in [vec![], vec![(TCB, 96)], vec![(TCB, 95)]] {
            assert_eq!(wake_boost::wake_due(&mut handler, now), 1);
            assert_eq!(sets(), expected);
            RUNTIME_US.with_borrow_mut(|time| *time += 10_000);
            now = wake_boost::next_deadline().unwrap();
        }
        assert_eq!(wake_boost::wake_due(&mut handler, now), 1);
        assert_eq!(wake_boost::next_deadline(), None, "at its base it is left alone");
        assert_eq!(sets(), []);
        // A completed request boosts its thread only if that waits.
        wake_boost::apply_if_waiting(&mut handler, runtime.tid, 6);
        assert_eq!(sets(), []);
        handler.pm.set_thread_state(runtime.tid as _, nt_process::ThreadState::Waiting).unwrap();
        wake_boost::apply_if_waiting(&mut handler, runtime.tid, 6);
        assert_eq!(sets(), [(TCB, 101)]);
    }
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
