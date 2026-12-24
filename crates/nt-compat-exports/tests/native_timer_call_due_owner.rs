//! Execute the native CALLS timer due and cancellation transitions against controlled effects.
//! The stubbed Call deliberately allows a second Reply send and a second Stop, so only the
//! native row owner can make each effect happen at most once.

use std::process::Command;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn item(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("native timer item");
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated native timer item");
}

const STUBS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
static TEST_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding { pi: usize, tid: u64, tcb: u64, badge: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PlacementIdentity;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RootReplyIdentity(u64);
impl RootReplyIdentity { fn cap(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyBindingObservation { BoundToTarget, BoundElsewhere }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootReplySlotState { Used }
struct RootReplySlotTable;
impl RootReplySlotTable {
    fn state(&self, _: RootReplyIdentity) -> Result<RootReplySlotState, ()> {
        Ok(RootReplySlotState::Used)
    }
}
static REPLIES: RootReplySlotTable = RootReplySlotTable;
unsafe fn wait_reply_pool_ref() -> &'static RootReplySlotTable { &REPLIES }
static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(0);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IngressReplyObservation { Acknowledged, Indeterminate }

static BOUND: AtomicBool = AtomicBool::new(true);
static REOFFER_OK: AtomicBool = AtomicBool::new(true);
static REPLY_OK: AtomicBool = AtomicBool::new(true);
static STOP_OK: AtomicBool = AtomicBool::new(true);
static REPLY_SENDS: AtomicUsize = AtomicUsize::new(0);
static STOPS: AtomicUsize = AtomicUsize::new(0);

mod nt_delay_execution {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct TimeSnapshot(pub u64);
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Deadline(pub u64);
    impl Deadline { pub fn is_due(self, now: TimeSnapshot) -> bool { now.0 >= self.0 } }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Waiter<E> { pub deadline: Deadline, pub sequence: u64, pub owner: E }
}
use nt_delay_execution::{Deadline, TimeSnapshot, Waiter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TimerId { caller: Binding, reply: RootReplyIdentity, sequence: u64 }
impl TimerId {
    fn caller(self) -> Binding { self.caller }
    fn reply(self) -> RootReplyIdentity { self.reply }
    fn admission_sequence(self) -> u64 { self.sequence }
    fn placement(self) -> PlacementIdentity { PlacementIdentity }
}

/// One queue row: its phase and the current due attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Row { Waiting, Due(u64), Cancel, Gone }
struct TimerQueue { row: Row, attempts: u64, alerted: bool }
static mut TIMER_CALL_QUEUE: TimerQueue = TimerQueue { row: Row::Waiting, attempts: 0, alerted: false };

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LiveJobId(u64);
#[derive(Debug)]
struct LiveJobNoEffect(LiveJobId);
impl LiveJobNoEffect { fn job(&self) -> LiveJobId { self.0 } }
#[derive(Debug)]
struct LiveJobSettlement(LiveJobId);
impl LiveJobSettlement { fn job(&self) -> LiveJobId { self.0 } }
const JOB: LiveJobId = LiveJobId(5);
const FOREIGN_JOB: LiveJobId = LiveJobId(6);

#[derive(Clone, Copy)]
struct TimerCallObservation {
    caller: Binding, placement: PlacementIdentity, reply: RootReplyIdentity,
    admission_sequence: u64, selected_reply: u64, binding: ReplyBindingObservation,
}
fn exact(id: TimerId, observed: TimerCallObservation) -> bool {
    observed.caller == id.caller && observed.reply == id.reply
        && observed.admission_sequence == id.sequence
        && observed.selected_reply != id.reply.cap()
}

struct PreparedTimerCall { id: TimerId }
impl PreparedTimerCall { fn id(&self) -> TimerId { self.id } }
struct ParkedTimerCall { id: TimerId }
impl ParkedTimerCall {
    fn id(&self) -> TimerId { self.id }
    fn waiter(&self) -> Waiter<TimerId> {
        Waiter { deadline: Deadline(100), sequence: 1, owner: self.id }
    }
    fn is_due(&self, queue: &TimerQueue, now: TimeSnapshot) -> bool {
        queue.row == Row::Waiting && (queue.alerted || self.waiter().deadline.is_due(now))
    }
    fn alert(&self, queue: &mut TimerQueue) -> bool {
        let waiting = queue.row == Row::Waiting;
        queue.alerted |= waiting;
        waiting
    }
    fn begin_due_exact(self, queue: &mut TimerQueue, now: TimeSnapshot,
        _: &RootReplySlotTable, observed: TimerCallObservation)
        -> Result<ClaimedTimerCall, ((), Self)> {
        if !exact(self.id, observed) || observed.binding != ReplyBindingObservation::BoundToTarget
            || !self.is_due(queue, now) {
            return Err(((), self));
        }
        queue.attempts += 1;
        queue.row = Row::Due(queue.attempts);
        Ok(ClaimedTimerCall { parked: self, attempt: queue.attempts })
    }
    fn begin_cancel_waiting_exact(self, queue: &mut TimerQueue, _: &RootReplySlotTable,
        observed: TimerCallObservation) -> Result<TimerCancelJob, ((), Self)> {
        if !exact(self.id, observed) || observed.binding != ReplyBindingObservation::BoundToTarget
            || queue.row != Row::Waiting {
            return Err(((), self));
        }
        queue.row = Row::Cancel;
        Ok(TimerCancelJob { parked: self })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DueClaim(u64);
struct ClaimedTimerCall { parked: ParkedTimerCall, attempt: u64 }
impl ClaimedTimerCall {
    fn id(&self) -> TimerId { self.parked.id }
    fn claim(&self) -> DueClaim { DueClaim(self.attempt) }
    unsafe fn bind_due_job(self, queue: &TimerQueue, _: &RootReplySlotTable,
        observed: TimerCallObservation, job: LiveJobId) -> Result<TimerDueJob, ((), Self)> {
        if !exact(self.parked.id, observed) || queue.row != Row::Due(self.attempt) || job != JOB {
            return Err(((), self));
        }
        Ok(TimerDueJob { parked: self.parked, attempt: self.attempt, job })
    }
    fn reoffer_unstarted_no_effect(self, queue: &mut TimerQueue, _: &RootReplySlotTable,
        observed: TimerCallObservation, receipt: TimerUnstartedNoEffect)
        -> Result<ParkedTimerCall, ((), Self, TimerUnstartedNoEffect)> {
        if receipt.id != self.parked.id || receipt.claim != self.claim()
            || !exact(self.parked.id, observed) || queue.row != Row::Due(self.attempt)
            || !REOFFER_OK.load(Ordering::Relaxed) {
            return Err(((), self, receipt));
        }
        queue.row = Row::Waiting;
        Ok(self.parked)
    }
}
struct TimerUnstartedNoEffect { id: TimerId, claim: DueClaim, no_effect: LiveJobNoEffect }
impl TimerUnstartedNoEffect {
    fn after_table_abort(id: TimerId, claim: DueClaim, job: LiveJobId, no_effect: LiveJobNoEffect)
        -> Result<Self, ((), LiveJobNoEffect)> {
        if no_effect.job() != job { return Err(((), no_effect)); }
        Ok(Self { id, claim, no_effect })
    }
    fn into_table_no_effect(self) -> LiveJobNoEffect { self.no_effect }
}
struct TimerDueJob { parked: ParkedTimerCall, attempt: u64, job: LiveJobId }
impl TimerDueJob {
    fn id(&self) -> TimerId { self.parked.id }
    fn job(&self) -> LiveJobId { self.job }
    fn reoffer_after_no_effect(self, queue: &mut TimerQueue, _: &RootReplySlotTable,
        observed: TimerCallObservation, no_effect: LiveJobNoEffect)
        -> Result<ParkedTimerCall, ((), Self, LiveJobNoEffect)> {
        if no_effect.job() != self.job || !exact(self.parked.id, observed)
            || queue.row != Row::Due(self.attempt) || !REOFFER_OK.load(Ordering::Relaxed) {
            return Err(((), self, no_effect));
        }
        queue.row = Row::Waiting;
        Ok(self.parked)
    }
    fn finish_after_ack(self, queue: &mut TimerQueue, _: &RootReplySlotTable,
        observed: TimerCallObservation, settlement: LiveJobSettlement)
        -> Result<(TimerId, Waiter<TimerId>), ((), Self, LiveJobSettlement)> {
        if settlement.job() != self.job || !exact(self.parked.id, observed)
            || queue.row != Row::Due(self.attempt) {
            return Err(((), self, settlement));
        }
        queue.row = Row::Gone;
        Ok((self.parked.id, self.parked.waiter()))
    }
}
struct TimerCancelJob { parked: ParkedTimerCall }
impl TimerCancelJob {
    fn id(&self) -> TimerId { self.parked.id }
    fn finish_after_cancel_ack(self, queue: &mut TimerQueue, receipt: TimerCancelReceipt)
        -> Result<(TimerId, Waiter<TimerId>), ((), Self, TimerCancelReceipt)> {
        if receipt.id != self.parked.id || queue.row != Row::Cancel {
            return Err(((), self, receipt));
        }
        queue.row = Row::Gone;
        Ok((self.parked.id, self.parked.waiter()))
    }
}
struct TimerCancelReceipt { id: TimerId }
impl TimerCancelReceipt {
    unsafe fn after_checked_native_stop_and_cancel(id: TimerId, stopped: bool, cancelled: bool)
        -> Option<Self> {
        (stopped && cancelled).then_some(Self { id })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProcessorDeferredTicket;
enum DeferredProcessorPhase { Cancelling { ticket: ProcessorDeferredTicket } }
fn processor_ticket_matches_call(_: &HostedCall, _: ProcessorDeferredTicket) -> bool { false }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Completion { Acknowledged, Cancelled }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop { NotEntered, Entered, Acknowledged }
struct Message { badge: u64 }
impl Message { fn badge(&self) -> u64 { self.badge } }
struct Call { reply: u64, sequence: u64, executor: u64, message: Message, stop: Stop, acked: bool }
impl Call {
    fn reply(&self) -> u64 { self.reply }
    fn admission_sequence(&self) -> u64 { self.sequence }
    fn executor(&self) -> u64 { self.executor }
    fn message(&self) -> &Message { &self.message }
    fn stop_started(&self) -> bool { self.stop != Stop::NotEntered }
    fn is_stopped(&self) -> bool { self.stop == Stop::Acknowledged }
    fn is_acknowledged(&self) -> bool { self.acked }
    // Permissive on purpose: a failed attempt may be sent again here.
    fn reply_owned<E>(&mut self, query: impl FnOnce(u64, u64) -> Result<ReplyBindingObservation, E>,
        invoke: impl FnOnce(u64) -> IngressReplyObservation) -> Result<IngressReplyObservation, ()> {
        if self.acked || !matches!(query(self.executor, self.reply),
            Ok(ReplyBindingObservation::BoundToTarget)) {
            return Err(());
        }
        let observation = invoke(self.reply);
        self.acked = observation == IngressReplyObservation::Acknowledged;
        Ok(observation)
    }
}
struct Admission { sequence: u64 }
impl Admission { fn admission_sequence(&self) -> u64 { self.sequence } }
struct Ready { reply: u64 }
impl Ready { fn reply(&self) -> u64 { self.reply } }
struct HostedCall {
    binding: Binding, admission: Admission, call: Option<Call>, delivered: bool,
    released: bool, completion: Option<Completion>, recycled: Option<Ready>,
    deferred_timer: Option<DeferredTimerPhase>,
    deferred_processor: Option<DeferredProcessorPhase>,
}
static mut CALLS: Vec<Option<HostedCall>> = Vec::new();
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error { Admission, Reply, Retain, Retirement, PhysicalIdentity }

const CALLER: Binding = Binding { pi: 3, tid: 10, tcb: 8, badge: 7 };
const REPLY: u64 = 19;
const ID: TimerId = TimerId { caller: CALLER, reply: RootReplyIdentity(REPLY), sequence: 23 };

mod spawn_hosts {
    use super::*;
    pub fn query_component_reply_binding(_: u64, _: u64) -> Result<ReplyBindingObservation, ()> {
        Ok(if BOUND.load(Ordering::Relaxed) { ReplyBindingObservation::BoundToTarget }
            else { ReplyBindingObservation::BoundElsewhere })
    }
}
mod service_sec_image {
    use super::*;
    pub fn hosted_ingress_binding(badge: u64) -> Option<Binding> {
        (badge == CALLER.badge).then_some(CALLER)
    }
}
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { Self } }
}
static REPLY_WORDS: Mutex<(u64, u64)> = Mutex::new((9, 9));
unsafe fn reply_on(_: u64, info: u64, status: u64, _: u64, _: u64, _: u64) -> u64 {
    *REPLY_WORDS.lock().unwrap() = (info, status);
    REPLY_SENDS.fetch_add(1, Ordering::Relaxed);
    if REPLY_OK.load(Ordering::Relaxed) { 0 } else { 1 }
}
unsafe fn tcb_suspend_raw_r(_: u64) -> u64 {
    STOPS.fetch_add(1, Ordering::Relaxed);
    if STOP_OK.load(Ordering::Relaxed) { 0 } else { 1 }
}
fn row_by_reply(reply: u64) -> Result<&'static mut HostedCall, Error> {
    unsafe { (&mut *core::ptr::addr_of_mut!(CALLS)) }.iter_mut().flatten()
        .find(|row| row.call.as_ref().is_some_and(|call| call.reply() == reply))
        .ok_or(Error::Reply)
}
// Permissive on purpose: an entered Stop is invoked again here.
unsafe fn stop_retained_hosted_call(reply: u64, tcb: u64, permitted: PermittedDeferred,
    invoke: impl FnOnce() -> u64) -> Result<(), Error> {
    let row = row_by_reply(reply)?;
    permitted.admit(row)?;
    let call = row.call.as_mut().ok_or(Error::Reply)?;
    if call.executor() != tcb { return Err(Error::PhysicalIdentity); }
    call.stop = Stop::Entered;
    if invoke() != 0 { return Err(Error::Retirement); }
    call.stop = Stop::Acknowledged;
    Ok(())
}
unsafe fn cancel_hosted_inner(reply: u64, permitted: PermittedDeferred) -> Result<(), Error> {
    let row = row_by_reply(reply)?;
    permitted.admit(row)?;
    let stopped = row.call.as_ref().is_some_and(Call::is_stopped);
    if !matches!(permitted, PermittedDeferred::None) && !stopped { return Err(Error::Retain); }
    row.call = None;
    row.recycled = Some(Ready { reply });
    row.completion = Some(Completion::Cancelled);
    Ok(())
}
unsafe fn finish_acknowledged(row: &mut HostedCall) -> Result<(), Error> {
    let call = row.call.take().ok_or(Error::Reply)?;
    row.recycled = Some(Ready { reply: call.reply });
    row.completion = Some(Completion::Acknowledged);
    Ok(())
}
"#;

const TESTS: &str = r#"
fn reset() {
    BOUND.store(true, Ordering::Relaxed);
    REOFFER_OK.store(true, Ordering::Relaxed);
    REPLY_OK.store(true, Ordering::Relaxed);
    STOP_OK.store(true, Ordering::Relaxed);
    REPLY_SENDS.store(0, Ordering::Relaxed);
    STOPS.store(0, Ordering::Relaxed);
    REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
    unsafe {
        TIMER_CALL_QUEUE = TimerQueue { row: Row::Waiting, attempts: 0, alerted: false };
        CALLS = vec![Some(HostedCall {
            binding: CALLER, admission: Admission { sequence: 23 },
            call: Some(Call { reply: REPLY, sequence: 23, executor: CALLER.tcb,
                message: Message { badge: CALLER.badge }, stop: Stop::NotEntered, acked: false }),
            delivered: true, released: false, completion: None, recycled: None,
            deferred_processor: None,
            deferred_timer: Some(DeferredTimerPhase::Parked(ParkedTimerCall { id: ID })),
        })];
    }
}
fn row() -> &'static mut HostedCall {
    unsafe { (&mut *core::ptr::addr_of_mut!(CALLS))[0].as_mut().unwrap() }
}
fn queue() -> Row { unsafe { (*core::ptr::addr_of!(TIMER_CALL_QUEUE)).row } }
fn phase() -> &'static str {
    match row().deferred_timer.as_ref() {
        None => "none",
        Some(DeferredTimerPhase::Prepared { .. }) => "prepared",
        Some(DeferredTimerPhase::Parked(_)) => "parked",
        Some(DeferredTimerPhase::Claimed { .. }) => "claimed",
        Some(DeferredTimerPhase::Due { .. }) => "due",
        Some(DeferredTimerPhase::Cancelling(_)) => "cancelling",
    }
}
const NOW: TimeSnapshot = TimeSnapshot(100);
fn bind(job: LiveJobId) -> Result<(), Error> { unsafe { bind_timer_due(ID, job, NOW) } }

#[test]
fn due_selection_is_read_only_and_ordered() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    unsafe {
        assert_eq!(next_parked_timer_due_after(None, TimeSnapshot(99)), None);
        assert_eq!(next_parked_timer_due_after(None, NOW), Some(ID));
        assert_eq!(next_parked_timer_due_after(Some(ID), NOW), None);
    }
    assert_eq!((phase(), queue()), ("parked", Row::Waiting));
}

#[test]
fn stale_admission_or_foreign_binding_enters_no_claim() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    row().call.as_mut().unwrap().sequence = 24;
    assert_eq!(bind(JOB), Err(Error::Admission));
    assert_eq!((phase(), queue()), ("parked", Row::Waiting));
    row().call.as_mut().unwrap().sequence = 23;
    BOUND.store(false, Ordering::Relaxed);
    assert_eq!(bind(JOB), Err(Error::Admission));
    assert_eq!((phase(), queue()), ("parked", Row::Waiting));
    BOUND.store(true, Ordering::Relaxed);
    REPLY_MAIN_SLOT.store(REPLY, Ordering::Relaxed);
    assert_eq!(bind(JOB), Err(Error::Admission), "a selected root Reply is not parked");
    assert_eq!((phase(), queue()), ("parked", Row::Waiting));
    REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
    assert_eq!(bind(JOB), Ok(()));
    assert_eq!((phase(), queue()), ("due", Row::Due(1)));
}

#[test]
fn newer_selected_reply_does_not_block_due_or_cancel() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    // Maintenance runs after root received a newer hosted Call, whose Reply is selected.
    REPLY_MAIN_SLOT.store(REPLY + 58, Ordering::Relaxed);
    assert_eq!(bind(JOB), Ok(()));
    assert_eq!((phase(), queue()), ("due", Row::Due(1)));
    assert_eq!(unsafe { reply_deferred_timer(ID, JOB, TimerReturn::Status(0)) }, Ok(()));
    unsafe { finish_deferred_timer(ID, LiveJobSettlement(JOB)) }.unwrap();
    assert_eq!((phase(), queue()), ("none", Row::Gone));
    reset();
    REPLY_MAIN_SLOT.store(REPLY + 58, Ordering::Relaxed);
    assert_eq!(unsafe { cancel_parked_timer_for_thread(CALLER.tcb) }, Ok(()));
    assert_eq!((phase(), queue()), ("none", Row::Gone));
}

#[test]
fn refused_job_after_claim_reoffers_only_with_its_exact_no_effect() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    assert_eq!(bind(FOREIGN_JOB), Err(Error::Retain));
    assert_eq!((phase(), queue()), ("claimed", Row::Due(1)));
    let (error, returned) = unsafe { reoffer_timer_due_no_effect(ID, LiveJobNoEffect(JOB)) }
        .expect_err("another job's receipt cannot reoffer this claim");
    assert_eq!((error, returned.job()), (Error::Admission, JOB));
    assert_eq!((phase(), queue()), ("claimed", Row::Due(1)));
    REOFFER_OK.store(false, Ordering::Relaxed);
    let (error, returned) = unsafe { reoffer_timer_due_no_effect(ID, LiveJobNoEffect(FOREIGN_JOB)) }
        .expect_err("a refused reoffer returns the receipt");
    assert_eq!((error, returned.job()), (Error::Retain, FOREIGN_JOB));
    assert_eq!((phase(), queue()), ("claimed", Row::Due(1)));
    REOFFER_OK.store(true, Ordering::Relaxed);
    unsafe { reoffer_timer_due_no_effect(ID, LiveJobNoEffect(FOREIGN_JOB)) }.unwrap();
    assert_eq!((phase(), queue()), ("parked", Row::Waiting));
}

#[test]
fn refused_reoffer_keeps_due() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    assert_eq!(bind(JOB), Ok(()));
    REOFFER_OK.store(false, Ordering::Relaxed);
    let (error, returned) = unsafe { reoffer_timer_due_no_effect(ID, LiveJobNoEffect(JOB)) }
        .expect_err("refused reoffer");
    assert_eq!((error, returned.job()), (Error::Retain, JOB));
    assert_eq!((phase(), queue()), ("due", Row::Due(1)));
    REOFFER_OK.store(true, Ordering::Relaxed);
    unsafe { reoffer_timer_due_no_effect(ID, LiveJobNoEffect(JOB)) }.unwrap();
    assert_eq!((phase(), queue()), ("parked", Row::Waiting));
    assert_eq!(bind(JOB), Ok(()));
    assert_eq!(queue(), Row::Due(2), "the next attempt is a fresh claim");
}

#[test]
fn failed_hosted_reply_is_never_resent_or_reoffered() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    assert_eq!(bind(JOB), Ok(()));
    REPLY_OK.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { reply_deferred_timer(ID, JOB, TimerReturn::Status(0)) }, Err(Error::Reply));
    assert_eq!(REPLY_SENDS.load(Ordering::Relaxed), 1);
    REPLY_OK.store(true, Ordering::Relaxed);
    assert_eq!(unsafe { reply_deferred_timer(ID, JOB, TimerReturn::Status(0)) }, Err(Error::Reply));
    assert_eq!(REPLY_SENDS.load(Ordering::Relaxed), 1, "an attempted Reply is never sent again");
    assert_eq!(unsafe { finish_acknowledged_deferred_timer_reply(ID, JOB) }, Ok(false));
    let (error, _) = unsafe { reoffer_timer_due_no_effect(ID, LiveJobNoEffect(JOB)) }
        .expect_err("an attempted Reply is an effect");
    assert_eq!(error, Error::Retain);
    assert_eq!((phase(), queue()), ("due", Row::Due(1)));
}

#[test]
fn acknowledged_reply_finishes_once_and_releases_row() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    assert_eq!(bind(JOB), Ok(()));
    assert_eq!(unsafe { reply_deferred_timer(ID, FOREIGN_JOB, TimerReturn::Status(0)) }, Err(Error::Admission));
    assert_eq!(REPLY_SENDS.load(Ordering::Relaxed), 0);
    assert_eq!(unsafe { reply_deferred_timer(ID, JOB, TimerReturn::Status(0)) }, Ok(()));
    assert_eq!(REPLY_SENDS.load(Ordering::Relaxed), 1);
    assert_eq!(row().completion, Some(Completion::Acknowledged));
    assert_eq!(unsafe { finish_acknowledged_deferred_timer_reply(ID, JOB) }, Ok(true));
    let (error, foreign) = unsafe { finish_deferred_timer(ID, LiveJobSettlement(FOREIGN_JOB)) }
        .expect_err("another job's settlement");
    assert_eq!((error, foreign.job()), (Error::Retain, FOREIGN_JOB));
    assert_eq!((phase(), queue()), ("due", Row::Due(1)));
    assert!(!row().released);
    let waiter = unsafe { finish_deferred_timer(ID, LiveJobSettlement(JOB)) }.unwrap();
    assert_eq!(waiter.owner, ID);
    assert_eq!((phase(), queue()), ("none", Row::Gone));
    assert!(row().released);
    assert!(unsafe { !has_deferred_timer_thread(CALLER.tid) });
}

#[test]
fn an_alert_selects_a_parked_row_before_its_deadline() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    let early = TimeSnapshot(1);
    assert_eq!(unsafe { next_parked_timer_due_after(None, early) }, None);
    assert_eq!(unsafe { alert_parked_timer(Binding { tid: 11, ..CALLER }) }, Err(Error::Admission));
    assert_eq!(unsafe { next_parked_timer_due_after(None, early) }, None);
    assert_eq!(unsafe { alert_parked_timer(CALLER) }, Ok(()));
    assert_eq!(unsafe { next_parked_timer_due_after(None, early) }, Some(ID));
    assert_eq!(unsafe { bind_timer_due(ID, JOB, early) }, Ok(()));
    // The entered row is no longer interruptible.
    assert_eq!(unsafe { alert_parked_timer(CALLER) }, Err(Error::Admission));
}

#[test]
fn a_user_apc_return_sends_no_status_words() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    for (result, words) in [(TimerReturn::Status(0xC000_0005), (1, 0xC000_0005)),
        (TimerReturn::UserApc, (0, 0))] {
        reset();
        assert_eq!(bind(JOB), Ok(()));
        assert_eq!(unsafe { reply_deferred_timer(ID, JOB, result) }, Ok(()));
        assert_eq!(*REPLY_WORDS.lock().unwrap(), words);
        assert_eq!(REPLY_SENDS.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn uncertain_stop_keeps_cancelling_and_never_stops_again() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    STOP_OK.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { cancel_parked_timer_for_thread(CALLER.tcb) }, Err(Error::Retirement));
    assert_eq!((phase(), queue()), ("cancelling", Row::Cancel));
    assert_eq!(STOPS.load(Ordering::Relaxed), 1);
    STOP_OK.store(true, Ordering::Relaxed);
    assert_eq!(unsafe { cancel_parked_timer_for_thread(CALLER.tcb) }, Err(Error::Retain));
    assert_eq!(STOPS.load(Ordering::Relaxed), 1, "an uncertain Stop is never replayed");
    assert_eq!((phase(), queue()), ("cancelling", Row::Cancel));
    assert!(row().completion.is_none());
    assert!(unsafe { has_deferred_timer_thread(CALLER.tid) });
    assert!(unsafe { has_deferred_timer_process(CALLER.pi, None) });
    assert!(unsafe { !has_deferred_timer_process(CALLER.pi, Some(CALLER.tid)) });
}

#[test]
fn due_row_is_never_cancelled_under_its_live_job() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    assert_eq!(bind(JOB), Ok(()));
    assert_eq!(unsafe { cancel_parked_timer_for_thread(CALLER.tcb) }, Err(Error::Retain));
    assert_eq!(unsafe { cancel_hosted_inner(REPLY, PermittedDeferred::None) }, Err(Error::Retain));
    assert_eq!(unsafe { cancel_hosted_inner(REPLY, PermittedDeferred::Timer(ID)) },
        Err(Error::Admission));
    assert_eq!(STOPS.load(Ordering::Relaxed), 0);
    assert_eq!((phase(), queue()), ("due", Row::Due(1)));
    assert!(row().completion.is_none());
}

#[test]
fn exact_cancel_stops_once_and_frees_row() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    assert_eq!(unsafe { cancel_parked_timer_for_thread(CALLER.tcb) }, Ok(()));
    assert_eq!(STOPS.load(Ordering::Relaxed), 1);
    assert_eq!((phase(), queue()), ("none", Row::Gone));
    assert_eq!(row().completion, Some(Completion::Cancelled));
    assert!(row().released);
    assert_eq!(REPLY_SENDS.load(Ordering::Relaxed), 0);
    assert_eq!(unsafe { cancel_parked_timer_for_thread(CALLER.tcb) }, Ok(()));
    assert_eq!(STOPS.load(Ordering::Relaxed), 1);
}
"#;

#[test]
fn native_timer_due_and_cancel_retain_exact_calls_owner() {
    let mut source = String::from(STUBS);
    for declaration in [
        "enum DeferredTimerPhase {",
        "impl DeferredTimerPhase {",
        "enum PermittedDeferred {",
        "impl PermittedDeferred {",
        "fn timer_id_matches_call(",
        "unsafe fn timer_row_index(",
        "unsafe fn observe_timer_call(",
        "pub(crate) enum TimerReturn {",
        "pub(crate) unsafe fn alert_parked_timer(",
        "pub(crate) unsafe fn next_parked_timer_due_after(",
        "pub(crate) unsafe fn bind_timer_due(",
        "pub(crate) unsafe fn reoffer_timer_due_no_effect(",
        "pub(crate) unsafe fn reply_deferred_timer(",
        "pub(crate) unsafe fn finish_acknowledged_deferred_timer_reply(",
        "pub(crate) unsafe fn finish_deferred_timer(",
        "pub(crate) unsafe fn cancel_parked_timer_for_thread(",
        "pub(crate) unsafe fn has_deferred_timer_thread(",
        "pub(crate) unsafe fn has_deferred_timer_process(",
    ] {
        if matches!(declaration, "enum PermittedDeferred {" | "pub(crate) enum TimerReturn {") {
            source.push_str("#[derive(Clone, Copy)]\n");
        }
        source.push_str(&item(NATIVE, declaration).replace("<crate::HostedThreadRole>", ""));
        source.push('\n');
    }
    source.push_str(TESTS);
    let directory =
        std::env::temp_dir().join(format!("nt-native-timer-due-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("timer_due.rs");
    let binary = directory.join("timer_due_tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native timer due fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native timer due fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
