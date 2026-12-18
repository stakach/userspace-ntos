//! Exercise the native keyed-event terminal lifetime after the Reply is Free. The object
//! generation remains pinned until its independent checked reference release succeeds.
//! A due timeout refused before native entry keeps that same owner and paces its next retry.

use std::process::Command;

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let end = start + source[start..].find("\n}").expect("function end") + 2;
    &source[start..end]
}

#[test]
fn checked_object_release_refusal_retries_without_replaying_freed_reply() {
    let source = include_str!("../../../components/ntos-executive/src/main.rs");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let time = include_str!("../../../crates/nt-time/src/lib.rs");
    let clock_start = time.find("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct TimeSnapshot {").unwrap();
    let clock_end = clock_start + time[clock_start..].find("\n}").unwrap() + 2;
    let deadline_start = time.find("#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]\npub enum Deadline {").unwrap();
    let deadline_end = deadline_start + time[deadline_start..].find("\n#[cfg(test)]").unwrap();
    let support = SUPPORT.replace("/* PRODUCTION_TIME */", &format!("{}\n{}",
        &time[clock_start..clock_end], &time[deadline_start..deadline_end]));
    let mut fixture = format!(
        "extern crate alloc;\n#[path={:?}] mod process_identity;\n#[path={:?}] mod keyed_event;\n#[path={:?}] mod reply_pool;\n{}\n",
        root.join("nt-types/src/process_identity.rs"),
        root.join("nt-user-host/src/keyed_event.rs"),
        root.join("nt-component-suspension/src/root_reply_replacement.rs"),
        support,
    );
    let pure = include_str!("../../../crates/nt-user-host/src/keyed_wait.rs");
    let (implementation, _) = pure.split_once("\n#[cfg(test)]").expect("pure test boundary");
    fixture.push_str("\nmod keyed_wait {\n");
    fixture.push_str(&implementation.replace("use nt_delay_execution::", "use crate::nt_delay_execution::"));
    fixture.push_str("\n}\n");
    let table_start = source.find("const KEYED_WAITER_INITIAL_RESERVE:").unwrap();
    let table_end = source[table_start..].find("/// Pending File-bound IRPs").unwrap() + table_start;
    fixture.push_str(&source[table_start..table_end]);
    let interval_start = source.find("const KEYED_ACK_RECONCILE_INTERVAL_100NS:").unwrap();
    let interval_end = source[interval_start..].find(';').unwrap() + interval_start + 1;
    fixture.push_str(&source[interval_start..interval_end]);
    for signature in [
        "fn keyed_waiter_len(",
        "fn keyed_release_waiter_len(",
        "fn keyed_waiter_record(",
        "fn keyed_release_waiter_record(",
        "fn keyed_waiter_find_pair(",
        "fn keyed_release_waiter_find_pair(",
        "fn keyed_wait_begin_send(",
        "fn keyed_release_wait_begin_send(",
        "fn keyed_wait_finish_send(",
        "fn keyed_release_wait_finish_send(",
        "fn keyed_wait_defer_acknowledged_send(",
        "fn keyed_release_wait_defer_acknowledged_send(",
        "fn keyed_wait_retire_acknowledged_send(",
        "fn keyed_release_wait_retire_acknowledged_send(",
        "fn keyed_wait_begin_cancel(",
        "fn keyed_release_wait_begin_cancel(",
        "fn keyed_wait_finish_cancel(",
        "fn keyed_release_wait_finish_cancel(",
        "fn keyed_wait_cancel_acknowledge(",
        "fn keyed_wait_cancel_private_deleted(",
        "fn keyed_wait_cancel_delete_no_effect(",
        "fn keyed_wait_cancel_enter_delete(",
        "fn keyed_wait_cancel_enter_retype(",
        "fn keyed_wait_cancel_retype_no_effect(",
        "fn keyed_wait_cancel_retype_uncertain(",
        "fn keyed_wait_cancel_retyped(",
        "fn keyed_wait_cancel_defer(",
        "unsafe fn keyed_wait_send_ready(",
        "unsafe fn keyed_wait_send_acknowledged(",
        "unsafe fn keyed_wait_release_exact(",
        "unsafe fn keyed_wait_park_side(",
        "unsafe fn keyed_wait_reconcile_object_slot(",
        "unsafe fn keyed_wait_reconcile_acknowledged_slot(",
        "unsafe fn keyed_wait_send_slot(",
        "unsafe fn keyed_wait_wake_one(",
        "unsafe fn keyed_release_wake_one(",
        "unsafe fn keyed_wait_wake_due(",
        "unsafe fn keyed_release_wait_wake_due(",
        "unsafe fn keyed_wait_wake_due_side(",
        "unsafe fn keyed_wait_cancel_retry_later(",
        "unsafe fn keyed_wait_cancel_slot(",
    ] {
        fixture.push_str(function(source, signature));
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("nt-keyed-pin-red-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "keyed reference fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).args(["--test-threads=1", "native_keyed_pin_"]).output().unwrap();
    assert!(ran.status.success(), "keyed reference fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use process_identity::{ProcessGeneration, ProcessIdentity};
use keyed_event::{KeyedEventRendezvous, KeyedEventSide};
use keyed_wait::{KeyedWaitReplyOwner, KeyedWaitReplyPhase, KeyedWaiterRecord, KeyedWaiterTable};
use reply_pool::{RootReplyIdentity, RootReplySlotState, RootReplySlotTable};
mod nt_user_host { pub mod keyed_event { pub use crate::keyed_event::*; } }
mod nt_delay_execution {
    /* PRODUCTION_TIME */
}
mod nt_time { pub use crate::nt_delay_execution::TimeSnapshot; }
mod nt_component_suspension {
    pub use crate::reply_pool::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ReplyBindingObservation { BoundToTarget, Free }
}
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { Self } }
}
mod spawn_hosts {
    use crate::nt_component_suspension::ReplyBindingObservation;
    pub unsafe fn query_component_reply_binding(tcb: u64, _: u64)
        -> Result<ReplyBindingObservation, ()> {
        use std::sync::atomic::Ordering;
        crate::BINDING_QUERIES.fetch_add(1, Ordering::Relaxed);
        Ok(if tcb == 1 || !crate::BINDING_READY.load(Ordering::Relaxed) {
            ReplyBindingObservation::Free
        } else { ReplyBindingObservation::BoundToTarget })
    }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        #[derive(Clone, Copy)]
        pub enum HostedFileReplyCompletion { Acknowledged, Cancelled }
        pub enum HostedFileReplyOwnerSnapshot {
            Retained { delivered: bool, acknowledged: bool },
            Recycled(HostedFileReplyCompletion),
            Released(HostedFileReplyCompletion),
            Absent,
        }
        pub unsafe fn hosted_file_reply_owner_snapshot(_: u64) -> HostedFileReplyOwnerSnapshot {
            HostedFileReplyOwnerSnapshot::Absent
        }
        pub unsafe fn owns_hosted_reply(_: u64) -> bool { false }
        pub unsafe fn owns_ingress_reply(_: u64) -> bool { false }
        pub unsafe fn finish_acknowledged_hosted_reply(_: u64) -> Result<bool, ()> {
            unreachable!("private Reply has no hosted owner")
        }
        pub unsafe fn release_hosted_reply(_: u64) -> Result<(), ()> {
            unreachable!("private Reply has no hosted owner")
        }
    }}}
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caller { process: ProcessIdentity }
impl Caller {
    fn process(self) -> ProcessIdentity { self.process }
    fn thread(self) -> Self { self }
    fn thread_id(self) -> u32 { 19 }
    fn badge(self) -> u64 { 23 }
    fn tcb(self) -> u64 { 29 }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyedWaitIdentity { caller: Caller, reply: RootReplyIdentity, hosted: Option<u64> }
type NativeKeyedWaiter = KeyedWaiterRecord<KeyedWaitIdentity>;
struct ExecNtHandler {
    object: u64,
    references: usize,
    refusal: bool,
    release_calls: usize,
    caller: Caller,
}
impl ExecNtHandler {
    fn retain_keyed_event_wait_reference(&mut self, object: u64) -> bool {
        assert_eq!(object, self.object);
        self.references += 1;
        true
    }
    fn release_keyed_event_wait_reference(&mut self, object: u64) -> bool {
        assert_eq!(object, self.object, "retry must release the retained object generation");
        self.release_calls += 1;
        if self.refusal {
            self.refusal = false;
            return false; // checked failure, no reference decrement
        }
        self.references = self.references.checked_sub(1).expect("object ref released once");
        true
    }
    fn validate_provider_logical_caller(&self, caller: Caller) -> bool {
        CALLER_QUERIES.fetch_add(1, Ordering::Relaxed);
        self.caller == caller && INGRESS_ADMITTED.load(Ordering::Relaxed)
    }
}
static mut REPLY_POOL: RootReplySlotTable = RootReplySlotTable::uninitialized();
static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(0);
static SENDS: AtomicU64 = AtomicU64::new(0);
static SEND_ACK: AtomicBool = AtomicBool::new(true);
static LAST_STATUS: AtomicU64 = AtomicU64::new(0);
static INGRESS_ADMITTED: AtomicBool = AtomicBool::new(true);
static BINDING_READY: AtomicBool = AtomicBool::new(true);
static CALLER_QUERIES: AtomicU64 = AtomicU64::new(0);
static BINDING_QUERIES: AtomicU64 = AtomicU64::new(0);
static FREES: AtomicU64 = AtomicU64::new(0);
static READY: AtomicU64 = AtomicU64::new(0);
static DELETES: AtomicU64 = AtomicU64::new(0);
static RETYPES: AtomicU64 = AtomicU64::new(0);
static PARK_REFUSES: AtomicBool = AtomicBool::new(false);
static NOW: AtomicU64 = AtomicU64::new(10);
unsafe fn wait_reply_pool_ref() -> &'static RootReplySlotTable {
    &*core::ptr::addr_of!(REPLY_POOL)
}
unsafe fn wait_reply_pool_mut() -> &'static mut RootReplySlotTable {
    FREES.fetch_add(1, Ordering::Relaxed);
    &mut *core::ptr::addr_of_mut!(REPLY_POOL)
}
unsafe fn keyed_wait_identity(handler: &ExecNtHandler, tid: u64, cap: u64, _: u64, _: u64)
    -> Option<KeyedWaitIdentity> {
    let reply = wait_reply_pool_ref().find_cap(cap)?;
    (tid == 19 && cap == REPLY_MAIN_SLOT.load(Ordering::Relaxed)
        && wait_reply_pool_ref().state(reply) == Ok(RootReplySlotState::Used))
        .then_some(KeyedWaitIdentity { caller: handler.caller, reply, hosted: None })
}
unsafe fn keyed_wait_cancel_owner_current(handler: &ExecNtHandler, record: NativeKeyedWaiter) -> bool {
    let identity = record.owner.identity();
    handler.caller == identity.caller
        && wait_reply_pool_ref().find_cap(record.reply_cap) == Some(identity.reply)
        && wait_reply_pool_ref().state(identity.reply) == Ok(RootReplySlotState::Used)
}
mod root_reply_park {
    pub struct RootReplyPark;
    impl RootReplyPark {
        pub unsafe fn prepare() -> Option<Self> { Some(Self) }
        pub unsafe fn try_commit(self) -> Result<(), Self> {
            if crate::PARK_REFUSES.load(std::sync::atomic::Ordering::Relaxed) { Err(self) }
            else {
                crate::REPLY_MAIN_SLOT.store(0, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        }
    }
}
#[derive(Clone, Copy)]
enum ClientReplyTimingObservation {
    NewlyAcknowledged(u64), AlreadyAcknowledged, UnverifiedDelivered, Refused,
}
unsafe fn client_reply_on_observed(cap: u64, _: u64, status: u64, _: u64, _: u64, _: u64)
    -> ClientReplyTimingObservation {
    let pool = wait_reply_pool_ref();
    let identity = pool.find_cap(cap).expect("exact parked Reply");
    assert_eq!(pool.state(identity), Ok(RootReplySlotState::Used));
    SENDS.fetch_add(1, Ordering::Relaxed);
    LAST_STATUS.store(status, Ordering::Relaxed);
    if SEND_ACK.load(Ordering::Relaxed) { ClientReplyTimingObservation::UnverifiedDelivered }
    else { ClientReplyTimingObservation::Refused }
}
fn thread_wait_state_clear_badge_ready(_: &mut ExecNtHandler, badge: u64) {
    assert_eq!(badge, 23);
    READY.fetch_add(1, Ordering::Relaxed);
}
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }
unsafe fn delay_timer_rearm(_: &ExecNtHandler) {}
const CAP_INIT_UNTYPED: u64 = 1;
const OBJ_REPLY: u64 = 2;
unsafe fn cnode_delete_r(_: u64) -> u64 { DELETES.fetch_add(1, Ordering::Relaxed); 0 }
unsafe fn untyped_retype_r(_: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
    RETYPES.fetch_add(1, Ordering::Relaxed); 0
}
"#;

const CASES: &str = r#"
fn snapshot(now: u64) -> nt_time::TimeSnapshot {
    nt_time::TimeSnapshot { monotonic_100ns: now, system_time_100ns: now + 1000,
        clock_generation: 1 }
}
fn rendezvous(object: u64, generation: u64, side: KeyedEventSide) -> KeyedEventRendezvous {
    KeyedEventRendezvous::admit(object, ProcessIdentity {
        pid: 23, generation: ProcessGeneration::Hosted(generation),
    }, 0x2000, 3, side).unwrap()
}
unsafe fn reset() -> RootReplyIdentity {
    *core::ptr::addr_of_mut!(KEYED_WAITERS) = KeyedWaiterTable::new();
    *core::ptr::addr_of_mut!(KEYED_RELEASE_WAITERS) = KeyedWaiterTable::new();
    *core::ptr::addr_of_mut!(REPLY_POOL) = RootReplySlotTable::new(1).unwrap();
    SENDS.store(0, Ordering::Relaxed);
    SEND_ACK.store(true, Ordering::Relaxed);
    LAST_STATUS.store(0, Ordering::Relaxed);
    INGRESS_ADMITTED.store(true, Ordering::Relaxed);
    BINDING_READY.store(true, Ordering::Relaxed);
    CALLER_QUERIES.store(0, Ordering::Relaxed);
    BINDING_QUERIES.store(0, Ordering::Relaxed);
    FREES.store(0, Ordering::Relaxed);
    READY.store(0, Ordering::Relaxed);
    DELETES.store(0, Ordering::Relaxed);
    RETYPES.store(0, Ordering::Relaxed);
    REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
    PARK_REFUSES.store(false, Ordering::Relaxed);
    NOW.store(10, Ordering::Relaxed);
    (&mut *core::ptr::addr_of_mut!(REPLY_POOL)).insert_used(41).unwrap()
}

unsafe fn exercise(release_side: bool, cancelled: bool) {
    let original = reset();
    let cap = original.cap();
    let (parked_side, other_side) = if release_side {
        (KeyedEventSide::Release, KeyedEventSide::Wait)
    } else { (KeyedEventSide::Wait, KeyedEventSide::Release) };
    let object = 71;
    let process_generation = 73;
    let parked = rendezvous(object, process_generation, parked_side);
    let matching = rendezvous(object, process_generation, other_side);
    let caller = Caller { process: parked.process() };
    let mut handler = ExecNtHandler { object, references: 1, refusal: true,
        release_calls: 0, caller };
    let table = if release_side { &mut *core::ptr::addr_of_mut!(KEYED_RELEASE_WAITERS) }
        else { &mut *core::ptr::addr_of_mut!(KEYED_WAITERS) };
    let slot = table.reserve_slot().unwrap();
    let identity = KeyedWaitIdentity { caller, reply: original, hosted: None };
    table.commit_reserved(slot, KeyedWaiterRecord { rendezvous: parked, reply_cap: cap,
        tid: 19, deadline: nt_delay_execution::Deadline::Infinite,
        owner: KeyedWaitReplyOwner::new(identity), reconcile_at_100ns: 0 });

    // A foreign object or process incarnation with the same raw key cannot claim this Reply.
    let wake = |handler: &mut ExecNtHandler, partner| if release_side {
        keyed_release_wake_one(handler, partner, 0)
    } else { keyed_wait_wake_one(handler, partner, 0) };
    assert!(!wake(&mut handler, rendezvous(object + 1, process_generation, other_side)));
    assert!(!wake(&mut handler, rendezvous(object, process_generation + 1, other_side)));
    assert_eq!(SENDS.load(Ordering::Relaxed), 0);

    if cancelled {
        assert!(!keyed_wait_cancel_slot(&mut handler, slot, release_side));
        assert_eq!(DELETES.load(Ordering::Relaxed), 1);
        assert_eq!(RETYPES.load(Ordering::Relaxed), 1);
    } else {
        // The positive send ACK completed the rendezvous. Only its separate reference remains.
        assert!(wake(&mut handler, matching));
    }
    let sends = u64::from(!cancelled);
    assert_eq!(SENDS.load(Ordering::Relaxed), sends);
    assert_eq!(FREES.load(Ordering::Relaxed), 1);
    assert_eq!(READY.load(Ordering::Relaxed), sends);
    assert_eq!(handler.references, 1);
    assert_eq!(handler.release_calls, 1);
    let record = || if release_side { keyed_release_waiter_record(slot) }
        else { keyed_waiter_record(slot) };
    assert_eq!(record().unwrap().rendezvous, parked);
    assert_eq!(record().unwrap().owner.phase(), KeyedWaitReplyPhase::ObjectReferencePending);
    assert!(!wake(&mut handler, matching));

    // The numeric cap can now be assigned to a different Call at its new generation.
    // Cleanup must never re-enter transport or mark Free again, including after reuse.
    let reused = {
        let pool = &mut *core::ptr::addr_of_mut!(REPLY_POOL);
        assert!(pool.state(original).is_err());
        let free = pool.find_cap(cap).unwrap();
        assert_ne!(free, original);
        assert_eq!(pool.state(free), Ok(RootReplySlotState::Free));
        pool.mark_used(free).unwrap()
    };
    let now = snapshot(100_000_000);
    NOW.store(now.monotonic_100ns, Ordering::Relaxed);
    if release_side { keyed_release_wait_wake_due(&mut handler, now); }
    else { keyed_wait_wake_due(&mut handler, now); }
    assert!(record().is_none(), "due retry must retire the exact retained object pin after Reply Free");
    assert_eq!(handler.release_calls, 2);
    assert_eq!(handler.references, 0);
    assert_eq!(SENDS.load(Ordering::Relaxed), sends);
    assert_eq!(FREES.load(Ordering::Relaxed), 1);
    assert_eq!(READY.load(Ordering::Relaxed), sends);
    assert_eq!(DELETES.load(Ordering::Relaxed), u64::from(cancelled));
    assert_eq!(RETYPES.load(Ordering::Relaxed), u64::from(cancelled));
    assert_eq!((&*core::ptr::addr_of!(REPLY_POOL)).state(reused), Ok(RootReplySlotState::Used));
}

#[test]
fn native_keyed_pin_wait_side_retry_preserves_reused_reply() { unsafe { exercise(false, false) } }
#[test]
fn native_keyed_pin_release_side_retry_preserves_reused_reply() { unsafe { exercise(true, false) } }
#[test]
fn native_keyed_pin_cancel_retry_preserves_reused_reply() { unsafe { exercise(false, true) } }

#[test]
fn native_keyed_pin_admission_rollback_retains_only_reference() { unsafe {
    let original = reset();
    REPLY_MAIN_SLOT.store(original.cap(), Ordering::Relaxed);
    PARK_REFUSES.store(true, Ordering::Relaxed);
    let parked = rendezvous(71, 73, KeyedEventSide::Wait);
    let mut handler = ExecNtHandler { object: 71, references: 0, refusal: true,
        release_calls: 0, caller: Caller { process: parked.process() } };
    assert!(!keyed_wait_park_side(&mut handler, parked, 19,
        nt_delay_execution::Deadline::Infinite, 0, 0, false));
    assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), original.cap());
    assert_eq!(wait_reply_pool_ref().state(original), Ok(RootReplySlotState::Used));
    assert_eq!(keyed_waiter_record(0).unwrap().owner.phase(), KeyedWaitReplyPhase::ObjectReferencePending);
    assert_eq!(handler.references, 1);
    assert_eq!(handler.release_calls, 1);
    assert!(!keyed_wait_wake_one(&mut handler, rendezvous(71, 73, KeyedEventSide::Release), 0));
    let now = snapshot(100_000_000);
    NOW.store(now.monotonic_100ns, Ordering::Relaxed);
    keyed_wait_wake_due(&mut handler, now);
    assert!(keyed_waiter_record(0).is_none());
    assert_eq!(handler.release_calls, 2);
    assert_eq!(handler.references, 0);
    assert_eq!(wait_reply_pool_ref().state(original), Ok(RootReplySlotState::Used));
    assert_eq!(SENDS.load(Ordering::Relaxed), 0);
    assert_eq!(FREES.load(Ordering::Relaxed), 0);
    assert_eq!(KEYED_WAIT_PARKED_COUNT.load(Ordering::Relaxed), 0);
}}

fn timeout_setup(release_side: bool, deadline: nt_delay_execution::Deadline)
    -> (ExecNtHandler, KeyedWaitIdentity, KeyedEventRendezvous) {
    unsafe {
        let reply = reset();
        let side = if release_side { KeyedEventSide::Release } else { KeyedEventSide::Wait };
        let parked = rendezvous(71, 73, side);
        let caller = Caller { process: parked.process() };
        let handler = ExecNtHandler { object: 71, references: 1, refusal: false,
            release_calls: 0, caller };
        let identity = KeyedWaitIdentity { caller, reply, hosted: None };
        let table = if release_side { &mut *core::ptr::addr_of_mut!(KEYED_RELEASE_WAITERS) }
            else { &mut *core::ptr::addr_of_mut!(KEYED_WAITERS) };
        assert!(table.park(KeyedWaiterRecord { rendezvous: parked, reply_cap: reply.cap(),
            tid: 19, deadline, owner: KeyedWaitReplyOwner::new(identity), reconcile_at_100ns: 0 }));
        (handler, identity, parked)
    }
}
fn timeout_record(release_side: bool) -> Option<NativeKeyedWaiter> {
    if release_side { keyed_release_waiter_record(0) } else { keyed_waiter_record(0) }
}
fn timeout_next(release_side: bool, now: nt_time::TimeSnapshot) -> Option<u64> {
    unsafe {
        let table = if release_side { &*core::ptr::addr_of!(KEYED_RELEASE_WAITERS) }
            else { &*core::ptr::addr_of!(KEYED_WAITERS) };
        table.next_deadline(now)
    }
}
fn timeout_drain(handler: &mut ExecNtHandler, release_side: bool, now: nt_time::TimeSnapshot) -> u64 {
    NOW.store(now.monotonic_100ns, Ordering::Relaxed);
    unsafe {
        if release_side { keyed_release_wait_wake_due(handler, now) }
        else { keyed_wait_wake_due(handler, now) }
    }
}
fn assert_exact_park(handler: &ExecNtHandler, release_side: bool, identity: KeyedWaitIdentity,
    parked: KeyedEventRendezvous, deadline: nt_delay_execution::Deadline) {
    let record = timeout_record(release_side).expect("exact timeout owner retained");
    assert_eq!(record.owner.identity(), identity);
    assert_eq!(record.owner.phase(), KeyedWaitReplyPhase::Parked);
    assert_eq!(record.rendezvous, parked);
    assert_eq!(record.deadline, deadline, "pacing cannot replace the original NT timeout");
    assert_eq!(record.reply_cap, identity.reply.cap());
    assert_eq!(unsafe { wait_reply_pool_ref().state(identity.reply) }, Ok(RootReplySlotState::Used));
    assert_eq!(handler.references, 1);
    assert_eq!(handler.release_calls, 0);
    assert_eq!(SENDS.load(Ordering::Relaxed), 0);
    assert_eq!(READY.load(Ordering::Relaxed), 0);
    assert_eq!(FREES.load(Ordering::Relaxed), 0);
}
fn assert_exact_timeout(handler: &ExecNtHandler, release_side: bool, identity: KeyedWaitIdentity) {
    assert!(timeout_record(release_side).is_none());
    assert_eq!(SENDS.load(Ordering::Relaxed), 1);
    assert_eq!(LAST_STATUS.load(Ordering::Relaxed), 0x102, "NT STATUS_TIMEOUT");
    assert_eq!(READY.load(Ordering::Relaxed), 1);
    assert_eq!(FREES.load(Ordering::Relaxed), 1);
    assert_eq!(handler.references, 0);
    assert_eq!(handler.release_calls, 1);
    assert!(unsafe { wait_reply_pool_ref().state(identity.reply) }.is_err());
    assert_eq!(timeout_next(release_side, snapshot(NOW.load(Ordering::Relaxed))), None);
}
fn preentry_timeout_pacing(release_side: bool, refuse_ingress: bool) {
    use nt_delay_execution::Deadline;
    let deadline = Deadline::Relative { monotonic_100ns: 50 };
    let (mut handler, identity, parked) = timeout_setup(release_side, deadline);
    let due = snapshot(100);
    assert_eq!(timeout_next(release_side, due), Some(50));
    INGRESS_ADMITTED.store(!refuse_ingress, Ordering::Relaxed);
    BINDING_READY.store(refuse_ingress, Ordering::Relaxed);
    assert_eq!(timeout_drain(&mut handler, release_side, due), 0);
    assert_exact_park(&handler, release_side, identity, parked, deadline);
    assert_eq!(CALLER_QUERIES.load(Ordering::Relaxed), 1);
    assert_eq!(BINDING_QUERIES.load(Ordering::Relaxed), u64::from(!refuse_ingress));

    let retry = timeout_next(release_side, due).expect("retained timed owner needs a retry");
    assert!(retry > due.monotonic_100ns && retry < u64::MAX,
        "pre-entry refusal must schedule a finite future retry: {retry}");
    // Recovery before the paced boundary does not activate a timer retry early.
    INGRESS_ADMITTED.store(true, Ordering::Relaxed);
    BINDING_READY.store(true, Ordering::Relaxed);
    let before = snapshot(retry - 1);
    let probes = (CALLER_QUERIES.load(Ordering::Relaxed), BINDING_QUERIES.load(Ordering::Relaxed));
    assert_eq!(timeout_drain(&mut handler, release_side, before), 0);
    assert_exact_park(&handler, release_side, identity, parked, deadline);
    assert_eq!((CALLER_QUERIES.load(Ordering::Relaxed), BINDING_QUERIES.load(Ordering::Relaxed)), probes);
    assert_eq!(timeout_next(release_side, before), Some(retry));
    assert_eq!(timeout_drain(&mut handler, release_side, snapshot(retry)), 1);
    assert_exact_timeout(&handler, release_side, identity);
    assert_eq!(timeout_drain(&mut handler, release_side, snapshot(retry + 1)), 0);
    assert_eq!(SENDS.load(Ordering::Relaxed), 1);
}
#[test]
fn native_keyed_pin_wait_timeout_paces_preentry_ingress_refusal() { preentry_timeout_pacing(false, true); }
#[test]
fn native_keyed_pin_wait_timeout_paces_preentry_binding_refusal() { preentry_timeout_pacing(false, false); }
#[test]
fn native_keyed_pin_release_timeout_paces_preentry_ingress_refusal() { preentry_timeout_pacing(true, true); }
#[test]
fn native_keyed_pin_release_timeout_paces_preentry_binding_refusal() { preentry_timeout_pacing(true, false); }

#[test]
fn native_keyed_pin_infinite_future_and_successful_timeout_controls() {
    use nt_delay_execution::Deadline;
    for release_side in [false, true] {
        let (mut handler, identity, parked) = timeout_setup(release_side, Deadline::Infinite);
        assert_eq!(timeout_next(release_side, snapshot(100)), None);
        assert_eq!(timeout_drain(&mut handler, release_side, snapshot(100)), 0);
        assert_exact_park(&handler, release_side, identity, parked, Deadline::Infinite);
        assert_eq!(CALLER_QUERIES.load(Ordering::Relaxed), 0);
        assert_eq!(BINDING_QUERIES.load(Ordering::Relaxed), 0);

        let deadline = Deadline::Relative { monotonic_100ns: 50 };
        let (mut handler, identity, parked) = timeout_setup(release_side, deadline);
        assert_eq!(timeout_next(release_side, snapshot(49)), Some(50));
        assert_eq!(timeout_drain(&mut handler, release_side, snapshot(49)), 0);
        assert_exact_park(&handler, release_side, identity, parked, deadline);
        assert_eq!(CALLER_QUERIES.load(Ordering::Relaxed), 0);
        assert_eq!(BINDING_QUERIES.load(Ordering::Relaxed), 0);
        assert_eq!(timeout_drain(&mut handler, release_side, snapshot(50)), 1);
        assert_exact_timeout(&handler, release_side, identity);
    }
}

#[test]
fn native_keyed_pin_timeout_retry_does_not_delay_an_exact_rendezvous() {
    use nt_delay_execution::Deadline;
    for release_side in [false, true] {
        let deadline = Deadline::Relative { monotonic_100ns: 50 };
        let (mut handler, identity, parked) = timeout_setup(release_side, deadline);
        INGRESS_ADMITTED.store(false, Ordering::Relaxed);
        assert_eq!(timeout_drain(&mut handler, release_side, snapshot(100)), 0);
        assert_exact_park(&handler, release_side, identity, parked, deadline);
        INGRESS_ADMITTED.store(true, Ordering::Relaxed);
        let partner = rendezvous(71, 73, if release_side { KeyedEventSide::Wait }
            else { KeyedEventSide::Release });
        let paired = unsafe {
            if release_side { keyed_release_wake_one(&mut handler, partner, 0) }
            else { keyed_wait_wake_one(&mut handler, partner, 0) }
        };
        assert!(paired, "timer retry pacing must not change exact opposite-side rendezvous");
        assert!(timeout_record(release_side).is_none());
        assert_eq!(SENDS.load(Ordering::Relaxed), 1);
        assert_eq!(LAST_STATUS.load(Ordering::Relaxed), 0);
        assert_eq!(handler.references, 0);
        assert_eq!(handler.release_calls, 1);
    }
}

#[test]
fn native_keyed_pin_uncertain_entered_timeout_is_never_paced_or_replayed() {
    use nt_delay_execution::Deadline;
    for release_side in [false, true] {
        let deadline = Deadline::Relative { monotonic_100ns: 50 };
        let (mut handler, identity, parked) = timeout_setup(release_side, deadline);
        SEND_ACK.store(false, Ordering::Relaxed);
        assert_eq!(timeout_drain(&mut handler, release_side, snapshot(100)), 0);
        let record = timeout_record(release_side).unwrap();
        assert_eq!(record.owner.phase(), KeyedWaitReplyPhase::SendUncertain);
        assert_eq!(record.owner.identity(), identity);
        assert_eq!(record.rendezvous, parked);
        assert_eq!(record.deadline, deadline);
        assert_eq!(timeout_next(release_side, snapshot(100)), None,
            "entered unknown send has no retry authority");
        SEND_ACK.store(true, Ordering::Relaxed);
        assert_eq!(timeout_drain(&mut handler, release_side, snapshot(10_000_000)), 0);
        assert_eq!(SENDS.load(Ordering::Relaxed), 1);
        assert_eq!(LAST_STATUS.load(Ordering::Relaxed), 0x102);
        assert_eq!(READY.load(Ordering::Relaxed), 0);
        assert_eq!(FREES.load(Ordering::Relaxed), 0);
        assert_eq!(handler.references, 1);
        assert_eq!(handler.release_calls, 0);
        assert_eq!(unsafe { wait_reply_pool_ref().state(identity.reply) }, Ok(RootReplySlotState::Used));
        assert_eq!(timeout_record(release_side).unwrap().owner.phase(), KeyedWaitReplyPhase::SendUncertain);
    }
}
"#;
