//! #706: confirmed keyed Reply cancellation must retain its cleanup stage.
//! Extract the native cancellation path so a failed later effect cannot replay Delete or Stop.

use std::process::Command;

const EXECUTIVE: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("production keyed cancellation function");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0;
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
    panic!("unterminated keyed cancellation function");
}

#[test]
fn confirmed_cancel_and_private_delete_reconcile_without_replay() {
    let mut fixture = String::from(r#"
use std::sync::{Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyedWaitReplyPhase {
    Parked, CancelEntered, CancelAcknowledged, PrivateDeleteReady,
    PrivateDeleted, PrivateRetypeEntered,
    PrivateRetypeUncertain, CancelUncertain, ObjectReferencePending, Retired,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyedWaitIdentity { reply: u64, hosted: Option<u64> }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Owner { identity: KeyedWaitIdentity, phase: KeyedWaitReplyPhase }
impl Owner {
    fn identity(self) -> KeyedWaitIdentity { self.identity }
    fn phase(self) -> KeyedWaitReplyPhase { self.phase }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyedWaiterRecord { reply_cap: u64, owner: Owner }
struct ExecNtHandler;

static WAITERS: Mutex<Vec<Option<KeyedWaiterRecord>>> = Mutex::new(Vec::new());
static TEST_LOCK: Mutex<()> = Mutex::new(());
static HOSTED_MODE: AtomicBool = AtomicBool::new(false);
static RELEASE_FAIL_ONCE: AtomicBool = AtomicBool::new(false);
static RELEASES: AtomicU64 = AtomicU64::new(0);
static DELETES: AtomicU64 = AtomicU64::new(0);
static RETYPES: AtomicU64 = AtomicU64::new(0);
static DELETE_FAIL_ONCE: AtomicBool = AtomicBool::new(false);
static RETYPE_FAIL_FIRST: AtomicBool = AtomicBool::new(true);
static EXPECTED_REPLY: AtomicU64 = AtomicU64::new(0);

mod nt_component_suspension {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ReplyBindingObservation { Free }
}
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { Self } }
}
mod spawn_hosts {
    pub unsafe fn query_component_reply_binding(_tcb: u64, _cap: u64)
        -> Result<crate::nt_component_suspension::ReplyBindingObservation, ()> {
        Ok(crate::nt_component_suspension::ReplyBindingObservation::Free)
    }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::HOSTED_MODE;
    use std::sync::atomic::Ordering;
    pub enum HostedFileReplyOwnerSnapshot { Recycled(HostedFileReplyCompletion) }
    pub enum HostedFileReplyCompletion { Cancelled }
    pub unsafe fn hosted_file_reply_owner_snapshot(_key: u64)
        -> HostedFileReplyOwnerSnapshot {
        HostedFileReplyOwnerSnapshot::Recycled(HostedFileReplyCompletion::Cancelled)
    }
    pub unsafe fn owns_hosted_reply(_cap: u64) -> bool {
        HOSTED_MODE.load(Ordering::Relaxed)
    }
    pub unsafe fn owns_ingress_reply(_cap: u64) -> bool { false }
    pub unsafe fn hosted_reply_cancelled(_cap: u64) -> bool { true }
}}}}

fn keyed_waiter_record(slot: usize) -> Option<KeyedWaiterRecord> {
    WAITERS.lock().unwrap().get(slot).copied().flatten()
}
fn keyed_release_waiter_record(_slot: usize) -> Option<KeyedWaiterRecord> { None }
fn keyed_wait_cancel_owner_current(_handler: &ExecNtHandler,
    record: KeyedWaiterRecord) -> bool {
    record.owner.identity.reply == EXPECTED_REPLY.load(Ordering::Relaxed)
}
fn keyed_wait_begin_cancel(slot: usize, identity: KeyedWaitIdentity) -> bool {
    let mut rows = WAITERS.lock().unwrap();
    let Some(Some(row)) = rows.get_mut(slot) else { return false; };
    if row.owner.identity != identity || row.owner.phase != KeyedWaitReplyPhase::Parked {
        return false;
    }
    row.owner.phase = KeyedWaitReplyPhase::CancelEntered;
    true
}
fn keyed_release_wait_begin_cancel(_slot: usize, _identity: KeyedWaitIdentity) -> bool { false }
fn transition(slot: usize, identity: KeyedWaitIdentity,
    from: KeyedWaitReplyPhase, to: KeyedWaitReplyPhase) -> bool {
    let mut rows = WAITERS.lock().unwrap();
    let Some(Some(row)) = rows.get_mut(slot) else { return false; };
    if row.owner.identity != identity || row.owner.phase != from { return false; }
    row.owner.phase = to;
    true
}
fn keyed_wait_cancel_acknowledge(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool, _now: u64) -> bool {
    transition(slot, identity, KeyedWaitReplyPhase::CancelEntered,
        KeyedWaitReplyPhase::CancelAcknowledged)
}
fn keyed_wait_cancel_delete_no_effect(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool) -> bool {
    transition(slot, identity, KeyedWaitReplyPhase::CancelEntered,
        KeyedWaitReplyPhase::PrivateDeleteReady)
}
fn keyed_wait_cancel_enter_delete(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool) -> bool {
    transition(slot, identity, KeyedWaitReplyPhase::PrivateDeleteReady,
        KeyedWaitReplyPhase::CancelEntered)
}
fn keyed_wait_cancel_private_deleted(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool, _now: u64) -> bool {
    transition(slot, identity, KeyedWaitReplyPhase::CancelEntered,
        KeyedWaitReplyPhase::PrivateDeleted)
}
fn keyed_wait_cancel_enter_retype(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool) -> bool {
    transition(slot, identity, KeyedWaitReplyPhase::PrivateDeleted,
        KeyedWaitReplyPhase::PrivateRetypeEntered)
}
fn keyed_wait_cancel_retype_no_effect(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool) -> bool {
    transition(slot, identity, KeyedWaitReplyPhase::PrivateRetypeEntered,
        KeyedWaitReplyPhase::PrivateDeleted)
}
fn keyed_wait_cancel_retype_uncertain(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool) -> bool {
    transition(slot, identity, KeyedWaitReplyPhase::PrivateRetypeEntered,
        KeyedWaitReplyPhase::PrivateRetypeUncertain)
}
fn keyed_wait_cancel_retyped(slot: usize, identity: KeyedWaitIdentity,
    _release_side: bool, _now: u64) -> bool {
    let phase = keyed_waiter_record(slot).unwrap().owner.phase;
    if !matches!(phase, KeyedWaitReplyPhase::PrivateRetypeEntered
        | KeyedWaitReplyPhase::PrivateRetypeUncertain) { return false; }
    transition(slot, identity, phase, KeyedWaitReplyPhase::CancelAcknowledged)
}
fn keyed_wait_cancel_retry_later(_handler: &ExecNtHandler, _slot: usize,
    _identity: KeyedWaitIdentity, _release_side: bool) {}
fn monotonic_time_100ns() -> u64 { 10 }
fn keyed_wait_finish_cancel(slot: usize, identity: KeyedWaitIdentity,
    acknowledged: bool) -> bool {
    let mut rows = WAITERS.lock().unwrap();
    let Some(entry @ Some(_)) = rows.get_mut(slot) else { return false; };
    let row = entry.as_mut().unwrap();
    if row.owner.identity != identity || (acknowledged
        && row.owner.phase != KeyedWaitReplyPhase::CancelAcknowledged)
        || (!acknowledged && row.owner.phase != KeyedWaitReplyPhase::CancelEntered) {
        return false;
    }
    if acknowledged {
        row.owner.phase = KeyedWaitReplyPhase::ObjectReferencePending;
        true
    } else {
        row.owner.phase = KeyedWaitReplyPhase::CancelUncertain;
        false
    }
}
fn keyed_release_wait_finish_cancel(_slot: usize, _identity: KeyedWaitIdentity,
    _acknowledged: bool) -> bool { false }
unsafe fn keyed_wait_release_exact(_identity: KeyedWaitIdentity, _cancelled: bool) -> bool {
    RELEASES.fetch_add(1, Ordering::Relaxed);
    !RELEASE_FAIL_ONCE.swap(false, Ordering::Relaxed)
}
unsafe fn keyed_wait_reconcile_object_slot(_handler: &mut ExecNtHandler,
    slot: usize, _release_side: bool, _now_100ns: u64) -> bool {
    let mut rows = WAITERS.lock().unwrap();
    let Some(entry @ Some(_)) = rows.get_mut(slot) else { return false; };
    if entry.as_ref().unwrap().owner.phase != KeyedWaitReplyPhase::ObjectReferencePending {
        return false;
    }
    *entry = None;
    true
}
const CAP_INIT_UNTYPED: u64 = 1;
const OBJ_REPLY: u64 = 2;
unsafe fn cnode_delete_r(_cap: u64) -> u64 {
    DELETES.fetch_add(1, Ordering::Relaxed);
    if DELETE_FAIL_ONCE.swap(false, Ordering::Relaxed) {
        3 // checked no-effect refusal before CTE splice and slot clear
    } else {
        0 // the old Reply was definitely deleted
    }
}
unsafe fn untyped_retype_r(_source: u64, _kind: u64, _bits: u64,
    _count: u64, _cap: u64) -> u64 {
    if RETYPES.fetch_add(1, Ordering::Relaxed) == 0
        && RETYPE_FAIL_FIRST.load(Ordering::Relaxed) {
        10 // checked no-effect resource failure before the one-object commit
    } else {
        0
    }
}
"#);
    fixture.push_str(&function(
        EXECUTIVE,
        "unsafe fn keyed_wait_cancel_slot(",
    ));
    fixture.push_str(r#"

#[test]
fn hosted_cancelled_reply_retries_only_exact_semantic_release() {
    let _lock = TEST_LOCK.lock().unwrap();
    WAITERS.lock().unwrap().clear();
    HOSTED_MODE.store(true, Ordering::Relaxed);
    RELEASE_FAIL_ONCE.store(true, Ordering::Relaxed);
    RELEASES.store(0, Ordering::Relaxed);
    DELETES.store(0, Ordering::Relaxed);
    RETYPES.store(0, Ordering::Relaxed);
    DELETE_FAIL_ONCE.store(false, Ordering::Relaxed);
    RETYPE_FAIL_FIRST.store(true, Ordering::Relaxed);
    EXPECTED_REPLY.store(79, Ordering::Relaxed);
    let identity = KeyedWaitIdentity { reply: 79, hosted: Some(17) };
    WAITERS.lock().unwrap().push(Some(KeyedWaiterRecord {
        reply_cap: 79, owner: Owner { identity, phase: KeyedWaitReplyPhase::Parked },
    }));
    let mut handler = ExecNtHandler;
    assert!(!unsafe { keyed_wait_cancel_slot(&mut handler, 0, false) });
    assert_eq!(keyed_waiter_record(0).unwrap().owner.phase,
        KeyedWaitReplyPhase::CancelAcknowledged,
        "the exact hosted Call was cancelled; only semantic release failed");
    assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
    assert_eq!(DELETES.load(Ordering::Relaxed), 0);
    assert_eq!(RETYPES.load(Ordering::Relaxed), 0);
    assert!(unsafe { keyed_wait_cancel_slot(&mut handler, 0, false) },
        "reconcile without a second cancellation");
    assert_eq!(RELEASES.load(Ordering::Relaxed), 2);
    assert_eq!(DELETES.load(Ordering::Relaxed), 0);
    assert!(keyed_waiter_record(0).is_none());
}

#[test]
fn private_delete_ack_retries_retype_without_deleting_again() {
    let _lock = TEST_LOCK.lock().unwrap();
    WAITERS.lock().unwrap().clear();
    HOSTED_MODE.store(false, Ordering::Relaxed);
    RELEASE_FAIL_ONCE.store(false, Ordering::Relaxed);
    RELEASES.store(0, Ordering::Relaxed);
    DELETES.store(0, Ordering::Relaxed);
    RETYPES.store(0, Ordering::Relaxed);
    DELETE_FAIL_ONCE.store(false, Ordering::Relaxed);
    RETYPE_FAIL_FIRST.store(true, Ordering::Relaxed);
    EXPECTED_REPLY.store(80, Ordering::Relaxed);
    let identity = KeyedWaitIdentity { reply: 80, hosted: None };
    WAITERS.lock().unwrap().push(Some(KeyedWaiterRecord {
        reply_cap: 80, owner: Owner { identity, phase: KeyedWaitReplyPhase::Parked },
    }));
    let mut handler = ExecNtHandler;
    assert!(!unsafe { keyed_wait_cancel_slot(&mut handler, 0, false) });
    assert_eq!(keyed_waiter_record(0).unwrap().owner.phase,
        KeyedWaitReplyPhase::PrivateDeleted,
        "Delete succeeded; the Retype resource failure had no effect");
    assert_eq!(DELETES.load(Ordering::Relaxed), 1);
    assert_eq!(RETYPES.load(Ordering::Relaxed), 1);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 0);
    assert!(unsafe { keyed_wait_cancel_slot(&mut handler, 0, false) },
        "retry only the proved no-effect Retype and exact pool release");
    assert_eq!(DELETES.load(Ordering::Relaxed), 1, "never replay Delete");
    assert_eq!(RETYPES.load(Ordering::Relaxed), 2);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
    assert!(keyed_waiter_record(0).is_none());
}

#[test]
fn checked_delete_refusal_retries_only_for_the_same_private_owner() {
    let _lock = TEST_LOCK.lock().unwrap();
    WAITERS.lock().unwrap().clear();
    HOSTED_MODE.store(false, Ordering::Relaxed);
    RELEASE_FAIL_ONCE.store(false, Ordering::Relaxed);
    RELEASES.store(0, Ordering::Relaxed);
    DELETES.store(0, Ordering::Relaxed);
    RETYPES.store(0, Ordering::Relaxed);
    DELETE_FAIL_ONCE.store(true, Ordering::Relaxed);
    RETYPE_FAIL_FIRST.store(false, Ordering::Relaxed);
    EXPECTED_REPLY.store(81, Ordering::Relaxed);
    let identity = KeyedWaitIdentity { reply: 81, hosted: None };
    WAITERS.lock().unwrap().push(Some(KeyedWaiterRecord {
        reply_cap: 81, owner: Owner { identity, phase: KeyedWaitReplyPhase::Parked },
    }));
    let mut handler = ExecNtHandler;
    assert!(!unsafe { keyed_wait_cancel_slot(&mut handler, 0, false) });
    assert_eq!(keyed_waiter_record(0).unwrap().owner.phase,
        KeyedWaitReplyPhase::PrivateDeleteReady,
        "a checked Delete refusal left the old Reply and exact owner intact");
    assert_eq!(DELETES.load(Ordering::Relaxed), 1);
    assert_eq!(RETYPES.load(Ordering::Relaxed), 0);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 0);

    EXPECTED_REPLY.store(82, Ordering::Relaxed); // same slot, stale Reply generation
    assert!(!unsafe { keyed_wait_cancel_slot(&mut handler, 0, false) });
    assert_eq!(DELETES.load(Ordering::Relaxed), 1, "stale owner cannot retry Delete");
    EXPECTED_REPLY.store(81, Ordering::Relaxed);
    assert!(unsafe { keyed_wait_cancel_slot(&mut handler, 0, false) });
    assert_eq!(DELETES.load(Ordering::Relaxed), 2);
    assert_eq!(RETYPES.load(Ordering::Relaxed), 1);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
    assert!(keyed_waiter_record(0).is_none());
}
"#);
    let directory = std::env::temp_dir().join(format!(
        "nt-keyed-wait-cancel-red-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "keyed cancellation fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "keyed cancellation fixture RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr));
    assert!(String::from_utf8_lossy(&run.stdout).contains("3 passed"));
}
