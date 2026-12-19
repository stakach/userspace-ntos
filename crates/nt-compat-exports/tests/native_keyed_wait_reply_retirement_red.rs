//! #706: a keyed waiter cannot lose its Reply owner after an uncertain send.
//! Compile the production wake and shared send path against a fallible transport.

use std::process::Command;

const EXECUTIVE: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("production keyed wake function");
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
    panic!("unterminated keyed wake function");
}

#[test]
fn uncertain_keyed_reply_retains_one_send_and_its_exact_waiter() {
    let mut fixture = String::from(r#"
use std::sync::{Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyedWaitReplyPhase { Parked, SendEntered, SendAcknowledged, SendUncertain }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caller { badge: u64 }
impl Caller { fn badge(self) -> u64 { self.badge } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyedWaitIdentity { caller: Caller, reply: u64, hosted: Option<u64> }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Owner { identity: KeyedWaitIdentity, phase: KeyedWaitReplyPhase }
impl Owner {
    fn identity(self) -> KeyedWaitIdentity { self.identity }
    fn phase(self) -> KeyedWaitReplyPhase { self.phase }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyedWaiterRecord { key: u64, reply_cap: u64, tid: u64, owner: Owner }
struct ExecNtHandler;
impl ExecNtHandler {
    fn validate_provider_logical_caller(&self, _caller: Caller) -> bool { true }
}

static WAITERS: Mutex<Vec<Option<KeyedWaiterRecord>>> = Mutex::new(Vec::new());
static SENDS: AtomicU64 = AtomicU64::new(0);
static RELEASES: AtomicU64 = AtomicU64::new(0);
static READIES: AtomicU64 = AtomicU64::new(0);
static KEYED_WAIT_WOKEN_COUNT: AtomicU64 = AtomicU64::new(0);
static KEYED_RELEASE_WOKEN_COUNT: AtomicU64 = AtomicU64::new(0);
static ACK_MODE: AtomicBool = AtomicBool::new(false);
static RECONCILES: AtomicU64 = AtomicU64::new(0);

mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::ACK_MODE;
    use std::sync::atomic::Ordering;
    pub enum HostedFileReplyOwnerSnapshot {
        Retained { delivered: bool, acknowledged: bool, can_park: bool },
        Recycled(HostedFileReplyCompletion),
    }
    pub enum HostedFileReplyCompletion { Acknowledged }
    pub unsafe fn hosted_file_reply_owner_snapshot(_key: u64) -> HostedFileReplyOwnerSnapshot {
        HostedFileReplyOwnerSnapshot::Retained {
            delivered: true, acknowledged: ACK_MODE.load(Ordering::Relaxed), can_park: true,
        }
    }
}}}}

mod nt_user_host { pub mod keyed_event { pub type KeyedEventRendezvous = u64; } }
fn keyed_waiter_find_pair(key: u64) -> Option<usize> {
    WAITERS.lock().unwrap().iter().position(|entry| entry.is_some_and(|row| row.key == key))
}
fn keyed_waiter_record(slot: usize) -> Option<KeyedWaiterRecord> {
    WAITERS.lock().unwrap().get(slot).copied().flatten()
}
fn keyed_release_waiter_record(_slot: usize) -> Option<KeyedWaiterRecord> { None }
fn keyed_wait_send_ready(_handler: &ExecNtHandler, _record: KeyedWaiterRecord) -> bool { true }
fn keyed_wait_begin_send(slot: usize, identity: KeyedWaitIdentity) -> bool {
    let mut rows = WAITERS.lock().unwrap();
    let Some(Some(row)) = rows.get_mut(slot) else { return false; };
    if row.owner.identity != identity || row.owner.phase != KeyedWaitReplyPhase::Parked {
        return false;
    }
    row.owner.phase = KeyedWaitReplyPhase::SendEntered;
    true
}
fn keyed_release_wait_begin_send(_slot: usize, _identity: KeyedWaitIdentity) -> bool { false }
fn keyed_wait_finish_send(slot: usize, identity: KeyedWaitIdentity,
    acknowledged: bool, _now_100ns: u64) -> bool {
    let mut rows = WAITERS.lock().unwrap();
    let Some(entry @ Some(_)) = rows.get_mut(slot) else { return false; };
    let row = entry.as_mut().unwrap();
    if row.owner.identity != identity || row.owner.phase != KeyedWaitReplyPhase::SendEntered {
        return false;
    }
    row.owner.phase = if acknowledged { KeyedWaitReplyPhase::SendAcknowledged }
        else { KeyedWaitReplyPhase::SendUncertain };
    acknowledged
}
fn keyed_release_wait_finish_send(_slot: usize, _identity: KeyedWaitIdentity,
    _acknowledged: bool, _now_100ns: u64) -> bool { false }
#[derive(Clone, Copy)]
enum ClientReplyTimingObservation {
    Refused, AlreadyAcknowledged, UnverifiedDelivered, NewlyAcknowledged(u64),
}
unsafe fn client_reply_on_observed(_cap: u64, _len: u64, _status: u64,
    _r1: u64, _r2: u64, _r3: u64) -> ClientReplyTimingObservation {
    SENDS.fetch_add(1, Ordering::Relaxed);
    ClientReplyTimingObservation::Refused
}
fn monotonic_time_100ns() -> u64 { 10 }
unsafe fn keyed_wait_reconcile_acknowledged_slot(
    _handler: &ExecNtHandler, _slot: usize, _release_side: bool, _now_100ns: u64,
) -> bool {
    RECONCILES.fetch_add(1, Ordering::Relaxed);
    false // exact Reply ACKed; post-ACK cleanup fails and must be retried without a send
}
unsafe fn keyed_wait_release_exact(_identity: KeyedWaitIdentity, _cancelled: bool) -> bool {
    RELEASES.fetch_add(1, Ordering::Relaxed);
    true
}
fn thread_wait_state_clear_badge_ready(_handler: &mut ExecNtHandler, _badge: u64) {
    READIES.fetch_add(1, Ordering::Relaxed);
}
"#);
    fixture.push_str(&function(
        EXECUTIVE,
        "unsafe fn keyed_wait_send_acknowledged(",
    ));
    fixture.push_str(&function(
        EXECUTIVE,
        "unsafe fn keyed_wait_send_slot(",
    ));
    fixture.push_str(&function(
        EXECUTIVE,
        "unsafe fn keyed_wait_wake_one(",
    ));
    fixture.push_str(r#"

#[test]
fn uncertain_send_keeps_reply_and_waiter_without_replay() {
    let identity = KeyedWaitIdentity { caller: Caller { badge: 42 }, reply: 79,
        hosted: Some(17) };
    let saved = KeyedWaiterRecord { key: 7, reply_cap: 79, tid: 42,
        owner: Owner { identity, phase: KeyedWaitReplyPhase::Parked } };
    WAITERS.lock().unwrap().push(Some(saved));
    let mut handler = ExecNtHandler;
    assert!(!unsafe { keyed_wait_wake_one(&mut handler, 7, 0) },
        "an unacknowledged send cannot report a resumed waiter");
    let retained = keyed_waiter_record(0).expect("the exact waiter owns its Reply");
    assert_eq!(retained.reply_cap, saved.reply_cap);
    assert_eq!(retained.owner.identity, identity);
    assert_eq!(retained.owner.phase, KeyedWaitReplyPhase::SendUncertain);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 0, "no Reply reuse");
    assert_eq!(READIES.load(Ordering::Relaxed), 0, "caller remains parked");
    assert_eq!(KEYED_WAIT_WOKEN_COUNT.load(Ordering::Relaxed), 0);

    assert!(!unsafe { keyed_wait_wake_one(&mut handler, 7, 0) },
        "an uncertain send is not replayable");
    assert_eq!(SENDS.load(Ordering::Relaxed), 1, "one entered send only");
    assert!(keyed_waiter_record(0).is_some());
    assert_eq!(RELEASES.load(Ordering::Relaxed), 0);

    // A positive ACK followed by failed semantic cleanup is a different, retryable phase.
    WAITERS.lock().unwrap().clear();
    SENDS.store(0, Ordering::Relaxed);
    ACK_MODE.store(true, Ordering::Relaxed);
    WAITERS.lock().unwrap().push(Some(saved));
    assert!(unsafe { keyed_wait_wake_one(&mut handler, 7, 0) },
        "the exact ACK completed the rendezvous despite deferred cleanup");
    assert_eq!(keyed_waiter_record(0).unwrap().owner.phase,
        KeyedWaitReplyPhase::SendAcknowledged);
    assert_eq!(RECONCILES.load(Ordering::Relaxed), 1);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 0, "cleanup has not yet released Reply");
    assert_eq!(READIES.load(Ordering::Relaxed), 1, "acknowledged caller is Ready");
    assert!(!unsafe { keyed_wait_wake_one(&mut handler, 7, 0) },
        "cleanup retry cannot enter native Reply again");
    assert_eq!(SENDS.load(Ordering::Relaxed), 1);
}
"#);
    let directory = std::env::temp_dir().join(format!(
        "nt-keyed-wait-reply-red-{}", std::process::id()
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
    assert!(
        compiled.status.success(),
        "keyed wake fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    assert!(
        run.status.success(),
        "keyed wake fixture RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("1 passed"));
}
