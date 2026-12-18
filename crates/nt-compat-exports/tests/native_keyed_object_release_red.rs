//! Exercise the native keyed-event terminal lifetime after the Reply is Free. The object
//! generation remains pinned until its independent checked reference release succeeds.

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
    let mut fixture = format!(
        "extern crate alloc;\n#[path={:?}] mod process_identity;\n#[path={:?}] mod keyed_event;\n#[path={:?}] mod reply_pool;\n{}\n",
        root.join("nt-types/src/process_identity.rs"),
        root.join("nt-user-host/src/keyed_event.rs"),
        root.join("nt-component-suspension/src/root_reply_replacement.rs"),
        SUPPORT,
    );
    let table_start = source.find("const KEYED_WAITER_INITIAL_RESERVE:").unwrap();
    let table_end = source[table_start..].find("/// Pending File-bound IRPs").unwrap() + table_start;
    fixture.push_str(&source[table_start..table_end]);
    for signature in [
        "fn keyed_waiter_len(",
        "fn keyed_release_waiter_len(",
        "fn keyed_waiter_record(",
        "fn keyed_release_waiter_record(",
        "fn keyed_waiter_find_pair(",
        "fn keyed_release_waiter_find_pair(",
        "fn keyed_waiter_reserve_slot(",
        "fn keyed_release_waiter_reserve_slot(",
        "fn keyed_wait_clear_slot(",
        "fn keyed_release_wait_clear_slot(",
        "fn keyed_wait_release_or_quarantine(",
        "fn keyed_release_wait_release_or_quarantine(",
        "unsafe fn keyed_wait_wake_one(",
        "unsafe fn keyed_release_wake_one(",
        "unsafe fn keyed_wait_wake_due(",
        "unsafe fn keyed_release_wait_wake_due(",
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
use std::sync::atomic::{AtomicU64, Ordering};
use process_identity::{ProcessGeneration, ProcessIdentity};
use keyed_event::{KeyedEventRendezvous, KeyedEventSide};
use reply_pool::{RootReplyIdentity, RootReplySlotState, RootReplySlotTable};
mod nt_user_host { pub mod keyed_event { pub use crate::keyed_event::*; } }
mod nt_delay_execution {
    #[derive(Clone, Copy)]
    pub struct TimeSnapshot { pub monotonic_100ns: u64 }
    #[derive(Clone, Copy)]
    pub enum Deadline { Infinite }
    impl Deadline {
        pub fn monotonic_target(self, _: TimeSnapshot) -> Option<u64> { None }
        pub fn is_due(self, _: TimeSnapshot) -> bool { false }
    }
}
mod nt_time { pub use crate::nt_delay_execution::TimeSnapshot; }

struct ExecNtHandler {
    object: u64,
    references: usize,
    refusal: bool,
    release_calls: usize,
}
impl ExecNtHandler {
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
}
static mut REPLY_POOL: RootReplySlotTable = RootReplySlotTable::uninitialized();
static SENDS: AtomicU64 = AtomicU64::new(0);
static FREES: AtomicU64 = AtomicU64::new(0);
static READY: AtomicU64 = AtomicU64::new(0);
unsafe fn reply_parked_syscall(cap: u64, _: u64) -> bool {
    let pool = &*core::ptr::addr_of!(REPLY_POOL);
    let identity = pool.find_cap(cap).expect("exact parked Reply");
    assert_eq!(pool.state(identity), Ok(RootReplySlotState::Used));
    SENDS.fetch_add(1, Ordering::Relaxed);
    true
}
fn release_reply_pool_cap(cap: u64) {
    unsafe {
        let pool = &mut *core::ptr::addr_of_mut!(REPLY_POOL);
        let identity = pool.find_cap(cap).expect("exact parked Reply");
        assert_eq!(pool.state(identity), Ok(RootReplySlotState::Used));
        pool.mark_free(identity, None).unwrap();
    }
    FREES.fetch_add(1, Ordering::Relaxed);
}
fn thread_wait_state_clear_tid_ready(_: &mut ExecNtHandler, tid: u64) {
    assert_eq!(tid, 19);
    READY.fetch_add(1, Ordering::Relaxed);
}
"#;

const CASES: &str = r#"
fn rendezvous(object: u64, generation: u64, side: KeyedEventSide) -> KeyedEventRendezvous {
    KeyedEventRendezvous::admit(object, ProcessIdentity {
        pid: 23, generation: ProcessGeneration::Hosted(generation),
    }, 0x2000, 3, side).unwrap()
}

unsafe fn exercise(release_side: bool) {
    *core::ptr::addr_of_mut!(KEYED_WAITERS) = KeyedWaiterTable::new();
    *core::ptr::addr_of_mut!(KEYED_RELEASE_WAITERS) = KeyedWaiterTable::new();
    *core::ptr::addr_of_mut!(REPLY_POOL) = RootReplySlotTable::new(1).unwrap();
    let cap = 41;
    let original = (&mut *core::ptr::addr_of_mut!(REPLY_POOL)).insert_used(cap).unwrap();
    SENDS.store(0, Ordering::Relaxed);
    FREES.store(0, Ordering::Relaxed);
    READY.store(0, Ordering::Relaxed);
    let (parked_side, other_side) = if release_side {
        (KeyedEventSide::Release, KeyedEventSide::Wait)
    } else { (KeyedEventSide::Wait, KeyedEventSide::Release) };
    let object = 71;
    let process_generation = 73;
    let parked = rendezvous(object, process_generation, parked_side);
    let matching = rendezvous(object, process_generation, other_side);
    let mut handler = ExecNtHandler { object, references: 1, refusal: true, release_calls: 0 };
    let table = if release_side { &mut *core::ptr::addr_of_mut!(KEYED_RELEASE_WAITERS) }
        else { &mut *core::ptr::addr_of_mut!(KEYED_WAITERS) };
    let slot = table.reserve_slot().unwrap();
    table.commit_reserved(slot, KeyedWaiterRecord { rendezvous: Some(parked), reply_cap: cap,
        tid: 19, deadline: nt_delay_execution::Deadline::Infinite });

    // A foreign object or process incarnation with the same raw key cannot claim this Reply.
    let wake = |handler: &mut ExecNtHandler, partner| if release_side {
        keyed_release_wake_one(handler, partner, 0)
    } else { keyed_wait_wake_one(handler, partner, 0) };
    assert!(!wake(&mut handler, rendezvous(object + 1, process_generation, other_side)));
    assert!(!wake(&mut handler, rendezvous(object, process_generation + 1, other_side)));
    assert_eq!(SENDS.load(Ordering::Relaxed), 0);

    // The matched call returned successfully. Only the exact object pin still needs settlement.
    assert!(wake(&mut handler, matching));
    assert_eq!(SENDS.load(Ordering::Relaxed), 1);
    assert_eq!(FREES.load(Ordering::Relaxed), 1);
    assert_eq!(READY.load(Ordering::Relaxed), 1);
    assert_eq!(handler.references, 1);
    assert_eq!(handler.release_calls, 1);
    let record = || if release_side { keyed_release_waiter_record(slot) }
        else { keyed_waiter_record(slot) };
    assert_eq!(record().unwrap().rendezvous, Some(parked));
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
    let now = nt_time::TimeSnapshot { monotonic_100ns: 100_000_000 };
    if release_side { keyed_release_wait_wake_due(&mut handler, now); }
    else { keyed_wait_wake_due(&mut handler, now); }
    assert!(record().is_none(), "due retry must retire the exact retained object pin after Reply Free");
    assert_eq!(handler.release_calls, 2);
    assert_eq!(handler.references, 0);
    assert_eq!(SENDS.load(Ordering::Relaxed), 1);
    assert_eq!(FREES.load(Ordering::Relaxed), 1);
    assert_eq!(READY.load(Ordering::Relaxed), 1);
    assert_eq!((&*core::ptr::addr_of!(REPLY_POOL)).state(reused), Ok(RootReplySlotState::Used));
}

#[test]
fn native_keyed_pin_wait_side_retry_preserves_reused_reply() { unsafe { exercise(false) } }
#[test]
fn native_keyed_pin_release_side_retry_preserves_reused_reply() { unsafe { exercise(true) } }
"#;
