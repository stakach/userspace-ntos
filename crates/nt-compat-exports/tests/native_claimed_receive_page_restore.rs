//! #612: exercise the native selected-Receive page/parent effect ordering with injected effects.

use std::process::Command;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).expect("native claimed Receive page helper");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated native claimed Receive page helper")
}

#[test]
fn claimed_receive_page_restore_retains_parent_resources_until_page_ack() {
    let fixture = SUPPORT.replace("/* NATIVE_HELPER */",
        function(SOURCE, "unsafe fn restore_claimed_receive_page("));
    let fixture = format!("{fixture}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-claimed-receive-page-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("claimed_receive_page.rs");
    let binary = directory.join("claimed_receive_page_tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native claimed Receive fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native claimed Receive page regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};

static RESTORE: AtomicUsize = AtomicUsize::new(0); // 0 positive, 1 no effect, 2 fenced
static PAGE: AtomicUsize = AtomicUsize::new(0); // 0 applied, 1 refused, 2 indeterminate
static CLAIM_READS: AtomicUsize = AtomicUsize::new(0);
static RESOURCE_TAKES: AtomicUsize = AtomicUsize::new(0);
static PAGE_ACKS: AtomicUsize = AtomicUsize::new(0);
static QUARANTINES: AtomicUsize = AtomicUsize::new(0);
static PARENT_QUARANTINES: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Key { parent: u64, child: u64 }
struct PendingReceiveDispatch { yielded: Yielded, snapshot: Snapshot }
struct Yielded { parent: u64, child: u64 }
struct Snapshot { shared_resume: u64, dispatch: u64, client: u64 }
#[derive(Clone, Copy)]
struct Claim;
struct CallbackTransfer;

enum SharedResumeSelection { Applied, RefusedNoEffect, Indeterminate { selected: bool } }
fn select_and_restore_claimed_receive_snapshot(
    _snapshot: u64, _dispatch: u64, _client: u64, _claim: &Claim,
) -> SharedResumeSelection {
    CLAIM_READS.fetch_add(1, Ordering::SeqCst);
    match PAGE.load(Ordering::SeqCst) {
        0 => SharedResumeSelection::Applied,
        1 => SharedResumeSelection::RefusedNoEffect,
        _ => SharedResumeSelection::Indeterminate { selected: true },
    }
}

mod runtime {
    use super::*;
    pub struct ReceiveSettlementBoundary {
        pub parent: Option<nested::Parent>, pub key: Key, pub restore_pending: bool,
    }
    pub mod nested {
        use super::*;
        pub struct Parent { pub identity: u64 }
        impl Parent {
            pub fn identity(&self) -> u64 { self.identity }
            pub fn ticket(&self) -> Ticket { Ticket }
        }
        #[derive(Clone, Copy)]
        pub struct Ticket;
        pub struct ReceiveResources { pub page_claim: Claim, pub callback_transfer: CallbackTransfer }
        pub enum ClaimedReceiveParentRestore { Restored(Ticket), NoEffectPending(Ticket), Fenced(Ticket) }
        pub fn restore_claimed_receive_parent(
            parent: &mut Option<Parent>, _key: Key,
        ) -> Result<ClaimedReceiveParentRestore, ()> {
            match RESTORE.load(Ordering::SeqCst) {
                0 => { *parent = None; Ok(ClaimedReceiveParentRestore::Restored(Ticket)) },
                1 => Ok(ClaimedReceiveParentRestore::NoEffectPending(Ticket)),
                2 => Ok(ClaimedReceiveParentRestore::Fenced(Ticket)),
                _ => Err(()),
            }
        }
        pub fn restore_pending_claimed_receive_parent(
            _ticket: Ticket, _key: Key,
        ) -> Result<ClaimedReceiveParentRestore, ()> {
            match RESTORE.load(Ordering::SeqCst) {
                0 => Ok(ClaimedReceiveParentRestore::Restored(Ticket)),
                1 => Ok(ClaimedReceiveParentRestore::NoEffectPending(Ticket)),
                2 => Ok(ClaimedReceiveParentRestore::Fenced(Ticket)),
                _ => Err(()),
            }
        }
        pub fn with_restored_receive_page_claim<T>(
            _ticket: Ticket, _key: Key, use_claim: impl FnOnce(&Claim) -> T,
        ) -> Result<T, ()> { Ok(use_claim(&Claim)) }
        pub fn take_and_ack_restored_receive_resources(
            _ticket: Ticket, _key: Key,
        ) -> Result<ReceiveResources, ()> {
            RESOURCE_TAKES.fetch_add(1, Ordering::SeqCst);
            PAGE_ACKS.fetch_add(1, Ordering::SeqCst);
            Ok(ReceiveResources { page_claim: Claim, callback_transfer: CallbackTransfer })
        }
        pub fn quarantine_receive_page_restore(_ticket: Ticket, _key: Key) -> Result<(), ()> {
            QUARANTINES.fetch_add(1, Ordering::SeqCst); Ok(())
        }
        pub fn quarantine_claimed_receive_parent(_ticket: Ticket) -> Result<(), ()> {
            PARENT_QUARANTINES.fetch_add(1, Ordering::SeqCst); Ok(())
        }
    }
}

enum ReceivePageRestoreOutcome {
    Ready(CallbackTransfer),
    Deferred(runtime::ReceiveSettlementBoundary),
    Fenced,
}

/* NATIVE_HELPER */

fn reset(restore: usize, page: usize) {
    RESTORE.store(restore, Ordering::SeqCst);
    PAGE.store(page, Ordering::SeqCst);
    CLAIM_READS.store(0, Ordering::SeqCst);
    RESOURCE_TAKES.store(0, Ordering::SeqCst);
    PAGE_ACKS.store(0, Ordering::SeqCst);
    QUARANTINES.store(0, Ordering::SeqCst);
    PARENT_QUARANTINES.store(0, Ordering::SeqCst);
}
fn pending() -> PendingReceiveDispatch {
    PendingReceiveDispatch { yielded: Yielded { parent: 41, child: 73 },
        snapshot: Snapshot { shared_resume: 11, dispatch: 12, client: 13 } }
}
fn boundary() -> runtime::ReceiveSettlementBoundary {
    runtime::ReceiveSettlementBoundary { parent: Some(runtime::nested::Parent { identity: 41 }),
        key: Key { parent: 41, child: 73 }, restore_pending: false }
}
"#;

const CASES: &str = r#"
#[test]
fn positive_parent_and_page_ack_release_resources_once() {
    reset(0, 0);
    assert!(matches!(unsafe { restore_claimed_receive_page(&pending(), boundary()) },
        ReceivePageRestoreOutcome::Ready(_)));
    assert_eq!(CLAIM_READS.load(Ordering::SeqCst), 1);
    assert_eq!(RESOURCE_TAKES.load(Ordering::SeqCst), 1);
    assert_eq!(PAGE_ACKS.load(Ordering::SeqCst), 1);
    assert_eq!(QUARANTINES.load(Ordering::SeqCst), 0);
}

#[test]
fn no_effect_parent_refusal_retains_boundary_without_touching_page() {
    reset(1, 0);
    let retained = match unsafe { restore_claimed_receive_page(&pending(), boundary()) } {
        ReceivePageRestoreOutcome::Deferred(boundary) => boundary,
        _ => panic!("expected no-effect parent refusal"),
    };
    assert!(retained.restore_pending);
    assert_eq!(CLAIM_READS.load(Ordering::SeqCst), 0);
    assert_eq!(RESOURCE_TAKES.load(Ordering::SeqCst), 0);
    assert_eq!(PAGE_ACKS.load(Ordering::SeqCst), 0);
    RESTORE.store(0, Ordering::SeqCst);
    assert!(matches!(unsafe { restore_claimed_receive_page(&pending(), retained) },
        ReceivePageRestoreOutcome::Ready(_)));
    assert_eq!(CLAIM_READS.load(Ordering::SeqCst), 1);
    assert_eq!(RESOURCE_TAKES.load(Ordering::SeqCst), 1);
}

#[test]
fn uncertain_parent_restore_never_touches_page() {
    reset(2, 0);
    assert!(matches!(unsafe { restore_claimed_receive_page(&pending(), boundary()) },
        ReceivePageRestoreOutcome::Fenced));
    assert_eq!(CLAIM_READS.load(Ordering::SeqCst), 0);
    assert_eq!(RESOURCE_TAKES.load(Ordering::SeqCst), 0);
    assert_eq!(PARENT_QUARANTINES.load(Ordering::SeqCst), 1);
}

#[test]
fn parent_restore_error_quarantines_the_exact_retained_row() {
    reset(3, 0);
    assert!(matches!(unsafe { restore_claimed_receive_page(&pending(), boundary()) },
        ReceivePageRestoreOutcome::Fenced));
    assert_eq!(PARENT_QUARANTINES.load(Ordering::SeqCst), 1);
    assert_eq!(CLAIM_READS.load(Ordering::SeqCst), 0);
}

#[test]
fn foreign_child_cannot_leave_an_unowned_claimed_parent() {
    reset(0, 0);
    let mut foreign = pending();
    foreign.yielded.child = 99;
    assert!(matches!(unsafe { restore_claimed_receive_page(&foreign, boundary()) },
        ReceivePageRestoreOutcome::Fenced));
    assert_eq!(PARENT_QUARANTINES.load(Ordering::SeqCst), 1);
    assert_eq!(CLAIM_READS.load(Ordering::SeqCst), 0);
}

#[test]
fn refused_page_restore_fences_claim_in_parent() {
    reset(0, 1);
    assert!(matches!(unsafe { restore_claimed_receive_page(&pending(), boundary()) },
        ReceivePageRestoreOutcome::Fenced));
    assert_eq!(CLAIM_READS.load(Ordering::SeqCst), 1);
    assert_eq!(RESOURCE_TAKES.load(Ordering::SeqCst), 0);
    assert_eq!(PAGE_ACKS.load(Ordering::SeqCst), 0);
    assert_eq!(QUARANTINES.load(Ordering::SeqCst), 1);
}

#[test]
fn indeterminate_page_restore_fences_claim_in_parent() {
    reset(0, 2);
    assert!(matches!(unsafe { restore_claimed_receive_page(&pending(), boundary()) },
        ReceivePageRestoreOutcome::Fenced));
    assert_eq!(RESOURCE_TAKES.load(Ordering::SeqCst), 0);
    assert_eq!(QUARANTINES.load(Ordering::SeqCst), 1);
}
"#;
