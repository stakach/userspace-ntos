//! A File row that owns an ACKed nested service receive also owns its enclosed parent.
//! Generic settlement must not fence that live wait before its exact next Call arrives (#785).

use std::process::Command;

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_service_continuation.rs"
);

#[test]
fn retryable_nested_wait_and_parent_stay_with_file_owner() {
    let body = SOURCE
        .split_once("pub(in crate::driver_launch) unsafe fn settle_for_file_owner(")
        .expect("production File owner settlement")
        .1
        .split_once("\n}\n\nfn trace_file_owner")
        .expect("end of production File owner settlement")
        .0;
    let fixture = HARNESS.replace(
        "/* settle */",
        &format!("unsafe fn settle_for_file_owner({body}\n}}"),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-nested-file-owner-{}", std::process::id(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(run.status.success(), "File owner nested wait regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const HARNESS: &str = r#"
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Eq, PartialEq)]
struct Pending { retryable: bool, parent: bool, entry_wait: bool }
impl Pending { fn has_entry_file_wait(&self) -> bool { self.entry_wait } }
#[derive(Debug, Eq, PartialEq)]
enum HostedPumpRestore {
    Restored(u64), Unattributed(u64), Retained { value: u64 },
    WallRetained { value: u64 }, ParkedDispatchWait(Pending),
    NestedAcknowledgedWait(Pending), Other,
}
impl HostedPumpRestore {
    fn has_outer_parent(&self) -> bool {
        matches!(self, Self::NestedAcknowledgedWait(Pending { parent: true, .. })
            | Self::ParkedDispatchWait(Pending { parent: true, .. }))
    }
}
enum KeptFence { Result(u64), Walled(u64) }
struct KeptPump;
impl KeptPump { fn fence(self) -> KeptFence { KeptFence::Result(999) } }
struct RootTurn { pump: HostedPumpRestore }
enum ServicePump {
    Finished(u64), Fenced(u64), RootTurn(RootTurn), Kept(KeptPump),
}
fn settle(pump: HostedPumpRestore) -> ServicePump {
    match pump {
        HostedPumpRestore::NestedAcknowledgedWait(_)
        | HostedPumpRestore::ParkedDispatchWait(_) => ServicePump::Kept(KeptPump),
        _ => ServicePump::Finished(0),
    }
}
fn trace_file_owner(_: &[u8]) {}
static CONTINUING: AtomicBool = AtomicBool::new(false);
fn continuing() -> Option<()> { CONTINUING.load(Ordering::Relaxed).then_some(()) }
mod component_scheduler { pub fn is_active() -> bool { false } }
mod service_sec_image { pub fn root_wait_may_block() -> bool { true } }
mod nt_component_suspension {
    #[derive(Eq, PartialEq)] pub enum UnfinishedSettle { Keep, Settle }
    pub fn settle_unfinished(
        awaiting_own_wake: bool, outer_parent: bool, continuing_service: bool,
        scheduler_active: bool, root_may_block: bool,
    ) -> UnfinishedSettle {
        if outer_parent || continuing_service { UnfinishedSettle::Settle }
        else if awaiting_own_wake || scheduler_active || !root_may_block {
            UnfinishedSettle::Keep
        } else { UnfinishedSettle::Settle }
    }
}
/* settle */
#[test]
fn exact_retryable_nested_wait_keeps_parent() {
    let pending = Pending { retryable: true, parent: true, entry_wait: false };
    let result = unsafe { settle_for_file_owner(HostedPumpRestore::NestedAcknowledgedWait(pending)) };
    assert_eq!(result, HostedPumpRestore::NestedAcknowledgedWait(Pending {
        retryable: true, parent: true, entry_wait: false,
    }), "the File row owns both the ACKed wait and its enclosed parent");
}
#[test]
fn continuing_service_does_not_fence_exact_file_wait() {
    CONTINUING.store(true, Ordering::Relaxed);
    let result = unsafe { settle_for_file_owner(HostedPumpRestore::NestedAcknowledgedWait(
        Pending { retryable: true, parent: false, entry_wait: false },
    )) };
    CONTINUING.store(false, Ordering::Relaxed);
    assert_eq!(result, HostedPumpRestore::NestedAcknowledgedWait(Pending {
        retryable: true, parent: false, entry_wait: false,
    }));
}
#[test]
fn refused_entry_parent_wait_stays_fenced_in_its_file_owner() {
    let pending = Pending { retryable: false, parent: true, entry_wait: true };
    let result = unsafe { settle_for_file_owner(HostedPumpRestore::NestedAcknowledgedWait(pending)) };
    assert_eq!(result, HostedPumpRestore::NestedAcknowledgedWait(Pending {
        retryable: false, parent: true, entry_wait: true,
    }));
}
#[test]
fn unverified_nested_wait_is_not_promoted_to_retryable() {
    let result = unsafe { settle_for_file_owner(HostedPumpRestore::NestedAcknowledgedWait(
        Pending { retryable: false, parent: true, entry_wait: false },
    )) };
    assert_eq!(result, HostedPumpRestore::Restored(999));
}
"#;
