//! #714: an exact parked callback wait must remain selectable for its own due service.
//! The production queue action is compiled against a single retained callback row.

use std::process::Command;

const OWNER: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_work_queue_owner.rs"
);
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("production queue action");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].replace("pub(crate) ", "");
                }
            }
            _ => {}
        }
    }
    panic!("unterminated queue action");
}

#[test]
fn exact_parked_wait_stays_selectable_for_scoped_due_service() {
    let mut fixture = String::from(r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QueuedCallbackSelector(u64);
impl QueuedCallbackSelector {
    fn wait_owner(self) -> u64 { self.0 }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueuedCallbackRootAction {
    NeedsChild(QueuedCallbackSelector), ResumeRecordedStep(QueuedCallbackSelector),
    RetryRestore(QueuedCallbackSelector), ServiceOwnedWait(QueuedCallbackSelector),
}
mod component_scheduler {
    #[derive(Clone, Copy)]
    pub struct NestedWait { pub ready: bool, pub retained: bool }
    #[derive(Clone, Copy)]
    pub enum HostedPumpRestore {
        ParkedDispatchWait(()), NestedAcknowledgedWait(NestedWait),
        ChildWorkReady { result: (), channel: (), dispatch: () }, Other,
    }
    impl HostedPumpRestore {
        pub fn retryable_continuation(&self) -> bool {
            matches!(self, Self::NestedAcknowledgedWait(NestedWait {
                ready: true, retained: true,
            }))
        }
        pub fn retained_service_wait(&self) -> bool {
            matches!(self, Self::ParkedDispatchWait(())
                | Self::NestedAcknowledgedWait(NestedWait { retained: true, .. }))
        }
    }
}
use component_scheduler::{HostedPumpRestore as Pump, NestedWait};
#[derive(Clone, Copy)]
struct Continuation { pump: Pump }
impl Continuation {
    fn occupancy(&self) -> u8 { 1 }
    fn parked(&self) -> Option<&Pump> { Some(&self.pump) }
}
#[derive(Clone, Copy)]
struct Row { sequence: u64, continuation: Continuation, child_step: Option<u64>, exact: bool }
static mut CLAIMS: [Option<Row>; 1] = [None];
fn select_queued_callback_row<T>(mut rows: impl Iterator<Item=T>) -> Option<usize> {
    rows.next().map(|_| 0)
}
fn trace_queued_callback_wait_action(_: usize, _: &Row) {}
fn waits_on_quarantined_file(_: &Row) -> bool { false }
fn note_quarantined_file_wait(_: usize) {}
fn selector_for(_: usize, row: &Row) -> Option<QueuedCallbackSelector> {
    row.exact.then_some(QueuedCallbackSelector(row.sequence))
}
static DUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LAST_OWNER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn nt_time_snapshot() -> u64 { 100 }
unsafe fn hosted_driver_wait_wake_due_inner(_: u64, owner: Option<u64>) -> u64 {
    use std::sync::atomic::Ordering;
    let owner = owner.unwrap_or(0);
    LAST_OWNER.store(owner, Ordering::SeqCst);
    u64::from(owner == 7 && DUE.load(Ordering::SeqCst))
}
"#);
    fixture.push_str(&function(OWNER,
        "pub(crate) unsafe fn queued_callback_root_action() -> Option<QueuedCallbackRootAction>"));
    fixture.push_str(&function(DRIVER,
        "pub(crate) unsafe fn service_queued_callback_owner_due_wait("));
    fixture.push_str(r#"
#[test]
fn exact_parked_wait_has_service_action_without_restore_authority() {
    unsafe {
        CLAIMS[0] = Some(Row { sequence: 7,
            continuation: Continuation { pump: Pump::ParkedDispatchWait(()) },
            child_step: None, exact: true });
        assert_eq!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(QueuedCallbackSelector(7))));
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: false, retained: true });
        assert_eq!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(QueuedCallbackSelector(7))),
            "an exact nested service wait must keep its newer File child selectable");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: true, retained: true });
        assert_eq!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::RetryRestore(QueuedCallbackSelector(7))),
            "only the ACKed wait with a next Call may retry its restore");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: false, retained: false });
        assert_eq!(queued_callback_root_action(), None,
            "a fenced nested wait must not be serviced or restored");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: false, retained: true });
        use std::sync::atomic::Ordering;
        DUE.store(false, Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(QueuedCallbackSelector(7),
            QueuedCallbackRootAction::ServiceOwnedWait(QueuedCallbackSelector(7))), 0);
        DUE.store(true, Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(QueuedCallbackSelector(7),
            QueuedCallbackRootAction::ServiceOwnedWait(QueuedCallbackSelector(7))), 1);
        assert_eq!(LAST_OWNER.load(Ordering::SeqCst), 7);
        LAST_OWNER.store(0, Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(QueuedCallbackSelector(8),
            QueuedCallbackRootAction::ServiceOwnedWait(QueuedCallbackSelector(8))), 0);
        assert_eq!(LAST_OWNER.load(Ordering::SeqCst), 0,
            "a different claim may not poll the exact wait owner's Reply");
        CLAIMS[0].as_mut().unwrap().exact = false;
        assert_eq!(queued_callback_root_action(), None,
            "an unauthenticated parked wait cannot service a foreign Reply");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: true, retained: true });
        assert_eq!(queued_callback_root_action(), None,
            "an unauthenticated ACK cannot restore a foreign Reply");
        assert_eq!(service_queued_callback_owner_due_wait(QueuedCallbackSelector(7),
            QueuedCallbackRootAction::ServiceOwnedWait(QueuedCallbackSelector(7))), 0);
    }
}
"#);
    let directory = std::env::temp_dir().join(format!("nt-queued-parked-service-{}",
        std::process::id()));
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
    assert!(compiled.status.success(), "queue fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "queue fixture RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}
