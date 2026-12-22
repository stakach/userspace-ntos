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
struct Claim { index: usize, sequence: u64 }
impl Claim { fn owns(self, row: &Row) -> bool { self.sequence == row.sequence } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QueuedCallbackSelector { claim:Claim, physical:(u64,u64,u64) }
impl QueuedCallbackSelector {
    fn wait_owner(self) -> (u64,u64,u64) { self.physical }
}
fn selector(claim:u64)->QueuedCallbackSelector {
    QueuedCallbackSelector { claim:Claim { index:0, sequence:claim }, physical:(claim,claim+100,claim+200) }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueuedCallbackRootAction {
    NeedsChild(QueuedCallbackSelector), ResumeRecordedStep(QueuedCallbackSelector),
    RetryRestore(QueuedCallbackSelector), ServiceOwnedWait(QueuedCallbackSelector),
}
mod win32k_glue {
    #[derive(Clone,Copy)]
    pub struct ServiceWaitYield { pub route:u64, pub dispatch:u64, pub reply:u64, pub token:u64 }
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
        pub fn retained_service_wait_for_owner(&self) -> Option<crate::win32k_glue::ServiceWaitYield> {
            self.parked_service_wait_for_owner()
        }
        pub fn parked_service_wait_for_owner(&self) -> Option<crate::win32k_glue::ServiceWaitYield> {
            use std::sync::atomic::Ordering;
            (self.retained_service_wait() && !self.retryable_continuation()
                && super::ZW_CURRENT_TOKEN.load(Ordering::SeqCst)==314)
                .then_some(crate::win32k_glue::ServiceWaitYield {route:7,dispatch:107,reply:207,token:314})
        }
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
    row.exact.then_some(selector(row.sequence))
}
static DUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LAST_OWNER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
// A controlled sink for the independent retained Zw WaitWork service. The
// actual wait row/token selection must be exercised separately in its owner.
static ZW_DUE:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
static ZW_LATE_ACK:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
static ZW_CURRENT_TOKEN:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(314);
static ZW_EFFECTS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
static LAST_ZW_OWNER:std::sync::Mutex<Option<(u64,u64,u64,u64)>>=std::sync::Mutex::new(None);
mod service_sec_image {
    static mut HANDLER: u64 = 0;
    pub fn registry_live_handler_pointer() -> Result<*mut u64, ()> {
        Ok(std::ptr::addr_of_mut!(HANDLER))
    }
}
mod hosted_kernel_file_control {
    use super::*;
    pub(super) unsafe fn reconcile_wait_for_owner(wait:crate::win32k_glue::ServiceWaitYield)->u64 {
        use std::sync::atomic::Ordering;
        u64::from((wait.route,wait.dispatch,wait.reply,wait.token)==(7,107,207,314)
            && ZW_LATE_ACK.swap(false,Ordering::SeqCst))
    }
    pub(super) unsafe fn redrive_wait_for_owner(_: &mut u64, wait: crate::win32k_glue::ServiceWaitYield)->u64 {
        use std::sync::atomic::Ordering;
        let owner=(wait.route,wait.dispatch,wait.reply,wait.token);
        *LAST_ZW_OWNER.lock().unwrap()=Some(owner);
        let ready=owner==(7,107,207,314) && ZW_DUE.load(Ordering::SeqCst)
            && ZW_CURRENT_TOKEN.load(Ordering::SeqCst)==314;
        ZW_EFFECTS.fetch_add(u64::from(ready),Ordering::SeqCst);
        u64::from(ready)
    }
}
fn nt_time_snapshot() -> u64 { 100 }
unsafe fn hosted_driver_wait_wake_due_inner(_: u64, owner: Option<(u64,u64,u64)>) -> u64 {
    use std::sync::atomic::Ordering;
    let owner = owner.unwrap_or((0,0,0));
    LAST_OWNER.store(owner.0, Ordering::SeqCst);
    u64::from(owner == (7,107,207) && DUE.load(Ordering::SeqCst))
}
"#);
    fixture.push_str(&function(OWNER,
        "pub(crate) unsafe fn queued_callback_root_action() -> Option<QueuedCallbackRootAction>"));
    fixture.push_str("\nmod hosted_work_queue_owner { use super::*;\n");
    fixture.push_str(&function(OWNER,
        "pub(crate) unsafe fn queued_callback_retained_service_wait(").replace(
            "unsafe fn queued_callback_retained_service_wait(", "pub(super) unsafe fn queued_callback_retained_service_wait("));
    fixture.push_str("\n}\n");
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
            Some(QueuedCallbackRootAction::ServiceOwnedWait(selector(7))));
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: false, retained: true });
        assert_eq!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::ServiceOwnedWait(selector(7))),
            "an exact nested service wait must keep its newer File child selectable");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: true, retained: true });
        assert_eq!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::RetryRestore(selector(7))),
            "only the ACKed wait with a next Call may retry its restore");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: false, retained: false });
        assert_eq!(queued_callback_root_action(), None,
            "a fenced nested wait must not be serviced or restored");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: false, retained: true });
        use std::sync::atomic::Ordering;
        DUE.store(false, Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(selector(7),
            QueuedCallbackRootAction::ServiceOwnedWait(selector(7))), 0);
        *LAST_ZW_OWNER.lock().unwrap()=None;
        DUE.store(true, Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(selector(7),
            QueuedCallbackRootAction::ServiceOwnedWait(selector(7))), 1);
        assert_eq!(*LAST_ZW_OWNER.lock().unwrap(),None,
            "an acknowledged KeWait needs no ZwWait drive");
        assert_eq!(LAST_OWNER.load(Ordering::SeqCst), 7);
        LAST_OWNER.store(0, Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(selector(8),
            QueuedCallbackRootAction::ServiceOwnedWait(selector(8))), 0);
        assert_eq!(LAST_OWNER.load(Ordering::SeqCst), 0,
            "a different claim may not poll the exact wait owner's Reply");
        DUE.store(false,Ordering::SeqCst);
        ZW_DUE.store(true,Ordering::SeqCst);
        let exact=selector(7);
        let action=QueuedCallbackRootAction::ServiceOwnedWait(exact);
        for foreign in [selector(8),
            QueuedCallbackSelector{physical:(99,107,207),..exact},
            QueuedCallbackSelector{physical:(7,99,207),..exact},
            QueuedCallbackSelector{physical:(7,107,99),..exact},
        ] {
            assert_eq!(service_queued_callback_owner_due_wait(foreign,
                QueuedCallbackRootAction::ServiceOwnedWait(foreign)),0);
            assert_eq!(*LAST_ZW_OWNER.lock().unwrap(),None);
        }
        assert_eq!(service_queued_callback_owner_due_wait(exact,
            QueuedCallbackRootAction::NeedsChild(exact)),0);
        assert_eq!(*LAST_ZW_OWNER.lock().unwrap(),None);
        assert_eq!(service_queued_callback_owner_due_wait(exact,action),1,
            "ServiceOwnedWait must service its own independent Zw WaitWork");
        assert_eq!(*LAST_ZW_OWNER.lock().unwrap(),Some((7,107,207,314)));
        assert_eq!(ZW_EFFECTS.load(Ordering::SeqCst),1);
        ZW_DUE.store(false,Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(exact,action),0);
        *LAST_ZW_OWNER.lock().unwrap()=None;
        ZW_LATE_ACK.store(true,Ordering::SeqCst);
        assert_eq!(service_queued_callback_owner_due_wait(exact,action),1,
            "late exact stored ACK makes progress without another send");
        assert_eq!(*LAST_ZW_OWNER.lock().unwrap(),None);
        ZW_DUE.store(true,Ordering::SeqCst);
        ZW_CURRENT_TOKEN.store(315,Ordering::SeqCst);
        *LAST_ZW_OWNER.lock().unwrap()=None;
        assert_eq!(service_queued_callback_owner_due_wait(exact,action),0);
        assert_eq!(*LAST_ZW_OWNER.lock().unwrap(),None);
        assert_eq!(ZW_EFFECTS.load(Ordering::SeqCst),1);
        *LAST_ZW_OWNER.lock().unwrap()=None;
        CLAIMS[0].as_mut().unwrap().exact = false;
        assert_eq!(queued_callback_root_action(), None,
            "an unauthenticated parked wait cannot service a foreign Reply");
        CLAIMS[0].as_mut().unwrap().continuation.pump =
            Pump::NestedAcknowledgedWait(NestedWait { ready: true, retained: true });
        assert_eq!(queued_callback_root_action(), None,
            "an unauthenticated ACK cannot restore a foreign Reply");
        assert_eq!(service_queued_callback_owner_due_wait(selector(7),
            QueuedCallbackRootAction::ServiceOwnedWait(selector(7))), 0);
        assert_eq!(*LAST_ZW_OWNER.lock().unwrap(),None);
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
