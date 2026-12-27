//! A parked queued callback must service a due wait owned by its exact member route.

use std::process::Command;

const SPAWN: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const POLICY: &str =
    include_str!("../../nt-component-suspension/src/queued_callback_continuation.rs");

fn function(source: &str, signature: &str) -> String {
    let start = source.find(signature).expect("production root service");
    let body = start + source[start..].find('{').expect("function body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[body..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=body + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated root service")
}

#[test]
fn parked_callback_services_its_due_member_wait_before_retry() {
    let root = function(
        SPAWN,
        "pub(crate) unsafe fn service_root_for_parked_callback(",
    );
    let progress = function(
        SPAWN,
        "pub(crate) unsafe fn service_parked_provider_progress(",
    );
    let threads = function(SPAWN, "unsafe fn service_threads_beside_callback(");
    let fixture = format!(
        r#"
use std::sync::atomic::{{AtomicBool, AtomicU64, Ordering}};

static DUE: AtomicBool = AtomicBool::new(false);
static STORAGE: AtomicBool = AtomicBool::new(false);
static WAKE_CALLS: AtomicU64 = AtomicU64::new(0);
static COMPLETE: AtomicBool = AtomicBool::new(true);
static OWNS_VOLUME: AtomicBool = AtomicBool::new(false);
static AUTONOMOUS_CALLS: AtomicU64 = AtomicU64::new(0);
static AUTONOMOUS_RETAINED: AtomicBool = AtomicBool::new(false);
/// Lane 30, the callback's own: whether it runs, and whether its restore is refused.
static CALLBACK_RUNS: AtomicBool = AtomicBool::new(false);
static RESTORE_REFUSED: AtomicBool = AtomicBool::new(false);
static ROOT_OWNS_CALLBACK: AtomicBool = AtomicBool::new(false);
static CALLBACK_IN_ORDER: AtomicBool = AtomicBool::new(true);
/// A driver thread's chain that waits at the root for its kept service.
static CHAIN_WAITS: AtomicBool = AtomicBool::new(false);
static THREAD_CALLS: AtomicU64 = AtomicU64::new(0);
static PARKS: AtomicU64 = AtomicU64::new(0);
static KEPT_DRIVEN: AtomicU64 = AtomicU64::new(0);

unsafe fn autonomous_root_chain_waits() -> bool {{ CHAIN_WAITS.load(Ordering::SeqCst) }}
unsafe fn autonomous_root_chain_fenced() -> bool {{ false }}
unsafe fn redrive_autonomous_roots() -> usize {{
    // Its restore needs an idle processor and no newer parent in the order.
    if CALLBACK_RUNS.load(Ordering::SeqCst) || CALLBACK_IN_ORDER.load(Ordering::SeqCst) {{ return 0; }}
    usize::from(CHAIN_WAITS.swap(false, Ordering::SeqCst))
}}
fn reset() {{
    COMPLETE.store(true, Ordering::SeqCst);
    DUE.store(false, Ordering::SeqCst);
    STORAGE.store(false, Ordering::SeqCst);
    OWNS_VOLUME.store(false, Ordering::SeqCst);
    AUTONOMOUS_RETAINED.store(false, Ordering::SeqCst);
    CALLBACK_RUNS.store(true, Ordering::SeqCst);
    RESTORE_REFUSED.store(false, Ordering::SeqCst);
    ROOT_OWNS_CALLBACK.store(false, Ordering::SeqCst);
    CALLBACK_IN_ORDER.store(true, Ordering::SeqCst);
    CHAIN_WAITS.store(false, Ordering::SeqCst);
    THREAD_CALLS.store(1, Ordering::SeqCst);
    AUTONOMOUS_CALLS.store(0, Ordering::SeqCst);
    PARKS.store(0, Ordering::SeqCst);
    KEPT_DRIVEN.store(0, Ordering::SeqCst);
}}

pub(crate) struct ParkedCallbackRootService {{
    pub(crate) scheduler_completed: bool,
    pub(crate) worked: bool,
}}

struct Sample;
impl Sample {{
    fn is_empty(&self) -> bool {{ true }}
    fn work_counts(&self) -> (u64, u64, u64) {{ (0, 0, 0) }}
}}
mod driver_launch {{
    pub type QueuedCallbackSelector = u64;
    pub type QueuedCallbackRootAction = u64;
    pub enum SchedulerServiceRefusal {{ Park, ParentRetained(()) }}
    pub struct ComponentSchedulerScope;
    impl ComponentSchedulerScope {{
        pub fn enter() -> Self {{ Self }}
        pub unsafe fn service_irq_yield(&self, _: u64) -> Result<crate::Sample, SchedulerServiceRefusal> {{
            if crate::COMPLETE.load(crate::Ordering::SeqCst) {{ Ok(crate::Sample) }}
            else {{ Err(SchedulerServiceRefusal::Park) }}
        }}
    }}
    pub unsafe fn drive_kept_pumps() -> usize {{
        crate::KEPT_DRIVEN.fetch_add(1, crate::Ordering::SeqCst); 0
    }}
    pub unsafe fn service_queued_callback_owner_due_wait(
        selector: QueuedCallbackSelector, action: QueuedCallbackRootAction,
    ) -> u64 {{
        assert_eq!(selector, 42);
        assert_eq!(action, 7);
        crate::WAKE_CALLS.fetch_add(1, crate::Ordering::SeqCst);
        u64::from(crate::DUE.swap(false, crate::Ordering::SeqCst))
    }}
}}
mod nested_root_progress {{
    pub enum NestedRootProgress {{ Progressed, Idle, Stopped(()) }}
    pub struct NestedProgressHost;
    impl NestedProgressHost {{ pub fn root() -> Self {{ Self }} }}
    pub unsafe fn nested_root_progress_pass(_: &NestedProgressHost) -> NestedRootProgress {{
        if crate::STORAGE.swap(false, crate::Ordering::SeqCst) {{
            NestedRootProgress::Progressed
        }} else {{
            NestedRootProgress::Idle
        }}
    }}
}}
fn trace_root_progress_stop(_: &()) {{}}
fn trace_parked_callback_root_service(
    _: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: bool, _: Result<bool, ()>,
) {{}}
mod writable_fs {{ pub mod volume_owner {{
    pub fn owns_volume() -> bool {{ crate::OWNS_VOLUME.load(crate::Ordering::SeqCst) }}
}} }}
mod executive_ingress {{
    pub enum AutonomousServiceProgress {{ Idle, Progressed, RootRetained, RootFenced, ParentRetained(u64) }}
}}
mod shared_ingress {{ pub mod owner {{ pub mod runtime {{
    pub unsafe fn service_autonomous() -> Result<crate::executive_ingress::AutonomousServiceProgress, ()> {{
        use crate::executive_ingress::AutonomousServiceProgress as Progress;
        crate::AUTONOMOUS_CALLS.fetch_add(1, crate::Ordering::SeqCst);
        if crate::THREAD_CALLS.load(crate::Ordering::SeqCst) == 0 {{ return Ok(Progress::Idle); }}
        crate::THREAD_CALLS.fetch_sub(1, crate::Ordering::SeqCst);
        if !crate::AUTONOMOUS_RETAINED.load(crate::Ordering::SeqCst) {{ return Ok(Progress::Progressed); }}
        // A running lane becomes the thread's enclosing parent.
        Ok(if crate::CALLBACK_RUNS.load(crate::Ordering::SeqCst) {{ Progress::ParentRetained(17) }}
            else {{ crate::CHAIN_WAITS.store(true, crate::Ordering::SeqCst); Progress::RootRetained }})
    }}
    pub unsafe fn next_autonomous() -> Result<Option<u64>, ()> {{
        Ok((crate::THREAD_CALLS.load(crate::Ordering::SeqCst) != 0).then_some(45))
    }}
    pub mod nested {{
        use crate::Ordering::SeqCst;
        pub struct ParkedParentHandle;
        impl ParkedParentHandle {{ pub fn ticket(&self) -> u64 {{ 30 }} }}
        impl Drop for ParkedParentHandle {{
            fn drop(&mut self) {{ crate::ROOT_OWNS_CALLBACK.store(!crate::CALLBACK_RUNS.load(SeqCst), SeqCst); }}
        }}
        pub enum ServiceParkOutcome {{
            NoRunningLane, Parked(ParkedParentHandle), RefusedNoEffect(()), Retained(()),
        }}
        pub unsafe fn park_current_service() -> ServiceParkOutcome {{
            crate::PARKS.fetch_add(1, SeqCst);
            if crate::CALLBACK_RUNS.swap(false, SeqCst) {{ ServiceParkOutcome::Parked(ParkedParentHandle) }}
            else {{ ServiceParkOutcome::NoRunningLane }}
        }}
        pub unsafe fn leave_restore_order(ticket: u64) -> Result<(), ()> {{
            assert_eq!(ticket, 30);
            crate::CALLBACK_IN_ORDER.store(false, SeqCst);
            Ok(())
        }}
        pub unsafe fn restore(handle: &mut Option<ParkedParentHandle>) -> Result<(), ()> {{
            if handle.is_none() {{ return Ok(()); }}
            if crate::RESTORE_REFUSED.load(SeqCst) {{ return Err(()); }}
            crate::CALLBACK_RUNS.store(true, SeqCst);
            crate::CALLBACK_IN_ORDER.store(true, SeqCst);
            *handle = None;
            Ok(())
        }}
    }}
}} }} }}

{root}
{threads}
{progress}

#[test]
fn due_wait_completes_one_member_service_without_general_timer_work() {{
    reset(); THREAD_CALLS.store(0, Ordering::SeqCst);
    WAKE_CALLS.store(0, Ordering::SeqCst);
    COMPLETE.store(true, Ordering::SeqCst);
    DUE.store(true, Ordering::SeqCst);
    let service = unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert!(service.scheduler_completed);
    assert!(service.worked, "the exact member's due wait was skipped");
    assert_eq!(WAKE_CALLS.load(Ordering::SeqCst), 1);
}}

#[test]
fn refused_scheduler_service_cannot_wake_a_member_wait() {{
    reset(); THREAD_CALLS.store(0, Ordering::SeqCst);
    WAKE_CALLS.store(0, Ordering::SeqCst);
    COMPLETE.store(false, Ordering::SeqCst);
    DUE.store(true, Ordering::SeqCst);
    let service = unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert!(!service.scheduler_completed);
    assert_eq!(WAKE_CALLS.load(Ordering::SeqCst), 0);
    assert!(DUE.load(Ordering::SeqCst));
}}

#[test]
fn storage_progress_is_reported_without_a_due_wait_or_timer_work() {{
    reset(); THREAD_CALLS.store(0, Ordering::SeqCst);
    COMPLETE.store(true, Ordering::SeqCst);
    DUE.store(false, Ordering::SeqCst);
    STORAGE.store(true, Ordering::SeqCst);
    let first = unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    let second = unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert!(first.scheduler_completed && first.worked);
    assert!(second.scheduler_completed && !second.worked);
}}

#[test]
fn root_autonomous_service_respects_volume_ownership() {{
    reset();
    OWNS_VOLUME.store(true, Ordering::SeqCst);
    unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert_eq!(AUTONOMOUS_CALLS.load(Ordering::SeqCst), 0);
    OWNS_VOLUME.store(false, Ordering::SeqCst);
    unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert_eq!(AUTONOMOUS_CALLS.load(Ordering::SeqCst), 1);
}}

#[test]
fn a_retained_thread_does_not_take_the_running_callback_for_its_parent() {{
    reset(); AUTONOMOUS_RETAINED.store(true, Ordering::SeqCst);
    let service = unsafe {{ service_root_for_parked_callback(42, 7) }}
        .expect("a thread that waits for its service stopped the root");
    assert!(service.worked);
    assert!(CALLBACK_RUNS.load(Ordering::SeqCst), "the callback did not get its lane back");
    assert!(!ROOT_OWNS_CALLBACK.load(Ordering::SeqCst));
}}

#[test]
fn a_waiting_thread_goes_on_while_the_callback_keeps_yielding() {{
    // The callback yields until the thread lets go of the driver's pool, so root never
    // receives in between: the chain needs its turn here.
    reset(); AUTONOMOUS_RETAINED.store(true, Ordering::SeqCst);
    unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert!(CHAIN_WAITS.load(Ordering::SeqCst));
    let service = unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert!(!CHAIN_WAITS.load(Ordering::SeqCst), "the thread was starved");
    assert!(service.worked);
    assert!(KEPT_DRIVEN.load(Ordering::SeqCst) != 0);
    assert!(CALLBACK_RUNS.load(Ordering::SeqCst));
}}

#[test]
fn a_callback_that_cannot_run_again_yet_belongs_to_the_root() {{
    reset(); RESTORE_REFUSED.store(true, Ordering::SeqCst);
    unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert!(!CALLBACK_RUNS.load(Ordering::SeqCst));
    assert!(ROOT_OWNS_CALLBACK.load(Ordering::SeqCst));
}}

#[test]
fn the_callback_keeps_its_lane_when_no_thread_has_work() {{
    reset(); THREAD_CALLS.store(0, Ordering::SeqCst);
    let service = unsafe {{ service_root_for_parked_callback(42, 7) }}.unwrap();
    assert!(!service.worked);
    assert_eq!(PARKS.load(Ordering::SeqCst), 0);
}}
"#
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-queued-callback-due-wait-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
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
    let compiled = Command::new("rustc")
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native due-wait fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "native due-wait regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn exact_due_wait_keeps_foreign_and_uncertain_replies_owned() {
    let owner = function(DRIVER, "fn hosted_driver_wait_owner(");
    let drain = function(DRIVER, "unsafe fn hosted_driver_wait_wake_due_inner(");
    let redrive = function(
        DRIVER,
        "unsafe fn hosted_driver_wait_redrive_selected_for_owner(",
    );
    let scoped = function(
        DRIVER,
        "pub(crate) unsafe fn service_queued_callback_owner_due_wait(",
    );
    let selection = function(POLICY, "pub fn oldest_due_owned_wait<");
    let fixture = format!(
        r#"
use std::sync::atomic::{{AtomicBool, AtomicU64, Ordering}};

#[derive(Clone, Copy, Eq, PartialEq)]
struct Route {{ badge: u64, generation: u64 }}
type HostedDriverWaitOwner = (Route, u64, u64);
#[derive(Clone, Copy, Eq, PartialEq)]
struct QueuedCallbackSelector {{ owner: HostedDriverWaitOwner, claim: u64 }}
impl QueuedCallbackSelector {{ fn wait_owner(self) -> HostedDriverWaitOwner {{ self.owner }} }}
#[derive(Clone, Copy, Eq, PartialEq)]
enum QueuedCallbackRootAction {{
    NeedsChild(QueuedCallbackSelector), ResumeRecordedStep(QueuedCallbackSelector),
    RetryRestore(QueuedCallbackSelector), ServiceOwnedWait(QueuedCallbackSelector), Done,
}}
mod hosted_work_queue_owner {{
    use super::*;
    pub unsafe fn queued_callback_retained_service_wait(_: QueuedCallbackSelector)
        -> Option<HostedDriverWaitOwner> {{ panic!("KeWait test cannot select a Zw owner") }}
}}
mod hosted_kernel_file_control {{
    use super::*;
    pub unsafe fn reconcile_wait_for_owner(_: HostedDriverWaitOwner)->u64 {{
        panic!("KeWait test cannot reconcile a Zw owner")
    }}
    pub unsafe fn redrive_wait_for_owner(_: HostedDriverWaitOwner)->u64 {{
        panic!("KeWait test cannot drive a Zw owner")
    }}
}}
#[derive(Clone, Copy)]
struct Shared {{ route: Route, dispatch: u64 }}
#[derive(Clone, Copy)]
struct Deadline(u64);
impl Deadline {{
    fn is_due(self, now: nt_time::TimeSnapshot) -> bool {{ self.0 <= now.monotonic_100ns }}
    fn ordering_key(self, _: nt_time::TimeSnapshot) -> i128 {{ self.0 as i128 }}
}}
struct HostedDriverRawWaiter {{
    shared: Shared, reply_cap: u64, sequence: u64, deadline: Deadline,
    wake_status: Option<i32>, reply_retry_at: u64, api_multiple: bool,
    token: u64, reply_entered: bool,
}}
mod nt_time {{
    #[derive(Clone, Copy)]
    pub struct TimeSnapshot {{ pub monotonic_100ns: u64 }}
}}
mod nt_component_suspension {{
    {selection}
}}
static mut HOSTED_DRIVER_WAITERS: Option<Vec<HostedDriverRawWaiter>> = None;
static NOW: AtomicU64 = AtomicU64::new(0);
static ROOT_ACTION: AtomicU64 = AtomicU64::new(0);
static FAIL_ONCE: AtomicBool = AtomicBool::new(true);
static REPLY_ENTERS: AtomicU64 = AtomicU64::new(0);
static ACKS: AtomicU64 = AtomicU64::new(0);
static TIMEOUTS: AtomicU64 = AtomicU64::new(0);
unsafe fn hosted_driver_waiters_mut() -> &'static mut Vec<HostedDriverRawWaiter> {{
    (*std::ptr::addr_of_mut!(HOSTED_DRIVER_WAITERS)).as_mut().unwrap()
}}
fn nt_time_snapshot() -> nt_time::TimeSnapshot {{
    nt_time::TimeSnapshot {{ monotonic_100ns: NOW.load(Ordering::SeqCst) }}
}}
unsafe fn queued_callback_root_action() -> Option<QueuedCallbackRootAction> {{
    let current = QueuedCallbackSelector {{
        owner: (Route {{ badge: 20, generation: 2 }}, 7, 45),
        claim: if ROOT_ACTION.load(Ordering::SeqCst) == 2 {{ 99 }} else {{ 42 }},
    }};
    match ROOT_ACTION.load(Ordering::SeqCst) {{
        1 | 2 => Some(QueuedCallbackRootAction::NeedsChild(current)),
        3 => Some(QueuedCallbackRootAction::RetryRestore(current)),
        4 => Some(QueuedCallbackRootAction::Done),
        _ => None,
    }}
}}
const STATUS_TIMEOUT_I32: i32 = 0x102;
fn record_hosted_driver_wait_timeout(_: bool) {{ TIMEOUTS.fetch_add(1, Ordering::SeqCst); }}
fn record_hosted_driver_wait_wake_error(_: bool) {{}}
unsafe fn reply_hosted_driver_waiter(
    mut waiter: HostedDriverRawWaiter, status: i32, cause: &'static [u8],
) -> bool {{
    if !waiter.reply_entered {{
        assert_eq!(cause, b"deadline");
        waiter.reply_entered = true;
        REPLY_ENTERS.fetch_add(1, Ordering::SeqCst);
    }} else {{
        assert_eq!(cause, b"reply-redrive");
    }}
    waiter.wake_status = Some(status);
    if waiter.token == 35 && FAIL_ONCE.swap(false, Ordering::SeqCst) {{
        waiter.reply_retry_at = NOW.load(Ordering::SeqCst) + 10;
        hosted_driver_waiters_mut().push(waiter);
        return false;
    }}
    ACKS.fetch_add(1, Ordering::SeqCst);
    true
}}
unsafe fn trace_queued_callback_wait_selection(
    _: &HostedDriverRawWaiter, _: bool, _: bool,
) {{}}

{owner}
{redrive}
{drain}
{scoped}

#[test]
fn stale_permit_cannot_ack_new_head_or_changed_action() {{
    let exact = (Route {{ badge: 20, generation: 2 }}, 7, 45);
    let permit = QueuedCallbackSelector {{ owner: exact, claim: 42 }};
    ACKS.store(0, Ordering::SeqCst);
    REPLY_ENTERS.store(0, Ordering::SeqCst);
    unsafe {{ HOSTED_DRIVER_WAITERS = Some(vec![HostedDriverRawWaiter {{
        shared: Shared {{ route: exact.0, dispatch: exact.1 }},
        reply_cap: exact.2, sequence: 3, deadline: Deadline(100),
        wake_status: None, reply_retry_at: 0, api_multiple: false,
        token: 36, reply_entered: false,
    }}]); }}
    FAIL_ONCE.store(false, Ordering::SeqCst);
    NOW.store(101, Ordering::SeqCst);
    let expected = QueuedCallbackRootAction::NeedsChild(permit);
    for action in [0, 2, 3, 4] {{
        ROOT_ACTION.store(action, Ordering::SeqCst);
        assert_eq!(unsafe {{ service_queued_callback_owner_due_wait(permit, expected) }}, 0);
        assert_eq!(unsafe {{ hosted_driver_waiters_mut() }}.len(), 1);
        assert_eq!(ACKS.load(Ordering::SeqCst), 0);
    }}
    ROOT_ACTION.store(1, Ordering::SeqCst);
    assert_eq!(unsafe {{ service_queued_callback_owner_due_wait(permit, expected) }}, 1);
    assert!(unsafe {{ hosted_driver_waiters_mut() }}.is_empty());
    assert_eq!(ACKS.load(Ordering::SeqCst), 1);
}}

#[test]
fn exact_timeout_retains_foreign_route_and_retries_one_reply() {{
    let self_route = Route {{ badge: 20, generation: 2 }};
    let stale_route = Route {{ badge: 20, generation: 1 }};
    let exact = (self_route, 7, 45);
    let foreign = (stale_route, 7, 45);
    unsafe {{ HOSTED_DRIVER_WAITERS = Some(vec![
        HostedDriverRawWaiter {{ shared: Shared {{ route: foreign.0, dispatch: foreign.1 }},
            reply_cap: foreign.2, sequence: 1, deadline: Deadline(90),
            wake_status: None, reply_retry_at: 0, api_multiple: false,
            token: 34, reply_entered: false }},
        HostedDriverRawWaiter {{ shared: Shared {{ route: exact.0, dispatch: exact.1 }},
            reply_cap: exact.2, sequence: 2, deadline: Deadline(100),
            wake_status: None, reply_retry_at: 0, api_multiple: false,
            token: 35, reply_entered: false }},
    ]); }}
    NOW.store(101, Ordering::SeqCst);
    let at = nt_time::TimeSnapshot {{ monotonic_100ns: 101 }};
    assert_eq!(unsafe {{ hosted_driver_wait_wake_due_inner(at, Some(exact)) }}, 0);
    assert_eq!(REPLY_ENTERS.load(Ordering::SeqCst), 1);
    assert_eq!(ACKS.load(Ordering::SeqCst), 0);
    assert_eq!(unsafe {{ hosted_driver_waiters_mut() }}.iter().filter(|row|
        row.wake_status.is_none()).count(), 1, "foreign due row remains unselected");

    NOW.store(105, Ordering::SeqCst);
    let early = nt_time::TimeSnapshot {{ monotonic_100ns: 105 }};
    assert_eq!(unsafe {{ hosted_driver_wait_wake_due_inner(early, Some(exact)) }}, 0);
    assert_eq!(REPLY_ENTERS.load(Ordering::SeqCst), 1);
    assert_eq!(ACKS.load(Ordering::SeqCst), 0);

    NOW.store(111, Ordering::SeqCst);
    let retry = nt_time::TimeSnapshot {{ monotonic_100ns: 111 }};
    assert_eq!(unsafe {{ hosted_driver_wait_wake_due_inner(retry, Some(exact)) }}, 1);
    assert_eq!(REPLY_ENTERS.load(Ordering::SeqCst), 1, "an uncertain Reply was replayed");
    assert_eq!(ACKS.load(Ordering::SeqCst), 1);
    assert_eq!(unsafe {{ hosted_driver_waiters_mut() }}.len(), 1);
    assert_eq!(unsafe {{ hosted_driver_wait_wake_due_inner(retry, None) }}, 1,
        "ordinary timer drain still selects the foreign due row");
    assert_eq!(TIMEOUTS.load(Ordering::SeqCst), 1);
}}
"#
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-exact-due-wait-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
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
    let compiled = Command::new("rustc")
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "exact due-wait fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "exact due-wait regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
