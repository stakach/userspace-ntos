//! #714: a queued callback's retained service wait has a selectable physical identity.
//! Compile the production identity method against move-only wait stand-ins. The wake token is
//! checked by the scheduler's readiness predicate, while this selector binds the saved receive.
//! #895 additionally requires a live parked token before scoped wake selection.

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

fn method(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("production identity method");
    let open = start + source[start..].find('{').expect("method body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].replace("pub(super) ", "");
                }
            }
            _ => {}
        }
    }
    panic!("unterminated identity method");
}

#[test]
fn retained_wait_identity_matches_its_saved_receive() {
    let mut fixture = String::from(r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ChildWorkPhysicalIdentity {
    route: Route, dispatch: Dispatch, reply_cap: u64, tcb: u64, pml4: u64, shared_va: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Wait { route: Route, dispatch: Dispatch, reply: u64, token: u64 }
mod win32k_glue { pub(super) type ServiceWaitYield = super::Wait; }
#[derive(Clone, Copy)]
struct Channel {
    ingress_route: Option<Route>, reply_cap: u64, tcb: u64, pml4: u64, shared_va: u64,
    caps: Caps,
}
#[derive(Clone, Copy)]
struct Caps { parked_dispatch_yield: bool }
#[derive(Clone, Copy)]
struct Result { reply_cap: u64, service_wait_yield: Option<Wait> }
impl Result {
    fn is_service_wait_yield(&self) -> bool { self.service_wait_yield.is_some() }
    fn is_nested_acknowledged_wait_yield(&self) -> bool { self.service_wait_yield.is_some() }
}
#[derive(Clone, Copy)]
enum ReceiveResume { SchedulerService }
struct EnteredPump {
    channel: Channel, route: Option<Route>, result: Result, caller: Option<u64>,
    parent: Option<u64>, step: (), resume: ReceiveResume,
    ordinals: (Option<u64>, Option<u64>),
}
struct PendingChild { channel: Channel, dispatch: Dispatch, result: Result }
struct PendingYield { entered: EnteredPump, dispatch: Option<Dispatch> }
struct PendingDispatchWait { entered: EnteredPump, wait: Wait }
struct PendingNestedWait { entered: EnteredPump, wait: Wait, retryable: bool }
enum HostedPumpRestore {
    ChildWorkReady { result: Result, channel: Channel, dispatch: Dispatch },
    ChildWorkPending(PendingChild),
    SchedulerYieldRetained(PendingYield),
    ParkedDispatchWait(PendingDispatchWait),
    NestedAcknowledgedWait(PendingNestedWait),
    NoWait,
}
impl HostedPumpRestore {
"#);
    fixture.push_str(&method(SCHEDULER,
        "    pub(super) fn child_work_identity(&self) -> Option<ChildWorkPhysicalIdentity>"));
    // Before #895, the actual selector exposes only the copied physical receive identity.
    // Preserve that observation in RED; do not invent a token from the modeled live sink.
    let parked = "pub(super) unsafe fn parked_service_wait_for_owner(";
    let has_exact_selector = SCHEDULER.contains(parked);
    if has_exact_selector {
        fixture.push_str(&method(SCHEDULER, parked));
    }
    fixture.push_str("\n}\n");
    fixture.push_str(r#"
#[derive(Debug, PartialEq, Eq)]
enum ScopedWakeObservation {
    Physical(ChildWorkPhysicalIdentity),
    Exact(Wait),
}
"#);
    if has_exact_selector {
        fixture.push_str(r#"
unsafe fn observe_held_wait(pump: &HostedPumpRestore) -> Option<ScopedWakeObservation> {
    pump.parked_service_wait_for_owner().map(ScopedWakeObservation::Exact)
}
"#);
    } else {
        fixture.push_str(r#"
unsafe fn observe_held_wait(pump: &HostedPumpRestore) -> Option<ScopedWakeObservation> {
    pump.child_work_identity().map(ScopedWakeObservation::Physical)
}
"#);
    }
    fixture.push_str(r#"
fn entered(route: u64, ingress: u64, result_reply: u64, channel_reply: u64, wait: Wait) -> EnteredPump {
    EnteredPump {
        route: Some(Route(route)),
        channel: Channel { ingress_route: Some(Route(ingress)), reply_cap: channel_reply,
            tcb: 7, pml4: 8, shared_va: 9, caps: Caps { parked_dispatch_yield: true } },
        result: Result { reply_cap: result_reply, service_wait_yield: Some(wait) },
        caller: None, parent: None, step: (), resume: ReceiveResume::SchedulerService,
        ordinals: (None, None),
    }
}
#[test]
fn exact_ordinary_and_nested_waits_are_selectable() {
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81955, token: 35 };
    let expected = Some(ChildWorkPhysicalIdentity { route: wait.route, dispatch: wait.dispatch,
        reply_cap: wait.reply, tcb: 7, pml4: 8, shared_va: 9 });
    let ordinary = HostedPumpRestore::ParkedDispatchWait(PendingDispatchWait {
        entered: entered(22, 22, 81955, 81955, wait), wait });
    assert_eq!(ordinary.child_work_identity(), expected);
    let nested = HostedPumpRestore::NestedAcknowledgedWait(PendingNestedWait {
        entered: entered(22, 22, 81955, 81955, wait), wait, retryable: true });
    assert_eq!(nested.child_work_identity(), expected);
}
#[test]
fn mismatched_or_uncertain_waits_have_no_selector() {
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81955, token: 35 };
    for entered in [entered(23, 22, 81955, 81955, wait),
        entered(22, 23, 81955, 81955, wait),
        entered(22, 22, 81954, 81955, wait),
        entered(22, 22, 81955, 81954, wait)] {
        assert_eq!(HostedPumpRestore::ParkedDispatchWait(PendingDispatchWait { entered, wait })
            .child_work_identity(), None);
    }
    let stale = Wait { token: 34, ..wait };
    let stale_entry = entered(22, 22, 81955, 81955, stale);
    assert_eq!(HostedPumpRestore::ParkedDispatchWait(PendingDispatchWait { entered: stale_entry, wait })
        .child_work_identity(), None, "the saved result's token must match the held wait");
    let current_entry = entered(22, 22, 81955, 81955, wait);
    assert_eq!(HostedPumpRestore::NestedAcknowledgedWait(PendingNestedWait {
        entered: current_entry, wait, retryable: false }).child_work_identity(), None);
}
#[derive(Clone, Copy)]
struct LiveWait { route: Route, dispatch: Dispatch, reply: u64, token: u64 }
static LIVE: std::sync::Mutex<LiveWait> = std::sync::Mutex::new(LiveWait {
    route: Route(0), dispatch: Dispatch(0), reply: 0, token: 0,
});
static PHYSICAL_ROUTE: std::sync::Mutex<Option<Route>> = std::sync::Mutex::new(None);
static PARKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
static QUERY_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::{Channel, Dispatch, LIVE, Route, PHYSICAL_ROUTE, PARKED, QUERY_OK};
    use std::sync::atomic::Ordering;
    pub fn channel_route(_: &Channel) -> std::result::Result<Option<Route>, ()> {
        Ok(*PHYSICAL_ROUTE.lock().unwrap())
    }
    pub fn dispatch(route: Route) -> std::result::Result<Dispatch, ()> {
        let live = *LIVE.lock().unwrap();
        if route == live.route { Ok(live.dispatch) } else { Err(()) }
    }
    pub fn current_reply(route: Route) -> std::result::Result<u64, ()> {
        let live = *LIVE.lock().unwrap();
        if route == live.route { Ok(live.reply) } else { Err(()) }
    }
    pub fn parked_service_wait_identity(route: Route, dispatch: Dispatch)
        -> std::result::Result<Option<(u64, u64)>, ()> {
        let live = *LIVE.lock().unwrap();
        if !QUERY_OK.load(Ordering::SeqCst) { return Err(()); }
        Ok((PARKED.load(Ordering::SeqCst) && route == live.route && dispatch == live.dispatch)
            .then_some((live.reply, live.token)))
    }
}}}}
unsafe fn park_after_rotated_reply(
    entry_reply: u64, result_reply: u64, wait: Wait,
) -> HostedPumpRestore {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let mut channel = entered(22, 22, result_reply, entry_reply, wait).channel;
    let channel = &mut channel;
    let route = Some(Route(22));
    let result = Result { reply_cap: result_reply, service_wait_yield: Some(wait) };
    let caller = None;
    let parent = None;
    let step = ();
    let ordinals = (None, None);
"#);
    fixture.push_str(&method(SCHEDULER,
        "    if let Some(wait) = result.service_wait_yield.filter(|wait|"));
    fixture.push_str(r#"
    HostedPumpRestore::NoWait
}
#[test]
fn the_live_parked_wait_canonicalizes_only_its_authenticated_later_reply() {
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81947, token: 35 };
    let expected = Some(ChildWorkPhysicalIdentity { route: wait.route, dispatch: wait.dispatch,
        reply_cap: wait.reply, tcb: 7, pml4: 8, shared_va: 9 });
    let exact = LiveWait { route: wait.route, dispatch: wait.dispatch,
        reply: wait.reply, token: wait.token };
    set_live(wait);
    let retained = unsafe { park_after_rotated_reply(81926, 81947, wait) };
    assert_eq!(retained.child_work_identity(), expected,
        "the exact live parked Call must update the retained channel Reply before selection");

    for stale in [LiveWait { route: Route(23), ..exact },
        LiveWait { dispatch: Dispatch(640), ..exact },
        LiveWait { reply: 81946, ..exact },
        LiveWait { token: 34, ..exact }] {
        *LIVE.lock().unwrap() = stale;
        let retained = unsafe { park_after_rotated_reply(81926, 81947, wait) };
        assert_eq!(retained.child_work_identity(), None,
            "an unmatched physical wait cannot canonicalize a later Reply");
        *LIVE.lock().unwrap() = exact;
    }
}

fn set_live(wait: Wait) {
    use std::sync::atomic::Ordering;
    *LIVE.lock().unwrap() = LiveWait {
        route: wait.route, dispatch: wait.dispatch, reply: wait.reply, token: wait.token,
    };
    *PHYSICAL_ROUTE.lock().unwrap() = Some(wait.route);
    PARKED.store(true, Ordering::SeqCst);
    QUERY_OK.store(true, Ordering::SeqCst);
}
fn retained(wait: Wait, nested: bool, retryable: bool) -> HostedPumpRestore {
    let entry = entered(wait.route.0, wait.route.0, wait.reply, wait.reply, wait);
    if nested {
        HostedPumpRestore::NestedAcknowledgedWait(PendingNestedWait {
            entered: entry, wait, retryable,
        })
    } else {
        HostedPumpRestore::ParkedDispatchWait(PendingDispatchWait { entered: entry, wait })
    }
}
#[test]
fn scoped_wake_selects_the_actual_retained_token() {
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81955, token: 35 };
    set_live(wait);
    for nested in [false, true] {
        let pump = retained(wait, nested, true);
        let observation = unsafe { observe_held_wait(&pump) };
        assert_eq!(observation, Some(ScopedWakeObservation::Exact(wait)),
            "the held owner must carry the canonical token to the exact wake selector");
    }
}
#[test]
fn copied_identity_cannot_authorize_a_foreign_or_nonparked_live_wait() {
    use std::sync::atomic::Ordering;
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81955, token: 35 };
    for nested in [false, true] {
        let pump = retained(wait, nested, true);
        for stale in [
            Wait { route: Route(23), ..wait },
            Wait { dispatch: Dispatch(640), ..wait },
            Wait { reply: 81954, ..wait },
            Wait { token: 34, ..wait },
        ] {
            set_live(stale);
            // The live endpoint still authenticates the captured channel; only the
            // lane's canonical wait row has changed.
            *PHYSICAL_ROUTE.lock().unwrap() = Some(wait.route);
            assert_eq!(unsafe { observe_held_wait(&pump) }, None);
        }
        set_live(wait);
        *PHYSICAL_ROUTE.lock().unwrap() = Some(Route(99));
        assert_eq!(unsafe { observe_held_wait(&pump) }, None);
        *PHYSICAL_ROUTE.lock().unwrap() = None;
        assert_eq!(unsafe { observe_held_wait(&pump) }, None);
        set_live(wait);
        PARKED.store(false, Ordering::SeqCst);
        assert_eq!(unsafe { observe_held_wait(&pump) }, None,
            "an ACKed or otherwise entered wait is not an authority to send again");
        set_live(wait);
        QUERY_OK.store(false, Ordering::SeqCst);
        assert_eq!(unsafe { observe_held_wait(&pump) }, None,
            "an uncertain physical observation cannot authorize a wake");
    }
    set_live(wait);
}
#[test]
fn uncertain_or_missing_saved_wait_still_has_no_scoped_wake() {
    let wait = Wait { route: Route(22), dispatch: Dispatch(641), reply: 81955, token: 35 };
    set_live(wait);
    assert_eq!(unsafe { observe_held_wait(&retained(wait, true, false)) }, None);
    assert_eq!(unsafe { observe_held_wait(&HostedPumpRestore::NoWait) }, None);
    let stale = Wait { token: 34, ..wait };
    let entry = entered(22, 22, wait.reply, wait.reply, stale);
    let pump = HostedPumpRestore::ParkedDispatchWait(PendingDispatchWait { entered: entry, wait });
    assert_eq!(unsafe { observe_held_wait(&pump) }, None);
    let entry = entered(22, 22, wait.reply, wait.reply, stale);
    let pump = HostedPumpRestore::NestedAcknowledgedWait(PendingNestedWait {
        entered: entry, wait, retryable: true,
    });
    assert_eq!(unsafe { observe_held_wait(&pump) }, None);
}
"#);
    let directory = std::env::temp_dir().join(format!("nt-queued-wait-identity-{}",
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
    assert!(compiled.status.success(), "identity fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "identity fixture RED:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(String::from_utf8_lossy(&run.stdout).contains("6 passed"));
}
