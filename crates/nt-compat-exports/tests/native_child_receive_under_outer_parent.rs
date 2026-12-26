//! A nested child parks its outer parent, and then its own lane for a child step. Restoring its
//! own lane makes it the running one, so the outer parent cannot be restored: only the child's
//! receive can move, and it must run while that parent stays parked (#592, KVM 51730364218).

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let length = source[from..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[from..from + length]
}

fn item(signature: &str) -> String {
    format!("{}\n}}\n", between(SCHEDULER, signature, "\n}\n"))
}

#[test]
fn a_running_child_receives_under_its_parked_outer_parent() {
    let resume = between(SCHEDULER, "unsafe fn resume_pending_child_work(", "\n}\n");
    let before = between(resume, "    if !pending.outer_restored",
        "    if runtime::current_reply(route)");
    let before = before.trim_end().trim_end_matches(|c: char| c != '}');
    let after = between(resume, "    trace_connect_child_result(0, &result);",
        "    if result.scheduler_yielded {");
    let own_lane = between(SCHEDULER, "    fn own_lane_runs(&self)", "\n    }\n");
    let fixture = format!(
        "{SUPPORT}\nimpl PendingChildWorkRestore {{\n{own_lane}\n    }}\n}}\n{}{}\n\
         unsafe fn before_receive(mut pending: PendingChildWorkRestore) \
         -> Result<PendingChildWorkRestore, HostedPumpRestore> {{\n{}\n    Ok(pending)\n}}\n\
         unsafe fn after_receive(mut pending: PendingChildWorkRestore, result: PumpResult) \
         -> HostedPumpRestore {{\n    let scope = ComponentSchedulerScope;\n    \
         let route = pending.dispatch.route;\n{after}\n    \
         HostedPumpRestore::Classified(pending, channel)\n}}\n{CASES}",
        item("unsafe fn restore_outer_parent("),
        item("unsafe fn finish_under_outer_parent("),
        before.replace("return HostedPumpRestore::ChildWorkPending(pending)",
            "return Err(HostedPumpRestore::ChildWorkPending(pending))"),
    );
    let directory = FixtureDirectory(
        std::env::temp_dir().join(format!("nt-child-under-outer-{}", std::process::id())));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::cell::Cell;
use spawn_hosts::shared_ingress::owner::runtime;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct Lane(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct Route(Lane);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct Dispatch { route: Route, epoch: u64 }
impl Dispatch { fn lane(self) -> Lane { self.route.0 } }
#[derive(Clone, Copy, Debug)] pub struct EntryFileWait(u64);
impl EntryFileWait { fn parent_is(self, ticket: u64) -> bool { self.0 == ticket } }
#[derive(Clone, Copy, Debug)] pub struct Caps {
    parked_dispatch_yield: bool, nested_acknowledged_wait_yield: bool,
    entry_file_wait: Option<EntryFileWait>,
}
#[derive(Clone, Copy, Debug)] pub struct Channel { caps: Caps }
#[derive(Debug, Eq, PartialEq)] pub struct Parent { ticket: u64, lane: Lane }
impl Parent { fn ticket(&self) -> u64 { self.ticket } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)] pub struct PumpResult {
    completed: bool, scheduler_yielded: bool, nested_acknowledged_wait_yield: bool,
    service_deferred: bool,
}
impl PumpResult { fn service_wait_deferred(&self) -> bool { self.service_deferred } }
thread_local! {
    static RUNNING: Cell<Option<Lane>> = const { Cell::new(None) };
    static EPOCH: Cell<u64> = const { Cell::new(1743) };
}
pub mod spawn_hosts {
    pub type PumpResult = super::PumpResult;
    pub mod shared_ingress { pub mod owner { pub mod runtime {
        use crate::*;
        pub unsafe fn running_lane() -> Option<Lane> { RUNNING.get() }
        pub unsafe fn dispatch(route: Route) -> Result<Dispatch, ()> {
            Ok(Dispatch { route, epoch: EPOCH.get() })
        }
        pub mod nested {
            use crate::*;
            /// As the lane owner does: a parked lane runs again only when no lane runs.
            pub unsafe fn restore_or_retain(parent: &mut Option<Parent>) -> Result<(), ()> {
                if RUNNING.get().is_some() { return Err(()); }
                RUNNING.set(Some(parent.take().ok_or(())?.lane));
                Ok(())
            }
            pub unsafe fn pending_ticket(_: u64) -> bool { true }
        }
    } } }
}
mod nt_component_suspension {
    pub mod peer_registry { pub type PeerRoute = crate::Route; }
    pub fn may_yield_at_root(kept: bool, parent: bool, continuing: bool) -> bool {
        kept && !parent && !continuing
    }
}
mod service_continuation { pub fn continuing_service() -> bool { false } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum PendingReceiveMode { ChildWork, SchedulerServiced }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum SchedulerYieldStep { Service, Receive }
#[derive(Debug)] enum ReceiveResume { SchedulerService }
#[derive(Debug)] struct PendingChildWorkRestore {
    mode: PendingReceiveMode, result: PumpResult, channel: Channel, dispatch: Dispatch,
    caller: Option<u64>, parent: Option<Parent>, outer_restored: bool, retryable: bool,
}
#[derive(Debug)] struct EnteredPump {
    channel: Channel, route: Option<Route>, caller: Option<u64>, parent: Option<Parent>,
    result: PumpResult, step: SchedulerYieldStep, resume: ReceiveResume,
    ordinals: (Option<u64>, Option<u64>),
}
struct ComponentSchedulerScope;
#[derive(Debug)] enum HostedPumpRestore {
    ChildWorkPending(PendingChildWorkRestore), Driven(EnteredPump),
    Classified(PendingChildWorkRestore, Channel), Uncertain(PendingChildWorkRestore),
}
unsafe fn drive_entered_pump(_: &ComponentSchedulerScope, entered: EnteredPump,
    _: Option<()>, _: Option<()>, _: Option<()>) -> HostedPumpRestore
{ HostedPumpRestore::Driven(entered) }
unsafe fn retain_uncertain_receive(pending: PendingChildWorkRestore, _: PumpResult, _: Channel,
    _: u64) -> HostedPumpRestore { HostedPumpRestore::Uncertain(pending) }
fn trace_connect_child_restore(_: u64, _: &PendingChildWorkRestore) {}
fn trace_child_pending_reason(_: u64, _: &PendingChildWorkRestore) {}
fn trace_connect_child_result(_: u64, _: &PumpResult) {}
"#;

const CASES: &str = r#"
const CHILD: Lane = Lane(39);
const OUTER: Lane = Lane(16);
fn child() -> PendingChildWorkRestore {
    PendingChildWorkRestore {
        mode: PendingReceiveMode::ChildWork, result: PumpResult::default(),
        channel: Channel { caps: Caps { parked_dispatch_yield: false,
            nested_acknowledged_wait_yield: true, entry_file_wait: Some(EntryFileWait(1912)) } },
        dispatch: Dispatch { route: Route(CHILD), epoch: 1743 }, caller: Some(7),
        parent: Some(Parent { ticket: 1912, lane: OUTER }), outer_restored: false, retryable: true,
    }
}
fn received(pending: PendingChildWorkRestore, result: PumpResult) -> HostedPumpRestore {
    unsafe { after_receive(pending, result) }
}
#[test]
fn the_running_child_reaches_its_receive_with_the_parent_still_parked() {
    RUNNING.set(Some(CHILD));
    let pending = unsafe { before_receive(child()) }.expect("the child's receive runs");
    assert_eq!(pending.parent, Some(Parent { ticket: 1912, lane: OUTER }));
    assert!(!pending.outer_restored && !pending.channel.caps.parked_dispatch_yield);
    assert_eq!(RUNNING.get(), Some(CHILD));
}
#[test]
fn a_child_that_does_not_run_gives_the_parent_its_lane_first() {
    let pending = unsafe { before_receive(child()) }.expect("the parent is restored");
    assert!(pending.outer_restored && pending.parent.is_none());
    assert!(pending.channel.caps.parked_dispatch_yield);
    assert!(pending.channel.caps.entry_file_wait.is_none());
    assert_eq!(RUNNING.get(), Some(OUTER));
}
#[test]
fn another_running_lane_keeps_the_child_waiting() {
    RUNNING.set(Some(Lane(26)));
    let Err(HostedPumpRestore::ChildWorkPending(pending)) = (unsafe { before_receive(child()) })
        else { panic!("nothing can be restored yet") };
    assert!(pending.parent.is_some() && !pending.outer_restored && pending.retryable);
}
#[test]
fn a_wait_that_parks_the_child_lets_the_parent_run() {
    for wait in [
        PumpResult { nested_acknowledged_wait_yield: true, ..PumpResult::default() },
        PumpResult { service_deferred: true, ..PumpResult::default() },
    ] {
        RUNNING.set(None);
        let HostedPumpRestore::Classified(pending, channel) = received(child(), wait)
            else { panic!("the wait keeps its own classification") };
        assert!(pending.outer_restored && pending.parent.is_none());
        assert!(channel.caps.parked_dispatch_yield && channel.caps.entry_file_wait.is_none());
        assert_eq!(RUNNING.get(), Some(OUTER));
    }
}
#[test]
fn every_other_ending_carries_the_parent() {
    RUNNING.set(Some(CHILD));
    let refused = PumpResult { nested_acknowledged_wait_yield: true, ..PumpResult::default() };
    let done = PumpResult { completed: true, ..PumpResult::default() };
    for result in [done, PumpResult::default(), refused] {
        let HostedPumpRestore::Driven(entered) = received(child(), result)
            else { panic!("an entered pump ends with its parent") };
        assert_eq!(entered.parent, Some(Parent { ticket: 1912, lane: OUTER }));
        assert_eq!((entered.result, entered.step), (result, SchedulerYieldStep::Service));
        assert_eq!((entered.route, entered.caller), (Some(Route(CHILD)), Some(7)));
    }
}
#[test]
fn a_service_that_already_ran_is_not_run_again() {
    RUNNING.set(Some(CHILD));
    let mut pending = child();
    pending.mode = PendingReceiveMode::SchedulerServiced;
    let yielded = PumpResult { scheduler_yielded: true, ..PumpResult::default() };
    let HostedPumpRestore::Driven(entered) = received(pending, yielded) else { panic!() };
    assert_eq!(entered.step, SchedulerYieldStep::Receive);
}
#[test]
fn a_replaced_dispatch_is_uncertain_and_keeps_the_parent() {
    RUNNING.set(Some(CHILD));
    EPOCH.set(1744);
    let HostedPumpRestore::Uncertain(pending) = received(child(), PumpResult::default())
        else { panic!("a changed dispatch may not finish") };
    assert!(pending.parent.is_some());
}
"#;
