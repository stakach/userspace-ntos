//! Boot 46324535499: a flat-root START child entered a class worker's
//! lower-forward service. The semantic service parked its exact Call and the
//! pump returned service_deferred, while its File ChildWork owner needed a
//! retained receive continuation rather than an incomplete transport result.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const SPAWN: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing native start: {start}"));
    let until = source[from..].find(end).unwrap_or_else(|| panic!("missing native end: {end}"));
    &source[from..from + until]
}

#[test]
fn class_child_deferred_service_gets_exact_wait_owner() {
    // Compile the actual File ChildWork arms and drive_entered_pump's wait
    // selection. The fixture supplies only physical identity and outcome types.
    let child_arms = section(
        DRIVER,
        "        (Some(FilePumpMode::ChildWork), owner) => {",
        "        (Some(FilePumpMode::Retained), owner) => {",
    );
    let wait_selection = section(
        SCHEDULER,
        "    // A semantic service can park the worker's exact Call before shared receive sees the wait.",
        "    match result.nested_child_work {",
    );
    let promote = section(SCHEDULER, "unsafe fn promote_parked_service_wait(", "\n}\n")
        .replace("unsafe fn", "fn")
        .replace("nt_component_suspension::peer_registry::PeerRoute", "Route")
        .replace("    use crate::spawn_hosts::shared_ingress::owner::runtime;\n", "");
    let promotion = section(
        SPAWN,
        "    pub(crate) fn provider_wait_suspended(&self) -> bool {",
        "    pub(crate) fn receive_yield(&self)",
    );
    let service_wait_authority = section(
        SPAWN,
        "    pub(crate) fn is_service_wait_yield(&self) -> bool {",
        "\n}\n\n/// One operation on a dedicated hosted-interrupt lane.",
    );
    let fixture = format!(
        "{SUPPORT}\nimpl PumpResult {{\n{promotion}\n{service_wait_authority}\n}}\n{promote}\n}}\n\
         fn file_child(mode: Option<FilePumpMode>, owner: Option<Owner>, caller: Caller, ch: Channel) -> HostedPumpRestore {{\n\
             let entry_file_wait = None;\n\
             match (mode, owner.as_ref()) {{\n{child_arms}\n\
                 _ => panic!(\"unexpected File mode\")\n}}\n}}\n\
         fn drive(channel: &mut Channel, mut result: PumpResult, parent: Option<Parent>, route: Option<Route>) -> HostedPumpRestore {{\n\
             let caller = None::<()>; let step = (); let ordinals = (None::<u64>, None::<u64>);\n\
             {wait_selection}\n\
             HostedPumpRestore::Restored(result)\n}}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-nested-class-service-wait-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(
        compiled.status.success(),
        "native class wait-owner fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "class deferred-service ownership regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caller(u64);
struct Owner;
#[derive(Clone, Copy)]
enum FilePumpMode { ChildWork, Retained }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Lane(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity { lane: Lane }
impl Route {
    fn identity(self) -> Identity { Identity { lane: Lane(4) } }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch { route: Route, generation: u64 }
impl Dispatch {
    fn lane(self) -> Lane { self.route.identity().lane }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Parent(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ServiceWait { route: Route, dispatch: Dispatch, reply: u64, token: u64 }
#[derive(Clone, Copy, Debug)]
struct Caps { parked_dispatch_yield: bool, entry_file_wait: Option<()> }
#[derive(Clone, Copy, Debug)]
struct Channel {
    caps: Caps,
    reply_cap: u64,
    ingress_route: Option<Route>,
    child_work_capable: bool,
}
mod spawn_hosts {
    pub(crate) use super::{Caps as HostCaps, Channel as PumpChannel, PumpResult};
}
#[derive(Clone, Copy, Debug)]
struct PumpResult {
    service_deferred: bool,
    provider_wait_request: Option<()>,
    service_wait_yield: Option<ServiceWait>,
    nested_acknowledged_wait_yield: bool,
    maintenance_yield: Option<()>,
    nested_restore_yield: Option<()>,
    nested_child_work: Option<()>,
    nested_restore_quarantined: Option<()>,
    scheduler_yielded: bool,
    callback_suspended: bool,
    lpc_wait_suspended: bool,
    refused_before_entry: bool,
    wall_label: u64,
    wall_exception: u64,
    reply_cap: u64,
    completed: bool,
}
impl PumpResult {
    fn receive_yield(&self) -> Option<()> { None }
    fn provider_wait_request(&self) -> Option<()> { self.provider_wait_request }
}
mod win32k_glue { pub(crate) type ServiceWaitYield = super::ServiceWait; }
#[derive(Debug)]
struct EnteredPump {
    channel: Channel,
    route: Option<Route>,
    caller: Option<()>,
    parent: Option<Parent>,
    result: PumpResult,
    step: (),
    resume: ReceiveResume,
    ordinals: (Option<u64>, Option<u64>),
}
#[derive(Debug)]
enum ReceiveResume { SchedulerService }
#[derive(Debug)]
struct PendingDispatchWait { entered: EnteredPump, wait: ServiceWait }
#[derive(Debug)]
enum HostedPumpRestore {
    ParkedDispatchWait(PendingDispatchWait),
    Restored(PumpResult),
    ObservedCaps(bool),
}
mod component_scheduler {
    use super::*;
    pub fn hosted_component_pump_observed_child_work(
        ch: &Channel, caller: Option<Caller>, _: &Owner,
    ) -> HostedPumpRestore {
        assert_eq!(caller, Some(Caller(42)), "the File owner keeps the original caller");
        HostedPumpRestore::ObservedCaps(ch.caps.parked_dispatch_yield)
    }
    pub fn hosted_component_pump_with_caller_child_work(
        ch: &Channel, caller: Caller,
    ) -> HostedPumpRestore {
        assert_eq!(caller, Caller(42), "the unobserved pump keeps the original caller");
        HostedPumpRestore::ObservedCaps(ch.caps.parked_dispatch_yield)
    }
}
mod runtime {
    use super::*;
    pub fn dispatch(route: Route) -> Result<Dispatch, ()> {
        (route == Route(78601)).then_some(Dispatch { route, generation: 41 }).ok_or(())
    }
    pub fn current_reply(route: Route) -> Result<u64, ()> {
        (route == Route(78601)).then_some(78782).ok_or(())
    }
    pub fn parked_service_wait_identity(
        route: Route, dispatch: Dispatch,
    ) -> Result<Option<(u64, u64)>, ()> {
        if route != Route(78601) || dispatch.generation != 41 { return Err(()); }
        Ok(Some((78782, 73)))
    }
}
mod refusal {
    use super::*;
    pub enum Invariant { YieldedReceiveContinuation }
    pub fn retain_uncertain(_: Invariant, _: &Channel, result: &mut PumpResult, _: bool) {
        result.completed = false;
    }
}
"#;

const CASES: &str = r#"
fn channel(reply: u64) -> Channel {
    Channel {
        caps: Caps { parked_dispatch_yield: false, entry_file_wait: None },
        reply_cap: reply,
        ingress_route: Some(Route(78601)),
        child_work_capable: true,
    }
}
fn deferred(reply: u64) -> PumpResult {
    PumpResult {
        service_deferred: true,
        provider_wait_request: None,
        service_wait_yield: None,
        nested_acknowledged_wait_yield: false,
        maintenance_yield: None,
        nested_restore_yield: None,
        nested_child_work: None,
        nested_restore_quarantined: None,
        scheduler_yielded: false,
        callback_suspended: false,
        lpc_wait_suspended: false,
        refused_before_entry: false,
        wall_label: 0,
        wall_exception: 0,
        reply_cap: reply,
        completed: false,
    }
}

#[test]
fn file_child_work_grants_the_wait_continuation_capability() {
    let HostedPumpRestore::ObservedCaps(enabled) =
        file_child(Some(FilePumpMode::ChildWork), Some(Owner), Caller(42), channel(78782))
    else { panic!("File ChildWork did not enter its owned native pump") };
    assert!(enabled, "the File row already retains this child's native invocation");

    let HostedPumpRestore::ObservedCaps(enabled) =
        file_child(Some(FilePumpMode::ChildWork), None, Caller(42), channel(78782))
    else { panic!("File ChildWork did not enter its caller-owned native pump") };
    assert!(enabled, "the unobserved child keeps the parked wait capability");
}

#[test]
fn exact_deferred_service_becomes_a_typed_dispatch_wait() {
    let mut channel = channel(78782);
    channel.caps.parked_dispatch_yield = true;
    let HostedPumpRestore::ParkedDispatchWait(pending) =
        drive(&mut channel, deferred(78782), None, Some(Route(78601)))
    else { panic!("service_deferred fell through as an incomplete transport result") };
    assert_eq!(pending.entered.parent, None);
    assert_eq!(pending.entered.route, Some(Route(78601)));
    assert_eq!(pending.entered.channel.reply_cap, 78782);
    assert_eq!(pending.wait.route, Route(78601));
    assert_eq!(pending.wait.dispatch, Dispatch { route: Route(78601), generation: 41 });
    assert_eq!(pending.wait.reply, 78782);
    assert_eq!(pending.wait.token, 73);
    assert!(!pending.entered.result.service_deferred,
        "the receive-only continuation must pass is_service_wait_yield");
    assert_eq!(pending.entered.result.service_wait_yield, Some(pending.wait));
    assert!(pending.entered.result.is_service_wait_yield());
}

#[test]
fn adopted_service_call_refreshes_the_entry_channel_reply() {
    // The pump adopts a new shared Call after entry. Its result and ingress owner carry
    // the current Reply; the caller's entry channel is only an old snapshot.
    let mut channel = channel(78781);
    channel.caps.parked_dispatch_yield = true;
    let HostedPumpRestore::ParkedDispatchWait(pending) =
        drive(&mut channel, deferred(78782), None, Some(Route(78601)))
    else { panic!("a stale entry snapshot cannot discard the exact adopted service Call") };
    assert_eq!(pending.entered.channel.reply_cap, 78782);
    assert_eq!(pending.wait.reply, 78782);
}

#[test]
fn wrong_reply_cannot_claim_a_parked_service() {
    let mut channel = channel(78783);
    channel.caps.parked_dispatch_yield = true;
    let HostedPumpRestore::Restored(result) =
        drive(&mut channel, deferred(78783), None, Some(Route(78601)))
    else { panic!("mismatched Reply cannot own this wait") };
    assert!(!result.completed, "a refused entered service is never a completed dispatch");
}

#[test]
fn nested_parent_cannot_yield_this_receive_to_root() {
    let mut channel = channel(78782);
    channel.caps.parked_dispatch_yield = true;
    let HostedPumpRestore::Restored(result) =
        drive(&mut channel, deferred(78782), Some(Parent(99)), Some(Route(78601)))
    else { panic!("nested parent cannot yield this receive to root") };
    assert!(!result.completed, "the parent remains responsible for the unfinished service");
}
"#;
