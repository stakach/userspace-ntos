//! #732: a root-maintenance step that stored its component's next result has made progress. Its
//! lane still runs, so the result must be finished in the same turn: a deferred one is left for
//! a later pass, and the root's next receive then finds a running lane.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/component_resume_maintenance.rs");

fn function(start: &str) -> &'static str {
    let from = SOURCE.find(start).unwrap_or_else(|| panic!("{start}"));
    let end = SOURCE[from..].find("\n}\n").expect("function end") + 3;
    &SOURCE[from..from + end]
}

#[test]
fn a_stored_result_is_finished_in_the_same_turn() {
    let production = [
        function("enum RootMaintenanceStep {"),
        function("impl From<RootMaintenanceResumeOutcome> for RootMaintenanceStep {"),
        function("pub(crate) unsafe fn run_root_maintenance("),
        function("unsafe fn redrive_nested_service("),
        function("enum GuiReturnKind {"),
        function("unsafe fn finish_gui_pump("),
    ]
    .concat();
    let directory = std::env::temp_dir().join(format!("nt-root-progress-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, HARNESS.replace("/* production */", &production)).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    let result = if compile.status.success() {
        Command::new(binary)
            .arg("--test-threads=1")
            .output()
            .unwrap()
    } else {
        compile
    };
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const HARNESS: &str = r#"
use std::cell::RefCell;
use root_maintenance_owner::RootMaintenanceTicket as Ticket;
#[derive(Clone, Copy, Debug, PartialEq)]
enum RootMaintenanceResumeOutcome { Terminal, Parked, DeferredRetry, RetainedFailure }
struct ExecNtHandler;
#[derive(Clone, Copy, Debug, PartialEq)] enum Work { Capture, Reply, Nested, Busy, Finish }
#[derive(Default)] struct World { work: Vec<Work>, seen: Vec<(Work, u64)>, deferred: Option<u64>, refuse: bool, refused: u64 }
thread_local! { static WORLD: RefCell<World> = RefCell::default(); }
fn world<R>(f: impl FnOnce(&mut World) -> R) -> R { WORLD.with(|w| f(&mut w.borrow_mut())) }
mod spawn_hosts { #[derive(Clone, Copy)] pub struct PumpResult(pub u64); #[derive(Clone, Copy)] pub struct PumpChannel; }
mod win32k_glue {
    #[derive(Clone, Copy)] pub struct PendingRootMaintenanceDispatch;
    pub enum RootMaintenancePagePhase { Active }
    #[derive(Clone, Copy)] pub struct RootMaintenancePumpReturn { pub reply_cap: u64 }
    pub unsafe fn classify_root_maintenance_returned_pump(_: PendingRootMaintenanceDispatch,
        pump: crate::spawn_hosts::PumpResult, _: crate::spawn_hosts::PumpChannel, _: RootMaintenancePagePhase)
        -> RootMaintenancePumpReturn { RootMaintenancePumpReturn { reply_cap: pump.0 } }
}
mod root_maintenance_owner {
    use crate::{world, win32k_glue::RootMaintenancePumpReturn as Return};
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct RootMaintenanceTicket { pub reply: u64 }
    pub unsafe fn clear_retry_defer(_: RootMaintenanceTicket) { world(|w| w.deferred = None) }
    pub unsafe fn defer_retry(ticket: RootMaintenanceTicket) { world(|w| w.deferred = Some(ticket.reply)) }
    fn store(returned: Return) -> Result<RootMaintenanceTicket, Return> {
        if world(|w| w.refuse) { Err(returned) } else { Ok(RootMaintenanceTicket { reply: returned.reply_cap }) }
    }
    pub unsafe fn finish_gui_capture(_: RootMaintenanceTicket, r: Return) -> Result<RootMaintenanceTicket, Return> { store(r) }
    pub unsafe fn finish_gui_reply(_: RootMaintenanceTicket, r: Return) -> Result<RootMaintenanceTicket, Return> { store(r) }
    pub unsafe fn retain_refused_result(_: RootMaintenanceTicket, r: Return) -> bool { world(|w| w.refused = r.reply_cap); true }
}
/* production */
unsafe fn settle_nested_service(ticket: Ticket, _: &win32k_glue::PendingRootMaintenanceDispatch)
    -> Result<Ticket, RootMaintenanceResumeOutcome> { Ok(Ticket { reply: ticket.reply + 1 }) }
unsafe fn run_root_maintenance_inner(handler: *mut ExecNtHandler, ticket: Ticket) -> RootMaintenanceStep {
    let work = world(|w| { let work = w.work.remove(0); w.seen.push((work, ticket.reply)); work });
    let (pending, pump) = (win32k_glue::PendingRootMaintenanceDispatch, spawn_hosts::PumpResult(ticket.reply + 1));
    match work {
        Work::Capture => finish_gui_pump(GuiReturnKind::Capture, ticket, &pending, &pump, &spawn_hosts::PumpChannel),
        Work::Reply => finish_gui_pump(GuiReturnKind::Reply, ticket, &pending, &pump, &spawn_hosts::PumpChannel),
        Work::Nested => redrive_nested_service(ticket, &pending),
        Work::Busy => RootMaintenanceResumeOutcome::DeferredRetry.into(),
        Work::Finish => RootMaintenanceResumeOutcome::Terminal.into(),
    }
}
fn run(work: &[Work]) -> RootMaintenanceResumeOutcome {
    world(|w| w.work = work.to_vec());
    unsafe { run_root_maintenance(std::ptr::null_mut(), Ticket { reply: 10 }) }
}

#[test]
fn a_copyout_after_a_nested_restore_reaches_its_terminal_in_one_turn() {
    let work = [Work::Nested, Work::Capture, Work::Reply, Work::Finish];
    assert_eq!(run(&work), RootMaintenanceResumeOutcome::Terminal);
    let seen = work.into_iter().zip(10..).collect::<Vec<_>>();
    assert_eq!(world(|w| w.seen.clone()), seen, "each step uses the Reply the last one stored");
    assert_eq!(world(|w| w.deferred), None);
}
#[test]
fn only_a_step_without_effect_is_deferred() {
    assert_eq!(run(&[Work::Reply, Work::Busy]), RootMaintenanceResumeOutcome::DeferredRetry);
    assert_eq!(world(|w| w.deferred), Some(11), "the row it reached, not the one it began with");
}
#[test]
fn a_refused_result_is_retained_and_ends_the_turn() {
    world(|w| w.refuse = true);
    assert_eq!(run(&[Work::Reply]), RootMaintenanceResumeOutcome::RetainedFailure);
    assert_eq!(world(|w| (w.refused, w.deferred, w.seen.len())), (11, None, 1));
}
"#;
