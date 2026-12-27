//! Execute the native branch that keeps a pump whose nested parent restore is still owed.
//! KVM 52071634678: storahci's receive had adopted a later Call, the kept channel still named
//! the entry Reply, and the resume check fenced the healthy pump (#1258).

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

const PREAMBLE: &str = r#"
#![allow(dead_code, unused_variables)]
use std::sync::atomic::{AtomicU64, Ordering};
static CURRENT_REPLY: AtomicU64 = AtomicU64::new(0);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct Dispatch(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct Ticket(u64);
#[derive(Clone, Copy)] pub struct PumpChannel { reply_cap: u64 }
#[derive(Clone, Copy)] pub struct PumpResult {
    reply_cap: u64, nested_restore_yield: Option<Ticket>, nested_restore_quarantined: Option<Ticket>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerYieldStep { Service, Receive, Restore(Ticket), Quarantined(Ticket) }
fn owed_nested_restore(result: &PumpResult) -> Option<SchedulerYieldStep> {
    result.nested_restore_yield.map(SchedulerYieldStep::Restore)
        .or(result.nested_restore_quarantined.map(SchedulerYieldStep::Quarantined))
}
pub enum ReceiveResume { NestedRestore }
#[derive(Debug, Eq, PartialEq)] pub enum SchedulerYieldOrigin { NestedRestore }
pub struct EnteredPump {
    channel: PumpChannel, route: Option<Route>, caller: Option<u64>, parent: Option<u64>,
    result: PumpResult, step: SchedulerYieldStep, resume: ReceiveResume,
    ordinals: (Option<u64>, Option<u64>),
}
pub struct PendingSchedulerYield {
    entered: EnteredPump, dispatch: Option<Dispatch>, origin: SchedulerYieldOrigin,
    waiting_for_projection: bool, waiting_for_page: bool, service_epoch: Option<u64>,
}
pub enum HostedPumpRestore { SchedulerYieldRetained(PendingSchedulerYield), Finished }
mod runtime {
    use super::*;
    pub const LANE: Route = Route(0x1000_0000_0000_001e);
    pub fn dispatch(route: Route) -> Result<Dispatch, ()> {
        (route == LANE).then_some(Dispatch(87_370)).ok_or(())
    }
    pub fn current_reply(route: Route) -> Result<u64, ()> {
        (route == LANE).then(|| CURRENT_REPLY.load(Ordering::SeqCst)).ok_or(())
    }
}
const ENTRY_REPLY: u64 = 83_957;
const ADOPTED_REPLY: u64 = 83_919;
const PARENT: Ticket = Ticket(12_593);

unsafe fn keep(route: Option<Route>, result: PumpResult) -> PendingSchedulerYield {
    let mut entry = PumpChannel { reply_cap: ENTRY_REPLY };
    let channel = &mut entry;
    let (caller, parent, ordinals) = (None, None, (None, None));
    let kept = (|| {
        /* NATIVE_BRANCH */
        HostedPumpRestore::Finished
    })();
    match kept {
        HostedPumpRestore::SchedulerYieldRetained(pending) => pending,
        HostedPumpRestore::Finished => panic!("an owed parent restore keeps its pump"),
    }
}

fn owed(reply_cap: u64) -> PumpResult {
    PumpResult { reply_cap, nested_restore_yield: Some(PARENT), nested_restore_quarantined: None }
}

fn main() {
    unsafe {
        CURRENT_REPLY.store(ADOPTED_REPLY, Ordering::SeqCst);
        let kept = keep(Some(runtime::LANE), owed(ADOPTED_REPLY));
        assert_eq!(kept.entered.step, SchedulerYieldStep::Restore(PARENT));
        assert_eq!(kept.dispatch, Some(Dispatch(87_370)));
        assert_eq!(kept.entered.channel.reply_cap, ADOPTED_REPLY,
            "the kept channel names the lane's current Reply");

        // A Reply that is not the lane's current one gives the channel no new authority.
        CURRENT_REPLY.store(ADOPTED_REPLY + 1, Ordering::SeqCst);
        let kept = keep(Some(runtime::LANE), owed(ADOPTED_REPLY));
        assert_eq!(kept.entered.channel.reply_cap, ENTRY_REPLY);
        let kept = keep(None, owed(ADOPTED_REPLY));
        assert_eq!(kept.entered.channel.reply_cap, ENTRY_REPLY);
        let kept = keep(Some(Route(7)), owed(ADOPTED_REPLY));
        assert_eq!(kept.entered.channel.reply_cap, ENTRY_REPLY);
    }
}
"#;

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_kept_pump_takes_the_reply_its_receive_adopted() {
    let drive = SCHEDULER
        .find("unsafe fn drive_entered_pump(")
        .expect("native entered pump");
    let start = SCHEDULER[drive..]
        .find("    if let Some(step) = owed_nested_restore(&result) {")
        .expect("native owed-restore branch")
        + drive;
    let end = SCHEDULER[start..]
        .find("\n    if result.completed {")
        .expect("native owed-restore branch end")
        + start;
    let program = PREAMBLE.replace("/* NATIVE_BRANCH */", &SCHEDULER[start..end]);

    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "kept-pump-adopted-reply-{}",
        std::process::id()
    )));
    std::fs::create_dir_all(&directory.0).unwrap();
    let source = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture");
    std::fs::write(&source, program).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-A", "warnings", "-o"])
        .arg(&binary)
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
}
