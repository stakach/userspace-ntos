//! Execute the native scheduler's final parent-restore boundary for a stopped pump.
//!
//! #771 RED: physical Stop ACK does not settle the semantic dispatch or authorize
//! restoring the parked parent. This fixture extracts the actual final scheduler
//! arm, rather than reimplementing its decision. The independent handler fixture
//! covers the earlier physical Stop path.

use std::process::Command;

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

#[test]
fn stopped_wall_keeps_the_parent_before_any_restore_or_reply() {
    let start = SCHEDULER
        .find("    if result.completed {\n        if let Some(timeline) = timeline.as_mut()")
        .expect("native final completion/restore arm");
    let end = SCHEDULER[start..]
        .find("\n}\n\n/// Drive a pump retained mid scheduler-yield")
        .map(|offset| start + offset)
        .expect("native entered-pump boundary");
    let native = &SCHEDULER[start..end];
    let fixture = format!("{SUPPORT}\n{WRAPPER_START}\n{native}\n}}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-component-wall-parent-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native scheduler wall fixture must compile before behavioral RED:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "stopped wall must retain its parent and semantic owner:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering};

static RESTORES: AtomicUsize = AtomicUsize::new(0);
static REPLIES: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
struct PumpResult { completed: bool, wall_label: u64, reply_cap: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Parent(u64);
#[derive(Clone, Copy)]
struct PumpChannel { reply_cap: u64 }
#[derive(Clone, Copy)]
struct Key(u64);
#[derive(Clone, Copy)]
struct Ticket(u64);
enum HostedPumpRestore {
    Restored(PumpResult),
    Unattributed(PumpResult),
    Retained { result: PumpResult, key: Key, ticket: Ticket, retryable: bool },
    WallRetained { result: PumpResult, parent: Option<Parent>, channel: PumpChannel,
        route: Option<Route>, caller: Option<Caller> },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caller(u64);
enum StartupKind { Source, Class }
fn trace_worker_startup_pump(_: StartupKind, _: Option<u64>, _: u64, _: Option<&PumpResult>) {}
fn authenticate_component_completion(_: &PumpChannel, _: &PumpResult) -> Result<(), ()> { Ok(()) }
mod refusal {
    use super::*;
    pub enum Invariant { CompletionAuthentication }
    pub fn retain_uncertain(_: Invariant, _: &mut PumpChannel, _: &mut PumpResult, _: bool) {}
}
mod scsi_srb_pump_owner {
    pub enum ScsiSrbPumpStage { Completion, Restore }
}
struct Timeline;
impl Timeline {
    fn transition(&mut self, _: scsi_srb_pump_owner::ScsiSrbPumpStage, _: u64) {}
    fn finish(self, _: u64) {}
}
fn disk_census_ticks() -> u64 { 0 }
mod driver_launch {
    use super::*;
    pub fn trace_port_connect_handoff_probe(_: u64, _: &PumpChannel, reply: u64) {
        if reply != 0 { REPLIES.fetch_add(1, Ordering::SeqCst); }
    }
}
mod runtime {
    pub mod nested {
        use super::super::*;
        pub fn result_key(parent: &Parent) -> Option<Key> { Some(Key(parent.0)) }
        pub fn restore(parent: &mut Option<Parent>) -> Result<(), ()> {
            RESTORES.fetch_add(1, Ordering::SeqCst);
            *parent = None;
            Ok(())
        }
        pub fn claim_refused(_: &mut Option<Parent>) -> Option<Ticket> { None }
        pub fn pending_ticket(_: Ticket) -> bool { false }
    }
}
"#;

const WRAPPER_START: &str = r#"
fn drive_final_native_arm(result: PumpResult, mut parent: Option<Parent>) -> HostedPumpRestore {
    let mut channel = PumpChannel { reply_cap: result.reply_cap };
    let channel = &mut channel;
    let mut result = result;
    let mut timeline: Option<Timeline> = None;
    let startup_ordinal: Option<u64> = None;
    let class_startup_ordinal: Option<u64> = None;
    let route = Some(Route(19));
    let caller = Some(Caller(23));
"#;

const CASES: &str = r#"
#[test]
fn stopped_wall_cannot_restore_parked_parent_or_report_finished() {
    for parent in [Some(Parent(41)), None] {
        RESTORES.store(0, Ordering::SeqCst);
        REPLIES.store(0, Ordering::SeqCst);
        let result = PumpResult { completed: false, wall_label: 4095, reply_cap: 73 };
        let returned = drive_final_native_arm(result, parent);
        assert_eq!(RESTORES.load(Ordering::SeqCst), 0,
            "physical Stop ACK did not settle the parked semantic parent");
        assert_eq!(REPLIES.load(Ordering::SeqCst), 0,
            "a wall may not report a Reply handoff");
        match returned {
            HostedPumpRestore::WallRetained { result, parent: retained, channel, route, caller } => {
                assert_eq!(result.wall_label, 4095);
                assert_eq!(retained, parent, "same exact parent must remain owned");
                assert_eq!(channel.reply_cap, 73, "same Reply must remain owned");
                assert_eq!(route, Some(Route(19)), "same exact route must remain owned");
                assert_eq!(caller, Some(Caller(23)), "same semantic caller must remain owned");
            }
            _ => panic!("walled pump returned as a finished or retryable dispatch"),
        }
    }
}
"#;
