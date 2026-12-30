//! #589: the exact retained SCSI row must stop advertising nested work after its
//! own File IRP was certainly refused and discarded before provider entry.
//!
//! Compile the production readiness function with small retained-row doubles.
//! The independent `nt-component-suspension` tests cover receipt identity and
//! ambiguity; this fixture checks that the native SCSI selector consults that
//! row-local wait without hiding unrelated work or a later lane-idle change.

use std::process::Command;

const SCSI: &str = include_str!("../../../components/ntos-executive/src/hosted_scsi_srb_work.rs");

fn readiness_function() -> &'static str {
    let start = SCSI
        .find("unsafe fn ready_for_nested_step(&self) -> bool {")
        .expect("native SCSI readiness function");
    let end = SCSI[start..]
        .find("unsafe fn ready_for_irq_step(&self) -> bool {")
        .expect("next native SCSI method")
        + start;
    SCSI[start..end].trim_end()
}

fn wait_helpers() -> &'static str {
    let start = SCSI
        .find("unsafe fn ready_after_no_entry_wait(&self) -> bool {")
        .expect("native SCSI no-entry wait helper");
    let end = SCSI[start..]
        .find("fn trace_terminal(&self) {")
        .expect("next native SCSI method")
        + start;
    SCSI[start..end].trim_end()
}

fn selector_readiness() -> &'static str {
    let start = SCSI
        .find("let ready = (&*core::ptr::addr_of!(WORK))[index].as_ref().is_some_and(|work| {")
        .expect("native SCSI scope selector");
    let end = SCSI[start..]
        .find("if !ready {")
        .expect("native SCSI selector branch")
        + start;
    SCSI[start..end].trim_end()
}

#[test]
fn exact_no_entry_wait_controls_only_its_scsi_row() {
    let source = format!(
        "{SUPPORT}\nimpl Work {{\n{}\n}}\nunsafe fn selected_ready(scope: ReadyScope) -> bool {{\n\
         let index = 0;\n{}\nready\n}}\n{CASES}",
        format!("{}\n{}", wait_helpers(), readiness_function()),
        selector_readiness(),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-scsi-no-entry-wait-{}-{}",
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
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native SCSI readiness fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "native exact SCSI no-entry wait regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static IDLE_EPOCH: AtomicU64 = AtomicU64::new(5);
static CANCELLED: AtomicBool = AtomicBool::new(false);
type Route = u64;
type PeerRoute = u64;
type Dispatch = u64;
type DriverInstance = u64;
#[derive(Clone, Copy)]
struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy)]
struct Ack { reply_entered: bool }
#[derive(Clone, Copy)]
struct NoEntryWait { refused_at: Option<u64> }
impl NoEntryWait {
    fn ready_for_nested_step(&self, epoch: u64) -> bool {
        self.refused_at != Some(epoch)
    }
}
struct Source { valid: bool }
impl Source {
    fn validate_retained(&self) -> Result<(), ()> {
        self.valid.then_some(()).ok_or(())
    }
}
struct Work {
    ack: Option<Ack>,
    reply_entered: bool,
    inline_held: bool,
    source_completed: bool,
    terminal_status: Option<i32>,
    entered_provider: bool,
    cancel_requested: bool,
    route: Route,
    dispatch: Dispatch,
    reply: u64,
    token: u64,
    canonical_irp: Option<IrpId>,
    no_entry_wait: Option<(PeerRoute, NoEntryWait)>,
    room_wait: Option<u64>,
    provider_acknowledged: bool,
    provider_instance: DriverInstance,
    kept_pump: Option<bool>,
    source: Source,
}
impl Work {
    fn unentered(refused_at: Option<u64>) -> Self {
        Self {
            ack: None, reply_entered: false, inline_held: false,
            source_completed: false, terminal_status: None,
            entered_provider: false, cancel_requested: false,
            route: 9, dispatch: 10, reply: 11, token: 12,
            canonical_irp: None,
            no_entry_wait: refused_at.map(|epoch| (9, NoEntryWait { refused_at: Some(epoch) })),
            provider_instance: 1, kept_pump: None,
            room_wait: None, provider_acknowledged: false,
            source: Source { valid: true },
        }
    }
    unsafe fn ready_for_irq_step(&self) -> bool { self.ready_for_nested_step() }
}
#[derive(Clone, Copy)]
enum ReadyScope { Any, Nested, IrqOwned }
static mut WORK: Vec<Option<Work>> = Vec::new();
mod runtime {
    use super::*;
    pub fn retained_service_cancelled(_: Route, _: Dispatch, _: u64, _: u64) -> bool {
        CANCELLED.load(Ordering::Relaxed)
    }
}
mod hosted_file_owners {
    /// A kept pump stands for itself here: whether it can be collected.
    pub fn kept_pump_ready(kept: bool) -> bool { kept }
    use super::*;
    pub fn current_admission_epoch_for_provider(
        provider: DriverInstance, route: PeerRoute,
    ) -> Option<u64> {
        (provider == 1 && route == 9).then(|| IDLE_EPOCH.load(Ordering::Relaxed))
    }
}
static ROOM_EPOCH: AtomicU64 = AtomicU64::new(0);
mod hosted_scsi_dma_reservation {
    pub fn room_epoch() -> u64 { super::ROOM_EPOCH.load(super::Ordering::Relaxed) }
}
fn completed_device_control_irp_exact(_: u64) -> Option<()> { None }
"#;

const CASES: &str = r#"
#[test]
fn a_suspended_call_has_nothing_to_do_until_it_can_be_collected() {
    let mut work = Work::unentered(None);
    assert!(unsafe { work.ready_for_nested_step() });
    work.kept_pump = Some(false);
    assert!(!unsafe { work.ready_for_nested_step() });
    work.kept_pump = Some(true);
    assert!(unsafe { work.ready_for_nested_step() });
}

#[test]
fn a_certain_no_entry_refusal_makes_only_its_row_unready() {
    IDLE_EPOCH.store(5, Ordering::Relaxed);
    assert!(!unsafe { Work::unentered(Some(5)).ready_for_nested_step() });
    assert!(unsafe { Work::unentered(None).ready_for_nested_step() },
        "another row and plain Busy remain eligible");
}

#[test]
fn lane_idle_change_rearms_the_exact_row_without_replaying_an_entered_effect() {
    IDLE_EPOCH.store(6, Ordering::Relaxed);
    assert!(unsafe { Work::unentered(Some(5)).ready_for_nested_step() });
    let mut entered = Work::unentered(Some(5));
    entered.entered_provider = true;
    assert!(!unsafe { entered.ready_for_nested_step() },
        "an entered provider waits for its own completion");
}

#[test]
fn cancellation_and_terminal_state_still_wake_a_waiting_row() {
    IDLE_EPOCH.store(5, Ordering::Relaxed);
    CANCELLED.store(true, Ordering::Relaxed);
    assert!(unsafe { Work::unentered(Some(5)).ready_for_nested_step() });
    CANCELLED.store(false, Ordering::Relaxed);
    let mut terminal = Work::unentered(Some(5));
    terminal.terminal_status = Some(0);
    assert!(unsafe { terminal.ready_for_nested_step() });
    assert!(unsafe { terminal.ready_for_any_step() });
}

#[test]
fn a_request_without_dma_room_waits_for_a_release_and_not_for_a_lane() {
    let mut work = Work::unentered(None);
    ROOM_EPOCH.store(7, Ordering::Relaxed);
    work.room_wait = Some(7);
    for lane_epoch in [5, 6] {
        IDLE_EPOCH.store(lane_epoch, Ordering::Relaxed);
        assert!(!unsafe { work.ready_for_nested_step() || work.ready_for_any_step() });
    }
    CANCELLED.store(true, Ordering::Relaxed);
    assert!(unsafe { work.ready_for_nested_step() });
    CANCELLED.store(false, Ordering::Relaxed);
    ROOM_EPOCH.store(8, Ordering::Relaxed);
    assert!(unsafe { work.ready_for_nested_step() && work.ready_for_any_step() });
}

#[test]
fn a_held_result_lets_the_provider_go_before_the_source_is_done() {
    let mut work = Work::unentered(None);
    work.entered_provider = true;
    work.reply_entered = true;
    assert!(!unsafe { work.ready_for_nested_step() }, "the source has not taken its reply");
    work.inline_held = true;
    assert!(unsafe { work.ready_for_nested_step() }, "the provider keeps its DMA slice");
    work.provider_acknowledged = true;
    assert!(!unsafe { work.ready_for_nested_step() });
    work.source_completed = true;
    assert!(unsafe { work.ready_for_nested_step() });
}

#[test]
fn stale_source_or_replaced_provider_route_cannot_hide_the_row() {
    IDLE_EPOCH.store(5, Ordering::Relaxed);
    let mut stale = Work::unentered(Some(5));
    stale.source.valid = false;
    assert!(unsafe { stale.ready_for_nested_step() });
    let mut replaced = Work::unentered(Some(5));
    replaced.provider_instance = 2;
    assert!(unsafe { replaced.ready_for_nested_step() });
}

#[test]
fn ordinary_redrive_skips_only_the_exact_waiting_scsi_row() {
    IDLE_EPOCH.store(5, Ordering::Relaxed);
    unsafe {
        WORK = vec![Some(Work::unentered(Some(5)))];
        assert!(!selected_ready(ReadyScope::Any),
            "the ordinary selector must not recreate the same no-entry refusal");
        assert!(!selected_ready(ReadyScope::Nested));
        WORK = vec![Some(Work::unentered(None))];
        assert!(selected_ready(ReadyScope::Any), "unrelated work stays eligible");
        IDLE_EPOCH.store(6, Ordering::Relaxed);
        WORK = vec![Some(Work::unentered(Some(5)))];
        assert!(selected_ready(ReadyScope::Any), "lane-idle change rearms the row");
    }
}
"#;
