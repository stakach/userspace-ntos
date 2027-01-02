//! #637: committed notifications belong to the handler's ordinary service pass.
//! Execute the actual registry queue, retry selector and retained-service eligibility,
//! and the ordinary Receive preparation with its real queued-work poll. A software
//! clock, handler notification sink and physical-owner gates are fixture boundaries.

const MUTATION: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
const SERVICES: &str = include_str!("../../../components/ntos-executive/src/component_ingress_services.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TIMER: &str = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
const ARM: &str = include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");
const MAINTAIN: &str = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");

fn block<'a>(source: &'a str, marker: &str) -> Option<&'a str> {
    let start = source.find(marker)?;
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return Some(&source[start..=open + offset]); }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

fn line<'a>(source: &'a str, marker: &str) -> &'a str {
    source.lines().find(|line| line.starts_with(marker)).unwrap()
}

#[test]
fn actual_registry_report_retry_and_ordinary_receive_owners_are_independent() {
    let mut fixture = String::from(SUPPORT);
    for marker in ["pub(crate) enum CommittedChange", "fn owned_key(",
        "unsafe fn report_committed(", "unsafe fn note_committed(",
        "pub(crate) unsafe fn queue_driver_watch(", "pub(crate) unsafe fn queue_watched_key_close(",
        "pub(crate) unsafe fn queue_path_committed_change(", "unsafe fn report_queued_committed(",
        "pub(crate) fn next_deadline(", "pub(crate) fn wake_due("] {
        fixture.push_str(block(MUTATION, marker).unwrap());
        fixture.push('\n');
    }
    if let Some(pending) = block(MUTATION, "pub(crate) fn committed_reports_pending(") {
        fixture.push_str(pending);
    }
    for marker in ["static ACTIVE:", "static mut COMMITTED_CHANGES:", "static COMMITTED_CHANGES_READY:",
        "static PENDING:", "static NEXT:"] {
        fixture.push_str(line(MUTATION, marker));
        fixture.push('\n');
    }
    fixture.push_str("\nmod services {\nuse super::*;\n");
    fixture.push_str(block(SERVICES, "#[derive(Clone, Copy, PartialEq)]\nenum WaitPhase").unwrap());
    fixture.push_str(block(SERVICES, "#[derive(Clone, Copy, PartialEq)]\nenum WaitKind").unwrap());
    fixture.push_str("\nstruct Wait { kind: WaitKind, phase: WaitPhase, autonomous: bool, resume_retry_at: u64 }\nimpl Wait {\n");
    fixture.push_str(block(SERVICES, "fn resume_eligible(").unwrap());
    fixture.push_str("\n}\nstatic mut WAITS: Vec<Wait> = Vec::new();\n");
    fixture.push_str(block(SERVICES, "pub(crate) unsafe fn retained_service_resume_next_deadline(").unwrap());
    fixture.push_str(SERVICE_FIXTURE);
    fixture.push_str("\n}\nmod timer_deadline {\nuse super::*;\n");
    for marker in ["const QUEUED_WORK_RECEIVE_POLL_INTERVAL_100NS:", "static QUEUED_WORK_RECEIVE_POLL_DEADLINE:"] {
        fixture.push_str(line(TIMER, marker));
        fixture.push('\n');
    }
    for marker in ["pub(super) fn arm_queued_work_receive_poll(", "fn queued_work_receive_poll_deadline(",
        "pub(super) fn queued_work_receive_poll_wake_due("] {
        fixture.push_str(block(TIMER, marker).unwrap());
        fixture.push('\n');
    }
    if let Some(expedite) = block(TIMER, "pub(super) fn expedite_queued_work_receive_poll(") {
        fixture.push_str(expedite);
    }
    fixture.push_str(TIMER_FIXTURE);
    fixture.push_str("\n}\n");
    if let Some(request) = block(SERVICE, "unsafe fn request_committed_report_poll_at_ordinary_receive(") {
        fixture.push_str(request);
        fixture.push('\n');
    }
    fixture.push_str(block(SERVICE, "unsafe fn prepare_service_receive(").unwrap());
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("nt-registry-report-wake-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let executable = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let build = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&executable).output().unwrap();
    let run = build.status.success().then(|| std::process::Command::new(&executable).arg("--test-threads=1").output().unwrap());
    let _ = std::fs::remove_dir_all(directory);
    assert!(build.status.success(), "registry report wake fixture compile: {}", String::from_utf8_lossy(&build.stderr));
    let run = run.unwrap();
    assert!(run.status.success(), "registry report wake fixture: {}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

#[test]
fn registry_reports_wake_only_the_ordinary_handler_receive() {
    let initial = SERVICE.find("register_service_delay_drain_context(&mut nt_handler);").unwrap();
    let state = SERVICE[initial..].find("let mut lp = LoopState {").unwrap() + initial;
    let first_recv = SERVICE[state..].find("loop_receive::receive(").unwrap() + state;
    assert!(!SERVICE[initial..state].contains("recv_full_r12(fault_ep"));
    let first_turn = &SERVICE[first_recv..SERVICE[first_recv..].find("while loop_body::turn(").unwrap() + first_recv];
    assert!(first_turn.contains("ControlFlow::Continue(received)"));
    assert!(first_turn.contains("ControlFlow::Break(Turn::Rescan)"));
    assert!(first_turn.contains("ControlFlow::Break(Turn::Next)"));
    assert!(first_turn.contains("ControlFlow::Break(Turn::Exit)"));
    assert!(first_turn.contains("lp.ingress.parked_turns.begin_rescan()"));
    let prepare = block(SERVICE, "unsafe fn prepare_service_receive(").unwrap();
    assert!(prepare.contains("request_committed_report_poll_at_ordinary_receive()"));
    assert!(prepare.contains("return arm_root_receive(handler, ReceiveArm::Idle)"));
    let arm = block(ARM, "pub(super) unsafe fn arm_root_receive(").unwrap();
    assert!(arm.contains("timer_deadline::arm_queued_work_receive_poll("));
    let ordinary = block(RECEIVE, "unsafe fn prepare_receive(").unwrap();
    assert!(ordinary.contains("prepare_parked_add_device_receive(") && ordinary.contains("prepare_parked_file_entry_receive(")
        && ordinary.contains("prepare_service_receive(nt_handler)"));
    assert!(MAINTAIN.contains("crate::registry_mutation_work::redrive(&mut nt_handler);"));
    // An empty nonblocking receive sets root_event_consumed/rescan and can reach the next
    // Receive before redrive. The existing physical queued-work poll, not an NB spin,
    // is the report's ordinary service demand.
    assert!(RECEIVE.contains("ReceiveOutcome::Empty => ControlFlow::Break(Turn::Rescan)"));
    assert!(MAINTAIN.contains("let mut root_event_consumed = rescan || file_entry_event == Some(true);"));
    assert!(FLOW.contains("!crate::registry_mutation_work::committed_reports_pending()"));
    assert!(FLOW.contains("crate::registry_mutation_work::pending_count() == 0"));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static NOW: AtomicU64 = AtomicU64::new(100);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }
mod component_call_rundown { pub unsafe fn redrive_before_receive(_: &mut crate::ExecNtHandler) -> bool { false } }
mod allocator { pub fn enter_durable() {} }
struct ResolvedPath { physical_path: String }
fn config_manager_resolve_system_hive_path(path: &str) -> Result<ResolvedPath, ()> {
    Ok(ResolvedPath { physical_path: path.to_owned() })
}
mod nt_process {
    pub type ProcessId = u32;
    pub const STATUS_PENDING: u32 = 0x103;
    pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
}
mod nt_config_notify { pub const REG_LEGAL_CHANGE_FILTER: u32 = 0xf; }
mod driver_launch { pub mod hosted_zw_notify_change_key {
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct DriverKeyWatcher(pub u64);
} }
use driver_launch::hosted_zw_notify_change_key::DriverKeyWatcher;
fn print_str(_: &[u8]) {}
fn print_hex(_: u32) {}
#[derive(Default)] struct ExecNtHandler { changes: Vec<(String, u8)> }
impl ExecNtHandler {
    unsafe fn watch_key_for_driver(&mut self, body: (u32, u64), path: &str, filter: u32, tree: bool,
        watcher: DriverKeyWatcher) -> u32 {
        assert_eq!((body, filter, tree, watcher), ((4, 0x10), 4, true, DriverKeyWatcher(9)));
        self.changes.push((path.to_owned(), 6));
        0x103
    }
    unsafe fn registry_notify_handle_closed(&mut self, process: u32, handle: u64) {
        assert_eq!((process, handle), (4, 0x10));
        self.changes.push((String::new(), 7));
    }
    fn registry_key_values_changed(&mut self, path: &str) { self.changes.push((path.to_owned(), 1)); }
    fn registry_key_security_changed(&mut self, path: &str) { self.changes.push((path.to_owned(), 2)); }
    fn registry_key_renamed(&mut self, _: &str, _: &str) { panic!("no rename here") }
    fn registry_key_restored(&mut self, _: &str) { panic!("no restore here") }
    fn registry_key_deleted(&mut self, path: &str) { self.changes.push((path.to_owned(), 3)); }
    fn registry_subkey_created(&mut self, path: &str) { self.changes.push((path.to_owned(), 4)); }
    fn registry_subtree_deleted(&mut self, path: &str) { self.changes.push((path.to_owned(), 5)); }
}
type HostedContext<'a> = Option<&'a mut ExecNtHandler>;
// No autonomous retirement is pending in this independent wake fixture.
mod executive_ingress {
    pub fn ordinary_autonomous_retirement_scope() -> bool { unreachable!() }
}
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { unreachable!() } }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub fn autonomous_retirement_due() -> bool { false }
    pub unsafe fn redrive_autonomous_retirements() -> usize { unreachable!() }
    pub(crate) use crate::services::retained_service_resume_next_deadline;
    pub fn receive_child_pending() -> bool { crate::CHILD.load(crate::Ordering::Relaxed) }
} } } }
// This crate alias is only for the actual ordinary receive helper's module path.
extern crate self as registry_mutation_work;
static HELD: AtomicBool = AtomicBool::new(false);
static ADD: AtomicBool = AtomicBool::new(false);
static CHILD: AtomicBool = AtomicBool::new(false);
fn held_settlement_owner() -> Option<()> { HELD.load(Ordering::Relaxed).then_some(()) }
struct ParkedTurnSnapshot { add_device_exclusive: bool }
fn parked_turn_snapshot() -> ParkedTurnSnapshot {
    ParkedTurnSnapshot { add_device_exclusive: ADD.load(Ordering::Relaxed) }
}
mod component_resume {
    pub enum ReceivePreparation { Ready, PendingDelivery }
    pub fn prepare_receive(_: &mut super::ExecNtHandler) -> ReceivePreparation { ReceivePreparation::Ready }
}
mod section_metadata_work { pub unsafe fn refresh_published_header_wake() {} }
mod pagefile_work { pub unsafe fn refresh_completed_wake() {} }
mod process_image_snapshot_work { pub unsafe fn refresh_published_read_wake() {} }
mod native_image_pagein_work { pub unsafe fn refresh_published_read_wake() {} }
mod object_answer_wake { pub unsafe fn collect_before_receive() {} }
mod section_pagein_work { pub fn refresh_published_read_wake() {} }
mod provider_section_map_work { pub fn refresh_published_read_wake() {} }
static DELAY_TIMER_TICKS_PENDING: AtomicU64 = AtomicU64::new(0);
static PUMP_TIMER_TICKS_DRAINED: AtomicU64 = AtomicU64::new(0);
fn delay_timer_interrupt(_: &mut ExecNtHandler) { unreachable!("fixture has no pending tick") }
enum ReceiveArm { Idle }
fn arm_root_receive(_: &ExecNtHandler, _: ReceiveArm) -> bool {
    timer_deadline::arm_queued_work_receive_poll(monotonic_time_100ns());
    true
}
"#;
const SERVICE_FIXTURE: &str = r#"
pub fn reset() { unsafe { (*core::ptr::addr_of_mut!(WAITS)).clear(); } }
pub fn observe(autonomous: bool, acknowledged: bool, semantic: bool, retry_at: u64) {
    unsafe { (*core::ptr::addr_of_mut!(WAITS)).push(Wait {
        kind: if semantic { WaitKind::RetainedSemantic } else { WaitKind::Ordinary },
        phase: if acknowledged { WaitPhase::Acknowledged } else { WaitPhase::Parked },
        autonomous, resume_retry_at: retry_at,
    }); }
}
"#;
const TIMER_FIXTURE: &str = r#"
pub fn reset() { QUEUED_WORK_RECEIVE_POLL_DEADLINE.store(u64::MAX, Ordering::Relaxed); }
pub fn selected() -> Option<u64> { queued_work_receive_poll_deadline() }
"#;
const CASES: &str = r#"
fn reset() {
    NOW.store(100, Ordering::Relaxed);
    NEXT.store(700, Ordering::Relaxed);
    PENDING.store(0, Ordering::Relaxed);
    ACTIVE.store(false, Ordering::Relaxed);
    COMMITTED_CHANGES_READY.store(false, Ordering::Relaxed);
    unsafe { (*core::ptr::addr_of_mut!(COMMITTED_CHANGES)).clear(); }
    HELD.store(false, Ordering::Relaxed); ADD.store(false, Ordering::Relaxed);
    CHILD.store(false, Ordering::Relaxed);
    services::reset(); timer_deadline::reset();
}
fn queue_reports() {
    unsafe {
        queue_path_committed_change("cpu", CommittedChange::Values);
        note_committed(&mut None, Some(("later".to_owned(), CommittedChange::KeyCreated)));
    }
}
#[test]
fn a_saved_control_set_reports_the_new_set_then_select_then_the_removed_set() {
    reset();
    let mut handler = ExecNtHandler::default();
    for retired in [None, Some("old".to_owned())] {
        let last = retired.is_some();
        unsafe {
            note_committed(&mut None, Some(("select".to_owned(),
                CommittedChange::ControlSetSaved { saved: "new".to_owned(), retired })));
            report_queued_committed(&mut handler);
        }
        let reported: Vec<_> = handler.changes.drain(..).map(|(path, _)| path).collect();
        let expected: &[&str] = if last { &["new", "select", "old"] } else { &["new", "select"] };
        assert_eq!(reported, expected);
    }
}
#[test]
fn an_early_watch_sees_what_is_committed_until_its_key_is_closed() {
    reset();
    let mut handler = ExecNtHandler::default();
    unsafe {
        queue_path_committed_change("key", CommittedChange::Values);
        queue_watched_key_close((4, 0x10)); // nobody watches it yet
        assert_eq!(queue_driver_watch((4, 0x10), "key", 4, true, DriverKeyWatcher(9)), 0x103);
        assert_eq!(queue_driver_watch((4, 0x10), "key", 0x10, true, DriverKeyWatcher(9)), 0xc000_000d);
        queue_path_committed_change("key", CommittedChange::Security);
        queue_watched_key_close((4, 0x14)); // another key
        queue_watched_key_close((4, 0x10));
        queue_path_committed_change("key", CommittedChange::KeyDeleted);
        report_queued_committed(&mut handler);
    }
    let reported: Vec<_> = handler.changes.iter().map(|(_, kind)| *kind).collect();
    assert_eq!(reported, [1, 6, 2, 7, 3]);
}
#[test]
fn bootstrap_report_only_is_not_a_registry_retry_timer_even_without_handler() {
    reset(); queue_reports();
    assert!(COMMITTED_CHANGES_READY.load(Ordering::Relaxed));
    assert_eq!(next_deadline(), None);
    assert_eq!(wake_due(100), 0);
}
#[test]
fn enqueued_report_cannot_overwrite_actual_mutation_retry() {
    reset(); PENDING.store(1, Ordering::Relaxed); queue_reports();
    assert_eq!(NEXT.load(Ordering::Relaxed), 700);
    assert_eq!(next_deadline(), Some(700));
    assert_eq!(wake_due(699), 0); assert_eq!(wake_due(700), 1);
}
#[test]
fn active_moved_mutation_is_not_claimable_and_stale_next_is_not_a_timer() {
    reset(); PENDING.store(1, Ordering::Relaxed); ACTIVE.store(true, Ordering::Relaxed);
    assert_eq!(next_deadline(), None);
    assert_eq!(wake_due(800), 0);
}
#[test]
fn retained_resume_is_independent_of_active_mutation_and_report_queue() {
    reset(); PENDING.store(1, Ordering::Relaxed); ACTIVE.store(true, Ordering::Relaxed);
    queue_reports();
    services::observe(false, true, true, 50); // not autonomous
    services::observe(true, false, true, 60); // not acknowledged
    services::observe(true, true, false, 70); // ordinary wait
    services::observe(true, true, true, 900);
    assert_eq!(next_deadline(), Some(900));
    assert_eq!(wake_due(899), 0); assert_eq!(wake_due(900), 1);
}
#[test]
fn ordinary_root_activation_uses_actual_queued_work_poll_not_registry_retry() {
    reset(); queue_reports();
    let mut handler = ExecNtHandler::default();
    timer_deadline::arm_queued_work_receive_poll(100);
    assert!(unsafe { prepare_service_receive(&mut handler) });
    assert_eq!(timer_deadline::selected(), Some(100));
    assert_eq!(timer_deadline::queued_work_receive_poll_wake_due(100), 1);
    assert_eq!(timer_deadline::queued_work_receive_poll_wake_due(100), 0);
    assert!(handler.changes.is_empty(), "arming must not deliver the report");
    unsafe { report_queued_committed(&mut handler); report_queued_committed(&mut handler); }
    assert_eq!(handler.changes, vec![("cpu".to_owned(), 1), ("later".to_owned(), 4)]);
    assert!(!COMMITTED_CHANGES_READY.load(Ordering::Relaxed));
}
#[test]
fn held_provider_or_parked_turn_cannot_force_report_poll() {
    for gate in [&HELD, &ADD, &CHILD] {
        reset(); queue_reports(); gate.store(true, Ordering::Relaxed);
        let mut handler = ExecNtHandler::default();
        assert!(unsafe { prepare_service_receive(&mut handler) });
        assert!(timer_deadline::selected().unwrap() > 100);
        assert_eq!(timer_deadline::queued_work_receive_poll_wake_due(100), 0);
        assert!(handler.changes.is_empty());
        assert!(COMMITTED_CHANGES_READY.load(Ordering::Relaxed));
    }
}
#[test]
fn actual_mutation_and_eligible_service_keep_their_minimum_deadline() {
    reset(); PENDING.store(1, Ordering::Relaxed);
    services::observe(true, true, true, 900);
    assert_eq!(next_deadline(), Some(700));
    services::observe(true, true, true, 600);
    assert_eq!(next_deadline(), Some(600));
}
"#;
