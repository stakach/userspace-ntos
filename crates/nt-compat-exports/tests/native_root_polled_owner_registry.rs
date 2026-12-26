//! #656: one registry of root-polled owners, `timer_deadline::owners`.
//!
//! A root-polled owner's work completes with no root event, so its own deadline is its only
//! wake. KVM 47880434135 boot 2 stranded behind a parked AddDevice turn whose receive armed a
//! hand-kept list of seven nested runners while the idle receive armed every owner. Each owner
//! now declares its deadline once, in the registry, and every receive arms through one function.

const TIMER_DEADLINE: &str = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const COMPONENT_RESUME: &str =
    include_str!("../../../components/ntos-executive/src/component_resume.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const RECEIVE_ARM: &str =
    include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");

/// The text of the item declared by `declaration`, by brace matching.
fn body_of<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated `{declaration}`");
}

/// The registry, with the owners the root handler holds.
fn registry() -> String {
    let owners = body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    let held = body_of(MAIN, "unsafe fn root_polled_owners(");
    normalized(&format!("{owners}\n{held}"))
}

/// One spelling per owner path: the crate root and the service module are implied.
fn normalized(text: &str) -> String {
    text.replace("crate::", "").replace("service_sec_image::", "")
}

/// Today's idle deadline set, in its equal-deadline precedence order. The section broker
/// declares its metadata and capture deadlines as two owners of one source.
const IDLE_SOURCES: &[&str] = &[
    "DELAY_QUEUE", "EVENT_WAIT", "KEYED_WAIT", "KEYED_RELEASE", "IO_COMPLETION", "USER_TIMER",
    "THREAD_ALERT", "LPC_RECEIVE", "PROVIDER_WAIT", "PROVIDER_TIMER", "HOSTED_KERNEL_TIMER", "HOSTED_DRIVER", "HOSTED_ZW_WAIT", "HOSTED_FILE_ENTRY_ZW_WAIT",
    "HOSTED_DYNAMIC_DELETE", "HOSTED_PROVIDER_STARTUP_RESTORE", "NESTED_ACQUIRE_ABORT",
    "AUTONOMOUS_RETIREMENT", "AUTONOMOUS_CONTINUATION",
    "WIN32K_STARTUP_RESTORE", "KERNEL_YIELD_RETRY", "KERNEL_RESUMED_SOURCE",
    "ACPI_PCI_ROUTE_RECOVERY", "JOB_TIME", "SYSTEM_SHUTDOWN",
    "CM_KEY_CLEANUP", "CM_SNAPSHOT_CLEANUP", "REGISTRY_MUTATION", "MUTABLE_HIVE_WORK",
    "SECTION_METADATA", "PROCESS_IMAGE_SNAPSHOT", "SECTION_PAGEIN", "COMPLETION_RETRY",
    "PROVIDER_SECTION_MAP", "WIN32K_SECTION_MAP_CAPTURE", "NATIVE_IMAGE_PAGEIN",
    "VM_LOCK_PAGEIN", "VM_COPY", "ALPC_TIMEOUT", "SECTION_WRITEBACK", "SECTION_EXTEND", "PAGEFILE",
    "PAGEFILE_CREATE",
    "NATIVE_DIRECTORY_OPEN", "NATIVE_FILE_TARGET_OPEN", "NATIVE_DIRECTORY_EFFECT",
    "PROVIDER_SECTION", "PROVIDER_SECTION", "GDI_ROUTED_IMAGE", "SOURCE_ARMED",
    "SUBJECT_ASSIGN", "WIN32K_FILE_OBJECT_DEVICE_NAME", "SOURCE_PNP_CAPTURE",
    "SOURCE_IOCTL_CAPTURE", "SOURCE_FSD_CAPTURE", "WIN32K_IOCTL_CAPTURE", "WIN32K_READ_CAPTURE",
    "WIN32K_QUERY_CAPTURE", "WIN32K_CREATE_CAPTURE", "WIN32K_PROCESS_QUERY", "SOURCE_IRP_PROBE",
    "PROVIDER_DIRECTORY", "HOSTED_FILE_RETRY", "MOUNTED_NATIVE_BLOCK", "SYSTEM_WAL_BATCH",
    "COMPONENT_RESUME",
    "ROOT_RECEIVE_RESTORE_RETRY", "QUEUED_WORK_RECEIVE_POLL",
    "INSTALLER_CLOSE_GAP", "PRIMARY_ALIAS_RETRY", "HOSTED_SPAWN_ABORT", "SYSTEM_WAL_FOLD",
    "VOLUME_LAZY_FLUSH", "WATCHDOG", "HOSTED_DPC", "HOSTED_IRQ_RETRY",
];

#[test]
fn the_registry_is_exactly_the_idle_deadline_set() {
    let owners = body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    let sources: Vec<&str> = owners.match_indices("DELAY_TIMER_SOURCE_")
        .map(|(at, prefix)| {
            let name = &owners[at + prefix.len()..];
            &name[..name.find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
                .unwrap()]
        })
        .collect();
    assert_eq!(sources, IDLE_SOURCES);
    assert!(TIMER_DEADLINE.contains(&format!("OWNER_COUNT: usize = {};", IDLE_SOURCES.len())));
    let bootstrap = include_str!("../../../components/ntos-executive/src/dispatcher_bootstrap.rs");
    assert!(body_of(bootstrap, "unsafe fn collect_owned_deadlines(")
        .contains("timer_deadline::owners(now, owner)"), "bootstrap arms from the same registry");
    assert!(body_of(MAIN, "unsafe fn delay_timer_next_deadline(")
        .contains("driver_launch::hosted_zw_wait_timer(now)"));
}

/// The idle receive and every parked turn's receive arm through `arm_root_receive`.
#[test]
fn every_receive_arms_through_the_one_function() {
    let idle = body_of(SERVICE, "unsafe fn prepare_service_receive(");
    assert!(idle.contains("return arm_root_receive(handler, ReceiveArm::Idle)"));
    for prepare in [
        "pub(super) unsafe fn prepare_parked_add_device_receive(",
        "pub(super) unsafe fn prepare_parked_queued_callback_receive(",
        "pub(super) unsafe fn prepare_parked_retained_receive(",
    ] {
        assert!(body_of(PARKED, prepare)
            .contains("arm_root_receive(handler, ReceiveArm::Parked(&mut current.due_owners))"),
            "{prepare}");
    }
    // Every parked receive arms the whole registry; the idle receive selects from it too.
    let parked = body_of(RECEIVE_ARM,"pub(super) unsafe fn arm_root_receive(");
    assert!(parked.contains("root_polled_owners(handler, now,"));
    let receive = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
    let preparation = body_of(receive, "unsafe fn prepare_receive(");
    for prepare in ["prepare_parked_add_device_receive(", "prepare_parked_queued_callback_receive(",
        "prepare_parked_retained_receive(", "prepare_service_receive("]
    {
        assert!(preparation.contains(prepare), "the root receive prepares through {prepare}");
    }
    let arm = body_of(RECEIVE_ARM, "pub(super) unsafe fn arm_root_receive(");
    assert!(arm.contains("delay_timer_rearm(handler).deadline_programmed()"),
        "the idle receive selects from the registry");
}

/// A `next_deadline` call in the root's owner modules names an owner the registry must hold:
/// a deadline read anywhere else could again be armed by one receive and not another.
#[test]
fn every_next_deadline_call_in_the_root_owners_is_registered() {
    let registry = registry();
    let composite = body_of(COMPONENT_RESUME, "pub(crate) unsafe fn next_deadline(");
    let mut checked = 0;
    for (file, source) in [("component_resume.rs", COMPONENT_RESUME), ("service_sec_image.rs", SERVICE)] {
        for (at, _) in source.match_indices("next_deadline") {
            let rest = &source[at + "next_deadline".len()..];
            if !rest.trim_start().starts_with('(') { continue; }
            let start = source[..at]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                .map_or(0, |end| end + 1);
            let path = &source[start..at + "next_deadline".len()];
            let before = source[..start].trim_end();
            // A definition, or a method on a queue the owning registry entry reads.
            if before.ends_with("fn") || source[..start].ends_with('.') { continue; }
            // component_resume's own deadline is the registered composite of its owners.
            if path == "next_deadline" && file == "component_resume.rs" { continue; }
            let inside_composite = composite.as_ptr() as usize <= source[at..].as_ptr() as usize
                && (source[at..].as_ptr() as usize) < composite.as_ptr() as usize + composite.len();
            if file == "component_resume.rs" && inside_composite { continue; }
            let path = normalized(path);
            if path == "driver_launch::mounted_native_block_next_deadline" {
                // Diagnostics retain the combined observation, while the root registry
                // owns its two exact candidate rows independently.
                assert!(registry.contains("driver_launch::mounted_native_block_timer_deadline("));
                assert!(registry.contains("driver_launch::system_wal_batch_timer_deadline("));
                let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
                let block = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");
                let combined = body_of(driver, "pub(crate) fn mounted_native_block_next_deadline(");
                assert!(combined.contains("mounted_native_block::next_deadline("));
                let next = body_of(block, "pub(super) fn next_deadline(");
                assert!(next.contains("shared_timer_deadline(") && next.contains("batch_timer_deadline("));
                checked += 1;
                continue;
            }
            assert!(registry.contains(&format!("{path}(")),
                "{file}: `{path}()` is read but not registered in `timer_deadline::owners`");
            checked += 1;
        }
    }
    assert!(registry.contains("component_resume::next_deadline("));
    assert!(checked >= 20, "the scan found the owners' deadline reads: {checked}");
}

/// These are distinct polled owners even though they share one physical native block slot.
/// The parked due-owner guard must see both rows, not just their minimum.
#[test]
fn system_wal_batch_owns_an_independent_parked_deadline_and_publication() {
    let owners = body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    assert!(owners.contains("driver_launch::mounted_native_block_timer_deadline(now.monotonic_100ns)"));
    assert!(owners.contains("driver_launch::system_wal_batch_timer_deadline(now.monotonic_100ns)"));
    assert!(MAIN.contains("const DELAY_TIMER_SOURCE_SYSTEM_WAL_BATCH: u64 = 71;"));
    let arm = body_of(RECEIVE_ARM, "pub(super) unsafe fn arm_root_receive(");
    assert!(arm.contains("system_wal_batch_timer_publication(now.monotonic_100ns)"));
    assert!(arm.contains("due_owners.select_with_publications("));
}

#[test]
fn autonomous_retirement_wake_has_a_distinct_registry_source() {
    let owners = body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    assert!(owners.contains("runtime::autonomous_retirement_next_deadline()"));
    assert!(MAIN.contains("const DELAY_TIMER_SOURCE_AUTONOMOUS_RETIREMENT: u64 = 72;"));
    assert!(owners.contains("spawn_hosts::autonomous_continuation_next_deadline()"));
    assert!(MAIN.contains("const DELAY_TIMER_SOURCE_AUTONOMOUS_CONTINUATION: u64 = 73;"));
}

/// Exercise the actual notification fanout and ordinary receive preparation. Native
/// retirement is a controlled effect here: its own fixture tests the exact Stop and
/// drain proof. A real CoalescedRetryWake retains timing across a closed root gate.
#[test]
fn autonomous_retirement_notification_waits_for_the_ordinary_receive_owner() {
    let timer = body_of(MAIN, "unsafe fn timer_retry_wake_due(");
    let receive = body_of(SERVICE, "unsafe fn prepare_service_receive(");
    let retry = include_str!("../../nt-time/src/deferred_work.rs");
    let retry = &retry[..retry.find("/// Diagnostic cohort only;").unwrap()];
    let source = format!("{AUTONOMOUS_WAKE_SUPPORT}\nmod nt_time {{ {retry} }}\n{timer}\n{receive}\n{AUTONOMOUS_WAKE_CASE}");
    let directory = std::env::temp_dir().join(format!("ntos-autonomous-retirement-wake-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let built = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "fixture compilation: {}", String::from_utf8_lossy(&built.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "autonomous retirement wake fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const AUTONOMOUS_WAKE_SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static NOW: AtomicU64 = AtomicU64::new(0);
static SCOPE: AtomicBool = AtomicBool::new(false);
static WORK: AtomicBool = AtomicBool::new(false);
static COMPLETE: AtomicBool = AtomicBool::new(false);
static REDRIVES: AtomicU64 = AtomicU64::new(0);
static CAPTURES: AtomicU64 = AtomicU64::new(0);
static IPC: AtomicU64 = AtomicU64::new(17);
static ARMS: AtomicU64 = AtomicU64::new(0);
static DELAY_TIMER_TICKS_PENDING: AtomicU64 = AtomicU64::new(0);
static PUMP_TIMER_TICKS_DRAINED: AtomicU64 = AtomicU64::new(0);
static WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
static CONTINUATION_WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
static CONTINUATION_WORK: AtomicBool = AtomicBool::new(false);
struct ExecNtHandler;
enum ReceiveArm { Idle }
fn arm_root_receive(_: &ExecNtHandler, _: ReceiveArm) -> bool {
    assert_eq!(IPC.load(Ordering::Acquire), 17);
    ARMS.fetch_add(1, Ordering::Relaxed);
    true
}
fn delay_timer_interrupt(_: &mut ExecNtHandler) { unreachable!() }
fn request_committed_report_poll_at_ordinary_receive() {}
mod pagefile_work { pub unsafe fn refresh_completed_wake() {} }
mod process_image_snapshot_work { pub unsafe fn refresh_published_read_wake() {} }
mod native_image_pagein_work { pub unsafe fn refresh_published_read_wake() {} }
mod object_answer_wake { pub unsafe fn collect_before_receive() {} }
mod section_metadata_work { pub unsafe fn refresh_published_header_wake() {} }
mod section_pagein_work { pub fn refresh_published_read_wake() {} }
mod provider_section_map_work { pub fn refresh_published_read_wake() {} }
mod component_resume {
    pub enum ReceivePreparation { Ready, PendingDelivery }
    pub unsafe fn prepare_receive(_: &mut super::ExecNtHandler) -> ReceivePreparation {
        assert_eq!(super::IPC.load(super::Ordering::Acquire), 17);
        ReceivePreparation::Ready
    }
}
mod executive_ingress {
    pub unsafe fn ordinary_autonomous_retirement_scope() -> bool {
        super::SCOPE.load(super::Ordering::Acquire)
    }
}
mod ipc_message {
    pub struct SavedMessageBuffer(u64);
    impl SavedMessageBuffer {
        pub unsafe fn capture() -> Self {
            super::CAPTURES.fetch_add(1, super::Ordering::Relaxed);
            Self(super::IPC.load(super::Ordering::Acquire))
        }
    }
    impl Drop for SavedMessageBuffer {
        fn drop(&mut self) { super::IPC.store(self.0, super::Ordering::Release); }
    }
}
mod spawn_hosts {
    pub fn autonomous_continuation_wake_due(now: u64) -> u64 {
        use crate::*;
        u64::from(CONTINUATION_WAKE.wake_due(now, CONTINUATION_WORK.load(Ordering::Acquire)))
    }
    pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::*;
    pub fn autonomous_retirement_due() -> bool {
        WAKE.due_for_outer_with_clock(WORK.load(Ordering::Acquire), || NOW.load(Ordering::Acquire))
    }
    pub fn autonomous_retirement_wake_due(now: u64) -> u64 {
        u64::from(WAKE.wake_due(now, WORK.load(Ordering::Acquire)))
    }
    pub unsafe fn redrive_autonomous_retirements() -> usize {
        assert!(SCOPE.load(Ordering::Acquire));
        let Some((attempt, now)) = WAKE.begin_redrive_with_clock(
            WORK.load(Ordering::Acquire), || NOW.load(Ordering::Acquire)) else { return 0; };
        REDRIVES.fetch_add(1, Ordering::Relaxed);
        IPC.store(99, Ordering::Release);
        if COMPLETE.load(Ordering::Acquire) { WORK.store(false, Ordering::Release); }
        else { assert!(attempt.retry_at(now + 100)); }
        1
    }
}}}}
// Preserve the actual timer fanout but execute only this exact notification owner.
macro_rules! subdrain {
    ($slot:expr, spawn_hosts::shared_ingress::owner::runtime::autonomous_retirement_wake_due($now:expr)) => {
        spawn_hosts::shared_ingress::owner::runtime::autonomous_retirement_wake_due($now)
    };
    ($slot:expr, spawn_hosts::autonomous_continuation_wake_due($now:expr)) => {
        spawn_hosts::autonomous_continuation_wake_due($now)
    };
    ($slot:expr, $body:expr) => { 0u64 };
}
"#;

const AUTONOMOUS_WAKE_CASE: &str = r#"
#[test]
fn root_wakes_once_and_runs_only_at_an_eligible_outer_boundary() { unsafe {
    let mut handler = ExecNtHandler;
    WORK.store(true, Ordering::Release);
    WAKE.publish(100);
    NOW.store(99, Ordering::Release);
    assert_eq!(timer_retry_wake_due(99), 0);
    assert!(prepare_service_receive(&mut handler));
    assert_eq!(CAPTURES.load(Ordering::Relaxed), 0);
    NOW.store(100, Ordering::Release);
    assert_eq!(timer_retry_wake_due(100), 1, "real fanout must wake the retained owner once");
    assert_eq!(timer_retry_wake_due(100), 0);
    assert_eq!(REDRIVES.load(Ordering::Relaxed), 0, "timer may not run retirement");
    assert!(prepare_service_receive(&mut handler));
    assert_eq!(REDRIVES.load(Ordering::Relaxed), 0, "held scope keeps all retained work");
    assert_eq!(WAKE.next_deadline(true), None);
    SCOPE.store(true, Ordering::Release);
    assert!(prepare_service_receive(&mut handler));
    assert_eq!(REDRIVES.load(Ordering::Relaxed), 1, "gate release redrives despite spent notification");
    assert_eq!(IPC.load(Ordering::Acquire), 17);
    assert_eq!(WAKE.next_deadline(true), Some(200));
    assert!(prepare_service_receive(&mut handler));
    assert_eq!(REDRIVES.load(Ordering::Relaxed), 1, "repeat receives must not spin on refusal");
    assert_eq!(CAPTURES.load(Ordering::Relaxed), 1);
    NOW.store(200, Ordering::Release);
    assert_eq!(timer_retry_wake_due(200), 1);
    COMPLETE.store(true, Ordering::Release);
    assert!(prepare_service_receive(&mut handler));
    assert_eq!(REDRIVES.load(Ordering::Relaxed), 2);
    assert_eq!(WAKE.next_deadline(WORK.load(Ordering::Acquire)), None);
    assert!(prepare_service_receive(&mut handler));
    assert_eq!(CAPTURES.load(Ordering::Relaxed), 2, "no capture cost after owner completes");
    assert_eq!(IPC.load(Ordering::Acquire), 17);
    assert_eq!(ARMS.load(Ordering::Relaxed), 6);

    // A held continuation has an independent wake. Even a free ordinary root boundary
    // cannot claim it without its own exact continuation selector.
    CONTINUATION_WORK.store(true, Ordering::Release);
    CONTINUATION_WAKE.publish(300);
    NOW.store(299, Ordering::Release);
    assert_eq!(timer_retry_wake_due(299), 0);
    NOW.store(300, Ordering::Release);
    assert_eq!(timer_retry_wake_due(300), 1, "real fanout must announce the held continuation");
    assert_eq!(timer_retry_wake_due(300), 0);
    assert_eq!(CONTINUATION_WAKE.next_deadline(true), None);
    assert!(prepare_service_receive(&mut handler));
    assert!(CONTINUATION_WAKE.due_for_outer(300, true), "ordinary retirement cannot consume the held wake");
    assert_eq!(REDRIVES.load(Ordering::Relaxed), 2);
    assert_eq!(CAPTURES.load(Ordering::Relaxed), 2);
} }
"#;

/// The held-root notification path must acknowledge its physical shot before publishing
/// this continuation's readiness; the existing Receive-parent ACK has a different owner.
#[test]
fn parked_autonomous_notification_acknowledges_only_its_continuation() {
    let ack = body_of(MAIN, "unsafe fn ack_parked_autonomous_continuation_timer(");
    let retry = include_str!("../../nt-time/src/deferred_work.rs");
    let retry = &retry[..retry.find("/// Diagnostic cohort only;").unwrap()];
    let fixture = format!("{CONTINUATION_ACK_SUPPORT}\nmod nt_time {{ {retry} }}\n{ack}\n{CONTINUATION_ACK_CASE}");
    let directory = std::env::temp_dir().join(format!("ntos-autonomous-continuation-ack-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "fixture compilation: {}", String::from_utf8_lossy(&built.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "held autonomous notification ACK fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const CONTINUATION_ACK_SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static NOW: AtomicU64 = AtomicU64::new(100);
static GATE_BUSY: AtomicBool = AtomicBool::new(false);
static ACK_FAIL: AtomicBool = AtomicBool::new(false);
static ACKS: AtomicU64 = AtomicU64::new(0);
static INVALIDATIONS: AtomicU64 = AtomicU64::new(0);
static FOREIGN_WAKES: AtomicU64 = AtomicU64::new(0);
static TIMER_TICKS_SEEN: AtomicU64 = AtomicU64::new(0);
static WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
struct Gate;
static TIMER_DELIVERY_GATE: Gate = Gate;
impl Gate { fn try_enter(&self) -> Option<()> { (!GATE_BUSY.load(Ordering::Acquire)).then_some(()) } }
struct Rearm;
static LAST_REARM_AUTHORITY: Rearm = Rearm;
impl Rearm { fn invalidate(&self) { INVALIDATIONS.fetch_add(1, Ordering::Relaxed); } }
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct NtStatus(pub u32);
    impl NtStatus { pub const DEVICE_BUSY: Self = Self(1); }
}
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Acquire) }
fn delay_timer_ack_irq() -> Result<(), nt_status::NtStatus> {
    ACKS.fetch_add(1, Ordering::Relaxed);
    if ACK_FAIL.load(Ordering::Acquire) { Err(nt_status::NtStatus(2)) } else { Ok(()) }
}
mod service_sec_image {
    pub fn root_receive_restore_retry_wake_due(_: u64) -> u64 {
        super::FOREIGN_WAKES.fetch_add(1, super::Ordering::Relaxed);
        1
    }
}
mod spawn_hosts {
    pub fn autonomous_continuation_wake_due(now: u64) -> u64 {
        u64::from(super::WAKE.wake_due(now, true))
    }
}
"#;

const CONTINUATION_ACK_CASE: &str = r#"
#[test]
fn only_acknowledged_autonomous_notification_publishes_its_wake() { unsafe {
    WAKE.publish(100);
    GATE_BUSY.store(true, Ordering::Release);
    assert_eq!(ack_parked_autonomous_continuation_timer(), Err(nt_status::NtStatus::DEVICE_BUSY));
    assert_eq!(ACKS.load(Ordering::Relaxed), 0);
    assert_eq!(INVALIDATIONS.load(Ordering::Relaxed), 0);
    GATE_BUSY.store(false, Ordering::Release);
    ACK_FAIL.store(true, Ordering::Release);
    assert_eq!(ack_parked_autonomous_continuation_timer(), Err(nt_status::NtStatus(2)));
    assert_eq!(FOREIGN_WAKES.load(Ordering::Relaxed), 0, "foreign Receive restore owner must stay untouched");
    assert_eq!(WAKE.next_deadline(true), Some(100), "refused ACK cannot consume continuation wake");
    ACK_FAIL.store(false, Ordering::Release);
    assert_eq!(ack_parked_autonomous_continuation_timer(), Ok(()));
    assert_eq!(ACKS.load(Ordering::Relaxed), 2);
    assert_eq!(INVALIDATIONS.load(Ordering::Relaxed), 2);
    assert_eq!(FOREIGN_WAKES.load(Ordering::Relaxed), 0);
    assert_eq!(WAKE.next_deadline(true), None);
    assert!(WAKE.due_for_outer(100, true));
} }
"#;

/// Retained Zw timers belong to their exact held receive, while the ordinary
/// finite poll remains the independent opportunity for semantic maintenance.
#[test]
fn hosted_zw_wait_has_one_registry_source_and_scoped_parked_selection() {
    let owners=body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    assert!(owners.contains("owner.hosted_zw_wait"));
    let root=body_of(MAIN, "unsafe fn root_polled_owners(");
    assert!(root.contains("hosted_zw_wait: Option<u64>"));
    assert_eq!(owners.matches("DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT").count(),1);
    assert!(MAIN.contains("const DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT: u64 = 74;"));
    let arm=body_of(RECEIVE_ARM, "pub(super) unsafe fn arm_root_receive(");
    assert!(arm.contains("queued_callback_zw_wait_timer("));
    assert!(arm.contains("DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT"));
    let ack=body_of(MAIN, "unsafe fn ack_parked_queued_callback_timer(");
    assert!(ack.contains("delay_timer_ack_irq()"));
    for forbidden in ["wake_due", "delay_timer_interrupt", "redrive_wait", "resume_"] {
        assert!(!ack.contains(forbidden),"physical ACK must not run a wait or unrelated owner");
    }
}

/// The independently selected File child must use the same physical registry,
/// without letting an earlier unrelated callback source consume its deadline.
#[test]
fn held_file_entry_has_scoped_registry_and_ack_before_provider_maintenance() {
    let owners=body_of(TIMER_DEADLINE,"pub(super) unsafe fn owners(");
    assert_eq!(owners.matches("DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT").count(),1);
    let arm=body_of(RECEIVE_ARM,"pub(super) unsafe fn arm_root_receive(");
    assert!(arm.contains("generic_file_entry_wait_timer("));
    assert!(arm.contains("DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT"));
    let receive=include_str!("../../../components/ntos-executive/src/executor/receive.rs");
    assert!(body_of(receive,"unsafe fn prepare_receive(").contains("prepare_parked_file_entry_receive("));
    let maintenance=include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
    let maintain=body_of(maintenance,"pub(super) unsafe fn maintain(");
    let ack=maintain.find("service_parked_file_entry_notification(").expect("exact File-held ACK boundary");
    let providers=maintain.find("drain_root_restores()").unwrap();
    assert!(ack<providers,"the received File-owned notification must settle before ordinary provider work");
    let notification=body_of(SERVICE,"unsafe fn service_parked_file_entry_notification(");
    for forbidden in ["delay_timer_interrupt", "wake_due", "redrive_waits", "resume_"] {
        assert!(!notification.contains(forbidden),"File notification is physical ACK only");
    }
}
