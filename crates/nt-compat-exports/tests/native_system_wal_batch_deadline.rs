//! Native SYSTEM WAL batching must expose its own future drain/retry demand before the
//! physical slot is claimable. The ordinary Receive's fallback poll is not the batch's
//! deadline, and a parked AddDevice may not have that fallback armed.
//!
//! Execute the real batch predicates, native mounted timer selector and coalesced wake.
//! The clock, route, other owner readiness and physical slot are fixture boundaries; this
//! is a scheduling regression, not a reproduction of a particular native boot stall.

use std::process::Command;

const BATCH: &str = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_batch_native.rs");
const SNAPSHOT: &str = include_str!("../../../components/ntos-executive/src/writable_fs/native_snapshot_io.rs");
const BLOCK: &str = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");
const OUTER: &str = include_str!("../../../components/ntos-executive/src/outer_native_io.rs");
const WAKE: &str = include_str!("../../nt-time/src/deferred_work.rs");

fn source_block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').expect("source block body") + start;
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

fn source_line<'a>(source: &'a str, marker: &str) -> &'a str {
    source.lines().find(|line| line.starts_with(marker))
        .unwrap_or_else(|| panic!("missing {marker}"))
}

#[test]
fn exact_batch_deadline_reaches_native_mounted_timer_selection() {
    let mut fixture = String::from(SUPPORT);
    // Real atomic implementation, including its notified/publication semantics.
    fixture.push_str("\nmod nt_time {\n");
    fixture.push_str(WAKE.split("\n#[cfg(test)]").next().unwrap());
    fixture.push_str("\n}\nmod outer_native_io {\n");
    fixture.push_str(OUTER);
    fixture.push_str("\n}\nmod writable_fs {\nuse super::*;\npub(crate) mod system_wal_batch_native {\nuse super::*;\n");
    // Retain the actual native row layout and state/readiness policy. No WAL or guest I/O is
    // performed: the fixture installs an exact batch in each legal tested scheduling phase.
    for marker in [
        "struct Claimed {",
        "#[derive(Clone, Copy)]\nenum State {",
        "struct Active {",
        "fn idle_drain_due(",
        "fn timer_eligibility(",
        "fn publish_wake(",
        "fn timer_pending(",
        "pub(crate) fn timer_next_deadline(",
        "pub(crate) fn timer_wake_due(",
        "pub(crate) fn timer_due_for_outer(",
        "pub(crate) fn begin_timer_redrive(",
        "pub(crate) unsafe fn outer_io_queued(",
    ] {
        fixture.push_str(source_block(BATCH, marker));
        fixture.push('\n');
    }
    for marker in [
        "static mut ACTIVE:",
        "static BATCH_WAKE:",
        "const IDLE_DRAIN_DELAY_100NS:",
        "const NO_EFFECT_RETRY_DELAY_100NS:",
    ] {
        fixture.push_str(source_line(BATCH, marker));
        fixture.push('\n');
    }
    fixture.push_str(BATCH_FIXTURE);
    fixture.push_str("\n}\nmod native_checkpoint { pub(crate) unsafe fn outer_io_queued() -> bool { false } }\n");
    fixture.push_str("mod system_wal_fold { pub(crate) mod native { pub(crate) unsafe fn outer_io_queued() -> bool { false } } }\n");
    fixture.push_str("pub(crate) mod native_snapshot_io {\n");
    fixture.push_str(source_block(SNAPSHOT, "pub(crate) unsafe fn background_outer_io_queued("));
    fixture.push('\n');
    fixture.push_str(source_block(SNAPSHOT, "pub(crate) unsafe fn background_non_batch_io_queued("));
    fixture.push_str("\n}\npub(crate) use system_wal_batch_native::install_fixture;\n}\n");
    fixture.push_str("\nuse writable_fs::system_wal_batch_native as batch;\n");
    for marker in ["static WAKE:", "static WAKE_LATENCY:", "static SERVICE_ACTIVE:",
        "static NATIVE_PENDING_IRP:", "const MOUNTED_RETRY_DELAY_100NS:"] {
        fixture.push_str(source_line(BLOCK, marker));
        fixture.push('\n');
    }
    for marker in [
        "fn queued_timer_work(",
        "fn claimable_timer_work(",
        "fn batch_timer_slot_available(",
        "fn batch_timer_available(",
        "pub(super) fn shared_timer_deadline(",
        "pub(super) fn batch_timer_deadline(",
        "pub(super) fn next_deadline(",
        "pub(super) fn wake_due(",
        "pub(super) fn nested_ready(",
        "struct NativeServiceGuard {",
        "impl NativeServiceGuard {",
        "impl Drop for NativeServiceGuard {",
    ] {
        fixture.push_str(&source_block(BLOCK, marker).replace("pub(super) ", ""));
        fixture.push('\n');
    }
    fixture.push_str(CASES);

    let dir = std::env::temp_dir().join(format!("nt-system-wal-batch-deadline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "batch deadline fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "batch deadline fixture:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

#[test]
fn native_batch_transitions_publish_and_retained_attempts_do_not_republish() {
    for (name, transition) in [
        ("install", "*slot = Some(Active"),
        ("append_committed", "active.last_publish_100ns ="),
        ("cancel", "active.reservation_outstanding = false"),
        ("request_drain", "active.state = State::Draining"),
        ("retry_no_effect", "active.state = State::Draining"),
        ("refuse_unentered", "active.state = State::NoEffectRefused"),
        ("complete", "active.claim = None"),
    ] {
        let body = source_block(BATCH, &format!("pub(crate) unsafe fn {name}("));
        assert!(body.find(transition).unwrap() < body.find("publish_wake(").unwrap(),
            "only a settled transition in {name} publishes the batch's next demand");
    }
    for name in ["reserve", "release_unentered", "claim_next"] {
        let body = source_block(BATCH, &format!("pub(crate) unsafe fn {name}("));
        assert!(!body.contains("publish_wake("),
            "an attempt at the same retained demand must keep its exact publication");
    }
}

#[test]
fn root_receive_uses_the_native_mounted_deadline() {
    let deadline = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
    let receive = include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");
    let owners = source_block(deadline, "pub(super) unsafe fn owners(");
    assert!(owners.contains("driver_launch::mounted_native_block_timer_deadline(now.monotonic_100ns)"));
    assert!(owners.contains("driver_launch::system_wal_batch_timer_deadline(now.monotonic_100ns)"));
    let receive = source_block(receive, "pub(super) unsafe fn arm_root_receive(");
    assert!(receive.contains("ReceiveArm::Parked") && receive.contains("root_polled_owners(handler, now,"));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static NOW: AtomicU64 = AtomicU64::new(0);
static ROUTE: AtomicBool = AtomicBool::new(true);
static SECTOR: AtomicBool = AtomicBool::new(false);
static mut PENDING: Option<()> = None;
mod service_sec_image {
    pub(crate) fn request_mounted_native_timer_rearm_after_service() {}
}
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Relaxed) }
mod native_disk_relation {
    pub(crate) fn native_storage_route() -> Option<()> {
        super::ROUTE.load(super::Ordering::Relaxed).then_some(())
    }
}
mod mounted_volume {
    pub(crate) fn mounted_sector_claimable() -> Option<bool> {
        Some(super::SECTOR.load(super::Ordering::Relaxed))
    }
}
struct BatchOwner;
type SectionMountId = u64;
type SystemHiveMount = u64;
#[derive(Clone, Copy)] struct AsyncWalIoRequest;
const PUBLISHED: u64 = 10_000_000;
const IDLE_DEADLINE: u64 = 11_000_000;
const REFUSAL_DEADLINE: u64 = 60_000_000;
"#;
const BATCH_FIXTURE: &str = r#"
pub(crate) fn install_fixture(phase: u8, reservation: bool, claim: bool) {
    assert_eq!(IDLE_DEADLINE, PUBLISHED + IDLE_DRAIN_DELAY_100NS);
    assert_eq!(REFUSAL_DEADLINE, PUBLISHED + NO_EFFECT_RETRY_DELAY_100NS);
    let state = match phase {
        0 => State::Collecting,
        1 => State::Draining,
        2 => State::NoEffectRefused { status: 0xc000_009a, retry_after_100ns: REFUSAL_DEADLINE },
        3 => State::Blocked { status: 0xc000_009a },
        4 => State::PublicationBlocked { status: 0xc000_009a },
        5 => State::Finished { target: 33 },
        _ => panic!("invalid fixture phase"),
    };
    unsafe {
        ACTIVE = Some(Active {
            epoch: 1, mount: 1, cm_mount: 2, durable_floor: 32,
            owner: BatchOwner, claim: claim.then_some(Claimed { request: AsyncWalIoRequest, entered: false }),
            reservation_outstanding: reservation, no_effect_retries: 0,
            last_publish_100ns: PUBLISHED, state,
        });
        // The native transition publishers use this same eligibility and publication
        // helper after installing/settling the exact owner. Fixture state is synthetic.
        let deadline = (&*core::ptr::addr_of!(ACTIVE)).as_ref().and_then(timer_eligibility);
        publish_wake(deadline);
    }
}
"#;
const CASES: &str = r#"
fn reset(phase: u8, reservation: bool, claim: bool) {
    NOW.store(PUBLISHED, Ordering::Relaxed);
    ROUTE.store(true, Ordering::Relaxed);
    SECTOR.store(false, Ordering::Relaxed);
    unsafe { PENDING = None; }
    WAKE.publish(0);
    SERVICE_ACTIVE.store(false, Ordering::Relaxed);
    writable_fs::install_fixture(phase, reservation, claim);
}
fn selected() -> Option<u64> { next_deadline(monotonic_time_100ns()) }

#[test]
fn collecting_idle_deadline_arms_before_work_is_claimable() {
    reset(0, false, false);
    assert!(!queued_timer_work());
    assert_eq!(selected(), Some(IDLE_DEADLINE));
    NOW.store(IDLE_DEADLINE - 1, Ordering::Relaxed);
    assert_eq!(selected(), Some(IDLE_DEADLINE));
    assert_eq!(wake_due(IDLE_DEADLINE - 1), 0);
    NOW.store(IDLE_DEADLINE, Ordering::Relaxed);
    assert!(nested_ready());
}

#[test]
fn certified_no_effect_retry_arms_before_it_is_eligible() {
    reset(2, false, false);
    assert!(!queued_timer_work());
    assert_eq!(selected(), Some(REFUSAL_DEADLINE));
    NOW.store(REFUSAL_DEADLINE - 1, Ordering::Relaxed);
    assert_eq!(wake_due(REFUSAL_DEADLINE - 1), 0);
    NOW.store(REFUSAL_DEADLINE, Ordering::Relaxed);
    assert!(nested_ready());
}

#[test]
fn earlier_sector_deadline_remains_authoritative() {
    reset(0, false, false);
    SECTOR.store(true, Ordering::Relaxed);
    WAKE.publish(IDLE_DEADLINE - 50);
    assert_eq!(selected(), Some(IDLE_DEADLINE - 50));
}

#[test]
fn earlier_batch_deadline_is_not_hidden_by_later_sector_publication() {
    reset(0, false, false);
    SECTOR.store(true, Ordering::Relaxed);
    WAKE.publish(IDLE_DEADLINE + 50);
    assert_eq!(selected(), Some(IDLE_DEADLINE));
}

#[test]
fn consumed_unrelated_notification_does_not_erase_new_batch_demand() {
    reset(3, false, false);
    SECTOR.store(true, Ordering::Relaxed);
    WAKE.publish(PUBLISHED);
    assert_eq!(wake_due(PUBLISHED), 1);
    SECTOR.store(false, Ordering::Relaxed);
    writable_fs::install_fixture(0, false, false);
    assert_eq!(selected(), Some(IDLE_DEADLINE));
}

#[test]
fn unclaimable_batch_or_physical_slot_has_no_batch_deadline() {
    for (phase, reservation, claim) in [
        (0, true, false), (1, false, true), (3, false, false), (4, false, false),
    ] {
        reset(phase, reservation, claim);
        assert_eq!(selected(), None);
        assert!(!queued_timer_work());
        assert!(!nested_ready());
    }
    reset(0, false, false);
    ROUTE.store(false, Ordering::Relaxed);
    assert_eq!(selected(), None);
    reset(0, false, false);
    unsafe { PENDING = Some(()); }
    assert_eq!(selected(), None);
}

#[test]
fn due_drain_announces_once_without_claiming_any_owner() {
    reset(1, false, false);
    assert!(nested_ready());
    assert!(selected().is_some_and(|deadline| deadline <= PUBLISHED));
    assert_eq!(wake_due(PUBLISHED), 1);
    assert_eq!(wake_due(PUBLISHED), 0);
    assert_eq!(selected(), None);
    assert!(nested_ready());
}

#[test]
fn unchanged_due_attempt_retries_without_republishing_immediate_work() {
    reset(1, false, false);
    assert_eq!(wake_due(PUBLISHED), 1);
    let guard = NativeServiceGuard::enter().expect("vacant native service guard");
    assert_eq!(selected(), None);
    assert_eq!(wake_due(PUBLISHED), 0);
    drop(guard);
    let retry = PUBLISHED + MOUNTED_RETRY_DELAY_100NS;
    assert_eq!(selected(), Some(retry));
    assert!(!nested_ready());
    NOW.store(retry, Ordering::Relaxed);
    assert!(nested_ready());
    assert_eq!(wake_due(retry), 1);
    assert_eq!(wake_due(retry), 0);
}

/// #1083: a chain of dependent sectors must not sleep between its steps.
#[test]
fn work_left_by_a_turn_that_progressed_is_due_at_once() {
    for (progressed, due) in [(true, PUBLISHED + 7), (false, PUBLISHED + 7 + MOUNTED_RETRY_DELAY_100NS)] {
        reset(3, false, false);
        SECTOR.store(true, Ordering::Relaxed);
        WAKE.publish(PUBLISHED);
        assert_eq!(wake_due(PUBLISHED), 1);
        let mut guard = NativeServiceGuard::enter().expect("vacant native service guard");
        guard.progressed = progressed;
        NOW.store(PUBLISHED + 7, Ordering::Relaxed);
        drop(guard);
        assert_eq!(selected(), Some(due));
        assert_eq!(nested_ready(), progressed);
    }
}

#[test]
fn newer_exact_publication_wins_against_old_service_attempt() {
    reset(1, false, false);
    assert_eq!(wake_due(PUBLISHED), 1);
    let guard = NativeServiceGuard::enter().expect("vacant native service guard");
    // Simulate the actual publish helper on a newer exact batch owner during the
    // outer attempt. No guest effects or fabricated terminal ACK are involved.
    NOW.store(PUBLISHED + 1, Ordering::Relaxed);
    writable_fs::install_fixture(1, false, false);
    assert_eq!(wake_due(PUBLISHED + 1), 0, "owner is still in its dispatch");
    drop(guard);
    assert_eq!(selected(), Some(PUBLISHED + 1));
    assert_eq!(wake_due(PUBLISHED + 1), 1);
}

#[test]
fn pending_foreground_slot_keeps_batch_demand_until_outer_settlement() {
    reset(1, false, false);
    unsafe { PENDING = Some(()); }
    assert_eq!(selected(), None);
    assert_eq!(wake_due(PUBLISHED), 0);
    let guard = NativeServiceGuard::enter().expect("vacant native service guard");
    unsafe { PENDING = None; }
    drop(guard);
    assert_eq!(selected(), Some(PUBLISHED + MOUNTED_RETRY_DELAY_100NS));
}
"#;
