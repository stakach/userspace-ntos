//! Exact published image HeaderPending reads must receive one early owner turn;
//! the independently scheduled Section metadata fallback remains authoritative.

use std::process::Command;

#[test]
fn exact_header_publication_before_fallback() {
    let source = include_str!("../../../components/ntos-executive/src/section_metadata_work.rs");
    let wake = include_str!("../../nt-time/src/deferred_work.rs")
        .split_once("/// Diagnostic cohort only;")
        .unwrap().0;
    let owners = source.split_once("fn has_work()").unwrap().1
        .split_once("/// Periodic read-only census").unwrap().0;
    let drive = source.split_once("pub(crate) fn wake_due(").unwrap().1
        .split_once("unsafe fn publish_data_section_work(").unwrap().0;
    let header = source.split_once("\n        Phase::HeaderPending { irp, length } => {").unwrap().1
        .split_once("\n        Phase::HeaderCopying {").unwrap().0;
    let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let completed = driver.split_once("pub(crate) struct HostedCompletedIrp {").unwrap().1
        .split_once("\n#[derive(Clone, Copy)]").unwrap().0;
    let lookup = driver.split_once("unsafe fn completed_irp_snapshot_exact(").unwrap().1
        .split_once("/// Observe an exact terminal fileless Device IRP").unwrap().0;
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let prepare = service.split_once("unsafe fn prepare_service_receive(").unwrap().1
        .split_once("/// CONNECT and HOOK own").unwrap().0;
    let refresh = if source.contains("fn refresh_published_header_wake(") {
        "mod section_metadata_work { pub(crate) use super::refresh_published_header_wake; }"
    } else {
        ""
    };

    // Compile the production owner loop, fallback clock, HeaderPending branch,
    // canonical completion lookup and ordinary root receive preparation.
    // Context entry, backend pump/snapshot and HeaderCopying are controlled sinks.
    let fixture = format!(
        "mod nt_time {{ {wake} }}\n{SUPPORT}\n         mod driver_launch {{ use super::*; pub(crate) use super::{{cancel_irp_if_pending, IO_MANAGER_COMPONENT_ID}}; pub(crate) mod hosted_file_capture {{ pub(crate) use super::super::Capture; }} #[derive(Clone, Copy)] pub(crate) struct HostedCompletedIrp {{ {completed}\n         unsafe fn completed_irp_snapshot_exact({lookup}\n}}\n         fn has_work(){owners}\npub(crate) fn wake_due({drive}\n         unsafe fn advance(_: &mut ExecNtHandler, work: &mut Work) -> Step {{\n             match work.phase {{ Phase::HeaderPending {{ irp, length }} => {{{header}\n             _ => Step::Wait }} }}\n         {refresh}\nunsafe fn prepare_service_receive({prepare}\n{CASES}"
    );
    let directory = std::env::temp_dir().join(format!("nt-header-published-wake-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "fixture compilation:\n{}", String::from_utf8_lossy(&built.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(result.status.success(), "native Section Header wake:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn same_timer_source_fans_out_both_exact_header_and_ordinary_demands() {
    let timer = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
    let main = include_str!("../../../components/ntos-executive/src/main.rs");
    assert!(timer.contains("(section_metadata_work::next_deadline(), DELAY_TIMER_SOURCE_SECTION_METADATA)"));
    assert!(main.contains("subdrain!(18, section_metadata_work::wake_due(now_100ns))"));
}

const SUPPORT: &str = include_str!("native_section_header_publication_fixture.rs.txt");
const CASES: &str = r#"
#[test]
fn exact_late_publication_arms_receive_and_selects_only_its_owner() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        redrive(&mut handler);
        assert!(attempted().is_empty());
        PUBLISHED = Some((IRP_B, terminal(2)));
        let fallback = WAKE.pending_publication(true);
        let before = LOOKUPS.load(Ordering::Acquire);
        assert_eq!(next_deadline(), Some(FALLBACK));
        assert_eq!(wake_due(EARLY), 0);
        assert_eq!(LOOKUPS.load(Ordering::Acquire), before, "timer must not borrow manager");
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(ARMED_DEADLINE.load(Ordering::Acquire), 0,
            "exact late HeaderPending terminal needs its own wake before fallback");
        assert!(attempted().is_empty(), "Receive preparation is observation only");
        assert_eq!(PUMPS.load(Ordering::Acquire), 0);
        assert_eq!(wake_due(EARLY), 1);
        assert_eq!(wake_due(EARLY), 0);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(wake_due(EARLY), 0, "refresh cannot re-notify an unchanged unclaimed publication");
        assert_eq!(WAKE.pending_publication(true), fallback, "early notification cannot consume ordinary fallback");
        redrive(&mut handler);
        assert_eq!(attempted(), vec![2, 2], "one exact turn observes terminal; next step reaches copy boundary");
        assert!(matches!(row(1).phase, Phase::HeaderCopying { irp: IRP_B, offset: 0, .. }));
        assert!(matches!(row(0).phase, Phase::HeaderPending { irp: IRP_A, .. }));
        assert_eq!(WAKE.pending_publication(true), fallback, "early redrive cannot postpone ordinary fallback");
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(next_deadline(), Some(FALLBACK));
        redrive(&mut handler);
        assert_eq!(attempted(), vec![2, 2], "a completed header must not replay early");
    }
}

#[test]
fn ordinary_maintenance_can_observe_exact_publication_before_fallback() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        PUBLISHED = Some((IRP_B, terminal(2)));
        let fallback = WAKE.pending_publication(true);
        redrive(&mut handler);
        assert_eq!(attempted(), vec![2, 2], "do not wait 100 ms for a published terminal");
        assert!(matches!(row(1).phase, Phase::HeaderCopying { irp: IRP_B, .. }));
        assert_eq!(WAKE.pending_publication(true), fallback);
    }
}

#[test]
fn foreign_terminal_identity_or_non_header_phase_cannot_wake() {
    unsafe {
        let mut handler = ExecNtHandler { pm: Pm };
        for wrong in [
            nt_io_manager::CompletedIrp { client_id: ClientId(0), ..terminal(2) },
            nt_io_manager::CompletedIrp { driver_id: IrpId(DRIVER + 1), ..terminal(2) },
            nt_io_manager::CompletedIrp { file_id: Some(IrpId(FILE_A)), ..terminal(2) },
            nt_io_manager::CompletedIrp { device_id: IrpId(DEVICE + 1), ..terminal(2) },
            nt_io_manager::CompletedIrp { requestor_tid: 1, ..terminal(2) },
            nt_io_manager::CompletedIrp { major: 4, ..terminal(2) },
        ] {
            reset();
            PUBLISHED = Some((IRP_B, wrong));
            assert!(prepare_service_receive(&mut handler));
            assert_eq!(next_deadline(), Some(FALLBACK));
            redrive(&mut handler);
            assert!(attempted().is_empty());
            assert_eq!(PUMPS.load(Ordering::Acquire), 0);
        }
        reset();
        PUBLISHED = Some((IrpId(IRP_B.raw() + (1 << 32)), terminal(2)));
        assert!(prepare_service_receive(&mut handler));
        redrive(&mut handler);
        assert!(attempted().is_empty(), "recycled IRP must not select old row");
        reset();
        PUBLISHED = Some((IRP_B, terminal(2)));
        row_mut(1).phase = Phase::Pending { irp: IRP_B, length: LENGTH };
        assert!(prepare_service_receive(&mut handler));
        redrive(&mut handler);
        assert!(attempted().is_empty());
        assert_eq!(next_deadline(), Some(FALLBACK));
    }
}

#[test]
fn held_or_exclusive_root_cannot_lookup_or_enter_header() {
    unsafe {
        let mut handler = ExecNtHandler { pm: Pm };
        for flag in [&HELD_OWNER, &ADD_DEVICE, &QUEUED_CALLBACK, &RECEIVE_CHILD] {
            reset();
            PUBLISHED = Some((IRP_B, terminal(2)));
            flag.store(true, Ordering::Release);
            assert!(prepare_service_receive(&mut handler));
            redrive(&mut handler);
            assert_eq!(next_deadline(), Some(FALLBACK));
            assert!(attempted().is_empty());
            assert_eq!(LOOKUPS.load(Ordering::Acquire), 0, "held owner forbids manager snapshot");
        }
    }
}

#[test]
fn no_effect_early_context_refusal_must_not_spin_or_move_other_deadline() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        PUBLISHED = Some((IRP_B, terminal(2)));
        CONTEXT_ALLOWED.store(false, Ordering::Release);
        let fallback = WAKE.pending_publication(true);
        assert!(prepare_service_receive(&mut handler));
        redrive(&mut handler);
        assert_eq!(attempted(), vec![2], "one exact early probe, even if context refuses entry");
        assert_eq!(PUMPS.load(Ordering::Acquire), 0);
        assert!(matches!(row(1).phase, Phase::HeaderPending { irp: IRP_B, .. }));
        redrive(&mut handler);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(attempted(), vec![2], "unchanged canonical completion cannot force repeated early turns");
        assert_eq!(WAKE.pending_publication(true), fallback);
        assert_eq!(next_deadline(), Some(FALLBACK));
        CONTEXT_ALLOWED.store(true, Ordering::Release);
        CLOCK.store(FALLBACK, Ordering::Release);
        assert_eq!(wake_due(FALLBACK), 1);
        redrive(&mut handler);
        assert_eq!(attempted(), vec![2, 1], "older ordinary fallback owner still runs first");
    }
}

#[test]
fn detached_completion_payload_cannot_be_materialized_by_readiness() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        PUBLISHED = Some((IRP_B, terminal(2)));
        DETACHED = Some(IRP_B);
        assert!(prepare_service_receive(&mut handler));
        redrive(&mut handler);
        assert_eq!(next_deadline(), Some(FALLBACK));
        assert!(attempted().is_empty(), "canonical early path requires canonical owner");
        assert_eq!(MATERIALIZATIONS.load(Ordering::Acquire), 0);
    }
}

#[test]
fn late_held_scope_revalidates_before_entering_latched_header() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        PUBLISHED = Some((IRP_B, terminal(2)));
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(wake_due(EARLY), 1);
        HELD_OWNER.store(true, Ordering::Release);
        let before = LOOKUPS.load(Ordering::Acquire);
        redrive(&mut handler);
        assert!(attempted().is_empty());
        assert_eq!(LOOKUPS.load(Ordering::Acquire), before);
        assert_eq!(next_deadline(), Some(FALLBACK));
        HELD_OWNER.store(false, Ordering::Release);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(wake_due(EARLY), 1, "newly eligible exact owner was not entered while held");
        redrive(&mut handler);
        assert_eq!(attempted(), vec![2, 2]);
    }
}

#[test]
fn simultaneous_due_fallback_and_header_keep_both_owner_turns() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        CLOCK.store(FALLBACK, Ordering::Release);
        PUBLISHED = Some((IRP_B, terminal(2)));
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(wake_due(FALLBACK), 1);
        assert_eq!(wake_due(FALLBACK), 0, "existing timer fanout receives one combined notification");
        redrive(&mut handler);
        assert_eq!(attempted(), vec![1], "ordinary due owner keeps its existing priority");
        let fallback = WAKE.pending_publication(true);
        assert!(prepare_service_receive(&mut handler));
        assert_eq!(wake_due(FALLBACK), 1, "header remains eligible after ordinary owner settles its turn");
        redrive(&mut handler);
        assert_eq!(attempted(), vec![1, 2, 2]);
        assert_eq!(WAKE.pending_publication(true), fallback);
    }
}

#[test]
fn spent_exact_probe_keeps_normal_retry_and_cannot_force_another_early_turn() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        PUBLISHED = Some((IRP_B, terminal(2)));
        row_mut(1).header_ready_probe = Some(IRP_B);
        let fallback = WAKE.pending_publication(true);
        assert!(prepare_service_receive(&mut handler));
        redrive(&mut handler);
        assert!(attempted().is_empty());
        assert_eq!(PUMPS.load(Ordering::Acquire), 0);
        assert_eq!(WAKE.pending_publication(true), fallback);
        assert_eq!(next_deadline(), Some(FALLBACK));
    }
}

#[test]
fn ordinary_fallback_still_polling_uncertain_header_without_publication() {
    unsafe {
        reset();
        let mut handler = ExecNtHandler { pm: Pm };
        CLOCK.store(FALLBACK, Ordering::Release);
        assert_eq!(wake_due(FALLBACK), 1);
        assert_eq!(wake_due(FALLBACK), 0);
        redrive(&mut handler);
        assert_eq!(attempted(), vec![1]);
        assert_eq!(PUMPS.load(Ordering::Acquire), 1);
        assert_eq!(next_deadline(), Some(FALLBACK + RETRY_DELAY));
        assert!(matches!(row(0).phase, Phase::HeaderPending { irp: IRP_A, .. }));
    }
}
"#;
