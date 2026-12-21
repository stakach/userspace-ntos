//! #637: the independently retained DMA gate ISR and DPC owners must expose their
//! earliest outstanding deadline. Execute their native retention/poll functions and
//! the canonical source33 selector with the real nt-time coalesced wake.
//!
//! Reuse the existing line/rundown and DPC fixtures' external worker/terminal boundaries;
//! the tables, insertions, traversal, requeue, and deadline selection are production code.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const BROKER: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
const ISR_FIXTURE: &str = include_str!("native_dma_gate_irq_line.rs");
const DPC_FIXTURE: &str = include_str!("native_irq_class_dpc_retention_fixture.rs.txt");
const RETRY: &str = include_str!("../../nt-time/src/deferred_work.rs");

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let end = source[start..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[start..start + end]
}

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let end = start + source[start..].find("\n}").expect("function terminator") + 2;
    &source[start..end]
}

#[test]
fn source33_deadline_follows_all_live_irq_dma_gate_owners() {
    let retry = &RETRY[..RETRY.find("/// Diagnostic cohort only;").unwrap()];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let isr_support = section(ISR_FIXTURE, "const SUPPORT: &str = r#\"", "\n\"#;")
        .strip_prefix("const SUPPORT: &str = r#\"").unwrap();
    let isr_helpers = section(ISR_FIXTURE, "unsafe fn reset() {", "\n#[test]\nfn root_line_release_recontend");

    // Keep the real DPC table in a child of the ISR's broker stub. The shared global
    // wake and hardware gate are exactly the same objects for both actual poll bodies.
    let mut dpc = DPC_FIXTURE
        .replace("use allocation_gate::{AllocationGate, AllocationOwnerStamp};", "use crate::allocation_gate::{self, AllocationOwnerStamp};")
        .replace("mod nt_kernel_exec {\n    pub fn take_next_retained_interrupt_row<T>(rows: &mut Vec<T>) -> Option<T> {\n        if rows.is_empty() { None } else { Some(rows.remove(0)) }\n    }\n}", "use crate::nt_kernel_exec;")
        .replace("static NOW: AtomicU64 = AtomicU64::new(100);", "")
        .replace("static HOSTED_DMA_ALLOCATION_GATE: AllocationGate = AllocationGate::new();", "use crate::GATE as HOSTED_DMA_ALLOCATION_GATE;")
        .replace("fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::SeqCst) }", "use crate::monotonic_time_100ns;")
        .replace("static mut ACTIVE_DMA_GATE_DPCS: Vec<ActiveDmaGateDpc> = Vec::new();", "")
        .replace("struct ActiveDmaGateDpc {\n    session: HostedIrqRootSession, activation: HostedDpcActivation, dispatch: Cursor, due_100ns: u64,\n    retry_notified: bool,\n}", "")
        .replace("unsafe fn reserve_quarantined_session() -> bool { true }", "unsafe fn reserve_quarantined_session() -> bool { !REFUSE_DPC_CAPACITY }")
        .replace("    NOW.store(100, Ordering::SeqCst);", "")
        // The original fixture has one physical lane. Each independent active row
        // here needs a distinct canonical lane, arena, cursor and activation.
        .replace("fn lane(self) -> u64 { 43 }", "fn lane(self) -> u64 { self.sequence }")
        .replace("lane: LANE, transaction: cursor.transaction()", "lane: dpc_lane(cursor.lane()), transaction: cursor.transaction()")
        .replace("fn lane_view_for_dpc_owner(_: HostedDpcOwner) -> Result<HostedIrqLaneView, nt_status::NtStatus> {\n    Ok(LANE)\n}",
            "fn dpc_lane(id: u64) -> HostedIrqLaneView { HostedIrqLaneView { identity: id, arena_va: 0x1000 * id } }\nfn lane_view_for_dpc_owner(owner: HostedDpcOwner) -> Result<HostedIrqLaneView, nt_status::NtStatus> { Ok(dpc_lane(owner.0)) }")
        .replace("activation.sequence == 21115 && OWNED.load(Ordering::SeqCst) == 1",
            "OWNED.load(Ordering::SeqCst) == 1 && unsafe { LIVE_ACTIVATIONS.contains(&activation) }")
        .replace("assert_eq!(activation.sequence, 21115);", "assert_eq!(activation.sequence, 21115);\n    let index = LIVE_ACTIVATIONS.iter().position(|live| *live == activation).expect(\"exact live DPC activation\");\n    LIVE_ACTIVATIONS.remove(index);");
    dpc.push_str(section(BROKER, "struct ActiveDmaGateDpc {", "\npub(super) unsafe fn reserve_quarantined_session("));
    dpc.push_str("\nimpl HostedIrqRootSession {\n");
    dpc.push_str(section(BROKER, "    unsafe fn resume_parked_service(", "    fn lane("));
    dpc.push_str(section(BROKER, "    fn parked_root_step_matches(", "    fn has_dpc_dispatch_grant("));
    dpc.push_str("\n}\n");
    dpc.push_str(section(BROKER, "unsafe fn dpc_session_owned(", "\n/// A fresh ISR"));
    dpc.push_str(section(BROKER, "unsafe fn settle_dpc_dispatch(", "\nunsafe fn finish_dpc_dispatch("));
    dpc.push_str(section(BROKER, "pub(super) unsafe fn poll_active_dma_gate_dpcs(", "\n/// Reconcile a bounded snapshot"));
    dpc.push_str(DPC_HELPERS);
    let isr_support = isr_support.replace(
        "}\nuse hosted_irq_broker::{HostedIrqGateWaitKey, HostedIrqParkedSession};",
        &format!("{DPC_WRAPPERS}\nmod dma_owner {{\n{dpc}\n}}\n}}\nuse hosted_irq_broker::{{HostedIrqGateWaitKey, HostedIrqParkedSession}};"));
    assert!(isr_support.contains("mod dma_owner {"));
    assert!(!isr_support.contains("struct RetryWake;"));
    let mut fixture = format!(
        "extern crate alloc;\n#[path={:?}] mod interrupt;\n#[path={:?}] mod interrupt_rundown;\n#[path={:?}] mod allocation_gate;\nmod nt_time {{\n{retry}\n}}\n{isr_support}\n",
        root.join("nt-kernel-exec/src/interrupt.rs"),
        root.join("nt-kernel-exec/src/interrupt_rundown.rs"),
        root.join("nt-dma-manager/src/allocation_gate.rs"),
    );
    fixture.push_str(section(DRIVER, "enum HostedIrqServiceOutcome {", "unsafe fn active_dma_gate_irq_still_owned("));
    fixture.push_str(section(DRIVER, "struct QuarantinedIrqDelivery {", "unsafe fn retain_walled_irq_delivery("));
    fixture.push_str(function(DRIVER, "enum HostedIrqConnectionDispatchOutcome {"));
    fixture.push('\n');
    for signature in [
        "unsafe fn record_hosted_irq_completed(",
        "unsafe fn active_dma_gate_irq_still_owned(",
        "unsafe fn quarantine_active_dma_gate_irq(",
        "unsafe fn poll_active_dma_gate_irqs(",
        "unsafe fn retain_active_dma_gate_irq(",
        "unsafe fn retain_walled_irq_delivery(",
        "unsafe fn defer_hosted_irq_line_delivery(",
        "unsafe fn complete_hosted_irq_connection_leases(",
        "unsafe fn mask_hosted_irq_line_terminal(",
        "unsafe fn abort_hosted_irq_line_delivery(",
        "unsafe fn quarantine_hosted_irq_delivery(",
        "unsafe fn drive_hosted_irq_scan(",
        "unsafe fn finish_hosted_irq_scan(",
        "fn hosted_irq_line_active(",
        "fn hosted_irq_connection_active(",
        "fn latch_pending_hosted_irq_events(",
        "fn hosted_irq_bitmap_pending(",
        "fn hosted_irq_active_dma_gate_pending(",
        "pub(crate) fn hosted_irq_work_due(",
        "pub(crate) fn hosted_irq_retry_next_deadline(",
        "pub(crate) fn hosted_irq_retry_wake_due(",
    ] {
        fixture.push_str(function(DRIVER, signature));
        fixture.push('\n');
    }
    fixture.push_str(isr_helpers);
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("nt-irq-active-deadlines-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "active IRQ deadline fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(&binary).args(["--test-threads=1", "retry_owner_"]).output().unwrap();
    assert!(ran.status.success(), "active IRQ deadline regression:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const DPC_WRAPPERS: &str = r#"
    pub unsafe fn active_dma_gate_dpc_pending() -> bool { dma_owner::active_dma_gate_dpc_pending() }
    pub unsafe fn active_dma_gate_dpc_due(now: u64) -> bool { dma_owner::active_dma_gate_dpc_due(now) }
    pub unsafe fn active_dma_gate_dpc_next_deadline() -> Option<u64> { dma_owner::active_dma_gate_dpc_next_deadline() }
    pub unsafe fn active_dma_gate_dpc_wake_due(now: u64) -> u64 { dma_owner::active_dma_gate_dpc_wake_due(now) }
    pub unsafe fn poll_active_dma_gate_dpcs() -> u64 { dma_owner::poll_active_dma_gate_dpcs() }
    pub unsafe fn refuse_dpc_capacity(refuse: bool) { dma_owner::refuse_capacity(refuse); }
    pub unsafe fn park_dpc(sequence: u64) -> u64 { dma_owner::park_dpc(sequence) }
    pub unsafe fn dpc_deadlines() -> Vec<u64> { dma_owner::dpc_deadlines() }
    pub unsafe fn dpc_lanes() -> Vec<(u64, u64, u64)> { dma_owner::dpc_lanes() }
    pub unsafe fn reset_dpc() { dma_owner::reset_dpc(); }
    pub fn dpc_terminals() -> u64 { dma_owner::dpc_terminals() }
"#;

const DPC_HELPERS: &str = r#"
static mut LIVE_ACTIVATIONS: Vec<HostedDpcActivation> = Vec::new();
static mut REFUSE_DPC_CAPACITY: bool = false;
pub(super) unsafe fn park_dpc(sequence: u64) -> u64 {
    let activation = activation(HostedDpcOwner(sequence));
    assert!(!LIVE_ACTIVATIONS.contains(&activation));
    LIVE_ACTIVATIONS.push(activation);
    let session = make_session(dma_step(sequence), Plan::Terminal);
    assert_eq!(settle_dpc_dispatch(session, activation, DISPATCH,
        Ok(HostedIrqDispatchDrive::Parked), None), Ok(HostedDpcRootDispatchOutcome::Parked));
    ACTIVE_DMA_GATE_DPCS.last().unwrap().due_100ns
}
pub(super) unsafe fn dpc_deadlines() -> Vec<u64> {
    ACTIVE_DMA_GATE_DPCS.iter().map(|row| row.due_100ns).collect()
}
pub(super) unsafe fn dpc_lanes() -> Vec<(u64, u64, u64)> {
    ACTIVE_DMA_GATE_DPCS.iter().map(|row| {
        let lane = row.session.lanes[0].lane;
        (row.activation.identity.owner.0, lane.identity, lane.arena_va)
    }).collect()
}
pub(super) unsafe fn reset_dpc() { reset(); LIVE_ACTIVATIONS.clear(); REFUSE_DPC_CAPACITY = false; }
pub(super) unsafe fn refuse_capacity(refuse: bool) { REFUSE_DPC_CAPACITY = refuse; }
pub(super) fn dpc_terminals() -> u64 { FINALIZERS.load(Ordering::SeqCst) }
"#;

const CASES: &str = r#"
unsafe fn reset_owners() {
    reset();
    hosted_irq_broker::reset_dpc();
    assert_eq!(hosted_irq_retry_next_deadline(), None);
}
unsafe fn irq_due() -> u64 { ACTIVE_DMA_GATE_IRQS.last().unwrap().due_100ns }

#[test]
fn retry_owner_later_dpc_publication_cannot_replace_earlier_isr() {
    unsafe {
        reset_owners();
        let _holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        let key = park_first_isr();
        let earlier = irq_due();
        NOW = 103;
        let later = hosted_irq_broker::park_dpc(215);
        assert!(earlier < later);
        assert_held(key);
        assert_eq!(hosted_irq_broker::dpc_deadlines(), vec![later]);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(earlier));
    }
}

#[test]
fn retry_owner_later_isr_publication_cannot_replace_earlier_dpc() {
    unsafe {
        reset_owners();
        let _holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        let earlier = hosted_irq_broker::park_dpc(215);
        NOW = 103;
        let key = park_first_isr();
        let later = irq_due();
        assert!(earlier < later);
        assert_held(key);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(earlier));
    }
}

#[test]
fn retry_owner_dpc_poll_preserves_earliest_due_without_entering_either_row() {
    unsafe {
        reset_owners();
        let _holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        let earlier = hosted_irq_broker::park_dpc(216);
        NOW = 104;
        let later = hosted_irq_broker::park_dpc(217);
        assert!(earlier < later);
        assert_eq!(hosted_irq_broker::dpc_lanes(), vec![(216, 216, 0x1000 * 216), (217, 217, 0x1000 * 217)]);
        // The independently retained rows expose the earliest deadline before polling.
        assert_eq!(hosted_irq_retry_next_deadline(), Some(earlier));
        NOW = 105;
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 0);
        assert_eq!(hosted_irq_broker::dpc_deadlines(), vec![earlier, later]);
        assert_eq!(hosted_irq_broker::dpc_lanes(), vec![(216, 216, 0x1000 * 216), (217, 217, 0x1000 * 217)]);
        assert_eq!(hosted_irq_broker::dpc_terminals(), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(earlier));
    }
}

#[test]
fn retry_owner_isr_poll_cannot_postpone_independently_retained_dpc() {
    unsafe {
        reset_owners();
        let _holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        let earlier = hosted_irq_broker::park_dpc(215);
        NOW = 103;
        let key = park_first_isr();
        let later = irq_due();
        assert!(earlier < later);
        NOW = 105;
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(earlier));
        assert_eq!(poll_active_dma_gate_irqs(), 0);
        assert_held(key);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(earlier));
    }
}

#[test]
fn retry_owner_terminal_dpc_removal_exposes_remaining_isr_deadline() {
    unsafe {
        reset_owners();
        let holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        let earlier = hosted_irq_broker::park_dpc(215);
        NOW = 103;
        let key = park_first_isr();
        let later = irq_due();
        NOW = 105;
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(earlier));
        drop(holder);
        NOW = earlier;
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 1);
        assert_eq!(hosted_irq_broker::dpc_terminals(), 1);
        assert!(hosted_irq_broker::dpc_deadlines().is_empty());
        assert_held(key);
        // At this owner boundary the removed DPC no longer has any retry authority.
        assert_eq!(hosted_irq_retry_next_deadline(), Some(later));
    }
}

#[test]
fn retry_owner_notifies_each_due_row_once_and_keeps_outer_readiness() {
    unsafe {
        reset_owners();
        let _holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        park_first_isr();
        let due = irq_due();
        assert_eq!(hosted_irq_broker::park_dpc(215), due);
        assert_eq!(hosted_irq_broker::park_dpc(216), due);
        NOW = due - 1;
        assert!(!hosted_irq_work_due());
        assert_eq!(hosted_irq_retry_wake_due(NOW), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(due));
        NOW = due;
        assert_eq!(hosted_irq_retry_wake_due(NOW), 3);
        assert_eq!(hosted_irq_retry_wake_due(NOW), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), None);
        assert!(hosted_irq_work_due());
        assert_eq!(RESUMES, 0);
        assert_eq!(hosted_irq_broker::dpc_terminals(), 0);
        assert_eq!(ACKS, 0);
        assert_eq!(poll_active_dma_gate_irqs(), 0);
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 0);
        let retry = due + HOSTED_IRQ_RETRY_INTERVAL_100NS;
        assert_eq!(irq_due(), retry);
        assert_eq!(hosted_irq_broker::dpc_deadlines(), vec![retry, retry]);
        assert!(!hosted_irq_work_due());
        assert_eq!(hosted_irq_retry_next_deadline(), Some(retry));
        NOW = retry;
        assert_eq!(hosted_irq_retry_wake_due(NOW), 3);
    }
}

#[test]
fn retry_owner_capacity_refusal_preserves_future_rows_and_rearms_due_rows() {
    unsafe {
        reset_owners();
        let _holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        let key = park_first_isr();
        let due = irq_due();
        assert_eq!(hosted_irq_broker::park_dpc(215), due);
        NOW = 104;
        let future = hosted_irq_broker::park_dpc(216);
        assert!(due < future);
        REFUSE_BROKER_CAPACITY = true;
        hosted_irq_broker::refuse_dpc_capacity(true);
        assert_eq!(poll_active_dma_gate_irqs(), 0);
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 0);
        assert_eq!(irq_due(), due);
        assert_eq!(hosted_irq_broker::dpc_deadlines(), vec![due, future]);
        NOW = due;
        assert_eq!(hosted_irq_retry_wake_due(NOW), 2);
        assert_eq!(poll_active_dma_gate_irqs(), 0);
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 0);
        let retry = due + HOSTED_IRQ_RETRY_INTERVAL_100NS;
        assert_eq!(irq_due(), retry);
        assert_eq!(hosted_irq_broker::dpc_deadlines(), vec![retry, future]);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(future));
        assert!(!hosted_irq_work_due());
        assert_held(key);
        assert_eq!(hosted_irq_broker::dpc_terminals(), 0);
        NOW = future;
        assert_eq!(hosted_irq_retry_wake_due(NOW), 1);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(retry));
    }
}

#[test]
fn retry_owner_no_deadline_after_last_terminal_rows() {
    unsafe {
        reset_owners();
        let holder = GATE.try_acquire(stamp(0x1000)).ok().unwrap();
        let earlier = hosted_irq_broker::park_dpc(215);
        NOW = 103;
        park_first_isr();
        let later = irq_due();
        assert!(earlier < later);
        drop(holder);
        NOW = later;
        assert_eq!(poll_active_dma_gate_irqs(), 1);
        assert_eq!(hosted_irq_broker::poll_active_dma_gate_dpcs(), 1);
        assert_eq!(hosted_irq_broker::dpc_terminals(), 1);
        assert_eq!(ACKS, 1);
        assert!(!hosted_irq_work_due());
        assert_eq!(hosted_irq_retry_next_deadline(), None);
    }
}
"#;
