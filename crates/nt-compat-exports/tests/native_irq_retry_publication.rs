//! #637: retained IRQ retry deadlines must belong to the current pending publication.
//! Execute native latch/drain/selector and the actual retry timer fanout, using the real
//! CoalescedRetryWake. Native event servicing and the monotonic clock are controlled sinks.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const RETRY: &str = include_str!("../../nt-time/src/deferred_work.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0;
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
    panic!("unterminated {marker}");
}

#[test]
fn native_irq_retry_publication_and_notification_are_not_reused() {
    let retry = &RETRY[..RETRY.find("/// Diagnostic cohort only;").unwrap()];
    let badge = block(MAIN, "pub(crate) const fn hosted_irq_lines_from_badge(");
    let timer_badge = block(MAIN, "pub(crate) const fn badge_has_delay_timer(");
    let timer_fanout = block(MAIN, "unsafe fn timer_retry_wake_due(");
    let latch = block(DRIVER, "pub(crate) fn latch_hosted_irq_badge(");
    let latch_events = block(DRIVER, "fn latch_pending_hosted_irq_events(");
    let bitmap_pending = block(DRIVER, "fn hosted_irq_bitmap_pending(");
    let active_pending = block(DRIVER, "fn hosted_irq_active_dma_gate_pending(");
    let irq_due = block(DRIVER, "unsafe fn active_dma_gate_irq_due(");
    let irq_deadline = block(DRIVER, "unsafe fn active_dma_gate_irq_next_deadline(");
    let irq_wake = block(DRIVER, "unsafe fn active_dma_gate_irq_wake_due(");
    let pending = block(DRIVER, "pub(crate) fn hosted_irq_work_due(");
    let deadline = block(DRIVER, "pub(crate) fn hosted_irq_retry_next_deadline(");
    let drain = block(DRIVER, "unsafe fn drain_pending_hosted_irqs_snapshot(");
    let drain_entry = block(DRIVER, "pub(crate) unsafe fn drain_pending_hosted_irqs(");
    // The current source does not have a timer wake hook. Include its actual body after
    // implementation; the fanout's macro below exercises it only if wired into the timer.
    let wake = DRIVER.contains("fn hosted_irq_retry_wake_due(")
        .then(|| block(DRIVER, "pub(crate) fn hosted_irq_retry_wake_due(")).unwrap_or("");
    let interval = DRIVER.lines().find(|line| line.starts_with("const HOSTED_IRQ_RETRY_INTERVAL_100NS:")).unwrap();
    let badge_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-component-suspension/src/badge.rs");
    let fixture = format!("{SUPPORT}\n#[path={badge_path:?}] mod badge;\n\
        mod nt_time {{ {retry} }}\n{badge}\n{timer_badge}\n\
        mod driver_launch {{ use super::*; {DRIVER_SUPPORT}\n{interval}\n{latch}\n{latch_events}\n{bitmap_pending}\n{active_pending}\n{irq_due}\n{irq_deadline}\n{irq_wake}\n{pending}\n{deadline}\n{wake}\n{drain}\n{drain_entry}\n}}\n\
        {timer_fanout}\n{CASES}");
    let dir = std::env::temp_dir().join(format!("nt-irq-retry-publication-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "IRQ retry fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "IRQ retry publication fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
const COMPOSITE_SEND_ERROR_BADGE: u64 = u64::MAX;
const DELAY_TIMER_BADGE: u64 = badge::TIMER_BADGE;
const HOSTED_IRQ_EVENT_BADGE: u64 = badge::IRQ_BADGE;
const HOSTED_IRQ_EVENT_BADGE_MASK: u64 = badge::ENDPOINT_BADGE_MAX;
static NOW: AtomicU64 = AtomicU64::new(0);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Acquire) }
fn set_now(now: u64) { NOW.store(now, Ordering::Release); }
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn print_hex(_: u32) {}
// The actual production fanout is present; retain just this owner's notification effect.
// Unrelated timer sources do not run in this fixture.
macro_rules! subdrain {
    ($source:expr, driver_launch::hosted_irq_retry_wake_due($now:expr)) => {
        driver_launch::hosted_irq_retry_wake_due($now)
    };
    ($source:expr, $body:expr) => { 0u64 };
}
"#;

const DRIVER_SUPPORT: &str = r#"
static HOSTED_IRQ_NOTIFICATION_EPOCH: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_PENDING_EVENTS: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_EVENTS_RECEIVED: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_EVENTS_DEFERRED_BUSY: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_BITMAP_RETRY_WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
static HOSTED_IRQ_SERVICE_TRACE: Trace = Trace;
struct Trace;
impl Trace { fn record(&self, _: u64) -> bool { false } }
struct Status;
impl Status { fn raw(&self) -> i32 { -1 } }
enum HostedIrqServiceOutcome { Serviced(u64), DeferredBusy, Parked }
// #819 adds independent retained DMA gate rows. This fixture exercises the physical
// bitmap publication with those other owner tables empty, on either side of that merge.
struct ActiveDmaGateIrq { due_100ns: u64, retry_notified: bool }
static mut ACTIVE_DMA_GATE_IRQS: Vec<ActiveDmaGateIrq> = Vec::new();
unsafe fn poll_active_dma_gate_irqs() -> u64 { 0 }
mod hosted_irq_broker {
    pub(super) unsafe fn active_dma_gate_dpc_pending() -> bool { false }
    pub(super) unsafe fn active_dma_gate_dpc_due(_: u64) -> bool { false }
    pub(super) unsafe fn active_dma_gate_dpc_next_deadline() -> Option<u64> { None }
    pub(super) unsafe fn active_dma_gate_dpc_wake_due(_: u64) -> u64 { 0 }
    pub(super) unsafe fn poll_active_dma_gate_dpcs() -> u64 { 0 }
}
static BUSY_BITS: AtomicU64 = AtomicU64::new(0);
static SERVICE_CALLS: AtomicU64 = AtomicU64::new(0);
static NESTED_BADGE: AtomicU64 = AtomicU64::new(0);
static NESTED_NOW: AtomicU64 = AtomicU64::new(0);
unsafe fn service_hosted_irq_event(event: u8) -> Result<HostedIrqServiceOutcome, Status> {
    SERVICE_CALLS.fetch_add(1, Ordering::Relaxed);
    let nested = NESTED_BADGE.swap(0, Ordering::AcqRel);
    if nested != 0 {
        set_now(NESTED_NOW.load(Ordering::Relaxed));
        latch_hosted_irq_badge(nested);
    }
    if BUSY_BITS.load(Ordering::Relaxed) & (1u64 << event) != 0 {
        Ok(HostedIrqServiceOutcome::DeferredBusy)
    } else { Ok(HostedIrqServiceOutcome::Serviced(1)) }
}
fn trace_hosted_irq_line_outcome(_: u8, _: &[u8], _: u64, _: bool) {}
pub fn pending_bits() -> u64 { HOSTED_IRQ_PENDING_EVENTS.load(Ordering::Acquire) }
pub fn calls() -> u64 { SERVICE_CALLS.load(Ordering::Relaxed) }
pub fn retry_interval() -> u64 { HOSTED_IRQ_RETRY_INTERVAL_100NS }
pub fn publication() -> Option<(u64, u64)> {
    HOSTED_IRQ_BITMAP_RETRY_WAKE.pending_publication(hosted_irq_bitmap_pending())
}
pub fn busy(bits: u64) { BUSY_BITS.store(bits, Ordering::Relaxed); }
pub fn inject_during_outer(badge: u64, now: u64) {
    NESTED_NOW.store(now, Ordering::Relaxed);
    NESTED_BADGE.store(badge, Ordering::Release);
}
pub fn reset() {
    HOSTED_IRQ_PENDING_EVENTS.store(0, Ordering::Release);
    HOSTED_IRQ_BITMAP_RETRY_WAKE.publish(0);
    SERVICE_CALLS.store(0, Ordering::Relaxed);
    BUSY_BITS.store(0, Ordering::Relaxed);
    NESTED_BADGE.store(0, Ordering::Release);
}
"#;

const CASES: &str = r#"
use driver_launch::*;
const FIRST: u64 = 1 << 2;
const SECOND: u64 = 1 << 5;
fn latch(bits: u64, now: u64) {
    set_now(now);
    assert_eq!(latch_hosted_irq_badge(HOSTED_IRQ_EVENT_BADGE | bits), bits);
}
unsafe fn deferred(now: u64) -> u64 {
    reset();
    busy(FIRST);
    latch(FIRST, now);
    assert_eq!(drain_pending_hosted_irqs(), 0);
    assert_eq!(pending_bits(), FIRST);
    let due = now + retry_interval();
    assert_eq!(hosted_irq_retry_next_deadline(), Some(due));
    due
}
#[test]
fn fresh_irq_latches_a_current_deadline_without_prior_retry() {
    reset();
    latch(FIRST, 700_000);
    assert_eq!(hosted_irq_retry_next_deadline(), Some(700_000));
    assert_eq!(pending_bits(), FIRST);
}
#[test]
fn completed_retry_cannot_supply_deadline_to_a_later_badge() {
    unsafe {
        let due = deferred(1000);
        busy(0);
        set_now(due);
        assert_eq!(drain_pending_hosted_irqs(), 1);
        assert_eq!(pending_bits(), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), None);
        let later = due + 1_500_000_000;
        latch(SECOND, later);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(later),
            "new pending IRQ must not revive a deadline from a completed older retry");
    }
}
#[test]
fn timer_notifies_once_without_consuming_physical_pending_owner() {
    unsafe {
        let due = deferred(1000);
        let before = calls();
        assert_eq!(timer_retry_wake_due(due - 1), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(due));
        assert_eq!(timer_retry_wake_due(due), 1);
        assert_eq!(hosted_irq_retry_next_deadline(), None);
        assert_eq!(timer_retry_wake_due(due + 1), 0);
        assert_eq!(pending_bits(), FIRST);
        assert_eq!(calls(), before, "timer cannot enter or ACK a physical IRQ");
        set_now(due + 1);
        assert_eq!(drain_pending_hosted_irqs(), 0);
        let retry = due + 1 + retry_interval();
        assert_eq!(hosted_irq_retry_next_deadline(), Some(retry));
        assert_eq!(timer_retry_wake_due(retry), 1);
    }
}
#[test]
fn duplicate_pending_badge_keeps_existing_retry_publication() {
    unsafe {
        let due = deferred(1000);
        let before = publication();
        latch(FIRST, 1001);
        assert_eq!(pending_bits(), FIRST);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(due));
        assert_eq!(publication(), before);
    }
}
#[test]
fn earlier_nested_irq_is_not_postponed_by_deferred_outer_retry() {
    unsafe {
        reset();
        busy(FIRST);
        latch(FIRST, 1000);
        inject_during_outer(HOSTED_IRQ_EVENT_BADGE | SECOND, 1001);
        assert_eq!(drain_pending_hosted_irqs(), 0);
        assert_eq!(pending_bits(), FIRST | SECOND);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(1001),
            "a later retry publication cannot replace a newly latched earlier IRQ");
    }
}
#[test]
fn future_bitmap_is_retained_without_yield_or_busy_scan_until_new_earlier_bit() {
    unsafe {
        let due = deferred(1000);
        let before = calls();
        set_now(due - 1);
        assert!(!hosted_irq_work_due());
        assert_eq!(drain_pending_hosted_irqs(), 0);
        assert_eq!(calls(), before);
        assert_eq!(pending_bits(), FIRST);
        latch(SECOND, due - 1);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(due - 1));
        assert!(hosted_irq_work_due());
        assert_eq!(drain_pending_hosted_irqs(), 1);
        assert_eq!(pending_bits(), FIRST);
        assert_eq!(hosted_irq_retry_next_deadline(), Some(due - 1 + retry_interval()));
    }
}
#[test]
fn timer_only_badge_does_not_create_physical_work() {
    unsafe {
        reset();
        set_now(1000);
        assert_eq!(latch_hosted_irq_badge(DELAY_TIMER_BADGE), 0);
        assert_eq!(pending_bits(), 0);
        assert_eq!(hosted_irq_retry_next_deadline(), None);
        assert_eq!(timer_retry_wake_due(1000), 0);
        assert_eq!(calls(), 0);
    }
}
"#;
