//! An interrupt-lane exchange only records a timer tick and acknowledges its one-shot. A pump
//! receive that then blocks must deliver the tick first: with the shot spent, no timer wakes it.

use std::process::Command;

const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const HOSTS: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("no {signature}"));
    let end = source[start..].find("\n}\n").expect("end of function") + 3;
    &source[start..start + end]
}

#[test]
fn a_tick_recorded_by_an_exchange_arms_the_next_shot_before_the_pump_blocks() {
    let program = format!(
        "{STAND_INS}\n{}\n{}\n{}\n{CASES}",
        function(HOSTS, "unsafe fn hosted_irq_exchange_event("),
        function(SERVICE, "pub(crate) unsafe fn drain_nested_pump_timer_delivery("),
        function(PUMP, "unsafe fn deliver_recorded_timer_tick("),
    );
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let source = dir.join("pump_recorded_timer_tick.rs");
    let binary = dir.join("pump_recorded_timer_tick");
    std::fs::write(&source, program).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "-o"])
        .args([&binary, &source])
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
}

#[test]
fn the_receive_delivers_it_after_its_nested_work_and_before_it_blocks() {
    let receive = function(PUMP, "pub(super) unsafe fn receive(");
    let at = |text: &str| receive.find(text).unwrap_or_else(|| panic!("no {text}"));
    let deliver = at("if deliver_recorded_timer_tick(blocking, off_member) {\n            continue;");
    assert!(at("nested_root_progress_pass(") < deliver);
    assert!(at("redrive_nested_hosted_file_work()") < deliver);
    assert!(at("service_autonomous_scoped(") < deliver);
    assert!(deliver < at("arm_nested_registry_retry_before_receive()"));
    assert!(deliver < at("receive_or_park("));
}

const STAND_INS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
static DELAY_TIMER_TICKS_PENDING: AtomicU64 = AtomicU64::new(0);
static PUMP_TIMER_TICKS_ABSORBED: AtomicU64 = AtomicU64::new(0);
static PUMP_TIMER_TICKS_DRAINED: AtomicU64 = AtomicU64::new(0);
static SERVICE_DELAY_NESTED_DRAINS: AtomicU64 = AtomicU64::new(0);
static DELAY_TIMER_HANDLER: AtomicU64 = AtomicU64::new(1);
static SERVICE_DELAY_DRAIN_HANDLER: AtomicU64 = AtomicU64::new(0);
static SHOT: AtomicU64 = AtomicU64::new(1);
struct ExecNtHandler;
struct Gate;
impl Gate { fn try_enter(&self) -> Option<Gate> { Some(Gate) } }
static TIMER_DELIVERY_GATE: Gate = Gate;
fn badge_has_delay_timer(badge: u64) -> bool { badge == 1 }
unsafe fn delay_timer_nested_ack() { SHOT.store(0, Ordering::Relaxed); }
unsafe fn delay_timer_interrupt_claimed(_: &mut ExecNtHandler, _: &Gate) {
    SHOT.store(1, Ordering::Relaxed);
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
mod driver_launch { pub unsafe fn latch_hosted_irq_badge(_: u64) -> u64 { 0 } }
"#;

const CASES: &str = r#"
fn main() { unsafe {
    let mut handler = ExecNtHandler;
    let live = &mut handler as *mut ExecNtHandler as u64;
    let pending = || DELAY_TIMER_TICKS_PENDING.load(Ordering::Relaxed);
    let armed = || SHOT.load(Ordering::Relaxed) == 1;

    // Nothing recorded: the receive goes on to block.
    SERVICE_DELAY_DRAIN_HANDLER.store(live, Ordering::Relaxed);
    assert!(!deliver_recorded_timer_tick(true, true));

    // Recorded during an exchange: the shot is spent until the tick is delivered.
    assert!(hosted_irq_exchange_event(1));
    assert!(!armed() && pending() == 1);
    // A probe returns to its caller, and root serves a driver turn's timers itself.
    assert!(!deliver_recorded_timer_tick(false, true));
    assert!(!deliver_recorded_timer_tick(true, false));
    assert!(!armed() && pending() == 1);
    assert!(deliver_recorded_timer_tick(true, true));
    assert!(armed() && pending() == 0);
    assert!(!deliver_recorded_timer_tick(true, true));

    // Before the handler is live the bootstrap owner keeps the tick.
    SERVICE_DELAY_DRAIN_HANDLER.store(0, Ordering::Relaxed);
    assert!(hosted_irq_exchange_event(1));
    assert!(!deliver_recorded_timer_tick(true, true));
    assert!(pending() == 1);
} }
"#;
