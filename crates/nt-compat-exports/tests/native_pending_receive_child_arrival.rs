//! #710: a pass that starts with a selected Receive child pending admits only that child. Root
//! maintenance runs provider work (root restores, the receive boundary, outer resumes, the
//! running lane) before it samples that guard, and a provider's win32k receive there selects
//! the child after the turn's event was received. The final arm still admitted `lp.msg` as the
//! child: a timer's badge has no hosted binding (`expect` panicked) and an unrelated Call is
//! not the child (`assert` panicked).
//!
//! Compile the production arrival handler with only its ingress effects mocked.

use std::process::Command;

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const ADMISSION: &str =
    include_str!("../../../components/ntos-executive/src/executor/admission.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const POLICY: &str = include_str!("../../nt-user-host/src/pending_receive_child.rs");

/// One function, from its declaration to its closing brace at `indent`.
fn function(source: &str, declaration: &str, indent: &str) -> String {
    let start = source
        .find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}`"));
    let close = format!("\n{indent}}}\n");
    let end = source[start..].find(&close).expect("end of function") + start + close.len();
    source[start..end].to_string()
}

#[test]
fn the_pending_child_arm_never_admits_a_non_child_arrival() {
    let guarded = MAINTENANCE
        .find("    } else if let Some(action) = crate::native_image_pagein_work::receive_child_root_action(")
        .expect("the page-in arm");
    let tail = &MAINTENANCE[guarded..];
    let last = tail.rfind("    } else {\n").expect("the final arm");
    let arm = &tail[last..tail[last..].find("\n    }\n").unwrap() + last];
    assert!(
        !arm.contains(".expect(") && !arm.contains("assert!("),
        "the final arm admits the current arrival as the pending child and panics otherwise:\n{arm}"
    );
    assert!(
        arm.contains("lp.pending_receive_child_arrival(rescan)?"),
        "the final arm classifies the arrival"
    );
}

/// #727 7g: every service-loop site that gives its current Call back uses the one rule, so a
/// refusal rejects that Call or stops under a receipt. It never panics the root.
#[test]
fn a_refused_return_never_panics_the_root() {
    for (name, source) in [("maintenance", MAINTENANCE), ("admission", ADMISSION)] {
        assert!(!source.contains("defer_hosted_delivery("),
            "{name} returns its current Call through return_current_call");
        assert!(source.contains("return_current_call("), "{name}");
    }
    for source in [MAINTENANCE, ADMISSION, FLOW] {
        for (at, _) in source.match_indices("return_current_call(") {
            let call = &source[at..source[at..].find(';').unwrap() + at];
            assert!(!call.contains(".expect(") && !call.contains(".unwrap("), "{call}");
        }
    }
}

#[test]
fn a_non_child_arrival_is_handled_then_the_root_receives_again() {
    let policy: String = POLICY
        .lines()
        .filter(|line| !line.starts_with("//!") && !line.starts_with("use crate::"))
        .map(|line| format!("{line}\n"))
        .collect();
    let method = function(
        FLOW,
        "    pub(super) unsafe fn pending_receive_child_arrival(",
        "    ",
    )
    .replacen("pub(super) unsafe fn", "unsafe fn", 1);
    let event = function(FLOW, "pub(super) unsafe fn receive_child_root_event(", "").replacen(
        "pub(super) unsafe fn",
        "unsafe fn",
        1,
    );
    let give_back = function(FLOW, "pub(super) unsafe fn return_current_call(", "").replacen(
        "pub(super) unsafe fn",
        "unsafe fn",
        1,
    );
    let fixture = format!(
        "{SUPPORT}\n{give_back}\nmod nt_user_host {{\n pub mod receive_stop_receipt {{ pub use crate::Receipt as ReceiveStopReceipt; }}\n pub mod receive_child_pagein {{ pub use crate::ReceiveChildRootEvent; }}\n pub mod pending_receive_child {{\n use crate::ReceiveChildRootEvent;\n{policy}\n }}\n}}\nimpl LoopState<'_> {{\n{method}}}\n{event}\n{CASES}"
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-pending-receive-child-{}-{}",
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
        "pending child fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "pending child regression:\n{}{}",
        stdout,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 6 passed"),
        "every case ran:\n{stdout}"
    );
}

const SUPPORT: &str = r##"
use std::cell::RefCell;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};

const TIMER_BADGE: u64 = 1 << 63;
const IRQ_BADGE: u64 = 1 << 62;
const CHILD_BADGE: u64 = 48;
const CALL_BADGE: u64 = 47;
const REPLY: u64 = 9;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveChildRootEvent { Notification, SelectedChild, Unrelated }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Turn { Next, Exit }

pub struct World { pub effects: Vec<String>, pub defer_ok: bool, pub untouched: bool }
thread_local! {
    pub static WORLD: RefCell<World> = RefCell::new(World { effects: Vec::new(), defer_ok: true, untouched: false });
}
fn effect(what: String) { WORLD.with(|world| world.borrow_mut().effects.push(what)); }

pub struct Local { pub reply_main_slot: AtomicU64 }
static LOCAL: Local = Local { reply_main_slot: AtomicU64::new(REPLY) };
fn local() -> &'static Local { &LOCAL }

fn trace_handback_refusal(_: &[u8], _: u64, _: bool) {}
fn badge_has_delay_timer(badge: u64) -> bool { badge == TIMER_BADGE }
fn hosted_irq_lines_from_badge(badge: u64) -> u64 { u64::from(badge == IRQ_BADGE) }
/// A notification badge has no hosted binding.
unsafe fn hosted_ingress_binding(badge: u64) -> Option<u64> {
    (badge != TIMER_BADGE && badge != IRQ_BADGE).then_some(badge)
}

#[derive(Debug)]
pub struct HostedThreadRuntime(u64);
impl HostedThreadRuntime { fn binding(&self) -> u64 { self.0 } }
pub struct ExecNtHandler;
impl ExecNtHandler {
    fn admit_hosted_thread_ingress(&self, badge: u64) -> Result<HostedThreadRuntime, ()> {
        effect(format!("admit {badge}"));
        hosted_ingress_binding_safe(badge).map(HostedThreadRuntime).ok_or(())
    }
}
fn hosted_ingress_binding_safe(badge: u64) -> Option<u64> { unsafe { hosted_ingress_binding(badge) } }
pub struct Message { pub badge: u64, pub mi: u64, pub m0: u64, pub m1: u64, pub m2: u64, pub m3: u64 }
pub struct Ingress { pub fault_ep: u64 }
#[derive(Default)]
pub struct LoopExit { pub stop: u64, pub stop_ssn: u64, pub reason: Option<&'static [u8]> }
impl LoopExit {
    fn record(&mut self, reason: &'static [u8]) { self.reason = Some(reason); }
    fn record_receive_stop(&mut self, _: Receipt) { self.reason = Some(b"receipt"); }
}
pub struct Receipt;
pub struct LoopState<'a> { pub msg: Message, pub ingress: Ingress, pub exit: LoopExit, pub handler: &'a mut ExecNtHandler }
impl LoopState<'_> {
    unsafe fn reject_hosted_ingress(&mut self) -> Turn { effect("reject".into()); Turn::Exit }
}
unsafe fn reject_hosted_ingress(_: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: &mut Message)
    -> Turn { effect("reject".into()); Turn::Next }
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: Self = Self; pub fn raw(self) -> i32 { 0xc00000e8u32 as i32 } }
}
pub mod runtime {
    pub unsafe fn receive_child_is_current(binding: u64, reply: u64) -> bool {
        binding == crate::CHILD_BADGE && reply == crate::REPLY
    }
    pub unsafe fn defer_hosted_delivery(reply: u64, badge: u64) -> Result<(), ()> {
        crate::effect(format!("defer {badge}"));
        assert_eq!(reply, crate::REPLY);
        if crate::WORLD.with(|world| world.borrow().defer_ok) { Ok(()) } else { Err(()) }
    }
    pub struct DeliveredCallWitness(u64);
    pub unsafe fn witness_delivered_badge(badge: u64) -> Option<DeliveredCallWitness> {
        crate::effect(format!("witness {badge}"));
        Some(DeliveredCallWitness(badge))
    }
    pub unsafe fn delivered_call_left_untouched(witness: &DeliveredCallWitness) -> bool {
        crate::effect(format!("untouched? {}", witness.0));
        crate::WORLD.with(|world| world.borrow().untouched)
    }
}
pub mod spawn_hosts {
    pub mod shared_ingress { pub mod owner { pub use crate::runtime; } }
    pub unsafe fn pump_handle_executive_event_badge(badge: u64) -> (bool, bool, bool) {
        crate::effect(format!("latch {badge}"));
        (true, badge == crate::TIMER_BADGE, badge == crate::IRQ_BADGE)
    }
}
unsafe fn receive(
    _: &mut Ingress, _: &mut ExecNtHandler, _: &mut LoopExit, _: u64,
    reply: impl FnOnce() -> u64,
) -> ControlFlow<Turn, (u64, u64, u64, u64, u64, u64)> {
    effect(format!("receive {}", reply()));
    ControlFlow::Continue((CHILD_BADGE, 0, 0, 0, 0, 0))
}
"##;

const CASES: &str = r##"
mod cases {
    use super::*;

    fn arrive(badge: u64, rescan: bool, defer_ok: bool)
        -> (ControlFlow<Turn, u64>, u64, Option<&'static [u8]>, Vec<String>)
    {
        arrive_untouched(badge, rescan, defer_ok, false)
    }

    fn arrive_untouched(badge: u64, rescan: bool, defer_ok: bool, untouched: bool)
        -> (ControlFlow<Turn, u64>, u64, Option<&'static [u8]>, Vec<String>)
    {
        WORLD.with(|world| *world.borrow_mut() = World { effects: Vec::new(), defer_ok, untouched });
        let mut handler = ExecNtHandler;
        let mut lp = LoopState {
            msg: Message { badge, mi: 0, m0: 0, m1: 0, m2: 0, m3: 0 },
            ingress: Ingress { fault_ep: 3 },
            exit: LoopExit::default(),
            handler: &mut handler,
        };
        let flow = match unsafe { lp.pending_receive_child_arrival(rescan) } {
            ControlFlow::Continue(child) => ControlFlow::Continue(child.binding()),
            ControlFlow::Break(turn) => ControlFlow::Break(turn),
        };
        let effects = WORLD.with(|world| std::mem::take(&mut world.borrow_mut().effects));
        (flow, lp.msg.badge, lp.exit.reason, effects)
    }

    #[test]
    fn the_selected_child_is_admitted_alone() {
        let (flow, _, reason, effects) = arrive(CHILD_BADGE, false, true);
        assert_eq!(flow, ControlFlow::Continue(CHILD_BADGE));
        assert_eq!((reason, effects), (None, vec![format!("admit {CHILD_BADGE}")]));
    }

    #[test]
    fn a_notification_is_latched_then_the_child_is_received() {
        for badge in [TIMER_BADGE, IRQ_BADGE] {
            let (flow, next, reason, effects) = arrive(badge, false, true);
            assert_eq!(flow, ControlFlow::Break(Turn::Next), "{badge}");
            assert_eq!(effects, [format!("latch {badge}"), format!("receive {REPLY}")],
                "a notification was admitted as the pending Receive child");
            assert_eq!((next, reason), (CHILD_BADGE, None));
        }
    }

    #[test]
    fn an_unrelated_call_returns_to_its_row_then_the_child_is_received() {
        let (flow, next, reason, effects) = arrive(CALL_BADGE, false, true);
        assert_eq!(flow, ControlFlow::Break(Turn::Next));
        assert_eq!(effects, [format!("witness {CALL_BADGE}"), format!("defer {CALL_BADGE}"),
            format!("receive {REPLY}")],
            "an unrelated Call ran while the Receive child was pending");
        assert_eq!((next, reason), (CHILD_BADGE, None));
    }

    #[test]
    fn a_refused_return_with_a_partial_effect_stops_without_receiving_over_the_call() {
        let (flow, _, reason, effects) = arrive(CALL_BADGE, false, false);
        assert_eq!(flow, ControlFlow::Break(Turn::Exit));
        assert_eq!(reason, Some(&b"receive-child-unrelated-defer"[..]));
        assert_eq!(effects, [format!("witness {CALL_BADGE}"), format!("defer {CALL_BADGE}"),
            format!("untouched? {CALL_BADGE}")]);
    }

    /// #382 S4e: a refused return that provably left the Call untouched rejects that one
    /// Call; the loop goes on and the pending child is still received first.
    #[test]
    fn a_refused_return_of_an_untouched_call_rejects_only_that_call() {
        let (flow, _, reason, effects) = arrive_untouched(CALL_BADGE, false, false, true);
        assert_eq!(flow, ControlFlow::Break(Turn::Next), "the rejection's own turn ends this one");
        assert_eq!(reason, None, "an untouched refused Call stopped the loop");
        assert_eq!(effects, [format!("witness {CALL_BADGE}"), format!("defer {CALL_BADGE}"),
            format!("untouched? {CALL_BADGE}"), "reject".to_string()]);
    }

    #[test]
    fn a_rescan_receives_without_handling_its_consumed_message() {
        for badge in [TIMER_BADGE, CALL_BADGE, CHILD_BADGE] {
            let (flow, _, reason, effects) = arrive(badge, true, true);
            assert_eq!(flow, ControlFlow::Break(Turn::Next));
            assert_eq!((reason, effects), (None, vec![format!("receive {REPLY}")]), "{badge}");
        }
    }
}
"##;
