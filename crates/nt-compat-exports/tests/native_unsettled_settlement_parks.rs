//! #382 S2: a root settlement that did not settle parks; only Blocked stops the loop.
//!
//! Root maintenance settles three owners before a new provider may enter: suspended CONNECT
//! pumps, queued callbacks and suspended Hook/File pumps. Retained, AwaitingLocalChild and
//! RetryableRestore mean an exact owner still holds its Reply and waits for its next root
//! event, so the pass parks on that event, as the queued-callback settlement always did.
//! The CONNECT and Hook/File settlements stopped the whole OS for all three instead. Blocked
//! alone is a refusal and still stops the loop under its own reason.
//!
//! A queued callback parks its awaited local child or retryable restore under its exact
//! selector permit. A File or CONNECT pump's own parks as a held owner (#382 S3d): the root's
//! receive compares that child decision's inputs while the pump is held, so the root's own
//! progress wakes it.

use std::process::Command;

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
/// The owner kinds and their per-kind rules, compiled into the fixture as they are.
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const PARKED_TURN_CALL: &str = include_str!("../../nt-driver-start/src/parked_turn_call.rs");

/// Each settlement in the maintenance pass, with the owner it names.
const SETTLEMENTS: [(&str, &str); 3] = [
    ("connect_settlement", "ConnectPump"),
    ("queue_settlement", "QueuedCallback"),
    ("hook_pump_settlement", "FilePump"),
];

const HOSTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const EXECUTIVE_INGRESS: &str =
    include_str!("../../../components/ntos-executive/src/executive_ingress.rs");

/// The block a `{`-ended line opens at `at`, through its matching `}`.
fn block(source: &str, at: usize) -> &str {
    let open = source[at..].find('{').unwrap() + at;
    let mut depth = 0usize;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[at..open + offset + 1];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced block")
}

/// #382 S2: no settlement drives a Receive child. While one is pending at the start of a pass,
/// the pass skips every root settlement and admits only that child, so the child moves only
/// through the root's receive of it. A held parent that returns it to its row hands it back
/// for that receive; it does not run it.
#[test]
fn a_pending_receive_child_skips_every_settlement_and_runs_alone() {
    let guarded = MAINTENANCE
        .find("    let ingress;\n    if !crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending() {")
        .expect("the pass-start Receive-child guard");
    let settlements = block(MAINTENANCE, guarded);
    for settle in [
        "settle_suspended_connect_pumps()",
        "settle_queued_callbacks()",
        "settle_suspended_file_pumps()",
    ] {
        assert!(
            settlements.contains(settle),
            "{settle} runs outside the guard"
        );
        // The exact File-owned receive has an earlier separately guarded pass.
        // Its only helper invocation follows both pending-child exclusions.
        let scoped = if settle == "settle_suspended_file_pumps()" {
            let receipt = MAINTENANCE.find("let file_entry_event = if lp.ingress.parked_turns.file_entry_receive_pending()").unwrap();
            let early = &MAINTENANCE[receipt..guarded];
            assert!(early.contains("if lp.ingress.receive_boundary.is_some()"));
            assert!(early.contains("if event.is_none() || crate::spawn_hosts::shared_ingress::owner::runtime::receive_child_pending()"));
            assert!(settlements.contains("match settle_file_entry_receive_owner("));
            assert_eq!(MAINTENANCE.matches("settle_file_entry_receive_owner(").count(), 2,
                "one definition and one guarded selected File call");
            let helper = item(MAINTENANCE, "unsafe fn settle_file_entry_receive_owner(");
            assert_eq!(helper.matches(settle).count(), 1);
            1
        } else { 0 };
        assert_eq!(
            MAINTENANCE.matches(settle).count(),
            settlements.matches(settle).count() + scoped,
            "{settle} can run while a Receive child is pending"
        );
    }
    let rest = &MAINTENANCE[guarded + settlements.len()..];
    let last = rest
        .rfind("    } else {\n")
        .expect("the final admission arm");
    assert!(
        rest[last..].contains("lp.pending_receive_child_arrival(rescan)?"),
        "the pass with a pending child admits only that child"
    );
    let arrival = item(FLOW, "pub(super) unsafe fn pending_receive_child_arrival(");
    assert!(
        arrival.contains("only the exact selected Receive child may run while its parent is held"),
        "the pending child's arrival admits only the exact selected child (#710)"
    );
}

/// #382 S2: a child its held parent returned is offered again by the very next receive, once:
/// the selector picks a pending child by its own barrier alone, and the receive takes hosted
/// rows before any native arrival. Withholding it on other progress (8493318e6) stranded it.
#[test]
fn a_deferred_receive_child_is_re_offered_by_the_very_next_receive() {
    let take = item(HOSTED, "pub(crate) unsafe fn take_hosted_with(");
    let pending = take
        .find("if pending_receive {")
        .expect("the pending-child filter");
    let filter = block(&take, pending);
    assert!(
        !filter.contains("held_offer") && !filter.contains("wake_epochs"),
        "the deferred child is withheld from the next receive: it has no other wake"
    );
    assert!(
        !HOSTED.contains("held_offer"),
        "a row withholds its deferred child"
    );
    let defer = item(HOSTED, "unsafe fn defer_hosted_delivery_inner(");
    assert!(
        defer.contains(".delivered = false;"),
        "the handback returns the row undelivered"
    );
    let waiting = item(EXECUTIVE_INGRESS, "pub(crate) unsafe fn receive_waiting(");
    let hosted = waiting
        .find("runtime::take_hosted_with(")
        .expect("hosted take");
    let native = waiting
        .find("runtime::receive(IngressExecutionOwner::Idle")
        .expect("native receive");
    assert!(
        hosted < native,
        "a native arrival can win over the re-offered child"
    );
}

/// While a held settlement owner (a queued callback, a File pump or a CONNECT pump) holds a
/// provider parent, autonomous Calls stay retained and unadmitted (#382 S2): a refused
/// admission there would terminate the service (#709).
#[test]
fn autonomous_calls_stay_retained_while_a_settlement_owner_is_held() {
    let gate = EXECUTIVE_INGRESS
        .find("match runtime::service_autonomous_at_root()")
        .expect("ordinary autonomous servicing");
    let opened = EXECUTIVE_INGRESS[..gate]
        .rfind("let root_held =")
        .unwrap();
    let gated = &EXECUTIVE_INGRESS[opened..gate];
    assert!(
        gated.contains("crate::service_sec_image::held_settlement_owner().is_some()")
            && gated.contains("&& !root_held"),
        "a held CONNECT or File pump leaves autonomous servicing open"
    );
    let legacy = EXECUTIVE_INGRESS[gate..].find("match runtime::service_autonomous()")
        .expect("isolated servicing");
    let receive = EXECUTIVE_INGRESS[gate..].find("runtime::trace_ifeo_root_receive();").unwrap();
    assert!(legacy < receive, "isolated servicing remains within the same receive gate");
}

/// One item, from its doc comment and attributes to its closing brace.
fn item(source: &str, declaration: &str) -> String {
    let found = source
        .find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}`"));
    let mut start = source[..found].rfind('\n').map_or(0, |at| at + 1);
    while let Some(above) = source[..start.saturating_sub(1)].rfind('\n') {
        let line = source[above + 1..start - 1].trim_start();
        if !(line.starts_with("///") || line.starts_with("#[")) {
            break;
        }
        start = above + 1;
    }
    let end = source[start..].find("\n}\n").expect("end of item") + start + 3;
    source[start..end].to_string()
}

/// #382 S3d: a START child runs with no AddDevice or queued-callback turn parked. A File pump
/// it leaves awaiting its own child, or a queued callback's restore under it, parks on the
/// retained-owner wait, held by that pump alone. Its wake (the child decision's inputs) is
/// compared because the receive consults the wake record for a held owner too.
#[test]
fn a_start_childs_unsettled_file_pump_parks_on_the_retained_owner_wait() {
    let ran = MAINTENANCE
        .find("            if ran_start_child {")
        .expect("the START-child settlement");
    let arms = block(MAINTENANCE, ran);
    let file = arms
        .find("match settle_suspended_file_pumps() {")
        .expect("the START child's File settlement");
    let awaited = arms[file..]
        .find("ConnectPumpSettlement::AwaitingLocalChild\n                    | ConnectPumpSettlement::RetryableRestore => {")
        .map(|at| at + file)
        .expect("the START child's awaited File child");
    let arm = block(arms, awaited);
    assert!(arm.contains("wait_retained_settlement("), "{arm}");
    let parked = include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
    let receive = block(
        parked,
        parked
            .find("pub(super) unsafe fn receive_blocks(")
            .expect("the root's receive decision"),
    );
    assert!(
        receive.contains("held_settlement_owner()")
            && receive.contains("nt_driver_start::wake_record_consulted("),
        "a held owner with no turn parked must consult the wake record:\n{receive}"
    );
}

#[test]
fn every_maintenance_settlement_parks_unless_blocked() {
    for (settlement, owner) in SETTLEMENTS {
        let decided = MAINTENANCE
            .find(&format!("match {settlement} {{"))
            .unwrap_or_else(|| panic!("`{settlement}` is matched by outcome"));
        let arm = MAINTENANCE[decided..]
            .find("other => break 'provider_redrives Some((\n")
            .map(|arm| arm + decided)
            .unwrap_or_else(|| panic!("`{settlement}` parks every unsettled outcome"));
        let named = MAINTENANCE[arm..].find(")),\n").unwrap() + arm;
        assert!(
            MAINTENANCE[arm..named].contains(&format!("nt_driver_start::ParkedTurn::{owner},")),
            "`{settlement}` parks as its own owner, {owner}"
        );
        let decision = &MAINTENANCE[decided..arm];
        assert!(
            decision.contains(&format!("ConnectPumpSettlement::Settled =>")),
            "`{settlement}` names only Settled before parking the rest"
        );
        assert!(
            !decision.contains("ConnectPumpSettlement::Retained")
                && !decision.contains("ConnectPumpSettlement::Blocked"),
            "`{settlement}` decides an unsettled outcome on its own"
        );
    }
    // The settlements leave their block, and its message guard, before the park receives (#783).
    let parked = MAINTENANCE
        .find("if let Some((settlement, owner)) = unsettled {")
        .expect("the unsettled owner parks after the block");
    assert!(MAINTENANCE[parked..].split("\n    }\n").next().unwrap()
        .contains("return park_unsettled(\n"));
    assert!(
        !MAINTENANCE.contains("if !matches!(connect_settlement, ConnectPumpSettlement::Settled)")
    );
    assert!(
        !MAINTENANCE.contains("if !matches!(hook_pump_settlement, ConnectPumpSettlement::Settled)")
    );
}

#[test]
fn an_unsettled_owner_parks_on_its_next_event_and_only_blocked_stops() {
    let stop = item(MAINTENANCE, "fn unsettled_stop(");
    let fault = item(MAINTENANCE, "fn settlement_fault(");
    let helper = item(MAINTENANCE, "unsafe fn park_unsettled(");
    let support = SUPPORT.replace("PARKED_TURN_CALL", &PARKED_TURN_CALL.replace("//!", "//"));
    let fixture = format!("{support}\n{stop}\n{fault}\n{helper}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-unsettled-settlement-parks-{}-{}",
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
        "settlement fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "settlement regression:\n{}{}",
        stdout,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 8 passed"),
        "every case ran:\n{stdout}"
    );
}

const SUPPORT: &str = r##"
use std::cell::RefCell;
use std::ops::ControlFlow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    Next,
    Exit,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectPumpSettlement {
    Settled,
    AwaitingLocalChild,
    RetryableRestore,
    Retained,
    Blocked,
    Fault(driver_launch::SettlementFault),
}
pub mod driver_launch {
    /// A settlement fault the cases raise; the real reasons are the owners'.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SettlementFault {
        Orphaned,
    }
    impl SettlementFault {
        pub const fn reason(self) -> &'static [u8] {
            match self {
                Self::Orphaned => b"queued-callback-orphaned",
            }
        }
    }
}
pub mod nt_driver_start {
    PARKED_TURN_CALL
}
pub mod nt_syscall_abi {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct NativeSyscallRequest(pub u64);
}
pub mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY: NtStatus = NtStatus(0x8000_0011u32 as i32);
        pub const fn raw(&self) -> i32 {
            self.0
        }
    }
}
pub enum QueuedCallbackPark {
    Retry,
    Turn(Turn),
    Admit(nt_driver_start::ParkedTurn),
}

/// What the parks are scripted to answer, and what was called.
pub struct World {
    pub answer: Option<QueuedCallbackPark>,
    pub calls: Vec<String>,
    /// A queued callback owns the awaited child or retryable restore.
    pub queued_callback: bool,
}
thread_local! {
    pub static WORLD: RefCell<World> =
        RefCell::new(World { answer: None, calls: Vec::new(), queued_callback: true });
}
pub struct ParkedRootQueuedCallbackPermit;
impl ParkedRootQueuedCallbackPermit {
    pub unsafe fn retained() -> Option<Self> {
        WORLD.with(|world| world.borrow().queued_callback).then_some(Self)
    }
}
fn called(what: String) -> QueuedCallbackPark {
    WORLD.with(|world| {
        let mut world = world.borrow_mut();
        world.calls.push(what);
        world.answer.take().expect("a scripted park")
    })
}

#[derive(Default)]
pub struct LoopExit {
    pub stop: u64,
    pub stop_ssn: u64,
    pub reason: Option<&'static [u8]>,
}
impl LoopExit {
    pub fn record(&mut self, reason: &'static [u8]) {
        self.reason = Some(reason);
    }
}
pub struct Message;
pub struct Ingress;
pub struct ExecNtHandler;
pub struct LoopState<'a> {
    pub msg: Message,
    pub ingress: Ingress,
    pub exit: LoopExit,
    pub handler: &'a mut ExecNtHandler,
}

pub unsafe fn park_queued_callback_root_receive(
    _msg: &mut Message,
    _ingress: &mut Ingress,
    _handler: &mut ExecNtHandler,
    _exit: &mut LoopExit,
    consumed: &mut bool,
    retry: bool,
) -> QueuedCallbackPark {
    called(format!("park-queued-callback consumed={consumed} retry={retry}"))
}
pub unsafe fn wait_retained_settlement(
    _msg: &mut Message,
    _ingress: &mut Ingress,
    _handler: &mut ExecNtHandler,
    _exit: &mut LoopExit,
    consumed: &mut bool,
    retry: bool,
) -> QueuedCallbackPark {
    called(format!("wait-retained consumed={consumed} retry={retry}"))
}

pub type Maintained = u64;
unsafe fn admit_parked_turn_call(
    _lp: &mut LoopState<'_>,
    request: Option<nt_syscall_abi::NativeSyscallRequest>,
    turn: nt_driver_start::ParkedTurn,
) -> ControlFlow<Turn, Maintained> {
    WORLD.with(|world| world.borrow_mut().calls.push(format!("admit {turn:?} {request:?}")));
    ControlFlow::Continue(7)
}
"##;

const CASES: &str = r##"
mod cases {
    use super::*;

    use nt_driver_start::ParkedTurn as Owner;

    fn run(
        settlement: ConnectPumpSettlement,
        answer: Option<QueuedCallbackPark>,
    ) -> (ControlFlow<Turn, Maintained>, LoopExit, Vec<String>) {
        run_as(Owner::ConnectPump, true, settlement, answer)
    }

    fn run_as(
        owner: Owner,
        queued_callback: bool,
        settlement: ConnectPumpSettlement,
        answer: Option<QueuedCallbackPark>,
    ) -> (ControlFlow<Turn, Maintained>, LoopExit, Vec<String>) {
        WORLD.with(|world| {
            *world.borrow_mut() = World { answer, calls: Vec::new(), queued_callback }
        });
        let mut handler = ExecNtHandler;
        let mut lp = LoopState {
            msg: Message, ingress: Ingress, exit: LoopExit::default(), handler: &mut handler,
        };
        let mut consumed = false;
        let flow = unsafe {
            park_unsettled(
                &mut lp, &mut consumed,
                Some(nt_syscall_abi::NativeSyscallRequest(3)), settlement, owner,
            )
        };
        let calls = WORLD.with(|world| std::mem::take(&mut world.borrow_mut().calls));
        (flow, lp.exit, calls)
    }

    #[test]
    fn a_retained_owner_waits_for_its_next_root_event() {
        let (flow, exit, calls) =
            run(ConnectPumpSettlement::Retained, Some(QueuedCallbackPark::Turn(Turn::Next)));
        assert!(matches!(flow, ControlFlow::Break(Turn::Next)));
        assert_eq!(exit.reason, None);
        assert_eq!(calls, ["wait-retained consumed=false retry=false"]);
    }

    #[test]
    fn an_awaited_child_or_retryable_restore_parks_the_root_receive() {
        for settlement in
            [ConnectPumpSettlement::AwaitingLocalChild, ConnectPumpSettlement::RetryableRestore]
        {
            let (flow, exit, calls) = run(settlement, Some(QueuedCallbackPark::Turn(Turn::Next)));
            assert!(matches!(flow, ControlFlow::Break(Turn::Next)), "{settlement:?}");
            assert_eq!(exit.reason, None);
            assert_eq!(calls, ["park-queued-callback consumed=false retry=false"]);
        }
    }

    #[test]
    fn a_call_the_parked_turn_lets_through_is_admitted() {
        let (flow, exit, calls) = run(
            ConnectPumpSettlement::Retained,
            Some(QueuedCallbackPark::Admit(nt_driver_start::ParkedTurn::QueuedCallback)),
        );
        assert!(matches!(flow, ControlFlow::Continue(7)));
        assert_eq!(exit.reason, None);
        assert_eq!(calls, [
            "wait-retained consumed=false retry=false",
            "admit QueuedCallback Some(NativeSyscallRequest(3))",
        ]);
    }

    #[test]
    fn only_blocked_stops_under_the_sites_reason() {
        for (owner, reason) in [
            (Owner::ConnectPump, &b"connect-pump-unsettled"[..]),
            (Owner::QueuedCallback, &b"queued-callback-unsettled"[..]),
            (Owner::FilePump, &b"file-pump-unsettled"[..]),
        ] {
            let (flow, exit, calls) = run_as(owner, true, ConnectPumpSettlement::Blocked, None);
            assert!(matches!(flow, ControlFlow::Break(Turn::Exit)));
            assert_eq!(exit.reason, Some(reason), "{owner:?}");
            assert_eq!(exit.stop, 0x8000_0011);
            assert!(calls.is_empty(), "a blocked owner never parks the root");
        }
    }

    /// #382 S3d: a File or CONNECT pump's own awaited child or retryable restore holds only its
    /// own row. With no queued callback to park it, the pass parks on the retained-owner wait,
    /// whose receive compares that child decision's inputs while the pump is held. It was a stop.
    #[test]
    fn a_pumps_own_awaited_child_or_restore_parks_as_a_held_owner() {
        for owner in [Owner::FilePump, Owner::ConnectPump] {
            for settlement in
                [ConnectPumpSettlement::AwaitingLocalChild, ConnectPumpSettlement::RetryableRestore]
            {
                let (flow, exit, calls) = run_as(
                    owner, false, settlement, Some(QueuedCallbackPark::Turn(Turn::Next)),
                );
                assert!(matches!(flow, ControlFlow::Break(Turn::Next)), "{owner:?} {settlement:?}");
                assert_eq!(
                    exit.reason.map(|reason| String::from_utf8_lossy(reason).into_owned()),
                    None,
                    "{owner:?} {settlement:?} stopped the loop"
                );
                assert_eq!(calls, ["wait-retained consumed=false retry=false"]);
            }
        }
    }

    /// A queued callback's own awaited child or restore without its exact selector permit has
    /// lost its identity: that is the queue owner's quarantine (#382 S3a), still a stop here.
    #[test]
    fn a_queued_callbacks_child_without_its_permit_still_stops() {
        for settlement in
            [ConnectPumpSettlement::AwaitingLocalChild, ConnectPumpSettlement::RetryableRestore]
        {
            let (flow, exit, calls) = run_as(Owner::QueuedCallback, false, settlement, None);
            assert!(matches!(flow, ControlFlow::Break(Turn::Exit)), "{settlement:?}");
            assert_eq!(exit.reason, Some(&b"queued-callback-owner"[..]));
            assert!(calls.is_empty());
        }
    }

    /// #382 S3a: a broken root invariant stops under the fault's own name, never the site's,
    /// whichever owner's settlement found it, and parks nothing.
    #[test]
    fn a_settlement_fault_stops_under_its_own_name() {
        for owner in [Owner::ConnectPump, Owner::QueuedCallback, Owner::FilePump] {
            let (flow, exit, calls) = run_as(
                owner, true,
                ConnectPumpSettlement::Fault(driver_launch::SettlementFault::Orphaned), None,
            );
            assert!(matches!(flow, ControlFlow::Break(Turn::Exit)), "{owner:?}");
            assert_eq!(exit.reason, Some(&b"queued-callback-orphaned"[..]), "{owner:?}");
            assert_eq!(exit.stop, 0x8000_0011);
            assert!(calls.is_empty(), "a fault never parks the root");
        }
    }

    /// A queued callback named under a File or CONNECT settlement still parks its own child.
    #[test]
    fn a_queued_callbacks_child_under_a_pump_settlement_still_parks() {
        for owner in [Owner::FilePump, Owner::ConnectPump] {
            let (flow, exit, calls) = run_as(
                owner, true, ConnectPumpSettlement::AwaitingLocalChild,
                Some(QueuedCallbackPark::Turn(Turn::Next)),
            );
            assert!(matches!(flow, ControlFlow::Break(Turn::Next)));
            assert_eq!(exit.reason, None);
            assert_eq!(calls, ["park-queued-callback consumed=false retry=false"]);
        }
    }
}
"##;
