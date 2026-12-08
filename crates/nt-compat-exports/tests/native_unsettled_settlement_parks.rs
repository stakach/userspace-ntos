//! #382 S2: a root settlement that did not settle parks; only Blocked stops the loop.
//!
//! Root maintenance settles three owners before a new provider may enter: suspended CONNECT
//! pumps, queued callbacks and suspended Hook/File pumps. Retained, AwaitingLocalChild and
//! RetryableRestore mean an exact owner still holds its Reply and waits for its next root
//! event, so the pass parks on that event, as the queued-callback settlement always did.
//! The CONNECT and Hook/File settlements stopped the whole OS for all three instead. Blocked
//! alone is a refusal and still stops the loop under its own reason.
//!
//! Only a queued callback parks an awaited local child or a retryable restore. A File or
//! CONNECT pump's own stops, until S3 contains it, under a reason that names that owner: it
//! was reported as `queued-callback-owner`, a callback that was never there.

use std::process::Command;

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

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

/// A held parent's deferred Receive child is offered once per progress identity: the root's
/// next receive must not redeliver it with nothing changed (#382 S2). The row records the
/// identity it was refused at, the selector skips it while that identity holds, and delivery
/// consumes the record. Only a held parent's own child is withheld, never an ordinary Call.
#[test]
fn a_deferred_receive_child_is_offered_once_per_progress_identity() {
    let take = item(HOSTED, "pub(crate) unsafe fn take_hosted_with(");
    assert!(
        take.contains("progress.is_some_and(|now| !row.held_offer.offers(now))"),
        "the selector redelivers a withheld child on every receive"
    );
    let delivered = take.find("row.delivered = true;").expect("delivery");
    assert!(
        take[delivered..].contains("row.held_offer.deliver();"),
        "delivery consumes the offer record"
    );
    let defer = item(HOSTED, "unsafe fn defer_hosted_delivery_inner(");
    assert!(
        defer.contains(
            "if parked_parent.is_some() && row.receive_settlement.is_some() {\n        \
             row.held_offer.defer(crate::service_sec_image::parked_turns::root_wake_epochs());"
        ),
        "only a held parent's own Receive child is withheld, at the identity it was refused"
    );
    // The withheld child is the root's wait, not a replacement of it.
    assert!(EXECUTIVE_INGRESS.contains("|| runtime::receive_child_withheld(),"));
}

/// While a held settlement owner (a queued callback, a File pump or a CONNECT pump) holds a
/// provider parent, autonomous Calls stay retained and unadmitted (#382 S2): a refused
/// admission there would terminate the service (#709).
#[test]
fn autonomous_calls_stay_retained_while_a_settlement_owner_is_held() {
    let gate = EXECUTIVE_INGRESS
        .find("if runtime::service_autonomous()")
        .expect("autonomous servicing");
    let opened = EXECUTIVE_INGRESS[..gate]
        .rfind("if !runtime::receive_child_pending()")
        .unwrap();
    assert!(
        EXECUTIVE_INGRESS[opened..gate]
            .contains("crate::service_sec_image::held_settlement_owner().is_none()"),
        "a held CONNECT or File pump leaves autonomous servicing open"
    );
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

#[test]
fn every_maintenance_settlement_parks_unless_blocked() {
    for (settlement, owner) in SETTLEMENTS {
        let decided = MAINTENANCE
            .find(&format!("match {settlement} {{"))
            .unwrap_or_else(|| panic!("`{settlement}` is matched by outcome"));
        let arm = MAINTENANCE[decided..]
            .find("other => return park_unsettled(\n")
            .map(|arm| arm + decided)
            .unwrap_or_else(|| panic!("`{settlement}` parks every unsettled outcome"));
        let named = MAINTENANCE[arm..].find("),\n").unwrap() + arm;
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
    let helper = item(MAINTENANCE, "unsafe fn park_unsettled(");
    let fixture = format!("{SUPPORT}\n{stop}\n{helper}\n{CASES}");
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
        stdout.contains("test result: ok. 6 passed"),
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
}
pub mod nt_driver_start {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ParkedTurn {
        AddDevice,
        QueuedCallback,
        ConnectPump,
        FilePump,
    }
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

    /// A File or CONNECT pump's own awaited child or retryable restore has no queued callback
    /// to park it. It stops under its own owner's name, with no park attempted (#382 S3 contains it).
    #[test]
    fn a_pumps_own_awaited_child_or_restore_stops_under_its_own_name() {
        for (owner, settlement, reason) in [
            (Owner::FilePump, ConnectPumpSettlement::AwaitingLocalChild, &b"file-pump-local-child"[..]),
            (Owner::FilePump, ConnectPumpSettlement::RetryableRestore, &b"file-pump-restore-retry"[..]),
            (Owner::ConnectPump, ConnectPumpSettlement::AwaitingLocalChild, &b"connect-pump-local-child"[..]),
            (Owner::ConnectPump, ConnectPumpSettlement::RetryableRestore, &b"connect-pump-restore-retry"[..]),
        ] {
            let (flow, exit, calls) = run_as(owner, false, settlement, None);
            assert!(matches!(flow, ControlFlow::Break(Turn::Exit)), "{owner:?} {settlement:?}");
            assert_eq!(
                exit.reason.map(|reason| String::from_utf8_lossy(reason).into_owned()),
                Some(String::from_utf8_lossy(reason).into_owned()),
                "the stop names a queued callback that was never there"
            );
            assert!(calls.is_empty(), "no park is attempted without its owner");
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
