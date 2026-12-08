//! #382 S2: a root settlement that did not settle parks; only Blocked stops the loop.
//!
//! Root maintenance settles three owners before a new provider may enter: suspended CONNECT
//! pumps, queued callbacks and suspended Hook/File pumps. Retained, AwaitingLocalChild and
//! RetryableRestore mean an exact owner still holds its Reply and waits for its next root
//! event, so the pass parks on that event, as the queued-callback settlement always did.
//! The CONNECT and Hook/File settlements stopped the whole OS for all three instead. Blocked
//! alone is a refusal and still stops the loop under its own reason.

use std::process::Command;

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

/// Each settlement in the maintenance pass, with its Blocked reason.
const SETTLEMENTS: [(&str, &str); 3] = [
    ("connect_settlement", "connect-pump-unsettled"),
    ("queue_settlement", "queued-callback-unsettled"),
    ("hook_pump_settlement", "file-pump-unsettled"),
];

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
    for (settlement, blocked) in SETTLEMENTS {
        let quoted = format!("b\"{blocked}\"");
        assert_eq!(
            MAINTENANCE.matches(&quoted).count(),
            1,
            "`{blocked}` names one site"
        );
        let at = MAINTENANCE.find(&quoted).unwrap();
        let decided = MAINTENANCE[..at]
            .rfind(&format!("match {settlement} {{"))
            .unwrap_or_else(|| panic!("`{settlement}` is matched by outcome"));
        let arm = MAINTENANCE[..at]
            .rfind("other => return park_unsettled(\n")
            .filter(|arm| *arm > decided)
            .unwrap_or_else(|| panic!("`{settlement}` parks every unsettled outcome"));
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
    let helper = item(MAINTENANCE, "unsafe fn park_unsettled(");
    let fixture = format!("{SUPPORT}\n{helper}\n{CASES}");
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
        stdout.contains("test result: ok. 4 passed"),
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
}
thread_local! {
    pub static WORLD: RefCell<World> = RefCell::new(World { answer: None, calls: Vec::new() });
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

    fn run(
        settlement: ConnectPumpSettlement,
        answer: Option<QueuedCallbackPark>,
    ) -> (ControlFlow<Turn, Maintained>, LoopExit, Vec<String>) {
        WORLD.with(|world| *world.borrow_mut() = World { answer, calls: Vec::new() });
        let mut handler = ExecNtHandler;
        let mut lp = LoopState {
            msg: Message, ingress: Ingress, exit: LoopExit::default(), handler: &mut handler,
        };
        let mut consumed = false;
        let flow = unsafe {
            park_unsettled(
                &mut lp, &mut consumed,
                Some(nt_syscall_abi::NativeSyscallRequest(3)), settlement,
                b"connect-pump-unsettled",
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
        let (flow, exit, calls) = run(ConnectPumpSettlement::Blocked, None);
        assert!(matches!(flow, ControlFlow::Break(Turn::Exit)));
        assert_eq!(exit.reason, Some(&b"connect-pump-unsettled"[..]));
        assert_eq!(exit.stop, 0x8000_0011);
        assert!(calls.is_empty(), "a blocked owner never parks the root");
    }
}
"##;
