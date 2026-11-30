//! Exercise the native retained win32k CREATE capture body with a component pool that
//! is Busy, a generation mismatch, a stopped Call, and an uncertain Reply send.
//! The source body is compiled into a small physical-owner fixture; only effects are mocked.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_io_create_file_work.rs");

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing native start: {start}"));
    let until = source[from..].find(end).unwrap_or_else(|| panic!("missing native end: {end}"));
    &source[from..from + until]
}

#[test]
fn retained_win32k_create_capture_preserves_one_exact_owner() {
    let row = section(SOURCE, "struct PendingWin32kCapture {", "static mut PENDING_WIN32K:");
    let body = section(SOURCE, "enum CaptureStep { Pending, Finished }",
        "/// A retained CREATE is moved into `advance`");
    let fixture = format!("{SUPPORT}\n{row}\n{body}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-create-capture-owner-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native CREATE capture fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native CREATE capture owner regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch(u64);
mod nt_component_suspension {
    pub mod peer_registry { pub(crate) type PeerRoute = crate::Route; }
    pub(crate) type LaneDispatchIdentity = crate::Dispatch;
}
mod nt_process {
    pub mod native_handle { pub(crate) type NativeHandleCaller = u64; }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IoCreateFileReply { Rejected { status: u32 } }
#[derive(Clone, Copy)]
struct CapturedCreate;
#[derive(Clone, Copy)]
enum SubmitResult { Ready(IoCreateFileReply), Deferred }
const STATUS_INVALID_HANDLE: i32 = 0xc0000008u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES_LOCAL: u32 = 0xc000009a;
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

#[derive(Clone, Copy, Eq, PartialEq)]
enum CaptureMode { Ready, BusyThenReady, InvalidGeneration }
impl Default for CaptureMode {
    fn default() -> Self { Self::Ready }
}
#[derive(Default)]
struct State {
    cancelled: bool,
    wait_exact: bool,
    capture_mode: CaptureMode,
    decode_cancels: bool,
    submit_ready: bool,
    wake_error: bool,
    ack: bool,
    captures: u64,
    decodes: u64,
    submits: u64,
    submit_token: Option<u64>,
    wakes: u64,
    wake_reply: Option<IoCreateFileReply>,
    cancellation_acks: u64,
    retired: u64,
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> &'static Mutex<State> { STATE.get_or_init(|| Mutex::new(State::default())) }
fn reset() {
    let mut value = state().lock().unwrap();
    *value = State::default();
    value.wait_exact = true;
}
struct Catalog;
impl Catalog {
    fn identity(&self) -> Option<u64> { Some(1) }
}
static PROVIDER_WAIT_DOMAINS: Catalog = Catalog;
fn win32k_provider_domain_is_current(domain: u64) -> bool { domain == 2 }

mod runtime {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum PhysicalDomain { Provider { catalog: u64, domain: u64 } }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct PhysicalSource { pub(crate) domain: PhysicalDomain }
    pub(crate) unsafe fn retained_service_cancelled(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> bool { state().lock().unwrap().cancelled }
    pub(crate) unsafe fn acknowledge_retained_service_cancellation(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<(), ()> {
        let mut value = state().lock().unwrap();
        if !value.cancelled { return Err(()); }
        value.cancellation_acks += 1;
        Ok(())
    }
    pub(crate) unsafe fn reconcile_retained_service_reply(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<bool, ()> { Ok(state().lock().unwrap().ack) }
    pub(crate) unsafe fn retire_stopped_acknowledged_retained_service(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<(), ()> {
        state().lock().unwrap().retired += 1;
        Ok(())
    }
    pub(crate) unsafe fn physical_source(_: Route) -> Result<PhysicalSource, ()> {
        Ok(PhysicalSource { domain: PhysicalDomain::Provider { catalog: 1, domain: 2 } })
    }
    pub(crate) unsafe fn dispatch(_: Route) -> Result<Dispatch, ()> { Ok(Dispatch(41)) }
    pub(crate) unsafe fn parked_service_wait_identity(
        _: Route, _: Dispatch,
    ) -> Result<Option<(u64, u64)>, ()> {
        let value = state().lock().unwrap();
        Ok((value.wait_exact && !value.cancelled).then_some((82, 73)))
    }
    pub(crate) unsafe fn wake_file_create_service(
        _: Route, _: Dispatch, _: u64, _: u64, reply: IoCreateFileReply,
    ) -> Result<(), ()> {
        let mut value = state().lock().unwrap();
        value.wakes += 1;
        value.wake_reply = Some(reply);
        if value.wake_error { Err(()) } else { Ok(()) }
    }
}

mod win32k_subsystem {
    use super::*;
    #[derive(Clone, Copy)]
    pub(crate) enum RootPoolError {
        BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate,
    }
    pub(crate) unsafe fn try_capture_root_provider_pool_packet_by_generation(
        _: u64, _: usize, generation: u64,
    ) -> Result<((), Vec<u8>), RootPoolError> {
        let mut value = state().lock().unwrap();
        value.captures += 1;
        if generation != 42 || value.capture_mode == CaptureMode::InvalidGeneration {
            return Err(RootPoolError::InvalidIdentity);
        }
        if value.capture_mode == CaptureMode::BusyThenReady && value.captures == 1 {
            return Err(RootPoolError::BusyNoEffect);
        }
        Ok(((), vec![1]))
    }
}
mod hosted_io_create_file_ingress {
    use super::*;
    pub(crate) fn capture_win32k_bytes(
        _: u64, _: &[u8],
    ) -> Result<CapturedCreate, u32> {
        let mut value = state().lock().unwrap();
        value.decodes += 1;
        if value.decode_cancels {
            value.cancelled = true;
            value.wait_exact = false;
        }
        Ok(CapturedCreate)
    }
}
unsafe fn submit_exact(
    _: CapturedCreate, _: Route, _: Dispatch, _: u64, token: Option<u64>,
) -> SubmitResult {
    let mut value = state().lock().unwrap();
    value.submits += 1;
    value.submit_token = token;
    if value.submit_ready {
        SubmitResult::Ready(IoCreateFileReply::Rejected { status: 0xc00000bb })
    } else {
        SubmitResult::Deferred
    }
}
"#;

const CASES: &str = r#"
fn row(generation: u64) -> PendingWin32kCapture {
    PendingWin32kCapture {
        route: Route(9), dispatch: Dispatch(41), reply: 82, token: 73,
        source: runtime::PhysicalSource {
            domain: runtime::PhysicalDomain::Provider { catalog: 1, domain: 2 },
        },
        caller: 11, packet: 0x1000, length: 16, generation,
        phase: PendingCapturePhase::Capture, retry_100ns: 10, uncertain: false,
    }
}

#[test]
fn busy_preserves_call_then_transfers_one_token_without_reply() {
    reset();
    state().lock().unwrap().capture_mode = CaptureMode::BusyThenReady;
    let mut pending = row(42);
    assert!(matches!(unsafe { pending.advance(10) }, CaptureStep::Pending));
    assert!(matches!(pending.phase, PendingCapturePhase::Capture));
    assert_eq!(pending.retry_100ns, 10 + CAPTURE_RETRY_100NS);
    {
        let value = state().lock().unwrap();
        assert_eq!((value.captures, value.decodes, value.submits, value.wakes), (1, 0, 0, 0));
    }
    assert!(matches!(unsafe { pending.advance(10 + CAPTURE_RETRY_100NS - 1) }, CaptureStep::Pending));
    assert_eq!(state().lock().unwrap().captures, 1, "retry must wait for its deadline");
    assert!(matches!(unsafe { pending.advance(10 + CAPTURE_RETRY_100NS) }, CaptureStep::Finished));
    let value = state().lock().unwrap();
    assert_eq!((value.captures, value.decodes, value.submits, value.wakes), (2, 1, 1, 0));
    assert_eq!(value.submit_token, Some(73), "no second service token or park");
}

#[test]
fn wrong_generation_rejects_once_and_reconciles_exact_reply() {
    reset();
    let mut pending = row(41);
    assert!(matches!(unsafe { pending.advance(10) }, CaptureStep::Pending));
    assert!(matches!(pending.phase, PendingCapturePhase::ReplyEntered));
    {
        let value = state().lock().unwrap();
        assert_eq!((value.captures, value.decodes, value.submits, value.wakes), (1, 0, 0, 1));
        assert_eq!(value.wake_reply, Some(IoCreateFileReply::Rejected { status: STATUS_INVALID_HANDLE as u32 }));
    }
    state().lock().unwrap().ack = true;
    assert!(matches!(unsafe { pending.advance(10 + CAPTURE_RETRY_100NS) }, CaptureStep::Finished));
    let value = state().lock().unwrap();
    assert_eq!((value.wakes, value.retired), (1, 1));
}

#[test]
fn cancellation_during_decode_finishes_without_create_or_reply() {
    reset();
    state().lock().unwrap().decode_cancels = true;
    let mut pending = row(42);
    assert!(matches!(unsafe { pending.advance(10) }, CaptureStep::Finished),
        "a sealed cancellation during reentrant decode has no entered CREATE/Reply effect");
    let value = state().lock().unwrap();
    assert_eq!((value.captures, value.decodes, value.submits, value.wakes), (1, 1, 0, 0));
    assert_eq!(value.cancellation_acks, 1);
}

#[test]
fn uncertain_wake_is_never_replayed() {
    reset();
    {
        let mut value = state().lock().unwrap();
        value.capture_mode = CaptureMode::InvalidGeneration;
        value.wake_error = true;
    }
    let mut pending = row(42);
    assert!(matches!(unsafe { pending.advance(10) }, CaptureStep::Pending));
    assert!(matches!(pending.phase, PendingCapturePhase::ReplyEntered));
    assert_eq!(state().lock().unwrap().wakes, 1);
    assert!(matches!(unsafe { pending.advance(10 + CAPTURE_RETRY_100NS) }, CaptureStep::Pending));
    assert_eq!(state().lock().unwrap().wakes, 1, "uncertain Reply must not be sent again");
    state().lock().unwrap().ack = true;
    assert!(matches!(unsafe { pending.advance(10 + 2 * CAPTURE_RETRY_100NS) }, CaptureStep::Finished));
    let value = state().lock().unwrap();
    assert_eq!((value.wakes, value.retired), (1, 1));
}
"#;
