//! Execute the native pre-effect raw-input read owner with a contended provider pool.
//! Only physical services are mocked; the state transitions come from the executive source.

use std::process::Command;

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_async_read.rs"
);

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing native start: {start}"));
    let until = source[from..].find(end).unwrap_or_else(|| panic!("missing native end: {end}"));
    &source[from..from + until]
}

#[test]
fn raw_input_read_capture_retains_exact_call_on_busy_and_generation_loss() {
    let row = section(SOURCE, "struct Work {", "struct CapturedWork {");
    let body = section(SOURCE, "enum CaptureStep {", "pub(crate) unsafe fn next_capture_deadline()");
    let fixture = format!("{SUPPORT}\n{row}\n{body}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-read-capture-owner-{}-{}",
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
    assert!(compiled.status.success(), "native read owner fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native read owner behavior:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Dispatch(u64);
mod nt_component_suspension {
    pub mod peer_registry { pub(crate) type PeerRoute = crate::Route; }
    pub(crate) type LaneDispatchIdentity = crate::Dispatch;
}
type NativeHandleCaller = u64;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhysicalDomain { Provider { catalog: u64, domain: u64 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalSource { domain: PhysicalDomain }
const STATUS_INVALID_HANDLE: i32 = 0xc0000008u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000009au32 as i32;
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

#[derive(Clone, Copy, Eq, PartialEq)] enum CaptureMode { Ready, BusyThenReady, WrongGeneration }
impl Default for CaptureMode { fn default() -> Self { Self::Ready } }
#[derive(Default)] struct State {
    mode: CaptureMode, cancelled: bool, wait_exact: bool, ack: bool, wake_error: bool,
    captures: u64, submits: u64, wakes: u64, retired: u64, cancellation_acks: u64,
    submitted_token: Option<u64>, wake_status: Option<i32>,
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> &'static Mutex<State> { STATE.get_or_init(|| Mutex::new(State::default())) }
fn reset() { let mut s = state().lock().unwrap(); *s = State::default(); s.wait_exact = true; }
struct Catalog;
impl Catalog { fn identity(&self) -> Option<u64> { Some(1) } }
static PROVIDER_WAIT_DOMAINS: Catalog = Catalog;
fn win32k_provider_domain_is_current(domain: u64) -> bool { domain == 2 }

mod runtime {
    use super::*;
    pub(crate) unsafe fn retained_service_cancelled(_: Route, _: Dispatch, _: u64, _: u64) -> bool {
        state().lock().unwrap().cancelled
    }
    pub(crate) unsafe fn acknowledge_retained_service_cancellation(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<(), ()> {
        let mut s = state().lock().unwrap();
        if !s.cancelled { return Err(()); }
        s.cancellation_acks += 1; Ok(())
    }
    pub(crate) unsafe fn reconcile_retained_service_reply(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<bool, ()> { Ok(state().lock().unwrap().ack) }
    pub(crate) unsafe fn retire_stopped_acknowledged_retained_service(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<(), ()> { state().lock().unwrap().retired += 1; Ok(()) }
    pub(crate) unsafe fn physical_source(_: Route) -> Result<PhysicalSource, ()> {
        Ok(PhysicalSource { domain: PhysicalDomain::Provider { catalog: 1, domain: 2 } })
    }
    pub(crate) unsafe fn dispatch(_: Route) -> Result<Dispatch, ()> { Ok(Dispatch(41)) }
    pub(crate) unsafe fn parked_service_wait_identity(_: Route, _: Dispatch)
        -> Result<Option<(u64, u64)>, ()> {
        let s = state().lock().unwrap();
        Ok((s.wait_exact && !s.cancelled).then_some((82, 73)))
    }
    pub(crate) unsafe fn wake_service(
        _: Route, _: Dispatch, _: u64, _: u64, status: i32,
    ) -> Result<(), ()> {
        let mut s = state().lock().unwrap();
        s.wakes += 1; s.wake_status = Some(status);
        if s.wake_error { Err(()) } else { Ok(()) }
    }
    pub(crate) unsafe fn retained_service_reply_not_entered(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<bool, ()> { Ok(false) }
}

mod win32k_subsystem {
    use super::*;
    #[derive(Clone, Copy)] pub(crate) struct ProviderPoolPacketLease;
    #[derive(Clone, Copy)] pub(crate) enum RootPoolError {
        BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate,
    }
    pub(crate) unsafe fn try_capture_root_provider_pool_packet_by_generation(
        _: u64, _: usize, generation: u64,
    ) -> Result<(ProviderPoolPacketLease, Vec<u8>), RootPoolError> {
        let mut s = state().lock().unwrap(); s.captures += 1;
        if generation != 42 || s.mode == CaptureMode::WrongGeneration {
            return Err(RootPoolError::InvalidIdentity);
        }
        if s.mode == CaptureMode::BusyThenReady && s.captures == 1 {
            return Err(RootPoolError::BusyNoEffect);
        }
        Ok((ProviderPoolPacketLease, vec![1]))
    }
}

unsafe fn submit_captured(
    _: Route, _: Dispatch, _: NativeHandleCaller, _: u64, token: u64,
    _: PhysicalSource, _: u64, _: win32k_subsystem::ProviderPoolPacketLease, _: Vec<u8>,
) -> Option<i32> {
    let mut s = state().lock().unwrap(); s.submits += 1; s.submitted_token = Some(token); None
}
"#;

const CASES: &str = r#"
fn row(generation: u64) -> Work {
    Work {
        route: Route(9), dispatch: Dispatch(41), reply: 82, token: 73,
        source: PhysicalSource { domain: PhysicalDomain::Provider { catalog: 1, domain: 2 } },
        caller: 11, handle: 12, packet: 0x1000, length: 64, generation,
        phase: CapturePhase::Capture, retry_100ns: 10, uncertain: false,
    }
}

#[test]
fn busy_retains_exact_owner_without_read_or_reply() {
    reset(); state().lock().unwrap().mode = CaptureMode::BusyThenReady;
    let mut work = row(42);
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Wait));
    assert!(matches!(work.phase, CapturePhase::Capture));
    assert_eq!(work.retry_100ns, 10 + CAPTURE_RETRY_100NS);
    { let s = state().lock().unwrap();
      assert_eq!((s.captures, s.submits, s.wakes), (1, 0, 0)); }
    assert!(matches!(unsafe { work.advance(10 + CAPTURE_RETRY_100NS - 1) }, CaptureStep::Wait));
    assert_eq!(state().lock().unwrap().captures, 1);
    assert!(matches!(unsafe { work.advance(10 + CAPTURE_RETRY_100NS) }, CaptureStep::Finished));
    let s = state().lock().unwrap();
    assert_eq!((s.captures, s.submits, s.wakes, s.submitted_token), (2, 1, 0, Some(73)));
}

#[test]
fn wrong_generation_rejects_without_read_and_reconciles_one_reply() {
    reset(); let mut work = row(41);
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Progress));
    assert!(matches!(work.phase, CapturePhase::ReadyReply(STATUS_INVALID_HANDLE)));
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Progress));
    assert!(matches!(work.phase, CapturePhase::ReplyEntered));
    { let s = state().lock().unwrap();
      assert_eq!((s.captures, s.submits, s.wakes, s.wake_status),
          (1, 0, 1, Some(STATUS_INVALID_HANDLE))); }
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Wait));
    state().lock().unwrap().ack = true;
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Finished));
    let s = state().lock().unwrap(); assert_eq!((s.wakes, s.retired), (1, 1));
}

#[test]
fn uncertain_reply_is_never_replayed() {
    reset(); { let mut s = state().lock().unwrap(); s.mode = CaptureMode::WrongGeneration; s.wake_error = true; }
    let mut work = row(42);
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Progress));
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Progress));
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Wait));
    assert_eq!(state().lock().unwrap().wakes, 1);
    state().lock().unwrap().ack = true;
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Finished));
    let s = state().lock().unwrap(); assert_eq!((s.wakes, s.retired), (1, 1));
}
"#;
