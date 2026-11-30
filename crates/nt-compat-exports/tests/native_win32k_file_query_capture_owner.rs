//! Execute the native pre-effect File query capture owner against a contended
//! provider pool. Physical services are mocked; ownership transitions are the
//! production `CaptureWork::advance` body.

use std::process::Command;

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_file_read_query.rs"
);

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing native start: {start}"));
    let until = source[from..].find(end).unwrap_or_else(|| panic!("missing native end: {end}"));
    &source[from..from + until]
}

#[test]
fn file_query_capture_owner_executes_busy_generation_and_source_fences() {
    let row = section(SOURCE, "#[derive(Clone, Copy)]\nstruct RetainedOrigin {", "enum PacketSource {");
    let body = section(SOURCE, "enum CaptureStep {", "pub(crate) unsafe fn next_capture_deadline()");
    let fixture = format!("{SUPPORT}\n{row}\n{body}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-file-query-capture-owner-{}-{}",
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
    assert!(compiled.status.success(), "native File query capture fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native File query capture behavior:\n{}{}",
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
pub(crate) enum PhysicalDomain { Provider { catalog: u64, domain: u64 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PhysicalSource { domain: PhysicalDomain }

const STATUS_INVALID_HANDLE: i32 = 0xc0000008u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xc000000du32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000009au32 as i32;
const CAPTURE_RETRY_100NS: u64 = 1_000_000;

#[derive(Clone, Copy, Eq, PartialEq)] enum CaptureMode { Ready, BusyThenReady, WrongGeneration }
impl Default for CaptureMode { fn default() -> Self { Self::Ready } }
#[derive(Default)] struct State {
    mode: CaptureMode, mismatch: bool, mismatch_after_capture: bool,
    wait_exact: bool, ack: bool,
    captures: u64, submits: u64, wakes: u64, retired: u64,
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
    pub(crate) use super::{PhysicalDomain, PhysicalSource};
    pub(crate) unsafe fn retained_service_cancelled(_: Route, _: Dispatch, _: u64, _: u64) -> bool {
        false
    }
    pub(crate) unsafe fn acknowledge_retained_service_cancellation(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<(), ()> { Ok(()) }
    pub(crate) unsafe fn reconcile_retained_service_reply(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<bool, ()> { Ok(state().lock().unwrap().ack) }
    pub(crate) unsafe fn retire_stopped_acknowledged_retained_service(
        _: Route, _: Dispatch, _: u64, _: u64,
    ) -> Result<(), ()> { state().lock().unwrap().retired += 1; Ok(()) }
    pub(crate) unsafe fn physical_source(_: Route) -> Result<PhysicalSource, ()> {
        let s = state().lock().unwrap();
        let domain = if s.mismatch || (s.mismatch_after_capture && s.captures != 0) { 3 } else { 2 };
        Ok(PhysicalSource { domain: PhysicalDomain::Provider { catalog: 1, domain } })
    }
    pub(crate) unsafe fn dispatch(_: Route) -> Result<Dispatch, ()> { Ok(Dispatch(41)) }
    pub(crate) unsafe fn parked_service_wait_identity(_: Route, _: Dispatch)
        -> Result<Option<(u64, u64)>, ()> {
        Ok(state().lock().unwrap().wait_exact.then_some((82, 73)))
    }
    pub(crate) unsafe fn wake_service(
        _: Route, _: Dispatch, _: u64, _: u64, status: i32,
    ) -> Result<(), ()> {
        let mut s = state().lock().unwrap();
        s.wakes += 1; s.wake_status = Some(status); Ok(())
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

enum Operation { Read, Query(u32), Directory {} }
enum PacketSource { Win32k { lease: win32k_subsystem::ProviderPoolPacketLease, packet: Vec<u8> } }
fn parse_win32k_packet(_: &[u8]) -> Result<(Operation, Vec<u8>), u32> {
    Ok((Operation::Query(1), vec![0; 8]))
}
unsafe fn submit_captured(
    _: Option<&()>, _: u64, _: u64, _: u64, _: u64, _: NativeHandleCaller,
    _: Operation, _: Vec<u8>, _: PacketSource, owner: Option<RetainedOrigin>, _: u64,
) -> Option<i32> {
    let mut s = state().lock().unwrap(); s.submits += 1;
    s.submitted_token = owner.map(|owner| owner.token); None
}
"#;

const CASES: &str = r#"
fn row(generation: u64) -> CaptureWork {
    CaptureWork {
        owner: RetainedOrigin {
            route: Route(9), dispatch: Dispatch(41), reply: 82, token: 73,
            source: PhysicalSource { domain: PhysicalDomain::Provider { catalog: 1, domain: 2 } },
        },
        caller: 11, packet: 0x1000, length: 64, generation,
        handle: 12, expected_file: 13,
        phase: CapturePhase::Capture, retry_100ns: 10, uncertain: false,
    }
}

#[test]
fn busy_keeps_exact_call_reply_and_enters_no_io() {
    reset(); state().lock().unwrap().mode = CaptureMode::BusyThenReady;
    let mut work = row(42);
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Wait));
    assert!(matches!(work.phase, CapturePhase::Capture));
    assert_eq!(work.owner.reply, 82);
    assert_eq!(work.owner.token, 73);
    assert_eq!(work.generation, 42);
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
fn wrong_generation_replies_once_without_entering_io() {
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
    assert!(matches!(unsafe { work.advance(10 + CAPTURE_RETRY_100NS) }, CaptureStep::Finished));
    let s = state().lock().unwrap();
    assert_eq!((s.wakes, s.retired), (1, 1));
}

#[test]
fn source_mismatch_before_capture_fences_packet_and_reply() {
    reset(); state().lock().unwrap().mismatch = true;
    let mut work = row(42);
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Wait));
    assert!(work.uncertain);
    assert!(matches!(work.phase, CapturePhase::Capture));
    assert!(matches!(unsafe { work.advance(10 + CAPTURE_RETRY_100NS) }, CaptureStep::Wait));
    let s = state().lock().unwrap();
    assert_eq!((s.captures, s.submits, s.wakes), (0, 0, 0));
}

#[test]
fn source_mismatch_after_capture_fences_effect_and_reply() {
    reset(); state().lock().unwrap().mismatch_after_capture = true;
    let mut work = row(42);
    assert!(matches!(unsafe { work.advance(10) }, CaptureStep::Wait));
    assert!(work.uncertain);
    let s = state().lock().unwrap();
    assert_eq!((s.captures, s.submits, s.wakes), (1, 0, 0));
}
"#;
