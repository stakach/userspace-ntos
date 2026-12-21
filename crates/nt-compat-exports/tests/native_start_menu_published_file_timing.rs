//! A native File's exact pending owner can publish before the syscall tail, and the
//! global work pump can send its Reply there. Exercise the real timing observer at
//! this ordering boundary without changing the authoritative File/Reply protocol.

use std::process::Command;

const NT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");
const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/start_menu_latency_trace.rs");
const TIMING: &str = include_str!("../../nt-hosted-runtime/src/start_thread_call_timing.rs");

fn function(source: &'static str, signature: &str) -> &'static str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let end = start + source[start..].find("\n}").expect("function terminator") + 2;
    &source[start..end]
}

// The old route registers in syscall_tail, after the actual NT global work pump.
// Once the production early registration helper lands, extract that helper too and
// drive this fixture through its actual exact-owner admission rather than this
// source-order switch; the physical-send boundary and real timing state stay the same.
fn registers_before_global_work() -> bool {
    let publication = NT.find("sc.published_file_io = file_dispatch_handoff::finish_after_inline_retirement(")
        .expect("exact File ownership publication");
    let global = NT[publication..].find("redrive_global_post_syscall_work(")
        .map(|offset| publication + offset).expect("post-publication global work");
    let early = NT[publication..global].contains("sc.observe_published_file_timing(");
    let tail = function(TAIL, "pub(super) unsafe fn syscall_tail(");
    let handler_return = tail.find("start_menu_latency_trace::handler_returned(token)")
        .expect("handler timing boundary");
    let file_branch = tail.find("if let Some(published) = sc.published_file_io.take() {")
        .expect("published owner tail");
    assert!(handler_return < file_branch);
    let branch = &tail[file_branch..];
    let register = branch.find("start_menu_latency_trace::file_parked(token)")
        .expect("published File timing park");
    let redrive = branch.find("pending_file_io_redrive_all(").expect("File tail redrive");
    assert!(register < redrive);
    early
}

#[test]
fn exact_published_file_reply_during_global_work_keeps_one_confirmed_observation() {
    let early = registers_before_global_work();
    let mut fixture = format!("{SUPPORT}\nmod actual {{\n{TIMING}\n}}\nuse actual::*;\nconst EARLY: bool = {early};\n");
    for signature in [
        "pub(crate) fn handler_returned(",
        "pub(crate) fn wait_parked(",
        "pub(crate) fn file_parked(",
        "fn unique_parked_token(",
        "pub(crate) fn physical_call_recycled(",
        "pub(crate) fn observe_parked_reply(",
        "fn remove_parked_token(",
        "fn parked_reply_ready_at(",
        "pub(crate) fn normal_reply_ready(",
        "pub(crate) fn reply_send_result(",
        "pub(crate) fn abandon_unobserved(",
    ] {
        fixture.push_str(function(TRACE, signature));
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("nt-start-published-file-timing-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    let result = if compiled.status.success() {
        Some(Command::new(&binary).arg("--test-threads=1").output().unwrap())
    } else { None };
    let _ = std::fs::remove_dir_all(&directory);
    assert!(compiled.status.success(), "actual Start File timing observer fixture:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "actual Start File timing observer fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SpanOwner { process_index: usize, process_generation: u64, thread_id: u64, thread_generation: u64 }
const OWNER: SpanOwner = SpanOwner { process_index: 24, process_generation: 21, thread_id: 624, thread_generation: 1 };
const BADGE: u64 = 46;
const REQUEST: u64 = 14695;
const SSN: u32 = 0xbf;
const CALL_SLOTS: usize = 16;
const CALL_TOP: usize = 8;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedThreadRole;
mod nt_user_host { pub mod root_handoff_readmission {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Admission { sequence: u64, reply: u64 }
    impl Admission { pub fn reply(self) -> u64 { self.reply } }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct HandoffKey<T> { admission: Admission, role: std::marker::PhantomData<T> }
    impl<T: Copy> HandoffKey<T> {
        pub fn new(sequence: u64, reply: u64) -> Self { Self { admission: Admission { sequence, reply }, role: std::marker::PhantomData } }
        pub fn admission(self) -> Admission { self.admission }
    }
} }
use nt_user_host::root_handoff_readmission::HandoffKey;
#[derive(Clone, Copy)]
struct StartCallTimingToken { call: CallToken, key: HandoffKey<HostedThreadRole> }
#[derive(Clone, Copy)]
enum ClientReplyTimingObservation {
    NewlyAcknowledged(HandoffKey<HostedThreadRole>), AlreadyAcknowledged, UnverifiedDelivered, Refused,
}
mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus { pub const PENDING: Self = Self(0x103); pub fn raw(self) -> i32 { self.0 } }
}
mod serial_records { pub fn is_root_executor() -> bool { true } }
static NOW: AtomicU64 = AtomicU64::new(0);
static REFUSALS: AtomicU64 = AtomicU64::new(0);
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::SeqCst) }
fn set_time(now: u64) { NOW.store(now, Ordering::SeqCst); }
fn timing_refusal(_: &[u8], _: TimingRefusal) { REFUSALS.fetch_add(1, Ordering::SeqCst); }
static mut CALL_TIMING: StartThreadCallTiming<CALL_SLOTS, CALL_TOP> = StartThreadCallTiming::new();
static mut PARKED_CALL_TOKENS: [Option<StartCallTimingToken>; CALL_SLOTS] = [None; CALL_SLOTS];
fn token() -> StartCallTimingToken { unsafe {
    CALL_TIMING = StartThreadCallTiming::new(); PARKED_CALL_TOKENS = [None; CALL_SLOTS];
    REFUSALS.store(0, Ordering::SeqCst);
    CALL_TIMING.arm(OWNER, BADGE, REQUEST, 10).unwrap();
    let key = HandoffKey::new(71, 93);
    let call = CALL_TIMING.enter(OWNER, BADGE, 1, SSN, ReplyKey::new(71, 93).unwrap(), 100).unwrap();
    StartCallTimingToken { call, key }
} }
fn register_exact_park(token: StartCallTimingToken) {
    set_time(200); handler_returned(token);
    set_time(300); file_parked(token);
}
fn send_exact(token: StartCallTimingToken) {
    set_time(500);
    observe_parked_reply(93, true, 0, 400, ClientReplyTimingObservation::NewlyAcknowledged(token.key));
    physical_call_recycled(token.key);
}
fn finish() -> TimingSnapshot<CALL_TOP> { unsafe { CALL_TIMING.finish(OWNER, BADGE, REQUEST, 800).unwrap() } }
fn parked_rows() -> usize { unsafe { PARKED_CALL_TOKENS.iter().flatten().count() } }
"#;

const CASES: &str = r#"
#[test]
fn exact_ack_before_tail_counts_once_and_does_not_leave_stale_timing_owner() {
    let token = token();
    // Actual source ordering is publication -> global pump -> syscall tail. The
    // physical owner and its checked ACK are mocked only at that pump boundary.
    if EARLY { register_exact_park(token); }
    send_exact(token);
    if !EARLY {
        set_time(600); handler_returned(token);
        set_time(700); file_parked(token);
    }
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 1, "the authoritative physical send was already acknowledged before the tail");
    assert_eq!(snapshot.confirmed_calls.total.replies, 1);
    assert_eq!(snapshot.confirmed_calls.total.total_100ns, 400);
    assert_eq!(snapshot.open_calls, 0);
    assert!(!snapshot.coverage_lost);
    assert_eq!(parked_rows(), 0);
    assert_eq!(REFUSALS.load(Ordering::SeqCst), 0);
}

#[test]
fn actual_observer_later_exact_ack_is_a_control_and_cannot_confirm_twice() {
    let token = token();
    register_exact_park(token);
    send_exact(token);
    send_exact(token);
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 1);
    assert_eq!(snapshot.open_calls, 0);
    assert_eq!(parked_rows(), 0);
}

#[test]
fn same_numeric_reply_different_admission_is_not_proof_before_exact_send() {
    let token = token();
    register_exact_park(token);
    let foreign = HandoffKey::new(72, 93);
    set_time(450);
    observe_parked_reply(93, true, 0, 400, ClientReplyTimingObservation::NewlyAcknowledged(foreign));
    physical_call_recycled(foreign);
    assert_eq!(parked_rows(), 1);
    send_exact(token);
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 1);
    assert_eq!(snapshot.confirmed_calls.total.total_100ns, 400);
    assert_eq!(parked_rows(), 0);
}

#[test]
fn unverified_or_wrong_shape_reply_never_claims_confirmed_interval() {
    for observation in [ClientReplyTimingObservation::UnverifiedDelivered, ClientReplyTimingObservation::Refused] {
        let token = token();
        register_exact_park(token);
        set_time(500);
        observe_parked_reply(93, true, 0, 400, observation);
        physical_call_recycled(token.key);
        let snapshot = finish();
        assert_eq!(snapshot.confirmed_replies, 0);
        assert_eq!(snapshot.open_calls, 0);
        assert!(snapshot.coverage_lost);
        assert_eq!(parked_rows(), 0);
    }
    let token = token();
    register_exact_park(token);
    set_time(500);
    observe_parked_reply(93, false, 0, 400, ClientReplyTimingObservation::NewlyAcknowledged(token.key));
    physical_call_recycled(token.key);
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 0);
    assert_eq!(snapshot.open_calls, 0);
    assert_eq!(parked_rows(), 0);
}

#[test]
fn direct_return_without_published_reply_owner_stays_on_normal_timing_path() {
    let token = token();
    assert_eq!(parked_rows(), 0);
    set_time(600); handler_returned(token);
    set_time(650); normal_reply_ready(token, 0);
    set_time(700); reply_send_result(token, ClientReplyTimingObservation::NewlyAcknowledged(token.key));
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 1);
    assert_eq!(snapshot.confirmed_calls.total.total_100ns, 600);
    assert_eq!(snapshot.open_calls, 0);
    assert_eq!(parked_rows(), 0);
}
"#;
