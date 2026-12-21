//! A native File's exact pending owner can publish before the syscall tail, and the
//! global work pump can send its Reply there. Exercise the real timing observer at
//! this ordering boundary without changing the authoritative File/Reply protocol.

use std::process::Command;

const NT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");
const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/start_menu_latency_trace.rs");
const HANDOFF: &str = include_str!("../../../components/ntos-executive/src/file_dispatch_handoff.rs");
const CALLER_SOURCE: &str = include_str!("../../../components/ntos-executive/src/pending_file_caller.rs");
const OUTCOME: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const TIMING: &str = include_str!("../../nt-hosted-runtime/src/start_thread_call_timing.rs");

fn function(source: &'static str, signature: &str) -> &'static str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let end = start + source[start..].find("\n}").expect("function terminator") + 2;
    &source[start..end]
}

// Check the real integration order and extract the actual early helpers below.
fn check_native_order() {
    let publication = NT.find("sc.published_file_io = file_dispatch_handoff::finish_after_inline_retirement(")
        .expect("exact File ownership publication");
    let early = NT[publication..].find("sc.observe_published_file_timing(")
        .map(|offset| publication + offset).expect("early timing registration");
    let global = NT[publication..].find("redrive_global_post_syscall_work(")
        .map(|offset| publication + offset).expect("post-publication global work");
    assert!(publication < early && early < global);
    let tail = function(TAIL, "pub(super) unsafe fn syscall_tail(");
    let handler_return = tail.find("start_menu_latency_trace::handler_returned(token)")
        .expect("handler timing boundary");
    let file_branch = tail.find("if let Some(published) = sc.published_file_io.take() {")
        .expect("published owner tail");
    assert!(handler_return < file_branch);
    let branch = &tail[file_branch..];
    let redrive = branch.find("pending_file_io_redrive_all(").expect("File tail redrive");
    assert!(!branch[..redrive].contains("start_menu_latency_trace::file_parked(token)"),
        "the later tail must not register an already-transferred timing token");
}

fn method(source: &'static str, signature: &str) -> String {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let end = start + source[start..].find("\n    }").expect("method terminator") + 6;
    source[start..end].replace("pub(super)", "pub(crate)")
}

#[test]
fn exact_published_file_reply_during_global_work_keeps_one_confirmed_observation() {
    check_native_order();
    let mut fixture = format!("{SUPPORT}\nmod actual {{\n{TIMING}\n}}\nuse actual::*;\n");
    for signature in [
        "pub(crate) fn handler_returned(",
        "pub(crate) fn observe_published_file_park(",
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
    // The absent field is an unobserved metric in the pre-implementation fixture.
    // Once implemented, the accessor reads the actual finished span, never mock accounting.
    let observed_early_parks = if TIMING.contains("pub early_published_file_parks: u64") {
        "Some(snapshot.early_published_file_parks)"
    } else {
        "None"
    };
    fixture.push_str(&format!("\nfn observed_early_parks(snapshot: &TimingSnapshot<CALL_TOP>) -> Option<u64> {{ {observed_early_parks} }}\n"));
    if TRACE.contains("fn register_file_park(") {
        fixture.push_str(function(TRACE, "fn register_file_park("));
        fixture.push('\n');
    }
    fixture.push_str("\nmod pending_file_caller {\nuse super::*;\n");
    fixture.push_str(function(CALLER_SOURCE, "fn matches_caller("));
    fixture.push('\n');
    fixture.push_str(function(CALLER_SOURCE, "pub(crate) unsafe fn caller("));
    fixture.push_str("\n}\nimpl PublishedFileIo {\n");
    for signature in ["unsafe fn waiting_pending(", "pub(super) unsafe fn observe_start_timing("] {
        fixture.push_str(&method(HANDOFF, signature));
        fixture.push('\n');
    }
    fixture.push_str("}\nimpl SyscallOutcome {\n");
    fixture.push_str(&method(OUTCOME, "pub(super) unsafe fn observe_published_file_timing("));
    fixture.push_str("\n}\n");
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

#[test]
fn published_file_parks_emit_one_exact_span_receipt_at_successful_cutoff() {
    let finish = function(TRACE, "fn finish_call_timing(");
    let checked_finish = finish.find("let snapshot = match snapshot {")
        .expect("checked timing cutoff");
    let print = finish.find("print_published_file_parks(&snapshot)")
        .expect("publish the early-park census only for a finished timing span");
    assert!(checked_finish < print);
    assert_eq!(TRACE.matches("[start-menu-published-file-parks]").count(), 1);
    let emitter = function(TRACE, "fn print_published_file_parks(");
    assert!(emitter.contains("serial_records::print_exact_line("));
    for field in ["pi=", "pgen=", "tid=", "tgen=", "badge=", "request=",
                  "cutoff-100ns=", "early-published-file-parks="] {
        assert!(emitter.contains(field), "missing exact receipt field {field}");
    }
    for coordinate in ["snapshot.owner", "snapshot.badge", "snapshot.request_dispatch_id",
                       "snapshot.finish_at_100ns", "snapshot.early_published_file_parks"] {
        assert!(emitter.contains(coordinate), "missing measured coordinate {coordinate}");
    }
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
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct HostedThreadRole;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessGeneration { Hosted(u64), Temporary(u64) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProcessIdentity { pid: u32, generation: ProcessGeneration }
const PROCESS: ProcessIdentity = ProcessIdentity { pid: 620, generation: ProcessGeneration::Hosted(21) };
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ThreadLifetime { pid: u32, tid: u32, generation: u64 }
impl ThreadLifetime {
    fn process_id(self) -> u32 { self.pid }
    fn thread_id(self) -> u32 { self.tid }
    fn generation(self) -> u64 { self.generation }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding<T> { pi: usize, process: ProcessIdentity, tid: u64, badge: u64, tcb: u64, role: T }
const TCB: u64 = 101;
mod nt_user_host {
    pub mod process_identity { pub use crate::ProcessGeneration; }
    pub mod root_handoff_readmission {
        use super::super::{Binding, PROCESS, OWNER, BADGE, TCB};
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct Admission { sequence: u64, reply: u64 }
        impl Admission {
            pub fn reply(self) -> u64 { self.reply }
            pub fn admission_sequence(self) -> u64 { self.sequence }
        }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct HandoffKey<T> { admission: Admission, binding: Binding<T> }
        impl<T: Copy + Default> HandoffKey<T> {
            pub fn new(sequence: u64, reply: u64) -> Self { Self { admission: Admission { sequence, reply },
                binding: Binding { pi: OWNER.process_index, process: PROCESS, tid: OWNER.thread_id,
                    badge: BADGE, tcb: TCB, role: T::default() } } }
            pub fn admission(self) -> Admission { self.admission }
            pub fn binding(self) -> Binding<T> { self.binding }
        }
    }
    pub mod provider_logical_caller {
        use super::super::*;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct ProviderLogicalCaller { pub pi: usize, pub process: ProcessIdentity, pub thread: ThreadLifetime,
            pub badge: u64, pub tcb: u64 }
        impl ProviderLogicalCaller {
            pub fn pi(self) -> usize { self.pi }
            pub fn process(self) -> ProcessIdentity { self.process }
            pub fn thread(self) -> ThreadLifetime { self.thread }
            pub fn badge(self) -> u64 { self.badge }
            pub fn tcb(self) -> u64 { self.tcb }
        }
    }
}
use nt_user_host::root_handoff_readmission::HandoffKey;
#[derive(Clone, Copy)]
pub(crate) struct StartCallTimingToken { call: CallToken, key: HandoffKey<HostedThreadRole> }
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

// Physical ownership sinks. The real eligibility/attribution helpers read these exact
// records; this fixture does not model provider dispatch or change native Reply ownership.
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;
const CALLER: ProviderLogicalCaller = ProviderLogicalCaller { pi: OWNER.process_index, process: PROCESS,
    thread: ThreadLifetime { pid: PROCESS.pid, tid: OWNER.thread_id as u32, generation: OWNER.thread_generation },
    badge: BADGE, tcb: TCB };
mod nt_io_manager {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct PendingFileIoIdentity { pub slot: usize, pub generation: u64 }
    impl PendingFileIoIdentity { pub fn slot(self) -> usize { self.slot } }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct PendingFileIo { pub irp_id: u64, pub pi: u32, pub tid: u64, pub badge: u64,
        pub consumer_abandoned: bool, pub reply_required: bool, pub reply_cap: u64 }
}
use nt_io_manager::{PendingFileIo, PendingFileIoIdentity};
const FILE_IDENTITY: PendingFileIoIdentity = PendingFileIoIdentity { slot: 3, generation: 7 };
const FILE_ROW: PendingFileIo = PendingFileIo { irp_id: 719, pi: OWNER.process_index as u32,
    tid: OWNER.thread_id, badge: BADGE, consumer_abandoned: false, reply_required: true, reply_cap: 93 };
static mut LIVE_ROW: Option<(PendingFileIoIdentity, PendingFileIo)> = Some((FILE_IDENTITY, FILE_ROW));
static mut LIVE_CALLER: Option<(PendingFileIoIdentity, ProviderLogicalCaller)> = Some((FILE_IDENTITY, CALLER));
static mut PARKED_BADGE: Option<u64> = Some(BADGE);
struct PendingTable;
impl PendingTable {
    fn get_exact(&self, identity: PendingFileIoIdentity) -> Option<PendingFileIo> { unsafe {
        LIVE_ROW.filter(|(key, _)| *key == identity).map(|(_, row)| row)
    } }
}
static PENDING_FILE_IO: PendingTable = PendingTable;
fn thread_wait_state_badge_parked(badge: u64) -> bool { unsafe { PARKED_BADGE == Some(badge) } }
struct CallerTable;
impl CallerTable {
    fn get_published(&self, slot: usize, identity: PendingFileIoIdentity) -> Option<ProviderLogicalCaller> {
        unsafe { LIVE_CALLER.filter(|(key, _)| key.slot == slot && *key == identity).map(|(_, caller)| caller) }
    }
}
static CALLERS: CallerTable = CallerTable;
#[derive(Clone, Copy)]
struct PublishedFileIo { identity: PendingFileIoIdentity, irp_id: u64, badge: u64, tid: u64, wait_for_completion: bool }
const PUBLISHED: PublishedFileIo = PublishedFileIo { identity: FILE_IDENTITY, irp_id: FILE_ROW.irp_id,
    badge: BADGE, tid: OWNER.thread_id, wait_for_completion: true };
struct SyscallOutcome { published_file_io: Option<PublishedFileIo>, start_timing_token: Option<StartCallTimingToken> }
fn published_outcome(token: StartCallTimingToken) -> SyscallOutcome {
    SyscallOutcome { published_file_io: Some(PUBLISHED), start_timing_token: Some(token) }
}
pub mod runtime {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum HostedFileReplyOwnerSnapshot {
        Retained { delivered: bool, acknowledged: bool, can_park: bool }, Recycled(HostedFileReplyCompletion),
        Released(HostedFileReplyCompletion), Absent, Duplicate, Unknown,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum HostedFileReplyCompletion { Acknowledged, Cancelled, Restarted }
    pub unsafe fn hosted_file_reply_owner_snapshot(key: HandoffKey<HostedThreadRole>) -> HostedFileReplyOwnerSnapshot {
        if PHYSICAL_KEY == Some(key) { PHYSICAL_OWNER } else { HostedFileReplyOwnerSnapshot::Absent }
    }
}
use runtime::{HostedFileReplyOwnerSnapshot as PhysicalOwner, HostedFileReplyCompletion as PhysicalCompletion};
static mut PHYSICAL_KEY: Option<HandoffKey<HostedThreadRole>> = None;
static mut PHYSICAL_OWNER: PhysicalOwner = PhysicalOwner::Retained { delivered: true, acknowledged: false, can_park: true };
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub use crate::runtime; } } }
mod start_menu_latency_trace {
    pub(crate) use crate::{observe_published_file_park, abandon_unobserved, StartCallTimingToken};
}
fn token() -> StartCallTimingToken { unsafe {
    CALL_TIMING = StartThreadCallTiming::new(); PARKED_CALL_TOKENS = [None; CALL_SLOTS];
    REFUSALS.store(0, Ordering::SeqCst);
    CALL_TIMING.arm(OWNER, BADGE, REQUEST, 10).unwrap();
    let key = HandoffKey::new(71, 93);
    LIVE_ROW = Some((FILE_IDENTITY, FILE_ROW)); LIVE_CALLER = Some((FILE_IDENTITY, CALLER));
    PARKED_BADGE = Some(BADGE); PHYSICAL_KEY = Some(key);
    PHYSICAL_OWNER = PhysicalOwner::Retained { delivered: true, acknowledged: false, can_park: true };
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
    unsafe { PHYSICAL_OWNER = PhysicalOwner::Recycled(PhysicalCompletion::Acknowledged); }
}
fn finish() -> TimingSnapshot<CALL_TOP> { unsafe { CALL_TIMING.finish(OWNER, BADGE, REQUEST, 800).unwrap() } }
fn parked_rows() -> usize { unsafe { PARKED_CALL_TOKENS.iter().flatten().count() } }
"#;

const CASES: &str = r#"
#[test]
fn exact_ack_before_tail_counts_once_and_does_not_leave_stale_timing_owner() {
    let token = token();
    let mut sc = published_outcome(token);
    // Native owner publication precedes the global pump. Execute the real diagnostic
    // registration via SyscallOutcome, then model the physical checked ACK at the pump.
    set_time(300);
    unsafe { sc.observe_published_file_timing(); }
    assert!(sc.start_timing_token.is_none());
    assert_eq!(parked_rows(), 1);
    send_exact(token);
    // The real tail consults only its remaining timing token; this transferred token
    // cannot be observed a second time, even if the old File row already retired.
    set_time(600);
    if let Some(token) = sc.start_timing_token { handler_returned(token); }
    assert_eq!(parked_rows(), 0);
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
    assert_eq!(observed_early_parks(&snapshot).unwrap_or(0), 0, "legacy tail registration is not early");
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

fn assert_early_refused(mut sc: SyscallOutcome, token: StartCallTimingToken) {
    set_time(300);
    unsafe { sc.observe_published_file_timing(); }
    assert!(sc.start_timing_token.is_none());
    assert_eq!(parked_rows(), 0);
    // Even a later exact ACK cannot backfill an unverified publication interval.
    send_exact(token);
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 0);
    assert_eq!(snapshot.open_calls, 0);
    assert!(snapshot.coverage_lost);
    assert_eq!(parked_rows(), 0);
    assert_eq!(observed_early_parks(&snapshot).unwrap_or(0), 0, "refused owners never count");
}

#[test]
fn stale_or_ineligible_file_row_never_registers_a_timing_owner() {
    let current = token();
    unsafe { LIVE_ROW = None; }
    assert_early_refused(published_outcome(current), current);
    let current = token();
    unsafe { LIVE_ROW = Some((PendingFileIoIdentity { generation: 8, ..FILE_IDENTITY }, FILE_ROW)); }
    assert_early_refused(published_outcome(current), current);
    for row in [
        PendingFileIo { irp_id: 720, ..FILE_ROW },
        PendingFileIo { tid: 625, ..FILE_ROW },
        PendingFileIo { badge: 47, ..FILE_ROW },
        PendingFileIo { consumer_abandoned: true, ..FILE_ROW },
        PendingFileIo { reply_required: false, ..FILE_ROW },
        PendingFileIo { reply_cap: 0, ..FILE_ROW },
        PendingFileIo { reply_cap: 94, ..FILE_ROW },
    ] {
        let current = token();
        unsafe { LIVE_ROW = Some((FILE_IDENTITY, row)); }
        assert_early_refused(published_outcome(current), current);
    }
    let current = token();
    unsafe { PARKED_BADGE = None; }
    assert_early_refused(published_outcome(current), current);
    let current = token();
    unsafe { LIVE_CALLER = None; }
    assert_early_refused(published_outcome(current), current);
}

#[test]
fn original_logical_caller_must_match_the_exact_timing_binding() {
    for caller in [
        ProviderLogicalCaller { process: ProcessIdentity { generation: ProcessGeneration::Hosted(22), ..PROCESS }, ..CALLER },
        ProviderLogicalCaller { process: ProcessIdentity { generation: ProcessGeneration::Temporary(21), ..PROCESS }, ..CALLER },
        ProviderLogicalCaller { process: ProcessIdentity { pid: 621, ..PROCESS }, ..CALLER },
        ProviderLogicalCaller { thread: ThreadLifetime { generation: 2, ..CALLER.thread }, ..CALLER },
        ProviderLogicalCaller { thread: ThreadLifetime { pid: 621, ..CALLER.thread }, ..CALLER },
        ProviderLogicalCaller { tcb: 102, ..CALLER },
        ProviderLogicalCaller { pi: 25, ..CALLER },
        ProviderLogicalCaller { thread: ThreadLifetime { tid: 625, ..CALLER.thread }, ..CALLER },
        ProviderLogicalCaller { badge: 47, ..CALLER },
    ] {
        let current = token();
        // The exact sidecar's pi can legitimately agree with its row but disagree
        // with this event's timing binding. Other mismatches may fail earlier.
        unsafe { LIVE_ROW = Some((FILE_IDENTITY, PendingFileIo { pi: caller.pi as u32, ..FILE_ROW }));
            LIVE_CALLER = Some((FILE_IDENTITY, caller)); }
        assert_early_refused(published_outcome(current), current);
    }
}

#[test]
fn already_recycled_or_uncertain_physical_reply_cannot_register() {
    for owner in [
        PhysicalOwner::Recycled(PhysicalCompletion::Acknowledged),
        PhysicalOwner::Released(PhysicalCompletion::Cancelled),
        PhysicalOwner::Absent,
        PhysicalOwner::Duplicate,
        PhysicalOwner::Unknown,
        PhysicalOwner::Retained { delivered: false, acknowledged: false, can_park: true },
        PhysicalOwner::Retained { delivered: true, acknowledged: true, can_park: true },
        PhysicalOwner::Retained { delivered: true, acknowledged: false, can_park: false },
    ] {
        let current = token();
        unsafe { PHYSICAL_OWNER = owner; }
        assert_early_refused(published_outcome(current), current);
    }
    let current = token();
    unsafe { PHYSICAL_KEY = Some(HandoffKey::new(72, 93)); }
    assert_early_refused(published_outcome(current), current);
    let current = token();
    let mut sc = published_outcome(current);
    sc.start_timing_token = Some(StartCallTimingToken { key: HandoffKey::new(72, 93), ..current });
    assert_early_refused(sc, current);
}

#[test]
fn refused_handler_transition_retires_only_the_unobserved_timing_row() {
    let current = token();
    set_time(200);
    assert!(handler_returned(current));
    assert_early_refused(published_outcome(current), current);
}

#[test]
fn direct_return_without_published_waiting_owner_stays_on_normal_timing_path() {
    for published in [None, Some(PublishedFileIo { wait_for_completion: false, ..PUBLISHED })] {
        let current = token();
        let mut sc = SyscallOutcome { published_file_io: published, start_timing_token: Some(current) };
        set_time(300);
        unsafe { sc.observe_published_file_timing(); }
        assert_eq!(parked_rows(), 0);
        let token = sc.start_timing_token.take().expect("the ordinary tail still owns the timing token");
        set_time(600); assert!(handler_returned(token));
        set_time(650); normal_reply_ready(token, 0);
        set_time(700); reply_send_result(token, ClientReplyTimingObservation::NewlyAcknowledged(token.key));
        let snapshot = finish();
        assert_eq!(snapshot.confirmed_replies, 1);
        assert_eq!(snapshot.confirmed_calls.total.total_100ns, 600);
        assert_eq!(observed_early_parks(&snapshot).unwrap_or(0), 0);
        assert_eq!(snapshot.open_calls, 0);
        assert_eq!(parked_rows(), 0);
    }
}


#[test]
fn successful_early_registration_remains_one_after_ack_and_duplicate_syscall_helper() {
    let current = token();
    let mut sc = published_outcome(current);
    set_time(300);
    unsafe {
        sc.observe_published_file_timing();
        sc.observe_published_file_timing();
    }
    assert!(sc.start_timing_token.is_none());
    assert_eq!(parked_rows(), 1);
    send_exact(current);
    assert_eq!(parked_rows(), 0);
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 1);
    assert_eq!(observed_early_parks(&snapshot), Some(1),
        "the actual fresh early registration must survive token retirement in the span census");
}

#[test]
fn duplicate_admission_with_an_existing_legacy_registration_is_not_a_fresh_early_park() {
    let existing = token();
    register_exact_park(existing);
    let another = unsafe { CALL_TIMING.enter(OWNER, BADGE, 2, SSN,
        ReplyKey::new(71, 93).unwrap(), 350).unwrap() };
    let mut sc = published_outcome(StartCallTimingToken { call: another, key: existing.key });
    set_time(400);
    unsafe { sc.observe_published_file_timing(); }
    assert!(sc.start_timing_token.is_none());
    assert_eq!(parked_rows(), 1, "the previous exact association is preserved");
    send_exact(existing);
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 1);
    assert!(snapshot.coverage_lost);
    assert_eq!(observed_early_parks(&snapshot).unwrap_or(0), 0,
        "file_parked success also includes handled duplicate abandonment");
}

#[test]
fn exhausted_parked_correlation_storage_is_not_a_fresh_early_park() {
    let current = token();
    // Defensive storage-capacity fixture: all slots already hold other diagnostic
    // admission keys. No real physical Call or guest state is changed.
    unsafe {
        for index in 0..CALL_SLOTS {
            PARKED_CALL_TOKENS[index] = Some(StartCallTimingToken {
                call: current.call, key: HandoffKey::new(100 + index as u64, 200 + index as u64),
            });
        }
    }
    let mut sc = published_outcome(current);
    set_time(300);
    unsafe { sc.observe_published_file_timing(); }
    assert!(sc.start_timing_token.is_none());
    assert_eq!(parked_rows(), CALL_SLOTS);
    send_exact(current);
    let snapshot = finish();
    assert_eq!(snapshot.confirmed_replies, 0);
    assert_eq!(snapshot.open_calls, 0);
    assert!(snapshot.coverage_lost);
    assert_eq!(observed_early_parks(&snapshot).unwrap_or(0), 0,
        "file_parked success also includes handled capacity abandonment");
}

#[test]
fn span_rearm_and_stale_previous_span_token_cannot_inherit_early_park_count() {
    let first = token();
    let mut sc = published_outcome(first);
    set_time(300);
    unsafe { sc.observe_published_file_timing(); }
    send_exact(first);
    // Wrong cutoff may not consume the active measured span.
    assert_eq!(unsafe { CALL_TIMING.finish(OWNER, BADGE, REQUEST + 1, 700).err() },
        Some(TimingRefusal::WrongSpan));
    let first_snapshot = finish();
    assert_eq!(first_snapshot.confirmed_replies, 1);
    // Arm a successor on the same timing object; do not reset the fixture's ledger.
    unsafe {
        CALL_TIMING.arm(OWNER, BADGE, REQUEST + 1, 900).unwrap();
        PHYSICAL_OWNER = PhysicalOwner::Retained { delivered: true, acknowledged: false, can_park: true };
    }
    set_time(1000);
    observe_published_file_park(first, 93, CALLER);
    assert_eq!(parked_rows(), 0);
    let second = unsafe { CALL_TIMING.finish(OWNER, BADGE, REQUEST + 1, 1100).unwrap() };
    assert_eq!(second.confirmed_replies, 0);
    assert_eq!(observed_early_parks(&second).unwrap_or(0), 0);
}

"#;
