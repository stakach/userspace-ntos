//! Bounded, read-only timing from Explorer's copied-back Start request to its first
//! successful window positioning call. The caller is generation checked at both ends;
//! the observed HWNDs are evidence, never authority for a window action.

use crate::*;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_hosted_runtime::{
    CallToken, HandlerState, OpenCallPhase, ReplyKey, ReplyReceipt, RuntimeSample, SettledState, SpanOwner, StartMenuPhase,
    StartMenuPositionCompletion, StartMenuPositionEvent, StartMenuPositionObservation,
    StartMenuRequest, StartThreadCallTiming, TimingIntervalKind, TimingRefusal, TimingSnapshot,
    StartMenuGeometry, StartMenuGeometryCall, StartMenuGeometryResult,
    StartMenuGeometryRefusal, StartMenuGeometryTrace, CONFIRMED_CALL_AGGREGATE_CAPACITY,
};

const RUNTIME_ROWS: usize = 4;
const RUNTIME_READ_LIMIT: u64 = 2 * RUNTIME_ROWS as u64;
const CALL_SLOTS: usize = 16;
const CALL_TOP: usize = 8;
const GEOMETRY_CALL_SLOTS: usize = 64;

#[derive(Clone, Copy)]
struct RuntimeStamp {
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    sample: RuntimeSample,
    at_100ns: u64,
}

/// Root-accounted serial output sampled beside an existing phase timestamp. Supplied
/// and emitted bytes may differ where a framed record crosses the observation boundary.
#[derive(Clone, Copy)]
struct RootSerialStamp {
    at_100ns: u64,
    at_tsc: u64,
    supplied_bytes: u64,
    record_bytes: u64,
    record_ticks: u64,
}

struct RootSerialDelta {
    elapsed_tsc: u64,
    supplied_bytes: u64,
    record_bytes: u64,
    record_ticks: u64,
}

fn capture_root_serial(at_100ns: u64) -> Option<RootSerialStamp> {
    if !crate::serial_records::is_root_executor() { return None; }
    let at_tsc = crate::disk_census_ticks();
    let supplied_bytes = crate::serial_records::root_serial_bytes();
    let (record_bytes, record_ticks) = crate::serial_records::root_record_cost();
    Some(RootSerialStamp { at_100ns, at_tsc, supplied_bytes, record_bytes, record_ticks })
}

#[derive(Clone, Copy)]
struct RuntimeRow {
    owner: SpanOwner,
    badge: u64,
    request_dispatch_id: u64,
    baseline_attempted: bool,
    baseline_sample: Option<RuntimeStamp>,
    baseline_failure: Option<&'static [u8]>,
    completion: Option<StartMenuPositionObservation>,
    serial_start: Option<RootSerialStamp>,
}

impl RuntimeRow {
    fn root_serial_delta(&self, badge: u64, observation: StartMenuPositionObservation,
        cutoff_100ns: u64, end: RootSerialStamp) -> Option<RootSerialDelta> {
        if self.owner != observation.owner || self.badge != badge
            || self.request_dispatch_id != observation.request_dispatch_id
            || self.completion.is_some()
        {
            return None;
        }
        let start = self.serial_start?;
        // A retained position's phase timestamp is its provisional candidate. The actual
        // settlement is the cutoff of both the confirmed Call and root serial windows.
        if start.at_100ns != observation.request_at_100ns
            || observation.position_at_100ns < start.at_100ns
            || observation.position_at_100ns > cutoff_100ns
            || end.at_100ns != cutoff_100ns
        {
            return None;
        }
        let elapsed_tsc = end.at_tsc.checked_sub(start.at_tsc)?;
        let record_ticks = end.record_ticks.checked_sub(start.record_ticks)?;
        if record_ticks > elapsed_tsc { return None; }
        Some(RootSerialDelta {
            elapsed_tsc,
            supplied_bytes: end.supplied_bytes.checked_sub(start.supplied_bytes)?,
            record_bytes: end.record_bytes.checked_sub(start.record_bytes)?,
            record_ticks,
        })
    }
}

// The executive's root event loop is the sole owner. Neither observation invokes a
// provider, retains a Reply, or holds a borrow across a nested callback.
static mut PHASES: StartMenuPhase<RUNTIME_ROWS> = StartMenuPhase::new();
static mut GEOMETRY: StartMenuGeometryTrace<RUNTIME_ROWS, GEOMETRY_CALL_SLOTS> = StartMenuGeometryTrace::new();
static mut RUNTIME: [Option<RuntimeRow>; RUNTIME_ROWS] = [None; RUNTIME_ROWS];
static mut CALL_TIMING: StartThreadCallTiming<CALL_SLOTS, CALL_TOP> = StartThreadCallTiming::new();
// Root-owned diagnostic correlation only. A numeric Reply cap selects an observed
// send, but only the complete physical handoff key can select a timing row.
static mut PARKED_CALL_TOKENS: [Option<StartCallTimingToken>; CALL_SLOTS] = [None; CALL_SLOTS];
static RUNTIME_READS_USED: AtomicU64 = AtomicU64::new(0);
static POSITION_REFUSALS: AtomicU64 = AtomicU64::new(0);
static GEOMETRY_REFUSALS: AtomicU64 = AtomicU64::new(0);
static GEOMETRY_UNPAIRED: AtomicU64 = AtomicU64::new(0);
static GEOMETRY_EXPIRED: AtomicU64 = AtomicU64::new(0);
static CALL_ORDINALS: AtomicU64 = AtomicU64::new(0);
static CALL_TIMING_REFUSALS: AtomicU64 = AtomicU64::new(0);
static CALL_CAPACITY_CENSUS_PRINTED: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub(crate) struct StartCallTimingToken {
    call: CallToken,
    key: nt_user_host::root_handoff_readmission::HandoffKey<HostedThreadRole>,
}

/// A prelude can directly Reply, park, or reject before SyscallOutcome exists.
/// Drop fences those paths as unobserved and releases their bounded timing row.
pub(crate) struct EarlyCallTimingGuard(Option<StartCallTimingToken>);

impl EarlyCallTimingGuard {
    pub(crate) fn new(token: Option<StartCallTimingToken>) -> Self { Self(token) }
    pub(crate) fn take(&mut self) -> Option<StartCallTimingToken> { self.0.take() }
}

impl Drop for EarlyCallTimingGuard {
    fn drop(&mut self) {
        if let Some(token) = self.0.take() {
            abandon_unobserved(token);
        }
    }
}

fn timing_refusal(stage: &'static [u8], refusal: TimingRefusal) {
    if CALL_TIMING_REFUSALS.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    print_str(b"[start-menu-call-timing] refusal stage/reason=");
    print_str(stage);
    print_str(b"/");
    print_str(match refusal {
        TimingRefusal::InvalidIdentity => b"invalid-identity",
        TimingRefusal::AlreadyArmed => b"already-armed",
        TimingRefusal::Unarmed => b"unarmed",
        TimingRefusal::WrongSpan => b"wrong-span",
        TimingRefusal::NonmonotonicOrdinal => b"ordinal-regression",
        TimingRefusal::ClockRegression => b"clock-regression",
        TimingRefusal::Capacity => b"capacity",
        TimingRefusal::UnknownCall => b"unknown-call",
        TimingRefusal::InvalidTransition => b"invalid-transition",
        TimingRefusal::NotReplyable => b"not-replyable",
        TimingRefusal::UnprovenReply => b"unproven-reply",
    });
    print_str(b"\n");
}

fn print_open_call_census(owner: SpanOwner, badge: u64, request_dispatch_id: u64, at_100ns: u64) {
    if CALL_CAPACITY_CENSUS_PRINTED.fetch_add(1, Ordering::Relaxed) != 0 {
        return;
    }
    let observations = unsafe { (&*core::ptr::addr_of!(CALL_TIMING))
        .open_calls_snapshot(owner, badge, request_dispatch_id, at_100ns) };
    let observations = match observations {
        Ok(observations) => observations,
        Err(refusal) => {
            timing_refusal(b"capacity-census", refusal);
            return;
        }
    };
    print_str(b"[start-menu-call-census] owner pi/pgen/tid/tgen/badge/request-dispatch/at-100ns=");
    for value in [owner.process_index as u64, owner.process_generation, owner.thread_id,
        owner.thread_generation, badge, request_dispatch_id, at_100ns] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
    for observation in observations.iter().flatten() {
        let token = observation.token;
        print_str(b"[start-menu-call-census] row ordinal/ssn/admission/reply/phase/elapsed-ms=");
        print_u64(token.ordinal());
        print_str(b"/0x");
        print_hex_u64(token.ssn() as u64);
        print_str(b"/");
        print_u64(token.reply_key().admission_sequence());
        print_str(b"/0x");
        print_hex_u64(token.reply_key().reply());
        print_str(b"/");
        print_str(match observation.phase {
            OpenCallPhase::Entered => b"entered",
            OpenCallPhase::HandlerReturned => b"handler-returned",
            OpenCallPhase::HandlerParked => b"handler-parked",
            OpenCallPhase::Settled(SettledState::Terminal) => b"settled-terminal",
            OpenCallPhase::Settled(SettledState::Pending) => b"settled-pending",
            OpenCallPhase::Settled(SettledState::Uncertain) | OpenCallPhase::Uncertain => b"uncertain",
        });
        print_str(b"/");
        print_u64(observation.elapsed_100ns / 10_000);
        print_str(b"\n");
    }
}

/// The caller has already passed the common syscall's exact badge admission.
/// This token is timing correlation only; the native Call and Reply remain with
/// their existing owners.
pub(crate) fn entered_syscall(
    handler: &ExecNtHandler,
    pi: usize,
    tid: u64,
    badge: u64,
    ssn: u32,
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    reply: u64,
    info: u64,
    raw_ssn: u64,
) -> Option<StartCallTimingToken> {
    if !crate::serial_records::is_root_executor() {
        return None;
    }
    if !unsafe { (&*core::ptr::addr_of!(RUNTIME)).iter().flatten().any(|row| {
        row.owner.process_index == pi && row.owner.thread_id == tid
            && row.badge == badge && row.completion.is_none()
    }) } {
        return None;
    }
    let owner = handler.observed_span_owner(pi, tid, badge)?;
    let Some(request_dispatch_id) = (unsafe { (&*core::ptr::addr_of!(RUNTIME)).iter().flatten()
        .find(|row| row.owner == owner && row.badge == badge && row.completion.is_none())
        .map(|row| row.request_dispatch_id) }) else {
        return None;
    };
    let ordinal = CALL_ORDINALS.fetch_add(1, Ordering::Relaxed).checked_add(1)?;
    let Some(key) = (unsafe {
        crate::spawn_hosts::shared_ingress::owner::runtime::current_hosted_call_key(
            binding, reply, info, raw_ssn)
    }) else {
        if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING))
            .note_unobserved_ingress(owner, badge, ordinal, monotonic_time_100ns()) }
        { timing_refusal(b"missing-admission", refusal); }
        return None;
    };
    let Some(reply_key) = ReplyKey::new(key.admission().admission_sequence(),
        key.admission().reply()) else {
        return None;
    };
    let now = monotonic_time_100ns();
    let result = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).enter(
        owner, badge, ordinal, ssn, reply_key, now,
    ) };
    match result {
        Ok(call) => Some(StartCallTimingToken { call, key }),
        Err(refusal) => {
            timing_refusal(b"enter", refusal);
            if refusal == TimingRefusal::Capacity {
                print_open_call_census(owner, badge, request_dispatch_id, now);
            }
            None
        }
    }
}

/// The selected handler returned to the root tail or committed its waiting File handoff.
/// This records a returned handler, with no assertion about its later Reply status.
pub(crate) fn handler_returned(token: StartCallTimingToken) -> bool {
    if !crate::serial_records::is_root_executor() {
        return false;
    }
    if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).handler_return(
        token.call, HandlerState::Returned, monotonic_time_100ns(),
    ) } {
        if refusal != TimingRefusal::Unarmed {
            timing_refusal(b"handler-return", refusal);
        }
        return false;
    }
    true
}

/// The callback redirect retains the original Reply for a later continuation.
pub(crate) fn callback_redirect_parked(token: StartCallTimingToken) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).park_returned(
        token.call, monotonic_time_100ns(),
    ) } {
        if refusal != TimingRefusal::Unarmed {
            timing_refusal(b"callback-park", refusal);
        }
    }
}

/// The dispatcher waiter owns the retained Reply after the root park commits.
/// This runs before the immediate readiness recheck can send that Reply.
pub(crate) fn wait_parked(token: StartCallTimingToken) -> bool {
    if !crate::serial_records::is_root_executor() {
        return false;
    }
    if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).park_returned(
        token.call, monotonic_time_100ns(),
    ) } {
        if refusal != TimingRefusal::Unarmed {
            timing_refusal(b"wait-park", refusal);
        }
        false
    } else {
        true
    }
}

/// File completions use the shared hosted Reply path. Register only a File
/// whose exact timing row successfully crossed into HandlerParked.
pub(crate) fn file_parked(token: StartCallTimingToken) {
    if !wait_parked(token) {
        return;
    }
    register_file_park(token, false);
}

fn register_file_park(token: StartCallTimingToken, early_published: bool) {
    let existing = unsafe { (&*core::ptr::addr_of!(PARKED_CALL_TOKENS)).iter().flatten()
        .find(|candidate| candidate.key == token.key).copied() };
    if let Some(existing) = existing {
        if existing.call != token.call {
            // One physical admission cannot authorize two diagnostic rows.
            abandon_unobserved(token);
            timing_refusal(b"file-park-duplicate", TimingRefusal::InvalidIdentity);
        }
        return;
    }
    let slot = unsafe { (&*core::ptr::addr_of!(PARKED_CALL_TOKENS))
        .iter().position(Option::is_none) };
    let Some(slot) = slot else {
        // The diagnostic cannot later associate this parked Call with a physical
        // send. Retire only its timing row; the native Reply remains untouched.
        abandon_unobserved(token);
        timing_refusal(b"file-park-map", TimingRefusal::Capacity);
        return;
    };
    unsafe { (&mut *core::ptr::addr_of_mut!(PARKED_CALL_TOKENS))[slot] = Some(token); }
    if early_published {
        if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING))
            .note_early_published_file_park(token.call) }
        {
            if refusal != TimingRefusal::Unarmed {
                timing_refusal(b"early-file-park", refusal);
            }
        }
    }
}

/// Associate a committed waiting File with this event's timing row only while its original
/// caller and physical Call are still exact. A lookup never changes the native owner.
pub(crate) fn observe_published_file_park(
    token: StartCallTimingToken,
    reply: u64,
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
) {
    if !crate::serial_records::is_root_executor() { return; }
    use crate::spawn_hosts::shared_ingress::owner::runtime::{
        hosted_file_reply_owner_snapshot, HostedFileReplyOwnerSnapshot,
    };
    use nt_user_host::process_identity::ProcessGeneration;
    let binding = token.key.binding();
    let admission = token.key.admission();
    let owner = token.call.owner();
    let reply_key = token.call.reply_key();
    let thread = caller.thread();
    let exact = reply != 0 && reply == admission.reply() && reply == reply_key.reply()
        && admission.admission_sequence() == reply_key.admission_sequence()
        && caller.pi() == binding.pi && binding.pi == owner.process_index
        && caller.process() == binding.process
        && binding.process.generation == ProcessGeneration::Hosted(owner.process_generation)
        && u64::from(thread.thread_id()) == binding.tid && binding.tid == owner.thread_id
        && thread.process_id() == binding.process.pid && thread.generation() == owner.thread_generation
        && caller.badge() == binding.badge && binding.badge == token.call.badge()
        && caller.tcb() == binding.tcb;
    if !exact || !matches!(unsafe { hosted_file_reply_owner_snapshot(token.key) },
        HostedFileReplyOwnerSnapshot::Retained { delivered: true, acknowledged: false, can_park: true }
    ) {
        abandon_unobserved(token);
        return;
    }
    if !handler_returned(token) || !wait_parked(token) {
        abandon_unobserved(token);
        return;
    }
    register_file_park(token, true);
}

/// Cap comparison only decides whether to request a typed native receipt. It
/// never identifies a Call or authorizes a timing transition.
pub(crate) fn has_parked_reply_candidate(reply: u64) -> bool {
    crate::serial_records::is_root_executor() && unsafe {
        (&*core::ptr::addr_of!(PARKED_CALL_TOKENS)).iter().flatten()
            .any(|token| token.call.reply_key().reply() == reply)
    }
}

/// Select only one diagnostic token for the complete physical handoff key.
/// The slot index is storage, never Reply authority. A duplicate remains
/// unknown and cannot be used to report a confirmed or terminal interval.
fn unique_parked_token(
    key: nt_user_host::root_handoff_readmission::HandoffKey<HostedThreadRole>,
) -> Result<Option<(usize, StartCallTimingToken)>, ()> {
    let slots = unsafe { &*core::ptr::addr_of!(PARKED_CALL_TOKENS) };
    let mut exact = slots.iter().enumerate().filter_map(|(index, entry)| {
        entry.as_ref().filter(|candidate| candidate.key == key)
            .map(|token| (index, *token))
    });
    let selected = exact.next();
    if exact.next().is_some() { Err(()) } else { Ok(selected) }
}

/// The physical Call has left its completed native row after the replacement
/// pool accepted its Reply. A leftover timing token has no typed send receipt;
/// retire it as unobserved so it cannot occupy a bounded slot indefinitely.
/// This observer does not infer a terminal File result or touch the Reply.
pub(crate) fn physical_call_recycled(
    key: nt_user_host::root_handoff_readmission::HandoffKey<HostedThreadRole>,
) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    match unique_parked_token(key) {
        Ok(Some((_, token))) => abandon_unobserved(token),
        Ok(None) => {},
        Err(()) => timing_refusal(b"file-recycle-duplicate", TimingRefusal::InvalidIdentity),
    }
}

/// The shared hosted Reply path calls this after its physical send. A successful
/// send names the exact retained Call; refused or unverified sends do not.
pub(crate) fn observe_parked_reply(
    reply: u64,
    status_shape: bool,
    status: u64,
    send_started_100ns: u64,
    observation: crate::ClientReplyTimingObservation,
) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    let crate::ClientReplyTimingObservation::NewlyAcknowledged(key) = observation else {
        return;
    };
    if key.admission().reply() != reply {
        return;
    }
    let Ok(Some((slot, token))) = unique_parked_token(key) else { return; };
    unsafe { (&mut *core::ptr::addr_of_mut!(PARKED_CALL_TOKENS))[slot] = None; }
    if !status_shape {
        // APC and wide retry envelopes carry no one-word terminal File status.
        abandon_unobserved(token);
        return;
    }
    if parked_reply_ready_at(token, status, send_started_100ns) {
        reply_send_result(token, observation);
    } else {
        abandon_unobserved(token);
    }
}

fn remove_parked_token(token: StartCallTimingToken) {
    let slots = unsafe { &mut *core::ptr::addr_of_mut!(PARKED_CALL_TOKENS) };
    for entry in slots.iter_mut() {
        if entry.is_some_and(|candidate| candidate.call == token.call && candidate.key == token.key) {
            *entry = None;
        }
    }
}

/// A selected dispatcher wait has a terminal status, but its physical Reply
/// has not yet been sent or acknowledged.
pub(crate) fn parked_reply_ready(token: StartCallTimingToken, status: u64) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    let _ = parked_reply_ready_at(token, status, monotonic_time_100ns());
}

fn parked_reply_ready_at(token: StartCallTimingToken, status: u64, at_100ns: u64) -> bool {
    let outcome = if status as u32 == nt_status::NtStatus::PENDING.raw() as u32 {
        SettledState::Pending
    } else {
        SettledState::Terminal
    };
    if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).settle_parked(
        token.call, outcome, at_100ns,
    ) } {
        if refusal != TimingRefusal::Unarmed {
            timing_refusal(b"wait-reply-ready", refusal);
        }
        false
    } else {
        true
    }
}

/// Only the normal tail branch can classify a returned handler as about to
/// send a terminal or STATUS_PENDING result. This is not an acknowledgment.
pub(crate) fn normal_reply_ready(token: StartCallTimingToken, result: u64) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    let outcome = if result as u32 == nt_status::NtStatus::PENDING.raw() as u32 {
        SettledState::Pending
    } else {
        SettledState::Terminal
    };
    if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).settle_returned(
        token.call, outcome, monotonic_time_100ns(),
    ) } {
        if refusal != TimingRefusal::Unarmed {
            timing_refusal(b"reply-ready", refusal);
        }
    }
}

/// Invoked by the physical send observer before the next Receive. A refused
/// send is uncertain and cannot be replayed into a successful timing sample.
pub(crate) fn reply_send_result(
    token: StartCallTimingToken,
    observation: crate::ClientReplyTimingObservation,
) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    remove_parked_token(token);
    let timing = unsafe { &mut *core::ptr::addr_of_mut!(CALL_TIMING) };
    let now = monotonic_time_100ns();
    let result = match observation {
        crate::ClientReplyTimingObservation::NewlyAcknowledged(key) if key == token.key =>
            timing.confirm_reply(token.call,
                ReplyReceipt::NewlyAcknowledged(token.call.reply_key()), now),
        crate::ClientReplyTimingObservation::AlreadyAcknowledged =>
            timing.confirm_reply(token.call, ReplyReceipt::AlreadyAcknowledged, now),
        crate::ClientReplyTimingObservation::UnverifiedDelivered =>
            timing.confirm_reply(token.call, ReplyReceipt::Unverified, now),
        crate::ClientReplyTimingObservation::Refused =>
            timing.mark_uncertain_reply(token.call, now),
        crate::ClientReplyTimingObservation::NewlyAcknowledged(_) => {
            timing_refusal(b"changed-admission", TimingRefusal::UnprovenReply);
            timing.abandon_unobserved(token.call, now)
        }
    };
    if result == Err(TimingRefusal::UnprovenReply) {
        let _ = timing.abandon_unobserved(token.call, now);
    }
    if let Err(refusal) = result {
        if refusal != TimingRefusal::Unarmed {
            timing_refusal(b"physical-reply", refusal);
        }
    }
}

pub(crate) fn abandon_unobserved(token: StartCallTimingToken) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    remove_parked_token(token);
    if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING))
        .abandon_unobserved(token.call, monotonic_time_100ns()) }
    {
        if refusal != TimingRefusal::Unarmed {
            timing_refusal(b"unobserved-exit", refusal);
        }
    }
}

/// Read the exact File handoff owners while the timing span and its full keys
/// still exist. A missing or duplicate diagnostic association remains unknown;
/// this cannot authorize a Reply or change its native owner.
fn print_cutoff_open_file_census(owner: SpanOwner, badge: u64,
    request_dispatch_id: u64, at_100ns: u64) {
    use crate::spawn_hosts::shared_ingress::owner::runtime::{
        HostedFileReplyCompletion as FileCompletion,
        HostedFileReplyOwnerSnapshot as PhysicalOwner,
    };
    let observations = unsafe { (&*core::ptr::addr_of!(CALL_TIMING))
        .open_calls_snapshot(owner, badge, request_dispatch_id, at_100ns) };
    let observations = match observations {
        Ok(observations) => observations,
        Err(refusal) => {
            timing_refusal(b"cutoff-file-census", refusal);
            return;
        }
    };
    for observation in observations.iter().flatten() {
        if !matches!(observation.phase, OpenCallPhase::HandlerParked
            | OpenCallPhase::Settled(_) | OpenCallPhase::Uncertain) {
            continue;
        }
        let mut exact = unsafe { (&*core::ptr::addr_of!(PARKED_CALL_TOKENS))
            .iter().flatten().filter(|candidate| candidate.call == observation.token) };
        let Some(candidate) = exact.next() else {
            continue; // A non-File park has no File handoff key.
        };
        let token = *candidate;
        let duplicate = exact.next().is_some();
        let key_consistent = candidate.key.admission().admission_sequence()
            == observation.token.reply_key().admission_sequence()
            && candidate.key.admission().reply() == observation.token.reply_key().reply()
            && candidate.key.binding().pi == owner.process_index
            && candidate.key.binding().process.generation
                == nt_user_host::process_identity::ProcessGeneration::Hosted(owner.process_generation)
            && candidate.key.binding().tid == owner.thread_id
            && candidate.key.binding().badge == badge;
        let physical = if duplicate || !key_consistent { None } else { Some(unsafe {
            crate::spawn_hosts::shared_ingress::owner::runtime::hosted_file_reply_owner_snapshot(token.key)
        }) };
        let binding = token.key.binding();
        let (generation_kind, generation) = match binding.process.generation {
            nt_user_host::process_identity::ProcessGeneration::Hosted(value) => (b"hosted".as_slice(), value),
            nt_user_host::process_identity::ProcessGeneration::Temporary(value) => (b"temporary".as_slice(), value),
        };
        print_str(b"[start-menu-file-owner] ordinal/ssn/pi/pgen-kind/pgen/pid/tid/tgen/badge/tcb/admission/reply/at-100ns/age-ms/phase/owner/delivered/ack/can-park/completion=");
        print_u64(observation.token.ordinal());
        print_str(b"/0x");
        print_hex_u64(observation.token.ssn() as u64);
        print_str(b"/");
        print_u64(binding.pi as u64);
        print_str(b"/");
        print_str(generation_kind);
        print_str(b"/");
        print_u64(generation);
        print_str(b"/");
        print_u64(u64::from(binding.process.pid));
        print_str(b"/");
        print_u64(binding.tid);
        print_str(b"/");
        print_u64(observation.token.owner().thread_generation);
        print_str(b"/");
        print_u64(binding.badge);
        print_str(b"/");
        print_u64(binding.tcb);
        print_str(b"/");
        print_u64(token.key.admission().admission_sequence());
        print_str(b"/0x");
        print_hex_u64(token.key.admission().reply());
        print_str(b"/");
        print_u64(at_100ns);
        print_str(b"/");
        print_u64(observation.elapsed_100ns / 10_000);
        print_str(b"/");
        print_str(match observation.phase {
            OpenCallPhase::HandlerParked => b"handler-parked",
            OpenCallPhase::Settled(SettledState::Terminal) => b"settled-terminal",
            OpenCallPhase::Settled(SettledState::Pending) => b"settled-pending",
            OpenCallPhase::Settled(SettledState::Uncertain) | OpenCallPhase::Uncertain => b"uncertain",
            _ => b"unexpected",
        });
        print_str(b"/");
        match physical {
            Some(PhysicalOwner::Retained { delivered, acknowledged, can_park }) => {
                print_str(b"retained/");
                print_u64(u64::from(delivered));
                print_str(b"/");
                print_u64(u64::from(acknowledged));
                print_str(b"/");
                print_u64(u64::from(can_park));
                print_str(b"/none");
            }
            Some(PhysicalOwner::Recycled(completion))
            | Some(PhysicalOwner::Released(completion)) => {
                print_str(if matches!(physical, Some(PhysicalOwner::Recycled(_))) {
                    &b"recycled/unknown/unknown/unknown/"[..]
                } else {
                    &b"released/unknown/unknown/unknown/"[..]
                });
                print_str(match completion {
                    FileCompletion::Acknowledged => b"acknowledged",
                    FileCompletion::Cancelled => b"cancelled",
                    FileCompletion::Restarted => b"restarted",
                });
            }
            Some(PhysicalOwner::Absent) => print_str(b"absent/unknown/unknown/unknown/unknown"),
            Some(PhysicalOwner::Duplicate) => print_str(b"duplicate/unknown/unknown/unknown/unknown"),
            Some(PhysicalOwner::Unknown) => print_str(b"unknown/unknown/unknown/unknown/unknown"),
            None => print_str(if duplicate { b"duplicate/unknown/unknown/unknown/unknown" }
                else { b"key-mismatch/unknown/unknown/unknown/unknown" }),
        }
        print_str(b"\n");
    }
}

fn print_last_reply_to_position(snapshot: &TimingSnapshot<CALL_TOP>, positioned_hwnd: u64) {
    let owner = snapshot.owner;
    let badge = snapshot.badge;
    let request_dispatch_id = snapshot.request_dispatch_id;
    print_str(b"[start-menu-call-timing] last-reply-to-position pi/pgen/tid/tgen/badge/request-dispatch/positioned-hwnd=");
    for value in [
        owner.process_index as u64,
        owner.process_generation,
        owner.thread_id,
        owner.thread_generation,
        badge,
        request_dispatch_id,
        positioned_hwnd,
    ] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"menu-role-verified=0 classification=");
    if let Some(gap) = snapshot.last_confirmed_reply_to_position
        .filter(|gap| gap.outcome != SettledState::Uncertain)
    {
        let token = gap.token;
        print_str(b"confirmed ssn=0x");
        print_hex_u64(token.ssn() as u64);
        print_str(b" ordinal=");
        print_u64(token.ordinal());
        print_str(b" admission=");
        print_u64(token.reply_key().admission_sequence());
        print_str(b" reply=0x");
        print_hex_u64(token.reply_key().reply());
        print_str(b" from-100ns=");
        print_u64(gap.from_100ns);
        print_str(b" to-100ns=");
        print_u64(gap.to_100ns);
        print_str(b" duration-ms=");
        print_u64(gap.duration_100ns() / 10_000);
        print_str(b" outcome=");
        print_str(match gap.outcome {
            SettledState::Terminal => b"terminal",
            SettledState::Pending => b"pending",
            SettledState::Uncertain => b"unclassified",
        });
    } else {
        print_str(b"unclassified reason=");
        print_str(if snapshot.open_calls != 0 {
            b"open-call"
        } else if snapshot.coverage_lost {
            b"coverage-lost"
        } else if snapshot.last_confirmed_reply_to_position.is_some() {
            b"uncertain-outcome"
        } else {
            b"no-qualifying-final-reply"
        });
    }
    print_str(b"\n");
}

fn finish_call_timing(owner: SpanOwner, badge: u64, request_dispatch_id: u64,
    positioned_hwnd: u64, at_100ns: u64) {
    print_cutoff_open_file_census(owner, badge, request_dispatch_id, at_100ns);
    let snapshot = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).finish(
        owner, badge, request_dispatch_id, at_100ns,
    ) };
    let snapshot = match snapshot {
        Ok(snapshot) => snapshot,
        Err(refusal) => {
            timing_refusal(b"cutoff", refusal);
            return;
        }
    };
    for entry in unsafe { (&mut *core::ptr::addr_of_mut!(PARKED_CALL_TOKENS)).iter_mut() } {
        if entry.is_some_and(|token| token.call.owner() == owner
            && token.call.badge() == badge
            && token.call.request_dispatch_id() == request_dispatch_id)
        {
            *entry = None;
        }
    }
    print_last_reply_to_position(&snapshot, positioned_hwnd);
    print_confirmed_call_summary(&snapshot);
    print_published_file_parks(&snapshot);
    print_str(b"[start-menu-call-timing] cutoff pi/pgen/tid/tgen/badge/request-dispatch/positioned-hwnd/menu-role-verified/observed/handler-returns/confirmed-replies/open/coverage-lost/no-ingress-ms/missing-exact-admissions/early-exits=");
    for value in [
        owner.process_index as u64,
        owner.process_generation,
        owner.thread_id,
        owner.thread_generation,
        badge,
        request_dispatch_id,
        positioned_hwnd,
        0, // Window role requires separate provider style/rect/paint corroboration.
        snapshot.observed_calls,
        snapshot.handler_returns,
        snapshot.confirmed_replies,
        snapshot.open_calls as u64,
        u64::from(snapshot.coverage_lost),
        snapshot.request_without_ingress_100ns.map_or(0, |gap| gap / 10_000),
        snapshot.missing_exact_admissions,
        snapshot.early_exits,
    ] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
    for (rank, interval) in snapshot.top.iter().flatten().enumerate() {
        print_str(b"[start-menu-call-timing] top rank/kind/ssn/ordinal/next-ssn/next-ordinal/duration-ms/outcome=");
        print_u64(rank as u64);
        print_str(b"/");
        print_str(match interval.kind {
            TimingIntervalKind::RequestToFirstIngressGap => b"request-gap",
            TimingIntervalKind::Handler => b"handler",
            TimingIntervalKind::TailDecision => b"tail-decision",
            TimingIntervalKind::Parked => b"parked",
            TimingIntervalKind::ReplyDelay => b"reply-delay",
            TimingIntervalKind::UncertainReply => b"uncertain-reply",
            TimingIntervalKind::Call => b"call",
            TimingIntervalKind::OpenCall => b"open-call",
            TimingIntervalKind::UnobservedCall => b"unobserved-call",
            TimingIntervalKind::NextIngressGap => b"next-gap",
            TimingIntervalKind::UnclassifiedObservationGap => b"unclassified-observation-gap",
        });
        print_str(b"/0x");
        print_hex_u64(interval.token.ssn() as u64);
        print_str(b"/");
        print_u64(interval.token.ordinal());
        print_str(b"/0x");
        print_hex_u64(interval.next.map_or(0, |next| next.ssn()) as u64);
        print_str(b"/");
        print_u64(interval.next.map_or(0, |next| next.ordinal()));
        print_str(b"/");
        print_u64(interval.duration_100ns() / 10_000);
        print_str(b"/");
        print_str(match interval.outcome {
            Some(SettledState::Terminal) => b"terminal\n",
            Some(SettledState::Pending) => b"pending\n",
            Some(SettledState::Uncertain) => b"uncertain\n",
            None => b"unclassified\n",
        });
    }
}

#[inline(never)]
fn print_confirmed_call_summary(snapshot: &TimingSnapshot<CALL_TOP>) {
    let owner = snapshot.owner;
    let summary = &snapshot.confirmed_calls;
    crate::serial_records::print_exact_line(format_args!(
        "[start-menu-confirmed-call-summary] pi={} pgen={} tid={} tgen={} badge={} request={} request-100ns={} cutoff-100ns={} replies={} pending={} total-100ns={} max-100ns={} ssns={}/{} coverage-lost={} open={} overlap=possible",
        owner.process_index, owner.process_generation, owner.thread_id, owner.thread_generation,
        snapshot.badge, snapshot.request_dispatch_id, snapshot.request_at_100ns,
        snapshot.finish_at_100ns, summary.total.replies, summary.total.pending_replies,
        summary.total.total_100ns, summary.total.max_100ns,
        summary.represented_ssns, CONFIRMED_CALL_AGGREGATE_CAPACITY,
        u64::from(snapshot.coverage_lost), snapshot.open_calls));
    crate::serial_records::print_exact_line(format_args!(
        "[start-menu-confirmed-call-overflow] pi={} pgen={} tid={} tgen={} badge={} request={} replies={} pending={} total-100ns={} max-100ns={}",
        owner.process_index, owner.process_generation, owner.thread_id, owner.thread_generation,
        snapshot.badge, snapshot.request_dispatch_id, summary.overflow.replies,
        summary.overflow.pending_replies, summary.overflow.total_100ns, summary.overflow.max_100ns));
    for (rank, row) in summary.top.iter().flatten().enumerate() {
        crate::serial_records::print_exact_line(format_args!(
            "[start-menu-confirmed-call-ssn] pi={} pgen={} tid={} tgen={} badge={} request={} rank={} ssn=0x{:08x} replies={} pending={} total-100ns={} max-100ns={}",
            owner.process_index, owner.process_generation, owner.thread_id, owner.thread_generation,
            snapshot.badge, snapshot.request_dispatch_id, rank, row.ssn, row.durations.replies,
            row.durations.pending_replies, row.durations.total_100ns, row.durations.max_100ns));
    }
}

#[inline(never)]
fn print_published_file_parks(snapshot: &TimingSnapshot<CALL_TOP>) {
    let owner = snapshot.owner;
    crate::serial_records::print_exact_line(format_args!(
        "[start-menu-published-file-parks] pi={} pgen={} tid={} tgen={} badge={} request={} cutoff-100ns={} early-published-file-parks={}",
        owner.process_index, owner.process_generation, owner.thread_id, owner.thread_generation,
        snapshot.badge, snapshot.request_dispatch_id, snapshot.finish_at_100ns,
        snapshot.early_published_file_parks));
}

/// Only outer root maintenance calls this: a native debug IPC inside a win32k
/// callback could fault the provider while it owns the shared page.
fn read_sched_runtime(
    handler: &ExecNtHandler,
    owner: SpanOwner,
    badge: u64,
) -> Result<RuntimeStamp, &'static [u8]> {
    if handler.observed_span_owner(owner.process_index, owner.thread_id, badge) != Some(owner) {
        return Err(b"changed-owner");
    }
    let binding = handler
        .thread_runtime
        .executable_by_tid(owner.thread_id)
        .map(|runtime| runtime.binding())
        .ok_or(b"missing-binding".as_slice())?;
    if binding.pi != owner.process_index || binding.badge != badge {
        return Err(b"changed-binding");
    }
    let sched_context = handler
        .observed_sched_context_for_binding(binding)
        .filter(|sc| *sc != 0)
        .ok_or(b"missing-sc".as_slice())?;
    if RUNTIME_READS_USED.fetch_add(1, Ordering::Relaxed) >= RUNTIME_READ_LIMIT {
        return Err(b"read-budget");
    }
    let read = {
        let _message = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
        sel4_rt::sched_context_read_runtime(sched_context)
    };
    if handler.observed_span_owner(owner.process_index, owner.thread_id, badge) != Some(owner) {
        return Err(b"changed-owner");
    }
    if handler.observed_sched_context_for_binding(binding) != Some(sched_context) {
        return Err(b"changed-context");
    }
    let read = read.map_err(|status| {
        print_str(b"[start-menu-runtime] sc-read-error status=");
        print_u64(status);
        print_str(b"\n");
        b"read-error".as_slice()
    })?;
    Ok(RuntimeStamp {
        binding,
        sample: RuntimeSample {
            sched_context,
            bound_us: read.bound_time_us,
            donated_us: read.donated_time_us,
        },
        at_100ns: monotonic_time_100ns(),
    })
}

/// Read at most one baseline and one final cumulative SC sample per admitted
/// request. An absent baseline never becomes a whole-request CPU attribution.
pub(crate) fn outer_runtime_sample(handler: &ExecNtHandler) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    for slot in 0..RUNTIME_ROWS {
        let Some(row) = (unsafe { (&*core::ptr::addr_of!(RUNTIME))[slot] }) else {
            continue;
        };
        if let Some(completion) = row.completion {
            let result = if let Some(baseline) = row.baseline_sample {
                match read_sched_runtime(handler, row.owner, row.badge) {
                    Ok(end) if end.at_100ns < baseline.at_100ns => {
                        Err(b"clock-regression".as_slice())
                    }
                    Ok(end) if end.binding != baseline.binding => {
                        Err(b"changed-binding".as_slice())
                    }
                    Ok(end) => match nt_hosted_runtime::classify_runtime_delta(
                        Some(baseline.sample),
                        Some(end.sample),
                    ) {
                        nt_hosted_runtime::RootRuntimeDelta::Classified {
                            bound_us,
                            donated_us,
                        } => Ok((bound_us, donated_us, end)),
                        nt_hosted_runtime::RootRuntimeDelta::ChangedContext => {
                            Err(b"changed-context".as_slice())
                        }
                        nt_hosted_runtime::RootRuntimeDelta::CounterRegression => {
                            Err(b"counter-regression".as_slice())
                        }
                        nt_hosted_runtime::RootRuntimeDelta::Unavailable => {
                            Err(b"unavailable".as_slice())
                        }
                    },
                    Err(reason) => Err(reason),
                }
            } else {
                Err(row.baseline_failure.unwrap_or(b"missing-baseline"))
            };
            print_str(b"[start-menu-runtime] phase=final pi/pgen/tid/tgen/request-dispatch/request-to-position-ms/baseline-delay-ms/position-to-final-ms/covered-ms/sc/bound-us/donated-us/reason=");
            for value in [
                row.owner.process_index as u64,
                row.owner.process_generation,
                row.owner.thread_id,
                row.owner.thread_generation,
                row.request_dispatch_id,
                completion.elapsed_100ns / 10_000,
            ] {
                print_u64(value);
                print_str(b"/");
            }
            match (row.baseline_sample, result) {
                (Some(start), Ok((bound_us, donated_us, end))) => {
                    print_u64(start.at_100ns.saturating_sub(completion.request_at_100ns) / 10_000);
                    print_str(b"/");
                    print_u64(end.at_100ns.saturating_sub(completion.position_at_100ns) / 10_000);
                    print_str(b"/");
                    print_u64(end.at_100ns.saturating_sub(start.at_100ns) / 10_000);
                    print_str(b"/");
                    print_u64(start.sample.sched_context);
                    print_str(b"/");
                    print_u64(bound_us);
                    print_str(b"/");
                    print_u64(donated_us);
                    print_str(b"/classified\n");
                }
                (_, Err(reason)) => {
                    print_str(b"0/0/0/0/0/0/");
                    print_str(reason);
                    print_str(b"\n");
                }
                _ => {}
            }
            unsafe {
                (&mut *core::ptr::addr_of_mut!(RUNTIME))[slot] = None;
            }
        } else if !row.baseline_attempted {
            let sample = read_sched_runtime(handler, row.owner, row.badge);
            let current = unsafe { &mut (&mut *core::ptr::addr_of_mut!(RUNTIME))[slot] };
            if let Some(current) = current.as_mut().filter(|current| {
                current.owner == row.owner && current.request_dispatch_id == row.request_dispatch_id
            }) {
                current.baseline_attempted = true;
                current.baseline_failure = sample.as_ref().err().copied();
                current.baseline_sample = sample.ok();
            }
        }
    }
}

pub(crate) fn copied_back_request(
    handler: &ExecNtHandler,
    pi: usize,
    tid: u64,
    badge: u64,
    source_hwnd: u64,
    dispatch_id: u64,
) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    let Some(owner) = handler.observed_span_owner(pi, tid, badge) else {
        return;
    };
    let now = monotonic_time_100ns();
    let serial_start = capture_root_serial(now);
    let Some(request) = StartMenuRequest::from_copied_back_message(
        owner,
        source_hwnd,
        nt_hosted_runtime::OPEN_START_MENU_MESSAGE,
        dispatch_id,
        now,
        true,
    ) else {
        return;
    };
    if !unsafe { (&mut *core::ptr::addr_of_mut!(PHASES)).arm(request) } {
        return;
    }
    if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(GEOMETRY)).arm(request) } {
        geometry_refusal(b"arm", refusal, dispatch_id);
    }
    if let Some(slot) = unsafe {
        (&*core::ptr::addr_of!(RUNTIME))
            .iter()
            .position(Option::is_none)
    } {
        unsafe {
            (&mut *core::ptr::addr_of_mut!(RUNTIME))[slot] = Some(RuntimeRow {
                owner,
                badge,
                request_dispatch_id: dispatch_id,
                baseline_attempted: false,
                baseline_sample: None,
                baseline_failure: None,
                completion: None,
                serial_start,
            });
        }
        if let Err(refusal) = unsafe { (&mut *core::ptr::addr_of_mut!(CALL_TIMING)).arm(
            owner, badge, dispatch_id, now,
        ) } {
            timing_refusal(b"arm", refusal);
        } else {
            CALL_CAPACITY_CENSUS_PRINTED.store(0, Ordering::Relaxed);
        }
    } else {
        timing_refusal(b"runtime-capacity", TimingRefusal::Capacity);
    }
    print_str(b"[start-menu-phase] request pi/pgen/tid/tgen/badge/hwnd/dispatch/now-100ns=");
    for (index, value) in [
        pi as u64,
        owner.process_generation,
        tid,
        owner.thread_generation,
        badge,
        source_hwnd,
        dispatch_id,
        now,
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            print_str(b"/");
        }
        print_u64(value);
    }
    print_str(b"\n");
}

fn geometry_refusal(stage: &'static [u8], refusal: StartMenuGeometryRefusal, dispatch_id: u64) {
    let reason_count = match refusal {
        StartMenuGeometryRefusal::Unpaired =>
            GEOMETRY_UNPAIRED.fetch_add(1, Ordering::Relaxed) + 1,
        StartMenuGeometryRefusal::Expired =>
            GEOMETRY_EXPIRED.fetch_add(1, Ordering::Relaxed) + 1,
        _ => 0,
    };
    if GEOMETRY_REFUSALS.fetch_add(1, Ordering::Relaxed) >= 24 {
        return;
    }
    print_str(b"[start-menu-geometry] refusal stage/dispatch/reason=");
    print_str(stage);
    print_str(b"/");
    print_u64(dispatch_id);
    print_str(b"/");
    print_str(match refusal {
        StartMenuGeometryRefusal::WrongOwner => b"wrong-owner",
        StartMenuGeometryRefusal::StaleRequest => b"stale-request",
        StartMenuGeometryRefusal::ClockRegression => b"clock-regression",
        StartMenuGeometryRefusal::Expired => b"expired",
        StartMenuGeometryRefusal::DuplicateDispatch => b"duplicate-dispatch",
        StartMenuGeometryRefusal::Capacity => b"capacity",
        StartMenuGeometryRefusal::Unpaired => b"unpaired",
        StartMenuGeometryRefusal::Unsettled => b"unsettled",
    });
    print_str(b"/count=");
    print_u64(reason_count);
    print_str(b"\n");
}

fn print_geometry_coordinate(value: i32) {
    if value < 0 {
        print_str(b"-");
    }
    print_u64((value as i64).unsigned_abs());
}

/// Called only for Explorer's staged direct SetWindowPos, just before its dispatch.
/// The saved arguments are diagnostic data; no native callback receives them.
pub(crate) fn position_intent(
    handler: &ExecNtHandler,
    logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pi: usize,
    tid: u64,
    badge: u64,
    hwnd: u64,
    dispatch_id: u64,
    geometry: StartMenuGeometry,
) {
    if !crate::serial_records::is_root_executor() { return; }
    let Some(caller) = logical_caller else { return; };
    if caller.pi() != pi || u64::from(caller.thread().thread_id()) != tid
        || caller.badge() != badge || !handler.validate_provider_logical_caller(caller)
        || handler.capture_process_identity(pi) != Some(caller.process())
    { return; }
    let Some(owner) = handler.observed_span_owner(pi, tid, badge) else { return; };
    if caller.process().generation
        != nt_user_host::process_identity::ProcessGeneration::Hosted(owner.process_generation)
        || caller.thread().generation() != owner.thread_generation
    { return; }
    let call = StartMenuGeometryCall {
        owner, hwnd, dispatch_id, at_100ns: monotonic_time_100ns(), geometry,
    };
    match unsafe { (&mut *core::ptr::addr_of_mut!(GEOMETRY)).record_call(call) } {
        Ok(()) => {
            print_str(b"[start-menu-geometry] intent pi/pgen/tid/tgen/hwnd/dispatch/now-100ns/x/y/cx/cy/flags=");
            for value in [pi as u64, owner.process_generation, tid, owner.thread_generation,
                hwnd, dispatch_id, call.at_100ns] {
                print_u64(value); print_str(b"/");
            }
            for value in [geometry.x, geometry.y, geometry.cx, geometry.cy] {
                print_geometry_coordinate(value); print_str(b"/");
            }
            print_hex(geometry.flags);
            print_str(b"\n");
        }
        Err(StartMenuGeometryRefusal::WrongOwner) => {}
        Err(refusal) => geometry_refusal(b"intent", refusal, dispatch_id),
    }
}

fn geometry_position_result(owner: SpanOwner, hwnd: u64, dispatch_id: u64,
    at_100ns: u64, completion: StartMenuPositionCompletion) {
    match unsafe { (&mut *core::ptr::addr_of_mut!(GEOMETRY)).record_result(
        StartMenuGeometryResult { owner, hwnd, dispatch_id, at_100ns, completion }) }
    {
        Ok(receipt) => {
            print_str(b"[start-menu-geometry] settled request/dispatch/hwnd/call-100ns/result-100ns/x/y/cx/cy/flags/value=");
            for value in [receipt.request_dispatch_id, dispatch_id, hwnd,
                receipt.call.at_100ns, receipt.settled_at_100ns] {
                print_u64(value); print_str(b"/");
            }
            for value in [receipt.call.geometry.x, receipt.call.geometry.y,
                receipt.call.geometry.cx, receipt.call.geometry.cy] {
                print_geometry_coordinate(value); print_str(b"/");
            }
            print_hex(receipt.call.geometry.flags);
            print_str(b"/");
            print_u64(receipt.value);
            print_str(b"\n");
        }
        Err(StartMenuGeometryRefusal::Unsettled) => {}
        Err(StartMenuGeometryRefusal::Unpaired) => {
            if unsafe { (&*core::ptr::addr_of!(GEOMETRY)).tracks_owner_at(owner, at_100ns) }
                && matches!(completion, StartMenuPositionCompletion::SettledImmediate { .. }
                    | StartMenuPositionCompletion::SettledRetained { .. })
            {
                geometry_refusal(b"result", StartMenuGeometryRefusal::Unpaired, dispatch_id);
            }
        }
        Err(refusal) => geometry_refusal(b"result", refusal, dispatch_id),
    }
}

/// A refusal receipt is bounded and only names a currently admitted Start request.
/// It reads no client state and does not mutate the window or callback lifetime.
pub(crate) fn position_refusal(
    pi: usize,
    tid: u64,
    badge: u64,
    dispatch_id: u64,
    reason: &'static [u8],
) {
    if !crate::serial_records::is_root_executor()
        || !unsafe {
            (&*core::ptr::addr_of!(RUNTIME))
                .iter()
                .flatten()
                .any(|row| {
                    row.owner.process_index == pi
                        && row.owner.thread_id == tid
                        && row.badge == badge
                        && row.completion.is_none()
                })
        }
        || POSITION_REFUSALS.fetch_add(1, Ordering::Relaxed) >= 24
    {
        return;
    }
    print_str(b"[start-menu-phase] refusal pi/tid/badge/dispatch/reason=");
    for value in [pi as u64, tid, badge, dispatch_id] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(reason);
    print_str(b"\n");
}

/// The measured counter interval is root-wide and includes the record syscall and
/// kernel output cost. It may overlap observed Call intervals and excludes unaccounted output.
/// The phase's position timestamp remains its candidate; cutoff names the actual settlement.
#[cold]
#[inline(never)]
fn print_root_serial_window(badge: u64, observation: StartMenuPositionObservation,
    cutoff_100ns: u64, delta: Option<RootSerialDelta>) {
    let owner = observation.owner;
    if let Some(delta) = delta {
        crate::serial_records::print_exact_line(format_args!(
            "[start-menu-root-serial-window] pi={} pgen={} tid={} tgen={} badge={} request={} position={} request-100ns={} position-100ns={} cutoff-100ns={} elapsed-tsc={} supplied-bytes={} record-bytes={} record-ticks={} scope=root-wide-inclusive classification=measured",
            owner.process_index, owner.process_generation, owner.thread_id, owner.thread_generation,
            badge, observation.request_dispatch_id, observation.position_dispatch_id,
            observation.request_at_100ns, observation.position_at_100ns, cutoff_100ns, delta.elapsed_tsc,
            delta.supplied_bytes, delta.record_bytes, delta.record_ticks));
    } else {
        crate::serial_records::print_exact_line(format_args!(
            "[start-menu-root-serial-window] pi={} pgen={} tid={} tgen={} badge={} request={} position={} request-100ns={} position-100ns={} cutoff-100ns={} scope=root-wide-inclusive classification=unavailable",
            owner.process_index, owner.process_generation, owner.thread_id, owner.thread_generation,
            badge, observation.request_dispatch_id, observation.position_dispatch_id,
            observation.request_at_100ns, observation.position_at_100ns, cutoff_100ns));
    }
}

pub(crate) fn positioned_window(
    handler: &ExecNtHandler,
    logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pi: usize,
    tid: u64,
    badge: u64,
    positioned_hwnd: u64,
    dispatch_id: u64,
    completion: StartMenuPositionCompletion,
) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    let Some(caller) = logical_caller else {
        position_refusal(pi, tid, badge, dispatch_id, b"missing-logical-caller");
        return;
    };
    if caller.pi() != pi
        || u64::from(caller.thread().thread_id()) != tid
        || caller.badge() != badge
        || !handler.validate_provider_logical_caller(caller)
        || handler.capture_process_identity(pi) != Some(caller.process())
    {
        position_refusal(pi, tid, badge, dispatch_id, b"changed-logical-caller");
        return;
    }
    let Some(owner) = handler.observed_span_owner(pi, tid, badge) else {
        position_refusal(pi, tid, badge, dispatch_id, b"missing-exact-owner");
        return;
    };
    if caller.process().generation
        != nt_user_host::process_identity::ProcessGeneration::Hosted(owner.process_generation)
        || caller.thread().generation() != owner.thread_generation
    {
        position_refusal(pi, tid, badge, dispatch_id, b"changed-owner-generation");
        return;
    }
    let at_100ns = monotonic_time_100ns();
    let serial_end = capture_root_serial(at_100ns);
    geometry_position_result(owner, positioned_hwnd, dispatch_id, at_100ns, completion);
    let Some(observation) = (unsafe {
        (&mut *core::ptr::addr_of_mut!(PHASES)).observe_position(StartMenuPositionEvent {
            owner,
            positioned_hwnd,
            position_dispatch_id: dispatch_id,
            at_100ns,
            completion,
        })
    }) else {
        if matches!(
            completion,
            StartMenuPositionCompletion::SettledRetained { .. }
        ) {
            position_refusal(pi, tid, badge, dispatch_id, b"retained-phase-refused");
        } else if matches!(
            completion,
            StartMenuPositionCompletion::SettledImmediate { .. }
        ) {
            position_refusal(pi, tid, badge, dispatch_id, b"immediate-phase-refused");
        }
        return;
    };
    let serial_delta = if let Some(row) = unsafe {
        (&mut *core::ptr::addr_of_mut!(RUNTIME))
            .iter_mut()
            .flatten()
            .find(|row| {
                row.owner == owner && row.request_dispatch_id == observation.request_dispatch_id
            })
    } {
        let delta = serial_end.and_then(|end| row.root_serial_delta(badge, observation, at_100ns, end));
        row.completion = Some(observation);
        delta
    } else { None };
    print_str(b"[start-menu-phase] position pi/pgen/tid/tgen/source-hwnd/positioned-hwnd/request-dispatch/position-dispatch/request-100ns/position-100ns/elapsed-ms=");
    for (index, value) in [
        pi as u64,
        owner.process_generation,
        tid,
        owner.thread_generation,
        observation.source_hwnd,
        positioned_hwnd,
        observation.request_dispatch_id,
        dispatch_id,
        observation.request_at_100ns,
        observation.position_at_100ns,
        observation.elapsed_100ns / 10_000,
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            print_str(b"/");
        }
        print_u64(value);
    }
    print_str(b"\n");
    print_root_serial_window(badge, observation, at_100ns, serial_delta);
    finish_call_timing(owner, badge, observation.request_dispatch_id,
        positioned_hwnd, at_100ns);
}
