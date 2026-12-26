//! Hosted-user Calls retain independent thread identity beside component dispatch ownership.

use super::*;
use crate::serial_records::print_u64;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_component_suspension::{ExternalAdmissionKey, ExternalIngress, ReplyBindingObservation};
use nt_user_host::root_handoff_readmission::{
    HandoffKey, HandoffQuarantine, HandoffReadmission, HandoffRefusal, HeldRowState,
    ReadmissionError, RefusedHandoff, RootPoolObservation,
};
type Binding = nt_user_host::thread_binding::ThreadBinding<crate::HostedThreadRole>;
use nt_component_suspension::{LiveJobId, LiveJobNoEffect, RootReplyIdentity, RootReplySlotState};
use nt_user_host::processor_deferred_query::{
    CancellingProcessorQuery, DeferredProcessorQuery, PreparedProcessorQuery,
};
use nt_component_suspension::LiveJobSettlement;
use nt_user_host::deferred_timer_call::{
    ClaimedTimerCall, ParkedTimerCall, PreparedTimerCall, TimerCallId, TimerCallObservation,
    TimerCancelJob, TimerCancelReceipt, TimerDueJob, TimerReplyParkReceipt,
    TimerUnstartedNoEffect,
};
use nt_user_host::thread_physical_placement::PlacementIdentity;

type TimerId = TimerCallId<crate::HostedThreadRole>;
type TimerQueue = nt_delay_execution::Queue<TimerId>;

/// Every NtDelayExecution wait lives here. A due claim is not authority to send a hosted
/// Reply; CALLS owns every reserved or activated queue row.
static mut TIMER_CALL_QUEUE: TimerQueue = TimerQueue::new();

/// The root timer samples this queue at the same clock generation as its root-owned waits.
/// CALLS remains the sole owner of each queue row; a deadline is only scheduling data.
pub(crate) unsafe fn timer_call_next_deadline(now: nt_delay_execution::TimeSnapshot) -> Option<u64> {
    (&*core::ptr::addr_of!(TIMER_CALL_QUEUE)).next_deadline(now)
}

enum DeferredTimerPhase {
    Prepared { owner: PreparedTimerCall<crate::HostedThreadRole>, park_committed: bool },
    Parked(ParkedTimerCall<crate::HostedThreadRole>),
    /// Due entered, but the caller's table job did not bind. Only the table's no-effect
    /// receipt for this exact job may restore the row to Waiting.
    Claimed { owner: ClaimedTimerCall<crate::HostedThreadRole>, job: LiveJobId },
    /// Bound to one table job. `reply_attempted` is set immediately before the single hosted
    /// Reply effect and is never cleared, so no later path can send on this row again.
    Due { owner: TimerDueJob<crate::HostedThreadRole>, reply_attempted: bool },
    /// Exact cancellation of the Waiting row. Retained through refused or uncertain Stop and
    /// cancellation; it is never reoffered to Waiting.
    Cancelling(TimerCancelJob<crate::HostedThreadRole>),
}

impl DeferredTimerPhase {
    fn id(&self) -> TimerId {
        match self {
            Self::Prepared { owner, .. } => owner.id(),
            Self::Parked(owner) => owner.id(),
            Self::Claimed { owner, .. } => owner.id(),
            Self::Due { owner, .. } => owner.id(),
            Self::Cancelling(owner) => owner.id(),
        }
    }
}

/// Exact native owner key. A numeric Reply cap alone cannot identify a retained Call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProcessorDeferredTicket {
    pub(crate) caller: Binding,
    pub(crate) placement: PlacementIdentity,
    pub(crate) reply: RootReplyIdentity,
    pub(crate) admission_sequence: u64,
}

enum DeferredProcessorPhase {
    Prepared {
        ticket: ProcessorDeferredTicket,
        owner: PreparedProcessorQuery<crate::HostedThreadRole>,
        park_committed: bool,
    },
    Parked { ticket: ProcessorDeferredTicket, owner: DeferredProcessorQuery<crate::HostedThreadRole> },
    Cancelling { ticket: ProcessorDeferredTicket, owner: CancellingProcessorQuery<crate::HostedThreadRole> },
    CheckedOut { ticket: ProcessorDeferredTicket },
    EntryIntent { ticket: ProcessorDeferredTicket, job: LiveJobId },
    Active { ticket: ProcessorDeferredTicket, job: LiveJobId },
}

impl DeferredProcessorPhase {
    fn ticket(&self) -> ProcessorDeferredTicket {
        match self {
            Self::Prepared { ticket, .. } | Self::Parked { ticket, .. }
            | Self::Cancelling { ticket, .. }
            | Self::CheckedOut { ticket } | Self::EntryIntent { ticket, .. }
            | Self::Active { ticket, .. } => *ticket,
        }
    }
}

struct ReceiveSettlement {
    barrier: nt_user_host::receive_child_barrier::ReceiveChildBarrier<crate::HostedThreadRole>,
    observation: crate::win32k_glue::ReceiveFaultCapture,
    provider_tcb: u64,
    provider_pml4: u64,
    // Copied at admission for diagnostics only; the barrier owns restoration authority.
    trace_owner: nt_component_suspension::SuspensionOwner,
    parent: Option<super::nested::ParkedParentHandle>,
    state: nt_user_host::receive_settlement_state::ReceiveSettlementState<
        nt_component_suspension::ExternalSettlement,
    >,
}

/// The row's Receive settlement while its child still owns the root's loop (#727): every
/// loop predicate reads this one accessor.
fn selected(row: &HostedCall) -> Option<&ReceiveSettlement> {
    row.receive_settlement.as_ref().filter(|receive| receive.state.is_selected())
}

/// Why `take_outer_boundary` could not hand over an acknowledged child's boundary. Every
/// refusal keeps the child, parent, page and Reply with their owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OuterBoundaryError {
    /// The selected Receive owns its child, but another exact dispatch holds the page.
    PageBusy(super::ReceivePageBlocker),
    /// Only the Active page holder's own execution fence refused, with no effect (#696). The
    /// caller waits exactly as for PageBusy, in the bounded page-busy turn.
    Deferred(super::ReceivePageBlocker),
    /// A named check refused (#696); the caller retains the child.
    Refused(nt_user_host::receive_boundary_refusal::ReceiveBoundaryRefusal),
}

impl OuterBoundaryError {
    /// Name the refusing check, keeping page contention as contention.
    pub(crate) fn from_ingress(
        check: nt_user_host::receive_boundary_refusal::ReceiveBoundaryCheck,
        error: Error,
    ) -> Self {
        use nt_user_host::receive_boundary_refusal::{ReceiveBoundaryCause, ReceiveBoundaryRefusal};
        match error {
            Error::PageBusy(blocker) => Self::PageBusy(blocker),
            error => Self::Refused(ReceiveBoundaryRefusal::new(
                check, ReceiveBoundaryCause::Ingress(error.diagnostic_code()))),
        }
    }

    pub(crate) const fn refused(
        check: nt_user_host::receive_boundary_refusal::ReceiveBoundaryCheck,
        cause: nt_user_host::receive_boundary_refusal::ReceiveBoundaryCause,
    ) -> Self {
        Self::Refused(nt_user_host::receive_boundary_refusal::ReceiveBoundaryRefusal::new(
            check, cause))
    }
}

/// Single-use outer-loop delivery. The parent row already retains the sealed settlement permit.
pub(crate) struct ReceiveSettlementBoundary {
    pub(crate) parent: Option<super::nested::ParkedParentHandle>,
    pub(crate) key: nt_user_host::receive_page_progress::ReceivePageProgressKey,
    /// The physical Parent row validates this hint before an exact restore-only retry.
    pub(crate) restore_pending: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct ReceiveChildObservation {
    pub observation: crate::win32k_glue::ReceiveFaultCapture,
    pub parent: nt_component_suspension::NestedExecutionIdentity,
    pub child: nt_component_suspension::ExternalAdmissionKey,
    pub provider_tcb: u64,
    pub provider_pml4: u64,
    pub trace_owner: nt_component_suspension::SuspensionOwner,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Completion {
    Acknowledged,
    Cancelled,
    Restarted,
}

struct HostedCall {
    binding: Binding,
    /// Immutable identity of the original Call after checked Free moves it to `recycled`.
    /// This value is diagnostic provenance, not Reply or admission authority.
    admission: ExternalAdmissionKey,
    call: Option<ExternalIngress<ReceivedMessage>>,
    delivered: bool,
    recycled: Option<ComponentIngress<ReceivedMessage>>,
    completion: Option<Completion>,
    released: bool,
    receive_settlement: Option<ReceiveSettlement>,
    /// Seal of a refused, never-delivered handoff. The row keeps its Call and Reply for its
    /// owner's later settlement; no selector may deliver it again.
    handoff_quarantine: Option<HandoffQuarantine<crate::HostedThreadRole>>,
    deferred_processor: Option<DeferredProcessorPhase>,
    deferred_timer: Option<DeferredTimerPhase>,
}
static mut CALLS: Vec<Option<HostedCall>> = Vec::new();
static BUSY_WIN32K_RETAIN_COUNT: AtomicU64 = AtomicU64::new(0);
static WIN32K_PREENTRY_REFUSAL_COUNT: AtomicU64 = AtomicU64::new(0);
static QUERY_VALUE_CALL_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static QUERY_VALUE_SETTLE_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
// The nested AddDevice startup can admit its last SMSS QueryValue after the first 64
// lifecycle records. Keep the ordinary stages through that window, then sample sparsely.
const QUERY_VALUE_CALL_TRACE_PREFIX: u64 = 128;

/// Diagnostic-only observation of the original hosted Call at a native syscall boundary.
/// This never supplies Reply authority: the row and its admission key stay with CALLS.
fn trace_query_value_row(stage: &[u8], row: &HostedCall, detail: u64) {
    let Some(call) = row.call.as_ref() else { return };
    if (call.message().info() >> 12) != nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL
        || call.message().registers()[0] != crate::SSN_NT_QUERY_VALUE_KEY
    { return }
    let count = QUERY_VALUE_CALL_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count > QUERY_VALUE_CALL_TRACE_PREFIX && !count.is_power_of_two() { return }
    print_str(b"[query-value-call] stage/count/pi/pid/tid/badge/tcb/seq/reply/delivered/ack/completion/receive/deferred/detail=");
    print_str(stage);
    for value in [
        count, row.binding.pi as u64, u64::from(row.binding.process.pid),
        row.binding.tid, row.binding.badge, row.binding.tcb,
        call.admission_sequence(), call.reply(), u64::from(row.delivered),
        u64::from(call.is_acknowledged()), u64::from(row.completion.is_some()),
        u64::from(row.receive_settlement.is_some()),
        u64::from(row.deferred_processor.is_some()), detail,
    ] {
        print_str(b"/");
        print_u64(value);
    }
    print_str(b"\n");
}

#[derive(Clone, Copy)]
struct QueryValueSettleTrace {
    binding: Binding,
    sequence: u64,
    reply: u64,
    ordinal: u64,
    sampled: bool,
}

fn query_value_settle_trace(row: &HostedCall) -> Option<QueryValueSettleTrace> {
    let call = row.call.as_ref()?;
    if (call.message().info() >> 12) != nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL
        || call.message().registers()[0] != crate::SSN_NT_QUERY_VALUE_KEY
    { return None }
    let ordinal = QUERY_VALUE_SETTLE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    Some(QueryValueSettleTrace {
        binding: row.binding,
        sequence: call.admission_sequence(),
        reply: call.reply(),
        ordinal,
        sampled: ordinal <= 64 || ordinal.is_power_of_two(),
    })
}

/// Observe the same Call across checked Free, where `row.call` becomes `row.recycled`.
/// This copied identity is diagnostic only and cannot authorize a Reply or Free query.
fn trace_query_value_settlement(
    stage: &[u8], key: QueryValueSettleTrace, query_tcb: u64, query_reply: u64,
    detail: u64, force: bool,
) {
    if !force && !key.sampled { return }
    print_str(b"[query-value-settle] stage/ordinal/pi/pid/tid/tcb/seq/reply/query-tcb/query-reply/detail=");
    print_str(stage);
    for value in [
        key.ordinal, key.binding.pi as u64, u64::from(key.binding.process.pid),
        key.binding.tid, key.binding.tcb, key.sequence, key.reply,
        query_tcb, query_reply, detail,
    ] {
        print_str(b"/");
        print_u64(value);
    }
    print_str(b"\n");
}

pub(crate) unsafe fn trace_query_value_call(stage: &[u8], badge: u64, reply: u64, ssn: u64, detail: u64) {
    if ssn != crate::SSN_NT_QUERY_VALUE_KEY { return }
    if let Some(row) = (&*core::ptr::addr_of!(CALLS)).iter().flatten().find(|row| {
        row.binding.badge == badge
            && row.call.as_ref().is_some_and(|call| call.reply() == reply)
    }) {
        trace_query_value_row(stage, row, detail);
    } else {
        let count = QUERY_VALUE_CALL_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if count <= QUERY_VALUE_CALL_TRACE_PREFIX || count.is_power_of_two() {
            print_str(b"[query-value-call] stage/count/badge/reply/detail=missing/");
            print_u64(count);
            print_str(b"/"); print_u64(badge);
            print_str(b"/"); print_u64(reply);
            print_str(b"/"); print_u64(detail);
            print_str(b"\n");
        }
    }
}

/// Temporary read-only follow-up of a missing IFEO key on the authenticated caller.
#[derive(Clone, Copy)]
struct IfeoMissWatch {
    binding: Binding,
    admission_sequence: u64,
    reply: u64,
    settled: bool,
    next_call: bool,
    receive_wait_logged: bool,
}
static mut IFEO_MISS_WATCHES: [Option<IfeoMissWatch>; 16] = [None; 16];
static IFEO_MISS_WATCH_NEXT: AtomicU64 = AtomicU64::new(0);
static IFEO_MISS_CENSUS_PRINTS: AtomicU64 = AtomicU64::new(0);

fn print_ifeo_watch(stage: &str, watch: IfeoMissWatch, next: Option<(u64, u64, u64, u64)>) {
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(record,
        "[ifeo-followup] stage={} pi/pid/gen/tid/badge/tcb={}/{}/{:?}/{}/{}/{} prior-seq/reply={}/{} settled={} next-call={} next-seq/reply/label/ssn={:?}",
        stage, watch.binding.pi, watch.binding.process.pid,
        watch.binding.process.generation, watch.binding.tid, watch.binding.badge,
        watch.binding.tcb, watch.admission_sequence, watch.reply,
        u8::from(watch.settled), u8::from(watch.next_call), next);
    sel4_rt::print_record(record.bytes());
}

pub(crate) unsafe fn trace_ifeo_open_miss(pi: usize, tid: u64, badge: u64) {
    let Some(binding) = crate::service_sec_image::hosted_ingress_binding(badge)
        .filter(|binding| binding.pi == pi && binding.tid == tid) else {
            sel4_rt::print_record(b"[ifeo-followup] stage=miss-unbound\n");
            return;
        };
    let mut matches = (&*core::ptr::addr_of!(CALLS)).iter().flatten().filter(|row| {
        row.binding == binding && row.delivered && !row.released && row.completion.is_none()
            && row.call.as_ref().is_some_and(|call|
                call.executor() == binding.tcb && call.message().badge() == badge)
    });
    let Some(call) = matches.next().and_then(|row| row.call.as_ref()) else {
        sel4_rt::print_record(b"[ifeo-followup] stage=miss-no-retained-call\n");
        return;
    };
    if matches.next().is_some() {
        sel4_rt::print_record(b"[ifeo-followup] stage=miss-ambiguous-call\n");
        return;
    }
    let watch = IfeoMissWatch {
        binding, admission_sequence: call.admission_sequence(), reply: call.reply(),
        settled: false, next_call: false, receive_wait_logged: false,
    };
    let watches = &mut *core::ptr::addr_of_mut!(IFEO_MISS_WATCHES);
    let slot = watches.iter().position(Option::is_none)
        .unwrap_or_else(|| IFEO_MISS_WATCH_NEXT.fetch_add(1, Ordering::Relaxed) as usize % watches.len());
    watches[slot] = Some(watch);
    print_ifeo_watch("miss", watch, None);
}

unsafe fn trace_ifeo_next_call(binding: Binding, sequence: u64, reply: u64, info: u64, ssn: u64) {
    for watch in (&mut *core::ptr::addr_of_mut!(IFEO_MISS_WATCHES)).iter_mut().flatten() {
        if watch.binding == binding && !watch.next_call && watch.admission_sequence != sequence {
            watch.next_call = true;
            print_ifeo_watch("next-call", *watch, Some((sequence, reply, info >> 12, ssn)));
        }
    }
}

unsafe fn trace_ifeo_settled(binding: Binding, sequence: u64, reply: u64) {
    for watch in (&mut *core::ptr::addr_of_mut!(IFEO_MISS_WATCHES)).iter_mut().flatten() {
        if watch.binding == binding && watch.admission_sequence == sequence
            && watch.reply == reply && !watch.settled
        {
            watch.settled = true;
            print_ifeo_watch("ack-free", *watch, None);
        }
    }
}

pub(crate) unsafe fn trace_ifeo_miss_census() {
    for watch in (&*core::ptr::addr_of!(IFEO_MISS_WATCHES)).iter().flatten() {
        if !watch.next_call
            && IFEO_MISS_CENSUS_PRINTS.fetch_add(1, Ordering::Relaxed) < 64
        {
            print_ifeo_watch("census-no-next-call", *watch, None);
        }
    }
}

pub(crate) unsafe fn trace_ifeo_root_receive() {
    for watch in (&mut *core::ptr::addr_of_mut!(IFEO_MISS_WATCHES)).iter_mut().flatten() {
        if watch.settled && !watch.next_call && !watch.receive_wait_logged {
            watch.receive_wait_logged = true;
            print_ifeo_watch("root-awaiting-next-call", *watch, None);
        }
    }
}

/// The physical Reply remains in CALLS; this typed witness grants no Reply authority.
pub(crate) type HostedWin32kPreentryTicket =
    nt_user_host::win32k_busy_handback::Win32kBusyTicket<crate::HostedThreadRole>;

/// Read the original, still-delivered native Call before any win32k argument staging. The
/// message and Reply binding are checked together because a badge or numeric cap alone is not
/// evidence that this is the same physical caller.
unsafe fn exact_delivered_win32k_preentry(
    reply: u64,
    badge: u64,
    service_number: u64,
) -> Result<(Binding, ExternalAdmissionKey, u64), Error> {
    if reply == 0 || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != reply {
        return Err(Error::PhysicalIdentity);
    }
    let mut matches = (&*core::ptr::addr_of!(CALLS)).iter().flatten().filter(|row| {
        row.binding.badge == badge
            && row.call.as_ref().is_some_and(|call| call.reply() == reply)
    });
    let row = matches.next().ok_or(Error::Admission)?;
    if matches.next().is_some() {
        return Err(Error::Admission);
    }
    let call = row.call.as_ref().ok_or(Error::Admission)?;
    let info = call.message().info();
    if !row.delivered || row.completion.is_some() || row.released
        || row.receive_settlement.is_some()
        || !call.can_park() || call.executor() != row.binding.tcb
        || call.message().badge() != badge
        || call.message().word(0) != Some(service_number)
        || !is_win32k_preentry_call(info, service_number)
        || crate::service_sec_image::hosted_ingress_binding(badge) != Some(row.binding)
    {
        return Err(Error::Admission);
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(row.binding.tcb, reply)
        != Ok(ReplyBindingObservation::BoundToTarget)
    {
        return Err(Error::Reply);
    }
    Ok((row.binding, call.admission_key(), info))
}

pub(crate) unsafe fn mint_hosted_win32k_preentry_ticket(
    reply: u64,
    badge: u64,
    service_number: u64,
) -> Result<HostedWin32kPreentryTicket, Error> {
    exact_delivered_win32k_preentry(reply, badge, service_number)
        .and_then(|(binding, admission, info)| {
            HandoffKey::new(binding, admission)
                .map(|key| HostedWin32kPreentryTicket::new(key, info, service_number))
                .ok_or(Error::Admission)
        })
}

/// Audit only the retained row and published binding after a failed ticket mint. This
/// receipt grants no handback authority and does not query or change the physical Reply.
pub(crate) unsafe fn trace_win32k_preentry_refusal(
    reply: u64,
    badge: u64,
    service_number: u64,
    error: &Error,
) {
    let sample = WIN32K_PREENTRY_REFUSAL_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    let canonical = crate::service_sec_image::hosted_ingress_binding(badge);
    let mut badge_rows = 0u64;
    let mut exact_rows = 0u64;
    let mut row_sample = None;
    for row in (&*core::ptr::addr_of!(CALLS)).iter().flatten().filter(|row| {
        row.binding.badge == badge
    }) {
        badge_rows += 1;
        let exact_reply = row.call.as_ref().is_some_and(|call| call.reply() == reply);
        if exact_reply {
            exact_rows += 1;
            row_sample = Some(row);
        } else if row_sample.is_none() {
            row_sample = Some(row);
        }
    }
    print_str(b"[win32k-preentry-refusal] sample/error/reply/main/badge/ssn/badge-rows/exact-rows/canonical-pi/pid/pgen/tid/tcb=");
    for value in [
        sample, error.diagnostic_code(), reply,
        crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed), badge, service_number,
        badge_rows, exact_rows,
        canonical.map_or(0, |binding| binding.pi as u64),
        canonical.map_or(0, |binding| u64::from(binding.process.pid)),
        canonical.map_or(0, |binding| match binding.process.generation {
            nt_user_host::process_identity::ProcessGeneration::Hosted(value)
            | nt_user_host::process_identity::ProcessGeneration::Temporary(value) => value,
        }),
        canonical.map_or(0, |binding| binding.tid),
        canonical.map_or(0, |binding| binding.tcb),
    ] {
        print_u64(value); print_str(b"/");
    }
    print_str(b"\n");
    if let Some(row) = row_sample {
        let call = row.call.as_ref();
        print_str(b"[win32k-preentry-row] sample/pi/pid/pgen/tid/tcb/canonical/seq/reply/info/ssn/delivered/ack/completion/released/receive/quarantine/can-park=");
        for value in [
            sample, row.binding.pi as u64, u64::from(row.binding.process.pid),
            match row.binding.process.generation {
                nt_user_host::process_identity::ProcessGeneration::Hosted(value)
                | nt_user_host::process_identity::ProcessGeneration::Temporary(value) => value,
            },
            row.binding.tid, row.binding.tcb, u64::from(canonical == Some(row.binding)),
            call.map_or(0, |call| call.admission_sequence()),
            call.map_or(0, |call| call.reply()),
            call.map_or(0, |call| call.message().info()),
            call.and_then(|call| call.message().word(0)).unwrap_or(u64::MAX),
            u64::from(row.delivered), call.is_some_and(|call| call.is_acknowledged()) as u64,
            u64::from(row.completion.is_some()), u64::from(row.released),
            u64::from(row.receive_settlement.is_some()),
            u64::from(row.handoff_quarantine.is_some()),
            u64::from(call.is_some_and(|call| call.can_park())),
        ] {
            print_u64(value); print_str(b"/");
        }
        print_str(b"\n");
    }
}

pub(crate) unsafe fn revalidate_hosted_win32k_preentry_ticket(
    ticket: &HostedWin32kPreentryTicket,
    reply: u64,
    badge: u64,
    service_number: u64,
) -> Result<(), Error> {
    let (binding, admission, info) =
        exact_delivered_win32k_preentry(reply, badge, service_number)?;
    let key = HandoffKey::new(binding, admission).ok_or(Error::Admission)?;
    if key != ticket.key()
        || info != ticket.info() || service_number != ticket.service_number()
    {
        return Err(Error::Admission);
    }
    Ok(())
}

fn trace_busy_win32k_retention(stage: &[u8], call: &ExternalIngress<ReceivedMessage>) {
    let count = BUSY_WIN32K_RETAIN_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count <= 8 || count.is_power_of_two() {
        print_str(b"[win32k-busy-retain] stage/count/reply/ssn=");
        print_str(stage);
        for value in [count, call.reply(), call.message().registers()[0]] {
            print_str(b"/");
            crate::print_hex_u64(value);
        }
        print_str(b"\n");
    }
}

/// A refused root handback must identify which physical precondition failed. A selected
/// Receive child can have no ordinary preentry ticket, so the error enum alone cannot tell
/// whether its Reply changed or its canonical binding disappeared.
fn trace_defer_physical_refusal(
    reason: &[u8], reply: u64, badge: u64, row_tcb: u64, sequence: u64,
    observed_tcb: u64, busy_win32k: bool,
) {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    let count = REFUSALS.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 16 && !count.is_power_of_two() { return; }
    print_str(b"[hosted-defer-physical-refusal] reason="); print_str(reason);
    print_str(b" count/reply/main/badge/row-tcb/sequence/observed-tcb/receive-pending/page-busy=");
    for value in [count, reply, crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed), badge,
        row_tcb, sequence, observed_tcb, unsafe { receive_child_pending() as u64 },
        busy_win32k as u64] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

/// The native syscall transport carries the original shadow-table number in MR0. Classify
/// before staging mutable fault-frame or shared-page words, using the retained Call message.
pub(crate) fn is_win32k_native_call(info: u64, ssn: u64) -> bool {
    (info >> 12) == nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL
        && ssn >= crate::win32k_subsystem::WIN32K_SERVICE_BASE
}

/// Both an actual UnknownSyscall fault and the native Call transport can reach the win32k
/// root route. The ticket mint additionally requires an exact, still-delivered preentry Call;
/// the undelivered selector holds either wire label behind a busy shared publication.
fn is_win32k_preentry_call(info: u64, ssn: u64) -> bool {
    let label = info >> 12;
    (label == 2 || label == nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL)
        && ssn >= crate::win32k_subsystem::WIN32K_SERVICE_BASE
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingSnapshot {
    pub binding: Binding,
    pub reply: u64,
    pub executor: u64,
    pub admission_sequence: u64,
    pub info: u64,
    pub registers: [u64; 4],
}

/// Native's observed effect of importing the selected child Reply into the root pool.
/// Only the exact rollback path may report a no-effect refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootReplyImportOutcome {
    Imported,
    RefusedNoEffect,
    Retained,
}

pub(super) unsafe fn oldest_pending_snapshot() -> Option<PendingSnapshot> {
    let rows = &*core::ptr::addr_of!(CALLS);
    let index = nt_component_suspension::oldest_receive_external_ingress(
        rows.iter().enumerate().filter_map(|(index, row)| {
            let row = row.as_ref()?;
            if row.handoff_quarantine.is_some() {
                return None;
            }
            row.call
                .as_ref()
                .map(|call| (index, call, nt_component_suspension::ExternalReceiveState {
                    delivered: row.delivered,
                    released: row.released,
                    settlement_prepared: row.receive_settlement.is_some(),
                }))
        }),
    )?;
    let row = rows[index].as_ref()?;
    let call = row.call.as_ref()?;
    let message = call.message();
    Some(PendingSnapshot {
        binding: row.binding,
        reply: call.reply(),
        executor: call.executor(),
        admission_sequence: call.admission_sequence(),
        info: message.info(),
        registers: message.registers(),
    })
}

/// Read-only identity of one original hosted Call, never a delivery or Reply authority.
#[derive(Clone, Copy)]
pub(crate) struct RetainedCallSample {
    pub binding: Binding,
    pub reply: u64,
    pub admission_sequence: u64,
    pub label: u64,
    pub ssn: u64,
    pub delivered: bool,
    pub settlement_prepared: bool,
}

/// Diagnostic-only identity of one delivered GUI Call. The original Call remains in CALLS;
/// this copied observation grants no Reply or dispatch authority.
pub(crate) unsafe fn observed_win32k_call_for_client(
    client: crate::win32k_glue::Win32kClientContext,
    ssn: u64,
) -> Option<(u64, u64, u64)> {
    let mut matched = None;
    for row in (&*core::ptr::addr_of!(CALLS)).iter().flatten() {
        let Some(call) = row.call.as_ref() else { continue };
        if row.released || row.completion.is_some() || !row.delivered
            || row.binding.pi != client.pi as usize
            || u64::from(row.binding.process.pid) != client.pid
            || row.binding.process.generation
                != nt_user_host::process_identity::ProcessGeneration::Hosted(client.generation)
            || row.binding.tid != client.tid
            || row.binding.badge != client.badge
            || row.binding.tcb != client.tcb
            || call.message().registers()[0] != ssn
        {
            continue;
        }
        if matched.is_some() {
            return None;
        }
        matched = Some((row.binding.tcb, call.admission_sequence(), call.reply()));
    }
    matched
}

/// Read-only gate state for retained hosted Calls at a periodic root census.
#[derive(Clone, Copy)]
pub(crate) struct DeliveryGateSnapshot {
    pub volume_owned: bool,
    pub receive_child_pending: bool,
    pub oldest_can_park: Option<bool>,
    pub oldest_settlement_prepared: Option<bool>,
    pub pending_calls: usize,
    pub retained: [Option<RetainedCallSample>; 8],
    pub retained_start: usize,
    pub retained_total: usize,
    pub retained_overflow: usize,
}

impl core::fmt::Debug for DeliveryGateSnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeliveryGateSnapshot")
            .field("volume_owned", &self.volume_owned)
            .field("receive_child_pending", &self.receive_child_pending)
            .field("oldest_can_park", &self.oldest_can_park)
            .field("oldest_settlement_prepared", &self.oldest_settlement_prepared)
            .field("pending_calls", &self.pending_calls)
            .field("retained_start", &self.retained_start)
            .field("retained_total", &self.retained_total)
            .field("retained_overflow", &self.retained_overflow)
            .finish()
    }
}

pub(crate) unsafe fn delivery_gate_snapshot(sample_page: usize) -> DeliveryGateSnapshot {
    let rows = &*core::ptr::addr_of!(CALLS);
    let oldest = oldest_pending_snapshot();
    let oldest_row = oldest.and_then(|snapshot| {
        rows.iter().flatten().find(|row| {
            row.binding == snapshot.binding
                && row.call.as_ref().is_some_and(|call| {
                    call.reply() == snapshot.reply
                        && call.admission_sequence() == snapshot.admission_sequence
                })
        })
    });
    let eligible = || rows.iter().flatten().filter(|row| {
        !row.released && row.completion.is_none() && row.call.is_some()
    });
    let retained_total = eligible().count();
    let retained_start = if retained_total == 0 { 0 }
        else { sample_page.wrapping_mul(8) % retained_total };
    let mut retained = [None; 8];
    for (slot, row) in eligible().skip(retained_start)
        .chain(eligible().take(retained_start)).take(retained.len()).enumerate()
    {
        let call = row.call.as_ref().expect("eligible retained Call");
        retained[slot] = Some(RetainedCallSample {
            binding: row.binding,
            reply: call.reply(),
            admission_sequence: call.admission_sequence(),
            label: call.message().info() >> 12,
            ssn: call.message().registers()[0],
            delivered: row.delivered,
            settlement_prepared: row.receive_settlement.is_some(),
        });
    }
    DeliveryGateSnapshot {
        volume_owned: crate::writable_fs::volume_owner::owns_volume(),
        receive_child_pending: receive_child_pending(),
        oldest_can_park: oldest_row.and_then(|row| row.call.as_ref().map(ExternalIngress::can_park)),
        oldest_settlement_prepared: oldest_row.map(|row| row.receive_settlement.is_some()),
        pending_calls: rows.iter().flatten().filter(|row| {
            !row.delivered && !row.released && row.completion.is_none()
        }).count(),
        retained,
        retained_start,
        retained_total,
        retained_overflow: retained_total.saturating_sub(retained.len()),
    }
}
struct Cancellation {
    binding: Binding,
    reply: u64,
}
static mut CANCELLATIONS: Vec<Cancellation> = Vec::new();

/// Rows and heap bytes of the cancellation receipts, which are never removed.
pub(crate) fn hosted_cancellation_census() -> (usize, usize) {
    // Root-only table; this reads its length and capacity between root operations.
    let cancellations = unsafe { &*core::ptr::addr_of!(CANCELLATIONS) };
    (cancellations.len(), cancellations.capacity() * core::mem::size_of::<Cancellation>())
}

pub(crate) unsafe fn hosted_can_resume(tcb: u64) -> bool {
    let stopped_call = (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .any(|row| {
            row.binding.tcb == tcb
                && row.call.as_ref().is_some_and(ExternalIngress::stop_started)
        });
    let cancelled = (&*core::ptr::addr_of!(CANCELLATIONS)).iter().any(|row| {
        row.binding.tcb == tcb
            && crate::service_sec_image::hosted_ingress_binding(row.binding.badge)
                == Some(row.binding)
    });
    !stopped_call && !cancelled
}

pub(super) unsafe fn retain(
    owner: &mut NativeSharedIngress,
    lanes: &ComponentLanes,
    badge: u64,
    probe: u64,
) -> Result<(), Error> {
    let reply = owner.receiver.as_ref().expect("ready receiver").reply();
    let binding = crate::service_sec_image::hosted_ingress_binding(badge).ok_or_else(|| {
        super::log_retain_refusal(badge, reply, format_args!("no-hosted-binding"));
        Error::PhysicalIdentity
    })?;
    let records = &mut *core::ptr::addr_of_mut!(CALLS);
    let index = if let Some(index) = records.iter().position(Option::is_none) {
        index
    } else {
        let _durable = crate::allocator::enter_durable();
        records.try_reserve(1).map_err(|_| Error::Capacity)?;
        records.push(None);
        records.len() - 1
    };
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let call = owner
        .replacements
        .as_mut()
        .expect("ready pool")
        .retain_external(
            owner.receiver.as_mut().expect("ready receiver"),
            lanes,
            binding.tcb,
            |reply| crate::spawn_hosts::query_component_reply_binding(probe, reply),
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
        )
        .map_err(|error| {
            super::log_retain_refusal(badge, reply, format_args!("{error:?}"));
            Error::Retain
        })?;
    crate::registry_mutation_work::trace_next_hosted_call(
        binding, call.reply(), call.message().info(), call.message().registers()[0],
    );
    trace_ifeo_next_call(
        binding, call.admission_sequence(), call.reply(), call.message().info(),
        call.message().registers()[0],
    );
    let admission = call.admission_key();
    records[index] = Some(HostedCall {
        binding,
        admission,
        call: Some(call),
        delivered: false,
        recycled: None,
        completion: None,
        released: false,
        receive_settlement: None,
        handoff_quarantine: None,
        deferred_processor: None,
        deferred_timer: None,
    });
    Ok(())
}

/// A refused root delivery. `selected` names the exact row only once one was selected; that
/// row still holds its Call and Reply. Without it there is no Call that could be quarantined.
pub(crate) struct HostedHandoffRefused {
    pub(crate) error: Error,
    pub(crate) selected: Option<(HandoffKey<crate::HostedThreadRole>, HandoffRefusal)>,
}

impl From<Error> for HostedHandoffRefused {
    fn from(error: Error) -> Self { Self { error, selected: None } }
}

pub(crate) unsafe fn take_hosted_with(
    import: impl FnOnce(u64, &ReceivedMessage) -> RootReplyImportOutcome,
) -> Result<Option<(u64, ReceivedMessage)>, HostedHandoffRefused> {
    recycle_completed()?;
    if crate::writable_fs::volume_owner::owns_volume() {
        return Ok(None);
    }
    let pending_receive = receive_child_pending();
    // A parked AddDevice serialises only its own devnode (#420), and a parked queued callback
    // only its own lane (#382); both turns admit these Calls.
    let Some(index) = nt_component_suspension::oldest_external_ingress(
        (&*core::ptr::addr_of!(CALLS))
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                let row = row.as_ref()?;
                if row.delivered || row.released || row.completion.is_some() {
                    return None;
                }
                if row.handoff_quarantine.is_some() {
                    return None;
                }
                let call = row.call.as_ref().filter(|call| call.can_park())?;
                if !pending_receive
                    && crate::service_sec_image::component_shared_publication_is_busy()
                    && call.message().word(0).is_some_and(|service_number|
                        nt_user_host::win32k_busy_handback::undelivered_shared_page_call(
                            call.message().info(), service_number,
                            crate::win32k_subsystem::WIN32K_SERVICE_BASE,
                        ))
                {
                    // The original Call and Reply stay in this undelivered row. Other hosted
                    // work can still run while the shared publication is being settled.
                    trace_busy_win32k_retention(b"undelivered", call);
                    return None;
                }
                if pending_receive {
                    let receive = selected(row)?;
                    if receive.parent.is_none()
                        || receive.barrier.admission_key() != call.admission_key()
                    {
                        return None;
                    }
                } else if row.receive_settlement.is_some() {
                    return None;
                }
                Some((index, call))
            }),
    ) else {
        return Ok(None);
    };
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index]
        .as_mut()
        .ok_or(Error::Retain)?;
    let call = row.call.as_ref().ok_or(Error::Retain)?;
    let key = HandoffKey::new(row.binding, call.admission_key());
    let refused = |error, refusal| HostedHandoffRefused {
        error, selected: key.map(|key| (key, refusal)),
    };
    if crate::service_sec_image::hosted_ingress_binding(row.binding.badge) != Some(row.binding) {
        return Err(refused(Error::PhysicalIdentity, HandoffRefusal::RetiredBinding));
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(row.binding.tcb, call.reply())
        != Ok(ReplyBindingObservation::BoundToTarget)
    {
        return Err(refused(Error::Reply, HandoffRefusal::ReplyUnbound));
    }
    let message = call.message().clone();
    let reply = call.reply();
    match import(reply, &message) {
        RootReplyImportOutcome::Imported => {}
        RootReplyImportOutcome::RefusedNoEffect =>
            return Err(refused(Error::Retain, HandoffRefusal::ImportNoEffect)),
        RootReplyImportOutcome::Retained =>
            return Err(refused(Error::Retain, HandoffRefusal::ImportUncertain)),
    }
    row.delivered = true;
    Ok(Some((reply, message)))
}

/// Seal a refused, never-delivered hosted Call in its own row and prove that to the root gate.
/// The row keeps its ExternalIngress, and through it the original Reply, until its owner settles
/// it once (thread rundown cancellation). This is memory-only: no Reply, Stop, cancel or pool
/// effect. `import_entry` is the root selector observed immediately before the importer ran.
pub(crate) unsafe fn quarantine_refused_handoff(
    refused: RefusedHandoff<crate::HostedThreadRole>,
    import_entry: Option<crate::root_reply_park::RootSelectorObservation>,
) -> Result<
    HandoffReadmission<crate::HostedThreadRole>,
    (Option<ReadmissionError>, RefusedHandoff<crate::HostedThreadRole>),
> {
    let key = refused.key();
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| row.binding == key.binding()
            && row.call.as_ref().is_some_and(|call| call.admission_key() == key.admission()))
    else { return Err((None, refused)) };
    let Some(call) = row.call.as_ref() else { return Err((None, refused)) };
    let reply_recorded = crate::root_reply_park::root_pool_records_reply(call.reply());
    let pool = match import_entry {
        None => RootPoolObservation::NotEntered { reply_recorded },
        Some(before) => RootPoolObservation::Entered {
            reply_recorded,
            selector_unchanged: crate::root_reply_park::observe_root_selector() == before,
        },
    };
    let state = HeldRowState {
        delivered: row.delivered,
        settled: row.released || row.completion.is_some() || row.recycled.is_some(),
        dependent: row.receive_settlement.is_some(),
        sealed: row.handoff_quarantine.is_some(),
    };
    match refused.seal(row.binding, call, state, pool) {
        Ok((seal, receipt)) => {
            row.handoff_quarantine = Some(seal);
            Ok(receipt)
        }
        Err((error, refused)) => Err((Some(error), refused)),
    }
}

/// Answer the live caller of a sealed, never-delivered native system service with the status NT
/// returns when its resources could not be obtained, instead of leaving it blocked until thread
/// rundown. Only a Call whose seal names such a status, whose binding is still current and whose
/// Reply is still bound is answered; that one acknowledged Reply settles the row exactly once.
/// Returns false, with the row still sealed, when this owner cannot answer it.
pub(crate) unsafe fn fail_quarantined_native_call(
    key: nt_user_host::root_handoff_readmission::HandoffKey<crate::HostedThreadRole>,
) -> Result<bool, Error> {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| row.handoff_quarantine.as_ref().is_some_and(|seal| seal.key() == key))
    else { return Ok(false) };
    let Some(status) = row.handoff_quarantine.as_ref().and_then(|seal| seal.failure_status())
    else { return Ok(false) };
    let Some(call) = row.call.as_ref() else { return Ok(false) };
    if row.binding != key.binding() || call.admission_key() != key.admission()
        || row.delivered || row.completion.is_some() || row.released
        || row.receive_settlement.is_some()
        || !call.can_park() || call.executor() != row.binding.tcb
        || (call.message().info() >> 12) != nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL
        || crate::service_sec_image::hosted_ingress_binding(row.binding.badge) != Some(row.binding)
    {
        return Ok(false);
    }
    let saved = crate::ipc_message::SavedMessageBuffer::capture();
    let observation = row.call.as_mut().expect("sealed hosted Call")
        .reply_owned(
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            |reply| {
                drop(saved);
                if crate::reply_on(reply, 1, u64::from(status), 0, 0, 0) == 0 {
                    IngressReplyObservation::Acknowledged
                } else {
                    IngressReplyObservation::Indeterminate
                }
            },
        )
        .map_err(|_| Error::Reply)?;
    if observation != IngressReplyObservation::Acknowledged {
        // An indeterminate send keeps the seal: neither replay nor redelivery is permitted.
        return Err(Error::Reply);
    }
    // The caller has its answer; the row now settles like any acknowledged delivery.
    row.handoff_quarantine = None;
    row.delivered = true;
    finish_acknowledged(row)?;
    Ok(true)
}

/// Return an unexecuted root delivery to its existing physical ingress owner. No syscall has
/// been admitted yet, so replay restores the original full message rather than captured argv.
pub(crate) unsafe fn defer_hosted_delivery(reply: u64, badge: u64) -> Result<(), Error> {
    defer_hosted_delivery_inner(reply, badge, None, None)
}

/// Return this win32k Call only when the original prelude witness still names the exact
/// retained row and the root's current message. A missing witness has no handback effect.
pub(crate) unsafe fn defer_hosted_win32k_delivery(
    reply: u64,
    badge: u64,
    current_info: u64,
    current_service_number: u64,
    ticket: Option<&HostedWin32kPreentryTicket>,
) -> Result<(), Error> {
    let ticket = ticket.ok_or(Error::Admission)?;
    defer_hosted_delivery_inner(
        reply, badge, None,
        Some(Win32kBusyHandback { ticket, current_info, current_service_number }),
    )
}

struct Win32kBusyHandback<'a> {
    ticket: &'a HostedWin32kPreentryTicket,
    current_info: u64,
    current_service_number: u64,
}

enum ParkedRootParentProof<'a> {
    QueuedCallback(&'a crate::service_sec_image::ParkedRootQueuedCallbackPermit),
    HeldOwner(&'a crate::service_sec_image::ParkedRootHeldOwnerPermit),
}

impl ParkedRootParentProof<'_> {
    unsafe fn is_exact(&self) -> bool {
        match self {
            Self::QueuedCallback(permit) => permit.is_exact(),
            Self::HeldOwner(permit) => permit.is_exact(),
        }
    }
}

/// The root can be waiting on a retained AddDevice hook File owner while an unrelated
/// hosted Call has already been delivered. Distinguish a stale Reply from no current Call
/// before entering another receive, which would otherwise replace that physical delivery.
pub(crate) enum CurrentUnexecutedHostedDelivery {
    None,
    Exact,
    ChangedReply,
    Refused,
}

pub(crate) unsafe fn current_unexecuted_hosted_delivery(
    reply: u64,
    badge: u64,
) -> CurrentUnexecutedHostedDelivery {
    let mut result = CurrentUnexecutedHostedDelivery::None;
    for row in (&*core::ptr::addr_of!(CALLS)).iter().flatten().filter(|row| {
        row.binding.badge == badge && row.delivered && !row.released
            && row.completion.is_none()
    }) {
        let Some(call) = row.call.as_ref() else {
            return CurrentUnexecutedHostedDelivery::Refused;
        };
        if !call.can_park()
            || crate::service_sec_image::hosted_ingress_binding(badge) != Some(row.binding)
            || matches!(result, CurrentUnexecutedHostedDelivery::Exact)
        {
            return CurrentUnexecutedHostedDelivery::Refused;
        }
        if call.reply() != reply || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != reply {
            return CurrentUnexecutedHostedDelivery::ChangedReply;
        }
        result = CurrentUnexecutedHostedDelivery::Exact;
    }
    result
}

/// Read the exact Call root's Reply holds for `badge`, as its ingress row retains it (#731):
/// one delivered, unreleased, uncompleted row whose Call owns `reply` in root's slot. Any other
/// observation is `None`; nothing here changes the row.
pub(crate) unsafe fn with_delivered_call_message<R>(
    reply: u64,
    badge: u64,
    read: impl FnOnce(&ReceivedMessage) -> R,
) -> Option<R> {
    if crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != reply {
        return None;
    }
    let mut rows = (&*core::ptr::addr_of!(CALLS)).iter().flatten().filter(|row| {
        row.binding.badge == badge && row.delivered && !row.released && row.completion.is_none()
    });
    let row = rows.next()?;
    if rows.next().is_some() {
        return None;
    }
    let call = row.call.as_ref().filter(|call| call.reply() == reply)?;
    Some(read(call.message()))
}

/// Read-only rejection receipt for the QueryValue startup frontier. The ordinary exact
/// selector above stays authoritative; these rows cannot authorize a Call or Reply.
pub(crate) unsafe fn trace_query_value_admission_rows(reply: u64, badge: u64) {
    print_str(b"[query-value-admission] badge/reply/root-reply=");
    print_u64(badge);
    print_str(b"/"); print_u64(reply);
    print_str(b"/"); print_u64(crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed));
    print_str(b"\n");
    let mut count = 0u64;
    for row in (&*core::ptr::addr_of!(CALLS)).iter().flatten().filter(|row| row.binding.badge == badge) {
        count += 1;
        if count > 4 { continue }
        print_str(b"[query-value-admission-row] index/pi/tid/tcb/seq/reply/info/delivered/released/completed/ack=");
        for value in [
            count, row.binding.pi as u64, row.binding.tid, row.binding.tcb,
            row.call.as_ref().map_or(0, |call| call.admission_sequence()),
            row.call.as_ref().map_or(0, |call| call.reply()),
            row.call.as_ref().map_or(0, |call| call.message().info()),
            u64::from(row.delivered), u64::from(row.released),
            u64::from(row.completion.is_some()),
            u64::from(row.call.as_ref().is_some_and(|call| call.is_acknowledged())),
        ] {
            print_str(b"/"); print_u64(value);
        }
        print_str(b"\n");
    }
    print_str(b"[query-value-admission] badge-row-count=");
    print_u64(count);
    print_str(b"\n");
}

/// A queued callback may hold an exact physical provider parent while a different, unexecuted
/// root Call arrives. The permit is issued and checked against the newest retained queue row.
pub(crate) unsafe fn defer_hosted_delivery_for_queued_callback(
    reply: u64,
    badge: u64,
    permit: &crate::service_sec_image::ParkedRootQueuedCallbackPermit,
) -> Result<(), Error> {
    defer_hosted_delivery_inner(reply, badge, Some(ParkedRootParentProof::QueuedCallback(permit)), None)
}

/// A held settlement owner (#382 S2) returns a Call it did not admit to its exact row. The
/// permit is checked again here, against the owner that still holds the root.
pub(crate) unsafe fn defer_hosted_delivery_for_held_owner(
    reply: u64,
    badge: u64,
    permit: &crate::service_sec_image::ParkedRootHeldOwnerPermit,
) -> Result<(), Error> {
    defer_hosted_delivery_inner(reply, badge, Some(ParkedRootParentProof::HeldOwner(permit)), None)
}

unsafe fn defer_hosted_delivery_inner(
    reply: u64,
    badge: u64,
    parked_parent: Option<ParkedRootParentProof<'_>>,
    win32k: Option<Win32kBusyHandback<'_>>,
) -> Result<(), Error> {
    if parked_parent.as_ref().is_some_and(|proof| !proof.is_exact()) {
        trace_defer_physical_refusal(b"parent-proof", reply, badge, 0, 0, 0, false);
        return Err(Error::PhysicalIdentity);
    }
    if crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != reply {
        trace_defer_physical_refusal(b"root-reply", reply, badge, 0, 0, 0, false);
        return Err(Error::PhysicalIdentity);
    }
    let index = (&*core::ptr::addr_of!(CALLS))
        .iter()
        .position(|entry| {
            entry.as_ref().is_some_and(|row| {
                row.binding.badge == badge
                    && row.delivered
                    && row.completion.is_none()
                    && !row.released
                    && row
                        .call
                        .as_ref()
                        .is_some_and(|call| {
                            call.reply() == reply && call.can_park()
                                && win32k.as_ref().is_none_or(|handback| {
                                    row.receive_settlement.is_none()
                                        && HandoffKey::new(row.binding, call.admission_key())
                                        .is_some_and(|key| handback.ticket.matches(
                                            handback.current_info,
                                            handback.current_service_number,
                                            key, call.message(),
                                        ))
                                })
                        })
            })
        })
        .ok_or(Error::Retain)?;
    let binding = (&*core::ptr::addr_of!(CALLS))[index]
        .as_ref()
        .unwrap()
        .binding;
    let admission_sequence = (&*core::ptr::addr_of!(CALLS))[index]
        .as_ref().and_then(|row| row.call.as_ref())
        .ok_or(Error::Retain)?.admission_sequence();
    // The exact ticket was selected only after a no-effect page reservation refusal. The
    // current holder can park before this handback; a later Ready observation cannot revoke
    // the original Call's retained owner. Ordinary deferrals retain their live busy check.
    let busy_win32k = (win32k.is_some()
        || crate::service_sec_image::component_shared_publication_is_busy())
        && (&*core::ptr::addr_of!(CALLS))[index]
            .as_ref()
            .and_then(|row| row.call.as_ref())
            .is_some_and(|call| {
                call.message().word(0).is_some_and(|service_number| {
                    if win32k.is_some() {
                        is_win32k_preentry_call(call.message().info(), service_number)
                    } else {
                        is_win32k_native_call(call.message().info(), service_number)
                    }
                })
            });
    // A Receive child can become selected while root redrives an already delivered,
    // unrelated Call. Return that untouched Call to its exact ingress owner first.
    if !crate::writable_fs::volume_owner::owns_volume()
        && (!receive_child_pending() || receive_child_is_current(binding, reply))
        && !busy_win32k
        && parked_parent.is_none()
    {
        let row = (&*core::ptr::addr_of!(CALLS))[index].as_ref().unwrap();
        let call = row.call.as_ref().unwrap();
        print_str(b"[hosted-defer-row-refusal] info/m0/reply/seq/delivered/ack/receive/page-held=");
        for value in [
            call.message().info(), call.message().word(0).unwrap_or(u64::MAX),
            call.reply(), call.admission_sequence(), u64::from(row.delivered),
            u64::from(call.is_acknowledged()), u64::from(row.receive_settlement.is_some()),
            u64::from(crate::service_sec_image::component_shared_publication_is_busy()),
        ] {
            print_u64(value);
            print_str(b"/");
        }
        print_str(b"\n");
        trace_defer_physical_refusal(b"no-handback-owner", reply, badge,
            binding.tcb, admission_sequence, 0, busy_win32k);
        return Err(Error::PhysicalIdentity);
    }
    let observed_binding = crate::service_sec_image::hosted_ingress_binding(badge);
    if observed_binding != Some(binding) {
        trace_defer_physical_refusal(b"canonical-binding", reply, badge,
            binding.tcb, admission_sequence, observed_binding.map_or(0, |row| row.tcb),
            busy_win32k);
        return Err(Error::PhysicalIdentity);
    }
    {
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        if crate::spawn_hosts::query_component_reply_binding(binding.tcb, reply)
            != Ok(ReplyBindingObservation::BoundToTarget)
        {
            return Err(Error::Reply);
        }
    }
    let pool_index = crate::wait_reply_pool_find_cap(reply).ok_or(Error::Reply)?;
    let park = crate::root_reply_park::RootReplyPark::prepare().ok_or(Error::Retain)?;
    // This is a memory-only ownership transfer. The ingress owner keeps the capability and its
    // exact caller; only the root semantic pool record is removed, never the physical Reply.
    park.try_commit().map_err(|_| Error::Retain)?;
    // The root selector is now clear. Publish the exact ingress row as retained before
    // removing its pool record, so even a refused clear cannot lose the physical Call.
    (&mut *core::ptr::addr_of_mut!(CALLS))[index]
        .as_mut()
        .unwrap()
        .delivered = false;
    if busy_win32k {
        if let Some(call) = (&*core::ptr::addr_of!(CALLS))[index]
            .as_ref().and_then(|row| row.call.as_ref()) {
            trace_busy_win32k_retention(b"returned", call);
        }
    }
    if !crate::wait_reply_pool_clear_cap(pool_index) {
        return Err(Error::Reply);
    }
    Ok(())
}

pub(crate) unsafe fn owns_hosted_reply(reply: u64) -> bool {
    (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .any(|row| {
            row.call.as_ref().is_some_and(|call| call.reply() == reply)
                || row
                    .recycled
                    .as_ref()
                    .is_some_and(|call| call.reply() == reply)
        })
}

/// Copied diagnostic provenance for a registered caller's retained Win32K Call.
/// A duplicate is deliberately reported as ambiguous; neither the cap nor the
/// admission sequence is Reply authority outside CALLS.
pub(crate) unsafe fn diagnostic_reply_for_binding(
    binding: Binding, ssn: u64,
) -> (Option<(u64, u64, bool, bool)>, usize) {
    let mut candidate = None;
    let mut count = 0;
    for row in (&*core::ptr::addr_of!(CALLS)).iter().flatten() {
        if row.binding != binding { continue; }
        let original = row.call.as_ref().filter(|call| call.message().registers()[0] == ssn)
            .map(|call| (call.reply(), call.admission_sequence(), false));
        let recycled = row.recycled.as_ref().filter(|call|
            call.message().is_some_and(|message| message.registers()[0] == ssn))
            .map(|call| (call.reply(), row.admission.admission_sequence(), true));
        let Some((reply, sequence, was_recycled)) = original.or(recycled) else { continue; };
        count += 1;
        candidate = Some((reply, sequence, was_recycled, row.released));
    }
    (if count == 1 { candidate } else { None }, count)
}

pub(crate) unsafe fn can_park_hosted_reply(reply: u64) -> bool {
    (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .any(|row| {
            row.delivered
                && row.completion.is_none()
                && !row.released
                && !matches!(row.deferred_processor.as_ref(), Some(DeferredProcessorPhase::Parked { .. }
                    | DeferredProcessorPhase::Cancelling { .. }
                    | DeferredProcessorPhase::CheckedOut { .. }
                    | DeferredProcessorPhase::EntryIntent { .. }
                    | DeferredProcessorPhase::Active { .. }))
                && !matches!(row.deferred_timer.as_ref(),
                    Some(DeferredTimerPhase::Parked(_)
                        | DeferredTimerPhase::Prepared { park_committed: true, .. }))
                && crate::service_sec_image::hosted_ingress_binding(row.binding.badge)
                    == Some(row.binding)
                && row
                    .call
                    .as_ref()
                    .is_some_and(|call| call.reply() == reply && call.can_park())
        })
}

fn processor_ticket_matches_call_fields(row: &HostedCall, ticket: ProcessorDeferredTicket) -> bool {
    row.binding == ticket.caller && row.delivered && !row.released
        && row.completion.is_none()
        && row.call.as_ref().is_some_and(|call| {
            call.reply() == ticket.reply.cap()
                && call.admission_sequence() == ticket.admission_sequence
                && call.executor() == ticket.caller.tcb
                && call.message().badge() == ticket.caller.badge
        })
}

fn processor_ticket_matches_call(row: &HostedCall, ticket: ProcessorDeferredTicket) -> bool {
    processor_ticket_matches_call_fields(row, ticket)
        && unsafe { crate::service_sec_image::hosted_ingress_binding(ticket.caller.badge) }
            == Some(ticket.caller)
}

fn processor_ticket_matches_active_call(
    row: &HostedCall,
    ticket: ProcessorDeferredTicket,
    job: LiveJobId,
    route: &nt_user_host::processor_route::ProcessorReadRoute,
) -> bool {
    processor_ticket_matches_call_fields(row, ticket)
        && unsafe { crate::service_sec_image::hosted_processor_binding(
            ticket.caller, ticket.placement, job, route) } == Some(ticket.caller)
}

fn processor_ticket_matches_owner(row: &HostedCall, ticket: ProcessorDeferredTicket) -> bool {
    row.binding == ticket.caller
        && row.deferred_processor.as_ref().is_some_and(|phase| phase.ticket() == ticket)
        && (row.call.as_ref().is_some_and(|call| {
            call.reply() == ticket.reply.cap()
                && call.admission_sequence() == ticket.admission_sequence
        }) || row.completion == Some(Completion::Acknowledged)
            && row.recycled.as_ref().is_some_and(|ready| ready.reply() == ticket.reply.cap()))
}

fn timer_id_matches_call(row: &HostedCall, id: TimerId) -> bool {
    row.binding == id.caller() && row.delivered && !row.released
        && row.completion.is_none()
        && row.call.as_ref().is_some_and(|call| {
            call.reply() == id.reply().cap()
                && call.admission_sequence() == id.admission_sequence()
                && call.executor() == id.caller().tcb
                && call.message().badge() == id.caller().badge
        })
}

/// Only `NoEffect` permits the NtDelayExecution tail to send a failure status on the original
/// selected Reply. `Retained` keeps CALLS and any reserved queue row unavailable.
pub(crate) enum TimerParkFailure {
    NoEffect(Error),
    Retained(Error),
}

/// Prepare a timer row in the exact retained CALLS entry before detaching the root Reply.
/// A positive native park activates the separate timer queue; a proven no-effect refusal
/// removes only that reserved row. Any uncertain physical observation leaves both owners held.
/// Live NtDelayExecution enters here; due and cancellation terminals use the same CALLS owner.
pub(crate) unsafe fn park_timer_call(
    caller: Binding,
    placement: PlacementIdentity,
    reply: RootReplyIdentity,
    activation: nt_delay_execution::WaitActivation,
    deadline: nt_delay_execution::Deadline,
    diagnostic: Option<nt_delay_execution::WaitDiagnostic>,
) -> Result<TimerId, TimerParkFailure> {
    let (index, sequence) = {
        let records = &*core::ptr::addr_of!(CALLS);
        let mut matches = records.iter().enumerate().filter(|(_, row)| row.as_ref().is_some_and(|row| {
            row.binding == caller && row.delivered && !row.released && row.completion.is_none()
                && row.call.as_ref().is_some_and(|call| call.reply() == reply.cap())
        }));
        // No effect has entered yet: an absent or ambiguous owner leaves the Reply selected
        // for the ordinary failure status.
        let index = matches.next().map(|(index, _)| index)
            .ok_or(TimerParkFailure::NoEffect(Error::Admission))?;
        if matches.next().is_some() {
            return Err(TimerParkFailure::NoEffect(Error::Admission));
        }
        let row = records[index].as_ref()
            .ok_or(TimerParkFailure::NoEffect(Error::Admission))?;
        let call = row.call.as_ref()
            .ok_or(TimerParkFailure::Retained(Error::Admission))?;
        if row.deferred_timer.is_some() || row.deferred_processor.is_some()
            || row.receive_settlement.is_some()
            || row.handoff_quarantine.is_some() || !call.can_park()
            || call.executor() != caller.tcb || call.message().badge() != caller.badge
            || crate::service_sec_image::hosted_ingress_binding(caller.badge) != Some(caller)
        { return Err(TimerParkFailure::Retained(Error::Admission)); }
        (index, call.admission_sequence())
    };
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(caller.tcb, reply.cap())
        != Ok(ReplyBindingObservation::BoundToTarget)
    { return Err(TimerParkFailure::Retained(Error::Reply)); }
    let park = crate::root_reply_park::RootReplyPark::prepare_exact_hosted(reply.cap())
        .ok_or(TimerParkFailure::Retained(Error::Retain))?;
    let id = {
        // The row and queue are serialized by the root loop. Hold the row borrow while
        // reserving the queue entry so no successful reservation can lose its CALLS owner.
        let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index]
            .as_mut().ok_or(TimerParkFailure::Retained(Error::Retain))?;
        if row.deferred_timer.is_some() {
            return Err(TimerParkFailure::Retained(Error::Retain));
        }
        let prepared = PreparedTimerCall::prepare(
            caller, caller, placement, crate::wait_reply_pool_ref(), reply, sequence,
            crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed), activation,
            &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE), deadline, diagnostic,
        ).map_err(|_| TimerParkFailure::NoEffect(Error::Admission))?;
        let id = prepared.id();
        row.deferred_timer = Some(DeferredTimerPhase::Prepared {
            owner: prepared, park_committed: false,
        });
        id
    };
    if park.try_commit().is_err() {
        let binding = crate::spawn_hosts::query_component_reply_binding(caller.tcb, reply.cap())
            .unwrap_or(ReplyBindingObservation::BoundElsewhere);
        let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index]
            .as_mut().ok_or(TimerParkFailure::Retained(Error::Retain))?;
        if !timer_id_matches_call(row, id)
            || row.deferred_timer.as_ref().is_none_or(|phase| phase.id() != id)
            || !matches!(row.deferred_timer.as_ref(),
                Some(DeferredTimerPhase::Prepared { park_committed: false, .. }))
        { return Err(TimerParkFailure::Retained(Error::Retain)); }
        let Some(DeferredTimerPhase::Prepared { owner, park_committed: false }) =
            row.deferred_timer.take() else {
                return Err(TimerParkFailure::Retained(Error::Retain));
            };
        match owner.abort_no_effect(
            &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE), crate::wait_reply_pool_ref(),
            crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed), binding,
        ) {
            Ok(_) => return Err(TimerParkFailure::NoEffect(Error::Retain)),
            Err((_, owner)) => {
                row.deferred_timer = Some(DeferredTimerPhase::Prepared {
                    owner, park_committed: false,
                });
                return Err(TimerParkFailure::Retained(Error::Retain));
            }
        }
    }
    {
        let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index]
            .as_mut().ok_or(TimerParkFailure::Retained(Error::Retain))?;
        if !timer_id_matches_call(row, id)
            || row.deferred_timer.as_ref().is_none_or(|phase| phase.id() != id)
        { return Err(TimerParkFailure::Retained(Error::Retain)); }
        let Some(DeferredTimerPhase::Prepared { owner, park_committed }) =
            row.deferred_timer.as_mut() else {
                return Err(TimerParkFailure::Retained(Error::Retain));
            };
        if owner.id() != id {
            return Err(TimerParkFailure::Retained(Error::Retain));
        }
        *park_committed = true;
    }
    activate_committed_timer_park(index, id)
}

/// Finish one park whose selector change committed but whose queue activation was refused.
/// This never retries the park effect: only the detached selector and a fresh exact binding
/// activate it. An uncommitted park keeps its owner; its effect may not have happened.
pub(crate) unsafe fn reconcile_committed_timer_park() -> Result<Option<TimerId>, Error> {
    if crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != 0 { return Ok(None); }
    let candidate = (&*core::ptr::addr_of!(CALLS)).iter().enumerate().find_map(|(index, row)| {
        match row.as_ref()?.deferred_timer.as_ref()? {
            DeferredTimerPhase::Prepared { owner, park_committed: true } => Some((index, owner.id())),
            _ => None,
        }
    });
    let Some((index, id)) = candidate else { return Ok(None); };
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    activate_committed_timer_park(index, id).map(Some).map_err(|_| Error::Retain)
}

/// Activate the queue row of a park whose Reply selector change already committed. The fresh
/// binding query and the zero selector are the only proof; any refusal keeps the owner.
unsafe fn activate_committed_timer_park(index: usize, id: TimerId) -> Result<TimerId, TimerParkFailure> {
    let binding = crate::spawn_hosts::query_component_reply_binding(id.caller().tcb, id.reply().cap())
        .unwrap_or(ReplyBindingObservation::BoundElsewhere);
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index]
        .as_mut().ok_or(TimerParkFailure::Retained(Error::Retain))?;
    if !timer_id_matches_call(row, id)
        || row.deferred_timer.as_ref().is_none_or(|phase| phase.id() != id)
        || !matches!(row.deferred_timer.as_ref(),
            Some(DeferredTimerPhase::Prepared { park_committed: true, .. }))
    { return Err(TimerParkFailure::Retained(Error::Retain)); }
    let Some(DeferredTimerPhase::Prepared { owner, .. }) = row.deferred_timer.take()
    else { return Err(TimerParkFailure::Retained(Error::Retain)); };
    let receipt = TimerReplyParkReceipt::after_checked_native_commit(
        id, crate::wait_reply_pool_ref(),
        crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed), binding,
    );
    let Some(receipt) = receipt else {
        row.deferred_timer = Some(DeferredTimerPhase::Prepared {
            owner, park_committed: true,
        });
        return Err(TimerParkFailure::Retained(Error::Retain));
    };
    match owner.after_checked_reply_park(
        receipt, &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE),
        crate::wait_reply_pool_ref(), crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed),
    ) {
        Ok(owner) => {
            row.deferred_timer = Some(DeferredTimerPhase::Parked(owner));
            Ok(id)
        }
        Err((_, owner)) => {
            row.deferred_timer = Some(DeferredTimerPhase::Prepared {
                owner, park_committed: true,
            });
            Err(TimerParkFailure::Retained(Error::Retain))
        }
    }
}

/// The one CALLS row whose timer owner has this exact id. Absent or duplicate rows refuse.
unsafe fn timer_row_index(id: TimerId) -> Result<usize, Error> {
    let records = &*core::ptr::addr_of!(CALLS);
    let mut matches = records.iter().enumerate().filter(|(_, row)| row.as_ref().is_some_and(|row| {
        row.binding == id.caller()
            && row.deferred_timer.as_ref().is_some_and(|phase| phase.id() == id)
    }));
    let index = matches.next().map(|(index, _)| index).ok_or(Error::Admission)?;
    if matches.next().is_some() {
        return Err(Error::Admission);
    }
    Ok(index)
}

/// Fresh observation of the exact timer row. Caller and admission come from CALLS, the Reply
/// binding from a native query, and the selector from root; the model compares each with the
/// retained owner. Placement is the owner's copy, as there is no worker route to re-observe.
unsafe fn observe_timer_call(
    index: usize,
    id: TimerId,
) -> Result<TimerCallObservation<crate::HostedThreadRole>, Error> {
    let (caller, admission_sequence) = {
        let row = (&*core::ptr::addr_of!(CALLS))[index].as_ref().ok_or(Error::Admission)?;
        let sequence = row.call.as_ref()
            .map_or(row.admission.admission_sequence(), |call| call.admission_sequence());
        (row.binding, sequence)
    };
    let binding = {
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        crate::spawn_hosts::query_component_reply_binding(caller.tcb, id.reply().cap())
            .unwrap_or(ReplyBindingObservation::BoundElsewhere)
    };
    Ok(TimerCallObservation {
        caller,
        placement: id.placement(),
        reply: id.reply(),
        admission_sequence,
        selected_reply: crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed),
        binding,
    })
}

/// How a due delay returns to its caller.
#[derive(Clone, Copy)]
pub(crate) enum TimerReturn {
    Status(u32),
    /// A user APC frame is installed in the caller's context; the Reply must carry no words.
    UserApc,
}

impl TimerReturn {
    pub(crate) fn status(self) -> u32 {
        match self {
            Self::Status(status) => status,
            Self::UserApc => crate::delay_apc::STATUS_USER_APC,
        }
    }
}

/// Make `caller`'s Parked delay due now. Any other phase, including an entered due claim,
/// refuses unchanged.
pub(crate) unsafe fn alert_parked_timer(caller: Binding) -> Result<(), Error> {
    let queue = &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE);
    let alerted = (&*core::ptr::addr_of!(CALLS)).iter().flatten().any(|row| {
        row.binding == caller && matches!(row.deferred_timer.as_ref(),
            Some(DeferredTimerPhase::Parked(owner))
                if timer_id_matches_call(row, owner.id()) && owner.alert(queue))
    });
    if alerted { Ok(()) } else { Err(Error::Admission) }
}

/// Read-only forward scan for a Parked row that is due. A stale cursor refuses
/// instead of wrapping to another owner; the later bind re-observes the row.
pub(crate) unsafe fn next_parked_timer_due_after(
    after: Option<TimerId>,
    now: nt_delay_execution::TimeSnapshot,
) -> Option<TimerId> {
    let records = &*core::ptr::addr_of!(CALLS);
    let start = match after {
        Some(id) => records.iter().position(|row| row.as_ref().is_some_and(|row|
            row.deferred_timer.as_ref().is_some_and(|phase| phase.id() == id)))? + 1,
        None => 0,
    };
    records[start..].iter().flatten().find_map(|row| {
        let Some(DeferredTimerPhase::Parked(owner)) = row.deferred_timer.as_ref() else {
            return None;
        };
        (timer_id_matches_call(row, owner.id())
            && owner.is_due(&*core::ptr::addr_of!(TIMER_CALL_QUEUE), now))
            .then_some(owner.id())
    })
}

/// Enter the exact due claim of a Parked row and bind it to the caller's table job.
/// `Err(Admission)` entered no claim: the row stays Parked and its queue row Waiting.
/// `Err(Retain)` entered the claim but refused the job: the row is retained as Claimed until
/// `reoffer_timer_due_no_effect` presents the table's no-effect receipt for that job.
///
/// # Safety
/// The executor table must already have bound `job` to this exact hosted Reply and the timer
/// worker endpoint, and must retain it through a checked no-effect abort or entered terminal.
pub(crate) unsafe fn bind_timer_due(
    id: TimerId,
    job: LiveJobId,
    now: nt_delay_execution::TimeSnapshot,
) -> Result<(), Error> {
    let index = timer_row_index(id)?;
    let observed = observe_timer_call(index, id)?;
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut().ok_or(Error::Admission)?;
    if !timer_id_matches_call(row, id)
        || !matches!(row.deferred_timer.as_ref(),
            Some(DeferredTimerPhase::Parked(owner)) if owner.id() == id)
    { return Err(Error::Admission); }
    let Some(DeferredTimerPhase::Parked(owner)) = row.deferred_timer.take() else {
        return Err(Error::Admission);
    };
    let queue = &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE);
    let replies = crate::wait_reply_pool_ref();
    let claimed = match owner.begin_due_exact(queue, now, replies, observed) {
        Ok(claimed) => claimed,
        Err((_, owner)) => {
            row.deferred_timer = Some(DeferredTimerPhase::Parked(owner));
            return Err(Error::Admission);
        }
    };
    match claimed.bind_due_job(queue, replies, observed, job) {
        Ok(owner) => {
            row.deferred_timer = Some(DeferredTimerPhase::Due { owner, reply_attempted: false });
            Ok(())
        }
        Err((_, owner)) => {
            row.deferred_timer = Some(DeferredTimerPhase::Claimed { owner, job });
            Err(Error::Retain)
        }
    }
}

/// Restore Waiting only with the table's no-effect receipt for the row's exact job, from
/// Claimed or from a Due row that has not attempted its Reply. A refusal returns the receipt.
pub(crate) unsafe fn reoffer_timer_due_no_effect(
    id: TimerId,
    no_effect: LiveJobNoEffect,
) -> Result<(), (Error, LiveJobNoEffect)> {
    let index = match timer_row_index(id) {
        Ok(index) => index,
        Err(error) => return Err((error, no_effect)),
    };
    let observed = match observe_timer_call(index, id) {
        Ok(observed) => observed,
        Err(error) => return Err((error, no_effect)),
    };
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut() else {
        return Err((Error::Admission, no_effect));
    };
    if !timer_id_matches_call(row, id) {
        return Err((Error::Admission, no_effect));
    }
    let queue = &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE);
    let replies = crate::wait_reply_pool_ref();
    match row.deferred_timer.take() {
        Some(DeferredTimerPhase::Claimed { owner, job }) if owner.id() == id => {
            let receipt = match TimerUnstartedNoEffect::after_table_abort(
                id, owner.claim(), job, no_effect,
            ) {
                Ok(receipt) => receipt,
                Err((_, no_effect)) => {
                    row.deferred_timer = Some(DeferredTimerPhase::Claimed { owner, job });
                    return Err((Error::Admission, no_effect));
                }
            };
            match owner.reoffer_unstarted_no_effect(queue, replies, observed, receipt) {
                Ok(parked) => {
                    row.deferred_timer = Some(DeferredTimerPhase::Parked(parked));
                    Ok(())
                }
                Err((_, owner, receipt)) => {
                    row.deferred_timer = Some(DeferredTimerPhase::Claimed { owner, job });
                    Err((Error::Retain, receipt.into_table_no_effect()))
                }
            }
        }
        Some(DeferredTimerPhase::Due { owner, reply_attempted: false }) if owner.id() == id => {
            match owner.reoffer_after_no_effect(queue, replies, observed, no_effect) {
                Ok(parked) => {
                    row.deferred_timer = Some(DeferredTimerPhase::Parked(parked));
                    Ok(())
                }
                Err((_, owner, no_effect)) => {
                    row.deferred_timer =
                        Some(DeferredTimerPhase::Due { owner, reply_attempted: false });
                    Err((Error::Retain, no_effect))
                }
            }
        }
        other => {
            row.deferred_timer = other;
            Err((Error::Retain, no_effect))
        }
    }
}

/// Send the delay's result on the hosted Reply at most once. The attempt is recorded before the
/// effect, so a failed or uncertain send is never resent; settlement retries go through
/// `finish_acknowledged_deferred_timer_reply`.
pub(crate) unsafe fn reply_deferred_timer(
    id: TimerId,
    job: LiveJobId,
    result: TimerReturn,
) -> Result<(), Error> {
    let (msginfo, status) = match result {
        TimerReturn::Status(status) => (1, u64::from(status)),
        TimerReturn::UserApc => (0, 0),
    };
    let index = timer_row_index(id)?;
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut().ok_or(Error::Admission)?;
    if !timer_id_matches_call(row, id)
        || crate::service_sec_image::hosted_ingress_binding(row.binding.badge) != Some(row.binding)
        || crate::wait_reply_pool_ref().state(id.reply()) != Ok(RootReplySlotState::Used)
    { return Err(Error::Admission); }
    let Some(DeferredTimerPhase::Due { owner, reply_attempted }) = row.deferred_timer.as_mut()
    else { return Err(Error::Retain); };
    if owner.id() != id || owner.job() != job {
        return Err(Error::Admission);
    }
    if *reply_attempted {
        return Err(Error::Reply);
    }
    let call = row.call.as_mut().ok_or(Error::Reply)?;
    let saved = crate::ipc_message::SavedMessageBuffer::capture();
    let observation = call
        .reply_owned(
            |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
            |reply| {
                *reply_attempted = true;
                drop(saved);
                if crate::reply_on(reply, msginfo, status, 0, 0, 0) == 0 {
                    IngressReplyObservation::Acknowledged
                } else {
                    IngressReplyObservation::Indeterminate
                }
            },
        )
        .map_err(|_| Error::Reply)?;
    if observation != IngressReplyObservation::Acknowledged {
        return Err(Error::Reply);
    }
    finish_acknowledged(row)
}

/// Settle only a Reply whose single send was positively acknowledged. Never sends.
pub(crate) unsafe fn finish_acknowledged_deferred_timer_reply(
    id: TimerId,
    job: LiveJobId,
) -> Result<bool, Error> {
    let index = timer_row_index(id)?;
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut().ok_or(Error::Admission)?;
    let Some(DeferredTimerPhase::Due { owner, reply_attempted: true }) = row.deferred_timer.as_ref()
    else { return Err(Error::Retain); };
    if owner.id() != id || owner.job() != job {
        return Err(Error::Admission);
    }
    if row.completion == Some(Completion::Acknowledged) {
        return Ok(row.recycled.as_ref().is_some_and(|ready| ready.reply() == id.reply().cap()));
    }
    if row.completion.is_some()
        || !row.call.as_ref().is_some_and(|call| {
            call.reply() == id.reply().cap() && call.is_acknowledged()
        })
    { return Ok(false); }
    finish_acknowledged(row)?;
    Ok(true)
}

/// Retire the due queue attempt only with the table's settlement for the exact job, after the
/// hosted Reply ACK settled. Clears the timer owner and releases the hosted Reply.
pub(crate) unsafe fn finish_deferred_timer(
    id: TimerId,
    settlement: LiveJobSettlement,
) -> Result<nt_delay_execution::Waiter<TimerId>, (Error, LiveJobSettlement)> {
    let index = match timer_row_index(id) {
        Ok(index) => index,
        Err(error) => return Err((error, settlement)),
    };
    let observed = match observe_timer_call(index, id) {
        Ok(observed) => observed,
        Err(error) => return Err((error, settlement)),
    };
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut() else {
        return Err((Error::Admission, settlement));
    };
    if row.completion != Some(Completion::Acknowledged)
        || row.call.is_some()
        || !row.recycled.as_ref().is_some_and(|ready| ready.reply() == id.reply().cap())
        || !matches!(row.deferred_timer.as_ref(),
            Some(DeferredTimerPhase::Due { owner, reply_attempted: true }) if owner.id() == id)
    { return Err((Error::Retain, settlement)); }
    let Some(DeferredTimerPhase::Due { owner, .. }) = row.deferred_timer.take() else {
        return Err((Error::Retain, settlement));
    };
    match owner.finish_after_ack(
        &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE), crate::wait_reply_pool_ref(),
        observed, settlement,
    ) {
        Ok((_, waiter)) => {
            row.released = true;
            Ok(waiter)
        }
        Err((_, owner, settlement)) => {
            row.deferred_timer = Some(DeferredTimerPhase::Due { owner, reply_attempted: true });
            Err((Error::Retain, settlement))
        }
    }
}

/// Termination cancels only a Waiting timer. A Prepared, Claimed or Due row keeps its owner
/// (`Err(Retain)`) until its park or worker path settles. Cancelling stays in CALLS through a
/// refused or uncertain Stop; an entered Stop is never invoked again.
pub(crate) unsafe fn cancel_parked_timer_for_thread(tcb: u64) -> Result<(), Error> {
    loop {
        let candidate = (&*core::ptr::addr_of!(CALLS)).iter().flatten().find_map(|row| {
            (row.binding.tcb == tcb).then(|| row.deferred_timer.as_ref().map(|phase| phase.id()))
                .flatten()
        });
        let Some(id) = candidate else { return Ok(()); };
        let index = timer_row_index(id)?;
        let parked = matches!((&*core::ptr::addr_of!(CALLS))[index].as_ref()
            .and_then(|row| row.deferred_timer.as_ref()), Some(DeferredTimerPhase::Parked(_)));
        if parked {
            let observed = observe_timer_call(index, id)?;
            let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut().ok_or(Error::Retain)?;
            if !timer_id_matches_call(row, id) { return Err(Error::Retain); }
            let Some(DeferredTimerPhase::Parked(owner)) = row.deferred_timer.take() else {
                return Err(Error::Retain);
            };
            match owner.begin_cancel_waiting_exact(
                &mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE), crate::wait_reply_pool_ref(),
                observed,
            ) {
                Ok(owner) => row.deferred_timer = Some(DeferredTimerPhase::Cancelling(owner)),
                Err((_, owner)) => {
                    row.deferred_timer = Some(DeferredTimerPhase::Parked(owner));
                    return Err(Error::Retain);
                }
            }
        }
        let (completion, stop) = {
            let row = (&*core::ptr::addr_of!(CALLS))[index].as_ref().ok_or(Error::Retain)?;
            if !matches!(row.deferred_timer.as_ref(),
                Some(DeferredTimerPhase::Cancelling(owner)) if owner.id() == id)
            { return Err(Error::Retain); }
            (row.completion, row.call.as_ref().map(|call| (call.stop_started(), call.is_stopped())))
        };
        if completion.is_none() {
            match stop {
                Some((_, true)) => {}
                // An entered Stop without a positive ACK is uncertain and is never replayed.
                Some((true, false)) | None => return Err(Error::Retain),
                Some((false, false)) => stop_retained_hosted_call(
                    id.reply().cap(), tcb, PermittedDeferred::Timer(id),
                    || crate::tcb_suspend_raw_r(tcb),
                )?,
            }
            cancel_hosted_inner(id.reply().cap(), PermittedDeferred::Timer(id))?;
        }
        let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut().ok_or(Error::Retain)?;
        if row.completion != Some(Completion::Cancelled)
            || !row.recycled.as_ref().is_some_and(|ready| ready.reply() == id.reply().cap())
        { return Err(Error::Retain); }
        let Some(DeferredTimerPhase::Cancelling(owner)) = row.deferred_timer.take() else {
            return Err(Error::Retain);
        };
        // Only a Timer-permitted cancel can complete this row, and it requires the Stop ACK.
        let Some(receipt) = TimerCancelReceipt::after_checked_native_stop_and_cancel(id, true, true)
        else {
            row.deferred_timer = Some(DeferredTimerPhase::Cancelling(owner));
            return Err(Error::Retain);
        };
        match owner.finish_after_cancel_ack(&mut *core::ptr::addr_of_mut!(TIMER_CALL_QUEUE), receipt) {
            Ok(_) => row.released = true,
            Err((_, owner, _)) => {
                row.deferred_timer = Some(DeferredTimerPhase::Cancelling(owner));
                return Err(Error::Retain);
            }
        }
    }
}

/// Ticket words for the exact Due row's bound job, before its single Reply attempt. They only
/// select the row for the private worker; the CALLS owner keeps every authority.
pub(crate) unsafe fn deferred_timer_ticket(
    id: TimerId,
    job: LiveJobId,
) -> Option<nt_user_host::timer_worker_protocol::PublishedTimerTicket> {
    let index = timer_row_index(id).ok()?;
    let row = (&*core::ptr::addr_of!(CALLS))[index].as_ref()?;
    match row.deferred_timer.as_ref() {
        Some(DeferredTimerPhase::Due { owner, reply_attempted: false })
            if owner.id() == id && owner.job() == job && timer_id_matches_call(row, id) =>
            Some(owner.published_ticket()),
        _ => None,
    }
}

pub(crate) unsafe fn has_deferred_timer_thread(tid: u64) -> bool {
    (&*core::ptr::addr_of!(CALLS)).iter().flatten().any(|row| {
        row.deferred_timer.is_some() && row.binding.tid == tid
    })
}

pub(crate) unsafe fn has_deferred_timer_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    (&*core::ptr::addr_of!(CALLS)).iter().flatten().any(|row| {
        row.deferred_timer.is_some() && row.binding.pi == pi
            && preserve_tid != Some(row.binding.tid)
    })
}

pub(crate) type DeliveredCallWitness =
    nt_user_host::delivered_call_witness::DeliveredCallWitness<Binding, RootReplyIdentity>;

/// Witness the exact delivered Call and root's Reply object before a root action on it (a
/// processor park or an ingress handback). `None` means there is no single exact Call, so no
/// later refusal can be proven free of effects.
pub(crate) unsafe fn witness_delivered_call(caller: Binding) -> Option<DeliveredCallWitness> {
    let cap = crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let reply = crate::wait_reply_pool_ref().find_cap(cap)?;
    let records = &*core::ptr::addr_of!(CALLS);
    let mut rows = records.iter().flatten().filter(|row| {
        row.binding == caller && row.delivered && !row.released && row.completion.is_none()
            && row.call.as_ref().is_some_and(|call| call.reply() == cap)
    });
    let row = rows.next()?;
    if rows.next().is_some() { return None; }
    Some(DeliveredCallWitness {
        caller, reply, reply_cap: cap, admission_sequence: row.call.as_ref()?.admission_sequence(),
    })
}

/// Witness the delivered Call of the thread `badge` admits, before a handback of it.
pub(crate) unsafe fn witness_delivered_badge(badge: u64) -> Option<DeliveredCallWitness> {
    witness_delivered_call(crate::service_sec_image::hosted_ingress_binding(badge)?)
}

/// After a refused action: true only if root still holds the same Reply object, in use, and
/// the witnessed Call's row is untouched. The refusal's error kind is not evidence.
pub(crate) unsafe fn delivered_call_left_untouched(witness: &DeliveredCallWitness) -> bool {
    let pool = crate::wait_reply_pool_ref();
    let root = pool.find_cap(crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed))
        .map(|reply| (reply, pool.state(reply) == Ok(RootReplySlotState::Used)));
    let records = &*core::ptr::addr_of!(CALLS);
    nt_user_host::delivered_call_witness::call_left_untouched(
        witness, root,
        records.iter().flatten().filter_map(|row| {
            let call = row.call.as_ref()?;
            Some(nt_user_host::delivered_call_witness::ObservedCallRow {
                binding: row.binding, delivered: row.delivered, released: row.released,
                completed: row.completion.is_some(), reply_cap: call.reply(),
                admission_sequence: call.admission_sequence(),
                owner_attached: row.deferred_processor.is_some() || row.deferred_timer.is_some()
                    || row.receive_settlement.is_some()
                    || row.handoff_quarantine.is_some(),
            })
        }),
    )
}

/// Retain the exact delivered Call before changing the root selector. The row itself is the
/// durable owner, so a refused or uncertain park cannot erase the physical Reply.
pub(crate) unsafe fn park_processor_query(
    caller: Binding,
    placement: PlacementIdentity,
    reply: RootReplyIdentity,
) -> Result<ProcessorDeferredTicket, Error> {
    let (index, ticket) = {
        let records = &*core::ptr::addr_of!(CALLS);
        let mut matches = records.iter().enumerate().filter(|(_, row)| row.as_ref().is_some_and(|row| {
            row.binding == caller && row.delivered && !row.released && row.completion.is_none()
                && row.call.as_ref().is_some_and(|call| call.reply() == reply.cap())
        }));
        let index = matches.next().map(|(index, _)| index).ok_or(Error::Admission)?;
        if matches.next().is_some() { return Err(Error::Admission); }
        let row = records[index].as_ref().ok_or(Error::Admission)?;
        let call = row.call.as_ref().ok_or(Error::Admission)?;
        let ticket = ProcessorDeferredTicket {
            caller, placement, reply, admission_sequence: call.admission_sequence(),
        };
        if row.deferred_processor.is_some() || row.deferred_timer.is_some()
            || row.receive_settlement.is_some() || row.handoff_quarantine.is_some()
            || !call.can_park() || !processor_ticket_matches_call(row, ticket)
        { return Err(Error::Admission); }
        (index, ticket)
    };
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(caller.tcb, reply.cap())
        != Ok(ReplyBindingObservation::BoundToTarget)
    {
        return Err(Error::Reply);
    }
    let park = crate::root_reply_park::RootReplyPark::prepare_exact_hosted(reply.cap())
        .ok_or(Error::Retain)?;
    let prepared = PreparedProcessorQuery::prepare_exact_hosted(
        caller, caller, placement, crate::wait_reply_pool_ref(), reply,
        ticket.admission_sequence, crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed),
    ).map_err(|_| Error::Admission)?;
    {
        let records = &mut *core::ptr::addr_of_mut!(CALLS);
        let row = records[index].as_mut().ok_or(Error::Admission)?;
        if !processor_ticket_matches_call(row, ticket) || row.deferred_processor.is_some()
            || row.deferred_timer.is_some() {
            return Err(Error::Admission);
        }
        row.deferred_processor = Some(DeferredProcessorPhase::Prepared {
            ticket, owner: prepared, park_committed: false,
        });
    }
    if park.try_commit().is_err() {
        let records = &mut *core::ptr::addr_of_mut!(CALLS);
        let row = records[index].as_mut().expect("retained processor Call");
        let Some(DeferredProcessorPhase::Prepared { owner, .. }) = row.deferred_processor.take()
        else { return Err(Error::Retain); };
        match owner.cancel_no_effect(crate::wait_reply_pool_ref(),
            crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed)) {
            Ok(()) => return Err(Error::Retain),
            Err((_, owner)) => {
                row.deferred_processor = Some(DeferredProcessorPhase::Prepared {
                    ticket, owner, park_committed: false,
                });
                return Err(Error::Retain);
            }
        }
    }
    let records = &mut *core::ptr::addr_of_mut!(CALLS);
    let row = records[index].as_mut().expect("parked processor Call");
    let Some(DeferredProcessorPhase::Prepared { owner, .. }) = row.deferred_processor.take()
    else { return Err(Error::Retain); };
    match owner.after_checked_native_park(crate::wait_reply_pool_ref(),
        crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed)) {
        Ok(owner) => {
            row.deferred_processor = Some(DeferredProcessorPhase::Parked { ticket, owner });
            Ok(ticket)
        }
        Err((_, owner)) => {
            row.deferred_processor = Some(DeferredProcessorPhase::Prepared {
                ticket, owner, park_committed: true,
            });
            Err(Error::Retain)
        }
    }
}

/// Peek without moving the owner; later take still revalidates the exact physical Reply.
pub(crate) unsafe fn next_deferred_processor_query() -> Option<ProcessorDeferredTicket> {
    next_deferred_processor_query_after(None)
}

/// Continue one forward scan after an exact row. A busy older placement cannot starve later
/// parked callers; a stale cursor refuses instead of wrapping to a different owner.
pub(crate) unsafe fn next_deferred_processor_query_after(
    after: Option<ProcessorDeferredTicket>,
) -> Option<ProcessorDeferredTicket> {
    let records = &*core::ptr::addr_of!(CALLS);
    let start = match after {
        Some(ticket) => records.iter().position(|row| row.as_ref().is_some_and(|row|
            row.deferred_processor.as_ref().is_some_and(|phase| phase.ticket() == ticket)))? + 1,
        None => 0,
    };
    records[start..].iter().flatten().find_map(|row| {
        let Some(DeferredProcessorPhase::Parked { ticket, .. }) = row.deferred_processor.as_ref()
        else { return None; };
        (processor_ticket_matches_call(row, *ticket)
            && crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != ticket.reply.cap()
            && crate::wait_reply_pool_ref().state(ticket.reply) == Ok(RootReplySlotState::Used))
            .then_some(*ticket)
    })
}

/// Reconcile a prepared park only from an exact physical Reply and selector observation.
/// This never retries the park effect. A distinct or uncertain selector keeps the owner.
pub(crate) unsafe fn reconcile_prepared_processor_query() -> Result<bool, Error> {
    let selector = crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let candidate = (&*core::ptr::addr_of!(CALLS)).iter().enumerate().find_map(|(index, row)| {
        let row = row.as_ref()?;
        let Some(DeferredProcessorPhase::Prepared { ticket, park_committed, .. }) = row.deferred_processor.as_ref()
        else { return None; };
        ((selector == 0 && *park_committed)
            || (selector == ticket.reply.cap() && !*park_committed))
            .then_some((index, *ticket))
    });
    let Some((index, ticket)) = candidate else { return Ok(false); };
    {
        let row = (&*core::ptr::addr_of!(CALLS))[index].as_ref().ok_or(Error::Retain)?;
        if !processor_ticket_matches_call(row, ticket)
            || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
        { return Err(Error::Retain); }
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(ticket.caller.tcb, ticket.reply.cap())
        != Ok(ReplyBindingObservation::BoundToTarget)
    { return Err(Error::Retain); }
    if selector != 0 && selector != ticket.reply.cap() { return Err(Error::Retain); }
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index].as_mut().ok_or(Error::Retain)?;
    if !processor_ticket_matches_call(row, ticket)
        || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
        || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != selector
    { return Err(Error::Retain); }
    let Some(DeferredProcessorPhase::Prepared { owner, park_committed, .. }) = row.deferred_processor.take()
    else { return Err(Error::Retain); };
    if selector == 0 {
        if !park_committed {
            row.deferred_processor = Some(DeferredProcessorPhase::Prepared {
                ticket, owner, park_committed,
            });
            return Err(Error::Retain);
        }
        match owner.after_checked_native_park(crate::wait_reply_pool_ref(), selector) {
            Ok(owner) => {
                row.deferred_processor = Some(DeferredProcessorPhase::Parked { ticket, owner });
                Ok(true)
            }
            Err((_, owner)) => {
                row.deferred_processor = Some(DeferredProcessorPhase::Prepared {
                    ticket, owner, park_committed,
                });
                Err(Error::Retain)
            }
        }
    } else {
        if park_committed {
            row.deferred_processor = Some(DeferredProcessorPhase::Prepared {
                ticket, owner, park_committed,
            });
            return Err(Error::Retain);
        }
        match owner.cancel_no_effect(crate::wait_reply_pool_ref(), selector) {
            Ok(()) => Ok(true),
            Err((_, owner)) => {
                row.deferred_processor = Some(DeferredProcessorPhase::Prepared {
                    ticket, owner, park_committed,
                });
                Err(Error::Retain)
            }
        }
    }
}

pub(crate) unsafe fn take_deferred_processor_query(
    ticket: ProcessorDeferredTicket,
) -> Result<DeferredProcessorQuery<crate::HostedThreadRole>, Error> {
    let index = {
        let records = &*core::ptr::addr_of!(CALLS);
        let mut matches = records.iter().enumerate().filter(|(_, row)| row.as_ref()
            .is_some_and(|row| processor_ticket_matches_owner(row, ticket)));
        let index = matches.next().map(|(index, _)| index).ok_or(Error::Admission)?;
        if matches.next().is_some() { return Err(Error::Admission); }
        let row = records[index].as_ref().ok_or(Error::Admission)?;
        if !processor_ticket_matches_call(row, ticket)
            || !matches!(row.deferred_processor.as_ref(),
                Some(DeferredProcessorPhase::Parked { ticket: held, .. }) if *held == ticket)
            || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == ticket.reply.cap()
            || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
        { return Err(Error::Admission); }
        index
    };
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(ticket.caller.tcb, ticket.reply.cap())
        != Ok(ReplyBindingObservation::BoundToTarget)
    { return Err(Error::Reply); }
    let records = &mut *core::ptr::addr_of_mut!(CALLS);
    let row = records[index].as_mut().ok_or(Error::Admission)?;
    if !processor_ticket_matches_call(row, ticket)
        || !processor_ticket_matches_owner(row, ticket)
        || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == ticket.reply.cap()
        || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
    { return Err(Error::Admission); }
    match row.deferred_processor.take() {
        Some(DeferredProcessorPhase::Parked { owner, .. }) => {
            row.deferred_processor = Some(DeferredProcessorPhase::CheckedOut { ticket });
            Ok(owner)
        }
        other => {
            row.deferred_processor = other;
            Err(Error::Retain)
        }
    }
}

pub(crate) unsafe fn restore_deferred_processor_query(
    ticket: ProcessorDeferredTicket,
    owner: DeferredProcessorQuery<crate::HostedThreadRole>,
) -> Result<(), (Error, DeferredProcessorQuery<crate::HostedThreadRole>)> {
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(ticket.caller.tcb, ticket.reply.cap())
        != Ok(ReplyBindingObservation::BoundToTarget)
    { return Err((Error::Reply, owner)); }
    let records = &mut *core::ptr::addr_of_mut!(CALLS);
    let Some(row) = records.iter_mut().flatten().find(|row| {
        processor_ticket_matches_owner(row, ticket)
    }) else { return Err((Error::Admission, owner)); };
    if !matches!(row.deferred_processor.as_ref(), Some(DeferredProcessorPhase::CheckedOut { ticket: held }) if *held == ticket)
        || !processor_ticket_matches_call(row, ticket)
        || owner.caller() != ticket.caller || owner.placement() != ticket.placement
        || owner.reply() != ticket.reply || owner.admission_sequence() != ticket.admission_sequence
        || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == ticket.reply.cap()
        || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
    { return Err((Error::Admission, owner)); }
    row.deferred_processor = Some(DeferredProcessorPhase::Parked { ticket, owner });
    Ok(())
}

/// Reserve the CALLS-side entry before the table changes its job state. No typed Reply is
/// admitted from this phase; a positive table mark must confirm it before the private Call.
pub(crate) unsafe fn mark_deferred_processor_call_entry_intent(
    ticket: ProcessorDeferredTicket,
    job: LiveJobId,
    route: &nt_user_host::processor_route::ProcessorReadRoute,
) -> Result<(), Error> {
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(ticket.caller.tcb, ticket.reply.cap())
        != Ok(ReplyBindingObservation::BoundToTarget)
    { return Err(Error::Reply); }
    let row = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| processor_ticket_matches_owner(row, ticket)).ok_or(Error::Admission)?;
    if !matches!(row.deferred_processor.as_ref(), Some(DeferredProcessorPhase::CheckedOut { ticket: held }) if *held == ticket)
        || !processor_ticket_matches_active_call(row, ticket, job, route)
        || !job.origin().matches(ticket.caller.pi, ticket.caller.process, ticket.caller.tid,
            ticket.caller.badge, ticket.caller.tcb, ticket.placement.sched_context)
        || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
        || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == ticket.reply.cap()
    { return Err(Error::Admission); }
    row.deferred_processor = Some(DeferredProcessorPhase::EntryIntent { ticket, job });
    Ok(())
}

/// Called only after the table positively marks the exact job Call-entered. This is a
/// memory-only transition and cannot send or replay a private Call.
pub(crate) unsafe fn mark_deferred_processor_call_entered(
    ticket: ProcessorDeferredTicket,
    job: LiveJobId,
    route: &nt_user_host::processor_route::ProcessorReadRoute,
) -> Result<(), Error> {
    let row = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| processor_ticket_matches_owner(row, ticket)).ok_or(Error::Admission)?;
    if !matches!(row.deferred_processor.as_ref(),
        Some(DeferredProcessorPhase::EntryIntent { ticket: held, job: entered })
            if *held == ticket && *entered == job)
        || !processor_ticket_matches_active_call(row, ticket, job, route)
    { return Err(Error::Retain); }
    row.deferred_processor = Some(DeferredProcessorPhase::Active { ticket, job });
    Ok(())
}

/// Only a table-issued no-effect receipt for this exact job may roll back CALLS entry intent.
/// The caller must invoke this before consuming the receipt to re-defer the move-only owner.
pub(crate) unsafe fn demote_deferred_processor_before_call(
    ticket: ProcessorDeferredTicket,
    job: LiveJobId,
    no_effect: &LiveJobNoEffect,
    route: &nt_user_host::processor_route::ProcessorReadRoute,
) -> Result<(), Error> {
    if no_effect.job() != job { return Err(Error::Admission); }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    if crate::spawn_hosts::query_component_reply_binding(ticket.caller.tcb, ticket.reply.cap())
        != Ok(ReplyBindingObservation::BoundToTarget)
    { return Err(Error::Reply); }
    let row = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| processor_ticket_matches_owner(row, ticket)).ok_or(Error::Admission)?;
    if !matches!(row.deferred_processor.as_ref(),
        Some(DeferredProcessorPhase::EntryIntent { ticket: held, job: active })
            if *held == ticket && *active == job)
        || !processor_ticket_matches_active_call(row, ticket, job, route)
        || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
        || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == ticket.reply.cap()
    { return Err(Error::Retain); }
    row.deferred_processor = Some(DeferredProcessorPhase::CheckedOut { ticket });
    Ok(())
}

pub(crate) unsafe fn has_deferred_processor_thread(tid: u64) -> bool {
    (&*core::ptr::addr_of!(CALLS)).iter().flatten().any(|row| {
        row.deferred_processor.is_some() && row.binding.tid == tid
    })
}

pub(crate) unsafe fn has_deferred_processor_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    (&*core::ptr::addr_of!(CALLS)).iter().flatten().any(|row| {
        row.deferred_processor.is_some() && row.binding.pi == pi
            && preserve_tid != Some(row.binding.tid)
    })
}

/// The delivered hosted Call bound to `reply` whose executor is exactly `tcb`.
unsafe fn restartable_row(reply: u64, tcb: u64) -> Result<&'static mut HostedCall, Error> {
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))
        .iter_mut()
        .filter_map(Option::as_mut)
        .find(|row| row.call.as_ref().is_some_and(|call| call.reply() == reply))
        .ok_or(Error::Reply)?;
    if row.deferred_processor.is_some() || row.deferred_timer.is_some()
        || !row.delivered
        || row.binding.tcb != tcb
        || crate::service_sec_image::hosted_ingress_binding(row.binding.badge) != Some(row.binding)
    {
        return Err(Error::PhysicalIdentity);
    }
    // A Receive child's settlement must still be able to arrive (#727).
    if row.receive_settlement.as_ref().is_some_and(|receive| !receive.state.can_settle()) {
        return Err(Error::Admission);
    }
    Ok(row)
}

/// Whether `restart_hosted(reply, tcb, ..)` would reach the kernel. A caller that must mutate
/// user state before the restart proves this first, so a refusal here has had no effect.
pub(crate) unsafe fn can_restart_hosted(reply: u64, tcb: u64) -> bool {
    restartable_row(reply, tcb).is_ok()
}

/// Only a known, mutation-free kernel rejection may become an ordinary NT failure Reply.
/// Any ownership/query uncertainty retains the entered restart and stops the caller's adapter.
pub(crate) unsafe fn restart_hosted(
    reply: u64,
    tcb: u64,
    context: &nt_thread_start::amd64_context::LegacyContextRestore,
) -> Result<Result<(), u64>, Error> {
    use nt_component_suspension::ExternalRestartObservation;
    let row = restartable_row(reply, tcb)?;
    let receive = settling_receive(&mut row.receive_settlement)?;
    let call = row.call.as_mut().expect("retained context restart");
    if !call.is_restarted() {
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        match call
            .restart_owned(
                |tcb, reply| {
                    crate::spawn_hosts::query_component_reply_binding(tcb, reply)
                        .map_err(|_| u64::MAX)
                },
                |tcb| match crate::thread_context::continue_thread(tcb, context) {
                    Ok(()) => ExternalRestartObservation::Acknowledged,
                    Err(status) => ExternalRestartObservation::Rejected(status),
                },
            )
            .map_err(|_| Error::Reply)?
        {
            ExternalRestartObservation::Acknowledged => {}
            ExternalRestartObservation::Rejected(status) => return Ok(Err(status)),
            ExternalRestartObservation::Indeterminate => return Err(Error::Reply),
        }
    }
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let (ready, _message, settlement) = owner()
        .receiver
        .as_mut()
        .expect("ready receiver")
        .finish_restarted_external_with_settlement(&mut row.call, |tcb, reply| {
            crate::spawn_hosts::query_component_reply_binding(tcb, reply)
        })
        .map_err(|_| Error::Reply)?;
    row.recycled = Some(ready);
    row.completion = Some(Completion::Restarted);
    // A delivered exception definitely ended a Receive child's Call (#727 F1): settle its held
    // parent's barrier. The restart itself is done; a refused settlement stays in the row as
    // Rejected, and the parent's outer boundary names that stop.
    let _rejected = settle_receive(row.binding, receive, settlement).is_err();
    Ok(Ok(()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostedReplyTimingReceipt {
    NewlyAcknowledged(HandoffKey<crate::HostedThreadRole>),
    AlreadyAcknowledged,
    Unverified,
}

/// Read-only identity of the currently delivered Call. A numeric Reply alone
/// never identifies a timing sample across admission reuse.
pub(crate) unsafe fn current_hosted_call_key(
    binding: Binding,
    reply: u64,
    info: u64,
    raw_ssn: u64,
) -> Option<HandoffKey<crate::HostedThreadRole>> {
    if reply == 0 || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) != reply
        || crate::service_sec_image::hosted_ingress_binding(binding.badge) != Some(binding)
    { return None; }
    let envelope = nt_hosted_runtime::StartCallEnvelope::new(info, raw_ssn);
    let mut matches = (&*core::ptr::addr_of!(CALLS)).iter().flatten().filter(|row| {
        row.binding == binding && row.delivered && !row.released && row.completion.is_none()
            && row.call.as_ref().is_some_and(|call| {
                call.reply() == reply && call.executor() == binding.tcb
                    && call.message().badge() == binding.badge
                    && call.message().word(0).is_some_and(|retained_ssn|
                        envelope.matches_retained(call.message().info(), retained_ssn))
            })
    });
    let row = matches.next()?;
    let key = HandoffKey::new(binding, row.call.as_ref()?.admission_key())?;
    matches.next().is_none().then_some(key)
}

/// Diagnostic-only view of the original physical Call. The full binding and
/// admission identify its row even after checked Free moves the Call to a
/// recycled Reply. A numeric Reply alone cannot identify that row.
#[derive(Clone, Copy)]
pub(crate) enum HostedFileReplyOwnerSnapshot {
    Retained { delivered: bool, acknowledged: bool, can_park: bool },
    Recycled(HostedFileReplyCompletion),
    Released(HostedFileReplyCompletion),
    Absent,
    Duplicate,
    Unknown,
}

#[derive(Clone, Copy)]
pub(crate) enum HostedFileReplyCompletion {
    Acknowledged,
    Cancelled,
    Restarted,
}

fn hosted_file_reply_owner_phase(row: &HostedCall)
    -> nt_user_host::hosted_reply_owner_classification::HostedReplyOwnerPhase {
    use nt_user_host::hosted_reply_owner_classification::HostedReplyOwnerPhase;
    match (row.call.as_ref(), row.recycled.as_ref(), row.completion) {
        (Some(call), None, None) if !row.released
            && call.admission_key() == row.admission => HostedReplyOwnerPhase::Retained,
        (None, Some(_), Some(_)) if row.released => HostedReplyOwnerPhase::Released,
        (None, Some(_), Some(_)) => HostedReplyOwnerPhase::Recycled,
        _ => HostedReplyOwnerPhase::Unknown,
    }
}

fn hosted_file_reply_completion(completion: Completion) -> HostedFileReplyCompletion {
    match completion {
        Completion::Acknowledged => HostedFileReplyCompletion::Acknowledged,
        Completion::Cancelled => HostedFileReplyCompletion::Cancelled,
        Completion::Restarted => HostedFileReplyCompletion::Restarted,
    }
}

/// Read only. This copied classification never grants Reply authority. Once
/// the row leaves CALLS entirely, historical completion is simply absent.
pub(crate) unsafe fn hosted_file_reply_owner_snapshot(
    key: HandoffKey<crate::HostedThreadRole>,
) -> HostedFileReplyOwnerSnapshot {
    use nt_user_host::hosted_reply_owner_classification::{
        classify_exact_hosted_reply_owner, HostedReplyOwnerCandidate,
        HostedReplyOwnerClass,
    };
    let rows = &*core::ptr::addr_of!(CALLS);
    let classification = classify_exact_hosted_reply_owner(key,
        rows.iter().flatten().filter_map(|row| {
            let row_key = HandoffKey::new(row.binding, row.admission)?;
            Some(HostedReplyOwnerCandidate::new(row_key,
                hosted_file_reply_owner_phase(row)))
        }));
    let row = || rows.iter().flatten().find(|row|
        row.binding == key.binding() && row.admission == key.admission());
    match classification {
        HostedReplyOwnerClass::Retained => {
            let Some(row) = row() else { return HostedFileReplyOwnerSnapshot::Unknown };
            let Some(call) = row.call.as_ref() else {
                return HostedFileReplyOwnerSnapshot::Unknown
            };
            HostedFileReplyOwnerSnapshot::Retained {
                delivered: row.delivered,
                acknowledged: call.is_acknowledged(),
                can_park: call.can_park(),
            }
        }
        HostedReplyOwnerClass::Recycled | HostedReplyOwnerClass::Released => {
            let Some(completion) = row().and_then(|row| row.completion)
                else { return HostedFileReplyOwnerSnapshot::Unknown };
            let completion = hosted_file_reply_completion(completion);
            if classification == HostedReplyOwnerClass::Released {
                HostedFileReplyOwnerSnapshot::Released(completion)
            } else {
                HostedFileReplyOwnerSnapshot::Recycled(completion)
            }
        }
        HostedReplyOwnerClass::Absent => HostedFileReplyOwnerSnapshot::Absent,
        HostedReplyOwnerClass::Duplicate => HostedFileReplyOwnerSnapshot::Duplicate,
        HostedReplyOwnerClass::Unknown => HostedFileReplyOwnerSnapshot::Unknown,
    }
}

pub(crate) unsafe fn reply_hosted(reply: u64, info: u64, words: [u64; 4]) -> Result<(), Error> {
    reply_hosted_inner(reply, info, words, None, false).map(|_| ())
}

pub(crate) unsafe fn reply_hosted_observed(
    reply: u64,
    info: u64,
    words: [u64; 4],
) -> Result<HostedReplyTimingReceipt, Error> {
    reply_hosted_inner(reply, info, words, None, true)
}

pub(crate) unsafe fn reply_deferred_processor(
    ticket: ProcessorDeferredTicket,
    job: LiveJobId,
    route: &nt_user_host::processor_route::ProcessorReadRoute,
    info: u64,
    words: [u64; 4],
) -> Result<(), Error> {
    reply_hosted_inner(ticket.reply.cap(), info, words, Some((ticket, job, route)), false).map(|_| ())
}

unsafe fn reply_hosted_inner(
    reply: u64,
    info: u64,
    words: [u64; 4],
    deferred: Option<(ProcessorDeferredTicket, LiveJobId,
        &nt_user_host::processor_route::ProcessorReadRoute)>,
    observe: bool,
) -> Result<HostedReplyTimingReceipt, Error> {
    let records = &mut *core::ptr::addr_of_mut!(CALLS);
    let index = records
        .iter()
        .position(|row| {
            row.as_ref().is_some_and(|row| {
                (deferred.is_none() || deferred.is_some_and(|(ticket, _, _)|
                    processor_ticket_matches_owner(row, ticket)))
                    && (row.call.as_ref().is_some_and(|call| call.reply() == reply)
                    || row
                        .recycled
                        .as_ref()
                        .is_some_and(|call| call.reply() == reply))
            })
        })
        .ok_or(Error::Reply)?;
    let row = records[index].as_mut().expect("retained hosted Call");
    trace_query_value_row(b"reply-enter", row, words[0]);
    match deferred {
        Some((ticket, job, route)) => {
            if !matches!(row.deferred_processor.as_ref(),
                Some(DeferredProcessorPhase::Active { ticket: held, job: active })
                    if *held == ticket && *active == job)
                || !processor_ticket_matches_owner(row, ticket)
                || !processor_ticket_matches_active_call(row, ticket, job, route)
                || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
            { return Err(Error::Admission); }
        }
        None if row.deferred_processor.is_some() || row.deferred_timer.is_some() => return Err(Error::Retain),
        None => {}
    }
    if let Some(completion) = row.completion {
        if completion != Completion::Acknowledged {
            return Err(Error::Reply);
        }
        return Ok(HostedReplyTimingReceipt::AlreadyAcknowledged);
    }
    let binding_matches = match deferred {
        Some((ticket, job, route)) => processor_ticket_matches_active_call(row, ticket, job, route),
        None => crate::service_sec_image::hosted_ingress_binding(row.binding.badge)
            == Some(row.binding),
    };
    if !row.delivered || !binding_matches
    {
        return Err(Error::PhysicalIdentity);
    }
    let key = if observe {
        row.call.as_ref().and_then(|call| HandoffKey::new(row.binding, call.admission_key()))
    } else {
        None
    };
    let mut newly_acknowledged = false;
    if !row
        .call
        .as_ref()
        .expect("retained hosted Call")
        .is_acknowledged()
    {
        let saved = crate::ipc_message::SavedMessageBuffer::capture();
        let observation = row
            .call
            .as_mut()
            .expect("retained hosted Call")
            .reply_owned(
                |tcb, reply| crate::spawn_hosts::query_component_reply_binding(tcb, reply),
                |reply| {
                    // A wide reply's buffer must survive the binding-query IPC before this effect.
                    drop(saved);
                    if crate::reply_on(reply, info, words[0], words[1], words[2], words[3]) == 0 {
                        IngressReplyObservation::Acknowledged
                    } else {
                        IngressReplyObservation::Indeterminate
                    }
                },
            )
            .map_err(|_| Error::Reply)?;
        if observation != IngressReplyObservation::Acknowledged {
            return Err(Error::Reply);
        }
        newly_acknowledged = true;
        trace_query_value_row(b"reply-ack", row, words[0]);
    }
    trace_query_value_row(b"settle-enter", row, words[0]);
    finish_acknowledged(row)?;
    Ok(if newly_acknowledged {
        key.map_or(HostedReplyTimingReceipt::Unverified,
            HostedReplyTimingReceipt::NewlyAcknowledged)
    } else {
        HostedReplyTimingReceipt::AlreadyAcknowledged
    })
}

/// Reconcile only a Reply whose send already has a positive acknowledgement. This never sends
/// again, so an indeterminate send remains distinct from a failed post-send Free observation.
pub(crate) unsafe fn finish_acknowledged_hosted_reply(reply: u64) -> Result<bool, Error> {
    finish_acknowledged_hosted_reply_inner(reply, None)
}

pub(crate) unsafe fn finish_acknowledged_deferred_processor_reply(
    ticket: ProcessorDeferredTicket,
    job: LiveJobId,
) -> Result<bool, Error> {
    finish_acknowledged_hosted_reply_inner(ticket.reply.cap(), Some((ticket, job)))
}

unsafe fn finish_acknowledged_hosted_reply_inner(
    reply: u64,
    deferred: Option<(ProcessorDeferredTicket, LiveJobId)>,
) -> Result<bool, Error> {
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))
        .iter_mut()
        .flatten()
        .find(|row| {
            (deferred.is_none() || deferred.is_some_and(|(ticket, _)|
                processor_ticket_matches_owner(row, ticket)))
                && (row.call.as_ref().is_some_and(|call| call.reply() == reply)
                || row
                    .recycled
                    .as_ref()
                    .is_some_and(|call| call.reply() == reply))
        })
        .ok_or(Error::Reply)?;
    match deferred {
        Some((ticket, job)) if matches!(row.deferred_processor.as_ref(),
            Some(DeferredProcessorPhase::Active { ticket: held, job: active })
                if *held == ticket && *active == job)
            && processor_ticket_matches_owner(row, ticket) => {}
        Some(_) => return Err(Error::Admission),
        None if row.deferred_processor.is_some() || row.deferred_timer.is_some() => return Err(Error::Retain),
        None => {}
    }
    if row.completion == Some(Completion::Acknowledged) {
        return Ok(true);
    }
    if row.completion.is_some() {
        return Ok(false);
    }
    if !row
        .call
        .as_ref()
        .is_some_and(ExternalIngress::is_acknowledged)
    {
        return Ok(false);
    }
    finish_acknowledged(row)?;
    Ok(true)
}

/// The active marker is the semantic loan on the CALLS row. Only positive Reply settlement
/// releases it; the normal generic release path can then recycle the physical capability.
pub(crate) unsafe fn finish_deferred_processor_query(
    ticket: ProcessorDeferredTicket,
    job: LiveJobId,
) -> Result<(), Error> {
    let row = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| processor_ticket_matches_owner(row, ticket)).ok_or(Error::Admission)?;
    if !matches!(row.deferred_processor.as_ref(),
        Some(DeferredProcessorPhase::Active { ticket: held, job: active })
            if *held == ticket && *active == job)
        || row.completion != Some(Completion::Acknowledged)
        || row.call.is_some()
        || !row.recycled.as_ref().is_some_and(|ready| ready.reply() == ticket.reply.cap())
    { return Err(Error::Retain); }
    row.deferred_processor = None;
    Ok(())
}

unsafe fn finish_acknowledged(row: &mut HostedCall) -> Result<(), Error> {
    let query_trace = query_value_settle_trace(row);
    let original = row.call.as_ref().map(|call| (call.admission_sequence(), call.reply()));
    let receive = settling_receive(&mut row.receive_settlement)?;
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let owner = owner();
    let finished = owner
        .receiver
        .as_mut()
        .expect("ready receiver")
        .finish_external_with_settlement(&mut row.call, |tcb, reply| {
            if let Some(key) = query_trace {
                trace_query_value_settlement(b"free-query-enter", key, tcb, reply, 0, false);
            }
            let observed = crate::spawn_hosts::query_component_reply_binding(tcb, reply);
            if let Some(key) = query_trace {
                let detail = match &observed {
                    Ok(ReplyBindingObservation::Free) => 0,
                    Ok(ReplyBindingObservation::Offered) => 1,
                    Ok(ReplyBindingObservation::BoundToTarget) => 2,
                    Ok(ReplyBindingObservation::BoundElsewhere) => 3,
                    Err(_) => 4,
                };
                trace_query_value_settlement(
                    b"free-query-return", key, tcb, reply, detail, detail != 0,
                );
            }
            observed
        });
    if let Some(key) = query_trace {
        trace_query_value_settlement(
            b"free-finish", key, 0, 0, u64::from(finished.is_ok()), finished.is_err(),
        );
    }
    let (ready, _message, settlement) = finished.map_err(|_| Error::Reply)?;
    row.recycled = Some(ready);
    row.completion = Some(Completion::Acknowledged);
    let receive_result = settle_receive(row.binding, receive, settlement);
    if let Some(key) = query_trace {
        trace_query_value_settlement(
            b"receive-settle", key, 0, 0, u64::from(receive_result.is_ok()),
            receive_result.is_err(),
        );
    }
    receive_result?;
    if let Some((sequence, reply)) = original {
        trace_ifeo_settled(row.binding, sequence, reply);
    }
    let trace = row.receive_settlement.as_ref().and_then(|receive| {
        receive
            .parent
            .as_ref()
            .map(|parent| {
                (
                    parent.identity(),
                    receive.barrier.admission_key(),
                    receive.trace_owner,
                )
            })
    });
    if let Some((parent, child, trace_owner)) = trace {
        crate::win32k_glue::trace_receive_phase(b"child-ack-free", parent, child, trace_owner);
    }
    if let Some(key) = query_trace {
        trace_query_value_settlement(b"settle-return", key, 0, 0, 1, false);
    }
    Ok(())
}

/// The parts of a Selected Receive child's row that its one settlement updates (#727). Taken
/// before the Call is finished, so the settlement minted next always finds the child Selected
/// and a refused receipt is always kept.
struct SettlingReceive<'a> {
    barrier: &'a mut nt_user_host::receive_child_barrier::ReceiveChildBarrier<crate::HostedThreadRole>,
    state: nt_user_host::receive_settlement_state::SelectedReceive<
        'a,
        nt_component_suspension::ExternalSettlement,
    >,
}

/// Before finishing a Call: `None` for a row with no Receive child, or its Selected settlement.
/// A child that is no longer Selected refuses here, before any effect.
fn settling_receive(
    receive: &mut Option<ReceiveSettlement>,
) -> Result<Option<SettlingReceive<'_>>, Error> {
    let Some(ReceiveSettlement { barrier, state, .. }) = receive.as_mut() else {
        return Ok(None);
    };
    let state = state.selected_mut().ok_or(Error::Admission)?;
    Ok(Some(SettlingReceive { barrier, state }))
}

/// Before cancelling a Call: as `settling_receive`, except that a quarantined child's Call ends
/// with nothing to settle (#727 7d). Its parent stays quarantined and its row is never recycled.
fn cancelling_receive(
    receive: &mut Option<ReceiveSettlement>,
) -> Result<Option<SettlingReceive<'_>>, Error> {
    if receive.as_ref().is_some_and(|receive| receive.state.is_quarantined()) {
        return Ok(None);
    }
    settling_receive(receive)
}

fn settle_receive(
    binding: Binding,
    receive: Option<SettlingReceive<'_>>,
    settlement: nt_component_suspension::ExternalSettlement,
) -> Result<(), Error> {
    let Some(SettlingReceive { barrier, state }) = receive else {
        return Ok(());
    };
    match barrier.accept_settlement(binding, settlement) {
        Ok(()) => Ok(()),
        Err((_, settlement)) => {
            state.reject(settlement);
            Err(Error::Admission)
        }
    }
}

fn receive_settlement_consumed(row: &HostedCall) -> bool {
    row.receive_settlement.as_ref().is_none_or(|receive| {
        receive.state.is_transferred() && receive.parent.is_none()
    })
}

pub(crate) unsafe fn prepare_receive_settlement(
    snapshot: PendingSnapshot,
    observation: crate::win32k_glue::ReceiveFaultCapture,
    provider_tcb: u64,
    provider_pml4: u64,
    trace_owner: nt_component_suspension::SuspensionOwner,
) -> Result<nt_component_suspension::ExternalAdmissionKey, Error> {
    let oldest = oldest_pending_snapshot().ok_or(Error::Admission)?;
    if oldest.binding != snapshot.binding
        || oldest.reply != snapshot.reply
        || oldest.admission_sequence != snapshot.admission_sequence
    {
        return Err(Error::Admission);
    }
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))
        .iter_mut()
        .flatten()
        .find(|row| {
            row.binding == snapshot.binding
                && row.call.as_ref().is_some_and(|call| {
                    call.reply() == snapshot.reply
                        && call.admission_sequence() == snapshot.admission_sequence
                })
        })
        .ok_or(Error::Admission)?;
    if row.receive_settlement.is_some() || row.delivered || row.released {
        return Err(Error::Admission);
    }
    let barrier = nt_user_host::receive_child_barrier::ReceiveChildBarrier::prepare(
        row.call.as_ref().ok_or(Error::Admission)?,
        row.binding,
    )
    .map_err(|_| Error::Admission)?;
    let admission = barrier.admission_key();
    row.receive_settlement = Some(ReceiveSettlement {
        barrier,
        observation,
        provider_tcb,
        provider_pml4,
        trace_owner,
        parent: None,
        state: nt_user_host::receive_settlement_state::ReceiveSettlementState::new(),
    });
    Ok(admission)
}

pub(crate) unsafe fn receive_child_pending() -> bool {
    (&*core::ptr::addr_of!(CALLS)).iter().flatten().any(|row| selected(row).is_some())
}

/// The pending Receive child's thread and how far its Call got, named in a stop receipt
/// (#727). Diagnostic only: it authorizes nothing.
#[derive(Clone, Copy)]
pub(crate) struct PendingReceiveChild {
    pub pi: usize,
    pub tid: u64,
    pub completion: &'static [u8],
}

pub(crate) unsafe fn pending_receive_child() -> Option<PendingReceiveChild> {
    (&*core::ptr::addr_of!(CALLS)).iter().flatten().find_map(|row| {
        selected(row)?;
        Some(PendingReceiveChild {
            pi: row.binding.pi,
            tid: row.binding.tid,
            completion: match row.completion {
                None => b"unacknowledged",
                Some(Completion::Acknowledged) => b"acknowledged",
                Some(Completion::Restarted) => b"restarted",
                Some(Completion::Cancelled) => b"cancelled",
            },
        })
    })
}

/// How far a child's ACK got, read from its CALLS row by the Reply it owned (#727). Read-only:
/// it names a refused ACK's sub-cause and authorizes nothing.
pub(crate) unsafe fn child_ack_row(
    reply: u64,
) -> Option<nt_user_host::receive_stop_receipt::ChildAckRow> {
    use nt_user_host::receive_stop_receipt::{ChildAckCompletion, ChildAckRow};
    let row = (&*core::ptr::addr_of!(CALLS)).iter().flatten().find(|row| {
        row.call.as_ref().is_some_and(|call| call.reply() == reply)
            || row.recycled.as_ref().is_some_and(|call| call.reply() == reply)
    })?;
    Some(ChildAckRow {
        attempt_pending: row.call.as_ref().is_some_and(ExternalIngress::reply_indeterminate),
        acknowledged: row.recycled.is_some()
            || row.call.as_ref().is_some_and(ExternalIngress::is_acknowledged),
        completion: match row.completion {
            None => ChildAckCompletion::None,
            Some(Completion::Acknowledged) => ChildAckCompletion::Acknowledged,
            Some(Completion::Restarted | Completion::Cancelled) => ChildAckCompletion::Ended,
        },
        settlement_rejected: row.receive_settlement.as_ref()
            .is_some_and(|receive| receive.state.is_rejected()),
    })
}

/// Quarantine the selected Receive child that owns `reply` when its ACK was refused before any
/// effect (A) or its result is unknown (B), together with its parked parent (#727 7d). The
/// caller has already taken the Reply out of the root's slot. The Call, its Reply's pool
/// record, the settlement and the parent stay retained; the child stops owning the loop.
/// `Ok(None)`: `reply` is not a Receive child's. A refusal changes nothing.
pub(crate) unsafe fn quarantine_unacknowledged_receive_child(
    reply: u64,
) -> Result<Option<nt_user_host::receive_settlement_state::ReceiveQuarantineCause>, Error> {
    use nt_user_host::receive_settlement_state::ReceiveQuarantineCause as Cause;
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| row.call.as_ref().is_some_and(|call| call.reply() == reply))
    else {
        return Ok(None);
    };
    let Some(ReceiveSettlement { parent, state, .. }) = row.receive_settlement.as_mut() else {
        return Ok(None);
    };
    let call = row.call.as_ref().ok_or(Error::Admission)?;
    // An acknowledged ACK (C1) or an ended Call has a definite result: not this containment.
    if !row.delivered || row.completion.is_some() || call.is_acknowledged() {
        return Err(Error::Admission);
    }
    let cause = if call.reply_indeterminate() { Cause::AckIndeterminate } else { Cause::AckNotSent };
    let parent = parent.as_ref().ok_or(Error::Admission)?;
    let selected = state.selected_mut().ok_or(Error::Admission)?;
    super::nested::quarantine_unclaimed_receive_parent(parent)?;
    selected.quarantine(cause);
    Ok(Some(cause))
}

/// The selected child whose Call is over while the shared page blocks its parent's boundary. A
/// different pending Receive cannot authorize holder-only ingress while this parent remains
/// parked. A restarted or cancelled Call is as definitely over as an acknowledged one, so its
/// parent waits for the page the same way (#727 7c).
pub(crate) unsafe fn receive_child_pending_exact(
    key: nt_user_host::receive_page_progress::ReceivePageProgressKey,
) -> bool {
    (&*core::ptr::addr_of!(CALLS)).iter().flatten().any(|row| {
        row.delivered
            && row.admission == key.child
            && row.recycled.as_ref().is_some_and(|call| call.reply() == key.child.reply())
            && row.completion.is_some()
            && selected(row).is_some_and(|receive| {
                !receive.state.is_rejected()
                    && receive.barrier.admission_key() == key.child
                    && receive.parent.as_ref().is_some_and(|parent| parent.identity() == key.parent)
            })
    })
}

pub(crate) unsafe fn receive_child_is_current(binding: Binding, reply: u64) -> bool {
    (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .any(|row| {
            row.binding == binding
                && row.delivered
                && row.call.as_ref().is_some_and(|call| call.reply() == reply)
                && selected(row).is_some()
        })
}

pub(crate) unsafe fn receive_child_observation(
    binding: Binding,
    reply: u64,
) -> Option<ReceiveChildObservation> {
    (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .find_map(|row| {
            if row.binding != binding
                || !row.delivered
                || !row.call.as_ref().is_some_and(|call| call.reply() == reply)
            {
                return None;
            }
            selected(row)
                .and_then(|receive| {
                    Some(ReceiveChildObservation {
                        observation: receive.observation,
                        parent: receive.parent.as_ref()?.identity(),
                        child: receive.barrier.admission_key(),
                        provider_tcb: receive.provider_tcb,
                        provider_pml4: receive.provider_pml4,
                        trace_owner: receive.trace_owner,
                    })
                })
        })
}

pub(crate) unsafe fn receive_child_delivery_allowed(reply: u64) -> bool {
    !receive_child_pending()
        || (&*core::ptr::addr_of!(CALLS))
            .iter()
            .filter_map(Option::as_ref)
            .any(|row| {
                !row.delivered
                    && row.call.as_ref().is_some_and(|call| call.reply() == reply)
                    && selected(row).is_some()
            })
}

/// The actual child owns the parent ticket until the sealed outer-boundary transfer.
pub(crate) unsafe fn with_bound_receive_scope<T>(
    identity: nt_component_suspension::NestedExecutionIdentity,
    use_scope: impl FnOnce(&nt_component_suspension::NestedExecutionScope) -> Result<T, Error>,
) -> Result<T, Error> {
    let parent = (&*core::ptr::addr_of!(CALLS))
        .iter()
        .flatten()
        .filter_map(|row| selected(row)?.parent.as_ref())
        .find(|parent| parent.identity() == identity)
        .ok_or(Error::Admission)?;
    super::nested::with_receive_scope(parent, use_scope)
}

pub(crate) unsafe fn bind_receive_settlement(
    snapshot: PendingSnapshot,
    parent: super::nested::ParkedParentHandle,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) -> Result<(), (Error, super::nested::ParkedParentHandle)> {
    let result = (|| {
        let row = (&mut *core::ptr::addr_of_mut!(CALLS))
            .iter_mut()
            .flatten()
            .find(|row| {
                row.binding == snapshot.binding
                    && row.call.as_ref().is_some_and(|call| {
                        call.reply() == snapshot.reply
                            && call.admission_sequence() == snapshot.admission_sequence
                    })
            })
            .ok_or(Error::Admission)?;
        let receive = row.receive_settlement.as_mut().ok_or(Error::Admission)?;
        if receive.parent.is_some() || receive.state.is_transferred() || row.delivered {
            return Err(Error::Admission);
        }
        super::nested::bind_receive_child(&parent, &mut receive.barrier, dispatch)?;
        Ok(())
    })();
    if let Err(error) = result {
        return Err((error, parent));
    }
    let receive = (&mut *core::ptr::addr_of_mut!(CALLS))
        .iter_mut()
        .flatten()
        .find(|row| {
            row.binding == snapshot.binding
                && row.call.as_ref().is_some_and(|call| {
                    call.reply() == snapshot.reply
                        && call.admission_sequence() == snapshot.admission_sequence
                })
        })
        .and_then(|row| row.receive_settlement.as_mut())
        .expect("validated child retained");
    receive.parent = Some(parent);
    Ok(())
}

/// Read-only: whether `take_outer_boundary` would hand the root a receive settlement boundary.
/// That boundary is the continuation the root drives next, before any native receive.
pub(crate) unsafe fn outer_boundary_ready() -> bool {
    // This is only a scheduling hint for the running-lane gate. A held page lets that gate
    // drive its current owner; take_outer_boundary still makes the exclusive claim itself.
    !crate::win32k_shared_page_authority::is_held()
        && (&*core::ptr::addr_of!(CALLS)).iter().flatten()
            .any(|row| selected(row).is_some() && row.completion.is_some())
}

pub(crate) unsafe fn take_outer_boundary()
    -> Result<Option<ReceiveSettlementBoundary>, OuterBoundaryError>
{
    // Any definite end of the child's Call settles its barrier (#727 F1): a Reply ACK, a
    // delivered exception (Restarted) or rundown (Cancelled).
    let Some(receive) = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .filter(|row| row.completion.is_some())
        .filter_map(|row| row.receive_settlement.as_mut())
        .find(|receive| receive.state.is_selected())
    else {
        return Ok(None);
    };
    let key = receive.parent.as_ref().map(|parent|
        nt_user_host::receive_page_progress::ReceivePageProgressKey {
            parent: parent.identity(), child: receive.barrier.admission_key(),
        });
    let error = match take_settlement_boundary(receive) {
        Ok(boundary) => return Ok(Some(boundary)),
        Err(error) => error,
    };
    if let OuterBoundaryError::Refused(refusal) = error {
        // Neither refusal may end the root (#727 7f). A lost page quarantines this parent; a
        // busy lane or missing storage lets it wait outside the loop.
        if contain_lost_page(receive, refusal)
            || (refusal.leaves_parent_waiting()
                && key.is_some_and(|key| let_receive_parent_wait(key).is_ok()))
        {
            return Ok(None);
        }
    }
    Err(error)
}

/// Quarantine a finished child's parent and settlement when the page they need is rejected or
/// fenced for good (#727 7f). Both stay in their rows and are never resumed; the child no longer
/// owns the loop. False, with nothing changed: the page is not lost, or the parent row refused.
unsafe fn contain_lost_page(
    receive: &mut ReceiveSettlement,
    refusal: nt_user_host::receive_boundary_refusal::ReceiveBoundaryRefusal,
) -> bool {
    use nt_user_host::receive_settlement_state::ReceiveQuarantineCause as Cause;
    let Some(parent) = receive.parent.as_ref().filter(|_| refusal.page_is_lost()) else {
        return false;
    };
    if super::nested::quarantine_refused_receive_parent(parent).is_err()
        || receive.state.quarantine_finished(Cause::PageLost).is_err()
    {
        return false;
    }
    print_str(b"[receive-child-quarantine] child=");
    print_u64(receive.barrier.admission_key().admission_sequence());
    print_str(b" cause=");
    print_str(Cause::PageLost.name());
    print_str(b"\n");
    true
}

/// Hand over the boundary of a finished child whose parent waits outside the loop (#727 7e).
/// A page or lane that is still busy leaves the parent waiting. A selected child goes first.
pub(crate) unsafe fn take_waiting_boundary()
    -> Result<Option<ReceiveSettlementBoundary>, OuterBoundaryError>
{
    if receive_child_pending() {
        return Ok(None);
    }
    for receive in (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .filter_map(|row| row.receive_settlement.as_mut())
        .filter(|receive| receive.state.is_waiting())
    {
        match take_settlement_boundary(receive) {
            Ok(boundary) => return Ok(Some(boundary)),
            Err(OuterBoundaryError::PageBusy(_) | OuterBoundaryError::Deferred(_)) => {}
            Err(OuterBoundaryError::Refused(refusal)) if refusal.leaves_parent_waiting()
                || contain_lost_page(receive, refusal) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

/// Let the exact finished child's parent wait for the page outside the loop (#727 7e). The
/// parent and the settlement stay in this row, and `take_waiting_boundary` transfers them once
/// the page clears. The child's Call is over, so its Reply leaves the root's slot and its row
/// can recycle after that transfer. A refusal changes nothing.
pub(crate) unsafe fn let_receive_parent_wait(
    key: nt_user_host::receive_page_progress::ReceivePageProgressKey,
) -> Result<(), Error> {
    if !receive_child_pending_exact(key) {
        return Err(Error::Admission);
    }
    if crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == key.child.reply()
        && !retire_finished_root_reply()
    {
        return Err(Error::Reply);
    }
    let row = (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut().flatten()
        .find(|row| row.admission == key.child)
        .ok_or(Error::Admission)?;
    if row.call.is_some() || row.deferred_processor.is_some() || row.deferred_timer.is_some() {
        return Err(Error::Admission);
    }
    let receive = row.receive_settlement.as_mut().ok_or(Error::Admission)?;
    let selected = receive.state.selected_mut().ok_or(Error::Admission)?;
    row.released = true;
    selected.wait_for_page();
    Ok(())
}

/// Hand over one finished child's boundary. A page-busy or readiness refusal is taken before
/// any page, permit or parent moves, so the same settlement may be tried again.
unsafe fn take_settlement_boundary(
    receive: &mut ReceiveSettlement,
) -> Result<ReceiveSettlementBoundary, OuterBoundaryError> {
    use nt_user_host::receive_boundary_refusal::{
        ReceiveBoundaryCause as Cause, ReceiveBoundaryCheck as Check,
    };
    if receive.state.is_rejected() {
        return Err(OuterBoundaryError::refused(Check::SettlementRejected, Cause::None));
    }
    let parent = receive.parent.as_ref()
        .ok_or(OuterBoundaryError::refused(Check::ParentMissing, Cause::None))?;
    // Reserve the storage needed after physical restoration while no one-shot child or
    // page authority has moved. An allocation refusal cannot strand the page claim.
    let callback_transfer = crate::service_sec_image::GuiCallbackTransfer::reserve()
        .map_err(|_| OuterBoundaryError::refused(Check::CallbackStorage, Cause::None))?;
    let key = nt_user_host::receive_page_progress::ReceivePageProgressKey {
        parent: parent.identity(), child: receive.barrier.admission_key(),
    };
    // The Ready observation is a scheduling hint. Claim the exact parked publication
    // before consuming the one-shot child permit or transferring its physical parent.
    let page_claim = crate::component_resume::claim_receive_page(
        parent, receive.barrier.admission_key(),
    )?;
    let resources = super::nested::ReceiveResources { page_claim, callback_transfer };
    if let Err((error, resources)) = super::nested::install_receive_resources(parent, key, resources) {
        let super::nested::ReceiveResources { page_claim, callback_transfer } = resources;
        return match page_claim.return_no_effect() {
            Ok(()) => Err(OuterBoundaryError::from_ingress(Check::Install, error)),
            Err((rollback, page_claim)) => {
                // Keep the exact move-only claim even when its parent rejected
                // installation and no-effect rollback could not be certified.
                let resources = super::nested::ReceiveResources {
                    page_claim, callback_transfer,
                };
                let _ = super::nested::quarantine_uninstalled_receive_resources(
                    parent, key, resources,
                );
                Err(OuterBoundaryError::refused(Check::PageFenced, Cause::Page(rollback)))
            }
        };
    }
    if let Err(error) = super::nested::consume_receive_settlement(parent, &mut receive.barrier) {
        // begin_restore validates before consuming its permit. No parent or page effect
        // occurred, so only the installed exact owner can return its parked authority.
        return match super::nested::rollback_unsettled_receive_resources(parent, key) {
            Ok(()) => Err(OuterBoundaryError::from_ingress(Check::Consume, error)),
            Err(rollback) => Err(OuterBoundaryError::refused(
                Check::PageFenced, Cause::Ingress(rollback.diagnostic_code()))),
        };
    }
    receive.state.transfer().expect("an unrefused selected child transfers");
    Ok(ReceiveSettlementBoundary {
        parent: receive.parent.take(),
        key,
        restore_pending: false,
    })
}

/// The deferred owner, if any, that authorizes Stop/cancel of a retained Call. A row held by a
/// deferred processor or timer phase refuses every other caller, so only the exact owner of
/// its cancellation phase may stop or cancel it.
#[derive(Clone, Copy)]
enum PermittedDeferred {
    None,
    Processor(ProcessorDeferredTicket),
    Timer(TimerId),
}

impl PermittedDeferred {
    fn admit(self, row: &HostedCall) -> Result<(), Error> {
        match self {
            Self::Processor(ticket) if matches!(row.deferred_processor.as_ref(),
                Some(DeferredProcessorPhase::Cancelling { ticket: held, .. }) if *held == ticket)
                && processor_ticket_matches_call(row, ticket) => Ok(()),
            Self::Processor(_) => Err(Error::Admission),
            Self::Timer(id) if matches!(row.deferred_timer.as_ref(),
                Some(DeferredTimerPhase::Cancelling(owner)) if owner.id() == id)
                && timer_id_matches_call(row, id) => Ok(()),
            Self::Timer(_) => Err(Error::Admission),
            Self::None if row.deferred_processor.is_some() || row.deferred_timer.is_some() =>
                Err(Error::Retain),
            Self::None => Ok(()),
        }
    }
}

/// Stop one retained physical Call. The semantic process layout may already be retired, so
/// Authenticate its immutable admission key. A new Stop also requires the Reply still bound
/// to the exact TCB; a prior acknowledged Stop carries its own proof after Suspend unlinks it.
/// A refused query leaves the Call intact; an uncertain native Stop remains entered in the Call.
unsafe fn stop_retained_hosted_call(
    reply: u64,
    tcb: u64,
    permitted: PermittedDeferred,
    invoke: impl FnOnce() -> u64,
) -> Result<(), Error> {
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))
        .iter_mut()
        .filter_map(Option::as_mut)
        .find(|row| row.call.as_ref().is_some_and(|call| call.reply() == reply))
        .ok_or(Error::Reply)?;
    permitted.admit(row)?;
    let call = row.call.as_ref().ok_or(Error::Reply)?;
    let admission = call.admission_key();
    if row.binding.tcb != tcb
        || admission.executor() != tcb
        || admission.reply() != reply
        || admission.admission_sequence() == 0
    {
        return Err(Error::PhysicalIdentity);
    }
    // A prior acknowledged Stop unlinks the Reply from its caller. Its retained admission
    // key still identifies this physical Call, while a second native Stop would be replay.
    if call.is_stopped() {
        return Ok(());
    }
    {
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        if crate::spawn_hosts::query_component_reply_binding(tcb, reply)
            != Ok(ReplyBindingObservation::BoundToTarget)
        {
            return Err(Error::Reply);
        }
    }
    row.call
        .as_mut()
        .ok_or(Error::Reply)?
        .stop_owned(|executor| {
            if executor != tcb {
                return Err(u64::MAX);
            }
            let status = invoke();
            if status == 0 { Ok(()) } else { Err(status) }
        })
        .map_err(|_| Error::Retirement)
}

pub(crate) unsafe fn stop_hosted_caller(
    tcb: u64,
    invoke: impl FnOnce() -> u64,
) -> Option<Result<(), Error>> {
    let reply = (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .find(|row| row.binding.tcb == tcb && row.call.is_some())
        .and_then(|row| row.call.as_ref().map(ExternalIngress::reply));
    let Some(reply) = reply else {
        return (&*core::ptr::addr_of!(CANCELLATIONS))
            .iter()
            .any(|cancelled| {
                cancelled.binding.tcb == tcb
                    && crate::service_sec_image::hosted_ingress_binding(cancelled.binding.badge)
                        == Some(cancelled.binding)
            })
            .then_some(Ok(()));
    };
    Some(stop_retained_hosted_call(reply, tcb, PermittedDeferred::None, invoke))
}

/// Containment stops the exact retained sender before cancelling its Call, without destroying
/// or retyping a shared Reply. An uncertain Stop remains recorded and cannot be retried.
pub(crate) unsafe fn stop_and_cancel_hosted(reply: u64) -> Result<(), Error> {
    if hosted_reply_cancelled(reply) {
        return Ok(());
    }
    let binding = (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .find(|row| row.call.as_ref().is_some_and(|call| call.reply() == reply))
        .map(|row| row.binding)
        .ok_or(Error::Reply)?;
    stop_retained_hosted_call(reply, binding.tcb, PermittedDeferred::None,
        || crate::tcb_suspend_raw_r(binding.tcb))?;
    cancel_hosted(reply)
}

/// Termination can cancel only a parked, unentered processor query. Checked-out jobs must
/// first return their exact no-effect receipt; entered jobs must settle through their worker.
/// The Cancelling marker stays in CALLS through uncertain Stop or Reply cancellation.
pub(crate) unsafe fn cancel_parked_processor_for_thread(tcb: u64) -> Result<(), Error> {
    loop {
        let candidate = (&*core::ptr::addr_of!(CALLS)).iter().enumerate().find_map(|(index, row)| {
            let row = row.as_ref()?;
            (row.binding.tcb == tcb).then(|| row.deferred_processor.as_ref().map(|phase|
                (index, phase.ticket()))).flatten()
        });
        let Some((index, ticket)) = candidate else { return Ok(()); };
        {
            let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index]
                .as_mut().ok_or(Error::Admission)?;
            if !processor_ticket_matches_call(row, ticket)
                || crate::wait_reply_pool_ref().state(ticket.reply) != Ok(RootReplySlotState::Used)
                || crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == ticket.reply.cap()
            { return Err(Error::Retain); }
            if matches!(row.deferred_processor.as_ref(),
                Some(DeferredProcessorPhase::Parked { ticket: held, .. }) if *held == ticket)
            {
                let Some(DeferredProcessorPhase::Parked { owner, .. }) =
                    row.deferred_processor.take() else { return Err(Error::Retain); };
                let owner = match owner.begin_cancel(ticket.caller, ticket.placement,
                    crate::wait_reply_pool_ref(), ticket.reply, ticket.admission_sequence,
                    crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed)) {
                    Ok(owner) => owner,
                    Err((_, owner)) => {
                        row.deferred_processor = Some(DeferredProcessorPhase::Parked { ticket, owner });
                        return Err(Error::Retain);
                    }
                };
                row.deferred_processor = Some(DeferredProcessorPhase::Cancelling { ticket, owner });
            } else if !matches!(row.deferred_processor.as_ref(),
                Some(DeferredProcessorPhase::Cancelling { ticket: held, .. }) if *held == ticket)
            {
                return Err(Error::Retain);
            }
        }
        stop_retained_hosted_call(ticket.reply.cap(), tcb, PermittedDeferred::Processor(ticket),
            || crate::tcb_suspend_raw_r(tcb))?;
        cancel_hosted_inner(ticket.reply.cap(), PermittedDeferred::Processor(ticket))?;
    }
}

pub(crate) unsafe fn cancel_hosted(reply: u64) -> Result<(), Error> {
    cancel_hosted_inner(reply, PermittedDeferred::None)
}

unsafe fn cancel_hosted_inner(
    reply: u64,
    permitted: PermittedDeferred,
) -> Result<(), Error> {
    let records = &mut *core::ptr::addr_of_mut!(CALLS);
    let index = records
        .iter()
        .position(|row| {
            row.as_ref().is_some_and(|row| {
                row.call.as_ref().is_some_and(|call| call.reply() == reply)
                    || row
                        .recycled
                        .as_ref()
                        .is_some_and(|call| call.reply() == reply)
            })
        })
        .ok_or(Error::Reply)?;
    let row = records[index].as_mut().expect("retained external Call");
    permitted.admit(row)?;
    if let Some(completion) = row.completion {
        if completion != Completion::Cancelled {
            return Err(Error::Retirement);
        }
        return Ok(());
    }
    let receive = cancelling_receive(&mut row.receive_settlement)?;
    let owner = owner();
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let stopped = row.call.as_ref().is_some_and(ExternalIngress::is_stopped);
    if !matches!(permitted, PermittedDeferred::None) && !stopped { return Err(Error::Retain); }
    let cancellations = &mut *core::ptr::addr_of_mut!(CANCELLATIONS);
    {
        let _durable = crate::allocator::enter_durable();
        cancellations.try_reserve(1).map_err(|_| Error::Capacity)?;
    }
    let (ready, _cancelled, settlement) = owner
        .receiver
        .as_mut()
        .expect("ready receiver")
        .finish_cancelled_external_with_settlement(&mut row.call, |tcb, reply| {
            crate::spawn_hosts::query_component_reply_binding(tcb, reply)
        })
        .map_err(|_| Error::Retirement)?;
    cancellations.push(Cancellation {
        binding: row.binding,
        reply,
    });
    row.recycled = Some(ready);
    row.completion = Some(Completion::Cancelled);
    // Rundown definitely ended a Receive child's Call (#727 F1): settle its held parent's
    // barrier. A refused settlement stays in the row as Rejected, and the parent's outer
    // boundary names that stop.
    let _rejected = settle_receive(row.binding, receive, settlement).is_err();
    // Queued Calls were never handed to a legacy semantic owner.
    match permitted {
        PermittedDeferred::Processor(ticket) => {
            // The move-only model owner was retained until the physical Stop and checked
            // cancellation settled. The caller can no longer enter a private worker Call.
            let Some(DeferredProcessorPhase::Cancelling { ticket: held, owner }) =
                row.deferred_processor.take() else { return Err(Error::Retain); };
            if held != ticket || owner.reply() != ticket.reply {
                row.deferred_processor = Some(DeferredProcessorPhase::Cancelling { ticket: held, owner });
                return Err(Error::Retain);
            }
            if let Err((_, owner)) = owner.after_checked_native_cancel(stopped, true) {
                row.deferred_processor = Some(DeferredProcessorPhase::Cancelling { ticket, owner });
                return Err(Error::Retain);
            }
            row.released = true;
        }
        // The timer owner retires its queue row from this Cancelled completion, then releases.
        PermittedDeferred::Timer(_) => {}
        PermittedDeferred::None => row.released = !row.delivered,
    }
    Ok(())
}

/// Inspect the current retained cancellation, never a historical numeric-capability match.
pub(crate) unsafe fn hosted_reply_cancelled(reply: u64) -> bool {
    (&*core::ptr::addr_of!(CALLS))
        .iter()
        .filter_map(Option::as_ref)
        .any(|row| {
            row.completion == Some(Completion::Cancelled)
                && row
                    .recycled
                    .as_ref()
                    .is_some_and(|ready| ready.reply() == reply)
        })
}

/// The fault registers of the unfinished Call that owns `reply`; `None` if it is not a page
/// fault or its Call is already over.
pub(crate) unsafe fn retained_page_fault(
    reply: u64,
) -> Option<crate::parked_page_fault::RetainedPageFault> {
    let row = (&*core::ptr::addr_of!(CALLS)).iter().flatten()
        .find(|row| row.call.as_ref().is_some_and(|call| call.reply() == reply))?;
    let message = row.call.as_ref()?.message();
    if row.completion.is_some() || message.info() >> 12 != 6 {
        return None;
    }
    Some(crate::parked_page_fault::RetainedPageFault {
        ip: message.word(0)?,
        address: message.word(1)?,
        error_code: message.word(3)? as u32,
    })
}

/// Memory-only semantic retirement. A later receive checkpoint performs native Free queries.
pub(crate) unsafe fn release_hosted_reply(reply: u64) -> Result<(), Error> {
    let row = (&mut *core::ptr::addr_of_mut!(CALLS))
        .iter_mut()
        .filter_map(Option::as_mut)
        .find(|row| {
            row.recycled
                .as_ref()
                .is_some_and(|ready| ready.reply() == reply)
        })
        .ok_or(Error::Reply)?;
    if row.deferred_processor.is_some() || row.deferred_timer.is_some()
        || row.call.is_some() || row.completion.is_none() {
        return Err(Error::Reply);
    }
    row.released = true;
    Ok(())
}

/// Take a finished hosted Call's Reply out of the root's slot, so the root can work without an
/// event (#727 7f). Its pool record stays used until the Call's row recycles. False, with the
/// slot unchanged: it holds a Reply that is not a finished hosted Call's.
pub(crate) unsafe fn retire_finished_root_reply() -> bool {
    let active = crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    active == 0
        || (release_hosted_reply(active).is_ok()
            && crate::root_reply_park::quarantine_current_hosted_reply())
}

pub(crate) unsafe fn cancel_hosted_caller(tcb: u64) -> Result<(), Error> {
    loop {
        let next = (&*core::ptr::addr_of!(CALLS))
            .iter()
            .filter_map(Option::as_ref)
            .find(|row| row.binding.tcb == tcb && row.call.is_some());
        let Some(row) = next else {
            return Ok(());
        };
        cancel_hosted(row.call.as_ref().expect("selected retained Call").reply())?;
    }
}

/// Retry only the pool transfer. Neither the native Reply nor Stop effect is replayed.
pub(super) unsafe fn recycle_completed() -> Result<(), Error> {
    let _saved = crate::ipc_message::SavedMessageBuffer::capture();
    let owner = owner();
    for record in (&mut *core::ptr::addr_of_mut!(CALLS)).iter_mut() {
        let Some(row) = record.as_mut() else {
            continue;
        };
        if !row.released || row.deferred_processor.is_some() || row.deferred_timer.is_some()
            || !receive_settlement_consumed(row) {
            continue;
        }
        let Some(ready) = row.recycled.as_ref() else {
            continue;
        };
        let timing_key = HandoffKey::new(row.binding, row.admission);
        let reply = ready.reply();
        let _ = crate::REPLY_MAIN_SLOT.compare_exchange(
            reply,
            0,
            core::sync::atomic::Ordering::Relaxed,
            core::sync::atomic::Ordering::Relaxed,
        );
        if let Some(index) = crate::wait_reply_pool_find_cap(reply) {
            if !crate::wait_reply_pool_clear_cap(index) {
                return Err(Error::Reply);
            }
        }
        owner
            .replacements
            .as_mut()
            .expect("ready pool")
            .insert_pending(
                &mut row.recycled,
                owner.receiver.as_ref().expect("ready receiver"),
                lanes(),
                // The stopped hosted TCB may already be retired; the root TCB is a stable probe.
                |reply| crate::spawn_hosts::query_component_reply_binding(1, reply),
            )
            .map_err(|_| Error::Reply)?;
        if let Some(key) = timing_key {
            crate::start_menu_latency_trace::physical_call_recycled(key);
        }
        *record = None;
    }
    Ok(())
}
