//! Retained ownership of a provider work queue entry after its shared ring slot advances.
//!
//! This identity names the queue entry only. A suspended callback must separately retain
//! and authenticate its physical route, dispatch, TCB, Reply, and epoch before root resumes it.

use super::*;
use super::settlement_fault::retain_orphan;
use nt_component_suspension::{
    queued_callback_lane_admission, queued_callback_row_fenced,
    queued_callback_row_waits_on_quarantined, queued_callback_rows_unsettled,
    select_queued_callback_row, HostedWorkQueueAdmissionError, HostedWorkQueueClaim,
    HostedWorkQueueReady,
    QueuedCallbackContinuation, QueuedCallbackLaneAdmission, QueuedCallbackOccupancy,
    RootChildRetirementWatches,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct QueueEntryKey {
    domain_id: u64,
    domain_cookie: u64,
    head: u64,
    work_item: u64,
}

impl QueueEntryKey {
    pub(super) fn new(inst: DriverInstance, head: u64, work_item: u64) -> Self {
        Self {
            domain_id: inst.hosted_domain_id,
            domain_cookie: inst.hosted_domain_cookie,
            head,
            work_item,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct QueueEntry {
    pub(super) kind: u64,
    pub(super) work_item: u64,
    pub(super) routine: u64,
    pub(super) arg0: u64,
    pub(super) arg1: u64,
}

struct Row {
    sequence: u64,
    file_floor: u64,
    claim: HostedWorkQueueClaim<QueueEntryKey, QueueEntry>,
    admission: Option<HostedWorkQueueReady>,
    ndis: Option<HostedProviderNdisWorkItemDispatch>,
    /// The callback's retained pump. A quarantine witness is the exact physical identity the
    /// root authenticated for the resume that could not settle, or none for a first entry the
    /// root never authenticated (#382 S3a).
    continuation: QueuedCallbackContinuation<
        component_scheduler::HostedPumpRestore,
        Option<component_scheduler::ChildWorkPhysicalIdentity>>,
    child_step: Option<crate::service_sec_image::NestedChildStep>,
    /// The row's wait below a quarantined File row was reported (#382 S3b).
    file_wait_reported: bool,
    /// Consecutive retry turns that ended in the same scheduler yield (#382 C').
    idle_retries: u64,
    /// One coalesced root notification already ACKed for this exact parked physical claim.
    /// Its first completed scheduler service consumes the credit; retirement drops it.
    notification_credit: Option<QueuedCallbackSelector>,
}

/// Retry turns into the same scheduler yield after which a row reports a parked idle stall.
const IDLE_RETRY_STALL: u64 = 64;

/// Why a row entered quarantine. Each cause is local and final: no native event follows it.
#[derive(Clone, Copy)]
enum QuarantineCause {
    /// The resumed child's effect is uncertain.
    ChildIndeterminate,
    /// The returned callback's terminal was refused (#652).
    Terminal(TerminalRefusal),
    /// The callback stopped on a live wait of its own (a service wait parked inside a File
    /// dispatch it issued) that the queue owner cannot follow: it has no child identity to be
    /// selected by (#382 S3a; resuming it is #714).
    AwaitingOwnWake,
    /// The callback stopped on a continuation the queue owner can never drive again: no child
    /// to run, no retry to take, or no child identity to select it by (#382 S3a).
    Unresumable,
    /// A parked row's provider was relaunched or torn down: the named lifecycle check of its
    /// child identity failed, so the root can never select it again (#382 S3a).
    Unbound(IdentityCheck),
}

/// The local checks a returned callback's terminal must pass before its queue claim retires.
/// The terminal ACK itself is a CAS on the provider's ring slot, so a refusal is never followed
/// by a completion that could make a retry succeed.
#[derive(Clone, Copy)]
enum TerminalRefusal {
    /// The provider instance is gone.
    InstanceGone,
    /// The instance's live source is not the exact physical binding the resume authenticated.
    PhysicalUnbound,
    /// The resume returned no Reply, or a callback that did not complete.
    IncompleteReturn,
    /// The callback's NDIS work-item dispatch refused its completion.
    NdisRefused,
    /// The row is not the claim's own resuming row with no recorded step and an entered claim.
    PhaseRefused,
    /// The row holds no ring admission.
    NoAdmission,
    /// The instance's shared page is unmapped.
    SharedUnmapped,
    /// The instance's domain id or cookie is not the claim's.
    DomainChanged,
    /// The admission's sequence or slot is not the claim's queue head.
    CursorMismatch,
    /// The provider ring refused the ACK.
    Ring(HostedWorkQueueAdmissionError),
    /// The ring ACK succeeded, then the claim refused its return.
    ClaimRefused,
}

impl QuarantineCause {
    /// Why the root can never drive `pump` again, or `None` while it can (#382 S3a). The root
    /// selects a parked pump only by its child identity, then runs its child or retries it.
    fn undrivable(pump: &component_scheduler::HostedPumpRestore) -> Option<Self> {
        let child = matches!(pump, component_scheduler::HostedPumpRestore::ChildWorkReady { .. });
        let owned_wait = pump.retained_service_wait() && pump.awaiting_own_wake();
        if pump.child_work_identity().is_some()
            && (child || pump.retryable_continuation() || owned_wait)
        {
            None
        } else if pump.awaiting_own_wake() || pump.retryable_continuation() {
            Some(Self::AwaitingOwnWake)
        } else {
            Some(Self::Unresumable)
        }
    }

    /// Exhaustive, with no default arm: a new refusal must be named before it can be built.
    fn name(self) -> &'static [u8] {
        use HostedWorkQueueAdmissionError as Ring;
        match self {
            Self::ChildIndeterminate => b"child-indeterminate",
            Self::AwaitingOwnWake => b"awaiting-own-wake",
            Self::Unresumable => b"unresumable",
            Self::Unbound(_) => b"physical-unbound",
            Self::Terminal(refusal) => match refusal {
                TerminalRefusal::InstanceGone => b"instance-gone",
                TerminalRefusal::PhysicalUnbound => b"physical-unbound",
                TerminalRefusal::IncompleteReturn => b"incomplete-return",
                TerminalRefusal::NdisRefused => b"ndis-refused",
                TerminalRefusal::PhaseRefused => b"phase-refused",
                TerminalRefusal::NoAdmission => b"no-admission",
                TerminalRefusal::SharedUnmapped => b"shared-unmapped",
                TerminalRefusal::DomainChanged => b"domain-changed",
                TerminalRefusal::CursorMismatch => b"cursor-mismatch",
                TerminalRefusal::Ring(Ring::Full) => b"ring-full",
                TerminalRefusal::Ring(Ring::SequenceExhausted) => b"ring-sequence-exhausted",
                TerminalRefusal::Ring(Ring::WrongReservation) => b"ring-wrong-reservation",
                TerminalRefusal::Ring(Ring::WrongClaim) => b"ring-wrong-claim",
                TerminalRefusal::ClaimRefused => b"claim-refused",
            },
        }
    }
}

static mut CLAIMS: Vec<Option<Row>> = Vec::new();
/// Root waits register before retrying a retained callback. The one-use queue ACK seals an
/// exact retirement receipt without allocating after the physical provider effect. A receipt
/// belongs to the queue claim, so it survives every Reply that claim's resumed parent refreshes.
static mut ROOT_RETIREMENT_WATCHES: RootChildRetirementWatches<QueuedCallbackClaim> =
    RootChildRetirementWatches::new();
static NEXT_SEQUENCE: AtomicU64 = AtomicU64::new(1);
/// Queue rows removed and rows quarantined, ever: exact epochs a parked root turn compares
/// with what its selection pass saw (#382).
static ROWS_RETIRED: AtomicU64 = AtomicU64::new(0);
static ROWS_QUARANTINED: AtomicU64 = AtomicU64::new(0);

/// Remove one settled claim row and advance the retirement epoch.
fn retire_row(rows: &mut [Option<Row>], index: usize) {
    rows[index] = None;
    ROWS_RETIRED.fetch_add(1, Ordering::Release);
}

/// `(retired, quarantined)` queue-row epochs.
pub(crate) fn queued_callback_settlement_epochs() -> (u64, u64) {
    (ROWS_RETIRED.load(Ordering::Acquire), ROWS_QUARANTINED.load(Ordering::Acquire))
}

/// One queue row generation, stable from its claim to its one-use return ACK. A reused
/// slot or ring head gets a new sequence, so this never names a later claim.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct QueuedCallbackClaim {
    index: usize,
    key: QueueEntryKey,
    sequence: u64,
}

impl QueuedCallbackClaim {
    fn of(index: usize, row: &Row) -> Self {
        Self { index, key: row.claim.invocation(), sequence: row.sequence }
    }

    fn owns(self, row: &Row) -> bool {
        row.sequence == self.sequence && row.claim.invocation() == self.key
    }
}

/// An exact selector for a parked callback. Queue entry identity and physical invocation
/// identity are separate; neither the shared ring head nor a numeric Reply alone is authority.
/// The claim owns root turns and retirement; the physical identity is its revalidated witness.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct QueuedCallbackSelector {
    claim: QueuedCallbackClaim,
    physical: component_scheduler::ChildWorkPhysicalIdentity,
}

impl QueuedCallbackSelector {
    /// Globally issued claim identity; used only with revalidated current custody.
    pub(crate) fn sequence(self) -> u64 { self.claim.sequence }

    /// Whether `self` is a refreshed witness of `retired`'s own claim: the same queue row
    /// generation under a changed physical identity. A reused slot or another key is not.
    pub(crate) fn refreshes(self, retired: Self) -> bool {
        self.claim == retired.claim && self.physical != retired.physical
    }

    pub(crate) fn dispatch_reply(self) -> (nt_component_suspension::LaneDispatchIdentity, u64) {
        (self.physical.dispatch, self.physical.reply_cap)
    }

    /// Exact physical owner for a root-scoped hosted wait wake. The root action that supplies
    /// this selector has already authenticated the live route, dispatch and Reply.
    pub(crate) fn wait_owner(self) -> (
        nt_component_suspension::peer_registry::PeerRoute,
        nt_component_suspension::LaneDispatchIdentity,
        u64,
    ) {
        (self.physical.route, self.physical.dispatch, self.physical.reply_cap)
    }

    /// Copied queue and physical identity for failure receipts; grants no queue authority.
    pub(crate) fn diagnostic_identity(self) -> [u64; 10] {
        let (dispatch, reply) = self.dispatch_reply();
        let claim = self.claim;
        [claim.index as u64, claim.sequence, claim.key.domain_id, claim.key.domain_cookie,
            claim.key.head, claim.key.work_item, dispatch.lane().index as u64,
            dispatch.lane().generation, dispatch.epoch(), reply]
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum QueuedCallbackRootAction {
    NeedsChild(QueuedCallbackSelector),
    ResumeRecordedStep(QueuedCallbackSelector),
    RetryRestore(QueuedCallbackSelector),
    /// Its own physical service wait may be woken while the callback pump stays parked.
    ServiceOwnedWait(QueuedCallbackSelector),
}

pub(crate) enum QueuedCallbackProgress {
    Completed,
    TerminalFailure(i32),
    NeedsChild,
    PendingRestore,
    AwaitingLocalChild,
    RecordedStep,
    InnerFilePending,
    /// No driver-turn member was admissible: the unrun step is back in its row, and a
    /// member's release wakes the turn (#382 T3).
    AwaitingMember,
    /// The row's retained yield owes root's scheduler service, or a call served below its parent
    /// has not settled: no member turn ran, and root's queued-callback park runs that service
    /// before it next retries (#382 C').
    AwaitingRootService,
    /// The resumed child's effect is uncertain, or the returned callback's terminal was
    /// refused. The row keeps its claim, pump, Reply and parents for good, leaves root
    /// selection and fences only its own lane and older rows.
    Quarantined,
    Blocked,
    /// The root's own queue records disagree: a broken invariant, never local (#382 S3a).
    Fault(QueueFault),
}

/// A root bookkeeping invariant the queue owner found broken (#382 S3a). The root's own
/// records disagree, so no row can be contained: the service loop stops under the fault's own
/// name, after the site's bounded receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QueueFault {
    /// A retained pump or child step no longer had the row the root selected or claimed for
    /// it, or that row was in the wrong phase.
    Orphaned(OrphanStage),
    /// A parked row's lane dispatch or Reply moved while its pump held that lane's Reply.
    IdentityDrift(IdentityCheck),
}

/// Where a retained pump or child step lost its row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OrphanStage {
    /// A first entry's pump (`retain_pump`).
    Entry,
    /// A root-issued child step (`record_queued_callback_child_step`).
    ChildStep,
    /// A resume's refused child step and its pump (`resume_child_work`).
    ResumeStep,
    /// A resume's stopped pump (`retain_result`).
    ResumeResult,
    /// A resume's pump that could not settle (`quarantine`).
    Quarantine,
}

impl OrphanStage {
    pub(crate) const fn name(self) -> &'static [u8] {
        match self {
            Self::Entry => b"entry",
            Self::ChildStep => b"child-step",
            Self::ResumeStep => b"resume-step",
            Self::ResumeResult => b"resume-result",
            Self::Quarantine => b"quarantine",
        }
    }
}

impl QueueFault {
    /// The loop's stop reason. Exhaustive, with no default arm.
    pub(crate) const fn reason(self) -> &'static [u8] {
        match self {
            Self::Orphaned(_) => b"queued-callback-orphaned",
            Self::IdentityDrift(_) => b"queued-callback-identity-drift",
        }
    }
}

/// Capped boot probe: 1 exact claim, 2 callback entry, 3 pump retained,
/// 5 callback return ACK, 6 root child step recorded.
fn trace_queued_callback(stage: u64, index: usize, sequence: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 48 { return; }
    print_str(b"[queued-callback] stage/index/sequence=");
    print_u64(stage); print_str(b"/");
    print_u64(index as u64); print_str(b"/");
    print_u64(sequence); print_str(b"\n");
}

/// Reserve the claim before clearing the shared slot or entering any native callback.
pub(super) unsafe fn claim(
    index: usize, key: QueueEntryKey, entry: QueueEntry, file_floor: u64,
) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    if rows.len() <= index {
        let additional = index + 1 - rows.len();
        if rows.try_reserve(additional).is_err() { return false; }
        rows.resize_with(index + 1, || None);
    }
    if rows[index].is_some() { return false; }
    let sequence = NEXT_SEQUENCE.try_update(Ordering::AcqRel, Ordering::Acquire,
        |current| current.checked_add(1)).ok();
    let Some(sequence) = sequence else { return false; };
    rows[index] = Some(Row {
        sequence, file_floor, claim: HostedWorkQueueClaim::dequeue(key, entry),
        admission: None,
        ndis: None, continuation: QueuedCallbackContinuation::new(), child_step: None,
        file_wait_reported: false, idle_retries: 0, notification_credit: None,
    });
    trace_queued_callback(1, index, sequence);
    true
}

/// The owner row was reserved before the ring's published slot was claimed. Store
/// its one-use ticket before clearing the payload or invoking any callback.
pub(super) unsafe fn record_admission(
    index: usize, key: QueueEntryKey, ready: HostedWorkQueueReady,
) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
        .get_mut(index).and_then(Option::as_mut) else { return false; };
    if row.claim.invocation() != key || row.admission.is_some()
        || row.claim.entered()
    { return false; }
    row.admission = Some(ready);
    ready.sequence() == key.head
        && ready.slot() as u64 == key.head % SH_WORK_QUEUE_CAPACITY
}

/// No queue claim occurred. Remove only the exact pre-entry reservation; the
/// still-published ring slot remains available for a later root admission.
pub(super) unsafe fn discard_unclaimed(index: usize, key: QueueEntryKey) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    let Some(row) = rows.get_mut(index).and_then(Option::as_mut) else { return false; };
    if row.claim.invocation() != key || row.admission.is_some()
        || row.ndis.is_some() || row.claim.abort_before_enter(key).is_err()
    { return false; }
    retire_row(rows, index);
    true
}

unsafe fn acknowledge_admission(index: usize, row: &Row) -> Result<(), TerminalRefusal> {
    let ready = row.admission.ok_or(TerminalRefusal::NoAdmission)?;
    let inst = instance(index).ok_or(TerminalRefusal::InstanceGone)?;
    let key = row.claim.invocation();
    if inst.exec_shared_va == 0 { return Err(TerminalRefusal::SharedUnmapped); }
    if inst.hosted_domain_id != key.domain_id || inst.hosted_domain_cookie != key.domain_cookie
    { return Err(TerminalRefusal::DomainChanged); }
    if ready.sequence() != key.head || ready.slot() as u64 != key.head % SH_WORK_QUEUE_CAPACITY
    { return Err(TerminalRefusal::CursorMismatch); }
    hosted_work_queue_admission(inst.exec_shared_va).acknowledge(ready)
        .map_err(TerminalRefusal::Ring)
}

pub(super) unsafe fn pending(index: usize) -> bool {
    (&*core::ptr::addr_of!(CLAIMS)).get(index).is_some_and(Option::is_some)
}

/// Whether the drain may claim this provider lane's next entry. A quarantined row fences only
/// its own lane; a row that still owns the root makes the whole drain yield to it.
pub(super) unsafe fn lane_admission(index: usize) -> QueuedCallbackLaneAdmission {
    // A quarantined CONNECT pump holds this exact port lane for good (#382 S3c).
    if instance(index).and_then(instance_domain_identity).is_some_and(|domain| {
        crate::driver_launch::connect_port_lane_quarantined(index, domain)
    }) {
        return QueuedCallbackLaneAdmission::Fenced;
    }
    let rows = &*core::ptr::addr_of!(CLAIMS);
    let row = rows.get(index).and_then(Option::as_ref);
    queued_callback_lane_admission(row.map(|row| row.continuation.occupancy()),
        row.is_some_and(|row| row_waits(rows, row)))
}

/// The `(sequence, occupancy)` of every claimed row.
fn row_occupancies(
    rows: &[Option<Row>],
) -> impl Iterator<Item = (u64, QueuedCallbackOccupancy)> + Clone + '_ {
    rows.iter().flatten().map(|row| (row.sequence, row.continuation.occupancy()))
}

/// A newer quarantined row is above the row at `sequence` (#382 S3b).
fn waits_on_quarantined(rows: &[Option<Row>], sequence: u64) -> bool {
    queued_callback_row_waits_on_quarantined(row_occupancies(rows), sequence)
}

/// A quarantined File row is nested above the row's floor and no live File row there still
/// owns the root: the callback can never resume past it (#382 S3b).
fn waits_on_quarantined_file(row: &Row) -> bool {
    crate::driver_launch::generic_file_pump_quarantined_after(row.file_floor)
        && !crate::driver_launch::generic_file_pump_unsettled_after(row.file_floor)
}

/// A parked row waits, lane-local, on a quarantine above it: a queue row or a File row.
fn row_waits(rows: &[Option<Row>], row: &Row) -> bool {
    row.continuation.occupancy() == QueuedCallbackOccupancy::Parked
        && (waits_on_quarantined(rows, row.sequence) || waits_on_quarantined_file(row))
}

/// A row just quarantined: advance the epoch parked turns compare, emit its receipt, and name
/// every parked row it leaves waiting below it.
unsafe fn note_row_quarantined(
    claim: QueuedCallbackClaim,
    witness: Option<component_scheduler::ChildWorkPhysicalIdentity>,
    cause: QuarantineCause,
) {
    ROWS_QUARANTINED.fetch_add(1, Ordering::Release);
    trace_queued_callback_quarantine(claim, witness, cause);
    let rows = &*core::ptr::addr_of!(CLAIMS);
    for (index, row) in rows.iter().enumerate().filter_map(|(index, slot)|
        slot.as_ref().map(|row| (index, row)))
    {
        if row.sequence < claim.sequence
            && row.continuation.occupancy() == QueuedCallbackOccupancy::Parked
        {
            trace_queued_callback_waits(index, row.sequence, claim.sequence);
        }
    }
}

/// Name, once per claim, a parked row left waiting below a quarantined File row.
unsafe fn note_quarantined_file_wait(index: usize) {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS)).get_mut(index)
        .and_then(Option::as_mut) else { return };
    if core::mem::replace(&mut row.file_wait_reported, true) { return; }
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[queued-callback-waits-on-quarantined-file] claim=");
    print_u64(index as u64);
    print_str(b" seq="); print_u64(row.sequence);
    print_str(b" floor="); print_u64(row.file_floor);
    print_str(b"\n");
}

/// Bounded receipt: a parked row waits, lane-local, below the quarantined row `below`.
fn trace_queued_callback_waits(index: usize, sequence: u64, below: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[queued-callback-waits-on-quarantined] claim=");
    print_u64(index as u64);
    print_str(b" seq="); print_u64(sequence);
    print_str(b" below="); print_u64(below);
    print_str(b"\n");
}

/// Where a stopped first entry's pump went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetainedCallback {
    /// The root drives it from its row.
    Parked,
    /// The root can never drive it: its row keeps it for good and fences its lane (#382 S3a).
    Quarantined,
}

/// Store the move-only callback result before returning to the root. The orphan reserve was
/// made before dispatch; an impossible lost queue row still retains the physical pump.
pub(super) unsafe fn retain_pump(
    index: usize, key: QueueEntryKey, pump: component_scheduler::HostedPumpRestore,
) -> Option<RetainedCallback> {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    let mut pump = pump;
    if let Some(row) = rows.get_mut(index).and_then(Option::as_mut) {
        if row.claim.invocation() == key {
            let claim = QueuedCallbackClaim::of(index, row);
            match QuarantineCause::undrivable(&pump) {
                None => match row.continuation.retain(pump) {
                    Ok(()) => {
                        trace_queued_callback(3, index, row.sequence);
                        return Some(RetainedCallback::Parked);
                    }
                    Err(returned) => pump = returned,
                },
                // The root never authenticated this pump: no witness.
                Some(cause) => match row.continuation.quarantine_entry(pump, None) {
                    Ok(()) => {
                        note_row_quarantined(claim, None, cause);
                        return Some(RetainedCallback::Quarantined);
                    }
                    Err(returned) => pump = returned,
                },
            }
        }
    }
    // The drain has no settlement to stop through: the row it reserved for this entry is gone
    // or already holds a pump, a broken invariant. Fail fast after the receipt (#382 S3a).
    let sequence = rows.get(index).and_then(Option::as_ref)
        .filter(|row| row.claim.invocation() == key).map(|row| row.sequence);
    trace_queued_callback_orphan(index, sequence, OrphanStage::Entry);
    retain_orphan(pump);
    panic!("queued-callback-orphaned stage=entry");
}

/// Return only copied callback arguments; the row keeps the physical queue claim.
pub(super) unsafe fn enter(index: usize, key: QueueEntryKey) -> Option<QueueEntry> {
    let row = (&mut *core::ptr::addr_of_mut!(CLAIMS)).get_mut(index)?.as_mut()?;
    let entered = row.claim.enter(key).ok();
    if entered.is_some() { trace_queued_callback(2, index, row.sequence); }
    entered
}

pub(super) unsafe fn record_ndis(
    index: usize, key: QueueEntryKey, dispatch: Option<HostedProviderNdisWorkItemDispatch>,
) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS)).get_mut(index)
        .and_then(Option::as_mut) else { return false; };
    if row.claim.retained_entry(key).is_err() || row.ndis.is_some() { return false; }
    row.ndis = dispatch;
    true
}

pub(super) unsafe fn acknowledge_return(index: usize, key: QueueEntryKey) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    let Some(row) = rows.get_mut(index).and_then(Option::as_mut) else { return false; };
    if (&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES))
        .watched(QueuedCallbackClaim { index, key, sequence: row.sequence })
    { return false; }
    if row.continuation.occupancy() != QueuedCallbackOccupancy::Absent
        || row.child_step.is_some()
        || row.claim.invocation() != key || !row.claim.entered()
        || acknowledge_admission(index, row).is_err()
    { return false; }
    if row.claim.acknowledge_return(key).is_err() { return false; }
    trace_queued_callback(5, index, row.sequence);
    retire_row(rows, index);
    true
}

/// The typed scheduler has already authenticated the exact dispatch terminal before
/// retiring it, and the root resumed this exact row. Remove it atomically with its one-use
/// queue ACK; the row is untouched unless both succeed.
unsafe fn acknowledge_resumed_return(
    selector: QueuedCallbackSelector,
) -> Result<(), TerminalRefusal> {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    let claim = selector.claim;
    let row = rows.get_mut(claim.index).and_then(Option::as_mut)
        .ok_or(TerminalRefusal::PhaseRefused)?;
    if !claim.owns(row) || row.child_step.is_some() || !row.continuation.is_resuming()
        || !row.claim.entered()
    { return Err(TerminalRefusal::PhaseRefused); }
    acknowledge_admission(claim.index, row)?;
    row.claim.acknowledge_return(claim.key).map_err(|_| TerminalRefusal::ClaimRefused)?;
    retire_row(rows, claim.index);
    // A callback that never parked at the root has no watch and retires without a receipt.
    let _ = (&mut *core::ptr::addr_of_mut!(ROOT_RETIREMENT_WATCHES)).acknowledge(claim);
    Ok(())
}

/// The shared slot was consumed, but the callback did not enter. A missing or mismatched
/// row stays retained; neither path may acknowledge a provider return that never occurred.
pub(super) unsafe fn abort_before_enter(index: usize, key: QueueEntryKey) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    let Some(row) = rows.get_mut(index).and_then(Option::as_mut) else { return false; };
    if row.ndis.is_some() || row.claim.invocation() != key || row.claim.entered()
        || acknowledge_admission(index, row).is_err()
        || row.claim.abort_before_enter(key).is_err()
    { return false; }
    retire_row(rows, index);
    true
}

/// The check a parked row's retained child identity failed (#382 S3a). The first five are its
/// provider's lifecycle: the instance, its domain, its primary route or thread, or the route's
/// physical source changed, by relaunch or teardown. The pump holds its lane's Reply while the
/// row is parked, so neither the lane's active dispatch nor its Reply can move under it: a
/// `Dispatch` or `Reply` mismatch is a broken invariant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IdentityCheck {
    /// The row holds no parked pump.
    NotParked,
    /// The parked pump has no child-work identity, so the root can never select it.
    NoChildIdentity,
    InstanceGone,
    Domain,
    Route,
    Thread,
    Source,
    Dispatch,
    Reply,
}

impl IdentityCheck {
    pub(crate) const fn name(self) -> &'static [u8] {
        match self {
            Self::NotParked => b"not-parked",
            Self::NoChildIdentity => b"no-child-identity",
            Self::InstanceGone => b"instance-gone",
            Self::Domain => b"domain",
            Self::Route => b"route",
            Self::Thread => b"thread",
            Self::Source => b"source",
            Self::Dispatch => b"dispatch",
            Self::Reply => b"reply",
        }
    }
}

unsafe fn exact_physical_identity(
    index: usize, row: &Row,
) -> Result<component_scheduler::ChildWorkPhysicalIdentity, IdentityCheck> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let pump = row.continuation.parked().ok_or(IdentityCheck::NotParked)?;
    let identity = pump.child_work_identity().ok_or(IdentityCheck::NoChildIdentity)?;
    let inst = instance(index).ok_or(IdentityCheck::InstanceGone)?;
    let key = row.claim.invocation();
    let domain = instance_domain_identity(inst).ok_or(IdentityCheck::Domain)?;
    if key.domain_id != inst.hosted_domain_id || key.domain_cookie != inst.hosted_domain_cookie {
        return Err(IdentityCheck::Domain);
    }
    if Some(identity.route) != hosted_ingress_sources::primary_route(index) {
        return Err(IdentityCheck::Route);
    }
    if identity.tcb != inst.tcb || identity.pml4 != inst.pml4
        || identity.shared_va != inst.exec_shared_va
    { return Err(IdentityCheck::Thread); }
    let source = runtime::physical_source(identity.route).map_err(|_| IdentityCheck::Source)?;
    if source.domain != runtime::PhysicalDomain::Hosted(domain)
        || source.kind != runtime::PhysicalSourceKind::Primary
        || source.tcb != identity.tcb || source.pml4 != identity.pml4
    { return Err(IdentityCheck::Source); }
    if runtime::dispatch(identity.route).ok() != Some(identity.dispatch) {
        return Err(IdentityCheck::Dispatch);
    }
    if runtime::current_reply(identity.route).ok() != Some(identity.reply_cap) {
        return Err(IdentityCheck::Reply);
    }
    Ok(identity)
}

fn selector_for(index: usize, row: &Row) -> Option<QueuedCallbackSelector> {
    let physical = unsafe { exact_physical_identity(index, row) }.ok()?;
    Some(QueuedCallbackSelector { claim: QueuedCallbackClaim::of(index, row), physical })
}

/// Read-only root receipt for a retained callback with an external service wait. This records
/// why a valid row was or was not selectable after its source Reply ACK (#785).
unsafe fn trace_queued_callback_wait_action(index: usize, row: &Row) {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    static COUNT: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
    let Some(pump) = row.continuation.parked() else { return; };
    let Some(physical) = pump.child_work_identity() else { return; };
    let lane = usize::try_from(physical.dispatch.lane().index).unwrap_or(63).min(63);
    let n = COUNT[lane].fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    let census = runtime::service_wait_census(
        physical.route, Some(physical.dispatch), Some(physical.reply_cap),
    );
    if census.exact_rows == 0 { return; }
    use component_scheduler::HostedPumpRestore as Pump;
    let variant = match pump {
        Pump::Restored(_) => 1, Pump::Unattributed(_) => 2,
        Pump::WallRetained { .. } => 3, Pump::ChildWorkReady { .. } => 4,
        Pump::ChildWorkQuarantined { .. } => 5, Pump::ChildWorkPending(_) => 6,
        Pump::Retained { .. } => 7, Pump::SchedulerYieldRetained(_) => 8,
        Pump::ParkedDispatchWait(_) => 9, Pump::NestedAcknowledgedWait(_) => 10,
    };
    print_str(b"[queued-callback-wait-action] n/index/sequence/floor/step/variant/retry/awaits/refusal/selector/route/epoch/reply/rows/phase/token/top/can-resume/next-call/running/flags/service-epoch=");
    for value in [n, index as u64, row.sequence, row.file_floor,
        u64::from(row.child_step.is_some()), variant,
        u64::from(pump.retryable_continuation()), u64::from(pump.awaits_root_service())] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"/"); print_str(pump.retry_refusal_owner().label());
    for value in [u64::from(selector_for(index, row).is_some()), physical.route.badge(),
        physical.dispatch.epoch(), physical.reply_cap, census.exact_rows as u64,
        census.phase, census.token, census.external_top, census.can_resume,
        census.next_call, census.running_lane, census.flags,
        component_scheduler::scheduler_service_epoch()] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// Newer claimed callbacks are physically nested beneath older work, including older File
/// pumps. Select in reverse claim order; a recorded step never authorizes a second child.
pub(crate) unsafe fn queued_callback_root_action() -> Option<QueuedCallbackRootAction> {
    let rows = &*core::ptr::addr_of!(CLAIMS);
    // Pick the newest retained row first. A blocked or currently resuming inner callback
    // fences every older row; filtering by action before ordering would violate LIFO.
    let index = select_queued_callback_row(rows.iter().enumerate().filter_map(|(index, slot)|
        slot.as_ref().map(|row| (index, row.sequence, row.continuation.occupancy()))))?;
    let row = rows.get(index)?.as_ref()?;
    trace_queued_callback_wait_action(index, row);
    if waits_on_quarantined_file(row) {
        note_quarantined_file_wait(index);
        return None;
    }
    let selector = selector_for(index, row)?;
    match row.continuation.parked()? {
        component_scheduler::HostedPumpRestore::ChildWorkReady { .. }
            if row.child_step.is_some() =>
                Some(QueuedCallbackRootAction::ResumeRecordedStep(selector)),
        component_scheduler::HostedPumpRestore::ChildWorkReady { .. } =>
            Some(QueuedCallbackRootAction::NeedsChild(selector)),
        pump @ (component_scheduler::HostedPumpRestore::ParkedDispatchWait(_)
            | component_scheduler::HostedPumpRestore::NestedAcknowledgedWait(_))
            if pump.retained_service_wait() && !pump.retryable_continuation() =>
                Some(QueuedCallbackRootAction::ServiceOwnedWait(selector)),
        pump if pump.retryable_continuation() =>
                Some(QueuedCallbackRootAction::RetryRestore(selector)),
        _ => None,
    }
}

/// Only the selected newest callback's saved, still-Parked service wait may receive
/// a scoped semantic wake. The root action authenticates the complete claim and
/// its physical invocation; the continuation supplies the independent exact token.
pub(crate) unsafe fn queued_callback_parked_service_wait(
    selector: QueuedCallbackSelector,
) -> Option<crate::win32k_glue::ServiceWaitYield> {
    if queued_callback_root_action() != Some(QueuedCallbackRootAction::ServiceOwnedWait(selector)) {
        return None;
    }
    let rows = &*core::ptr::addr_of!(CLAIMS);
    let row = rows.get(selector.claim.index)?.as_ref()?;
    if !selector.claim.owns(row) { return None; }
    let wait = row.continuation.parked()?.parked_service_wait_for_owner()?;
    ((wait.route, wait.dispatch, wait.reply) == selector.wait_owner()).then_some(wait)
}

/// The current selected callback may retain a service Reply even after its
/// entry. Neither that observation nor an ACK authorizes another send.
pub(crate) unsafe fn queued_callback_retained_service_wait(
    selector: QueuedCallbackSelector,
) -> Option<crate::win32k_glue::ServiceWaitYield> {
    if !matches!(queued_callback_root_action(),
        Some(QueuedCallbackRootAction::ServiceOwnedWait(current)
            | QueuedCallbackRootAction::RetryRestore(current)) if current == selector)
    {
        return None;
    }
    let rows = &*core::ptr::addr_of!(CLAIMS);
    let row = rows.get(selector.claim.index)?.as_ref()?;
    if !selector.claim.owns(row) { return None; }
    let wait = row.continuation.parked()?.retained_service_wait_for_owner()?;
    ((wait.route, wait.dispatch, wait.reply) == selector.wait_owner()).then_some(wait)
}

/// Observation only: the newest parked claim's recorded physical wait owner. This does not
/// authenticate that owner or select a callback for execution.
pub(crate) unsafe fn queued_callback_recorded_wait_owner() -> Option<(
    nt_component_suspension::peer_registry::PeerRoute,
    nt_component_suspension::LaneDispatchIdentity,
    u64,
)> {
    let rows = &*core::ptr::addr_of!(CLAIMS);
    let index = select_queued_callback_row(rows.iter().enumerate().filter_map(|(index, slot)|
        slot.as_ref().map(|row| (index, row.sequence, row.continuation.occupancy()))))?;
    let physical = rows.get(index)?.as_ref()?.continuation.parked()?.child_work_identity()?;
    Some((physical.route, physical.dispatch, physical.reply_cap))
}

/// What the root did with a newest Parked row it could not select (#382 S3a).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnselectableRow {
    /// The row left selection for good: its provider's lifecycle moved, or its pump can never
    /// be driven. It fences only its own lane and older rows.
    Quarantined,
    /// The root's own records disagree.
    Fault(QueueFault),
}

/// The newest occupied row is Parked, yet `queued_callback_root_action` selects nothing because
/// its child identity does not authenticate (#382 S3a). Waiting cannot help: the pump holds its
/// lane's Reply, so only the provider's lifecycle can move that identity. A lifecycle check
/// quarantines the row as `physical-unbound`; a pump with no child identity, as undrivable; a
/// lane dispatch or Reply that moved anyway is a broken invariant. `None` when the newest row
/// is selectable, resuming or quarantined, or when no row is held.
pub(crate) unsafe fn settle_unselectable_queued_callback() -> Option<UnselectableRow> {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    let index = select_queued_callback_row(rows.iter().enumerate().filter_map(|(index, slot)|
        slot.as_ref().map(|row| (index, row.sequence, row.continuation.occupancy()))))?;
    let row = rows.get_mut(index)?.as_mut()?;
    let check = exact_physical_identity(index, row).err()?;
    let claim = QueuedCallbackClaim::of(index, row);
    let pump = row.continuation.parked()?;
    let cause = match check {
        IdentityCheck::NotParked => return None,
        IdentityCheck::Dispatch | IdentityCheck::Reply => {
            trace_queued_callback_identity_drift(claim, check);
            return Some(UnselectableRow::Fault(QueueFault::IdentityDrift(check)));
        }
        IdentityCheck::NoChildIdentity =>
            QuarantineCause::undrivable(pump).unwrap_or(QuarantineCause::Unresumable),
        check @ (IdentityCheck::InstanceGone | IdentityCheck::Domain | IdentityCheck::Route
        | IdentityCheck::Thread | IdentityCheck::Source) => QuarantineCause::Unbound(check),
    };
    // The identity its pump last held, which the root authenticated when it parked the row.
    let witness = pump.child_work_identity();
    let pump = row.continuation.begin_resume()?;
    match row.continuation.quarantine_resume(pump, witness) {
        Ok(()) => {
            note_row_quarantined(claim, witness, cause);
            Some(UnselectableRow::Quarantined)
        }
        Err(pump) => Some(UnselectableRow::Fault(orphaned(claim, OrphanStage::Quarantine, pump))),
    }
}

/// Bounded receipt for a parked row whose lane dispatch or Reply moved under its pump.
fn trace_queued_callback_identity_drift(claim: QueuedCallbackClaim, check: IdentityCheck) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 8 { return; }
    print_str(b"[queued-callback-identity-drift] claim=");
    print_u64(claim.index as u64);
    print_str(b" seq="); print_u64(claim.sequence);
    print_str(b" check="); print_str(check.name());
    print_str(b"\n");
}

/// Reserve an exact ACK witness before the callback's next native effect. A reused queue slot
/// or matching numeric Reply cannot retire a watched parent of another generation.
pub(crate) unsafe fn watch_queued_callback_root_retirement(
    selector: QueuedCallbackSelector,
) -> bool {
    let selected = match queued_callback_root_action() {
        Some(QueuedCallbackRootAction::NeedsChild(selected)
            | QueuedCallbackRootAction::ResumeRecordedStep(selected)
            | QueuedCallbackRootAction::RetryRestore(selected)) => selected,
        Some(QueuedCallbackRootAction::ServiceOwnedWait(_)) | None => return false,
    };
    if selected != selector || queued_callback_file_floor(selector).is_none()
    { return false; }
    (&mut *core::ptr::addr_of_mut!(ROOT_RETIREMENT_WATCHES)).watch(selector.claim).is_ok()
}

pub(crate) unsafe fn queued_callback_root_retired(selector: QueuedCallbackSelector) -> bool {
    (&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES)).retired(selector.claim)
}

pub(crate) unsafe fn queued_callback_root_watch_present(selector: QueuedCallbackSelector) -> bool {
    (&*core::ptr::addr_of!(ROOT_RETIREMENT_WATCHES)).watched(selector.claim)
}

/// The exact selector `owner`'s own queue claim yields now, when its witness has moved on.
/// A resumed parent can return in the same row with a refreshed Reply. Only that row's
/// authenticated current identity is offered; a reused slot, another key, a resuming row, or
/// an unauthenticated Reply yields nothing and leaves the recorded witness in place.
pub(crate) unsafe fn queued_callback_refreshed_selector(
    owner: QueuedCallbackSelector,
) -> Option<QueuedCallbackSelector> {
    let index = owner.claim.index;
    let row = (&*core::ptr::addr_of!(CLAIMS)).get(index)?.as_ref()?;
    if !owner.claim.owns(row) || row.continuation.is_resuming() { return None; }
    let physical = exact_physical_identity(index, row).ok()?;
    (physical != owner.physical)
        .then_some(QueuedCallbackSelector { claim: owner.claim, physical })
}

pub(crate) unsafe fn queued_callback_newer_root_child(
    older: QueuedCallbackSelector,
    newer: QueuedCallbackSelector,
) -> bool {
    let rows = &*core::ptr::addr_of!(CLAIMS);
    let Some(row) = rows.get(older.claim.index).and_then(Option::as_ref) else { return false };
    older.claim.owns(row)
        && (row.continuation.is_resuming()
            || row.continuation.parked().and_then(|pump| pump.child_work_identity())
                == Some(older.physical))
        && newer.claim.sequence > older.claim.sequence
        && matches!(queued_callback_root_action(),
            Some(QueuedCallbackRootAction::NeedsChild(selected)
                | QueuedCallbackRootAction::ResumeRecordedStep(selected)
                | QueuedCallbackRootAction::RetryRestore(selected)) if selected == newer)
}

pub(crate) unsafe fn consume_queued_callback_root_retirement(
    selector: QueuedCallbackSelector,
) -> bool {
    (&mut *core::ptr::addr_of_mut!(ROOT_RETIREMENT_WATCHES)).consume(selector.claim)
}

pub(crate) unsafe fn queued_callback_file_floor(
    selector: QueuedCallbackSelector,
) -> Option<u64> {
    let row = (&*core::ptr::addr_of!(CLAIMS)).get(selector.claim.index)?.as_ref()?;
    (selector.claim.owns(row)
        && row.continuation.parked().and_then(|pump| pump.child_work_identity())
            == Some(selector.physical))
        .then_some(row.file_floor)
}

/// Consume one root-issued child observation. NoReady entered no effect and leaves the
/// exact parent parked until a real local child can run on a later root turn.
pub(crate) unsafe fn record_queued_callback_child_step(
    selector: QueuedCallbackSelector,
    step: crate::service_sec_image::NestedChildStep,
) -> QueuedCallbackProgress {
    let rows = &mut *core::ptr::addr_of_mut!(CLAIMS);
    if let Some(row) = rows.get_mut(selector.claim.index).and_then(Option::as_mut) {
        if selector.claim.owns(row)
            && row.child_step.is_none()
            && row.continuation.parked().and_then(|pump| pump.child_work_identity())
                == Some(selector.physical)
            && matches!(row.continuation.parked(),
                Some(component_scheduler::HostedPumpRestore::ChildWorkReady { .. }))
        {
            if !step.ran_child() {
                return QueuedCallbackProgress::AwaitingLocalChild;
            }
            row.child_step = Some(step);
            trace_queued_callback(6, selector.claim.index, row.sequence);
            return QueuedCallbackProgress::RecordedStep;
        }
    }
    if step.ran_child() {
        return QueuedCallbackProgress::Fault(
            orphaned(selector.claim, OrphanStage::ChildStep, step));
    }
    QueuedCallbackProgress::Blocked
}

pub(crate) unsafe fn unsettled_queued_callback() -> bool {
    let rows = &*core::ptr::addr_of!(CLAIMS);
    queued_callback_rows_unsettled(row_occupancies(rows), |sequence| rows.iter().flatten()
        .any(|row| row.sequence == sequence && waits_on_quarantined_file(row)))
}

/// Read-only census after Hook completion. A retired queue row means its callback return was
/// acknowledged; a retained row reports its exact generation and physical Reply.
pub(crate) unsafe fn trace_connect_callback_rows() {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 12 { return; }
    let rows = &*core::ptr::addr_of!(CLAIMS);
    print_str(b"[connect-callback-count] rows=");
    print_u64(rows.iter().flatten().count() as u64);
    print_str(b"\n");
    for (index, row) in rows.iter().enumerate().filter_map(|(index, slot)|
        slot.as_ref().map(|row| (index, row)))
    {
        let physical = row.continuation.parked().and_then(|pump| pump.child_work_identity());
        print_str(b"[connect-callback-row] index/sequence/pump/step/resuming/tcb/reply/retries=");
        print_u64(index as u64); print_str(b"/");
        print_u64(row.sequence); print_str(b"/");
        print_u64(u64::from(row.continuation.parked().is_some())); print_str(b"/");
        print_u64(u64::from(row.child_step.is_some())); print_str(b"/");
        print_u64(u64::from(row.continuation.is_resuming())); print_str(b"/");
        print_u64(physical.map_or(0, |identity| identity.tcb)); print_str(b"/");
        print_u64(physical.map_or(0, |identity| identity.reply_cap)); print_str(b"/");
        print_u64(row.idle_retries); print_str(b"\n");
    }
}

/// A newer occupied row, quarantined or not, is physically nested above this one.
fn newer_row_fences(rows: &[Option<Row>], row: &Row) -> bool {
    queued_callback_row_fenced(
        rows.iter().flatten().map(|other| (other.sequence, other.continuation.occupancy())),
        row.sequence,
    )
}

fn same_selector(row: &Row, selector: QueuedCallbackSelector) -> bool {
    selector.claim.owns(row)
        && row.continuation.parked().and_then(|pump| pump.child_work_identity())
            == Some(selector.physical)
}

unsafe fn retain_result(
    selector: QueuedCallbackSelector, mut pump: component_scheduler::HostedPumpRestore,
) -> QueuedCallbackProgress {
    if matches!(pump, component_scheduler::HostedPumpRestore::ChildWorkQuarantined { .. }) {
        return quarantine(selector, pump, QuarantineCause::ChildIndeterminate);
    }
    // Put back Parked, a pump the root can never select or drive would own the root for good.
    if let Some(cause) = QuarantineCause::undrivable(&pump) {
        pump.trace_queued_callback_returned(selector.claim.sequence);
        if matches!(cause, QuarantineCause::Unresumable) {
            trace_unresumable_pump(&pump);
        }
        return quarantine(selector, pump, cause);
    }
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
        .get_mut(selector.claim.index).and_then(Option::as_mut)
    {
        if selector.claim.owns(row) {
            let progress = match &pump {
                component_scheduler::HostedPumpRestore::ChildWorkReady { .. } =>
                    QueuedCallbackProgress::NeedsChild,
                _ => QueuedCallbackProgress::PendingRestore,
            };
            match row.continuation.settle_resume(pump) {
                Ok(()) => return progress,
                Err(returned) => pump = returned,
            }
        }
    }
    QueuedCallbackProgress::Fault(orphaned(selector.claim, OrphanStage::ResumeResult, pump))
}

/// Distinguish an uncertain physical refusal from a completed pump that lost its queue
/// terminal. The existing quarantine receipt names the claim but not the returned variant.
fn trace_unresumable_pump(pump: &component_scheduler::HostedPumpRestore) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 8 { return; }
    use component_scheduler::HostedPumpRestore as Restore;
    let variant: &[u8] = match pump {
        Restore::Restored(_) => b"restored",
        Restore::Unattributed(_) => b"unattributed",
        Restore::WallRetained { .. } => b"wall-retained",
        Restore::ChildWorkReady { .. } => b"child-ready",
        Restore::ChildWorkQuarantined { .. } => b"child-quarantined",
        Restore::ChildWorkPending(_) => b"child-pending",
        Restore::Retained { .. } => b"retained",
        Restore::SchedulerYieldRetained(_) => b"scheduler-yield",
        Restore::ParkedDispatchWait(_) => b"dispatch-wait",
        Restore::NestedAcknowledgedWait(_) => b"nested-wait",
    };
    print_str(b"[queued-callback-unresumable] variant=");
    print_str(variant);
    print_str(b" refusal=");
    print_str(unsafe { pump.retry_refusal_owner() }.label());
    print_str(b"\n");
}

/// Retain the resume's own result in its row for good. The selector is the identity the root
/// authenticated for this resume; it stays with the pump as the row's permanent witness. Only
/// the claim's resuming row takes it; anything else is an orphan, a named stop.
unsafe fn quarantine(
    selector: QueuedCallbackSelector, mut pump: component_scheduler::HostedPumpRestore,
    cause: QuarantineCause,
) -> QueuedCallbackProgress {
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
        .get_mut(selector.claim.index).and_then(Option::as_mut)
    {
        if selector.claim.owns(row) {
            match row.continuation.quarantine_resume(pump, Some(selector.physical)) {
                Ok(()) => {
                    note_row_quarantined(selector.claim, Some(selector.physical), cause);
                    return QueuedCallbackProgress::Quarantined;
                }
                Err(returned) => pump = returned,
            }
        }
    }
    QueuedCallbackProgress::Fault(orphaned(selector.claim, OrphanStage::Quarantine, pump))
}

/// An orphan found at `stage`: its receipt, then the fault that stops the loop.
fn orphaned<T>(claim: QueuedCallbackClaim, stage: OrphanStage, orphan: T) -> QueueFault {
    trace_queued_callback_orphan(claim.index, Some(claim.sequence), stage);
    retain_orphan(orphan);
    QueueFault::Orphaned(stage)
}

/// Bounded receipt for a retained pump or child step that lost its row.
fn trace_queued_callback_orphan(index: usize, sequence: Option<u64>, stage: OrphanStage) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 8 { return; }
    print_str(b"[queued-callback-orphaned] claim=");
    print_u64(index as u64);
    print_str(b" seq=");
    match sequence {
        Some(sequence) => print_u64(sequence),
        None => print_str(b"none"),
    }
    print_str(b" stage="); print_str(stage.name());
    print_str(b"\n");
}

/// Bounded receipt for each queue row that enters quarantine: its exact claim generation, the
/// dispatch and Reply its resume was authenticated against (none for a first entry the root
/// never authenticated), and why it can never retire.
fn trace_queued_callback_quarantine(
    claim: QueuedCallbackClaim,
    physical: Option<component_scheduler::ChildWorkPhysicalIdentity>,
    cause: QuarantineCause,
) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 32 { return; }
    print_str(b"[queued-callback-quarantine] claim=");
    print_u64(claim.index as u64);
    print_str(b" seq="); print_u64(claim.sequence);
    match physical {
        Some(physical) => {
            let dispatch = physical.dispatch;
            print_str(b" lane="); print_u64(u64::from(dispatch.lane().index));
            print_str(b" generation="); print_u64(dispatch.lane().generation);
            print_str(b" epoch="); print_u64(dispatch.epoch());
            print_str(b" reply="); print_u64(physical.reply_cap);
        }
        None => print_str(b" witness=none"),
    }
    print_str(b" cause="); print_str(cause.name());
    if let QuarantineCause::Unbound(check) = cause {
        print_str(b" check="); print_str(check.name());
    }
    print_str(b"\n");
}

/// The exact claim `owner` names was quarantined. Claim-keyed like its retirement watch: the
/// root turn that parked on it ends, while the row itself stays retained.
pub(crate) unsafe fn queued_callback_claim_quarantined(owner: QueuedCallbackSelector) -> bool {
    (&*core::ptr::addr_of!(CLAIMS)).get(owner.claim.index).and_then(Option::as_ref)
        .is_some_and(|row| owner.claim.owns(row)
            && row.continuation.occupancy() == QueuedCallbackOccupancy::Quarantined)
}

unsafe fn terminal_physical_bound(
    selector: QueuedCallbackSelector, inst: DriverInstance,
) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let Some(domain) = instance_domain_identity(inst) else { return false; };
    let Ok(source) = runtime::physical_source(selector.physical.route) else { return false; };
    inst.hosted_domain_id == selector.claim.key.domain_id
        && inst.hosted_domain_cookie == selector.claim.key.domain_cookie
        && inst.tcb == selector.physical.tcb && inst.pml4 == selector.physical.pml4
        && inst.exec_shared_va == selector.physical.shared_va
        && hosted_ingress_sources::primary_route(selector.claim.index)
            == Some(selector.physical.route)
        && source.domain == runtime::PhysicalDomain::Hosted(domain)
        && source.kind == runtime::PhysicalSourceKind::Primary
        && source.tcb == selector.physical.tcb && source.pml4 == selector.physical.pml4
}

/// The resumed callback returned. Its terminal retires the row only through local checks and
/// the ring's one-use ACK. A refusal of any of them is final: it quarantines the row with the
/// returned pump and names the refusal (#652).
unsafe fn finish_returned_callback(
    selector: QueuedCallbackSelector, pr: crate::spawn_hosts::PumpResult,
) -> QueuedCallbackProgress {
    let index = selector.claim.index;
    let Some(inst) = instance(index) else {
        return refuse_terminal(selector, pr, TerminalRefusal::InstanceGone);
    };
    if !terminal_physical_bound(selector, inst) {
        return refuse_terminal(selector, pr, TerminalRefusal::PhysicalUnbound);
    }
    if pr.reply_cap == 0 || !pr.completed {
        return refuse_terminal(selector, pr, TerminalRefusal::IncompleteReturn);
    }
    let shared = inst.exec_shared_va;
    let status = read_volatile((shared + SH_REQ_STATUS) as *const i32);
    let ndis = (&*core::ptr::addr_of!(CLAIMS)).get(index)
        .and_then(Option::as_ref).and_then(|row| row.ndis);
    if status != STATUS_SUCCESS {
        if let Some(dispatch) = ndis {
            mark_hosted_provider_ndis_work_item_dispatch_indeterminate(dispatch);
        }
        if let Err(refusal) = acknowledge_resumed_return(selector) {
            return refuse_terminal(selector, pr, refusal);
        }
        register_instance_ready(index, false);
        return QueuedCallbackProgress::TerminalFailure(status);
    }
    if let Some(dispatch) = ndis {
        if !complete_hosted_provider_ndis_work_item_dispatch(dispatch) {
            return refuse_terminal(selector, pr, TerminalRefusal::NdisRefused);
        }
        if let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
            .get_mut(index).and_then(Option::as_mut)
        {
            row.ndis = None;
        }
    }
    if let Err(refusal) = acknowledge_resumed_return(selector) {
        return refuse_terminal(selector, pr, refusal);
    }
    let total = read_volatile((shared + SH_WORK_QUEUE_DRAINED) as *const u64);
    write_volatile((shared + SH_WORK_QUEUE_DRAINED) as *mut u64,
        total.saturating_add(1));
    QueuedCallbackProgress::Completed
}

unsafe fn refuse_terminal(
    selector: QueuedCallbackSelector, pr: crate::spawn_hosts::PumpResult,
    refusal: TerminalRefusal,
) -> QueuedCallbackProgress {
    register_instance_ready(selector.claim.index, false);
    quarantine(selector, component_scheduler::HostedPumpRestore::Restored(pr),
        QuarantineCause::Terminal(refusal))
}

/// Put a step that did not run back into its exact resuming row, with its recorded child step,
/// and report `progress`. A row that no longer takes it is an orphan, a named stop.
unsafe fn restore_unrun_step(
    selector: QueuedCallbackSelector,
    unrun: component_scheduler::ProviderPumpStep,
    progress: QueuedCallbackProgress,
) -> QueuedCallbackProgress {
    let component_scheduler::ProviderPumpStep { mut pump, step } = unrun;
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
        .get_mut(selector.claim.index).and_then(Option::as_mut)
    {
        if selector.claim.owns(row) && row.child_step.is_none() {
            match row.continuation.settle_resume(pump) {
                Ok(()) => {
                    row.child_step = step;
                    return progress;
                }
                Err(returned) => pump = returned,
            }
        }
    }
    QueuedCallbackProgress::Fault(orphaned(selector.claim, OrphanStage::ResumeStep, (pump, step)))
}

/// Run only the already-sealed child receipt, or retry one certified no-effects restore.
/// The root must have settled every generic File owner newer than this queue claim first.
pub(crate) unsafe fn resume_queued_callback_after_file_settlement(
    selector: QueuedCallbackSelector,
) -> QueuedCallbackProgress {
    let index = selector.claim.index;
    let (floor, has_step, retry, awaits_root_service, chain) = {
        let rows = &*core::ptr::addr_of!(CLAIMS);
        let Some(row) = rows.get(index).and_then(Option::as_ref) else {
            return QueuedCallbackProgress::Blocked;
        };
        if !same_selector(row, selector)
            || exact_physical_identity(index, row) != Ok(selector.physical)
            || newer_row_fences(rows, row)
        { return QueuedCallbackProgress::Blocked; }
        let parked = row.continuation.parked();
        let retry = parked
            .is_some_and(component_scheduler::HostedPumpRestore::retryable_continuation);
        let awaits_root_service = parked
            .is_some_and(component_scheduler::HostedPumpRestore::awaits_root_service);
        let chain = parked.and_then(component_scheduler::HostedPumpRestore::chain_parent);
        (row.file_floor, row.child_step.is_some(), retry, awaits_root_service, chain)
    };
    if crate::driver_launch::generic_file_pump_fences_after(floor) {
        return QueuedCallbackProgress::InnerFilePending;
    }
    if retry && has_step { return QueuedCallbackProgress::Blocked; }
    if !has_step && !retry { return QueuedCallbackProgress::AwaitingLocalChild; }
    // A driver-turn member's yield still owes root's scheduler service: no member turn can
    // move it until root's queued-callback park runs that service (#382 C').
    if retry && awaits_root_service { return QueuedCallbackProgress::AwaitingRootService; }
    if !component_scheduler::settle_chain_on_root(chain) {
        return QueuedCallbackProgress::AwaitingRootService;
    }
    let (pump, step) = {
        let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
            .get_mut(index).and_then(Option::as_mut)
            .filter(|row| same_selector(row, selector)) else {
            return QueuedCallbackProgress::Blocked;
        };
        let Some(pump) = row.continuation.begin_resume() else {
            return QueuedCallbackProgress::Blocked;
        };
        (pump, row.child_step.take())
    };
    // The provider step runs on a driver-turn member, never on root's stack (#382 T3).
    let step = if retry {
        None
    } else {
        let Some(step) = step else { return retain_result(selector, pump); };
        Some(step)
    };
    use crate::service_sec_image::ProviderPumpStepTurn as StepTurn;
    let next = match crate::service_sec_image::run_queued_callback_step_turn(
        component_scheduler::ProviderPumpStep { pump, step },
    ) {
        StepTurn::Ran(Ok(next)) => next,
        StepTurn::Ran(Err((pump, step))) => {
            return restore_unrun_step(selector,
                component_scheduler::ProviderPumpStep { pump, step: Some(step) },
                QueuedCallbackProgress::Blocked);
        }
        StepTurn::NoMember(unrun) =>
            return restore_unrun_step(selector, unrun, QueuedCallbackProgress::AwaitingMember),
        StepTurn::Refused(unrun) =>
            return restore_unrun_step(selector, unrun, QueuedCallbackProgress::Blocked),
        // The member keeps the pump with its kept run: the row stays resuming.
        StepTurn::Lost => return QueuedCallbackProgress::Blocked,
    };
    let same_yield = retry && (next.awaits_root_service() || matches!(next,
        component_scheduler::HostedPumpRestore::SchedulerYieldRetained(_)));
    let progress = match next {
        component_scheduler::HostedPumpRestore::Restored(pr) =>
            finish_returned_callback(selector, pr),
        retained => retain_result(selector, retained),
    };
    note_idle_retry(selector, same_yield);
    progress
}

/// Whether the selector's parked row holds a member's scheduler yield still owed root's
/// service (#382 C'): retrying it before root's next event or work only yields again.
pub(crate) unsafe fn queued_callback_awaits_root_service(selector: QueuedCallbackSelector) -> bool {
    (&*core::ptr::addr_of!(CLAIMS)).get(selector.claim.index).and_then(Option::as_ref)
        .filter(|row| same_selector(row, selector))
        .and_then(|row| row.continuation.parked())
        .is_some_and(component_scheduler::HostedPumpRestore::awaits_root_service)
}

/// The first member-owed yield of this exact claim gets one completed root service even if
/// its sample is empty. A retry that returned to a scheduler yield has `idle_retries > 0` and
/// must await an event or work instead of self-waking on another empty service.
pub(crate) unsafe fn queued_callback_first_owed_service(
    selector: QueuedCallbackSelector,
) -> bool {
    (&*core::ptr::addr_of!(CLAIMS)).get(selector.claim.index).and_then(Option::as_ref)
        .filter(|row| same_selector(row, selector) && row.idle_retries == 0)
        .and_then(|row| row.continuation.parked())
        .is_some_and(component_scheduler::HostedPumpRestore::awaits_root_service)
}

/// Keep an ACKed notification with its exact live claim until a completed root service.
/// Repeated notifications for the same physical claim coalesce while service is refused;
/// a refreshed Reply supersedes a stale physical credit without transferring authority.
pub(crate) unsafe fn record_queued_callback_notification(
    selector: QueuedCallbackSelector,
) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
        .get_mut(selector.claim.index).and_then(Option::as_mut)
        .filter(|row| same_selector(row, selector)) else { return false; };
    row.notification_credit = Some(selector);
    true
}

/// The row owns its one-use credit: a different claim, physical Reply, or refused scheduler
/// service cannot consume it, and retirement drops it with the row.
pub(crate) unsafe fn take_queued_callback_notification_credit(
    selector: QueuedCallbackSelector, service_completed: bool,
) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
        .get_mut(selector.claim.index).and_then(Option::as_mut)
        .filter(|row| same_selector(row, selector)) else { return false; };
    nt_component_suspension::take_queued_callback_notification_credit(
        &mut row.notification_credit, &selector, service_completed)
}

/// The ingress event was received before this pass's consumed marker was set. The receipt
/// names the exact queued turn that saw it, without granting a scheduler epoch or reusing it.
pub(crate) fn trace_pre_serviced_queued_notification(
    selector: QueuedCallbackSelector,
    badge: u64, rescan: bool, consumed_before: bool, consumed_after: bool,
) {
    static MATCHED: AtomicU64 = AtomicU64::new(0);
    let n = MATCHED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 64 && !n.is_power_of_two() { return; }
    let identity = selector.diagnostic_identity();
    print_str(b"[queued-event-consumed] n/index/sequence/reply/lane/lane-gen/dispatch-epoch/badge/timer/rescan/before/after/fresh-before/fresh-after=");
    for value in [n, identity[0], identity[1], identity[9], identity[6], identity[7],
        identity[8], badge, u64::from(crate::badge_has_delay_timer(badge)),
        u64::from(rescan), u64::from(consumed_before), u64::from(consumed_after),
        u64::from(!consumed_before), u64::from(!consumed_after)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// Bounded receipt for the exact root service decision, including row state after credit.
pub(crate) unsafe fn trace_queued_callback_service_decision(
    selector: QueuedCallbackSelector, completed: bool, fresh_event: bool,
    worked: bool, first_owed: bool, advanced: bool,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() { return; }
    let row = (&*core::ptr::addr_of!(CLAIMS)).get(selector.claim.index)
        .and_then(Option::as_ref).filter(|row| same_selector(row, selector));
    let awaits = row.and_then(|row| row.continuation.parked())
        .is_some_and(component_scheduler::HostedPumpRestore::awaits_root_service);
    let identity = selector.diagnostic_identity();
    let route = selector.wait_owner().0.badge();
    let action = match row.and_then(|row| row.continuation.parked().map(|pump| (row, pump))) {
        Some((row, component_scheduler::HostedPumpRestore::ChildWorkReady { .. }))
            if row.child_step.is_some() => 2,
        Some((_, component_scheduler::HostedPumpRestore::ChildWorkReady { .. })) => 1,
        Some((_, pump)) if pump.retryable_continuation() => 3,
        _ => 0,
    };
    print_str(b"[queued-service-decision] n/index/sequence/reply/epoch/awaits/retries/completed/fresh/worked/first/advanced/route/action/domain/cookie/head/item/lane/lane-gen/dispatch-epoch=");
    for value in [n, identity[0], identity[1], identity[9],
        component_scheduler::scheduler_service_epoch(), u64::from(awaits),
        row.map_or(0, |row| row.idle_retries), u64::from(completed),
        u64::from(fresh_event), u64::from(worked), u64::from(first_owed),
        u64::from(advanced), route, action, identity[2], identity[3], identity[4],
        identity[5], identity[6], identity[7], identity[8]] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// Count a retry turn that ended in the same scheduler yield; any other end resets the count.
/// Past [`IDLE_RETRY_STALL`] the row reports a parked idle stall, bounded to the first eight
/// and then powers of two (#382 C').
unsafe fn note_idle_retry(selector: QueuedCallbackSelector, same_yield: bool) {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(CLAIMS))
        .get_mut(selector.claim.index).and_then(Option::as_mut)
        .filter(|row| selector.claim.owns(row)) else { return };
    row.idle_retries = if same_yield { row.idle_retries.saturating_add(1) } else { 0 };
    if row.idle_retries <= IDLE_RETRY_STALL { return; }
    let over = row.idle_retries - IDLE_RETRY_STALL;
    if over > 8 && !over.is_power_of_two() { return; }
    let route = row.continuation.parked()
        .and_then(|pump| pump.child_work_identity())
        .map_or(0, |identity| identity.route.badge());
    print_str(b"[executor-turn] parked-idle-stall route=");
    print_u64(route);
    print_str(b" wait=idle retries=");
    print_u64(row.idle_retries);
    print_str(b"\n");
}
