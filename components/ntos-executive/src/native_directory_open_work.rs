//! Retained native directory syscalls across exact Object Manager completion.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_address_space::copy::MemoryCopyFailure;
use nt_process::native_handle::{NativeHandleCaller, NativeThreadProcessReference};

use crate::exec_handler::directory_object::{DirectoryPublishProgress, ReservedDirectoryObjectOpen};
use crate::answer_retry_gate::RetryGate;
use crate::*;

const RETRY_100NS: u64 = 1_000_000;
const REPLY_ACK_RETRY_100NS: u64 = 10_000_000;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const MAX_PENDING_NATIVE_DIRECTORY_OPEN: usize = 64;
/// #744 receipts cover only abnormal or slow opens; past this cap, power-of-two samples.
const TRACE_SAMPLE_CAP: u64 = 256;
/// A healthy boot parks many opens; only the first few parks are receipted, for context.
const PARK_TRACE_CAP: u64 = 16;
/// An open still retained this long after its park is slow: its stalls and its terminal
/// transition are receipted. A healthy open finishes within a retry or two (100 ms each).
const SLOW_100NS: u64 = 10_000_000;

enum Phase {
    Start,
    CanonicalPending,
    LocalCommit,
    Copyout,
    Publish,
    InvalidateOutput { status: u32, cleanup_done: bool },
    Rollback,
    QuarantinedRollback,
    ReplyReady(u32),
    ReplyIndeterminate,
    Quarantined,
    Done,
}

impl Phase {
    const fn code(&self) -> u64 {
        match self {
            Phase::Start => 0,
            Phase::CanonicalPending => 1,
            Phase::LocalCommit => 2,
            Phase::Copyout => 3,
            Phase::Publish => 4,
            Phase::InvalidateOutput { .. } => 5,
            Phase::Rollback => 6,
            Phase::QuarantinedRollback => 7,
            Phase::ReplyReady(_) => 8,
            Phase::ReplyIndeterminate => 9,
            Phase::Quarantined => 10,
            Phase::Done => 11,
        }
    }

    const fn status(&self) -> u32 {
        match self {
            Phase::ReplyReady(status) | Phase::InvalidateOutput { status, .. } => *status,
            _ => 0,
        }
    }
}

/// The native syscall has no visible handle until its checked output copy succeeds.
/// Its original Reply and process/thread generation remain owned across every wait.
pub(crate) struct PendingNativeDirectoryOpen {
    reserved: ReservedDirectoryObjectOpen,
    reference: NativeThreadProcessReference,
    caller: NativeHandleCaller,
    pi: usize,
    tid: u64,
    badge: u64,
    output: u64,
    reply: u64,
    abandoned: bool,
    phase: Phase,
    /// Redrive passes that left the phase unchanged; sampled by the #744 receipt.
    stalls: u64,
    /// Monotonic time of the park, for the #744 slow-open receipt.
    parked_at_100ns: u64,
}

impl PendingNativeDirectoryOpen {
    pub(crate) fn new(
        reserved: ReservedDirectoryObjectOpen,
        reference: NativeThreadProcessReference,
        caller: NativeHandleCaller,
        pi: usize,
        tid: u64,
        badge: u64,
        output: u64,
    ) -> Self {
        Self { reserved, reference, caller, pi, tid, badge, output, reply: 0,
            abandoned: false, phase: Phase::Start, stalls: 0,
            parked_at_100ns: 0 }
    }
}

static mut PENDING: Vec<PendingNativeDirectoryOpen> = Vec::new();
static mut SELECTED: *mut PendingNativeDirectoryOpen = core::ptr::null_mut();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static RETRY: RetryGate = RetryGate::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);
static TRACE_SAMPLES: AtomicU64 = AtomicU64::new(0);
static PARK_SAMPLES: AtomicU64 = AtomicU64::new(0);
static PARKED: AtomicU64 = AtomicU64::new(0);
static DELIVERED: AtomicU64 = AtomicU64::new(0);
static SLOW_DELIVERED: AtomicU64 = AtomicU64::new(0);
static INDETERMINATE: AtomicU64 = AtomicU64::new(0);
static QUARANTINED: AtomicU64 = AtomicU64::new(0);
static ABANDONED: AtomicU64 = AtomicU64::new(0);

/// #744: where a retained open finished, was quarantined or delivered its Reply. Codes:
/// 0 start, 1 canonical-pending, 2 local-commit, 3 copyout, 4 publish, 5 invalidate-output,
/// 6 rollback, 7 quarantined-rollback, 8 reply-ready, 9 reply-indeterminate, 10 quarantined,
/// 11 done. ReplyReady to Done is a delivered Reply; to Quarantined, an undelivered one.
unsafe fn print_outcome(work: &PendingNativeDirectoryOpen, site: &[u8], from: u64) {
    let sample = TRACE_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > TRACE_SAMPLE_CAP && !sample.is_power_of_two() {
        return;
    }
    print_fields(work, site, from, sample);
}

unsafe fn print_fields(work: &PendingNativeDirectoryOpen, site: &[u8], from: u64, sample: u64) {
    print_str(b"[native-directory-open] site=");
    print_str(site);
    print_str(b" sample/pi/tid/wait-owner-badge/reply/handle/abandoned/from/to/status/hosted-reply/stalls/age-ms=");
    for value in [sample, work.pi as u64, work.tid, work.badge, work.reply,
        work.reserved.value(), u64::from(work.abandoned), from, work.phase.code(),
        u64::from(work.phase.status()),
        u64::from(work.reply != 0
            && spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(work.reply)),
        work.stalls, age_100ns(work) / 10_000]
    {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

fn age_100ns(work: &PendingNativeDirectoryOpen) -> u64 {
    monotonic_time_100ns().saturating_sub(work.parked_at_100ns)
}

fn slow(work: &PendingNativeDirectoryOpen) -> bool {
    age_100ns(work) >= SLOW_100NS
}

/// Phases off the healthy path: each entry is receipted whatever the open's age.
const fn abnormal(phase: &Phase) -> bool {
    matches!(phase, Phase::InvalidateOutput { .. } | Phase::Rollback
        | Phase::QuarantinedRollback | Phase::ReplyIndeterminate | Phase::Quarantined)
}

/// A healthy open that delivers its Reply promptly is counted, not printed.
unsafe fn trace_phase_change(work: &PendingNativeDirectoryOpen, from: u64) {
    let to = work.phase.code();
    if to == from {
        return;
    }
    match work.phase {
        // An abandoned caller's Reply was cancelled, not delivered; abandonment has its receipt.
        Phase::Done if work.abandoned => print_outcome(work, b"abandoned-done", from),
        Phase::Done if from == Phase::ReplyIndeterminate.code() || slow(work) => {
            DELIVERED.fetch_add(1, Ordering::Relaxed);
            SLOW_DELIVERED.fetch_add(1, Ordering::Relaxed);
            print_outcome(work, b"delivered-late", from);
        }
        Phase::Done => {
            if from == Phase::ReplyReady(0).code() {
                DELIVERED.fetch_add(1, Ordering::Relaxed);
            }
        }
        Phase::ReplyIndeterminate => {
            INDETERMINATE.fetch_add(1, Ordering::Relaxed);
            print_outcome(work, b"indeterminate", from);
        }
        Phase::Quarantined | Phase::QuarantinedRollback => {
            QUARANTINED.fetch_add(1, Ordering::Relaxed);
            print_outcome(work, b"quarantined", from);
        }
        _ if abnormal(&work.phase) => print_outcome(work, b"abnormal", from),
        _ if slow(work) => print_outcome(work, b"slow-step", from),
        _ => {}
    }
}

/// A retained open that stops progressing (a Copyout retry, a pending canonical poll or an
/// unacknowledged Reply) is sampled at power-of-two stall counts once it is slow.
unsafe fn trace_stalled_step(work: &PendingNativeDirectoryOpen) {
    if slow(work) && work.stalls.is_power_of_two() {
        print_outcome(work, b"stalled", work.phase.code());
    }
}

unsafe fn trace_park(work: &PendingNativeDirectoryOpen) {
    PARKED.fetch_add(1, Ordering::Relaxed);
    let sample = PARK_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample <= PARK_TRACE_CAP {
        print_fields(work, b"park", work.phase.code(), sample);
    }
}

/// Periodic census: the boot-wide counts and each still-retained open's caller and phase.
pub(crate) unsafe fn print_census() {
    print_str(b"[census] native-directory-open parked/delivered/delivered-late/indeterminate/quarantined/abandoned/retained=");
    let queue = &*core::ptr::addr_of!(PENDING);
    for value in [PARKED.load(Ordering::Relaxed), DELIVERED.load(Ordering::Relaxed),
        SLOW_DELIVERED.load(Ordering::Relaxed), INDETERMINATE.load(Ordering::Relaxed),
        QUARANTINED.load(Ordering::Relaxed), ABANDONED.load(Ordering::Relaxed),
        queue.len() as u64]
    {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
    for work in queue.iter().filter(|work| !matches!(work.phase, Phase::Done)).take(8) {
        print_fields(work, b"census-retained", work.phase.code(), 0);
    }
}

pub(crate) fn occupied() -> bool {
    ACTIVE.load(Ordering::Acquire)
        || unsafe { !(&*core::ptr::addr_of!(PENDING)).is_empty() }
}

/// Thread teardown changes transport ownership only when cancellation is proven. The
/// canonical transaction and captured Ps references remain in the retained work until
/// terminal cleanup, even if the original Reply can no longer be sent.
pub(crate) unsafe fn abandon_thread(tid: u64) {
    let selected = *core::ptr::addr_of!(SELECTED);
    if !selected.is_null() && (*selected).tid == tid {
        abandon_one(&mut *selected);
    }
    for work in (&mut *core::ptr::addr_of_mut!(PENDING)).iter_mut().filter(|work| work.tid == tid) {
        abandon_one(work);
    }
}

unsafe fn abandon_one(work: &mut PendingNativeDirectoryOpen) {
    work.abandoned = true;
    if work.reply != 0 && cancel_parked_reply_transport(work.reply) {
        release_reply_pool_cap(work.reply);
        work.reply = 0;
    }
    ABANDONED.fetch_add(1, Ordering::Relaxed);
    print_outcome(work, b"abandon", work.phase.code());
    RETRY.wake(monotonic_time_100ns());
}

/// Move an already reserved syscall into the Reply pool before any canonical effect.
/// Failure here is definite and leaves the ordinary syscall Reply available.
pub(crate) unsafe fn park(
    handler: &mut ExecNtHandler,
    mut work: PendingNativeDirectoryOpen,
) -> Result<(), u32> {
    let _durable = allocator::enter_durable();
    let detached = usize::from(ACTIVE.load(Ordering::Acquire));
    let queue = &mut *core::ptr::addr_of_mut!(PENDING);
    if queue.len().saturating_add(detached) >= MAX_PENDING_NATIVE_DIRECTORY_OPEN
        || queue.try_reserve(1 + detached).is_err()
    {
        assert!(handler.abort_reserved_provider_directory_object(&mut work.reserved));
        work.reference.release(&mut handler.pm)
            .expect("unsubmitted native directory requestor reference");
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let Some(reply_park) = root_reply_park::RootReplyPark::prepare() else {
        assert!(handler.abort_reserved_provider_directory_object(&mut work.reserved));
        work.reference.release(&mut handler.pm)
            .expect("unsubmitted native directory requestor reference");
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    assert_ne!(reply, 0);
    work.reply = reply;
    work.parked_at_100ns = monotonic_time_100ns();
    trace_park(&work);
    let idle = next_deadline().is_none();
    (&mut *core::ptr::addr_of_mut!(PENDING)).push(work);
    reply_park.commit();
    thread_wait_state_park_badge_waiting(handler, (&*core::ptr::addr_of!(PENDING))
        .last().expect("parked native directory operation").badge);
    RETRY.request_added(monotonic_time_100ns(), idle);
    crate::service_sec_image::rearm_registered_active_delay_timer();
    Ok(())
}

unsafe fn settle_abandoned_reply(
    handler: &mut ExecNtHandler,
    work: &mut PendingNativeDirectoryOpen,
) -> bool {
    if work.reply != 0 {
        if !spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(work.reply) {
            // A private Reply has no hosted ACK census. Its failed cancellation is uncertain;
            // retain the cap/reference without periodic polling or a second send.
            work.phase = Phase::Quarantined;
            return false;
        }
        if !matches!(spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(
                work.reply), Ok(true))
        {
            work.phase = Phase::ReplyIndeterminate;
            return false;
        }
        release_reply_pool_cap(work.reply);
        work.reply = 0;
    }
    thread_wait_state_clear_badge_ready(handler, work.badge);
    work.phase = if work.reference.release(&mut handler.pm).is_ok() {
        Phase::Done
    } else { Phase::Quarantined };
    true
}

unsafe fn step(handler: &mut ExecNtHandler, work: &mut PendingNativeDirectoryOpen) -> bool {
    if work.abandoned {
        match work.phase {
            Phase::Start => {
                work.phase = if handler.abort_reserved_provider_directory_object(&mut work.reserved) {
                    Phase::ReplyReady(nt_process::STATUS_INVALID_HANDLE)
                } else { Phase::Quarantined };
                return true;
            }
            Phase::CanonicalPending => {
                if work.reserved.canonical_retry_without_effect() {
                    work.phase = if handler.abort_reserved_provider_directory_object(
                        &mut work.reserved,
                    ) {
                        Phase::ReplyReady(nt_process::STATUS_INVALID_HANDLE)
                    } else { Phase::Quarantined };
                    return true;
                }
                work.phase = match handler.canonical_poll_directory_object(&mut work.reserved) {
                    DirectoryPublishProgress::Pending => return false,
                    DirectoryPublishProgress::Failed(status) => {
                        if work.pi == 0 {
                            print_str(b"[native-directory-denied] stage=abandoned-canonical-poll status=0x");
                            print_hex(status); print_str(b"\n");
                        }
                        Phase::ReplyReady(status)
                    },
                    DirectoryPublishProgress::Ready(_) => {
                        match handler.rollback_unpublished_directory_open(
                            &mut work.reserved, nt_process::STATUS_INVALID_HANDLE) {
                            DirectoryPublishProgress::Pending => Phase::Rollback,
                            DirectoryPublishProgress::Failed(status) => Phase::ReplyReady(status),
                            DirectoryPublishProgress::Ready(_) => Phase::Quarantined,
                        }
                    }
                };
                return true;
            }
            Phase::LocalCommit => {
                work.phase = match handler.rollback_unpublished_directory_open(
                    &mut work.reserved, nt_process::STATUS_INVALID_HANDLE) {
                    DirectoryPublishProgress::Pending => Phase::Rollback,
                    DirectoryPublishProgress::Failed(status) => {
                        if work.pi == 0 {
                            print_str(b"[native-directory-denied] stage=canonical-submit status=0x");
                            print_hex(status); print_str(b"\n");
                        }
                        Phase::ReplyReady(status)
                    },
                    DirectoryPublishProgress::Ready(_) => Phase::Quarantined,
                };
                return true;
            }
            Phase::Copyout | Phase::Publish => {
                // A prior checked write may have copied part or all of the numeric handle.
                // Closing the caller's Reply does not erase bytes in a still-live process.
                work.phase = match handler.rollback_unpublished_directory_open(
                    &mut work.reserved, nt_process::STATUS_INVALID_HANDLE) {
                    DirectoryPublishProgress::Pending => Phase::InvalidateOutput {
                        status: nt_process::STATUS_INVALID_HANDLE, cleanup_done: false,
                    },
                    DirectoryPublishProgress::Failed(status) => Phase::InvalidateOutput {
                        status, cleanup_done: true,
                    },
                    DirectoryPublishProgress::Ready(_) => Phase::QuarantinedRollback,
                };
                return true;
            }
            Phase::ReplyReady(_) | Phase::ReplyIndeterminate => {
                return settle_abandoned_reply(handler, work);
            }
            Phase::InvalidateOutput { .. } | Phase::Rollback | Phase::QuarantinedRollback
            | Phase::Quarantined | Phase::Done => {}
        }
    }
    match work.phase {
        Phase::Start => {
            if let Err(status) = work.reference.validate(&handler.pm) {
                work.phase = if handler.abort_reserved_provider_directory_object(&mut work.reserved) {
                    Phase::ReplyReady(status)
                } else {
                    Phase::Quarantined
                };
            } else if let Err(status) = handler.pm.validate_native_handle_caller(work.caller) {
                work.phase = if handler.abort_reserved_provider_directory_object(&mut work.reserved) {
                    Phase::ReplyReady(status)
                } else {
                    // An uncertain native reservation cannot be recycled or replied as failed.
                    Phase::Quarantined
                };
            } else {
                work.phase = match handler.canonical_publish_directory_object(
                    &mut work.reserved, work.caller,
                ) {
                    DirectoryPublishProgress::Ready(_) => Phase::LocalCommit,
                    DirectoryPublishProgress::Pending => Phase::CanonicalPending,
                    DirectoryPublishProgress::Failed(status) => Phase::ReplyReady(status),
                };
            }
            true
        }
        Phase::CanonicalPending => {
            if work.reserved.canonical_retry_without_effect() {
                if let Err(status) = work.reference.validate(&handler.pm) {
                    work.phase = if handler.abort_reserved_provider_directory_object(
                        &mut work.reserved,
                    ) {
                        Phase::ReplyReady(status)
                    } else { Phase::Quarantined };
                    return true;
                }
            }
            work.phase = match handler.canonical_poll_directory_object(&mut work.reserved) {
                DirectoryPublishProgress::Ready(_) => Phase::LocalCommit,
                DirectoryPublishProgress::Pending => return false,
                DirectoryPublishProgress::Failed(status) => {
                    if work.pi == 0 {
                        print_str(b"[native-directory-denied] stage=canonical-poll status=0x");
                        print_hex(status); print_str(b"\n");
                    }
                    Phase::ReplyReady(status)
                },
            };
            true
        }
        Phase::LocalCommit => {
            work.phase = match handler.commit_directory_local(&mut work.reserved) {
                DirectoryPublishProgress::Ready(_) => Phase::Copyout,
                DirectoryPublishProgress::Pending => Phase::Rollback,
                DirectoryPublishProgress::Failed(status) => Phase::ReplyReady(status),
            };
            true
        }
        Phase::Copyout => {
            match handler.process_memory_write_checked(work.pi, work.output,
                &work.reserved.value().to_le_bytes()) {
                Ok(()) => work.phase = Phase::Publish,
                Err(MemoryCopyFailure::Retry(_)) => return false,
                Err(MemoryCopyFailure::UserFault(status)) => {
                    work.phase = match handler.rollback_unpublished_directory_open(
                        &mut work.reserved, status,
                    ) {
                        DirectoryPublishProgress::Ready(_) => Phase::QuarantinedRollback,
                        DirectoryPublishProgress::Pending => Phase::InvalidateOutput {
                            status, cleanup_done: false,
                        },
                        DirectoryPublishProgress::Failed(status) => Phase::InvalidateOutput {
                            status, cleanup_done: true,
                        },
                    };
                }
            }
            true
        }
        Phase::Publish => {
            work.phase = match handler.publish_directory_local(&mut work.reserved) {
                DirectoryPublishProgress::Ready(status) => Phase::ReplyReady(status),
                DirectoryPublishProgress::Pending => Phase::InvalidateOutput {
                    status: work.reserved.rollback_failure_status()
                        .unwrap_or(nt_process::STATUS_INVALID_HANDLE),
                    cleanup_done: false,
                },
                DirectoryPublishProgress::Failed(status) => Phase::InvalidateOutput {
                    status, cleanup_done: true,
                },
            };
            true
        }
        Phase::InvalidateOutput { status, cleanup_done } => {
            match handler.process_memory_write_checked(work.pi, work.output, &0u64.to_le_bytes()) {
                Ok(()) => {
                    work.phase = if cleanup_done { Phase::ReplyReady(status) } else { Phase::Rollback };
                    true
                }
                Err(MemoryCopyFailure::Retry(_)) => false,
                Err(MemoryCopyFailure::UserFault(_)) => {
                    // The copied handle value may still be visible. Keep the exact Reply and
                    // reservation quarantined instead of returning a failure with stale output.
                    work.phase = if cleanup_done {
                        Phase::Quarantined
                    } else { Phase::QuarantinedRollback };
                    false
                }
            }
        }
        Phase::QuarantinedRollback => {
            work.phase = match handler.canonical_poll_directory_object(&mut work.reserved) {
                DirectoryPublishProgress::Pending => return false,
                DirectoryPublishProgress::Ready(_) | DirectoryPublishProgress::Failed(_) => {
                    Phase::Quarantined
                }
            };
            true
        }
        Phase::Rollback => {
            work.phase = match handler.canonical_poll_directory_object(&mut work.reserved) {
                DirectoryPublishProgress::Ready(_) => Phase::Quarantined,
                DirectoryPublishProgress::Pending => return false,
                DirectoryPublishProgress::Failed(status) => Phase::ReplyReady(status),
            };
            true
        }
        Phase::ReplyReady(status) => {
            let delivered = reply_parked_syscall(work.reply, status as u64)
                || (spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(work.reply)
                    && matches!(spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(
                        work.reply), Ok(true)));
            if !delivered {
                work.phase = if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(work.reply) {
                    Phase::ReplyIndeterminate
                } else { Phase::Quarantined };
                return false;
            }
            release_reply_pool_cap(work.reply);
            thread_wait_state_clear_badge_ready(handler, work.badge);
            work.phase = if work.reference.release(&mut handler.pm).is_ok() {
                Phase::Done
            } else {
                // Reply is terminal, but the exact Ps reference could not retire. Keep its
                // owner row; a liveness check must never turn into an unsafe second release.
                Phase::Quarantined
            };
            true
        }
        Phase::ReplyIndeterminate => {
            if !spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(work.reply) {
                work.phase = Phase::Quarantined;
                return false;
            }
            if !matches!(spawn_hosts::shared_ingress::owner::runtime::finish_acknowledged_hosted_reply(
                    work.reply), Ok(true))
            {
                return false;
            }
            release_reply_pool_cap(work.reply);
            thread_wait_state_clear_badge_ready(handler, work.badge);
            work.phase = if work.reference.release(&mut handler.pm).is_ok() {
                Phase::Done
            } else { Phase::Quarantined };
            true
        }
        Phase::Quarantined | Phase::Done => false,
    }
}

/// Progress one exact retained operation at a safe service-loop boundary.
pub(crate) unsafe fn redrive(handler: &mut ExecNtHandler) -> bool {
    // Without a runnable retained open there is no retry deadline to compare, so the
    // clock is not read. The claimed pass below would find nothing to select either.
    let Some(retry) = next_deadline() else { return false; };
    if monotonic_time_100ns() < retry || ACTIVE.swap(true, Ordering::AcqRel) {
        return false;
    }
    let queue = &mut *core::ptr::addr_of_mut!(PENDING);
    let len = queue.len();
    if len == 0 {
        ACTIVE.store(false, Ordering::Release);
        return false;
    }
    let start = (CURSOR.fetch_add(1, Ordering::Relaxed) as usize) % len;
    let Some(index) = (0..len).map(|offset| (start + offset) % len).find(|&index|
        !matches!(queue[index].phase, Phase::Quarantined | Phase::Done)) else {
        ACTIVE.store(false, Ordering::Release);
        return false;
    };
    let mut work = queue.swap_remove(index);
    *core::ptr::addr_of_mut!(SELECTED) = &mut work;
    let mut progressed = false;
    let mut moved = false;
    for _ in 0..8 {
        let from = work.phase.code();
        let step_progressed = step(handler, &mut work);
        trace_phase_change(&work, from);
        moved = step_progressed;
        progressed |= step_progressed;
        if !step_progressed || matches!(work.phase, Phase::Quarantined | Phase::Done) {
            break;
        }
    }
    if !progressed {
        work.stalls = work.stalls.saturating_add(1);
        trace_stalled_step(&work);
    }
    *core::ptr::addr_of_mut!(SELECTED) = core::ptr::null_mut();
    let done = matches!(work.phase, Phase::Done);
    if !done {
        (&mut *core::ptr::addr_of_mut!(PENDING)).push(work);
        let queue = &*core::ptr::addr_of!(PENDING);
        let active = queue.iter().any(|row| !matches!(row.phase,
            Phase::ReplyIndeterminate | Phase::Quarantined | Phase::Done));
        let delay = if active { RETRY_100NS } else { REPLY_ACK_RETRY_100NS };
        RETRY.after_pass(monotonic_time_100ns(), moved, delay);
    }
    ACTIVE.store(false, Ordering::Release);
    progressed
}

/// An Object Manager request was answered; its owner need not wait for the retry.
pub(crate) fn object_answered(now: u64) {
    RETRY.wake(now);
}

pub(crate) fn next_deadline() -> Option<u64> {
    let runnable = unsafe { (&*core::ptr::addr_of!(PENDING)).iter().any(|work|
        !matches!(work.phase, Phase::Quarantined | Phase::Done)) };
    runnable.then(|| RETRY.deadline())
}

pub(crate) fn wake_due(now: u64) -> u64 {
    u64::from(next_deadline().is_some_and(|deadline| now >= deadline))
}
