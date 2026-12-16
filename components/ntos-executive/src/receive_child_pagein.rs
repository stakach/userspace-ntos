//! Root turns while an owned page-in holds the selected Receive child's Reply.
//!
//! The child's parent provider stays held, so the ordinary root maintenance, provider resume
//! and hosted delivery all remain excluded. A mounted routed READ completes through the native
//! block route: the storage provider's ISR and DPC publish the SCSI terminal, the native block
//! owner acknowledges it, and the mounted backend completes the File IRP. Each notification
//! runs exactly that chain and then the child's own page-in row; nothing else can reply, enter
//! the held provider or change the child's attachment.

use nt_user_host::receive_stop_receipt::ReceiveWakeRefusal;
use crate::*;

#[derive(Clone, Copy)]
pub(crate) enum DeferralRefusal {
    AddDeviceExclusive,
    QueuedCallbackExclusive,
    QueuedCallbackUnsettled,
    RegistryVolumeOwned,
}

/// The selected child can suspend below its exact parked callback turn. Its page-in temporarily
/// owns receive preparation and notification delivery while the callback remains parked.
pub(crate) unsafe fn deferral_refusal(queued_child_permitted: bool) -> Option<DeferralRefusal> {
    let turns = service_sec_image::parked_turn_snapshot();
    if turns.add_device_exclusive {
        Some(DeferralRefusal::AddDeviceExclusive)
    } else if turns.queued_callback_exclusive && !queued_child_permitted {
        Some(DeferralRefusal::QueuedCallbackExclusive)
    } else if !turns.queued_callback_exclusive && driver_launch::unsettled_queued_callback() {
        Some(DeferralRefusal::QueuedCallbackUnsettled)
    } else if writable_fs::volume_owner::owns_volume() {
        Some(DeferralRefusal::RegistryVolumeOwned)
    } else {
        None
    }
}

/// Evidence from the decision before inline residency. No deferral refusal means that
/// submission ran and reported no owned page-in work.
pub(crate) fn trace_inline_fault_failure(
    refusal: Option<DeferralRefusal>,
    badge: u64,
    reply: u64,
    page: u64,
    status: u32,
) {
    static FAILURES: AtomicU64 = AtomicU64::new(0);
    let sample = FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    let reason: &[u8] = match refusal {
        Some(DeferralRefusal::AddDeviceExclusive) => b"add-device-exclusive",
        Some(DeferralRefusal::QueuedCallbackExclusive) => b"queued-callback-exclusive",
        Some(DeferralRefusal::QueuedCallbackUnsettled) => b"queued-callback-unsettled",
        Some(DeferralRefusal::RegistryVolumeOwned) => b"registry-volume-owned",
        None => b"submission-inline",
    };
    print_str(b"[receive-child-pagein-inline-failure] reason=");
    print_str(reason);
    print_str(b" sample/badge/reply/page/status=");
    for value in [sample, badge, reply, page, u64::from(status)] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b"\n");
}

/// One timer or IRQ notification while the child's page-in owns its Reply.
pub(crate) unsafe fn service_notification(
    handler: &mut ExecNtHandler,
    dispatcher: &NativeSyscallDispatcher,
    badge: u64,
) -> Result<(), nt_status::NtStatus> {
    let _message = ipc_message::SavedMessageBuffer::capture();
    let _ = driver_launch::latch_hosted_irq_badge(badge);
    let _ = driver_launch::drain_pending_hosted_irqs();
    let _ = driver_launch::drain_hosted_driver_dpcs();
    // The native block owner settles the exact SCSI terminal before its backend continues.
    let _ = driver_launch::service_mounted_native_blocks();
    let _ = driver_launch::service_pending_file_backends();
    if badge_has_delay_timer(badge) {
        ack_held_receive_timer()?;
    }
    native_image_pagein_work::redrive_receive_child(handler, dispatcher);
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HolderCallNotification {
    TimerAcknowledged,
    IrqDeferred,
}

/// Capture a notification while the acknowledged Receive child waits for another dispatch's
/// shared page. Keep IRQ bits for their ordinary owner; neither an unrelated ISR/DPC nor the
/// completed child page-in may run from this holder-only receive. The physical timer still
/// needs an ACK before another bounded shot can be armed.
pub(crate) unsafe fn service_holder_call_notification(
    badge: u64,
) -> Result<HolderCallNotification, nt_status::NtStatus> {
    let _message = ipc_message::SavedMessageBuffer::capture();
    let irq = driver_launch::latch_hosted_irq_badge(badge);
    if badge_has_delay_timer(badge) {
        ack_held_receive_timer()?;
        if irq == 0 {
            return Ok(HolderCallNotification::TimerAcknowledged);
        }
    }
    if irq != 0 {
        Ok(HolderCallNotification::IrqDeferred)
    } else {
        Err(nt_status::NtStatus::DEVICE_BUSY)
    }
}

/// Arm only the page-in, native block and DPC wakes before the root blocks. General timer
/// delivery can enter unrelated providers and waits for the held parent's settlement.
pub(crate) unsafe fn prepare_receive() -> Result<(), ReceiveWakeRefusal> {
    prepare_receive_with_holder_deadline(None)
}

/// An acknowledged child can have no remaining page-in deadline even though its page holder
/// still owes a next Call. Arm a finite holder deadline before the root's blocking shared
/// receive; the parent, child Reply and page authority remain with their existing owners.
pub(crate) unsafe fn prepare_holder_call_receive(deadline_100ns: u64) -> bool {
    prepare_receive_with_holder_deadline(Some(deadline_100ns)).is_ok()
}

unsafe fn prepare_receive_with_holder_deadline(
    holder_deadline: Option<u64>,
) -> Result<(), ReceiveWakeRefusal> {
    let pending = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
    if pending != 0 {
        PUMP_TIMER_TICKS_DRAINED.fetch_add(pending, Ordering::Relaxed);
    }
    let now = monotonic_time_100ns();
    let pagein = native_image_pagein_work::next_deadline();
    let block = driver_launch::mounted_native_block_next_deadline(now);
    let dpc = driver_launch::hosted_dpc_next_deadline(now);
    use nt_user_host::receive_page_progress::{receive_child_wake, ReceiveChildWake};
    // A holder-call receive arms only the holder's deadline: it cannot service the child's
    // page-in, a native block or a DPC, so their deadlines would only wake it early (#675).
    let (deadline, source) = match receive_child_wake(now, [pagein, block, dpc], holder_deadline) {
        Some(ReceiveChildWake::Holder(deadline)) =>
            (deadline, DELAY_TIMER_SOURCE_RECEIVE_PAGE_HOLDER_CALL),
        Some(ReceiveChildWake::Child(deadline)) => (deadline, DELAY_TIMER_SOURCE_NATIVE_IMAGE_PAGEIN),
        None => {
            let (shot, refusal): (&[u8], _) = if holder_deadline.is_some() {
                (b"holder-expired", ReceiveWakeRefusal::HolderExpired)
            } else {
                (b"none", ReceiveWakeRefusal::NoDeadline)
            };
            trace_wake(now, pending, [pagein, block, dpc], shot);
            return Err(refusal);
        }
    };
    // Observed before programming: a failed port write also faults the IRQ state.
    let available = crate::delay_timer_available();
    let programmed = TIMER_SHOTS_PROGRAMMED.load(Ordering::Relaxed);
    let armed = delay_timer_program(deadline, source);
    trace_wake(now, pending, [pagein, block, dpc], if !armed { b"refused" }
        else if TIMER_SHOTS_PROGRAMMED.load(Ordering::Relaxed) != programmed { b"programmed" }
        else { b"retained" });
    match (armed, available) {
        (true, _) => Ok(()),
        (false, false) => Err(ReceiveWakeRefusal::TimerUnavailable),
        (false, true) => Err(ReceiveWakeRefusal::TimerProgramFailed),
    }
}

static WAKE_TRACES: AtomicU64 = AtomicU64::new(0);

/// #351 (multicore) diagnosis: what guarantees the owned page-in's next progress when the root blocks.
/// The retained row's wake must be an armed shot (programmed now, or a live one retained) or a
/// pending notification. Bounded: the first 256 receives, then powers of two. Read-only.
unsafe fn trace_wake(now: u64, pending_ticks: u64, deadlines: [Option<u64>; 3], shot: &[u8]) {
    let sample = WAKE_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 256 && !sample.is_power_of_two() { return; }
    print_str(b"[receive-child-pagein-wake] sample/now/pending-ticks/pagein/block/dpc/armed/physical-wake=");
    for value in [sample, now, pending_ticks,
        deadlines[0].unwrap_or(u64::MAX), deadlines[1].unwrap_or(u64::MAX),
        deadlines[2].unwrap_or(u64::MAX),
        u64::from(LAST_REARM_AUTHORITY.is_armed()), LAST_REARM_AUTHORITY.physical_wake_100ns()] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b" shot=");
    print_str(shot);
    print_str(b"\n");
}
