//! Receipts for the root's blocking receive (#656). They record what the root waits on right
//! before it receives, and what ended that wait. They decide nothing.
//!
//! This file is declared from `service_sec_image.rs`, like the other hoisted loop files.

use super::*;

/// Which receive preparation ran.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ReceiveKind {
    AddDevice,
    QueuedCallback,
    QueuedRetained,
    ReceiveChild,
    Idle,
}

impl ReceiveKind {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::AddDevice => b"add-device",
            Self::QueuedCallback => b"queued-callback",
            Self::QueuedRetained => b"queued-retained",
            Self::ReceiveChild => b"receive-child",
            Self::Idle => b"idle",
        }
    }

    /// A receive prepared while a parked turn or its fence decided the wait.
    const fn parked(self) -> bool {
        matches!(self, Self::AddDevice | Self::QueuedCallback | Self::QueuedRetained)
    }
}

/// The last printed receipts, so each prints only when it changes.
pub(super) struct ReceiveReceipts {
    kind: Option<ReceiveKind>,
    park: u64,
    arrival: u64,
}

impl ReceiveReceipts {
    pub(super) const fn new() -> Self {
        Self { kind: None, park: 0, arrival: 0 }
    }

    /// `[parked-turn-arrival]`: what ended a receive prepared under a parked turn. Printed on
    /// change, uncapped. Shows whether a timer shot ever fires.
    pub(super) fn arrival(&mut self, outcome: &crate::executive_ingress::ReceiveOutcome) {
        let Some(kind) = self.kind.filter(|kind| kind.parked()) else { return };
        use crate::executive_ingress::ReceiveOutcome as Outcome;
        let (label, badge): (&[u8], u64) = match outcome {
            Outcome::Message(message) => (b"message", message.0),
            Outcome::OuterBoundary(_) => (b"outer-boundary", 0),
            Outcome::PageBusy(_) => (b"page-busy", 0),
            Outcome::RetainedFailure => (b"retained-failure", 0),
            Outcome::Empty => (b"empty", 0),
        };
        let code = digest(&[kind as u64, label.as_ptr() as u64, badge]);
        if core::mem::replace(&mut self.arrival, code) == code { return; }
        print_str(b"[parked-turn-arrival] kind=");
        print_str(kind.label());
        print_str(b" outcome=");
        print_str(label);
        print_str(b" badge=0x");
        print_hex_u64(badge);
        print_str(b" timer=");
        print_u64(u64::from(badge_has_delay_timer(badge)));
        print_str(b" now=");
        print_u64(monotonic_time_100ns());
        print_str(b"\n");
    }
}

fn digest(values: &[u64]) -> u64 {
    values.iter().fold(0xcbf2_9ce4_8422_2325, |hash, value|
        (hash ^ value).wrapping_mul(0x100_0000_01b3))
}

fn print_optional(value: Option<u64>) {
    match value {
        Some(value) => print_u64(value),
        None => print_str(b"none"),
    }
}

/// `[parked-turn-park]`: what the root waits on, printed right before its receive whenever it
/// changes, uncapped.
pub(super) unsafe fn note_receive_park(
    ingress: &mut Ingress,
    handler: &ExecNtHandler,
    kind: ReceiveKind,
    blocks: bool,
) {
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    ingress.receive_receipts.kind = Some(kind);
    let now = monotonic_time_100ns();
    let wait = queued_callback_turn_wait(&ingress.parked_turns);
    let (action, action_claim): (&[u8], u64) = match crate::driver_launch::queued_callback_root_action() {
        None => (b"none", 0),
        Some(Action::NeedsChild(selector)) => (b"needs-child", selector.diagnostic_identity()[1]),
        Some(Action::ResumeRecordedStep(selector)) =>
            (b"resume-recorded-step", selector.diagnostic_identity()[1]),
        Some(Action::RetryRestore(selector)) => (b"retry-restore", selector.diagnostic_identity()[1]),
        Some(Action::RetryTerminalAck(selector)) =>
            (b"retry-terminal-ack", selector.diagnostic_identity()[1]),
    };
    let add_device = ingress.parked_turns.add_device()
        .and_then(|turn| root_add_device_disposition(handler, turn.owner()));
    let timer = crate::LAST_REARM_AUTHORITY.is_armed().then(|| (
        crate::LAST_REARM_SOURCE.load(Ordering::Relaxed),
        crate::LAST_REARM_DEADLINE.load(Ordering::Relaxed),
    ));
    let nested = nested_hosted_file_work_next_deadline(now);
    let nested_ready = nested_hosted_file_work_ready();
    // A kept service pump whose lane has replied: drivable only by a root pass.
    let (kept_drivable, kept_tails) = crate::driver_launch::with_service_continuations(|services|
        (services.drivable().count() as u64, services.drivable_tails().count() as u64));
    let ready = root_work_ready_now(handler, &ingress.parked_turns).source();
    let epochs = wake_epochs();
    let epochs = [epochs.lane_idle, epochs.callback_retired, epochs.callback_quarantined,
        epochs.completion];
    let code = digest(&[
        kind as u64, u64::from(blocks), wait.map_or(u64::MAX, |wait| wait as u64),
        action.as_ptr() as u64, action_claim,
        add_device.map_or(u64::MAX, |(disposition, bits)| ((disposition as u64) << 32) | bits),
        timer.map_or(u64::MAX, |(source, _)| source), timer.map_or(u64::MAX, |(_, deadline)| deadline),
        nested.unwrap_or(u64::MAX), u64::from(nested_ready), kept_drivable, kept_tails,
        ready.map_or(u64::MAX, |source| source.name().as_ptr() as u64),
        epochs[0], epochs[1], epochs[2], epochs[3],
    ]);
    if core::mem::replace(&mut ingress.receive_receipts.park, code) == code { return; }
    print_str(b"[parked-turn-park] kind=");
    print_str(kind.label());
    print_str(b" blocks=");
    print_u64(u64::from(blocks));
    print_str(b" wait=");
    print_str(wait.map_or(&b"none"[..], parked_wait_label));
    print_str(b" action=");
    print_str(action);
    print_str(b"/");
    print_u64(action_claim);
    print_str(b" add-device=");
    match add_device {
        Some((disposition, bits)) => {
            print_str(add_device_disposition_label(disposition));
            print_str(b"/");
            print_u64(bits);
        }
        None => print_str(b"none"),
    }
    print_str(b" timer=");
    match timer {
        Some((source, deadline)) => {
            print_u64(source);
            print_str(b":");
            print_u64(deadline);
        }
        None => print_str(b"none"),
    }
    print_str(b" nested-deadline=");
    print_optional(nested);
    print_str(b" nested-ready=");
    print_u64(u64::from(nested_ready));
    print_str(b" kept-drivable=");
    print_u64(kept_drivable);
    print_str(b" kept-tails=");
    print_u64(kept_tails);
    print_str(b" ready=");
    print_str(ready.map_or(&b"none"[..], |source| source.name()));
    print_str(b" now=");
    print_u64(now);
    print_str(b" epochs=");
    for (index, value) in epochs.into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(value);
    }
    print_str(b"\n");
}

const fn parked_wait_label(wait: nt_driver_start::ParkedWait) -> &'static [u8] {
    use nt_driver_start::ParkedWait as Wait;
    match wait {
        Wait::ChildCall => b"child-call",
        Wait::Irq => b"irq",
        Wait::LaneIdle => b"lane-idle",
        Wait::CallbackRetire => b"callback-retire",
        Wait::CallbackQuarantine => b"callback-quarantine",
        Wait::ProviderCompletion => b"provider-completion",
        Wait::StartBudget => b"start-budget",
        Wait::ConnectChild => b"connect-child",
        Wait::BusyLaneCall => b"busy-lane-call",
        Wait::RetainedOwner => b"retained-owner",
        Wait::RestoreRetry => b"restore-retry",
        Wait::ParentRetry => b"parent-retry",
        Wait::NestedRunnerDeadline => b"nested-runner-deadline",
    }
}

const fn add_device_disposition_label(
    disposition: nt_driver_start::ParkedAddDeviceDisposition,
) -> &'static [u8] {
    use nt_driver_start::ParkedAddDeviceDisposition as Disposition;
    match disposition {
        Disposition::RunChild => b"run-child",
        Disposition::RetryParent => b"retry-parent",
        Disposition::AwaitOwnWake => b"await-own-wake",
        Disposition::AwaitConnect => b"await-connect",
        Disposition::Uncertain => b"uncertain",
    }
}
