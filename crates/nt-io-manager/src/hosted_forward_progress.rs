//! Dispatch-return policy for legacy hosted source IRPs, separate from terminal ownership.
//!
//! A disposition records a provider result; it neither authenticates a source ticket nor
//! releases its retained File, device, IRP, completion cursor, or reply owner.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedForwardDispatchReply {
    Rejected(i32),
    InlineTerminal(i32),
    Pending,
}

impl HostedForwardDispatchReply {
    /// Status and disposition share the existing service reply's two scalar words.
    pub const fn words(self) -> Option<(i32, u64)> {
        let pending = nt_status::NtStatus::PENDING.raw();
        match self {
            Self::Rejected(status) if status != pending => Some((status, 0)),
            Self::InlineTerminal(status) if status != pending => Some((status, 1)),
            Self::Pending => Some((pending, 2)),
            _ => None,
        }
    }

    pub const fn decode(status: i32, disposition: u64) -> Option<Self> {
        let pending = nt_status::NtStatus::PENDING.raw();
        match disposition {
            0 if status != pending => Some(Self::Rejected(status)),
            1 if status != pending => Some(Self::InlineTerminal(status)),
            2 if status == pending => Some(Self::Pending),
            _ => None,
        }
    }
}

/// The lane's service reply binds an accepted disposition to one root-owned forward token.
/// A rejected call has no target effect and therefore carries no token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedForwardLaneReply {
    pub disposition: HostedForwardDispatchReply,
    pub token: Option<core::num::NonZeroU64>,
}

impl HostedForwardLaneReply {
    pub fn decode(status: i32, disposition: u64, token: u64) -> Option<Self> {
        match HostedForwardDispatchReply::decode(status, disposition)? {
            HostedForwardDispatchReply::Rejected(status) if token == 0 => Some(Self {
                disposition: HostedForwardDispatchReply::Rejected(status), token: None,
            }),
            accepted @ (HostedForwardDispatchReply::InlineTerminal(_)
                | HostedForwardDispatchReply::Pending) => Some(Self {
                disposition: accepted,
                token: Some(core::num::NonZeroU64::new(token)?),
            }),
            _ => None,
        }
    }
}

/// Source output publication is distinct from the provider's dispatch return.
/// A genuine Pending dispatch returns before completion without publishing source output.
pub const fn hosted_forward_dispatch_reply_ready(
    reply: HostedForwardDispatchReply,
    source_terminal_published: bool,
) -> bool {
    match reply {
        HostedForwardDispatchReply::Rejected(_) | HostedForwardDispatchReply::Pending => true,
        HostedForwardDispatchReply::InlineTerminal(_) => source_terminal_published,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlineHoldPhase { Unreported, Held, Retired }

/// Scheduling observation only; none of these values supplies native authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedForwardOriginProgress {
    pub reply_entered: bool,
    pub disposition: Option<HostedForwardDispatchReply>,
    pub phase: crate::source_terminal::OriginCallPhase,
    pub terminal_entered: bool,
    /// Slices of the terminal's completion routine that ran. One may stop at its next wait
    /// without changing any other field.
    pub terminal_slices: u64,
    pub terminal_completed: bool,
    pub terminal_held: bool,
    pub lane_acknowledged: bool,
    pub inline_hold: InlineHoldPhase,
    pub prepared: bool,
}

/// A copied phase snapshot does not own the Work, source pin, or Reply it describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedForwardWorkProgress {
    pub initial_status: Option<i32>,
    pub canonical_irp: Option<u64>,
    /// The provider call was entered and suspended; its pump is collected later.
    pub kept_pump: bool,
    pub retained: bool,
    pub terminal: bool,
    pub completion: bool,
    pub source_released: bool,
    pub source_published: bool,
    pub cancel_requested: bool,
    pub actor_held: bool,
    pub reply_entered: bool,
    pub origin: Option<HostedForwardOriginProgress>,
    pub ack: Option<bool>,
}

impl HostedForwardWorkProgress {
    pub fn advanced(before: Self, after: Self, finished: bool) -> bool {
        finished || before != after
    }
}

/// Bound an initial scheduling pass by its retained table size. The caller owns the cursor
/// and must report actual phase progress, not eligibility or a retained terminal.
pub fn redrive_ready_pass(attempts: usize, mut redrive: impl FnMut() -> bool) -> bool {
    for _ in 0..attempts {
        if redrive() { return true; }
    }
    false
}

/// Drain work that became ready after an IRQ within a caller-proven phase bound.
/// Each pass searches the exact retained rows and reports an actual phase transition.
pub fn drain_irq_ready_rounds(
    max_progress_rounds: usize,
    mut redrive_ready_pass: impl FnMut() -> bool,
) -> usize {
    let mut progressed = 0;
    for _ in 0..max_progress_rounds {
        if !redrive_ready_pass() { break; }
        progressed += 1;
    }
    progressed
}

/// IRQ completion service may advance only work whose provider was already entered.
pub fn irq_owned_ready(entered_provider: bool, ready: impl FnOnce() -> bool) -> bool {
    entered_provider && ready()
}

/// Value-only progress. Native owners authenticate the token and completion/stop proof.
#[derive(Debug)]
pub struct HostedForwardInlineHold {
    token: u64,
    phase: InlineHoldPhase,
}

impl HostedForwardInlineHold {
    pub fn new(token: u64) -> Option<Self> {
        (token != 0).then_some(Self { token, phase: InlineHoldPhase::Unreported })
    }

    pub fn phase(&self) -> InlineHoldPhase { self.phase }

    pub fn report_held(&mut self, token: u64) -> bool {
        if token != self.token || self.phase != InlineHoldPhase::Unreported { return false; }
        self.phase = InlineHoldPhase::Held;
        true
    }

    pub fn retirement_ready(&self, terminal_finished: bool, owner_stopped: bool) -> bool {
        self.phase == InlineHoldPhase::Held && (terminal_finished || owner_stopped)
    }

    /// Record acknowledged native retirement, never authorize an unwind or dispatch replay.
    pub fn retire(&mut self, token: u64, terminal_finished: bool, owner_stopped: bool) -> bool {
        if token != self.token || !self.retirement_ready(terminal_finished, owner_stopped) {
            return false;
        }
        self.phase = InlineHoldPhase::Retired;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lane_reply_retains_exact_accepted_token_and_rejects_malformed_shapes() {
        use core::num::NonZeroU64;
        let pending = nt_status::NtStatus::PENDING.raw();
        assert_eq!(HostedForwardLaneReply::decode(0, 1, 17), Some(HostedForwardLaneReply {
            disposition: HostedForwardDispatchReply::InlineTerminal(0),
            token: NonZeroU64::new(17),
        }));
        assert_eq!(HostedForwardLaneReply::decode(pending, 2, 19), Some(HostedForwardLaneReply {
            disposition: HostedForwardDispatchReply::Pending,
            token: NonZeroU64::new(19),
        }));
        assert_eq!(HostedForwardLaneReply::decode(-1, 0, 0), Some(HostedForwardLaneReply {
            disposition: HostedForwardDispatchReply::Rejected(-1), token: None,
        }));
        for (status, disposition, token) in [
            (0, 1, 0), (pending, 2, 0), (-1, 0, 17),
            (pending, 1, 17), (0, 2, 17), (0, 3, 17),
        ] {
            assert_eq!(HostedForwardLaneReply::decode(status, disposition, token), None);
        }
    }

    #[test]
    fn rejection_and_inline_terminal_keep_their_existing_publication_boundaries() {
        assert!(hosted_forward_dispatch_reply_ready(HostedForwardDispatchReply::Rejected(-1), false));
        assert!(!hosted_forward_dispatch_reply_ready(HostedForwardDispatchReply::InlineTerminal(0), false));
        assert!(hosted_forward_dispatch_reply_ready(HostedForwardDispatchReply::InlineTerminal(0), true));
    }

    #[test]
    fn dispatch_disposition_roundtrip_rejects_pending_status_mismatch() {
        for reply in [
            HostedForwardDispatchReply::Rejected(nt_status::NtStatus::INVALID_HANDLE.raw()),
            HostedForwardDispatchReply::InlineTerminal(0),
            HostedForwardDispatchReply::InlineTerminal(nt_status::NtStatus::INVALID_PARAMETER.raw()),
            HostedForwardDispatchReply::Pending,
        ] {
            let (status, disposition) = reply.words().unwrap();
            assert_eq!(HostedForwardDispatchReply::decode(status, disposition), Some(reply));
        }
        let pending = nt_status::NtStatus::PENDING.raw();
        assert_eq!(HostedForwardDispatchReply::Rejected(pending).words(), None);
        assert_eq!(HostedForwardDispatchReply::InlineTerminal(pending).words(), None);
        for (status, disposition) in [(pending, 0), (pending, 1), (0, 2), (0, 3), (pending, u64::MAX)] {
            assert_eq!(HostedForwardDispatchReply::decode(status, disposition), None);
        }
        assert!(hosted_forward_dispatch_reply_ready(HostedForwardDispatchReply::Pending, true));
    }

    fn pending_progress() -> HostedForwardWorkProgress {
        HostedForwardWorkProgress {
            initial_status: Some(nt_status::NtStatus::PENDING.raw()),
            canonical_irp: Some(1),
            kept_pump: false,
            retained: true,
            terminal: false,
            completion: false,
            source_released: false,
            source_published: false,
            cancel_requested: false,
            actor_held: true,
            reply_entered: true,
            origin: Some(HostedForwardOriginProgress {
                reply_entered: true,
                disposition: Some(HostedForwardDispatchReply::Pending),
                phase: crate::source_terminal::OriginCallPhase::Armed(1),
                terminal_entered: false,
                terminal_slices: 0,
                terminal_completed: false,
                terminal_held: false,
                lane_acknowledged: false,
                inline_hold: InlineHoldPhase::Unreported,
                prepared: true,
            }),
            ack: None,
        }
    }

    #[test]
    fn a_completion_slice_that_stops_at_its_next_wait_is_progress() {
        let before = pending_progress();
        let mut after = before;
        after.origin.as_mut().unwrap().terminal_slices += 1;
        assert!(HostedForwardWorkProgress::advanced(before, after, false));
    }

    #[test]
    fn unchanged_admitted_pending_forward_is_not_nested_progress() {
        let before = pending_progress();
        assert!(!HostedForwardWorkProgress::advanced(before, before, false),
            "eligibility and an old STATUS_PENDING do not justify bypassing physical receive");
    }

    #[test]
    fn unchanged_completed_or_ack_waiting_forward_is_not_nested_progress() {
        let mut before = pending_progress();
        before.origin.as_mut().unwrap().terminal_completed = true;
        before.origin.as_mut().unwrap().lane_acknowledged = true;
        before.terminal = true;
        assert!(!HostedForwardWorkProgress::advanced(before, before, false));
        before.source_released = true;
        before.ack = Some(true);
        assert!(!HostedForwardWorkProgress::advanced(before, before, false),
            "an unsettled physical ACK is retained ownership, not newly made progress");
    }

    #[test]
    fn every_owned_forward_phase_delta_is_nested_progress() {
        let mut before = pending_progress();
        before.initial_status = None;
        macro_rules! changed {
            ($field:ident, $value:expr) => {{
                let mut after = before;
                after.$field = $value;
                assert!(HostedForwardWorkProgress::advanced(before, after, false), stringify!($field));
            }};
        }
        changed!(initial_status, Some(0));
        changed!(canonical_irp, None);
        changed!(retained, false);
        changed!(terminal, true);
        changed!(completion, true);
        changed!(source_released, true);
        changed!(source_published, true);
        changed!(cancel_requested, true);
        changed!(actor_held, false);
        changed!(reply_entered, false);
        changed!(ack, Some(false));
        changed!(origin, None);
        macro_rules! origin_changed {
            ($field:ident, $value:expr) => {{
                let mut after = before;
                after.origin.as_mut().unwrap().$field = $value;
                assert!(HostedForwardWorkProgress::advanced(before, after, false), stringify!($field));
            }};
        }
        origin_changed!(reply_entered, false);
        origin_changed!(disposition, Some(HostedForwardDispatchReply::InlineTerminal(0)));
        origin_changed!(phase, crate::source_terminal::OriginCallPhase::Indeterminate);
        origin_changed!(terminal_entered, true);
        origin_changed!(terminal_completed, true);
        origin_changed!(terminal_held, true);
        origin_changed!(lane_acknowledged, true);
        origin_changed!(inline_hold, InlineHoldPhase::Held);
        origin_changed!(prepared, false);
    }

    #[test]
    fn acknowledged_work_retirement_is_progress_even_without_snapshot_delta() {
        let before = pending_progress();
        assert!(HostedForwardWorkProgress::advanced(before, before, true));
    }

    #[test]
    fn empty_redrive_pass_has_no_effect() {
        assert!(!redrive_ready_pass(0, || panic!("empty pass must not enter work")));
    }

    #[test]
    fn stalled_candidate_does_not_hide_later_phase_progress() {
        let mut calls = 0;
        assert!(redrive_ready_pass(3, || {
            calls += 1;
            calls == 2
        }));
        assert_eq!(calls, 2, "stop the pass at the first actual phase transition");
    }

    #[test]
    fn unchanged_ready_candidates_end_at_the_initial_pass_bound() {
        let before = pending_progress();
        let mut calls = 0;
        assert!(!redrive_ready_pass(3, || {
            calls += 1;
            HostedForwardWorkProgress::advanced(before, before, false)
        }));
        assert_eq!(calls, 3, "no extra attempt or replay after an unchanged pass");
    }

    #[test]
    fn post_irq_terminal_drains_exact_sources_without_replay_or_uncertain_retirement() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        struct Key { source: u64, use_epoch: u64, provider_irp: u64 }
        struct Source { key: Key, published: bool, provider_acked: bool }
        let mut sources = [
            Source { key: Key { source: 4, use_epoch: 7, provider_irp: 31 },
                published: false, provider_acked: false },
            Source { key: Key { source: 4, use_epoch: 8, provider_irp: 32 },
                published: false, provider_acked: false },
            Source { key: Key { source: 5, use_epoch: 1, provider_irp: 33 },
                published: false, provider_acked: false },
        ];
        let mut cursor = 0;
        // The pre-IRQ poll had no provider terminal. Later IRQ/DPC publication makes
        // two exact rows ready; a stale use-epoch and an uncertain effect do not.
        let before_irq: [Option<Key>; 3] = [None, None, None];
        assert!(!redrive_ready_pass(sources.len(), || {
            let index = cursor % sources.len(); cursor += 1;
            before_irq[index].is_some()
        }));
        let after_irq = [
            Some(sources[0].key),
            Some(Key { use_epoch: 7, ..sources[1].key }),
            Some(sources[2].key),
        ];
        let rounds = drain_irq_ready_rounds(sources.len() * 2, || {
            redrive_ready_pass(sources.len(), || {
                let index = cursor % sources.len(); cursor += 1;
                let source = &mut sources[index];
                if source.published || after_irq[index] != Some(source.key) { return false; }
                source.published = true;
                true
            })
        });
        assert_eq!(rounds, 2, "both exact terminals must reach source publication before receive");
        assert!(sources[0].published && sources[2].published);
        assert!(!sources[1].published, "a stale generation cannot publish or replay a source");
        assert!(sources.iter().all(|source| !source.provider_acked),
            "source publication cannot claim the later provider ACK");
        assert_eq!(drain_irq_ready_rounds(sources.len() * 2, || {
            redrive_ready_pass(sources.len(), || {
                let index = cursor % sources.len(); cursor += 1;
                let source = &mut sources[index];
                after_irq[index] == Some(source.key) && !source.published
            })
        }), 0, "duplicate terminal observation cannot replay a published source");
    }

    #[test]
    fn post_irq_drain_is_bounded_even_if_a_candidate_keeps_claiming_progress() {
        let mut calls = 0;
        assert_eq!(drain_irq_ready_rounds(3, || { calls += 1; true }), 3);
        assert_eq!(calls, 3);
        assert_eq!(drain_irq_ready_rounds(0, || panic!("no owner")), 0);
    }

    #[test]
    fn irq_ready_scan_skips_unentered_provider_before_exact_completed_owner() {
        let mut rows = [(false, true, false), (true, true, false)];
        let mut cursor = 0;
        assert!(redrive_ready_pass(rows.len(), || {
            let index = cursor % rows.len(); cursor += 1;
            let row = &mut rows[index];
            if !irq_owned_ready(row.0, || row.1) || row.2 { return false; }
            row.2 = true;
            true
        }));
        assert!(!rows[0].2, "IRQ completion cannot enter a new provider");
        assert!(rows[1].2, "the later completed owner still advances");
        assert!(!irq_owned_ready(false, || panic!("unentered provider must not be polled")));
    }
}
