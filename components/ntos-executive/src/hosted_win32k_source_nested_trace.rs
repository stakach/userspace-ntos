//! Value-only owner receipts for a selected nested win32k source that made no progress.
//!
//! A ready bit or unchanged admission counter does not certify that no native effect was
//! entered. These snapshots name the exact retained row and its observed effect state; they
//! never authorize retry, restore, terminal publication, or parent quarantine.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy)]
pub(super) enum SourceKind { Ioctl = 1, Pnp = 2, Fsd = 3 }

#[derive(Clone, Copy)]
pub(super) enum StallReason {
    WorkNoProgress = 1,
    CaptureWait = 2,
    CaptureUncertain = 3,
    CaptureNoProgress = 4,
}

#[derive(Clone, Copy)]
pub(super) struct SourceNestedOwner {
    pub(super) kind: SourceKind,
    /// 1 is retained Work; 2 is packet CaptureWork.
    pub(super) row_kind: u64,
    /// Vector index is a location hint only. Token and generation identify the source.
    pub(super) slot: u64,
    /// Work: native source allocation generation. Capture: request packet generation.
    pub(super) row_generation: u64,
    pub(super) route: nt_component_suspension::peer_registry::PeerRoute,
    pub(super) dispatch: nt_component_suspension::LaneDispatchIdentity,
    pub(super) reply: u64,
    pub(super) token: u64,
    /// CapturePhase for a capture row; zero for a retained Work row.
    pub(super) phase: u64,
    /// Copied source flags only. These are evidence, not an effect certificate.
    pub(super) flags: u64,
}

impl SourceNestedOwner {
    pub(super) fn new(
        kind: SourceKind, row_kind: u64, slot: usize, row_generation: u64,
        route: nt_component_suspension::peer_registry::PeerRoute,
        dispatch: nt_component_suspension::LaneDispatchIdentity,
        reply: u64, token: u64, phase: u64, flags: u64,
    ) -> Self {
        Self {
            kind, row_kind, slot: slot as u64, row_generation,
            route, dispatch, reply, token, phase, flags,
        }
    }
}

#[derive(Clone, Copy)]
struct SourceNestedAttempt {
    owner: SourceNestedOwner,
    /// 1 = before the attempt, 2 = after. A Work row does not retain pre-effect identity.
    owner_side: u64,
    before_row_generation: u64,
    before_token: u64,
    before_phase: u64,
    before_flags: u64,
    after_phase: u64,
    after_flags: u64,
    reason: StallReason,
    /// 0 = mismatch, 1 = match, 2 = pre-effect identity unavailable.
    identity_match: u64,
}

/// One child pass owns this witness. Its holder stays small on the native stack and selected
/// snapshots use fallible allocation. Only a scalar sequence survives into the one-use step,
/// so an inner pass cannot replace the outer step's row with a stale global identity.
/// Allocation failure affects diagnostics only and is reported below.
pub(crate) struct SourceNestedAttemptProbe {
    attempts: Vec<SourceNestedAttempt>,
    ready_mask: u8,
    attempted: bool,
    overflow: bool,
    allocation_failed: bool,
}
const _: () = assert!(core::mem::size_of::<SourceNestedAttemptProbe>() == 32);

impl SourceNestedAttemptProbe {
    pub(crate) fn new() -> Self {
        Self {
            attempts: Vec::new(), ready_mask: 0,
            attempted: false, overflow: false, allocation_failed: false,
        }
    }

    #[inline(never)]
    pub(super) fn record_capture(
        &mut self, before: SourceNestedOwner, after: SourceNestedOwner, reason: StallReason,
    ) {
        self.push_attempt(SourceNestedAttempt {
            owner: before, owner_side: 1,
            before_row_generation: before.row_generation, before_token: before.token,
            before_phase: before.phase,
            before_flags: before.flags, after_phase: after.phase, after_flags: after.flags, reason,
            identity_match: u64::from(before.kind as u64 == after.kind as u64
                && before.row_kind == after.row_kind
                && before.row_generation == after.row_generation
                && before.route == after.route && before.dispatch == after.dispatch
                && before.reply == after.reply && before.token == after.token),
        });
    }

    /// The selected Work's pre-effect flags are copied before advance. Its exact identity is
    /// captured from the same owned Work after advance; no pre-identity equivalence is asserted.
    #[inline(never)]
    pub(super) fn record_work(
        &mut self, after: SourceNestedOwner, before_flags: u64,
        before_row_generation: u64, before_token: u64, reason: StallReason,
    ) {
        self.push_attempt(SourceNestedAttempt {
            owner: after, owner_side: 2, before_row_generation, before_token,
            before_phase: 0, before_flags, after_phase: after.phase,
            after_flags: after.flags, reason,
            identity_match: if before_row_generation == after.row_generation
                && before_token == after.token { 2 } else { 0 },
        });
    }

    fn push_attempt(&mut self, attempt: SourceNestedAttempt) {
        if self.attempts.len() == 6 {
            self.overflow = true;
            return;
        }
        if self.attempts.try_reserve(1).is_err() {
            self.allocation_failed = true;
            return;
        }
        self.attempts.push(attempt);
    }

    pub(super) fn record_aggregate_stall(&mut self, ready_mask: u64) {
        self.attempted = true;
        self.ready_mask = ready_mask as u8;
    }

    /// Emit a bounded witness of the indeterminate attempt. The matching CONNECT parent
    /// selector is emitted only if the one-use child step later actually quarantines.
    #[inline(never)]
    pub(crate) fn trace_indeterminate(&self) -> u64 {
        static NEXT_SEQUENCE: AtomicU64 = AtomicU64::new(1);
        if !self.attempted || !super::hosted_connect_pending_reply_published() { return 0; }
        let Ok(sequence) = NEXT_SEQUENCE.try_update(Ordering::Relaxed, Ordering::Relaxed,
            |value| value.checked_add(1)) else {
            crate::print_str(b"[nested-source-aggregate] witness-unavailable=sequence-exhausted\n");
            return 0;
        };
        crate::print_str(b"[nested-source-aggregate] attempted-indeterminate/sequence/ready-mask/selected-count/overflow/witness-unavailable=");
        for (index, value) in [sequence, u64::from(self.ready_mask),
            self.attempts.len() as u64, u64::from(self.overflow),
            u64::from(self.allocation_failed)]
            .into_iter().enumerate()
        {
            if index != 0 { crate::print_str(b"/"); }
            crate::print_hex_u64(value);
        }
        crate::print_str(b"\n");
        if self.attempts.is_empty() {
            crate::print_str(b"[nested-source-owner] selected-row=unavailable\n");
        }
        for attempt in &self.attempts {
            trace_stall(sequence, *attempt);
        }
        sequence
    }
}

fn trace_stall(sequence: u64, attempt: SourceNestedAttempt) {
    let owner = attempt.owner;
    crate::print_str(b"[nested-source-owner] sequence/owner-side(1-before-2-after)/kind/row/slot/row-generation/route-endpoint/badge/domain/domain-gen/executor/route-lane/gen/dispatch-lane/gen/epoch/reply/token/before-row-generation/before-token/before-phase/after-phase/before-flags/after-flags/reason/identity-match(2-unavailable)=");
    let route = owner.route.identity();
    let values = [
        sequence, attempt.owner_side, owner.kind as u64, owner.row_kind, owner.slot,
        owner.row_generation, owner.route.endpoint(), owner.route.badge(),
        route.domain, route.domain_generation, route.executor,
        u64::from(route.lane.index), route.lane.generation,
        u64::from(owner.dispatch.lane().index), owner.dispatch.lane().generation,
        owner.dispatch.epoch(), owner.reply, owner.token,
        attempt.before_row_generation, attempt.before_token,
        attempt.before_phase, attempt.after_phase, attempt.before_flags, attempt.after_flags,
        attempt.reason as u64, attempt.identity_match,
    ];
    for (index, value) in values.into_iter().enumerate() {
        if index != 0 { crate::print_str(b"/"); }
        crate::print_hex_u64(value);
    }
    crate::print_str(b"\n");
}
