//! Bounded, value-only timing for calls on the exact thread that opened Start.
//!
//! A handler return is not a physical Reply. Native code owns the Call, Reply,
//! and continuation; tokens here correlate observations and confer no authority.

use crate::SpanOwner;

/// The original message envelope observed by the root before SSN normalization.
/// A retained Call with the same Reply still cannot label a different message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartCallEnvelope {
    info: u64,
    raw_ssn: u64,
}

impl StartCallEnvelope {
    pub const fn new(info: u64, raw_ssn: u64) -> Self {
        Self { info, raw_ssn }
    }

    pub const fn matches_retained(self, info: u64, raw_ssn: u64) -> bool {
        self.info == info && self.raw_ssn == raw_ssn
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimingRefusal {
    InvalidIdentity,
    AlreadyArmed,
    Unarmed,
    WrongSpan,
    NonmonotonicOrdinal,
    ClockRegression,
    Capacity,
    UnknownCall,
    InvalidTransition,
    NotReplyable,
    UnprovenReply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandlerState {
    Returned,
    Terminal,
    Pending,
    Parked,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettledState {
    Terminal,
    Pending,
    Uncertain,
}

/// Receiver-issued admission sequence and physical Reply. These values are
/// correlation only; native ownership remains with the retained Call row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplyKey {
    admission_sequence: u64,
    reply: u64,
}

impl ReplyKey {
    pub const fn new(admission_sequence: u64, reply: u64) -> Option<Self> {
        if admission_sequence == 0 || reply == 0 {
            None
        } else {
            Some(Self {
                admission_sequence,
                reply,
            })
        }
    }

    pub const fn admission_sequence(self) -> u64 {
        self.admission_sequence
    }
    pub const fn reply(self) -> u64 {
        self.reply
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyReceipt {
    NewlyAcknowledged(ReplyKey),
    AlreadyAcknowledged,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimingIntervalKind {
    RequestToFirstIngressGap,
    Handler,
    TailDecision,
    Parked,
    ReplyDelay,
    UncertainReply,
    Call,
    OpenCall,
    UnobservedCall,
    NextIngressGap,
    /// Wall time between exact-owner observations after causal coverage was lost.
    /// A held unknown Call may overlap this interval; it is never a Reply gap.
    UnclassifiedObservationGap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallToken {
    owner: SpanOwner,
    badge: u64,
    request_dispatch_id: u64,
    ordinal: u64,
    ssn: u32,
    reply_key: ReplyKey,
}

impl CallToken {
    pub const fn owner(self) -> SpanOwner {
        self.owner
    }
    pub const fn badge(self) -> u64 {
        self.badge
    }
    pub const fn request_dispatch_id(self) -> u64 {
        self.request_dispatch_id
    }
    pub const fn ordinal(self) -> u64 {
        self.ordinal
    }
    pub const fn ssn(self) -> u32 {
        self.ssn
    }
    pub const fn reply_key(self) -> ReplyKey {
        self.reply_key
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimingInterval {
    pub kind: TimingIntervalKind,
    pub token: CallToken,
    pub next: Option<CallToken>,
    pub from_100ns: u64,
    pub to_100ns: u64,
    pub outcome: Option<SettledState>,
}

impl TimingInterval {
    pub const fn duration_100ns(self) -> u64 {
        self.to_100ns - self.from_100ns
    }
}

/// Time from the last exact physical Reply acknowledgement to the observed
/// position cutoff. The endpoint is a window position, not proof of a visible
/// Start menu or time spent running in user mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplyToPositionGap {
    pub token: CallToken,
    pub from_100ns: u64,
    pub to_100ns: u64,
    pub outcome: SettledState,
}

impl ReplyToPositionGap {
    pub const fn duration_100ns(self) -> u64 {
        self.to_100ns - self.from_100ns
    }
}

/// The number of distinct SSNs the bounded span ledger can retain separately.
pub const CONFIRMED_CALL_AGGREGATE_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedCallDurations {
    pub replies: u64,
    pub pending_replies: u64,
    pub total_100ns: u64,
    pub max_100ns: u64,
}

impl ConfirmedCallDurations {
    const EMPTY: Self = Self {
        replies: 0,
        pending_replies: 0,
        total_100ns: 0,
        max_100ns: 0,
    };

    fn record(&mut self, outcome: SettledState, duration_100ns: u64) {
        self.replies = self.replies.saturating_add(1);
        self.pending_replies = self.pending_replies.saturating_add(u64::from(outcome == SettledState::Pending));
        self.total_100ns = self.total_100ns.saturating_add(duration_100ns);
        self.max_100ns = self.max_100ns.max(duration_100ns);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedCallBySsn {
    pub ssn: u32,
    pub durations: ConfirmedCallDurations,
}

impl ConfirmedCallBySsn {
    const EMPTY: Self = Self { ssn: 0, durations: ConfirmedCallDurations::EMPTY };
}

/// Confirmed physical Reply intervals on the exact observed thread and span.
/// Intervals may overlap. Totals do not establish exclusive CPU time or a
/// complete partition of wall time. A Pending outcome is a confirmed Call
/// Reply, not proof of completion of its later I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedCallSummary<const TOP: usize> {
    pub total: ConfirmedCallDurations,
    pub represented_ssns: usize,
    /// Calls whose SSN could not obtain a separate row, included in `total`.
    pub overflow: ConfirmedCallDurations,
    /// Retained SSNs ranked by descending cumulative duration.
    pub top: [Option<ConfirmedCallBySsn>; TOP],
}

impl<const TOP: usize> ConfirmedCallSummary<TOP> {
    const EMPTY: Self = Self {
        total: ConfirmedCallDurations::EMPTY,
        represented_ssns: 0,
        overflow: ConfirmedCallDurations::EMPTY,
        top: [None; TOP],
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimingSnapshot<const TOP: usize> {
    pub owner: SpanOwner,
    pub badge: u64,
    pub request_dispatch_id: u64,
    pub request_at_100ns: u64,
    pub finish_at_100ns: u64,
    pub observed_calls: u64,
    /// Authenticated ingresses whose physical Call admission key was unavailable.
    pub missing_exact_admissions: u64,
    /// Exactly admitted Calls that left observation without a verified send.
    pub early_exits: u64,
    /// Time through cutoff with no admitted call. `None` means an ingress was
    /// observed or admission failed, so the interval must not be attributed.
    pub request_without_ingress_100ns: Option<u64>,
    pub handler_returns: u64,
    /// Exact waiting File timing owners registered before the post-syscall work pump.
    pub early_published_file_parks: u64,
    pub confirmed_replies: u64,
    pub open_calls: usize,
    pub coverage_lost: bool,
    /// Separate from `top` so a short final interval survives any TOP bound.
    /// Absent if an ingress, open Call, or uncertain observation breaks proof.
    pub last_confirmed_reply_to_position: Option<ReplyToPositionGap>,
    pub top: [Option<TimingInterval>; TOP],
    pub confirmed_calls: ConfirmedCallSummary<TOP>,
}

/// Read-only state of a retained timing row. It describes observation only;
/// the native Call and Reply remain with their existing owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenCallPhase {
    Entered,
    HandlerReturned,
    HandlerParked,
    Settled(SettledState),
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenCallObservation {
    pub token: CallToken,
    pub phase: OpenCallPhase,
    pub elapsed_100ns: u64,
}

#[derive(Clone, Copy)]
struct Span {
    owner: SpanOwner,
    badge: u64,
    request_dispatch_id: u64,
    request_at_100ns: u64,
    last_at_100ns: u64,
    max_ordinal: u64,
    last_reply: Option<ReplyStamp>,
}

#[derive(Clone, Copy)]
struct ReplyStamp {
    token: CallToken,
    at_100ns: u64,
    outcome: SettledState,
}

impl ReplyStamp {
    const fn until_position(self, at_100ns: u64) -> ReplyToPositionGap {
        ReplyToPositionGap {
            token: self.token,
            from_100ns: self.at_100ns,
            to_100ns: at_100ns,
            outcome: self.outcome,
        }
    }
}

#[derive(Clone, Copy)]
enum CallState {
    Entered,
    HandlerReturned {
        at_100ns: u64,
    },
    HandlerParked {
        at_100ns: u64,
    },
    Settled {
        outcome: SettledState,
        at_100ns: u64,
    },
    Uncertain,
}

#[derive(Clone, Copy)]
struct CallRow {
    token: CallToken,
    entered_at_100ns: u64,
    state: CallState,
    early_published_file_park_noted: bool,
}

/// Holds at most `CALLS` overlapping calls and `TOP` longest intervals. A
/// capacity miss or uncertain effect marks coverage incomplete; neither can be
/// silently treated as time spent in user mode.
pub struct StartThreadCallTiming<const CALLS: usize, const TOP: usize> {
    span: Option<Span>,
    calls: [Option<CallRow>; CALLS],
    top: [Option<TimingInterval>; TOP],
    observed_calls: u64,
    missing_exact_admissions: u64,
    early_exits: u64,
    handler_returns: u64,
    early_published_file_parks: u64,
    confirmed_replies: u64,
    coverage_lost: bool,
    confirmed_total: ConfirmedCallDurations,
    confirmed_overflow: ConfirmedCallDurations,
    confirmed_by_ssn: [ConfirmedCallBySsn; CONFIRMED_CALL_AGGREGATE_CAPACITY],
}

impl<const CALLS: usize, const TOP: usize> StartThreadCallTiming<CALLS, TOP> {
    pub const fn new() -> Self {
        Self {
            span: None,
            calls: [None; CALLS],
            top: [None; TOP],
            observed_calls: 0,
            missing_exact_admissions: 0,
            early_exits: 0,
            handler_returns: 0,
            early_published_file_parks: 0,
            confirmed_replies: 0,
            coverage_lost: false,
            confirmed_total: ConfirmedCallDurations::EMPTY,
            confirmed_overflow: ConfirmedCallDurations::EMPTY,
            confirmed_by_ssn: [ConfirmedCallBySsn::EMPTY; CONFIRMED_CALL_AGGREGATE_CAPACITY],
        }
    }

    /// Copy all retained observations for the exact Start request. Reading does
    /// not advance its clock, free a row, or acknowledge a physical Reply.
    pub fn open_calls_snapshot(
        &self,
        owner: SpanOwner,
        badge: u64,
        request_dispatch_id: u64,
        at_100ns: u64,
    ) -> Result<[Option<OpenCallObservation>; CALLS], TimingRefusal> {
        let span = self.span.ok_or(TimingRefusal::Unarmed)?;
        if span.owner != owner
            || span.badge != badge
            || span.request_dispatch_id != request_dispatch_id
        {
            return Err(TimingRefusal::WrongSpan);
        }
        if at_100ns < span.last_at_100ns {
            return Err(TimingRefusal::ClockRegression);
        }
        let mut observations = [None; CALLS];
        for (index, row) in self.calls.iter().enumerate() {
            let Some(row) = row else { continue };
            observations[index] = Some(OpenCallObservation {
                token: row.token,
                phase: match row.state {
                    CallState::Entered => OpenCallPhase::Entered,
                    CallState::HandlerReturned { .. } => OpenCallPhase::HandlerReturned,
                    CallState::HandlerParked { .. } => OpenCallPhase::HandlerParked,
                    CallState::Settled { outcome, .. } => OpenCallPhase::Settled(outcome),
                    CallState::Uncertain => OpenCallPhase::Uncertain,
                },
                elapsed_100ns: at_100ns - row.entered_at_100ns,
            });
        }
        Ok(observations)
    }

    pub fn arm(
        &mut self,
        owner: SpanOwner,
        badge: u64,
        request_dispatch_id: u64,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        if self.span.is_some() {
            // Calls from two Start requests on one thread cannot be assigned
            // to either request without further guest evidence.
            self.coverage_lost = true;
            return Err(TimingRefusal::AlreadyArmed);
        }
        if owner.process_index == 0
            || owner.process_generation == 0
            || owner.thread_id == 0
            || owner.thread_generation == 0
            || badge == 0
            || request_dispatch_id == 0
        {
            return Err(TimingRefusal::InvalidIdentity);
        }
        self.calls = [None; CALLS];
        self.top = [None; TOP];
        self.observed_calls = 0;
        self.missing_exact_admissions = 0;
        self.early_exits = 0;
        self.handler_returns = 0;
        self.early_published_file_parks = 0;
        self.confirmed_replies = 0;
        self.coverage_lost = false;
        self.confirmed_total = ConfirmedCallDurations::EMPTY;
        self.confirmed_overflow = ConfirmedCallDurations::EMPTY;
        self.confirmed_by_ssn.fill(ConfirmedCallBySsn::EMPTY);
        self.span = Some(Span {
            owner,
            badge,
            request_dispatch_id,
            request_at_100ns: at_100ns,
            last_at_100ns: at_100ns,
            max_ordinal: 0,
            last_reply: None,
        });
        Ok(())
    }

    pub fn enter(
        &mut self,
        owner: SpanOwner,
        badge: u64,
        ordinal: u64,
        ssn: u32,
        reply_key: ReplyKey,
        at_100ns: u64,
    ) -> Result<CallToken, TimingRefusal> {
        let span = self.span.ok_or(TimingRefusal::Unarmed)?;
        if span.owner != owner || span.badge != badge {
            return Err(TimingRefusal::WrongSpan);
        }
        if at_100ns < span.last_at_100ns {
            self.coverage_lost = true;
            return Err(TimingRefusal::ClockRegression);
        }
        if ordinal == 0 || ordinal <= span.max_ordinal {
            self.coverage_lost = true;
            return Err(TimingRefusal::NonmonotonicOrdinal);
        }
        let token = CallToken {
            owner,
            badge,
            request_dispatch_id: span.request_dispatch_id,
            ordinal,
            ssn,
            reply_key,
        };
        let Some(slot) = self.calls.iter().position(Option::is_none) else {
            self.coverage_lost = true;
            self.span.as_mut().expect("checked armed").max_ordinal = ordinal;
            self.span.as_mut().expect("checked armed").last_at_100ns = at_100ns;
            self.span.as_mut().expect("checked armed").last_reply = None;
            return Err(TimingRefusal::Capacity);
        };
        if self.calls.iter().all(Option::is_none) {
            if self.coverage_lost {
                // A missing/abandoned Call may still own a physical Reply. Keep
                // the wall interval visible without assigning it to that Reply.
                self.record(TimingInterval {
                    kind: TimingIntervalKind::UnclassifiedObservationGap,
                    token,
                    next: None,
                    from_100ns: span.last_at_100ns,
                    to_100ns: at_100ns,
                    outcome: None,
                });
            } else if let Some(previous) = span.last_reply {
                self.record(TimingInterval {
                    kind: TimingIntervalKind::NextIngressGap,
                    token: previous.token,
                    next: Some(token),
                    from_100ns: previous.at_100ns,
                    to_100ns: at_100ns,
                    outcome: Some(previous.outcome),
                });
            } else if self.observed_calls == 0 {
                self.record(TimingInterval {
                    kind: TimingIntervalKind::RequestToFirstIngressGap,
                    token,
                    next: None,
                    from_100ns: span.request_at_100ns,
                    to_100ns: at_100ns,
                    outcome: None,
                });
            }
        }
        self.calls[slot] = Some(CallRow {
            token,
            entered_at_100ns: at_100ns,
            state: CallState::Entered,
            early_published_file_park_noted: false,
        });
        let current = self.span.as_mut().expect("checked armed");
        current.max_ordinal = ordinal;
        current.last_at_100ns = at_100ns;
        current.last_reply = None;
        self.observed_calls = self.observed_calls.saturating_add(1);
        Ok(token)
    }

    /// An authenticated ingress with no exact retained admission key cannot
    /// join a later Reply or prove a gap. Count it without allocating a row.
    pub fn note_unobserved_ingress(
        &mut self,
        owner: SpanOwner,
        badge: u64,
        ordinal: u64,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        let span = self.span.ok_or(TimingRefusal::Unarmed)?;
        if span.owner != owner || span.badge != badge {
            return Err(TimingRefusal::WrongSpan);
        }
        self.check_clock(at_100ns)?;
        if ordinal == 0 || ordinal <= span.max_ordinal {
            self.coverage_lost = true;
            return Err(TimingRefusal::NonmonotonicOrdinal);
        }
        let span = self.span.as_mut().expect("checked armed");
        span.max_ordinal = ordinal;
        span.last_at_100ns = at_100ns;
        span.last_reply = None;
        self.coverage_lost = true;
        self.observed_calls = self.observed_calls.saturating_add(1);
        self.missing_exact_admissions = self.missing_exact_admissions.saturating_add(1);
        Ok(())
    }

    pub fn handler_return(
        &mut self,
        token: CallToken,
        result: HandlerState,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        self.check_clock(at_100ns)?;
        let row = self.calls[slot].ok_or(TimingRefusal::UnknownCall)?;
        if !matches!(row.state, CallState::Entered) {
            return Err(TimingRefusal::InvalidTransition);
        }
        let outcome = match result {
            HandlerState::Returned => None,
            HandlerState::Terminal => Some(SettledState::Terminal),
            HandlerState::Pending => Some(SettledState::Pending),
            HandlerState::Parked => None,
            HandlerState::Uncertain => Some(SettledState::Uncertain),
        };
        self.record(TimingInterval {
            kind: TimingIntervalKind::Handler,
            token,
            next: None,
            from_100ns: row.entered_at_100ns,
            to_100ns: at_100ns,
            outcome,
        });
        self.calls[slot].as_mut().expect("checked row").state = match result {
            HandlerState::Returned => CallState::HandlerReturned { at_100ns },
            HandlerState::Terminal => CallState::Settled {
                outcome: SettledState::Terminal,
                at_100ns,
            },
            HandlerState::Pending => CallState::Settled {
                outcome: SettledState::Pending,
                at_100ns,
            },
            HandlerState::Parked => CallState::HandlerParked { at_100ns },
            HandlerState::Uncertain => CallState::Uncertain,
        };
        if result == HandlerState::Uncertain {
            self.coverage_lost = true;
        }
        self.span.as_mut().expect("checked armed").last_at_100ns = at_100ns;
        self.handler_returns = self.handler_returns.saturating_add(1);
        Ok(())
    }

    /// Classify a returned handler only after the native tail has selected an
    /// actual Reply disposition. This is still separate from the physical send.
    pub fn settle_returned(
        &mut self,
        token: CallToken,
        outcome: SettledState,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        self.check_clock(at_100ns)?;
        let row = self.calls[slot].ok_or(TimingRefusal::UnknownCall)?;
        let CallState::HandlerReturned {
            at_100ns: returned_at,
        } = row.state
        else {
            return Err(TimingRefusal::InvalidTransition);
        };
        self.record(TimingInterval {
            kind: TimingIntervalKind::TailDecision,
            token,
            next: None,
            from_100ns: returned_at,
            to_100ns: at_100ns,
            outcome: Some(outcome),
        });
        self.calls[slot].as_mut().expect("checked row").state = match outcome {
            SettledState::Uncertain => CallState::Uncertain,
            _ => CallState::Settled { outcome, at_100ns },
        };
        if outcome == SettledState::Uncertain {
            self.coverage_lost = true;
        }
        self.span.as_mut().expect("checked armed").last_at_100ns = at_100ns;
        Ok(())
    }

    /// A proven native callback redirect keeps the original Reply parked. The
    /// handler has returned, but no physical Reply can yet be acknowledged.
    pub fn park_returned(&mut self, token: CallToken, at_100ns: u64) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        self.check_clock(at_100ns)?;
        let row = self.calls[slot].ok_or(TimingRefusal::UnknownCall)?;
        let CallState::HandlerReturned {
            at_100ns: returned_at,
        } = row.state
        else {
            return Err(TimingRefusal::InvalidTransition);
        };
        self.record(TimingInterval {
            kind: TimingIntervalKind::TailDecision,
            token,
            next: None,
            from_100ns: returned_at,
            to_100ns: at_100ns,
            outcome: None,
        });
        self.calls[slot].as_mut().expect("checked row").state =
            CallState::HandlerParked { at_100ns };
        self.span.as_mut().expect("checked armed").last_at_100ns = at_100ns;
        Ok(())
    }

    /// Count a fresh, explicitly registered early File park once per exact Call row.
    /// This observation does not advance the clock or assert a physical Reply.
    pub fn note_early_published_file_park(&mut self, token: CallToken) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        let row = self.calls[slot].as_mut().ok_or(TimingRefusal::UnknownCall)?;
        if !matches!(row.state, CallState::HandlerParked { .. })
            || row.early_published_file_park_noted
        {
            return Err(TimingRefusal::InvalidTransition);
        }
        row.early_published_file_park_noted = true;
        self.early_published_file_parks = self.early_published_file_parks.saturating_add(1);
        Ok(())
    }

    pub fn settle_parked(
        &mut self,
        token: CallToken,
        outcome: SettledState,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        self.check_clock(at_100ns)?;
        let row = self.calls[slot].ok_or(TimingRefusal::UnknownCall)?;
        let CallState::HandlerParked {
            at_100ns: parked_at,
        } = row.state
        else {
            return Err(TimingRefusal::InvalidTransition);
        };
        self.record(TimingInterval {
            kind: TimingIntervalKind::Parked,
            token,
            next: None,
            from_100ns: parked_at,
            to_100ns: at_100ns,
            outcome: Some(outcome),
        });
        self.calls[slot].as_mut().expect("checked row").state = match outcome {
            SettledState::Uncertain => CallState::Uncertain,
            _ => CallState::Settled { outcome, at_100ns },
        };
        if outcome == SettledState::Uncertain {
            self.coverage_lost = true;
        }
        self.span.as_mut().expect("checked armed").last_at_100ns = at_100ns;
        Ok(())
    }

    pub fn confirm_reply(
        &mut self,
        token: CallToken,
        receipt: ReplyReceipt,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        self.check_clock(at_100ns)?;
        if receipt != ReplyReceipt::NewlyAcknowledged(token.reply_key) {
            self.coverage_lost = true;
            self.span.as_mut().expect("checked armed").last_at_100ns = at_100ns;
            return Err(TimingRefusal::UnprovenReply);
        }
        let row = self.calls[slot].ok_or(TimingRefusal::UnknownCall)?;
        let CallState::Settled {
            outcome,
            at_100ns: settled_at,
        } = row.state
        else {
            return Err(TimingRefusal::NotReplyable);
        };
        self.record(TimingInterval {
            kind: TimingIntervalKind::ReplyDelay,
            token,
            next: None,
            from_100ns: settled_at,
            to_100ns: at_100ns,
            outcome: Some(outcome),
        });
        self.record(TimingInterval {
            kind: TimingIntervalKind::Call,
            token,
            next: None,
            from_100ns: row.entered_at_100ns,
            to_100ns: at_100ns,
            outcome: Some(outcome),
        });
        self.calls[slot] = None;
        let no_open_calls = self.calls.iter().all(Option::is_none);
        let span = self.span.as_mut().expect("checked armed");
        span.last_at_100ns = at_100ns;
        span.last_reply = if no_open_calls && !self.coverage_lost {
            Some(ReplyStamp {
                token,
                at_100ns,
                outcome,
            })
        } else {
            None
        };
        self.confirmed_replies = self.confirmed_replies.saturating_add(1);
        self.record_confirmed_call(token.ssn, outcome, at_100ns - row.entered_at_100ns);
        Ok(())
    }

    /// A failed physical send may have taken effect. Fence its observation;
    /// it cannot become a confirmed Reply or a next-ingress gap.
    pub fn mark_uncertain_reply(
        &mut self,
        token: CallToken,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        self.check_clock(at_100ns)?;
        let row = self.calls[slot].ok_or(TimingRefusal::UnknownCall)?;
        let CallState::Settled {
            at_100ns: settled_at,
            ..
        } = row.state
        else {
            return Err(TimingRefusal::InvalidTransition);
        };
        self.record(TimingInterval {
            kind: TimingIntervalKind::UncertainReply,
            token,
            next: None,
            from_100ns: settled_at,
            to_100ns: at_100ns,
            outcome: Some(SettledState::Uncertain),
        });
        self.calls[slot].as_mut().expect("checked row").state = CallState::Uncertain;
        self.coverage_lost = true;
        self.span.as_mut().expect("checked armed").last_at_100ns = at_100ns;
        Ok(())
    }

    /// An authenticated Call left the observed path without a verified send.
    /// Keep its elapsed time, fence gaps, and release the bounded row.
    pub fn abandon_unobserved(
        &mut self,
        token: CallToken,
        at_100ns: u64,
    ) -> Result<(), TimingRefusal> {
        let slot = self.row_slot(token)?;
        self.check_clock(at_100ns)?;
        let row = self.calls[slot].ok_or(TimingRefusal::UnknownCall)?;
        self.record(TimingInterval {
            kind: TimingIntervalKind::UnobservedCall,
            token,
            next: None,
            from_100ns: row.entered_at_100ns,
            to_100ns: at_100ns,
            outcome: None,
        });
        self.calls[slot] = None;
        self.coverage_lost = true;
        self.early_exits = self.early_exits.saturating_add(1);
        let span = self.span.as_mut().expect("checked armed");
        span.last_at_100ns = at_100ns;
        span.last_reply = None;
        Ok(())
    }

    pub fn finish(
        &mut self,
        owner: SpanOwner,
        badge: u64,
        request_dispatch_id: u64,
        at_100ns: u64,
    ) -> Result<TimingSnapshot<TOP>, TimingRefusal> {
        let span = self.span.ok_or(TimingRefusal::Unarmed)?;
        if span.owner != owner
            || span.badge != badge
            || span.request_dispatch_id != request_dispatch_id
        {
            return Err(TimingRefusal::WrongSpan);
        }
        self.check_clock(at_100ns)?;
        let open_calls = self.calls.iter().flatten().count();
        for row in self.calls.into_iter().flatten() {
            self.record(TimingInterval {
                kind: TimingIntervalKind::OpenCall,
                token: row.token,
                next: None,
                from_100ns: row.entered_at_100ns,
                to_100ns: at_100ns,
                outcome: match row.state {
                    CallState::Settled { outcome, .. } => Some(outcome),
                    CallState::Uncertain => Some(SettledState::Uncertain),
                    _ => None,
                },
            });
        }
        let snapshot = TimingSnapshot {
            owner,
            badge,
            request_dispatch_id,
            request_at_100ns: span.request_at_100ns,
            finish_at_100ns: at_100ns,
            observed_calls: self.observed_calls,
            missing_exact_admissions: self.missing_exact_admissions,
            early_exits: self.early_exits,
            request_without_ingress_100ns: if self.observed_calls == 0 && span.max_ordinal == 0 {
                Some(at_100ns - span.request_at_100ns)
            } else {
                None
            },
            handler_returns: self.handler_returns,
            early_published_file_parks: self.early_published_file_parks,
            confirmed_replies: self.confirmed_replies,
            open_calls,
            coverage_lost: self.coverage_lost,
            last_confirmed_reply_to_position: if open_calls == 0 && !self.coverage_lost {
                span.last_reply.map(|reply| reply.until_position(at_100ns))
            } else {
                None
            },
            top: self.top,
            confirmed_calls: self.confirmed_summary(),
        };
        self.span = None;
        self.calls = [None; CALLS];
        Ok(snapshot)
    }

    fn row_slot(&self, token: CallToken) -> Result<usize, TimingRefusal> {
        let span = self.span.ok_or(TimingRefusal::Unarmed)?;
        if token.owner != span.owner
            || token.badge != span.badge
            || token.request_dispatch_id != span.request_dispatch_id
        {
            return Err(TimingRefusal::WrongSpan);
        }
        self.calls
            .iter()
            .position(|row| row.is_some_and(|row| row.token == token))
            .ok_or(TimingRefusal::UnknownCall)
    }

    fn check_clock(&mut self, at_100ns: u64) -> Result<(), TimingRefusal> {
        let span = self.span.ok_or(TimingRefusal::Unarmed)?;
        if at_100ns < span.last_at_100ns {
            self.coverage_lost = true;
            return Err(TimingRefusal::ClockRegression);
        }
        Ok(())
    }

    fn record_confirmed_call(&mut self, ssn: u32, outcome: SettledState, duration_100ns: u64) {
        self.confirmed_total.record(outcome, duration_100ns);
        // Rows are never removed within a span. The first empty row cannot hide
        // a later match; if capacity is reached, existing SSNs still accumulate.
        if let Some(row) = self.confirmed_by_ssn.iter_mut()
            .find(|row| row.ssn == ssn || row.durations.replies == 0)
        {
            row.ssn = ssn;
            row.durations.record(outcome, duration_100ns);
        } else {
            self.confirmed_overflow.record(outcome, duration_100ns);
        }
    }

    fn confirmed_summary(&self) -> ConfirmedCallSummary<TOP> {
        let mut summary = ConfirmedCallSummary::EMPTY;
        summary.total = self.confirmed_total;
        summary.overflow = self.confirmed_overflow;
        // Keep only the existing TOP-sized result on the stack. The per-SSN
        // table stays with its owner and is never copied into a cutoff snapshot.
        for row in self.confirmed_by_ssn.iter().take_while(|row| row.durations.replies != 0) {
            summary.represented_ssns += 1;
            if let Some(rank) = summary.top.iter().position(|saved| saved.is_none_or(|saved| {
                row.durations.total_100ns > saved.durations.total_100ns
                    || (row.durations.total_100ns == saved.durations.total_100ns && row.ssn < saved.ssn)
            })) {
                for index in (rank + 1..TOP).rev() {
                    summary.top[index] = summary.top[index - 1];
                }
                summary.top[rank] = Some(*row);
            }
        }
        summary
    }

    fn record(&mut self, interval: TimingInterval) {
        for i in 0..TOP {
            if self.top[i].is_none_or(|saved| interval.duration_100ns() > saved.duration_100ns()) {
                for j in (i + 1..TOP).rev() {
                    self.top[j] = self.top[j - 1];
                }
                self.top[i] = Some(interval);
                break;
            }
        }
    }
}

impl<const CALLS: usize, const TOP: usize> Default for StartThreadCallTiming<CALLS, TOP> {
    fn default() -> Self {
        Self::new()
    }
}
