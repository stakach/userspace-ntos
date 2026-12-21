use nt_hosted_runtime::{
    HandlerState, OpenCallPhase, ReplyKey, ReplyReceipt, SettledState, SpanOwner, StartCallEnvelope,
    StartThreadCallTiming, TimingIntervalKind, TimingRefusal,
};

const OWNER: SpanOwner = SpanOwner {
    process_index: 24,
    process_generation: 21,
    thread_id: 620,
    thread_generation: 1,
};
const BADGE: u64 = 46;
const REQUEST: u64 = 16_027;

#[test]
fn retained_message_must_match_both_info_and_original_ssn() {
    let ingress = StartCallEnvelope::new(0x19_0002, 0x1023);
    assert!(ingress.matches_retained(0x19_0002, 0x1023));
    assert!(!ingress.matches_retained(0x19_0003, 0x1023));
    assert!(!ingress.matches_retained(0x19_0002, 0x1024));
}

#[test]
fn idempotent_or_reused_reply_cannot_confirm_a_different_admitted_call() {
    let mut timing = StartThreadCallTiming::<1, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let key = ReplyKey::new(11, 0x220).unwrap();
    let call = timing.enter(OWNER, BADGE, 1, 0x55, key, 110).unwrap();
    timing
        .handler_return(call, HandlerState::Returned, 120)
        .unwrap();
    timing
        .settle_returned(call, SettledState::Terminal, 130)
        .unwrap();
    assert_eq!(
        timing.confirm_reply(call, ReplyReceipt::AlreadyAcknowledged, 140),
        Err(TimingRefusal::UnprovenReply)
    );
    assert_eq!(
        timing.confirm_reply(
            call,
            ReplyReceipt::NewlyAcknowledged(ReplyKey::new(12, 0x220).unwrap()),
            150
        ),
        Err(TimingRefusal::UnprovenReply)
    );
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 160).unwrap();
    assert_eq!(snapshot.confirmed_replies, 0);
    assert!(snapshot.coverage_lost);
}

#[test]
fn an_early_direct_reply_is_counted_as_unobserved_without_exhausting_call_slots() {
    let mut timing = StartThreadCallTiming::<1, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let first = timing
        .enter(OWNER, BADGE, 1, 0x55, ReplyKey::new(1, 0x220).unwrap(), 110)
        .unwrap();
    timing.abandon_unobserved(first, 120).unwrap();
    let second = timing
        .enter(OWNER, BADGE, 2, 0x66, ReplyKey::new(2, 0x220).unwrap(), 130)
        .unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 140).unwrap();
    assert_eq!(snapshot.observed_calls, 2);
    assert_eq!(snapshot.open_calls, 1);
    assert!(snapshot.coverage_lost);
    assert!(snapshot.top.iter().flatten().any(|interval| interval.kind
        == TimingIntervalKind::UnobservedCall
        && interval.token == first));
    assert!(
        snapshot
            .top
            .iter()
            .flatten()
            .any(|interval| interval.kind == TimingIntervalKind::OpenCall
                && interval.token == second)
    );
}

#[test]
fn missing_exact_admission_fences_a_later_next_ingress_gap() {
    let mut timing = StartThreadCallTiming::<1, 5>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    timing
        .note_unobserved_ingress(OWNER, BADGE, 1, 110)
        .unwrap();
    let next = timing
        .enter(OWNER, BADGE, 2, 0x66, ReplyKey::new(2, 0x220).unwrap(), 130)
        .unwrap();
    timing
        .handler_return(next, HandlerState::Returned, 140)
        .unwrap();
    timing
        .settle_returned(next, SettledState::Terminal, 150)
        .unwrap();
    timing
        .confirm_reply(next, ReplyReceipt::NewlyAcknowledged(next.reply_key()), 160)
        .unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 170).unwrap();
    assert!(snapshot.coverage_lost);
    assert_eq!(snapshot.observed_calls, 2);
    assert!(
        !snapshot
            .top
            .iter()
            .flatten()
            .any(|interval| interval.kind == TimingIntervalKind::NextIngressGap)
    );
}

#[test]
fn missing_admission_and_early_exit_have_separate_diagnostic_counts() {
    let mut timing = StartThreadCallTiming::<1, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    timing.note_unobserved_ingress(OWNER, BADGE, 1, 110).unwrap();
    let early = timing
        .enter(OWNER, BADGE, 2, 0x55, ReplyKey::new(2, 0x220).unwrap(), 120)
        .unwrap();
    timing.abandon_unobserved(early, 130).unwrap();
    let completed = timing
        .enter(OWNER, BADGE, 3, 0x66, ReplyKey::new(3, 0x220).unwrap(), 140)
        .unwrap();
    timing
        .handler_return(completed, HandlerState::Returned, 150)
        .unwrap();
    timing
        .settle_returned(completed, SettledState::Terminal, 160)
        .unwrap();
    timing
        .confirm_reply(
            completed,
            ReplyReceipt::NewlyAcknowledged(completed.reply_key()),
            170,
        )
        .unwrap();

    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 180).unwrap();
    assert_eq!(
        (
            snapshot.observed_calls,
            snapshot.handler_returns,
            snapshot.confirmed_replies,
            snapshot.open_calls
        ),
        (3, 1, 1, 0)
    );
    assert!(snapshot.coverage_lost);
    assert_eq!(snapshot.missing_exact_admissions, 1);
    assert_eq!(snapshot.early_exits, 1);
}

#[test]
fn unknown_call_keeps_reply_attribution_fenced_but_reports_long_observation_gap() {
    let mut timing = StartThreadCallTiming::<1, 5>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    timing.note_unobserved_ingress(OWNER, BADGE, 1, 110).unwrap();
    let completed = timing
        .enter(OWNER, BADGE, 2, 0x66, ReplyKey::new(2, 0x220).unwrap(), 130)
        .unwrap();
    timing
        .handler_return(completed, HandlerState::Returned, 140)
        .unwrap();
    timing
        .settle_returned(completed, SettledState::Terminal, 150)
        .unwrap();
    timing
        .confirm_reply(
            completed,
            ReplyReceipt::NewlyAcknowledged(completed.reply_key()),
            160,
        )
        .unwrap();
    let next = timing
        .enter(
            OWNER,
            BADGE,
            3,
            0x77,
            ReplyKey::new(3, 0x220).unwrap(),
            20_000_160,
        )
        .unwrap();

    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 20_000_170).unwrap();
    assert!(snapshot.coverage_lost);
    assert!(snapshot
        .top
        .iter()
        .flatten()
        .all(|interval| interval.kind != TimingIntervalKind::NextIngressGap));
    assert!(
        snapshot.top.iter().flatten().any(|interval| interval.kind
            == TimingIntervalKind::UnclassifiedObservationGap
            && interval.token == next
            && interval.from_100ns == 160
            && interval.to_100ns == 20_000_160
            && interval.outcome.is_none()),
        "a missing Call permits an unclassified wall receipt, never a Reply gap: {snapshot:?}"
    );
}

#[test]
fn nested_calls_never_turn_a_handler_return_or_an_inner_reply_into_an_outer_gap() {
    let mut timing = StartThreadCallTiming::<3, 8>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();

    let outer = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x123,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    timing
        .handler_return(outer, HandlerState::Terminal, 120)
        .unwrap();
    let inner = timing
        .enter(
            OWNER,
            BADGE,
            2,
            0x456,
            ReplyKey::new(2, 0x220 + 2).unwrap(),
            130,
        )
        .unwrap();
    timing
        .handler_return(inner, HandlerState::Terminal, 140)
        .unwrap();
    timing
        .confirm_reply(
            inner,
            ReplyReceipt::NewlyAcknowledged(inner.reply_key()),
            150,
        )
        .unwrap();
    timing
        .confirm_reply(
            outer,
            ReplyReceipt::NewlyAcknowledged(outer.reply_key()),
            170,
        )
        .unwrap();
    let after = timing
        .enter(
            OWNER,
            BADGE,
            3,
            0x789,
            ReplyKey::new(3, 0x220 + 3).unwrap(),
            200,
        )
        .unwrap();
    timing
        .handler_return(after, HandlerState::Terminal, 210)
        .unwrap();
    timing
        .confirm_reply(
            after,
            ReplyReceipt::NewlyAcknowledged(after.reply_key()),
            220,
        )
        .unwrap();

    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 230).unwrap();
    let gaps: Vec<_> = snapshot
        .top
        .iter()
        .flatten()
        .filter(|interval| interval.kind == TimingIntervalKind::NextIngressGap)
        .collect();
    assert_eq!(gaps.len(), 1);
    assert_eq!((gaps[0].from_100ns, gaps[0].to_100ns), (170, 200));
    assert_eq!(gaps[0].token.ordinal(), 1);
    assert_eq!(gaps[0].next.unwrap().ordinal(), 3);
    assert!(!snapshot.coverage_lost);
    assert_eq!(snapshot.open_calls, 0);
}

#[test]
fn parked_call_needs_explicit_settlement_before_physical_reply_and_pending_stays_labeled() {
    let mut timing = StartThreadCallTiming::<2, 8>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let parked = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x55,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    timing
        .handler_return(parked, HandlerState::Parked, 120)
        .unwrap();
    assert_eq!(
        timing.confirm_reply(
            parked,
            ReplyReceipt::NewlyAcknowledged(parked.reply_key()),
            130
        ),
        Err(TimingRefusal::NotReplyable)
    );
    timing
        .settle_parked(parked, SettledState::Pending, 190)
        .unwrap();
    timing
        .confirm_reply(
            parked,
            ReplyReceipt::NewlyAcknowledged(parked.reply_key()),
            200,
        )
        .unwrap();
    let next = timing
        .enter(
            OWNER,
            BADGE,
            2,
            0x66,
            ReplyKey::new(2, 0x220 + 2).unwrap(),
            250,
        )
        .unwrap();
    timing
        .handler_return(next, HandlerState::Terminal, 260)
        .unwrap();
    timing
        .confirm_reply(next, ReplyReceipt::NewlyAcknowledged(next.reply_key()), 270)
        .unwrap();

    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 280).unwrap();
    assert!(snapshot.top.iter().flatten().any(|interval| interval.kind
        == TimingIntervalKind::Parked
        && interval.token == parked
        && (interval.from_100ns, interval.to_100ns) == (120, 190)
        && interval.outcome == Some(SettledState::Pending)));
    assert!(snapshot.top.iter().flatten().any(|interval| interval.kind
        == TimingIntervalKind::NextIngressGap
        && interval.token == parked
        && interval.outcome == Some(SettledState::Pending)));
}

#[test]
fn changed_generation_badge_ordinal_and_clock_cannot_claim_an_existing_call() {
    let mut timing = StartThreadCallTiming::<2, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let changed = SpanOwner {
        thread_generation: 2,
        ..OWNER
    };
    assert_eq!(
        timing.enter(
            changed,
            BADGE,
            1,
            0x77,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110
        ),
        Err(TimingRefusal::WrongSpan)
    );
    assert_eq!(
        timing.enter(
            OWNER,
            BADGE + 1,
            1,
            0x77,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110
        ),
        Err(TimingRefusal::WrongSpan)
    );
    let token = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x77,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    assert_eq!(
        timing.enter(
            OWNER,
            BADGE,
            1,
            0x77,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            111
        ),
        Err(TimingRefusal::NonmonotonicOrdinal)
    );
    assert_eq!(
        timing.handler_return(token, HandlerState::Terminal, 109),
        Err(TimingRefusal::ClockRegression)
    );
    timing
        .handler_return(token, HandlerState::Terminal, 120)
        .unwrap();
    assert_eq!(
        timing.confirm_reply(
            token,
            ReplyReceipt::NewlyAcknowledged(token.reply_key()),
            119
        ),
        Err(TimingRefusal::ClockRegression)
    );
    timing
        .confirm_reply(
            token,
            ReplyReceipt::NewlyAcknowledged(token.reply_key()),
            130,
        )
        .unwrap();
    assert_eq!(
        timing.finish(changed, BADGE, REQUEST, 140),
        Err(TimingRefusal::WrongSpan)
    );
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 140).unwrap();
    assert_eq!(snapshot.observed_calls, 1);
}

#[test]
fn capacity_and_uncertainty_explicitly_make_coverage_incomplete() {
    let mut timing = StartThreadCallTiming::<1, 2>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let first = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x99,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    assert_eq!(
        timing.enter(
            OWNER,
            BADGE,
            2,
            0x99,
            ReplyKey::new(2, 0x220 + 2).unwrap(),
            120
        ),
        Err(TimingRefusal::Capacity)
    );
    timing
        .handler_return(first, HandlerState::Uncertain, 130)
        .unwrap();
    assert_eq!(
        timing.confirm_reply(
            first,
            ReplyReceipt::NewlyAcknowledged(first.reply_key()),
            140
        ),
        Err(TimingRefusal::NotReplyable)
    );
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 150).unwrap();
    assert!(snapshot.coverage_lost);
    assert_eq!(snapshot.open_calls, 1);
    assert_eq!(snapshot.observed_calls, 1);
}

#[test]
fn planned_position_cutoff_reports_an_open_reply_without_losing_prior_coverage() {
    let mut timing = StartThreadCallTiming::<2, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let positioned = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x1023,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    timing
        .handler_return(positioned, HandlerState::Parked, 120)
        .unwrap();
    timing
        .settle_parked(positioned, SettledState::Terminal, 130)
        .unwrap();

    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 140).unwrap();
    assert_eq!(snapshot.open_calls, 1);
    assert!(!snapshot.coverage_lost);
    assert_eq!(snapshot.confirmed_replies, 0);
}

#[test]
fn first_ingress_and_no_ingress_have_distinct_request_gap_evidence() {
    let mut timing = StartThreadCallTiming::<1, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let first = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x55,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            180,
        )
        .unwrap();
    timing
        .handler_return(first, HandlerState::Terminal, 190)
        .unwrap();
    timing
        .confirm_reply(
            first,
            ReplyReceipt::NewlyAcknowledged(first.reply_key()),
            200,
        )
        .unwrap();
    let observed = timing.finish(OWNER, BADGE, REQUEST, 210).unwrap();
    assert!(observed.top.iter().flatten().any(|interval| interval.kind
        == TimingIntervalKind::RequestToFirstIngressGap
        && (interval.from_100ns, interval.to_100ns) == (100, 180)
        && interval.token == first));
    assert_eq!(observed.request_without_ingress_100ns, None);

    timing.arm(OWNER, BADGE, REQUEST + 1, 300).unwrap();
    let absent = timing.finish(OWNER, BADGE, REQUEST + 1, 450).unwrap();
    assert_eq!(absent.observed_calls, 0);
    assert_eq!(absent.request_without_ingress_100ns, Some(150));
    assert!(!absent.coverage_lost);
}

#[test]
fn returned_handler_is_not_replyable_until_the_tail_proves_its_disposition() {
    let mut timing = StartThreadCallTiming::<1, 5>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let call = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x1023,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    timing
        .handler_return(call, HandlerState::Returned, 120)
        .unwrap();
    assert_eq!(
        timing.confirm_reply(call, ReplyReceipt::NewlyAcknowledged(call.reply_key()), 130),
        Err(TimingRefusal::NotReplyable)
    );
    timing
        .settle_returned(call, SettledState::Terminal, 140)
        .unwrap();
    timing
        .confirm_reply(call, ReplyReceipt::NewlyAcknowledged(call.reply_key()), 150)
        .unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 160).unwrap();
    assert!(
        snapshot
            .top
            .iter()
            .flatten()
            .any(|interval| interval.kind == TimingIntervalKind::TailDecision
                && (interval.from_100ns, interval.to_100ns) == (120, 140))
    );
    assert_eq!(snapshot.confirmed_replies, 1);
    assert!(!snapshot.coverage_lost);
}

#[test]
fn failed_physical_reply_is_uncertain_and_cannot_be_replayed_as_acknowledged() {
    let mut timing = StartThreadCallTiming::<1, 5>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let call = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x55,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    timing
        .handler_return(call, HandlerState::Returned, 120)
        .unwrap();
    timing
        .settle_returned(call, SettledState::Terminal, 130)
        .unwrap();
    timing.mark_uncertain_reply(call, 140).unwrap();
    assert_eq!(
        timing.confirm_reply(call, ReplyReceipt::NewlyAcknowledged(call.reply_key()), 150),
        Err(TimingRefusal::NotReplyable)
    );
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 160).unwrap();
    assert!(snapshot.coverage_lost);
    assert_eq!(snapshot.confirmed_replies, 0);
    assert_eq!(snapshot.open_calls, 1);
}

#[test]
fn a_proven_callback_redirect_parks_the_returned_handler_until_settlement() {
    let mut timing = StartThreadCallTiming::<1, 6>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let call = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x1023,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    timing
        .handler_return(call, HandlerState::Returned, 120)
        .unwrap();
    timing.park_returned(call, 130).unwrap();
    assert_eq!(
        timing.confirm_reply(call, ReplyReceipt::NewlyAcknowledged(call.reply_key()), 140),
        Err(TimingRefusal::NotReplyable)
    );
    timing
        .settle_parked(call, SettledState::Terminal, 150)
        .unwrap();
    timing
        .confirm_reply(call, ReplyReceipt::NewlyAcknowledged(call.reply_key()), 160)
        .unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 170).unwrap();
    assert!(
        snapshot
            .top
            .iter()
            .flatten()
            .any(|interval| interval.kind == TimingIntervalKind::Parked
                && (interval.from_100ns, interval.to_100ns) == (130, 150))
    );
}

#[test]
fn cutoff_keeps_the_duration_of_an_open_call_visible_without_losing_coverage() {
    let mut timing = StartThreadCallTiming::<1, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let call = timing
        .enter(
            OWNER,
            BADGE,
            1,
            0x504,
            ReplyKey::new(1, 0x220 + 1).unwrap(),
            110,
        )
        .unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 10110).unwrap();
    assert_eq!(snapshot.open_calls, 1);
    assert!(!snapshot.coverage_lost);
    assert!(
        snapshot
            .top
            .iter()
            .flatten()
            .any(|interval| interval.kind == TimingIntervalKind::OpenCall
                && interval.token == call
                && interval.duration_100ns() == 10000)
    );
}

#[test]
fn position_cutoff_keeps_the_last_exact_acknowledged_reply_gap_outside_top_capacity() {
    let mut timing = StartThreadCallTiming::<1, 0>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let call = timing
        .enter(OWNER, BADGE, 1, 0x119, ReplyKey::new(7, 0x220).unwrap(), 110)
        .unwrap();
    timing.handler_return(call, HandlerState::Returned, 120).unwrap();
    timing.settle_returned(call, SettledState::Pending, 130).unwrap();
    timing
        .confirm_reply(call, ReplyReceipt::NewlyAcknowledged(call.reply_key()), 140)
        .unwrap();
    let changed = SpanOwner { thread_generation: 2, ..OWNER };
    assert_eq!(
        timing.finish(changed, BADGE, REQUEST, 240),
        Err(TimingRefusal::WrongSpan)
    );
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 240).unwrap();
    let gap = snapshot.last_confirmed_reply_to_position.unwrap();
    assert_eq!(gap.token, call);
    assert_eq!(gap.from_100ns, 140);
    assert_eq!(gap.to_100ns, 240);
    assert_eq!(gap.outcome, SettledState::Pending);
    assert_eq!(snapshot.top, []);
    assert_eq!(snapshot.open_calls, 0);
    assert!(!snapshot.coverage_lost);
}

#[test]
fn position_cutoff_cannot_classify_an_open_or_uncertain_reply_as_a_gap() {
    let mut timing = StartThreadCallTiming::<2, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let confirmed = timing
        .enter(OWNER, BADGE, 1, 0x119, ReplyKey::new(1, 0x220).unwrap(), 110)
        .unwrap();
    timing.handler_return(confirmed, HandlerState::Terminal, 120).unwrap();
    timing
        .confirm_reply(confirmed, ReplyReceipt::NewlyAcknowledged(confirmed.reply_key()), 130)
        .unwrap();
    let open = timing
        .enter(OWNER, BADGE, 2, 0x91, ReplyKey::new(2, 0x221).unwrap(), 140)
        .unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 240).unwrap();
    assert_eq!(snapshot.open_calls, 1);
    assert_eq!(snapshot.last_confirmed_reply_to_position, None);
    assert!(snapshot.top.iter().flatten().any(|entry| entry.token == open));

    timing.arm(OWNER, BADGE, REQUEST + 1, 300).unwrap();
    let uncertain = timing
        .enter(OWNER, BADGE, 1, 0x91, ReplyKey::new(3, 0x220).unwrap(), 310)
        .unwrap();
    timing.handler_return(uncertain, HandlerState::Terminal, 320).unwrap();
    timing.mark_uncertain_reply(uncertain, 330).unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST + 1, 430).unwrap();
    assert!(snapshot.coverage_lost);
    assert_eq!(snapshot.last_confirmed_reply_to_position, None);
}

#[test]
fn unobserved_exit_after_a_confirmed_reply_fences_the_position_gap() {
    let mut timing = StartThreadCallTiming::<1, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let confirmed = timing
        .enter(OWNER, BADGE, 1, 0x119, ReplyKey::new(1, 0x220).unwrap(), 110)
        .unwrap();
    timing.handler_return(confirmed, HandlerState::Terminal, 120).unwrap();
    timing
        .confirm_reply(confirmed, ReplyReceipt::NewlyAcknowledged(confirmed.reply_key()), 130)
        .unwrap();
    let unobserved = timing
        .enter(OWNER, BADGE, 2, 0x91, ReplyKey::new(2, 0x221).unwrap(), 140)
        .unwrap();
    timing.abandon_unobserved(unobserved, 150).unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 240).unwrap();
    assert_eq!(snapshot.confirmed_replies, 1);
    assert_eq!(snapshot.early_exits, 1);
    assert_eq!(snapshot.open_calls, 0);
    assert_eq!(snapshot.last_confirmed_reply_to_position, None);
}

#[test]
fn overlapping_start_requests_refuse_a_false_complete_trace() {
    let mut timing = StartThreadCallTiming::<1, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    assert_eq!(
        timing.arm(OWNER, BADGE, REQUEST + 1, 110),
        Err(TimingRefusal::AlreadyArmed)
    );
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 120).unwrap();
    assert!(snapshot.coverage_lost);
}

#[test]
fn capacity_snapshot_identifies_exact_open_calls_without_consuming_or_acknowledging_them() {
    let mut timing = StartThreadCallTiming::<16, 8>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let mut admitted = [None; 16];
    for ordinal in 1..=16_u64 {
        admitted[(ordinal - 1) as usize] = Some(
            timing
                .enter(
                    OWNER,
                    BADGE,
                    ordinal,
                    0x1000 + ordinal as u32,
                    ReplyKey::new(ordinal, 0x200 + ordinal).unwrap(),
                    100 + ordinal * 10,
                )
                .unwrap(),
        );
    }
    let first = admitted[0].unwrap();
    timing
        .handler_return(first, HandlerState::Returned, 300)
        .unwrap();
    timing
        .settle_returned(first, SettledState::Terminal, 310)
        .unwrap();
    assert_eq!(
        timing.enter(
            OWNER,
            BADGE,
            17,
            0x1011,
            ReplyKey::new(17, 0x211).unwrap(),
            400,
        ),
        Err(TimingRefusal::Capacity)
    );

    let changed_owner = SpanOwner {
        thread_generation: OWNER.thread_generation + 1,
        ..OWNER
    };
    assert_eq!(
        timing.open_calls_snapshot(changed_owner, BADGE, REQUEST, 500),
        Err(TimingRefusal::WrongSpan)
    );
    let rows = timing
        .open_calls_snapshot(OWNER, BADGE, REQUEST, 500)
        .unwrap();
    assert_eq!(rows.iter().flatten().count(), 16);
    for ordinal in 1..=16_u64 {
        let row = rows
            .iter()
            .flatten()
            .find(|row| row.token.ordinal() == ordinal)
            .unwrap();
        assert_eq!(row.token.owner(), OWNER);
        assert_eq!(row.token.badge(), BADGE);
        assert_eq!(row.token.request_dispatch_id(), REQUEST);
        assert_eq!(row.token.ssn(), 0x1000 + ordinal as u32);
        assert_eq!(row.token.reply_key().admission_sequence(), ordinal);
        assert_eq!(row.token.reply_key().reply(), 0x200 + ordinal);
        assert_eq!(row.elapsed_100ns, 500 - (100 + ordinal * 10));
        assert_eq!(
            row.phase,
            if ordinal == 1 {
                OpenCallPhase::Settled(SettledState::Terminal)
            } else {
                OpenCallPhase::Entered
            }
        );
    }
    let later = timing
        .open_calls_snapshot(OWNER, BADGE, REQUEST, 510)
        .unwrap();
    assert_eq!(later.iter().flatten().count(), 16);
    assert_eq!(
        later
            .iter()
            .flatten()
            .find(|row| row.token == first)
            .unwrap()
            .elapsed_100ns,
        400
    );

    timing
        .confirm_reply(
            first,
            ReplyReceipt::NewlyAcknowledged(first.reply_key()),
            520,
        )
        .unwrap();
    let final_rows = timing
        .open_calls_snapshot(OWNER, BADGE, REQUEST, 530)
        .unwrap();
    assert_eq!(final_rows.iter().flatten().count(), 15);
    let final_snapshot = timing.finish(OWNER, BADGE, REQUEST, 540).unwrap();
    assert_eq!(final_snapshot.confirmed_replies, 1);
    assert_eq!(final_snapshot.open_calls, 15);
    assert!(final_snapshot.coverage_lost);
}


fn confirm_timed_call<const CALLS: usize, const TOP: usize>(
    timing: &mut StartThreadCallTiming<CALLS, TOP>,
    ordinal: u64,
    ssn: u32,
    entered: u64,
    replied: u64,
    result: HandlerState,
) {
    let key = ReplyKey::new(ordinal, 0x220).unwrap();
    let call = timing.enter(OWNER, BADGE, ordinal, ssn, key, entered).unwrap();
    timing.handler_return(call, result, entered + 1).unwrap();
    timing.confirm_reply(call, ReplyReceipt::NewlyAcknowledged(key), replied).unwrap();
}

#[test]
fn confirmed_call_aggregates_rank_cumulative_time_and_count_pending_replies() {
    let mut timing = StartThreadCallTiming::<1, 2>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    confirm_timed_call(&mut timing, 1, 0, 110, 150, HandlerState::Terminal);
    confirm_timed_call(&mut timing, 2, 0, 160, 190, HandlerState::Pending);
    confirm_timed_call(&mut timing, 3, 0x55, 200, 260, HandlerState::Terminal);
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 270).unwrap();
    let summary = snapshot.confirmed_calls;
    assert_eq!(summary.total.replies, snapshot.confirmed_replies);
    assert_eq!((summary.total.replies, summary.total.pending_replies,
        summary.total.total_100ns, summary.total.max_100ns), (3, 1, 130, 60));
    assert_eq!(summary.represented_ssns, 2);
    assert_eq!(summary.overflow.replies, 0);
    let first = summary.top[0].unwrap();
    let second = summary.top[1].unwrap();
    assert_eq!((first.ssn, first.durations.replies, first.durations.pending_replies,
        first.durations.total_100ns, first.durations.max_100ns), (0, 2, 1, 70, 40));
    assert_eq!((second.ssn, second.durations.replies, second.durations.total_100ns), (0x55, 1, 60));
}

#[test]
fn confirmed_call_aggregate_excludes_unproven_uncertain_abandoned_and_open_calls() {
    let mut timing = StartThreadCallTiming::<5, 4>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let key = ReplyKey::new(1, 0x220).unwrap();
    let first = timing.enter(OWNER, BADGE, 1, 0x55, key, 110).unwrap();
    timing.handler_return(first, HandlerState::Terminal, 120).unwrap();
    timing.confirm_reply(first, ReplyReceipt::NewlyAcknowledged(key), 130).unwrap();
    let current_key = ReplyKey::new(2, 0x220).unwrap();
    let stale = timing.enter(OWNER, BADGE, 2, 0x66, current_key, 140).unwrap();
    timing.handler_return(stale, HandlerState::Terminal, 150).unwrap();
    assert_eq!(timing.confirm_reply(first, ReplyReceipt::NewlyAcknowledged(key), 151),
        Err(TimingRefusal::UnknownCall));
    assert_eq!(timing.confirm_reply(stale, ReplyReceipt::NewlyAcknowledged(key), 152),
        Err(TimingRefusal::UnprovenReply));
    assert_eq!(timing.confirm_reply(stale, ReplyReceipt::AlreadyAcknowledged, 153),
        Err(TimingRefusal::UnprovenReply));
    let uncertain = timing.enter(OWNER, BADGE, 3, 0x77, ReplyKey::new(3, 0x221).unwrap(), 160).unwrap();
    timing.handler_return(uncertain, HandlerState::Terminal, 170).unwrap();
    timing.mark_uncertain_reply(uncertain, 180).unwrap();
    assert_eq!(timing.confirm_reply(uncertain, ReplyReceipt::NewlyAcknowledged(uncertain.reply_key()), 181),
        Err(TimingRefusal::NotReplyable));
    let abandoned = timing.enter(OWNER, BADGE, 4, 0x88, ReplyKey::new(4, 0x222).unwrap(), 190).unwrap();
    timing.abandon_unobserved(abandoned, 200).unwrap();
    let open = timing.enter(OWNER, BADGE, 5, 0x99, ReplyKey::new(5, 0x223).unwrap(), 210).unwrap();
    assert_eq!(timing.confirm_reply(open, ReplyReceipt::NewlyAcknowledged(open.reply_key()), 211),
        Err(TimingRefusal::NotReplyable));
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 220).unwrap();
    assert!(snapshot.coverage_lost);
    assert_eq!(snapshot.confirmed_replies, 1);
    assert_eq!(snapshot.open_calls, 3);
    assert_eq!(snapshot.confirmed_calls.total.replies, 1);
    assert_eq!(snapshot.confirmed_calls.total.total_100ns, 20);
    assert_eq!(snapshot.confirmed_calls.represented_ssns, 1);
    assert_eq!(snapshot.confirmed_calls.top[0].unwrap().ssn, 0x55);
    assert!(snapshot.confirmed_calls.top[1..].iter().all(Option::is_none));
}

#[test]
fn confirmed_call_aggregate_preserves_known_ssns_and_reports_capacity_overflow() {
    use nt_hosted_runtime::CONFIRMED_CALL_AGGREGATE_CAPACITY as CAPACITY;
    let mut timing = StartThreadCallTiming::<1, 2>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let mut now = 110;
    for index in 0..CAPACITY + 2 {
        confirm_timed_call(&mut timing, index as u64 + 1, index as u32,
            now, now + 10, HandlerState::Terminal);
        now += 20;
    }
    confirm_timed_call(&mut timing, CAPACITY as u64 + 3, 0, now, now + 15, HandlerState::Pending);
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, now + 20).unwrap();
    let summary = snapshot.confirmed_calls;
    assert_eq!(summary.represented_ssns, CAPACITY);
    assert_eq!(summary.total.replies, (CAPACITY + 3) as u64);
    assert_eq!(summary.total.replies, snapshot.confirmed_replies);
    assert_eq!((summary.overflow.replies, summary.overflow.total_100ns, summary.overflow.max_100ns),
        (2, 20, 10));
    assert_eq!(summary.total.total_100ns, ((CAPACITY + 2) * 10 + 15) as u64);
    assert_eq!(summary.top[0].unwrap().ssn, 0);
    assert_eq!(summary.top[0].unwrap().durations.total_100ns, 25);
    assert_eq!(summary.top[1].unwrap().ssn, 1); // stable equal-duration ranking
    assert!(!snapshot.coverage_lost); // aggregate overflow is separate from Call evidence loss
}

#[test]
fn confirmed_call_aggregate_preserves_overlapping_intervals_and_resets_on_new_span() {
    let mut timing = StartThreadCallTiming::<2, 0>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let outer = timing.enter(OWNER, BADGE, 1, 0x55, ReplyKey::new(1, 0x220).unwrap(), 110).unwrap();
    timing.handler_return(outer, HandlerState::Parked, 120).unwrap();
    confirm_timed_call(&mut timing, 2, 0x66, 130, 180, HandlerState::Terminal);
    timing.settle_parked(outer, SettledState::Terminal, 190).unwrap();
    timing.confirm_reply(outer, ReplyReceipt::NewlyAcknowledged(outer.reply_key()), 210).unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 220).unwrap();
    assert_eq!(snapshot.confirmed_calls.total.replies, 2);
    assert_eq!(snapshot.confirmed_calls.total.total_100ns, 150);
    assert!(snapshot.confirmed_calls.total.total_100ns > snapshot.finish_at_100ns - snapshot.request_at_100ns);
    assert_eq!(snapshot.confirmed_calls.represented_ssns, 2);
    assert!(snapshot.confirmed_calls.top.is_empty());
    timing.arm(OWNER, BADGE, REQUEST + 1, 300).unwrap();
    confirm_timed_call(&mut timing, 3, 0x77, 310, 320, HandlerState::Pending);
    let next = timing.finish(OWNER, BADGE, REQUEST + 1, 330).unwrap();
    assert_eq!((next.confirmed_calls.total.replies, next.confirmed_calls.total.pending_replies,
        next.confirmed_calls.total.total_100ns, next.confirmed_calls.represented_ssns), (1, 1, 10, 1));
}

#[test]
fn early_published_file_park_note_accepts_only_one_exact_parked_call_per_row() {
    let mut timing = StartThreadCallTiming::<1, 2>::new();
    timing.arm(OWNER, BADGE, REQUEST, 100).unwrap();
    let first = timing.enter(OWNER, BADGE, 1, 0xbf, ReplyKey::new(1, 0x220).unwrap(), 110).unwrap();
    assert_eq!(timing.note_early_published_file_park(first), Err(TimingRefusal::InvalidTransition));
    timing.handler_return(first, HandlerState::Returned, 120).unwrap();
    assert_eq!(timing.note_early_published_file_park(first), Err(TimingRefusal::InvalidTransition));
    timing.park_returned(first, 130).unwrap();
    timing.note_early_published_file_park(first).unwrap();
    assert_eq!(timing.note_early_published_file_park(first), Err(TimingRefusal::InvalidTransition));
    timing.settle_parked(first, SettledState::Terminal, 140).unwrap();
    assert_eq!(timing.note_early_published_file_park(first), Err(TimingRefusal::InvalidTransition));
    timing.confirm_reply(first, ReplyReceipt::NewlyAcknowledged(first.reply_key()), 150).unwrap();
    assert_eq!(timing.note_early_published_file_park(first), Err(TimingRefusal::UnknownCall));

    let successor = timing.enter(OWNER, BADGE, 2, 0xbf, ReplyKey::new(2, 0x220).unwrap(), 160).unwrap();
    timing.handler_return(successor, HandlerState::Returned, 170).unwrap();
    timing.park_returned(successor, 180).unwrap();
    // A reused row and numeric Reply identify a different exact Call.
    assert_eq!(timing.note_early_published_file_park(first), Err(TimingRefusal::UnknownCall));
    timing.note_early_published_file_park(successor).unwrap();
    timing.abandon_unobserved(successor, 190).unwrap();

    let ordinary = timing.enter(OWNER, BADGE, 3, 0xbf, ReplyKey::new(3, 0x220).unwrap(), 200).unwrap();
    timing.handler_return(ordinary, HandlerState::Returned, 210).unwrap();
    timing.park_returned(ordinary, 220).unwrap();
    timing.settle_parked(ordinary, SettledState::Terminal, 230).unwrap();
    timing.confirm_reply(ordinary, ReplyReceipt::NewlyAcknowledged(ordinary.reply_key()), 240).unwrap();
    let snapshot = timing.finish(OWNER, BADGE, REQUEST, 250).unwrap();
    assert_eq!(snapshot.early_published_file_parks, 2);
    assert_eq!(snapshot.confirmed_replies, 2);
    assert!(snapshot.coverage_lost);

    timing.arm(OWNER, BADGE, REQUEST + 1, 300).unwrap();
    assert_eq!(timing.note_early_published_file_park(first), Err(TimingRefusal::WrongSpan));
    let next = timing.finish(OWNER, BADGE, REQUEST + 1, 310).unwrap();
    assert_eq!(next.early_published_file_parks, 0);
}
