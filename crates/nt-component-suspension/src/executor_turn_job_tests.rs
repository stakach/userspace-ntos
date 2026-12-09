// Root-owned turns: root itself Calls a pool member's private endpoint with no hosted caller.
// The fixtures reuse the live-job fault binding, endpoint claim and rearm proof helpers.
use super::*;

/// A run with a supervisor binding and one bound, entered StateCensus turn.
fn entered_turn() -> (
    Root,
    ExecutorRun,
    ExecutorHandle,
    TcbIdentity,
    PhysicalTcbClaim,
    FaultReplyOwners,
    PhysicalWorkerEndpointClaim,
    TurnJobId,
) {
    let (mut root, run, executor, tcb, claim, replies) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let job = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    root.table
        .mark_turn_call_entered(&run, job, &endpoint)
        .unwrap();
    (root, run, executor, tcb, claim, replies, endpoint, job)
}

fn turn_terminal(
    job: TurnJobId,
    result: u64,
    private_reply: RootReplyIdentity,
    rearm: ExactPassiveReceiveProof,
) -> TurnTerminal {
    // SAFETY: memory-only fixture of a complete checked ReplyRecv and its later rearm query.
    unsafe { TurnTerminal::acknowledged(job, result, private_reply, rearm).unwrap() }
}

#[test]
fn exact_turn_terminal_returns_the_token_and_result_and_clears_the_fault_binding() {
    let (mut root, run, executor, _, claim, replies, endpoint, job) = entered_turn();
    assert_eq!(job.turn(), RootTurn::StateCensus);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    assert_eq!(root.table.live_job(executor), Ok(None));
    let terminal = turn_terminal(
        job,
        0x1234_5678_9abc,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    let (token, result) = root.table.accept_turn_terminal(run, terminal).unwrap();
    root.token = Some(token);
    assert_eq!(result, 0x1234_5678_9abc);
    // No hosted Reply exists for a root turn, so the worker is immediately eligible again.
    assert_eq!(root.state(executor), ExecutorState::Idle);
    assert_eq!(root.table.turn_job(executor), Ok(None));
    let next = root.resume(Unrouted);
    assert_eq!(next.executor(), executor);
    // The earlier fault binding was cleared, so the next run binds afresh.
    bind_fault(&mut root, &next, &claim, replies.root, replies.supervisor);
    root.yields(next, Idle);
}

#[test]
fn turn_bind_refuses_foreign_run_missing_supervisor_and_mismatched_endpoint() {
    let (mut root, run, executor, _, claim, _) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);

    let (other, other_run, _, _, other_claim, _) = active_fault_binding();
    let other_endpoint = worker_endpoint(&other_claim, 0x180, 1);
    assert_eq!(
        root.table
            .bind_turn_job(&other_run, &other_endpoint, RootTurn::StateCensus),
        Err(ExecutorError::WrongTable),
    );
    drop(other);

    let foreign_claim = unsafe { PhysicalTcbClaim::new(TcbIdentity::new(0x21, 8), 0x121).unwrap() };
    let foreign_endpoint = worker_endpoint(&foreign_claim, 0x182, 1);
    assert_eq!(
        root.table
            .bind_turn_job(&run, &foreign_endpoint, RootTurn::StateCensus),
        Err(ExecutorError::LiveJobIdentityMismatch),
    );
    assert_eq!(root.table.turn_job(executor), Ok(None));
    assert_eq!(root.state(executor), ExecutorState::Running);
    root.yields(run, Idle);

    // Without the supervisor binding no fault of the turn could be settled.
    let unbound = root.resume(Unrouted);
    assert_eq!(
        root.table
            .bind_turn_job(&unbound, &endpoint, RootTurn::StateCensus),
        Err(ExecutorError::FaultBindingState),
    );
    assert_eq!(root.table.turn_job(executor), Ok(None));
    root.yields(unbound, Idle);
}

#[test]
fn one_run_holds_at_most_one_turn_or_live_job() {
    let (mut root, run, executor, _, claim, _) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let turn = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    assert_eq!(
        root.table
            .bind_turn_job(&run, &endpoint, RootTurn::StateCensus),
        Err(ExecutorError::LiveJobOutstanding),
    );
    let (hosted_owner, hosted_reply) = hosted_reply_owner();
    let (error, refused) = root
        .table
        .bind_live_job(
            &run,
            &hosted_owner,
            hosted_reply,
            &endpoint,
            hosted_claim(hosted_reply),
        )
        .unwrap_err();
    assert_eq!(error, ExecutorError::LiveJobOutstanding);
    assert_eq!(refused.hosted_reply(), hosted_reply);
    assert_eq!(root.table.turn_job(executor), Ok(Some(turn)));
    assert_eq!(root.table.live_job(executor), Ok(None));

    let (mut live_root, live_run, live_executor, _, live_claim, _) = active_fault_binding();
    let live_endpoint = worker_endpoint(&live_claim, 0x180, 1);
    let live = live_root
        .table
        .bind_live_job(
            &live_run,
            &hosted_owner,
            hosted_reply,
            &live_endpoint,
            hosted_claim(hosted_reply),
        )
        .unwrap();
    assert_eq!(
        live_root
            .table
            .bind_turn_job(&live_run, &live_endpoint, RootTurn::StateCensus),
        Err(ExecutorError::LiveJobOutstanding),
    );
    assert_eq!(live_root.table.live_job(live_executor), Ok(Some(live)));
    assert_eq!(live_root.table.turn_job(live_executor), Ok(None));
}

#[test]
fn turn_call_entry_is_recorded_once_for_the_exact_job_and_endpoint() {
    let (mut root, run, executor, _, claim, _) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let wrong_endpoint = worker_endpoint(&claim, 0x181, 2);
    let job = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    let (mut other, other_run, _, _, other_claim, _) = active_fault_binding();
    let other_endpoint = worker_endpoint(&other_claim, 0x180, 1);
    let other_job = other
        .table
        .bind_turn_job(&other_run, &other_endpoint, RootTurn::StateCensus)
        .unwrap();
    assert_eq!(
        root.table
            .mark_turn_call_entered(&run, other_job, &endpoint),
        Err(ExecutorError::LiveJobIdentityMismatch),
    );
    assert_eq!(
        root.table
            .mark_turn_call_entered(&run, job, &wrong_endpoint),
        Err(ExecutorError::LiveJobIdentityMismatch),
    );
    assert_eq!(
        root.table
            .mark_turn_call_entered(&other_run, job, &endpoint),
        Err(ExecutorError::WrongTable),
    );
    root.table
        .mark_turn_call_entered(&run, job, &endpoint)
        .unwrap();
    assert_eq!(
        root.table.mark_turn_call_entered(&run, job, &endpoint),
        Err(ExecutorError::LiveJobIdentityMismatch),
    );
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
}

#[test]
fn turn_terminal_that_never_entered_its_call_quarantines_and_returns_the_run() {
    let (mut root, run, executor, _, claim, replies) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let job = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    let terminal = turn_terminal(
        job,
        1,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    let (error, returned, _) = root.table.accept_turn_terminal(run, terminal).unwrap_err();
    assert_eq!(error, ExecutorError::LiveTerminalUncertain);
    assert_eq!(returned.executor(), executor);
    assert_eq!(root.state(executor), ExecutorState::Quarantined);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    assert!(root.token.is_none());
}

#[test]
fn wrong_private_reply_or_rearm_quarantines_the_turn_and_returns_the_run() {
    for wrong in 0..3 {
        let (mut root, run, executor, _, claim, replies, endpoint, job) = entered_turn();
        let other_replies = FaultReplyOwners::new();
        let wrong_endpoint = worker_endpoint(&claim, 0x181, 2);
        let foreign = Root::new(1, 1);
        let (reply, proof) = match wrong {
            0 => (
                other_replies.root,
                exact_rearm(executor, &endpoint, replies.root),
            ),
            1 => (
                replies.root,
                exact_rearm(executor, &wrong_endpoint, replies.root),
            ),
            _ => (
                replies.root,
                exact_rearm(foreign.executors[0], &endpoint, replies.root),
            ),
        };
        let (error, returned, _) = root
            .table
            .accept_turn_terminal(run, turn_terminal(job, 1, reply, proof))
            .unwrap_err();
        assert_eq!(
            error,
            ExecutorError::LiveJobIdentityMismatch,
            "case {wrong}"
        );
        assert_eq!(returned.executor(), executor);
        assert_eq!(root.state(executor), ExecutorState::Quarantined);
        assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
        assert!(root.token.is_none());
        assert!(root.table.accept_yield(returned, Idle).is_err());
    }
}

#[test]
fn uncertain_turn_terminal_without_result_or_rearm_quarantines_the_turn() {
    let (mut root, run, executor, _, _, replies, _, job) = entered_turn();
    let uncertain = unsafe { TurnTerminal::uncertain(job, replies.root) }.unwrap();
    let (error, returned, _) = root.table.accept_turn_terminal(run, uncertain).unwrap_err();
    assert_eq!(error, ExecutorError::LiveTerminalUncertain);
    assert_eq!(returned.executor(), executor);
    assert_eq!(root.state(executor), ExecutorState::Quarantined);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    assert!(root.token.is_none());
}

#[test]
fn stale_turn_terminal_cannot_settle_a_later_turn_on_the_same_worker() {
    let (mut root, run, executor, _, claim, replies, endpoint, first) = entered_turn();
    let terminal = turn_terminal(
        first,
        0,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    root.token = Some(root.table.accept_turn_terminal(run, terminal).unwrap().0);

    let next = root.resume(Unrouted);
    bind_fault(&mut root, &next, &claim, replies.root, replies.supervisor);
    let second = root
        .table
        .bind_turn_job(&next, &endpoint, RootTurn::StateCensus)
        .unwrap();
    root.table
        .mark_turn_call_entered(&next, second, &endpoint)
        .unwrap();
    assert_ne!(first, second);
    assert_eq!(second.nonce(), first.nonce() + 1);
    let stale = turn_terminal(
        first,
        7,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    let (error, returned, _) = root.table.accept_turn_terminal(next, stale).unwrap_err();
    assert_eq!(error, ExecutorError::LiveJobIdentityMismatch);
    assert_eq!(returned.executor(), executor);
    assert_eq!(root.state(executor), ExecutorState::Quarantined);
    assert_eq!(root.table.turn_job(executor), Ok(Some(second)));
    assert!(root.token.is_none());
}

#[test]
fn turn_abort_before_native_returns_the_token_but_an_entered_turn_stays_bound() {
    let (mut root, run, executor, _, claim, replies) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let wrong_endpoint = worker_endpoint(&claim, 0x181, 2);
    let job = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    // The bare fault binding cannot be unwound underneath a bound turn.
    let binding = unsafe {
        ExecutorFaultBinding::from_native(executor, &claim, replies.root, replies.supervisor)
            .unwrap()
    };
    let (error, run, _) =
        unsafe { root.table.abort_fault_binding_before_native(run, binding) }.unwrap_err();
    assert_eq!(error, ExecutorError::LiveJobOutstanding);
    let (error, run) = unsafe {
        root.table
            .abort_turn_job_before_native(run, job, &wrong_endpoint)
    }
    .unwrap_err();
    assert_eq!(error, ExecutorError::LiveJobIdentityMismatch);
    assert_eq!(root.state(executor), ExecutorState::Running);
    let token = unsafe { root.table.abort_turn_job_before_native(run, job, &endpoint) }.unwrap();
    root.token = Some(token);
    assert_eq!(root.state(executor), ExecutorState::Idle);
    assert_eq!(root.table.turn_job(executor), Ok(None));

    let (mut root, run, executor, _, _, _, endpoint, job) = entered_turn();
    let (error, _run) =
        unsafe { root.table.abort_turn_job_before_native(run, job, &endpoint) }.unwrap_err();
    assert_eq!(error, ExecutorError::LiveJobOutstanding);
    assert_eq!(root.state(executor), ExecutorState::Running);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
}

#[test]
fn generic_yield_is_refused_while_a_turn_is_outstanding() {
    let (mut root, mut run, executor, _, _, _, _, job) = entered_turn();
    for yielded in [Idle, Done] {
        let (error, returned) = root.refused_yield(run, yielded);
        assert_eq!(error, ExecutorError::LiveJobOutstanding);
        run = returned;
    }
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    assert_eq!(run.executor(), executor);
}

#[test]
fn turn_and_live_jobs_share_one_nonwrapping_sequence() {
    let (mut root, run, _, _, claim, _) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let (hosted_owner, hosted_reply) = hosted_reply_owner();
    let live = root
        .table
        .bind_live_job(
            &run,
            &hosted_owner,
            hosted_reply,
            &endpoint,
            hosted_claim(hosted_reply),
        )
        .unwrap();
    let (token, _) = unsafe {
        root.table
            .abort_live_job_before_native(run, live, &hosted_owner, hosted_reply, &endpoint)
    }
    .unwrap();
    root.token = Some(token);
    let run = root.resume(Unrouted);
    let replies = FaultReplyOwners::new();
    bind_fault(&mut root, &run, &claim, replies.root, replies.supervisor);
    let turn = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    assert_eq!(turn.nonce(), live.nonce() + 1);
    let token = unsafe {
        root.table
            .abort_turn_job_before_native(run, turn, &endpoint)
    }
    .unwrap();
    root.token = Some(token);

    let run = root.resume(Unrouted);
    bind_fault(&mut root, &run, &claim, replies.root, replies.supervisor);
    root.table.next_job_sequence = u64::MAX;
    assert_eq!(
        root.table
            .bind_turn_job(&run, &endpoint, RootTurn::StateCensus),
        Err(ExecutorError::IdentityExhausted),
    );
    assert_eq!(root.table.turn_job(run.executor()), Ok(None));
    assert_eq!(root.table.next_job_sequence, u64::MAX);
}

#[test]
fn faulted_turn_is_retained_until_fault_retirement_and_the_reused_slot_has_no_turn() {
    let (mut root, run, executor, tcb, claim, mut replies) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let job = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    root.table
        .mark_turn_call_entered(&run, job, &endpoint)
        .unwrap();
    let report = fault_report(executor, tcb, 0x120, replies.root, replies.supervisor);
    root.token = Some(root.table.accept_fault_terminal(run, report).unwrap());
    assert_eq!(root.state(executor), ExecutorState::Faulted);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    assert_eq!(root.refused(Unrouted), ExecutorError::NoIdleExecutor);

    let retired_tcb = unsafe { TcbRetirementObservation::new(tcb) };
    root.table
        .observe_fault_retirement(
            root.token.as_ref().unwrap(),
            executor,
            FaultRetirementObservation::Tcb(retired_tcb),
        )
        .unwrap();
    let retired_root = replies.retire_root();
    root.table
        .observe_fault_retirement(
            root.token.as_ref().unwrap(),
            executor,
            FaultRetirementObservation::Reply(retired_root),
        )
        .unwrap();
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    assert_eq!(root.register(), Err(ExecutorError::NoCapacity));
    let retired_supervisor = replies.retire_supervisor();
    root.table
        .observe_fault_retirement(
            root.token.as_ref().unwrap(),
            executor,
            FaultRetirementObservation::Reply(retired_supervisor),
        )
        .unwrap();
    // A root turn has no hosted Reply to settle: physical retirement alone frees the slot.
    assert_eq!(root.state(executor), ExecutorState::Retired);
    assert_eq!(root.table.turn_job(executor), Ok(None));
    let replacement = root.register().unwrap();
    assert_eq!(replacement.index(), executor.index());
    assert_eq!(root.table.turn_job(replacement), Ok(None));
    assert_eq!(root.table.live_job(replacement), Ok(None));
}

// #382 step 2c: a turn parks at its provider's receive and resumes only on its exact arrival.

fn turn_parked(
    job: TurnJobId,
    wait: ExecutorWait,
    private_reply: RootReplyIdentity,
    rearm: ExactPassiveReceiveProof,
) -> TurnParked {
    // SAFETY: memory-only fixture of a checked park ReplyRecv, its rearm query and an observed
    // zero drive depth.
    unsafe {
        TurnParked::acknowledged(job, wait, private_reply, rearm, NoBatchDrive::attest()).unwrap()
    }
}

/// Resume the parked turn for `cause` and enter its next private Call under a fresh binding.
fn resume_parked_turn(
    root: &mut Root,
    cause: ExecutorResume,
    claim: &PhysicalTcbClaim,
    replies: &FaultReplyOwners,
    endpoint: &PhysicalWorkerEndpointClaim,
    job: TurnJobId,
) -> ExecutorRun {
    let run = root.resume(cause);
    bind_fault(root, &run, claim, replies.root, replies.supervisor);
    root.table
        .mark_turn_call_entered(&run, job, endpoint)
        .unwrap();
    run
}

#[test]
fn a_parked_turn_keeps_its_job_and_resumes_only_on_its_exact_arrival() {
    let (mut root, run, executor, _, claim, replies, endpoint, job) = entered_turn();
    let route = Routes::new().route();
    let parked_on = wait(route, 1);
    let parked = turn_parked(
        job,
        parked_on,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    root.token = Some(root.table.accept_turn_parked(run, parked).unwrap());
    assert_eq!(root.state(executor), ExecutorState::Parked(parked_on));
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    // Unrouted work and an older or newer job on the route never reach it.
    assert_eq!(root.refused(Unrouted), ExecutorError::NoIdleExecutor);
    assert_eq!(
        root.refused(Routed(wait(route, 2))),
        ExecutorError::WrongDispatch
    );

    let resumed = resume_parked_turn(
        &mut root,
        Routed(parked_on),
        &claim,
        &replies,
        &endpoint,
        job,
    );
    assert_eq!(resumed.executor(), executor);
    // The resumed turn is still the same job: it cannot idle or take a second job.
    assert_eq!(
        root.refused_yield(resumed, Idle).0,
        ExecutorError::LiveJobOutstanding
    );
}

#[test]
fn a_resumed_turn_ends_only_through_its_exact_terminal() {
    let (mut root, run, executor, _, claim, replies, endpoint, job) = entered_turn();
    let parked_on = wait(Routes::new().route(), 1);
    let parked = turn_parked(
        job,
        parked_on,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    root.token = Some(root.table.accept_turn_parked(run, parked).unwrap());
    let resumed = resume_parked_turn(
        &mut root,
        Routed(parked_on),
        &claim,
        &replies,
        &endpoint,
        job,
    );
    assert_eq!(
        root.table
            .bind_turn_job(&resumed, &endpoint, RootTurn::StateCensus),
        Err(ExecutorError::LiveJobOutstanding),
    );
    let terminal = turn_terminal(
        job,
        7,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    let (token, result) = root.table.accept_turn_terminal(resumed, terminal).unwrap();
    root.token = Some(token);
    assert_eq!(result, 7);
    assert_eq!(root.state(executor), ExecutorState::Idle);
    assert_eq!(root.table.turn_job(executor), Ok(None));
}

#[test]
fn a_park_without_an_entered_call_or_exact_reply_quarantines_and_keeps_the_turn() {
    // Not entered: the park cannot be the answer to this turn's Call.
    let (mut root, run, executor, _, claim, replies) = active_fault_binding();
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let job = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    let parked_on = wait(Routes::new().route(), 1);
    let parked = turn_parked(
        job,
        parked_on,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    let (error, _run, _parked) = root.table.accept_turn_parked(run, parked).unwrap_err();
    assert_eq!(error, ExecutorError::LiveTerminalUncertain);
    assert_eq!(root.state(executor), ExecutorState::Quarantined);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));

    // Entered, but answered on a foreign private Reply.
    let (mut root, run, executor, _, _, replies, endpoint, job) = entered_turn();
    let foreign = FaultReplyOwners::new();
    let parked = turn_parked(
        job,
        parked_on,
        foreign.root,
        exact_rearm(executor, &endpoint, foreign.root),
    );
    let (error, _run, _parked) = root.table.accept_turn_parked(run, parked).unwrap_err();
    assert_eq!(error, ExecutorError::LiveJobIdentityMismatch);
    assert_eq!(root.state(executor), ExecutorState::Quarantined);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    drop(replies);
}

#[test]
fn a_second_waiter_on_the_route_is_refused_and_the_turn_keeps_running() {
    let mut root = Root::new(2, 2);
    let route = Routes::new().route();
    let parked_on = wait(route, 1);
    let first = root.resume(Unrouted);
    root.yields(first, Parked(parked_on));
    let run = root.resume(Unrouted);
    let executor = run.executor();
    let claim = unsafe { PhysicalTcbClaim::new(TcbIdentity::new(0x20, 7), 0x120).unwrap() };
    let replies = FaultReplyOwners::new();
    bind_fault(&mut root, &run, &claim, replies.root, replies.supervisor);
    let endpoint = worker_endpoint(&claim, 0x180, 1);
    let job = root
        .table
        .bind_turn_job(&run, &endpoint, RootTurn::StateCensus)
        .unwrap();
    root.table
        .mark_turn_call_entered(&run, job, &endpoint)
        .unwrap();
    let parked = turn_parked(
        job,
        parked_on,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    let (error, _run, _parked) = root.table.accept_turn_parked(run, parked).unwrap_err();
    assert_eq!(error, ExecutorError::RouteOccupied);
    assert_eq!(root.state(executor), ExecutorState::Running);
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
}

#[test]
fn a_turn_resumed_for_route_retirement_cannot_park_again() {
    let (mut root, run, executor, _, claim, replies, endpoint, job) = entered_turn();
    let route = Routes::new().route();
    let parked_on = wait(route, 1);
    let parked = turn_parked(
        job,
        parked_on,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    root.token = Some(root.table.accept_turn_parked(run, parked).unwrap());
    let retired = resume_parked_turn(
        &mut root,
        RouteRetired(route),
        &claim,
        &replies,
        &endpoint,
        job,
    );
    // Nothing more can arrive on a retired route: the turn must end, never park on it again.
    let parked = turn_parked(
        job,
        parked_on,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    let (error, retired, _parked) = root.table.accept_turn_parked(retired, parked).unwrap_err();
    assert_eq!(error, ExecutorError::NotParked);
    assert_eq!(root.state(executor), ExecutorState::Running);
    let terminal = turn_terminal(
        job,
        0,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    root.token = Some(
        root.table
            .accept_turn_terminal(retired, terminal)
            .unwrap()
            .0,
    );
    assert_eq!(root.state(executor), ExecutorState::Idle);
}

#[test]
fn a_parked_turn_follows_reply_rotation_and_an_unentered_resume_reparks_it() {
    let (mut root, run, executor, _, claim, replies, endpoint, job) = entered_turn();
    let route = Routes::new().route();
    let (old, current) = (wait(route, 1), wait(route, 2));
    let parked = turn_parked(
        job,
        old,
        replies.root,
        exact_rearm(executor, &endpoint, replies.root),
    );
    root.token = Some(root.table.accept_turn_parked(run, parked).unwrap());
    root.table.advance_wait(executor, old, current).unwrap();
    assert_eq!(root.refused(Routed(old)), ExecutorError::WrongDispatch);
    let resumed = root.resume(Routed(current));
    bind_fault(
        &mut root,
        &resumed,
        &claim,
        replies.root,
        replies.supervisor,
    );
    // Root failed before its private Call entered the kernel: the arrival is still retained,
    // so the turn goes back to waiting on it, never to Idle.
    let token = unsafe {
        root.table
            .abort_turn_job_before_native(resumed, job, &endpoint)
            .unwrap()
    };
    root.token = Some(token);
    assert_eq!(root.state(executor), ExecutorState::Parked(current));
    assert_eq!(root.table.turn_job(executor), Ok(Some(job)));
    let again = resume_parked_turn(&mut root, Routed(current), &claim, &replies, &endpoint, job);
    assert_eq!(again.executor(), executor);
}

#[path = "executor_parked_runs_tests.rs"]
mod parked_runs;
