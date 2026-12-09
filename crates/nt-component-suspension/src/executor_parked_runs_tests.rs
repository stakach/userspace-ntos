// #382 T2: a parked turn's run outlives the root turn that ran it. Root retains it in the
// parked-run table, keeps admitting unrelated work, and classifies each Call against the table.
use super::*;
use crate::peer_registry::PeerRegistry;

/// The turn's own context as root retains it while the member waits.
#[derive(Debug, Eq, PartialEq)]
struct Context(&'static str);

/// One member's identities for its turn.
struct Member {
    claim: PhysicalTcbClaim,
    replies: FaultReplyOwners,
    endpoint: PhysicalWorkerEndpointClaim,
}

impl Member {
    fn new(tcb: u64) -> Self {
        let claim =
            unsafe { PhysicalTcbClaim::new(TcbIdentity::new(tcb, 7), tcb + 0x100).unwrap() };
        let endpoint = worker_endpoint(&claim, tcb + 0x160, 1);
        Self {
            claim,
            replies: FaultReplyOwners::new(),
            endpoint,
        }
    }

    /// Bind the run's fault binding and enter its private Call for `job`.
    fn enter(&self, root: &mut Root, run: &ExecutorRun, job: TurnJobId) {
        bind_fault(
            root,
            run,
            &self.claim,
            self.replies.root,
            self.replies.supervisor,
        );
        root.table
            .mark_turn_call_entered(run, job, &self.endpoint)
            .unwrap();
    }

    /// An admitted member's new, entered turn.
    fn start(&self, root: &mut Root) -> (ExecutorRun, TurnJobId) {
        let run = root.resume(Unrouted);
        bind_fault(
            root,
            &run,
            &self.claim,
            self.replies.root,
            self.replies.supervisor,
        );
        let job = root
            .table
            .bind_turn_job(&run, &self.endpoint, RootTurn::ConnectPump)
            .unwrap();
        root.table
            .mark_turn_call_entered(&run, job, &self.endpoint)
            .unwrap();
        (run, job)
    }

    fn parked(&self, run: &ExecutorRun, job: TurnJobId, wait: ExecutorWait) -> TurnParked {
        turn_parked(
            job,
            wait,
            self.replies.root,
            exact_rearm(run.executor(), &self.endpoint, self.replies.root),
        )
    }

    fn terminal(&self, run: &ExecutorRun, job: TurnJobId) -> TurnTerminal {
        turn_terminal(
            job,
            0,
            self.replies.root,
            exact_rearm(run.executor(), &self.endpoint, self.replies.root),
        )
    }
}

/// Park `member`'s new turn on `wait` through the parked-run table.
fn park(
    root: &mut Root,
    runs: &mut ParkedRuns<Context>,
    member: &Member,
    wait: ExecutorWait,
    context: &'static str,
) -> (ExecutorHandle, TurnJobId) {
    let (run, job) = member.start(root);
    let executor = run.executor();
    let parked = member.parked(&run, job, wait);
    root.token = Some(
        runs.accept(&mut root.table, run, parked, Context(context))
            .unwrap(),
    );
    (executor, job)
}

#[test]
fn a_parked_run_survives_the_root_turn_and_resumes_only_on_its_route() {
    let mut root = Root::new(2, 2);
    let mut runs = ParkedRuns::new();
    let mut routes = Routes::new();
    let (route, unrelated) = (routes.route(), routes.route());
    let waited = wait(route, 1);
    let member = Member::new(0x20);
    let (executor, job) = park(&mut root, &mut runs, &member, waited, "connect");
    assert_eq!(root.state(executor), ExecutorState::Parked(waited));
    assert_eq!(runs.len(), 1);
    let parked = runs.get(waited).unwrap();
    assert_eq!(
        (parked.executor(), parked.job(), parked.context()),
        (executor, job, &Context("connect"))
    );

    // Turn::Next: root receives again. An unrelated Call is ordinary admission, and runs on
    // the other executor while the parked member keeps waiting.
    assert_eq!(
        runs.classify(unrelated, wait(unrelated, 1).dispatch().unwrap()),
        ParkedArrival::Admit
    );
    let other = root.turn(Unrouted, Idle);
    assert_ne!(other, executor);
    assert_eq!(root.state(executor), ExecutorState::Parked(waited));
    assert_eq!(runs.len(), 1);

    // The waited route's next Call resumes exactly that member with its retained context.
    assert_eq!(
        runs.classify(route, waited.dispatch().unwrap()),
        ParkedArrival::Resume(waited)
    );
    let (run, parked) = runs
        .resume(&mut root.table, root.token.take().unwrap(), waited)
        .unwrap();
    assert_eq!(run.executor(), executor);
    assert_eq!(run.cause(), Routed(waited));
    assert_eq!(
        (parked.job(), parked.into_context()),
        (job, Context("connect"))
    );
    assert!(runs.is_empty());
    assert_eq!(
        runs.classify(route, waited.dispatch().unwrap()),
        ParkedArrival::Admit
    );
    member.enter(&mut root, &run, job);
    let terminal = member.terminal(&run, job);
    root.token = Some(root.table.accept_turn_terminal(run, terminal).unwrap().0);
    assert_eq!(root.state(executor), ExecutorState::Idle);
    assert_eq!(runs.high(), 1);
}

#[test]
fn a_wrong_dispatch_is_refused_and_the_run_stays_retained() {
    let mut root = Root::new(1, 1);
    let mut runs = ParkedRuns::new();
    let route = Routes::new().route();
    let waited = wait(route, 2);
    let (executor, _) = park(&mut root, &mut runs, &Member::new(0x20), waited, "connect");
    for stale in [wait(route, 1), wait(route, 3)] {
        assert_eq!(
            runs.classify(route, stale.dispatch().unwrap()),
            ParkedArrival::Refused(ParkedRunRefusal::WrongDispatch),
        );
        let (error, token) = runs
            .resume(&mut root.table, root.token.take().unwrap(), stale)
            .unwrap_err();
        root.token = Some(token);
        assert_eq!(error, ExecutorError::NotParked);
    }
    assert_eq!(root.state(executor), ExecutorState::Parked(waited));
    assert_eq!(runs.get(waited).unwrap().executor(), executor);
}

#[test]
fn a_route_that_replaced_the_waited_route_is_refused_and_the_run_stays_retained() {
    let mut registry = PeerRegistry::new(0x40, 4);
    let identity = |generation| PeerIdentity {
        domain: 1,
        domain_generation: generation,
        executor: 9,
        lane: LaneHandle {
            index: 9,
            generation: 1,
        },
    };
    let mut first = registry.stage(identity(1)).unwrap();
    let retired = registry.publish(&mut first).unwrap();
    registry.begin_retirement(retired).unwrap();
    registry.finish_retirement(retired).unwrap();
    let mut second = registry.stage(identity(2)).unwrap();
    let replacing = registry.publish(&mut second).unwrap();
    assert_ne!(replacing, retired);
    assert_eq!(replacing.identity().lane, retired.identity().lane);

    let mut root = Root::new(1, 1);
    let mut runs = ParkedRuns::new();
    let waited = wait(retired, 1);
    let (executor, _) = park(&mut root, &mut runs, &Member::new(0x20), waited, "connect");
    assert_eq!(
        runs.classify(replacing, waited.dispatch().unwrap()),
        ParkedArrival::Refused(ParkedRunRefusal::RetiredRoute),
    );
    let (error, token) = runs
        .resume(
            &mut root.table,
            root.token.take().unwrap(),
            wait(replacing, 1),
        )
        .unwrap_err();
    root.token = Some(token);
    assert_eq!(error, ExecutorError::NotParked);
    assert_eq!(root.state(executor), ExecutorState::Parked(waited));
    assert_eq!(runs.len(), 1);
}

#[test]
fn a_refused_park_retains_nothing_and_returns_the_context() {
    let mut root = Root::new(2, 2);
    let mut runs = ParkedRuns::new();
    let route = Routes::new().route();
    let waited = wait(route, 1);
    park(&mut root, &mut runs, &Member::new(0x20), waited, "first");
    let second = Member::new(0x30);
    let (run, job) = second.start(&mut root);
    let parked = second.parked(&run, job, waited);
    let (error, run, _parked, context) = runs
        .accept(&mut root.table, run, parked, Context("second"))
        .unwrap_err();
    assert_eq!(error, ExecutorError::RouteOccupied);
    assert_eq!(context, Context("second"));
    assert_eq!(root.state(run.executor()), ExecutorState::Running);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs.get(waited).unwrap().context(), &Context("first"));
}

#[test]
fn a_parked_run_follows_its_refreshed_witness() {
    let mut root = Root::new(1, 1);
    let mut runs = ParkedRuns::new();
    let route = Routes::new().route();
    let (old, current) = (wait(route, 1), wait(route, 2));
    let (executor, _) = park(&mut root, &mut runs, &Member::new(0x20), old, "connect");
    assert_eq!(
        runs.advance(&mut root.table, old, wait(route, 1)),
        Err(ExecutorError::StaleWitness)
    );
    assert_eq!(
        runs.classify(route, old.dispatch().unwrap()),
        ParkedArrival::Resume(old)
    );
    runs.advance(&mut root.table, old, current).unwrap();
    assert_eq!(root.state(executor), ExecutorState::Parked(current));
    assert!(runs.get(old).is_none());
    assert_eq!(
        runs.classify(route, current.dispatch().unwrap()),
        ParkedArrival::Resume(current)
    );
    assert_eq!(
        runs.classify(route, old.dispatch().unwrap()),
        ParkedArrival::Refused(ParkedRunRefusal::WrongDispatch),
    );
    let (run, _) = runs
        .resume(&mut root.table, root.token.take().unwrap(), current)
        .unwrap();
    assert_eq!(run.executor(), executor);
}

#[test]
fn a_quarantined_run_stays_retained_and_is_never_resumed() {
    let mut root = Root::new(1, 1);
    let mut runs = ParkedRuns::new();
    let route = Routes::new().route();
    let waited = wait(route, 1);
    let (executor, _) = park(&mut root, &mut runs, &Member::new(0x20), waited, "connect");
    assert_eq!(
        runs.quarantine(wait(route, 2)),
        Err(ExecutorError::NotParked)
    );
    runs.quarantine(waited).unwrap();
    assert!(runs.get(waited).unwrap().quarantined());
    assert_eq!(
        runs.classify(route, waited.dispatch().unwrap()),
        ParkedArrival::Refused(ParkedRunRefusal::Quarantined),
    );
    let (error, token) = runs
        .resume(&mut root.table, root.token.take().unwrap(), waited)
        .unwrap_err();
    root.token = Some(token);
    assert_eq!(error, ExecutorError::RunQuarantined);
    assert_eq!(root.state(executor), ExecutorState::Parked(waited));
    assert_eq!(runs.len(), 1);
}
