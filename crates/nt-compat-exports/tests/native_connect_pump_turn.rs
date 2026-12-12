//! #382 step 2c: the recorded CONNECT pump step runs as a root turn on a driver-turn member.
//!
//! The member parks at its provider's physical receive instead of performing it. Root accepts
//! the park, performs that exact receive itself, handles executive events under its own
//! witness, and resumes the member on the same wait with a pump-owned arrival or an event's
//! remainder. This is a stack and control step, not concurrency yet.

const TURN: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_pump_turn.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const POOL: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_driver_turn_pool.rs");

fn body_of<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source
        .find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}`"));
    let indent = &declaration[..declaration.len() - declaration.trim_start().len()];
    let close = format!("\n{indent}}}\n");
    let end = source[start..].find(&close).expect("end of item") + start;
    &source[start..end]
}

fn ordered(body: &str, steps: &[&str]) {
    let mut last = 0;
    for step in steps {
        let at = body[last..]
            .find(step)
            .unwrap_or_else(|| panic!("`{step}` after its predecessor"));
        last += at + step.len();
    }
}

#[test]
fn the_member_parks_at_the_receive_and_never_performs_it() {
    let park = body_of(TURN, "pub(crate) unsafe fn park_receive(");
    assert!(
        !park.contains("runtime::receive("),
        "only root performs a parked receive"
    );
    ordered(
        park,
        &[
            "local().turn_park.load(Ordering::Acquire)",
            "post_request(nonce, request)",
            "private_transport::reply_receive_turn(",
            "PUMP_TURN_PARKED_INFO",
            "info != PUMP_TURN_RESUME_INFO || next != nonce",
            "take_response(nonce)",
        ],
    );
    // Root has no turn: its receive stays native, with the request handed back untouched.
    assert!(park.contains("return Err(request);"));
    // The pump's physical receive is the one park point.
    let pump = body_of(PUMP, "unsafe fn receive_or_park(");
    ordered(
        pump,
        &[
            "crate::executor::park_receive(request)",
            "ParkedReceiveOutcome::Pump(arrival)",
            "ParkedReceiveOutcome::Executive { message, seen }",
            "Err(request) => (runtime::receive(",
        ],
    );
    let receive = body_of(PUMP, "pub(super) unsafe fn receive(");
    assert!(receive.contains("receive_or_park("));
    assert!(
        !receive.contains("runtime::receive(execution"),
        "the pump reaches the physical receive only through its park point"
    );
}

#[test]
fn root_handles_executive_events_and_delivers_only_pump_owned_arrivals_whole() {
    let root = body_of(TURN, "unsafe fn receive_for_parked(");
    ordered(
        root,
        &[
            "runtime::receive(request.execution, request.probe_tcb,",
            "arrival_owner(kind)",
            "ArrivalOwner::PumpOwned => ParkedReceiveOutcome::Pump(arrival)",
            "ArrivalOwner::RootOwned =>",
            "crate::census_tick_static(",
            "pump_handle_executive_event_badge(message.badge())",
            "executive_remainder(kind)",
            "ParkedReceiveOutcome::Executive { message, seen }",
        ],
    );
    assert!(!root.contains("_ =>"), "every arrival kind names its owner");
    // Executive handling happens only in the root-owned arm, never for a pump-owned arrival.
    let root_arm = root
        .find("ArrivalOwner::RootOwned =>")
        .expect("root-owned arm");
    for effect in ["census_tick_static", "pump_handle_executive_event_badge"] {
        assert!(
            !root[..root_arm].contains(effect),
            "`{effect}` before the root-owned arm"
        );
        assert_eq!(root.matches(effect).count(), 1, "`{effect}` once");
    }
    // A remainder the handler disagrees with fails closed rather than inventing an event.
    assert!(root.contains("[executor-turn] classification-mismatch"));
    // The pump consumes a root-handled event's remainder and never handles it again.
    let receive = body_of(PUMP, "pub(super) unsafe fn receive(");
    ordered(
        receive,
        &[
            "let (event, irq) = match root_handled {",
            "Some(seen) =>",
            "None =>",
            "crate::census_tick_static(",
            "pump_handle_executive_event_badge(message.badge())",
        ],
    );
}

#[test]
fn root_drives_the_turn_through_exact_parks_and_one_exact_terminal() {
    let connect = body_of(TURN, "    pub(crate) unsafe fn run_connect_pump_turn(");
    ordered(
        connect,
        &[
            "require_root(b\"connect-pump-turn\")",
            "self.run_pump_turn(PumpTurnSelector::ConnectPump(selector))",
            "Ok(PumpTurnProgress::ConnectPump(progress)) => Ok(progress)",
        ],
    );
    let turn = body_of(TURN, "    pub(crate) unsafe fn run_pump_turn(");
    ordered(
        turn,
        &[
            "require_root(b\"pump-turn\")",
            "let turn = selector.turn();",
            "self.driver_turn_pool.admit(&mut self.table, token, TurnNesting::TopLevel)",
            "self.table.bind_fault(&run, binding)",
            "self.table.bind_turn_job(&run, endpoint_claim, turn)",
            "post_selector(job.nonce(), selector)",
            "self.table.mark_turn_call_entered(&run, job, endpoint_claim)",
            "private_transport::call_turn(",
        ],
    );
    // Root serves a park between its two halves: the member stays parked with its posted
    // receive, root performs that receive, then resumes it on the same wait.
    ordered(
        turn,
        &[
            "self.advance_pump_turn(run, member, job, turn, (info, result, echoed))",
            "PumpTurnStep::Parked(parked) => parked,",
            "receive_for_parked(&parked.request)",
            "self.resume_pump_park(parked, outcome)",
        ],
    );
    let advance = body_of(TURN, "    unsafe fn advance_pump_turn(");
    ordered(
        advance,
        &[
            "returned.0 == PUMP_TURN_PARKED_INFO",
            "self.accept_pump_park(run, member, job, turn, returned)",
            "self.settle_pump_terminal(run, &member, job, turn, returned)",
        ],
    );
    let park = body_of(TURN, "    unsafe fn accept_pump_park(");
    ordered(
        park,
        &[
            "take_receive(job.nonce())",
            "ExecutorWait::for_receive(request.route, request.execution)",
            "TurnParked::acknowledged(",
            // The arrival's quarantine record is owned before root consumes the arrival.
            "self.quarantined_turn_members.try_reserve(1)",
            // #382 T2: the turn parks and resumes only through root's parked-run table.
            "self.parked_turn_runs.accept(&mut self.table, run, parked, member)",
            // While the member is parked root holds the run token.
            "self.root = Some(token);",
        ],
    );
    assert!(!park.contains("receive_for_parked("), "accepting a park performs no receive");
    let step = body_of(TURN, "    unsafe fn resume_pump_park(");
    ordered(
        step,
        &[
            "self.root.take()",
            "post_outcome(job.nonce(), outcome)",
            "self.parked_turn_runs.resume(&mut self.table, token, wait)",
            "parked.job() != job",
            "parked.into_context()",
            "self.table.bind_fault(&run, binding)",
            "self.table.mark_turn_call_entered(&run, job, endpoint_claim)",
            "private_transport::call_turn(",
        ],
    );
    for unsplit in [&park, &step] {
        assert!(
            !unsplit.contains("self.table.accept_turn_parked(") && !unsplit.contains("self.table.resume("),
            "no turn parks or resumes around the parked-run table"
        );
    }
    let quarantine = body_of(TURN, "    fn quarantine_parked_member<T>(");
    assert!(quarantine.contains("self.parked_turn_runs.quarantine(wait)"));
    let finish = body_of(TURN, "    unsafe fn settle_pump_terminal(");
    ordered(
        finish,
        &[
            "TurnTerminal::acknowledged(job, result, private_reply, rearm)",
            "self.table.accept_turn_terminal(run, terminal)",
            "take_progress(job.nonce())",
            "progress.turn() != turn",
        ],
    );
    assert!(!finish.contains("accept_yield"));
    // The member: a CONNECT selector runs exactly the recorded pump step with its park point set.
    let member = body_of(TURN, "pub(super) unsafe fn run_member_pump_turn(");
    ordered(
        member,
        &[
            "take_selector(nonce)",
            "local().turn_park.store(",
            "crate::driver_launch::redrive_recorded_connect_pump(selector)",
            "local().turn_park.store(core::ptr::null_mut(), Ordering::Release)",
            "post_progress(nonce, progress)",
        ],
    );
    let worker = body_of(POOL, "pub(super) fn worker_loop(");
    assert!(worker.contains("PUMP_TURN_REQUEST_INFO =>"));
}

#[test]
fn the_service_loop_runs_each_recorded_connect_pump_step_as_a_member_turn() {
    let settle = body_of(SERVICE, "unsafe fn settle_suspended_connect_pumps_inner(");
    assert!(
        !settle.contains("crate::driver_launch::redrive_recorded_connect_pump(selector)"),
        "a recorded CONNECT step never runs on root's own stack"
    );
    assert_eq!(
        settle
            .matches("redrive_recorded_connect_pump_turn(selector)")
            .count(),
        2
    );
    let turn = body_of(SERVICE, "unsafe fn redrive_recorded_connect_pump_turn(");
    assert!(turn.contains("run_connect_pump_turn(selector)"));
    // No turn means no step: an unavailable pool is a named stop, not root's own stack.
    assert!(turn.contains("[executor-turn] connect-refused"));
    assert!(turn.contains("Progress::Blocked"));
}

const DISPATCH: &str =
    include_str!("../../../components/ntos-executive/src/hosted_input_connect_dispatch.rs");
const BOOT_PROGRESS: &str = include_str!("../../../components/ntos-executive/src/boot_progress.rs");

/// #697: a member CONNECT turn runs only after a provider's CONNECT dispatch suspends. A
/// bounded census says how often that happened: one line, printed once at the seal.
#[test]
fn connect_dispatches_are_counted_suspended_versus_returned_and_printed_once_at_seal() {
    let dispatch = body_of(DISPATCH, "    pub(super) unsafe fn dispatch(");
    let suspended = dispatch
        .find("PortConnectDispatchResult::PumpSuspended { irp_id, key }")
        .expect("suspended arm");
    let census = |what: &str| {
        dispatch
            .match_indices(&format!("CONNECT_DISPATCH_CENSUS.{what}()"))
            .map(|(at, _)| at)
            .collect::<Vec<_>>()
    };
    let returned = census("returned");
    assert_eq!(returned.len(), 2, "a completed and a pending return");
    assert!(returned.iter().all(|at| *at < suspended));
    let suspensions = census("suspended");
    assert_eq!(suspensions.len(), 1);
    assert!(suspensions[0] > suspended);
    let print = body_of(DISPATCH, "pub(crate) fn print_connect_dispatch_census(");
    ordered(
        print,
        &[
            "[connect-census] dispatches suspended=",
            " returned=",
            "\\n",
        ],
    );
    assert_eq!(print.matches("print_str(").count(), 3, "one bounded line");
    // The seal transition happens once: `note` answers true only for its first acknowledgement.
    let note = body_of(BOOT_PROGRESS, "pub(crate) fn note_boot_progress(");
    let seal = note.find("boot-progress epoch sealed").expect("seal line");
    let printed = note
        .find("crate::driver_launch::print_connect_dispatch_census();")
        .expect("the census prints at the seal");
    assert!(printed > seal);
    assert_eq!(note.matches("print_connect_dispatch_census").count(), 1);
}

/// A slot's `[executor-stack]` receipt is due after every turn it ends, not only its first idle
/// yield, so a deeper CONNECT or census turn re-reports a risen high-water.
#[test]
fn every_ended_member_turn_observes_its_slots_stack_high_water() {
    let observe = "self.report_stack_high_water(";
    let idle = body_of(POOL, "    unsafe fn report_driver_turn_yield(");
    assert!(idle.contains(observe));
    let census = body_of(POOL, "    unsafe fn run_state_census(");
    ordered(
        census,
        &["self.table.accept_turn_terminal(run, terminal)", observe],
    );
    let connect = body_of(TURN, "    unsafe fn settle_pump_terminal(");
    ordered(
        connect,
        &["self.table.accept_turn_terminal(run, terminal)", observe],
    );
    let report = body_of(POOL, "    pub(super) unsafe fn report_stack_high_water(");
    ordered(
        report,
        &[
            "high_water(worker.slot.stack)",
            "worker.stack_report.observe(used)",
            "[executor-stack] slot/high-water=",
        ],
    );
    assert_eq!(POOL.matches("[executor-stack] slot/high-water=").count(), 1);
}

/// #382 S3c: once the census run is admitted, every refusal keeps it with the member. A `?`
/// there would drop the run, and root's only run token with it.
#[test]
fn an_admitted_census_run_is_never_dropped() {
    let census = POOL
        .split_once("let token = self.root.take().ok_or(at(b\"census-root-token\"))?;")
        .expect("census admission")
        .1
        .split_once("\n    }\n")
        .expect("end of census")
        .0;
    let early = census.split_once("let result = match").expect("terminal").0;
    assert!(!early.contains(")?;"), "no early return drops the admitted run:\n{early}");
}
