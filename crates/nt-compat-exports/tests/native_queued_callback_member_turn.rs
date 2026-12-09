//! #382 T3: a queued callback's provider step runs as a root turn on a driver-turn member.
//!
//! The queued callback's pump never stays on root's stack across turns: its continuation is a
//! value in its queue row, redriven one step per pass. Root keeps the queue row and every root
//! decision; only the provider step (`retry_child_work` / `resume_child_work`) runs on the
//! member, a single-call drive whose parks root serves through its parked-run table. With no
//! admissible member the step returns, unrun, to its row; the turn waits for a member's release,
//! an event, never a periodic re-pass, and the step never runs on root.

const QUEUE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_work_queue_owner.rs");
const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TURN: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_pump_turn.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
const TURN_JOB: &str =
    include_str!("../../nt-component-suspension/src/executor_turn_job.rs");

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
fn the_queue_owner_never_runs_the_provider_step_on_root() {
    let resume = body_of(QUEUE, "pub(crate) unsafe fn resume_queued_callback_after_file_settlement(");
    assert!(
        !resume.contains("component_scheduler::retry_child_work(")
            && !resume.contains("component_scheduler::resume_child_work("),
        "the provider step runs on a member, never inline on root"
    );
    // Root takes the pump out of its row, hands the step to the member turn, and keeps the row.
    ordered(
        resume,
        &[
            "row.continuation.begin_resume()",
            "crate::service_sec_image::run_queued_callback_step_turn(",
            "finish_returned_callback(selector, pr)",
            "retain_result(selector, retained)",
        ],
    );
    // The only provider step the member runs is the scheduler's own, with no queue state.
    let step = body_of(SCHEDULER, "pub(crate) unsafe fn run_queued_callback_step(");
    assert!(step.contains("retry_child_work(pump)"));
    assert!(step.contains("resume_child_work(pump, step)"));
    for root_only in ["CLAIMS", "ROOT_RETIREMENT_WATCHES", "require_root", "parked_turns"] {
        assert!(!step.contains(root_only), "the member's step touches no {root_only}");
    }
}

#[test]
fn the_member_runs_exactly_the_posted_queued_callback_step() {
    assert!(TURN_JOB.contains("    QueuedCallback,\n"));
    let member = body_of(TURN, "pub(super) unsafe fn run_member_pump_turn(");
    ordered(
        member,
        &[
            "take_selector(nonce)",
            "local().turn_park.store(",
            "PumpTurnSelector::QueuedCallback(step) => PumpTurnProgress::QueuedCallback(",
            "crate::driver_launch::run_queued_callback_step(step)",
            "post_progress(nonce, progress)",
        ],
    );
    let turn = body_of(TURN, "    pub(crate) unsafe fn run_queued_callback_turn(");
    ordered(
        turn,
        &[
            "require_root(b\"queued-callback-turn\")",
            "self.run_pump_turn(PumpTurnSelector::QueuedCallback(step))",
        ],
    );
}

#[test]
fn a_refused_turn_hands_its_unrun_step_back_and_never_drops_it() {
    // Before the member's Call the step has not run: every refusal returns the posted selector.
    let unwind = body_of(TURN, "    fn unwind_turn_job(");
    assert!(!unwind.contains(".is_none()"), "a selector taken back is returned, not dropped");
    let run = body_of(TURN, "    pub(crate) unsafe fn run_pump_turn(");
    assert!(run.contains("PumpTurnError::Unrun"));
    // No admissible member: the unrun step goes back to its row and the turn waits.
    let resume = body_of(QUEUE, "pub(crate) unsafe fn resume_queued_callback_after_file_settlement(");
    ordered(
        resume,
        &[
            "StepTurn::NoMember(unrun) =>",
            "restore_unrun_step(selector, unrun, QueuedCallbackProgress::AwaitingMember)",
        ],
    );
    let settle = body_of(SERVICE, "unsafe fn settle_queued_callback_turn(");
    assert!(settle.contains("Progress::AwaitingMember => FilePumpTurn::Retained"));
}

#[test]
fn a_waiting_step_is_woken_by_a_members_release_not_a_re_pass() {
    // The parked turn's wake record compares the member-release epoch.
    let epochs = body_of(PARKED, "unsafe fn wake_epochs(");
    assert!(epochs.contains("member_released: crate::executor::member_release_epoch()"));
    // Only a member that returned to idle advances it: an exact terminal.
    let terminal = body_of(TURN, "    unsafe fn settle_pump_terminal(");
    ordered(
        terminal,
        &[
            "self.table.accept_turn_terminal(run, terminal)",
            "Ok((token, _)) => {",
            "local().member_releases.fetch_add(1, Ordering::Release)",
        ],
    );
    assert_eq!(TURN.matches("member_releases.fetch_add(").count(), 1);
    assert!(TURN.contains("local().member_releases.load(Ordering::Acquire)"));
}
