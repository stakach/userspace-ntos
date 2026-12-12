//! #382 T4: the AddDevice provider step (resume the recorded child step, or retry a certified
//! restore) runs as a driver-turn member turn, and its inline call on root's stack is deleted.
//! Root keeps the batch (`pending_driver_starts`), the AddDevice continuation and its
//! retained-restore retry; only the pump step moves. An unrun step goes back into the
//! continuation whole; no admissible member is a retained refusal woken by a member's release.

const CONTINUATION: &str =
    include_str!("../../../components/ntos-executive/src/hosted_add_device_continuation.rs");
const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TURN: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_pump_turn.rs");
const TURN_JOB: &str = include_str!("../../nt-component-suspension/src/executor_turn_job.rs");

fn body_of(source: &'static str, declaration: &str) -> &'static str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n    }\n").map(|at| start + at)
        .filter(|_| declaration.starts_with("    "))
        .or_else(|| source[start..].find("\n}\n").map(|at| start + at))
        .expect("end of item");
    &source[start..end]
}

fn ordered(body: &str, steps: &[&str]) {
    let mut at = 0;
    for step in steps {
        let found = body[at..].find(step)
            .unwrap_or_else(|| panic!("`{step}` after its predecessor in:\n{body}"));
        at += found + step.len();
    }
}

#[test]
fn the_add_device_step_runs_as_a_member_turn_and_its_inline_call_is_deleted() {
    let resume = body_of(CONTINUATION, "    pub(super) unsafe fn resume(mut self)");
    for inline in [
        "component_scheduler::resume_child_work(",
        "component_scheduler::retry_child_work(",
    ] {
        assert!(!resume.contains(inline), "the inline provider step `{inline}` is deleted");
    }
    assert!(resume.contains("crate::service_sec_image::run_add_device_step_turn("));
    // Root keeps the retained-restore retry: it restores the parked parent and runs no pump.
    assert!(resume.contains("component_scheduler::retry_retained_add_device_restore("));
    assert!(TURN_JOB.contains("    AddDevice,\n"), "AddDevice is its own turn kind");
    let member = body_of(TURN, "pub(super) unsafe fn run_member_pump_turn(");
    assert!(member.contains("PumpTurnSelector::AddDevice(step) => PumpTurnProgress::AddDevice("));
    assert!(SCHEDULER.contains("pub(crate) unsafe fn run_provider_pump_step("));
    let turn = body_of(TURN, "    pub(crate) unsafe fn run_add_device_turn(");
    ordered(turn, &[
        "require_root(b\"add-device-turn\")",
        "self.run_pump_turn(PumpTurnSelector::AddDevice(step))",
    ]);
}

#[test]
fn an_unrun_add_device_step_goes_back_whole_and_never_runs_inline() {
    let resume = body_of(CONTINUATION, "    pub(super) unsafe fn resume(mut self)");
    for unrun in ["StepTurn::NoMember(unrun)", "StepTurn::Refused(unrun)"] {
        let arm = resume.find(unrun).unwrap_or_else(|| panic!("`{unrun}` is handled"));
        let rest = &resume[arm..];
        let restore = rest.find("self.restore_unrun_step(unrun)")
            .unwrap_or_else(|| panic!("`{unrun}` puts the step back"));
        let refusal = rest.find("AddDevicePumpProgress::RetainedRefusal(self)")
            .unwrap_or_else(|| panic!("`{unrun}` is a retained refusal"));
        assert!(restore < refusal);
    }
    let restore = body_of(CONTINUATION, "    fn restore_unrun_step(");
    assert!(restore.contains("self.pump = Some(pump);"));
    assert!(restore.contains("self.child_step = step;"));
    let turn = body_of(SERVICE, "pub(crate) unsafe fn run_add_device_step_turn(");
    assert!(turn.contains("[executor-turn] add-device-refused stage="));
    assert!(!turn.contains("run_provider_pump_step("), "no inline fallback on root");
}

#[test]
fn only_a_member_release_can_reopen_an_unrun_admission() {
    let resume = body_of(CONTINUATION, "    pub(super) unsafe fn resume(mut self)");
    ordered(resume, &[
        "AddDeviceStepAdmission::AwaitMemberRelease(epoch)",
        "crate::executor::member_release_epoch() == epoch",
        "AddDevicePumpProgress::RetainedRefusal(self)",
        "self.admission = AddDeviceStepAdmission::Ready",
        "let release = crate::executor::member_release_epoch()",
        "crate::service_sec_image::run_add_device_step_turn(step)",
        "StepTurn::NoMember(unrun)",
        "self.restore_unrun_step(unrun)",
        "self.admission = AddDeviceStepAdmission::AwaitMemberRelease(release)",
    ]);
    let awaiting = body_of(CONTINUATION, "    pub(super) fn awaiting_own_wake(");
    assert!(awaiting.contains("crate::executor::member_release_epoch() == epoch"));
    let reentry = body_of(CONTINUATION, "    pub(super) fn retry_without_new_child(");
    assert!(reentry.contains("AddDeviceStepAdmission::AwaitMemberRelease(_) => return true"));
    assert!(reentry.contains("AddDeviceStepAdmission::Fenced => return false"));
}

#[test]
fn a_members_nested_scheduler_yield_retains_its_receive_until_root_services_it() {
    let resume = body_of(SCHEDULER, "unsafe fn resume_pending_child_work(");
    ordered(resume, &[
        "if pending.awaits_root_service()",
        "return HostedPumpRestore::ChildWorkPending(pending)",
        "pending.service_epoch.take()",
        "PendingReceiveMode::SchedulerServiced",
        "runtime::nested::restore_pending_ticket(ticket)",
        "if crate::executor::on_turn_member()",
        "return defer_member_child_scheduler_service(pending, result, channel, route)",
        "scope.service_irq_yield(channel.shared_va)",
    ]);
    let deferred = body_of(SCHEDULER, "unsafe fn defer_member_child_scheduler_service(");
    ordered(deferred, &[
        "park_member_scheduler_service()",
        "pending.inner_ticket = Some(ticket)",
        "pending.service_epoch = Some(scheduler_service_epoch())",
        "HostedPumpRestore::ChildWorkPending(pending)",
    ]);

    let maintenance = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
    ordered(maintenance, &[
        "ParkedAddDeviceDisposition::AwaitRootSchedulerService",
        "scope.service_irq_yield(0)",
        "crate::spawn_hosts::service_parked_provider_progress()",
        "queued_callback_service_epoch_advances(",
        "note_root_scheduler_service()",
        "continue 'queued_callback_settlement;",
    ]);
}
