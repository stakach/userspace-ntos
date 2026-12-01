//! KVM 46712697474: an acknowledged service wait kept route 6998, lane 18,
//! epoch 1852 and token 135 suspended while the next Call was already held.
//! A nested receive tried interim adoption before that exact lane resumed.

const PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/component_shared_pump.rs"
);
const SCHEDULER: &str = include_str!(
    "../../../components/ntos-executive/src/component_scheduler.rs"
);
const SERVICE_OWNER: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_service_continuation.rs"
);
const SERVICE_LEDGER: &str = include_str!(
    "../../../components/ntos-executive/src/component_ingress_services.rs"
);
const FILE_PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/driver_launch.rs"
);
const FILE_OWNER: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_file_owners.rs"
);
const BACKEND_OWNER: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_backend_pumps.rs"
);

#[test]
fn held_nested_call_defers_before_interim_adoption() {
    let receive = PUMP
        .split_once("unsafe fn receive(")
        .expect("native shared receive")
        .1;
    let next = receive
        .split_once("let next = match next_result")
        .expect("retained next-Call selection")
        .1;
    let adoption = next
        .find("runtime::adopt(route, reply)")
        .expect("native interim adoption");
    let pre_adoption = &next[..adoption];
    assert!(
        pre_adoption.contains("InterimCallSelection::Defer"),
        "the held Call must be classified against its suspended dispatch before adoption"
    );
    assert!(
        pre_adoption.contains("hosted_nested_acknowledged_wait_yield"),
        "an ACKed wait must transfer its exact receive half to a retained owner"
    );
}

#[test]
fn stale_nested_wait_identity_fences_instead_of_waiting_forever() {
    let awaiting = SCHEDULER
        .split_once("pub(super) fn awaiting_own_wake(&self) -> bool")
        .expect("native wake classification")
        .1
        .split_once("pub(super) fn scheduler_yield_pending")
        .expect("classification boundary")
        .0;
    assert!(awaiting.contains("pending.retryable && !pending.ready()"));

    let fence = SCHEDULER
        .split_once("unsafe fn fence_nested_acknowledged_wait(")
        .expect("typed uncertain nested wait")
        .1
        .split_once("impl PendingDispatchWait")
        .expect("fence boundary")
        .0;
    assert!(fence.contains("pending.retryable = false"));
    assert!(fence.contains("refusal::retain_uncertain"));

    let settlement = SERVICE_OWNER
        .split_once("pub(in crate::driver_launch) unsafe fn settle_for_file_owner(")
        .expect("File settlement")
        .1
        .split_once("fn trace_file_owner")
        .expect("settlement boundary")
        .0;
    assert!(settlement.contains("if pending.retryable"));

    let file_resume = FILE_PUMP
        .split_once("pub(super) unsafe fn resume_after_child(")
        .expect("retained File resume")
        .1
        .split_once("pub(super) enum HostedIrpDispatchProgress")
        .expect("File resume boundary")
        .0;
    assert!(file_resume.find("if !can_resume").unwrap() < file_resume.find("self.rebind_bindings()").unwrap());

    let file_owner = FILE_OWNER
        .split_once("pub(super) unsafe fn resume_suspended_port_connect_pump(")
        .expect("File row resume")
        .1
        .split_once("pub(crate) struct GenericFilePumpSelector")
        .expect("File row boundary")
        .0;
    assert!(file_owner.contains("continuation.awaiting_own_wake()"));
    assert!(file_owner.contains("KeptDispatchTurn::Fence"));
    assert!(file_owner.contains("quarantine_dispatch_pump"));

    // The observed PnP START is a backend File owner: its ticket and pump stay in the
    // kept row, and a fenced continuation cannot enter the root redrive selection.
    let backend_redrive = BACKEND_OWNER
        .split_once("pub(super) unsafe fn redrive() -> usize")
        .expect("backend root redrive")
        .1
        .split_once("pub(super) unsafe fn redrive_exact_start(")
        .expect("backend redrive boundary")
        .0;
    assert!(backend_redrive.contains("kept.continuation.retryable()"));
    assert!(backend_redrive.contains("kept().resumable(ready)"));
}

#[test]
fn nested_wait_resumes_only_its_exact_ledger_row() {
    let resume = SCHEDULER
        .split_once("pub(super) unsafe fn resume_nested_acknowledged_wait(")
        .expect("nested wait resume")
        .1
        .split_once("fn trace_dispatch_wait_resume")
        .expect("resume boundary")
        .0;
    assert!(resume.contains("runtime::resume_service_exact("));
    let ledger = SERVICE_LEDGER
        .split_once("pub(crate) unsafe fn resume_service_exact(")
        .expect("exact ledger resume")
        .1
        .split_once("unsafe fn resume_service_identified(")
        .expect("ledger resume boundary")
        .0;
    assert!(ledger.contains("wait_exact(route, dispatch, reply, token)"));
    assert!(ledger.contains("phase != WaitPhase::Acknowledged"));
}
