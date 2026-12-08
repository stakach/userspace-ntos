//! KVM 46766430634: a nested service intercepted the maintenance receive
//! after it adopted a new physical Reply and parked its lane. The native
//! receive already had effects, so its typed return cannot be discarded.

const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume_maintenance.rs");
const OWNER: &str = include_str!("../../../components/ntos-executive/src/root_maintenance_owner.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");

#[test]
fn effectful_parked_return_is_owned_when_result_store_refuses() {
    let run = RESUME.split("pub(crate) unsafe fn run_root_maintenance(").nth(1)
        .expect("root maintenance receive owner")
        .split("unsafe fn repark_service(").next().unwrap();
    // #703: the receive stores its returned pump through the shared store_returned owner.
    let receive = run.split("unsafe fn pump_and_store_result(").nth(1)
        .expect("post-receive result store").split("\n}\n").next().unwrap();
    assert!(receive.find("resume_suspended_root_maintenance_component(*pending)").unwrap()
        < receive.find("store_returned(ticket, &returned").unwrap(),
        "the returned pump is stored before anything else reads it");
    let refusal = run.split("root_maintenance_owner::store_result(ticket, *returned) {")
        .nth(1).expect("shared result store")
        .split("\n}\n").next().unwrap();
    assert!(refusal.contains("Err(returned) =>"),
        "the rejected typed pump must remain named after the effectful receive");
    assert!(refusal.contains("retain_refused_result(ticket, returned)"),
        "the owner must retain the returned pump and adopted Reply before refusing");

    let exact = OWNER.split("fn row_matches(").nth(1).unwrap()
        .split("unsafe fn row(").next().unwrap();
    for identity in ["ticket.origin_reply", "row.active_reply == ticket.reply",
                     "row.root_reply == ticket.root_reply", "yielded.dispatch == ticket.dispatch"] {
        assert!(exact.contains(identity), "old/current Reply or dispatch guard lost: {identity}");
    }
    let retained = OWNER.split("pub(crate) unsafe fn retain_refused_result(").nth(1)
        .expect("preallocated returned-pump quarantine")
        .split("pub(crate) unsafe fn result(").next().unwrap();
    for guard in ["row_mut(ticket)", "row.state != State::Resuming",
                  "row.refused_return.is_some()",
                  "row.refused_return = Some(returned)", "row.state = State::Quarantined"] {
        assert!(retained.contains(guard), "refused return could be lost or replayed: {guard}");
    }
    assert!(!retained.contains("|| row.post_pump.is_some()"),
        "a second effectful return must be retained beside the first accepted result");
    let quarantine = run.find("root_maintenance_owner::is_quarantined(ticket)").unwrap();
    let receive = run.find("resume_suspended_root_maintenance_component(*pending)").unwrap();
    assert!(quarantine < receive, "a quarantined owner must refuse before another receive");
    assert!(OWNER.contains("if row.state != State::Admitted || !row.physical.held()"));
    assert!(OWNER.contains("if row.state != State::Resuming { continue; }"));
    assert!(OWNER.contains("if row.state == State::Quarantined { return None; }"));
    let discard = OWNER.split("pub(crate) unsafe fn discard_unentered(").nth(1)
        .unwrap().split("pub(crate) unsafe fn quarantine_admission(").next().unwrap();
    assert!(discard.contains("held.state != State::Retained"),
        "an entered row must not be recycled through pre-entry discard");
    let retirement = OWNER.split("pub(crate) unsafe fn can_retire(").nth(1)
        .unwrap().split("pub(crate) unsafe fn ticket_for(").next().unwrap();
    assert!(retirement.contains("row.state == State::Resuming")
        && retirement.contains("RootMaintenanceTransferPhase::Transferred"),
        "a quarantined or untransferred row must never be retired");
}

#[test]
fn unknown_post_receive_shape_keeps_the_raw_pump_before_classification() {
    let variant = RECEIVE.split("pub(crate) enum RootMaintenancePumpCompletion {").nth(1)
        .expect("root return variants").split("pub(crate) struct RootMaintenancePumpReturn")
        .next().unwrap();
    assert!(variant.contains("Unclassified(SuspendedPumpSnapshot)"));
    let raw_owner = RECEIVE.split("unsafe fn unclassified_root_maintenance_return(").nth(1)
        .expect("raw returned pump owner")
        .split("pub(crate) unsafe fn resume_suspended_root_maintenance_component(")
        .next().unwrap();
    for field in ["reply_cap: pump.reply_cap",
                  "RootMaintenancePumpCompletion::Unclassified(SuspendedPumpSnapshot {",
                  "pump, channel, callback_token: None", "..pending.snapshot"] {
        assert!(raw_owner.contains(field), "raw return loses {field}");
    }
    let resume = RECEIVE.split("pub(crate) unsafe fn resume_suspended_root_maintenance_component(")
        .nth(1).unwrap().split("unsafe fn classify_returned_win32k_pump(").next().unwrap();
    let raw = resume.find("unclassified_root_maintenance_return(pending, pump, channel)")
        .expect("full raw pump, channel and shared snapshot retained");
    let classify = resume.find("classify_returned_win32k_pump(pending.snapshot, pump)").unwrap();
    assert!(raw < classify, "unsupported nested return must not collapse to status");
    for field in ["PumpPause::NestedRestoreQuarantined",
                  "PumpPause::NestedChildReady", "PumpPause::NestedChildQuarantined",
                  "PumpPause::Wall",
                  "return unclassified_root_maintenance_return(pending, raw, channel);"] {
        assert!(resume.contains(field), "raw return loses {field}");
    }
    let store = OWNER.split("pub(crate) unsafe fn store_result(").nth(1)
        .unwrap().split("fn result_kind(").next().unwrap();
    assert!(store.contains("RootMaintenancePumpCompletion::Unclassified(_)")
        && store.contains("RootMaintenancePumpCompletion::NestedServiceTail(_) => false"),
        "unknown returns and retained nested tails must not enter a terminal transfer");
    let classify = RECEIVE.split("unsafe fn classify_returned_win32k_pump(").nth(1)
        .unwrap().split("pub(crate) unsafe fn classify_root_ingress_unwind_result(")
        .next().unwrap();
    assert!(classify.contains("Result<ProviderWaitPumpCompletion, (u32, crate::spawn_hosts::PumpResult)>"));
    assert!(classify.contains("return Err((0xC000_0001, pump))"),
        "failed LPC capture must retain its already returned raw pump");
}

#[test]
fn settled_nested_service_redrives_its_retained_parent_without_reentering_maintenance_receive() {
    let run = RESUME.split("pub(crate) unsafe fn run_root_maintenance(").nth(1).unwrap()
        .split("unsafe fn redrive_nested_service(").next().unwrap();
    assert!(run.contains("root_maintenance_owner::nested_pending(ticket)"));
    let redrive = RESUME.split("unsafe fn redrive_nested_service(").nth(1).unwrap()
        .split("unsafe fn repark_service(").next().unwrap();
    assert!(redrive.contains("root_maintenance_owner::take_nested(ticket)"));
    assert!(redrive.contains("root_maintenance_owner::return_nested(ticket, continued)"));
    assert!(redrive.contains("store_returned(ticket, &returned"));
    assert!(!redrive.contains("resume_suspended_root_maintenance_component"),
        "a settled parent continues its saved receive, not the original maintenance receive");
}

#[test]
fn first_nested_service_return_keeps_a_live_deferred_root_owner() {
    let run = RESUME.split("pub(crate) unsafe fn run_root_maintenance(").nth(1).unwrap()
        .split("unsafe fn redrive_nested_service(").next().unwrap();
    let initial = run.split("root_maintenance_owner::store_result(ticket, *returned) {")
        .nth(1).unwrap().split("\n}\n").next().unwrap();
    assert!(initial.contains("Ok(rebased) => Ok(rebased)"),
        "the first returned pump must be stored before its caller observes a nested tail");
    let arm = run.split("RootMaintenancePumpCompletion::NestedServiceTail(_)")
        .nth(1).expect("typed nested result match arm")
        .split("RootMaintenancePumpCompletion::CaptureRefused").next().unwrap();
    assert!(arm.contains("root_maintenance_owner::nested_pending(ticket)")
        && arm.contains("RootMaintenanceResumeOutcome::DeferredRetry"),
        "a stored nested result is live while its exact service parent has not settled");
}
