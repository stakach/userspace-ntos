//! KVM 47289217818: DWM's returned root-maintenance receive held a nested
//! restore ticket while the physical win32k page belonged to an older dispatch.
//! The returned pump and adopted Reply must survive an absent exact page.

use nt_user_callback::{
    CallbackHeader, DispatchContext, SharedCallbackPublication, SharedPageAuthority,
    SharedPageClientIdentity, SharedPageLeaseError, SharedPageLeaseIdentity,
    SharedPagePumpSettlement, SharedPageSnapshot, CALLBACK_PAYLOAD_MAX,
    SHARED_CALLBACK_REQUEST_WORDS, SharedPageCurrentHolder,
};

const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");
const REDRIVE: &str = include_str!("../../../components/ntos-executive/src/component_resume_maintenance.rs");
const OWNER: &str = include_str!("../../../components/ntos-executive/src/root_maintenance_owner.rs");
const PAGE: &str = include_str!("../../../components/ntos-executive/src/win32k_pending_dispatch.rs");
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");

fn owner(dispatch_id: u64, pi: u32, tid: u64) -> SharedPageLeaseIdentity {
    SharedPageLeaseIdentity {
        dispatch: DispatchContext {
            lane: nt_component_suspension::LaneHandle { index: 12, generation: 1 },
            dispatch_id, ssn: 0x1002, ..DispatchContext::EMPTY
        },
        client: SharedPageClientIdentity {
            pi, pid: 548, generation: 18, tid, badge: 45, tcb: 398626,
        },
    }
}

fn page(identity: SharedPageLeaseIdentity) -> SharedPageSnapshot {
    let mut request = [0; SHARED_CALLBACK_REQUEST_WORDS];
    request[0] = identity.dispatch.ssn;
    SharedPageSnapshot {
        header: CallbackHeader::idle(identity.dispatch.dispatch_id, identity.client.pi,
            identity.client.tid, identity.client.badge),
        callback_payload: [0; CALLBACK_PAYLOAD_MAX],
        publication: SharedCallbackPublication::new(request, [0; 6]),
        request_owner: identity.client,
        request_ssn: identity.dispatch.ssn,
    }
}

#[test]
fn absent_or_foreign_page_retains_returned_maintenance_pump_without_panic_capture() {
    let returned = RECEIVE.split("pub(crate) unsafe fn unclassified_root_maintenance_return(")
        .nth(1).expect("raw returned-pump owner")
        .split("pub(crate) unsafe fn resume_suspended_root_maintenance_component(")
        .next().unwrap();
    assert!(returned.contains("reply_cap: pump.reply_cap")
        && returned.contains("pump, channel, callback_token: None")
        && returned.contains("..pending.snapshot"),
        "the uncertain returned pump and adopted Reply must remain owned");
    assert!(!returned.contains("capture_shared_resume_snapshot("),
        "an absent or foreign physical page cannot be re-captured after the pump returned");

    let exact = owner(3557, 23, 552);
    let foreign = owner(93, 7, 120);
    let mut authority = SharedPageAuthority::<1>::new();
    authority.enter(exact, ()).expect("admitted maintenance dispatch");
    assert_eq!(authority.settle(exact, SharedPagePumpSettlement::Yielded(None)),
        Err(SharedPageLeaseError::MissingSnapshot));
    assert_eq!(authority.enter(foreign, ()).err().map(|(error, _)| error),
        Some(SharedPageLeaseError::Uncertain),
        "an uncaptured page must retain its exact owner and refuse a foreign writer");
}

#[test]
fn retained_maintenance_snapshot_cannot_authorize_a_different_dispatch_or_client() {
    let exact = owner(3557, 23, 552);
    let wrong_dispatch = owner(93, 23, 552);
    let wrong_client = owner(3557, 7, 120);
    let saved = page(exact);
    assert!(saved.matches(exact));
    assert!(!saved.matches(wrong_dispatch));
    assert!(!saved.matches(wrong_client));

    let mut authority = SharedPageAuthority::<1>::new();
    authority.enter(exact, ()).unwrap();
    authority.settle(exact, SharedPagePumpSettlement::Yielded(Some(saved))).unwrap();
    assert_eq!(authority.parked_snapshot(exact), Some(saved));
    assert_eq!(authority.parked_snapshot(wrong_dispatch), None);
    assert_eq!(authority.parked_snapshot(wrong_client), None);

    let returned = RECEIVE.split("pub(crate) unsafe fn unclassified_root_maintenance_return(")
        .nth(1).expect("raw returned-pump owner")
        .split("pub(crate) unsafe fn resume_suspended_root_maintenance_component(")
        .next().unwrap();
    assert!(returned.contains("..pending.snapshot")
        && !returned.contains("select_and_restore_shared_resume_snapshot("),
        "retained evidence cannot authorize a page restore on an unclassified return");
}

#[test]
fn nested_redrive_restores_the_parked_page_and_dispatch_scope_before_receive() {
    let redrive = REDRIVE.split("unsafe fn redrive_nested_service(")
        .nth(1).expect("root maintenance nested redrive")
        .split("unsafe fn repark_service(").next().unwrap();
    assert!(redrive.contains("RootMaintenanceReceivePage::new(pending)")
        && redrive.contains("retry_root_nested_service(held, &mut page)"),
        "the exact root page owner must travel with the retained nested continuation");
    let prepare = PAGE.split("unsafe fn prepare_receive(")
        .nth(1).expect("exact root page restore")
        .split("unsafe fn park_active(").next().unwrap();
    assert!(prepare.contains("select_and_restore_shared_resume_snapshot_outcome(")
        && prepare.contains("USER_CALLBACK_CURRENT_DISPATCH"),
        "the parked DWM page and dispatch scope must be restored together");
    let scheduler = SCHEDULER.split("unsafe fn resume_scheduler_yield_with_page(")
        .nth(1).expect("retained nested receive")
        .split("unsafe fn drive_").next().unwrap_or(SCHEDULER);
    assert!(scheduler.contains("page.prepare_receive()")
        && scheduler.contains("component_pump_continue_nested_restore_receive(")
        && scheduler.contains("drop(page_scope)"),
        "the exact page and dispatch scope must cover the physical nested receive");
    let renewed = SCHEDULER.split("unsafe fn drive_scheduler_receive_once(")
        .nth(1).expect("renewed scheduler receive")
        .split("unsafe fn drive_entered_pump(").next().unwrap();
    assert!(renewed.find("page.prepare_receive()").unwrap()
        < renewed.find("handoff_exact_component_once(").unwrap()
        && renewed.find("handoff_exact_component_once(").unwrap()
            < renewed.find("drop(page_scope)").unwrap(),
        "root page scope must cover any guest execution in the exact handoff");
    assert!(redrive.contains("return_nested(ticket, continued)")
        && redrive.contains("retain_refused_nested(ticket, continued)"),
        "a refused page restore must keep the original nested continuation and Reply");
}

#[test]
fn nested_redrive_retains_gui_copyout_reply_as_a_typed_root_result() {
    let variants = RECEIVE.split("pub(crate) enum RootMaintenancePumpCompletion {")
        .nth(1).expect("root maintenance result variants")
        .split("pub(crate) struct RootMaintenancePumpReturn").next().unwrap();
    assert!(variants.contains("GuiCopyoutReply(SuspendedPumpSnapshot)"),
        "a GUI service Reply needs a typed owner until exact page authority admits it");
    assert!(variants.contains("GuiCopyoutPending(SuspendedPumpSnapshot)"),
        "a BusyNoEffect GUI capture must retain its pump and Reply for an exact retry");
    let classify = RECEIVE.split("pub(crate) unsafe fn classify_root_maintenance_returned_pump(")
        .nth(1).expect("returned maintenance pump classifier")
        .split("unsafe fn classify_returned_win32k_pump(").next().unwrap();
    let copyout = classify.find("pump.gui_copyout_reply.is_some()")
        .expect("GUI copyout return is recognized");
    let fallback = classify.find("unowned @ (PumpPause::NestedRestoreQuarantined")
        .expect("unsupported returns retain their raw owner");
    assert!(copyout < fallback
        && classify[..fallback].contains("RootMaintenancePumpCompletion::GuiCopyoutReply("),
        "an entered GUI Reply must reach its typed owner before the unclassified fallback");
    assert!(OWNER.contains("RootMaintenancePumpCompletion::GuiCopyoutReply("),
        "the root row must retain the physical GUI Reply and adopted pump result");
    assert!(OWNER.contains("gui_reply_in_flight: bool")
        && OWNER.contains("gui_capture_in_flight: bool")
        && OWNER.contains("pub(crate) unsafe fn begin_gui_reply(")
        && OWNER.contains("pub(crate) unsafe fn finish_gui_reply(")
        && OWNER.contains("RootMaintenancePumpCompletion::GuiCopyoutReply(_) => !row.gui_reply_in_flight")
        && OWNER.contains("store_result(ticket, returned)")
        && OWNER.contains("row.pending.snapshot.shared_resume = snapshot.shared_resume")
        && REDRIVE.contains("claim_gui_copyout_reply(")
        && REDRIVE.contains("fence_gui_reply(ticket)"),
        "claim, renewed nested tail, and physical Reply must stay under the durable root owner");
    assert!(REDRIVE.contains("resume_root_maintenance_gui_copyout_capture(*snapshot)")
        && REDRIVE.contains("return_gui_capture_no_effect(ticket)")
        && REDRIVE.contains("fence_gui_capture(ticket)"),
        "pending copyout capture must retry only on certified no effect");
    assert!(RECEIVE.contains("settle_root_maintenance_pump_page(")
        && RECEIVE.contains("return unclassified_root_maintenance_return(pending, pump, channel)"),
        "root completion requires a checked page settlement before classification");
}

#[test]
fn completed_root_return_needs_physical_identity_and_checked_settlement() {
    let exact = owner(3557, 23, 552);
    let foreign = owner(93, 7, 120);
    let mut missing = SharedPageAuthority::<1>::new();
    missing.enter(exact, ()).unwrap();
    assert_eq!(missing.settle(exact, SharedPagePumpSettlement::Yielded(None)),
        Err(SharedPageLeaseError::MissingSnapshot));
    assert_eq!(missing.audit_state().holder, SharedPageCurrentHolder::Uncertain(exact));
    let mut displaced = SharedPageAuthority::<1>::new();
    displaced.enter(exact, ()).unwrap();
    assert_eq!(displaced.settle(exact, SharedPagePumpSettlement::Yielded(Some(page(foreign)))),
        Err(SharedPageLeaseError::WrongSnapshot));
    assert_eq!(displaced.audit_state().holder, SharedPageCurrentHolder::Active(exact));

    let settle = PAGE.split("pub(crate) unsafe fn settle_root_maintenance_pump_page(")
        .nth(1).expect("checked root page receipt")
        .split("pub(crate) unsafe fn settle_service_wait_pump_page(").next().unwrap();
    assert!(settle.contains("if pump.completed && snapshot.is_none()")
        && settle.contains("Settlement::Yielded(None)")
        && settle.contains("settle_exact("),
        "a completed pump cannot release an Active lease without its physical page identity");
    let classify = RECEIVE.split("pub(crate) unsafe fn classify_root_maintenance_returned_pump(")
        .nth(1).unwrap().split("unsafe fn classify_returned_win32k_pump(").next().unwrap();
    assert!(classify.find("settle_root_maintenance_pump_page(").unwrap()
        < classify.find("match classify_returned_win32k_pump(").unwrap()
        && classify.contains(".is_err()")
        && classify.contains("return unclassified_root_maintenance_return(pending, pump, channel)"),
        "a refused page settlement must retain the raw pump before Restored classification");
}

#[test]
fn busy_gui_capture_keeps_a_typed_exact_root_owner() {
    let variants = RECEIVE.split("pub(crate) enum RootMaintenancePumpCompletion {")
        .nth(1).unwrap().split("pub(crate) struct RootMaintenancePumpReturn").next().unwrap();
    assert!(variants.contains("GuiCopyoutPending(SuspendedPumpSnapshot)"));
    let classify = RECEIVE.split("pub(crate) unsafe fn classify_root_maintenance_returned_pump(")
        .nth(1).unwrap().split("unsafe fn classify_returned_win32k_pump(").next().unwrap();
    assert!(classify.find("RootMaintenancePumpCompletion::GuiCopyoutPending(").unwrap()
        < classify.find("unowned @ (PumpPause::NestedRestoreQuarantined").unwrap(),
        "BusyNoEffect copyout must be typed before unsupported fallback");
    assert!(OWNER.contains("pub(crate) unsafe fn begin_gui_capture(")
        && OWNER.contains("pending.matches_current(&snapshot.channel, ticket.route, ticket.dispatch)")
        && OWNER.contains("gui_capture_in_flight: bool")
        && OWNER.contains("RootMaintenancePumpCompletion::GuiCopyoutPending(_) => !row.gui_capture_in_flight")
        && OWNER.contains("pub(crate) unsafe fn finish_gui_capture("),
        "the durable row must select only its exact packet and Reply");
    let capture = RECEIVE.split("pub(crate) unsafe fn resume_root_maintenance_gui_copyout_capture(")
        .nth(1).unwrap().split("static RECEIVE_PHASE_TRACES:").next().unwrap();
    assert!(capture.contains("!physical.is_some_and(|physical| Some(physical) == saved)")
        && capture.contains("&mut effect_entered")
        && capture.contains("Ok(false) if !effect_entered => Ok(None)")
        && capture.contains("Err(_) if effect_entered => Err(RootGuiCaptureError::Uncertain)"),
        "capture retry must prove the page and distinguish no effect from an uncertain effect");
}

#[test]
fn busy_root_owner_defers_and_allows_unrelated_ready_work() {
    let selector = OWNER.split("pub(crate) unsafe fn next_returned_ticket()")
        .nth(1).unwrap().split("pub(crate) unsafe fn mark_resuming(").next().unwrap();
    assert!(OWNER.contains("due_at: u64")
        && selector.contains("let now = crate::monotonic_time_100ns()")
        && selector.contains("if row.due_at > now { continue; }")
        && OWNER.contains("pub(crate) unsafe fn defer_retry(")
        && OWNER.contains("pub(crate) unsafe fn next_deadline()"),
        "a BusyNoEffect root row must stop reporting immediate readiness until its deadline");
    let drain = RESUME.split("let mut pass = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).resume_pass();")
        .nth(1).unwrap();
    assert!(drain.find("root_maintenance_owner::next_returned_ticket()")
        < drain.find("next_in_pass(&(*handler).pm, &mut pass)"),
        "when a deferred root row is skipped, unrelated ready work remains selectable");
    assert!(RESUME.contains("root_maintenance_owner::next_deadline()"),
        "the deferred root owner must still wake after other work runs");
    assert!(OWNER.contains("&& row.due_at > now).then_some(row.due_at)")
        && OWNER.contains("if expired_retry_ready(now) { Some(now) } else { future }")
        && OWNER.contains("next_returned_ticket().is_some() || next_ready_ticket().is_some()"),
        "an expired but lane-ineligible row must not repeatedly arm an overdue timer");
    assert!(RESUME.matches("RootMaintenanceResumeOutcome::DeferredRetry => continue").count() >= 2,
        "a certified no-effect refusal must let the same drain pass inspect unrelated ready work");
    assert!(REDRIVE.contains("root_maintenance_owner::defer_retry(ticket)"),
        "certified no-effect refusals must move the deadline forward");
}
