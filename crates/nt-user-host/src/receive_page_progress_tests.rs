use crate::receive_page_progress::{
    ReceivePageFramePhase, ReceivePageFrameReceipt, ReceivePageProgressDecision as Decision,
    ReceivePageHolderIngressGate, ReceivePageProgressGate, ReceivePageProgressKey,
    ReceivePageProgressReceipt, ReceivePageTerminalReceipt, ServiceWaitReadiness,
    ServiceWaitReadinessEvidence, ServiceWaitReadinessIdentity,
    receive_child_wake, ReceiveChildWake, HOLDER_INGRESS_WINDOW_100NS,
    MAX_SAME_CHILD_PROGRESS_PASSES,
};
use crate::receive_page_claim_owner::{
    ClaimedReceiveOwner, ClaimedReceivePhase, ClaimedReceiveRollbackRefusal,
};
use nt_component_suspension::peer_registry::{PeerRegistry, PeerRoute};
use nt_component_suspension::{
    ComponentIngress, ComponentSuspensionLanes, IngressReceiveDisposition, IngressReceiver,
    IngressReplyPool, LaneBinding, LaneDispatchIdentity, ReplyBindingObservation, SuspensionCaller,
    SuspensionHostedClient, SuspensionKey, SuspensionOwner, TerminalPhase, TerminalStage,
};
use nt_user_callback::{
    DispatchContext, SharedPageClientIdentity, SharedPageCurrentHolder, SharedPageLeaseIdentity,
};

fn free(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::Free)
}
fn spare_free(_: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::Free)
}
fn bound(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::BoundToTarget)
}

fn key(child_reply: u64) -> ReceivePageProgressKey {
    key_with_generation(child_reply, 1)
}

fn key_with_generation(child_reply: u64, provider_generation: u64) -> ReceivePageProgressKey {
    let mut lanes = ComponentSuspensionLanes::<(), (), ()>::new(1, 1);
    let mut peers = PeerRegistry::new(50, 1);
    let (_, mut registration) = lanes
        .allocate_shared_staged(
            &mut peers,
            17,
            provider_generation,
            LaneBinding {
                executor_id: 100,
                receive_endpoint: 50,
                reply_object: 200,
            },
        )
        .unwrap();
    let route = peers
        .publish_lane(&mut registration, 17, provider_generation, &lanes)
        .unwrap();
    let dispatch = lanes.begin_bootstrap_dispatch(route, &peers, free).unwrap();
    let mut parent_receiver = IngressReceiver::<u64>::new(50, 60, 1).unwrap();
    let parent = parent_receiver
        .suspend_for_nested_execution(route, dispatch, &mut lanes, &peers, free)
        .unwrap()
        .identity();

    let child_lanes = ComponentSuspensionLanes::<(), (), ()>::new(1, 1);
    let mut child_receiver = IngressReceiver::new(20, child_reply, 1).unwrap();
    let mut pool = IngressReplyPool::new(20, 1).unwrap();
    pool.insert(
        ComponentIngress::new(20, child_reply + 1).unwrap(),
        &child_receiver,
        &child_lanes,
        spare_free,
    )
    .ok()
    .unwrap();
    child_receiver.begin_receive(&child_lanes).unwrap();
    child_receiver.capture(123).ok().unwrap();
    child_receiver
        .resolve(IngressReceiveDisposition::Call)
        .ok()
        .unwrap();
    let child = pool
        .retain_external(&mut child_receiver, &child_lanes, 10, spare_free, bound)
        .unwrap()
        .admission_key();
    ReceivePageProgressKey { parent, child }
}

fn owner() -> SuspensionOwner {
    SuspensionOwner {
        provider_domain: 17,
        provider_generation: 1,
        dispatch_id: 77,
        caller: SuspensionCaller::Hosted(SuspensionHostedClient {
            client_pi: 1,
            client_generation: 1,
            client_tid: 4,
            client_badge: 9,
        }),
    }
}

fn holder_and_terminal() -> (
    SharedPageCurrentHolder,
    nt_component_suspension::TerminalIdentity,
) {
    let mut lanes = ComponentSuspensionLanes::<(), u32, ()>::new(1, 2);
    let binding = LaneBinding {
        executor_id: 100,
        receive_endpoint: 50,
        reply_object: 200,
    };
    let lane = lanes.allocate(binding).unwrap();
    lanes.begin_dispatch(lane, binding.reply_object).unwrap();
    let wait = SuspensionKey::provider_wait(9);
    lanes
        .admit_running(lane, binding.reply_object, wait, 1, owner(), ())
        .unwrap();
    lanes.select(wait, 0).unwrap();
    lanes
        .begin_resume(lane, binding.reply_object, wait)
        .unwrap();
    let terminal = lanes
        .retain_terminal_running(lane, binding.reply_object, wait, owner(), ())
        .unwrap();
    let holder = SharedPageCurrentHolder::Active(SharedPageLeaseIdentity {
        dispatch: DispatchContext {
            lane,
            dispatch_id: 77,
            ssn: 13,
            ..DispatchContext::EMPTY
        },
        client: SharedPageClientIdentity {
            pi: 1,
            pid: 101,
            generation: 1,
            tid: 4,
            badge: 9,
            tcb: 10,
        },
    });
    (holder, terminal)
}

fn receipt(
    holder: SharedPageCurrentHolder,
    sequence: u64,
    terminal: Option<ReceivePageTerminalReceipt>,
) -> ReceivePageProgressReceipt {
    let SharedPageCurrentHolder::Active(page) = holder else {
        panic!("active fixture")
    };
    ReceivePageProgressReceipt {
        holder,
        frame: Some(ReceivePageFrameReceipt {
            lane: page.dispatch.lane,
            owner: owner(),
            key: SuspensionKey::provider_wait(9),
            admission_sequence: sequence,
            phase: ReceivePageFramePhase::Selected,
        }),
        terminal,
    }
}

fn service_wait_identity(
    domain: u64,
    domain_generation: u64,
) -> ServiceWaitReadinessIdentity<PeerRoute, LaneDispatchIdentity> {
    let mut lanes = ComponentSuspensionLanes::<(), (), ()>::new(1, 1);
    let mut peers = PeerRegistry::new(50, 1);
    let binding = LaneBinding {
        executor_id: 100, receive_endpoint: 50, reply_object: 200,
    };
    let (_, mut registration) = lanes.allocate_shared_staged(
        &mut peers, domain, domain_generation, binding,
    ).unwrap();
    let route = peers.publish_lane(&mut registration, domain, domain_generation, &lanes).unwrap();
    let dispatch = lanes.begin_bootstrap_dispatch(route, &peers, free).unwrap();
    ServiceWaitReadinessIdentity { route, dispatch, reply: 200, token: 2040 }
}

fn waiting_service_wait_receipt(
    holder: SharedPageCurrentHolder,
    token: u64,
) -> ReceivePageProgressReceipt {
    let mut current = receipt(holder, 1, None);
    let frame = current.frame.as_mut().unwrap();
    frame.key = SuspensionKey::service_wait(token);
    frame.phase = ReceivePageFramePhase::Waiting;
    current
}

#[test]
fn exact_acknowledged_page_holder_gets_a_bounded_ingress_acquisition() {
    let child = key(60);
    let (holder, _) = holder_and_terminal();
    // KVM #612: the ServiceWait's physical source 42/43 differs from the
    // shared page holder's logical provider 17/1.
    let wait = service_wait_identity(42, 43);
    let evidence = ServiceWaitReadinessEvidence {
        expected: wait, observed: Ok(Some(wait)), acknowledged: Some(true),
        can_resume: Some(true), next_call: Some(false),
    };
    let mut gate = ReceivePageHolderIngressGate::new();
    let permit = gate
        .permit(child, waiting_service_wait_receipt(holder, wait.token), wait, evidence, T)
        .expect("exact ACKed holder must be allowed to acquire its missing Call");
    assert_eq!(permit.into_parts(), (child, wait));
    assert!(gate
        .permit(child, waiting_service_wait_receipt(holder, wait.token), wait, evidence,
            T + HOLDER_INGRESS_WINDOW_100NS)
        .is_none(), "the same selected child cannot acquire ingress forever");
    gate.clear();
    assert!(gate
        .permit(child, waiting_service_wait_receipt(holder, wait.token), wait, evidence,
            T + HOLDER_INGRESS_WINDOW_100NS)
        .is_some(), "an explicit finished-child reset restores the budget");
}

/// An arbitrary monotonic instant, in 100 ns units.
const T: u64 = 0x1_fc58_5d69;
const MS: u64 = 10_000;

/// #675 (KVM 47848473403b, site 123): every acquisition wake counted against a 16-wake budget.
/// A stale page-in deadline made each wake 1 ms, so the holder had 0.3 s, not 16 s, to send
/// its next Call. The budget is the holder's time, however many wakes arrive in it.
#[test]
fn holder_ingress_budget_is_time_bounded() {
    let (holder, _) = holder_and_terminal();
    let wait = service_wait_identity(42, 43);
    let evidence = ServiceWaitReadinessEvidence {
        expected: wait, observed: Ok(Some(wait)), acknowledged: Some(true),
        can_resume: Some(true), next_call: Some(false),
    };
    let receipt = || waiting_service_wait_receipt(holder, wait.token);
    let mut gate = ReceivePageHolderIngressGate::new();
    let child = key(61);
    for wake in 0..64 {
        assert!(gate.permit(child, receipt(), wait, evidence, T + wake * MS).is_some(),
            "wake {wake}: notifications must not exhaust the holder's window");
    }
    assert!(gate.permit(child, receipt(), wait, evidence, T + HOLDER_INGRESS_WINDOW_100NS - 1)
        .is_some(), "the window is the holder's whole time");
    assert!(gate.permit(child, receipt(), wait, evidence, T + HOLDER_INGRESS_WINDOW_100NS)
        .is_none(), "the window is finite");
    let other = key(62);
    assert!(gate.permit(other, receipt(), wait, evidence, T + HOLDER_INGRESS_WINDOW_100NS)
        .is_some(), "a new selected child starts its own window");
    assert!(gate.permit(child, receipt(), wait, evidence, T + 2 * HOLDER_INGRESS_WINDOW_100NS)
        .is_some(), "returning to a child is a new selection with its own window");
}

/// #675: the holder-call receive cannot run the child's page-in, a native block or a DPC, so
/// their deadlines must not set its shot. The finished page-in row kept a past deadline, so
/// every holder-call receive armed an already-due shot and woke about 1 ms later.
#[test]
fn holder_call_wake_ignores_stale_pagein_deadline() {
    let child = [Some(T - 1000), None, Some(T + 50)];
    assert_eq!(receive_child_wake(T, child, Some(T + 1000 * MS)),
        Some(ReceiveChildWake::Holder(T + 1000 * MS)));
    assert_eq!(receive_child_wake(T, child, Some(T)), None, "an expired holder deadline arms nothing");
    // Outside holder-call mode the child's own earliest deadline still wakes it.
    assert_eq!(receive_child_wake(T, child, None), Some(ReceiveChildWake::Child(T - 1000)));
    assert_eq!(receive_child_wake(T, [None; 3], None), None);
}

#[test]
fn page_holder_ingress_rejects_changed_wait_identity_and_uncertain_readiness() {
    let child = key(60);
    let (holder, _) = holder_and_terminal();
    let wait = service_wait_identity(42, 43);
    let other = service_wait_identity(44, 45);
    let exact = ServiceWaitReadinessEvidence {
        expected: wait, observed: Ok(Some(wait)), acknowledged: Some(true),
        can_resume: Some(true), next_call: Some(false),
    };
    let current = waiting_service_wait_receipt(holder, wait.token);
    for evidence in [
        ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
            route: other.route, ..wait
        })), ..exact },
        ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
            dispatch: other.dispatch, ..wait
        })), ..exact },
        ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
            reply: wait.reply + 1, ..wait
        })), ..exact },
        ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
            token: wait.token + 1, ..wait
        })), ..exact },
        ServiceWaitReadinessEvidence { observed: Ok(None), ..exact },
        ServiceWaitReadinessEvidence { observed: Err(()), ..exact },
        ServiceWaitReadinessEvidence { next_call: None, ..exact },
        ServiceWaitReadinessEvidence { next_call: Some(true), ..exact },
        ServiceWaitReadinessEvidence { acknowledged: Some(false), ..exact },
        ServiceWaitReadinessEvidence { can_resume: Some(false), ..exact },
        ServiceWaitReadinessEvidence {
            expected: ServiceWaitReadinessIdentity { route: other.route, ..wait },
            observed: Ok(Some(ServiceWaitReadinessIdentity { route: other.route, ..wait })),
            ..exact
        },
    ] {
        assert!(ReceivePageHolderIngressGate::new().permit(child, current, wait, evidence, T).is_none());
    }
}

#[test]
fn page_holder_ingress_rejects_foreign_page_or_nonwaiting_frame() {
    let child = key(60);
    let (holder, terminal) = holder_and_terminal();
    let wait = service_wait_identity(42, 43);
    let evidence = ServiceWaitReadinessEvidence {
        expected: wait, observed: Ok(Some(wait)), acknowledged: Some(true),
        can_resume: Some(true), next_call: Some(false),
    };
    let current = waiting_service_wait_receipt(holder, wait.token);
    let mut cases = [current; 6];
    let SharedPageCurrentHolder::Active(mut page) = holder else { unreachable!() };
    page.dispatch.dispatch_id += 1;
    cases[0].holder = SharedPageCurrentHolder::Active(page);
    cases[1].holder = SharedPageCurrentHolder::Uncertain(page);
    cases[2].frame.as_mut().unwrap().owner.dispatch_id += 1;
    cases[3].frame.as_mut().unwrap().phase = ReceivePageFramePhase::Selected;
    cases[4].frame.as_mut().unwrap().key = SuspensionKey::provider_wait(wait.token);
    cases[5].terminal = Some(ReceivePageTerminalReceipt {
        identity: terminal,
        phase: TerminalPhase::Ready {
            stage: TerminalStage::Output, last_error: None,
        },
    });
    for case in cases {
        assert!(ReceivePageHolderIngressGate::new().permit(child, case, wait, evidence, T).is_none());
    }
}

#[test]
fn acknowledged_service_wait_needs_exact_owner_and_next_call_before_it_is_ready() {
    let exact = ServiceWaitReadinessIdentity {
        route: 11_u64, dispatch: 2860_u64, reply: 80868, token: 651,
    };
    let ready = ServiceWaitReadinessEvidence {
        expected: exact, observed: Ok(Some(exact)), acknowledged: Some(true),
        can_resume: Some(true), next_call: Some(true),
    };
    assert_eq!(ready.classify(), ServiceWaitReadiness::Ready);
    assert_eq!(ServiceWaitReadinessEvidence { next_call: Some(false), ..ready }.classify(),
        ServiceWaitReadiness::NextCallAbsent);
    assert_eq!(ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
        token: 652, ..exact
    })), ..ready }.classify(), ServiceWaitReadiness::WrongIdentity);
    assert_eq!(ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
        route: 12, ..exact
    })), ..ready }.classify(), ServiceWaitReadiness::WrongIdentity);
    assert_eq!(ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
        dispatch: 2861, ..exact
    })), ..ready }.classify(), ServiceWaitReadiness::WrongIdentity);
    assert_eq!(ServiceWaitReadinessEvidence { observed: Ok(Some(ServiceWaitReadinessIdentity {
        reply: 80869, ..exact
    })), ..ready }.classify(), ServiceWaitReadiness::WrongIdentity);
    assert_eq!(ServiceWaitReadinessEvidence { acknowledged: Some(false), ..ready }.classify(),
        ServiceWaitReadiness::AwaitingAcknowledgement);
    assert_eq!(ServiceWaitReadinessEvidence { can_resume: Some(false), ..ready }.classify(),
        ServiceWaitReadiness::ExternalNotResumable);
    assert_eq!(ServiceWaitReadinessEvidence { next_call: None, ..ready }.classify(),
        ServiceWaitReadiness::Uncertain);
    assert_eq!(ServiceWaitReadinessEvidence { can_resume: None, ..ready }.classify(),
        ServiceWaitReadiness::Uncertain);
    assert_eq!(ServiceWaitReadinessEvidence { observed: Ok(None), ..ready }.classify(),
        ServiceWaitReadiness::Uncertain);
    assert_eq!(ServiceWaitReadinessEvidence { observed: Err(()), ..ready }.classify(),
        ServiceWaitReadiness::Uncertain);
}

#[test]
fn returned_pump_without_exact_receipt_change_cannot_retry_the_same_active_holder() {
    let (holder, _) = holder_and_terminal();
    let same = receipt(holder, 1, None);
    let mut gate = ReceivePageProgressGate::new();
    assert_eq!(
        gate.observe(key(60), same, same),
        Decision::NoProgress,
        "a returned native pump is not a page or lane progress receipt"
    );
}

#[test]
fn distinct_immediate_rearms_of_one_child_have_a_finite_budget() {
    let (holder, _) = holder_and_terminal();
    let child = key(60);
    let mut gate = ReceivePageProgressGate::new();
    for sequence in 1..=u64::from(MAX_SAME_CHILD_PROGRESS_PASSES) {
        assert_eq!(
            gate.observe(
                child,
                receipt(holder, sequence, None),
                receipt(holder, sequence + 1, None)
            ),
            Decision::Retry
        );
    }
    assert_eq!(
        gate.observe(
            child,
            receipt(holder, 100, None),
            receipt(holder, 101, None)
        ),
        Decision::BudgetExhausted,
        "new wait IDs alone cannot spin a blocked Receive forever"
    );
}

#[test]
fn exact_terminal_phase_advance_counts_as_one_progress_receipt() {
    let (holder, terminal) = holder_and_terminal();
    let before = receipt(
        holder,
        1,
        Some(ReceivePageTerminalReceipt {
            identity: terminal,
            phase: TerminalPhase::Ready {
                stage: TerminalStage::Output,
                last_error: None,
            },
        }),
    );
    let after = receipt(
        holder,
        1,
        Some(ReceivePageTerminalReceipt {
            identity: terminal,
            phase: TerminalPhase::Ready {
                stage: TerminalStage::Context,
                last_error: None,
            },
        }),
    );
    assert_eq!(
        ReceivePageProgressGate::new().observe(key(60), before, after),
        Decision::Retry
    );
}

#[test]
fn exact_frame_phase_advance_counts_without_a_new_wait_key() {
    let (holder, _) = holder_and_terminal();
    let before = receipt(holder, 1, None);
    let mut after = before;
    after.frame.as_mut().unwrap().phase = ReceivePageFramePhase::Resuming;
    assert_eq!(
        ReceivePageProgressGate::new().observe(key(60), before, after),
        Decision::Retry
    );
}

#[test]
fn a_foreign_or_uncertain_holder_does_not_grant_another_page_retry() {
    let (holder, _) = holder_and_terminal();
    let SharedPageCurrentHolder::Active(page) = holder else {
        unreachable!()
    };
    let before = receipt(holder, 1, None);
    let mut foreign = receipt(holder, 2, None);
    foreign.holder = SharedPageCurrentHolder::Active(SharedPageLeaseIdentity {
        dispatch: DispatchContext {
            dispatch_id: 78,
            ..page.dispatch
        },
        client: page.client,
    });
    assert_eq!(
        ReceivePageProgressGate::new().observe(key(60), before, foreign),
        Decision::NoProgress
    );
    let mut uncertain = receipt(holder, 2, None);
    uncertain.holder = SharedPageCurrentHolder::Uncertain(page);
    assert_eq!(
        ReceivePageProgressGate::new().observe(key(60), before, uncertain),
        Decision::NoProgress
    );
}

#[test]
fn a_changed_receipt_from_a_different_client_generation_is_not_progress() {
    let (holder, _) = holder_and_terminal();
    let before = receipt(holder, 1, None);
    let mut after = receipt(holder, 2, None);
    let frame = after.frame.as_mut().unwrap();
    let SuspensionCaller::Hosted(ref mut client) = frame.owner.caller else {
        unreachable!()
    };
    client.client_generation += 1;
    assert_eq!(
        ReceivePageProgressGate::new().observe(key(60), before, after),
        Decision::NoProgress,
        "a matching dispatch number is not exact client authority"
    );
}

#[test]
fn a_new_physical_child_has_a_fresh_budget_and_clear_page_resets_it() {
    let (holder, _) = holder_and_terminal();
    let first = key(60);
    let second = key(70);
    assert_ne!(first, second);
    let mut gate = ReceivePageProgressGate::new();
    for sequence in 1..=u64::from(MAX_SAME_CHILD_PROGRESS_PASSES) {
        let _ = gate.observe(
            first,
            receipt(holder, sequence, None),
            receipt(holder, sequence + 1, None),
        );
    }
    assert_eq!(
        gate.observe(second, receipt(holder, 1, None), receipt(holder, 2, None)),
        Decision::Retry
    );
    let clear = ReceivePageProgressReceipt {
        holder: SharedPageCurrentHolder::None,
        frame: None,
        terminal: None,
    };
    assert_eq!(
        gate.observe(second, receipt(holder, 2, None), clear),
        Decision::PageClear
    );
    assert_eq!(
        gate.observe(second, receipt(holder, 3, None), receipt(holder, 4, None)),
        Decision::Retry
    );
}

struct Claim(u64);

#[test]
fn uncertain_page_restore_keeps_the_claim_in_the_parent_owner() {
    let child = key(60);
    let foreign = key(70);
    let mut owner = ClaimedReceiveOwner::new(child, Claim(91));
    owner.child_settled(child).unwrap();
    owner.frame_resuming(child).unwrap();
    owner.parent_restored(child).unwrap();
    assert_eq!(owner.claimed_resource(child).unwrap().0, 91);
    assert!(owner.claimed_resource(foreign).is_err());
    owner.page_restore_uncertain(child).unwrap();
    assert_eq!(owner.phase(), ClaimedReceivePhase::Quarantined);
    assert!(owner.has_claim(), "uncertain page write must retain the move-only claim");
    assert!(owner.acknowledge_restored_page(child).is_err());
}

#[test]
fn refused_parent_restore_keeps_the_claim_and_never_rebegins_the_frame() {
    let child = key(60);
    let mut owner = ClaimedReceiveOwner::new(child, Claim(91));
    assert_eq!(owner.phase(), ClaimedReceivePhase::Claimed);
    owner.child_settled(child).unwrap();
    owner.frame_resuming(child).unwrap();
    owner.parent_restore_no_effect(child).unwrap();
    assert_eq!(owner.phase(), ClaimedReceivePhase::ParentRestorePending);
    assert!(owner.has_claim());
    assert!(owner.frame_resuming(child).is_err(),
        "the one-shot Waiting-to-Resuming frame transition must not replay");
    owner.parent_restored(child).unwrap();
    let claim = owner.acknowledge_restored_page(child).unwrap();
    assert_eq!(claim.0, 91);
    assert!(owner.acknowledge_restored_page(child).is_err(),
        "positive parent restore transfers the exact page claim once");
    assert_eq!(owner.phase(), ClaimedReceivePhase::PageRestored);
}

#[test]
fn uncertain_parent_release_fences_the_claim_without_replay() {
    let child = key(60);
    let mut owner = ClaimedReceiveOwner::new(child, Claim(91));
    owner.child_settled(child).unwrap();
    owner.frame_resuming(child).unwrap();
    owner.parent_restore_uncertain(child).unwrap();
    assert_eq!(owner.phase(), ClaimedReceivePhase::Quarantined);
    assert!(owner.has_claim());
    assert!(owner.parent_restored(child).is_err());
    assert!(owner.acknowledge_restored_page(child).is_err());
}

#[test]
fn foreign_or_recycled_child_cannot_advance_the_durable_claim() {
    let child = key(60);
    let foreign = key(70);
    let recycled_parent = ReceivePageProgressKey {
        parent: key_with_generation(60, 2).parent,
        child: child.child,
    };
    assert_ne!(child, foreign);
    assert_eq!(child.child, recycled_parent.child);
    assert_ne!(child.parent, recycled_parent.parent);
    let mut owner = ClaimedReceiveOwner::new(child, Claim(91));
    assert!(owner.child_settled(foreign).is_err());
    assert!(owner.child_settled(recycled_parent).is_err());
    assert_eq!(owner.phase(), ClaimedReceivePhase::Claimed);
    owner.child_settled(child).unwrap();
    assert!(owner.frame_resuming(foreign).is_err());
    assert_eq!(owner.phase(), ClaimedReceivePhase::ChildSettled);
    owner.frame_resuming(child).unwrap();
    assert!(owner.parent_restored(foreign).is_err());
    assert!(owner.has_claim());
}

#[test]
fn failed_exact_no_effect_rollback_keeps_the_claim_fenced() {
    let child = key(60);
    let owner = ClaimedReceiveOwner::new(child, Claim(91));
    let (refusal, owner) = owner.rollback_unsettled(child, |claim| Err((7u8, claim)))
        .err().expect("refused rollback returns the owner");
    assert_eq!(refusal, ClaimedReceiveRollbackRefusal::Fenced(7));
    assert_eq!(owner.phase(), ClaimedReceivePhase::Quarantined);
    assert!(owner.has_claim());
}

#[test]
fn exact_no_effect_rollback_consumes_only_the_unsettled_claim() {
    let child = key(60);
    let owner = ClaimedReceiveOwner::new(child, Claim(91));
    let result = owner.rollback_unsettled(child, |claim| {
        assert_eq!(claim.0, 91);
        Ok::<(), (u8, Claim)>(())
    });
    assert!(result.is_ok());
}
