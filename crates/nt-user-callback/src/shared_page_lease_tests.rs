use super::*;

fn identity(dispatch_id: u64, generation: u64) -> SharedPageLeaseIdentity {
    SharedPageLeaseIdentity {
        dispatch: DispatchContext {
            lane: nt_component_suspension::LaneHandle { index: 3, generation },
            dispatch_id,
            ssn: 0x122f,
            ..DispatchContext::EMPTY
        },
        client: SharedPageClientIdentity {
            pi: 8,
            pid: 96,
            generation,
            tid: 100,
            badge: 30,
            tcb: 0x400,
        },
    }
}

fn snapshot(owner: SharedPageLeaseIdentity, marker: u64) -> SharedPageSnapshot {
    let mut request = [0; SHARED_CALLBACK_REQUEST_WORDS];
    request[0] = owner.dispatch.ssn;
    request[1] = marker;
    SharedPageSnapshot {
        header: CallbackHeader::idle(
            owner.dispatch.dispatch_id, owner.client.pi, owner.client.tid, owner.client.badge,
        ),
        callback_payload: {
            let mut payload = [0; CALLBACK_PAYLOAD_MAX];
            payload[..8].copy_from_slice(&marker.to_le_bytes());
            payload
        },
        publication: SharedCallbackPublication::new(request, [marker; 6]),
        request_owner: owner.client,
        request_ssn: owner.dispatch.ssn,
    }
}

// #615: completing a direct source IOCTL frees the child's physical page. It does not make
// the parked NtUserInitialize publication current. The outer return needs a separate exact
// reacquire and applied restore even when no further service wait happens to restore it.
#[test]
fn direct_source_terminal_requires_outer_page_restore_without_an_extra_wait() {
    let mut outer = identity(18, 1);
    outer.dispatch.ssn = 0x125a;
    let child = identity(19, 1);
    let saved = snapshot(outer, 0x615);
    let mut page = SharedPageAuthority::<2>::new();

    page.enter(outer, ()).unwrap();
    page.capture_and_park(outer, saved).unwrap();
    page.enter(child, ()).unwrap();
    page.finish_active(child).unwrap();

    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::None);
    assert_eq!(page.parked_count(), 1, "the direct child cannot retire the outer page");
    assert_eq!(page.reacquire(outer), Ok(saved));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Restoring(outer));
    page.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(saved)).unwrap();
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Active(outer));
    page.finish_active(outer).unwrap();
}

#[test]
fn consecutive_direct_source_terminals_restore_each_exact_outer_publication() {
    let mut outer = identity(18, 1);
    outer.dispatch.ssn = 0x125a;
    let first = identity(19, 1);
    let second = identity(84, 1);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(outer, ()).unwrap();

    for (child, marker) in [(first, 0x615), (second, 0x616)] {
        let saved = snapshot(outer, marker);
        page.capture_and_park(outer, saved).unwrap();
        page.enter(child, ()).unwrap();
        page.finish_active(child).unwrap();
        assert_eq!(page.reacquire(outer), Ok(saved));
        page.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(saved)).unwrap();
        assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Active(outer));
    }
    assert_eq!(page.parked_count(), 0);
    assert_eq!(page.reacquire(outer), Err(SharedPageLeaseError::NotTop),
        "a later service wait must not restore the already current page twice");
    page.finish_active(outer).unwrap();
}

#[test]
fn foreign_generation_or_uncertain_direct_restore_never_releases_outer_page() {
    let outer = identity(18, 1);
    let child = identity(19, 1);
    let mut foreign = outer;
    foreign.client.generation += 1;
    let saved = snapshot(outer, 0x615);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(outer, ()).unwrap();
    page.capture_and_park(outer, saved).unwrap();
    page.enter(child, ()).unwrap();
    page.finish_active(child).unwrap();

    assert_eq!(page.reacquire(foreign), Err(SharedPageLeaseError::Empty));
    assert_eq!(page.parked_count(), 1);
    assert_eq!(page.reacquire(outer), Ok(saved));
    assert_eq!(page.acknowledge_restore(outer, SharedPageRestoreEffect::Uncertain),
        Err(SharedPageLeaseError::Uncertain));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Uncertain(outer));
    assert_eq!(page.reacquire(outer), Err(SharedPageLeaseError::Uncertain));
    assert!(page.enter(child, ()).is_err(), "an uncertain effect forbids child replay");
    assert_eq!(page.finish_active(outer), Err(SharedPageLeaseError::Uncertain));
}

#[test]
fn receive_restore_readiness_defers_exact_parked_parent_until_foreign_holder_finishes() {
    let parent = identity(93, 1);
    let holder = identity(30365, 2);
    let saved = snapshot(parent, 0x612);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(parent, ReplyToken(core::cell::Cell::new(93))).unwrap();
    page.capture_and_park(parent, saved).unwrap();
    page.enter(holder, ReplyToken(core::cell::Cell::new(30365))).unwrap();

    assert_eq!(page.reacquire_readiness(parent),
        Ok(SharedPageReacquireReadiness::Busy(SharedPageCurrentHolder::Active(holder))));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Active(holder));
    assert_eq!(page.parked_count(), 1);
    page.finish_active(holder).unwrap();
    assert_eq!(page.reacquire_readiness(parent),
        Ok(SharedPageReacquireReadiness::Ready));
    assert_eq!(page.reacquire(parent), Ok(saved));
}

#[test]
fn receive_restore_readiness_refuses_stale_parent_and_uncertain_holder() {
    let parent = identity(93, 1);
    let holder = identity(30365, 2);
    let mut stale = parent;
    stale.dispatch.lane.generation = 2;
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(parent, ()).unwrap();
    page.capture_and_park(parent, snapshot(parent, 0x612)).unwrap();
    page.enter(holder, ()).unwrap();

    assert_eq!(page.reacquire_readiness(stale), Err(SharedPageLeaseError::Empty));
    page.quarantine_active(holder).unwrap();
    assert_eq!(page.reacquire_readiness(parent), Err(SharedPageLeaseError::Uncertain));
    assert_eq!(page.parked_count(), 1);
}

#[test]
fn receive_claim_refuses_busy_page_without_moving_parked_owner() {
    let parent = identity(93, 1);
    let holder = identity(30365, 2);
    let saved = snapshot(parent, 0x612);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(parent, ()).unwrap();
    page.capture_and_park(parent, saved).unwrap();
    let reply = page.enter(holder, ReplyToken(core::cell::Cell::new(30365))).unwrap();

    assert_eq!(page.reacquire(parent), Err(SharedPageLeaseError::NotTop));
    assert_eq!(page.return_restoring_no_effect(parent, saved),
        Err(SharedPageLeaseError::NotTop));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Active(holder));
    assert_eq!(page.parked_count(), 1);
    assert_eq!(reply.0.get(), 30365);
    page.finish_active(holder).unwrap();
    assert_eq!(page.reacquire(parent), Ok(saved));
}

#[test]
fn exact_no_effect_receive_claim_returns_original_page_to_parked_owner() {
    let parent = identity(93, 1);
    let stale = identity(93, 2);
    let saved = snapshot(parent, 0x612);
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(parent, ()).unwrap();
    page.capture_and_park(parent, saved).unwrap();
    assert_eq!(page.reacquire(parent), Ok(saved));
    assert_eq!(page.parked_count(), 0);

    assert_eq!(page.return_restoring_no_effect(stale, saved),
        Err(SharedPageLeaseError::NotTop));
    assert_eq!(page.return_restoring_no_effect(parent, snapshot(parent, 0x613)),
        Err(SharedPageLeaseError::WrongSnapshot));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Restoring(parent));
    assert_eq!(page.parked_count(), 0);

    assert_eq!(page.return_restoring_no_effect(parent, saved), Ok(()));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::None);
    assert_eq!(page.parked_count(), 1);
    assert_eq!(page.reacquire(stale), Err(SharedPageLeaseError::Empty));
    assert_eq!(page.reacquire(parent), Ok(saved));
}

#[test]
fn no_effect_receive_claim_cannot_displace_an_occupied_parked_table() {
    let parent = identity(93, 1);
    let other = identity(94, 1);
    let saved = snapshot(parent, 0x612);
    let other_saved = snapshot(other, 0x614);
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(other, ()).unwrap();
    page.capture_and_park(other, other_saved).unwrap();
    // Audit repair can synthesize Restoring while the only parked slot is occupied.
    page.audit_force_restoring(parent, saved);

    assert_eq!(page.return_restoring_no_effect(parent, saved),
        Err(SharedPageLeaseError::Capacity));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Restoring(parent));
    assert_eq!(page.parked_count(), 1);
    assert_eq!(page.reacquire(other), Err(SharedPageLeaseError::NotTop));
}

#[test]
fn uncertain_receive_claim_stays_quarantined_after_rollback_request() {
    let parent = identity(93, 1);
    let other = identity(94, 1);
    let saved = snapshot(parent, 0x612);
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(parent, ()).unwrap();
    page.capture_and_park(parent, saved).unwrap();
    assert_eq!(page.reacquire(parent), Ok(saved));
    assert_eq!(page.acknowledge_restore(parent, SharedPageRestoreEffect::Uncertain),
        Err(SharedPageLeaseError::Uncertain));

    assert_eq!(page.return_restoring_no_effect(parent, saved),
        Err(SharedPageLeaseError::Uncertain));
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Uncertain(parent));
    assert_eq!(page.parked_count(), 0);
    assert_eq!(page.reacquire(parent), Err(SharedPageLeaseError::Uncertain));
    assert!(page.enter(other, ()).is_err());
}

#[test]
fn audit_identifies_the_exact_active_holder_and_its_last_transition() {
    use SharedPageActiveTransitionKind as Kind;
    let parent = identity(93, 1);
    let child = identity(30365, 2);
    let child_reserved = provisional(child, 0);
    let mut page = SharedPageAuthority::<2>::new();
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::None);

    page.enter(parent, ()).unwrap();
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Active(parent));
    assert_eq!(page.audit_state().last_active_transition,
        Some(SharedPageActiveTransition { kind: Kind::Enter, owner: parent }));
    page.settle(parent, SharedPagePumpSettlement::Retained).unwrap();
    assert_eq!(page.audit_state().last_active_transition,
        Some(SharedPageActiveTransition { kind: Kind::Retained, owner: parent }));
    page.capture_and_park(parent, snapshot(parent, 1)).unwrap();
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::None);
    assert_eq!(page.audit_state().last_active_transition, None);

    page.reserve(child_reserved, ()).unwrap();
    assert_eq!(page.audit_state().holder,
        SharedPageCurrentHolder::Reserved(child_reserved));
    page.promote(child_reserved, child).unwrap();
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Active(child));
    assert_eq!(page.audit_state().last_active_transition,
        Some(SharedPageActiveTransition { kind: Kind::Promote, owner: child }));
    assert_eq!(page.reacquire(parent), Err(SharedPageLeaseError::NotTop));
    assert_eq!(page.audit_state().last_active_transition,
        Some(SharedPageActiveTransition { kind: Kind::Promote, owner: child }),
        "a refused parent reacquire must not change the child's active receipt");

    page.finish_active(child).unwrap();
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::None);
    page.reacquire(parent).unwrap();
    assert_eq!(page.audit_state().holder, SharedPageCurrentHolder::Restoring(parent));
    page.acknowledge_restore(parent, SharedPageRestoreEffect::Applied(snapshot(parent, 1))).unwrap();
    assert_eq!(page.audit_state().last_active_transition,
        Some(SharedPageActiveTransition { kind: Kind::Restore, owner: parent }));
    page.audit_force_active(child);
    assert_eq!(page.audit_state().last_active_transition,
        Some(SharedPageActiveTransition { kind: Kind::AuditRepair, owner: child }));
}

fn with_dispatch_return(
    mut page: SharedPageSnapshot,
    receipt: DispatchReturnReceipt,
) -> SharedPageSnapshot {
    // The native shared request snapshot keeps SH_DISPATCH_RETURN's four words at 32..36.
    let mut request = *page.publication.request();
    request[32..36].copy_from_slice(&receipt.words());
    page.publication = SharedCallbackPublication::new(request, *page.publication.context());
    page
}

// #577: BitBlt wrote its exact handler-return receipt, then GUI client-info copyout yielded
// to nested root work. A previously captured parent snapshot still carries a full callback
// payload but zero receipt; selecting it must not erase the newer authoritative parked page.
#[test]
fn nested_copyout_restores_parked_parent_handler_receipt_with_full_caller_payload() {
    let parent = identity(0xb07, 1);
    let child = identity(0xb08, 1);
    let old_parent = snapshot(parent, 0x1234);
    let receipt = DispatchReturnReceipt::handler_returned(
        parent.dispatch.dispatch_id, parent.dispatch.ssn, 1,
    );
    let returned_parent = with_dispatch_return(old_parent, receipt);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(parent, ()).expect("parent owns its publication");
    page.capture_and_park(parent, returned_parent)
        .expect("nested work parks the parent after handler return");
    page.enter(child, ()).expect("child temporarily owns the page");
    page.finish_active(child).expect("child returned without retaining the page");
    let parked = page.reacquire(parent).expect("only the exact parent can reacquire");

    let selected = select_authoritative_resume_snapshot(
        parent, old_parent.header, old_parent.request_ssn, Some(old_parent), parked,
    )
        .expect("both snapshots claim the same parent");
    assert_eq!(selected, parked, "the authoritative parked receipt must survive copyout");
    assert_eq!(&selected.publication.request()[32..36], &receipt.words());
    assert_eq!(
        page.acknowledge_restore(parent, SharedPageRestoreEffect::Applied(selected)),
        Ok(()),
    );
}

#[test]
fn exact_active_query_refuses_recycled_or_unrestored_page_owners() {
    let parent = identity(0xb07, 1);
    let mut recycled = parent;
    recycled.client.generation = 2;
    let mut wrong_tcb = parent;
    wrong_tcb.client.tcb += 1;
    let mut wrong_lane = parent;
    wrong_lane.dispatch.lane.generation += 1;
    let saved = snapshot(parent, 0x1234);
    let mut page = SharedPageAuthority::<2>::new();

    assert!(!page.is_exact_active(parent));
    page.enter(parent, ()).expect("parent owns the page");
    assert!(page.is_exact_active(parent));
    for foreign in [recycled, wrong_tcb, wrong_lane] {
        assert!(!page.is_exact_active(foreign), "all identity generations must match");
    }
    page.capture_and_park(parent, saved).expect("parent publication retained");
    assert!(!page.is_exact_active(parent), "parked authority is not active");
    let restored = page.reacquire(parent).expect("exact parent reacquires");
    assert!(!page.is_exact_active(parent), "reacquired but unwritten page is restoring");
    page.acknowledge_restore(parent, SharedPageRestoreEffect::Applied(restored))
        .expect("exact publication restored");
    assert!(page.is_exact_active(parent));
    page.finish_active(parent).expect("terminal owner released");
    assert!(!page.is_exact_active(parent));

    page.enter(parent, ()).expect("parent enters again");
    page.capture_and_park(parent, saved).expect("parent parks again");
    page.reacquire(parent).expect("parent begins uncertain restore");
    assert_eq!(page.acknowledge_restore(parent, SharedPageRestoreEffect::Uncertain),
        Err(SharedPageLeaseError::Uncertain));
    assert!(!page.is_exact_active(parent), "uncertainty never authorizes a Reply");
}

#[test]
fn gui_copyout_reply_admission_preserves_exact_status_and_refused_ownership() {
    #[derive(Debug, Eq, PartialEq)]
    struct Reply { capability: u64, status: i32 }

    let parent = identity(0xb07, 1);
    let child = identity(0xb08, 1);
    let mut wrong_generation = parent;
    wrong_generation.client.generation += 1;
    let parent_page = snapshot(parent, 0x1234);
    let child_page = snapshot(child, 0x5678);
    let status = 0xc000_000d_u32 as i32;

    let mut authority = SharedPageAuthority::<2>::new();
    authority.enter(parent, ()).unwrap();
    let mut held = Some(Reply { capability: 0xddd, status });
    let refused = authority.admit_exact_reply(
        parent, Some(&child_page), held.take().unwrap(),
    ).expect_err("a foreign physical child page cannot release the parent Reply");
    held = Some(refused);
    let mut child_current = SharedPageAuthority::<2>::new();
    child_current.enter(parent, ()).unwrap();
    child_current.capture_and_park(parent, parent_page).unwrap();
    child_current.enter(child, ()).unwrap();
    let refused = child_current.admit_exact_reply(
        parent, Some(&child_page), held.take().unwrap(),
    ).expect_err("the current child cannot authorize its parked parent's Reply");
    held = Some(refused);
    let refused = authority.admit_exact_reply(
        wrong_generation, Some(&parent_page), held.take().unwrap(),
    ).expect_err("client generation is part of Reply authority");
    held = Some(refused);
    let sent = authority.admit_exact_reply(
        parent, Some(&parent_page), held.take().unwrap(),
    ).expect("the active parent and exact physical page release the Reply");
    assert_eq!(sent, Reply { capability: 0xddd, status });
    assert!(held.is_none(), "the retained Reply was transferred once");

    authority.capture_and_park(parent, parent_page).unwrap();
    authority.reacquire(parent).unwrap();
    assert_eq!(authority.acknowledge_restore(parent, SharedPageRestoreEffect::Uncertain),
        Err(SharedPageLeaseError::Uncertain));
    let retained = authority.admit_exact_reply(
        parent, Some(&parent_page), Reply { capability: 0xeee, status },
    ).expect_err("uncertain restoration cannot release the Reply");
    assert_eq!(retained, Reply { capability: 0xeee, status });
}

#[test]
fn nested_copyout_refuses_foreign_generation_parked_receipt() {
    let parent = identity(0xb07, 1);
    let foreign = identity(0xb07, 2);
    let old_parent = snapshot(parent, 0x1234);
    let foreign_page = with_dispatch_return(
        snapshot(foreign, 0x1234),
        DispatchReturnReceipt::handler_returned(foreign.dispatch.dispatch_id, foreign.dispatch.ssn, 1),
    );
    assert_eq!(
        select_authoritative_resume_snapshot(
            parent, old_parent.header, old_parent.request_ssn, Some(old_parent), foreign_page,
        ),
        None,
        "a matching numeric dispatch id cannot override the physical client generation",
    );
}

#[test]
fn nested_copyout_restores_authoritative_page_when_caller_has_no_payload() {
    let parent = identity(0xb09, 1);
    let parked = snapshot(parent, 0x55);
    assert_eq!(
        select_authoritative_resume_snapshot(
            parent, parked.header, parked.request_ssn, None, parked,
        ),
        Some(parked),
    );
}

#[test]
fn parked_page_restores_outer_callback_payload_after_nested_overwrite() {
    let outer = identity(91, 1);
    let inner = identity(92, 1);
    let outer_page = snapshot(outer, 0x1234);
    let inner_page = snapshot(inner, 0x5678);
    let mut authority = SharedPageAuthority::<2>::new();
    authority.enter(outer, ReplyToken(core::cell::Cell::new(7))).unwrap();
    assert_eq!(authority.capture_and_park(outer, outer_page), Ok(()));
    authority.enter(inner, ReplyToken(core::cell::Cell::new(8))).unwrap();
    assert_eq!(authority.capture_and_park(inner, inner_page), Ok(()));
    let restored = authority.reacquire(outer).unwrap();
    assert_eq!(&restored.callback_payload[..8], &0x1234u64.to_le_bytes());
    assert_ne!(restored.callback_payload, inner_page.callback_payload);
    assert_eq!(authority.acknowledge_restore(outer,
        SharedPageRestoreEffect::Applied(restored)), Ok(()));
}

#[test]
fn global_page_owner_refuses_a_foreign_request_word_even_with_matching_metadata() {
    let parent = identity(91, 1);
    let mut foreign = snapshot(parent, 4655);
    let mut words = *foreign.publication.request();
    words[0] = 4098;
    foreign.publication = SharedCallbackPublication::new(
        words, *foreign.publication.context(),
    );
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(parent, ReplyToken(core::cell::Cell::new(67220)))
        .unwrap_or_else(|_| panic!("parent owns the physical page"));
    assert_eq!(page.capture_and_park(parent, foreign),
        Err(SharedPageLeaseError::WrongSnapshot));
    assert_eq!(page.capture_and_park(parent, snapshot(parent, 4655)), Ok(()),
        "refused capture must keep the original active owner");
}

#[test]
fn nested_overwrite_hands_full_outer_publication_to_exact_owner_once() {
    let outer = identity(91, 1);
    let mut inner = identity(92, 1);
    inner.client.pi = 7;
    inner.client.tid = 108;
    inner.client.badge = 729;
    let old = snapshot(outer, 4655);
    let new = snapshot(inner, 4098);
    let mut leases = SharedPageLeaseStack::<2>::new();
    assert_eq!(leases.begin(outer), Ok(()));
    assert_eq!(leases.displace(outer, old), Ok(()));
    assert_eq!(leases.begin(inner), Ok(()));
    assert_eq!(leases.finish(inner, Some(new)), Ok(new));
    assert_eq!(leases.finish(outer, None), Ok(old));
    assert_eq!(leases.finish(outer, None), Err(SharedPageLeaseError::Empty));
}

#[test]
fn foreign_stale_duplicate_and_overflow_cannot_take_or_replay_a_lease() {
    let outer = identity(91, 1);
    let mut inner = identity(92, 1);
    inner.client.tid = 108;
    let stale = identity(91, 2);
    let mut leases = SharedPageLeaseStack::<2>::new();
    assert_eq!(leases.begin(outer), Ok(()));
    assert_eq!(leases.begin(outer), Err(SharedPageLeaseError::Duplicate));
    assert_eq!(leases.displace(stale, snapshot(outer, 1)), Err(SharedPageLeaseError::NotTop));
    assert_eq!(leases.begin(inner), Ok(()));
    assert_eq!(leases.begin(identity(93, 1)), Err(SharedPageLeaseError::Capacity));
    assert_eq!(leases.displace(outer, snapshot(outer, 1)), Err(SharedPageLeaseError::NotTop));
    assert_eq!(leases.displace(inner, snapshot(outer, 1)), Err(SharedPageLeaseError::WrongSnapshot));
    let mut mixed = snapshot(inner, 2);
    mixed.request_owner = outer.client;
    assert_eq!(leases.displace(inner, mixed), Err(SharedPageLeaseError::WrongSnapshot));
    assert_eq!(leases.finish(outer, None), Err(SharedPageLeaseError::NotTop));
    assert_eq!(leases.finish(inner, Some(snapshot(inner, 2))), Ok(snapshot(inner, 2)));
    assert_eq!(leases.displace(outer, snapshot(outer, 1)), Ok(()));
    assert_eq!(leases.displace(outer, snapshot(outer, 1)), Err(SharedPageLeaseError::AlreadyDisplaced));
    assert_eq!(leases.finish(stale, None), Err(SharedPageLeaseError::NotTop));
    assert_eq!(leases.finish(outer, None), Ok(snapshot(outer, 1)));
}

#[test]
fn executive_provider_identity_requires_a_complete_zero_client_tuple() {
    let mut executive = identity(93, 1);
    executive.dispatch.ssn = 0;
    executive.client = SharedPageClientIdentity {
        pi: 7, pid: 0, generation: 0, tid: 0, badge: 0, tcb: 0,
    };
    let saved = snapshot(executive, 3);
    let mut leases = SharedPageLeaseStack::<1>::new();
    assert_eq!(leases.begin(executive), Ok(()));
    assert_eq!(leases.finish(executive, Some(saved)), Ok(saved));

    for partial in [
        SharedPageClientIdentity { pid: 96, ..executive.client },
        SharedPageClientIdentity { generation: 1, ..executive.client },
        SharedPageClientIdentity { tid: 100, ..executive.client },
        SharedPageClientIdentity { badge: 30, ..executive.client },
        SharedPageClientIdentity { tcb: 0x400, ..executive.client },
    ] {
        let mut invalid = executive;
        invalid.client = partial;
        assert_eq!(leases.begin(invalid), Err(SharedPageLeaseError::InvalidIdentity));
    }
}

#[test]
fn physical_page_owner_admits_an_authenticated_hosted_zero_ssn_control() {
    let mut hosted = identity(94, 1);
    hosted.dispatch.ssn = 0;
    let saved = snapshot(hosted, 7);
    let mut page = SharedPageAuthority::<1>::new();
    let reply = page.enter(hosted, ReplyToken(core::cell::Cell::new(94)))
        .unwrap_or_else(|_| panic!("the native adapter authenticates the hosted PS request class"));
    assert_eq!(reply.0.get(), 94);
    assert_eq!(page.capture_and_park(hosted, saved), Ok(()));
    assert_eq!(page.reacquire(hosted), Ok(saved));
}

#[test]
fn restored_outer_lease_uses_new_publication_and_refusal_keeps_displaced_owner() {
    let outer = identity(91, 1);
    let inner = identity(92, 1);
    let old = snapshot(outer, 4655);
    let updated = snapshot(outer, 9999);
    let mut leases = SharedPageLeaseStack::<2>::new();
    assert_eq!(leases.begin(outer), Ok(()));
    assert_eq!(leases.displace(outer, old), Ok(()));
    assert_eq!(leases.begin(inner), Ok(()));
    assert_eq!(leases.finish(inner, Some(snapshot(inner, 4098))), Ok(snapshot(inner, 4098)));
    assert_eq!(leases.acknowledge_restore(outer, SharedPageRestoreEffect::NoEffect),
        Err(SharedPageLeaseError::RestoreNotApplied));
    assert_eq!(leases.finish(outer, Some(updated)), Err(SharedPageLeaseError::UnexpectedCurrent));
    assert_eq!(leases.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(old)), Ok(()));
    assert_eq!(leases.finish(outer, Some(updated)), Ok(updated));
}

#[test]
fn uncertain_restore_quarantines_displaced_publication_without_replay() {
    let outer = identity(91, 1);
    let mut leases = SharedPageLeaseStack::<1>::new();
    assert_eq!(leases.begin(outer), Ok(()));
    assert_eq!(leases.displace(outer, snapshot(outer, 1)), Ok(()));
    assert_eq!(leases.acknowledge_restore(outer, SharedPageRestoreEffect::Uncertain),
        Err(SharedPageLeaseError::Uncertain));
    assert_eq!(leases.finish(outer, None), Err(SharedPageLeaseError::Uncertain));
    assert_eq!(leases.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(snapshot(outer, 1))),
        Err(SharedPageLeaseError::Uncertain));
}

#[test]
fn only_live_exact_terminal_child_can_finish_without_publication() {
    let outer = identity(91, 1);
    let inner = identity(92, 1);
    let saved = snapshot(outer, 4655);
    let mut leases = SharedPageLeaseStack::<2>::new();
    assert_eq!(leases.begin(outer), Ok(()));
    assert_eq!(leases.displace(outer, saved), Ok(()));
    assert_eq!(leases.begin(inner), Ok(()));
    assert_eq!(leases.finish(inner, None), Err(SharedPageLeaseError::MissingSnapshot));
    assert_eq!(leases.finish_terminal(outer), Err(SharedPageLeaseError::NotTop));
    assert_eq!(leases.finish_terminal(inner), Ok(()));
    assert_eq!(leases.finish_terminal(outer), Err(SharedPageLeaseError::AlreadyDisplaced));
    assert_eq!(leases.finish(outer, None), Ok(saved));
}

#[derive(Debug)]
struct ReplyToken(core::cell::Cell<u64>);

fn provisional(owner: SharedPageLeaseIdentity, request_kind: u64) -> SharedPageProvisionalIdentity {
    SharedPageProvisionalIdentity {
        dispatch_id: owner.dispatch.dispatch_id,
        client: owner.client,
        request_ssn: owner.dispatch.ssn,
        request_kind,
    }
}

#[test]
fn provisional_owner_fences_writes_before_a_physical_lane_exists() {
    let parent = identity(91, 1);
    let child = identity(92, 1);
    let saved = snapshot(parent, 4655);
    let candidate = provisional(child, 0);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(parent, ReplyToken(core::cell::Cell::new(91))).unwrap();
    page.capture_and_park(parent, saved).unwrap();

    let reply = page.reserve(candidate, ReplyToken(core::cell::Cell::new(92))).unwrap();
    assert_eq!(reply.0.get(), 92);
    let (_, refused) = page.enter(identity(93, 1), ReplyToken(core::cell::Cell::new(93)))
        .err().expect("no writer can enter during pre-lane effects");
    assert_eq!(refused.0.get(), 93);
    assert_eq!(page.reacquire(parent), Err(SharedPageLeaseError::NotTop));

    let mut wrong_lane_owner = child;
    wrong_lane_owner.client.generation = 2;
    assert_eq!(page.promote(candidate, wrong_lane_owner),
        Err(SharedPageLeaseError::InvalidIdentity));
    assert_eq!(page.promote(candidate, child), Ok(()));
    assert_eq!(page.finish_active(child), Ok(()));
    assert_eq!(page.reacquire(parent), Ok(saved));
}

#[test]
fn provisional_cancellation_requires_certified_no_effect_and_preserves_reply() {
    let first = provisional(identity(91, 1), 0);
    let second = provisional(identity(92, 1), 0);
    let mut page = SharedPageAuthority::<1>::new();
    page.reserve(first, ReplyToken(core::cell::Cell::new(91))).unwrap();
    assert_eq!(page.cancel_reservation(second, SharedPageReservationEffect::NoEffect),
        Err(SharedPageLeaseError::NotTop));
    let (_, reply) = page.reserve(second, ReplyToken(core::cell::Cell::new(92)))
        .err().expect("the first reservation retains the physical page");
    assert_eq!(reply.0.get(), 92);
    assert_eq!(page.cancel_reservation(first, SharedPageReservationEffect::NoEffect), Ok(()));
    assert_eq!(page.reserve(second, reply).unwrap().0.get(), 92);
    assert_eq!(page.cancel_reservation(second, SharedPageReservationEffect::Applied),
        Err(SharedPageLeaseError::Uncertain));
    assert_eq!(page.promote(second, identity(92, 1)), Err(SharedPageLeaseError::Uncertain));
    assert_eq!(page.cancel_reservation(second, SharedPageReservationEffect::NoEffect),
        Err(SharedPageLeaseError::Uncertain));
    assert_eq!(page.reserve(first, ReplyToken(core::cell::Cell::new(91))).err().unwrap().1.0.get(), 91);
}

#[test]
fn provisional_promotion_requires_exact_request_and_dispatch_identity() {
    let owner = identity(91, 1);
    let candidate = provisional(owner, 0);
    let mut page = SharedPageAuthority::<1>::new();
    page.reserve(candidate, ReplyToken(core::cell::Cell::new(91))).unwrap();
    let mut wrong_kind = candidate;
    wrong_kind.request_kind += 1;
    assert_eq!(page.promote(wrong_kind, owner), Err(SharedPageLeaseError::NotTop));
    let mut wrong_ssn = owner;
    wrong_ssn.dispatch.ssn += 1;
    assert_eq!(page.promote(candidate, wrong_ssn), Err(SharedPageLeaseError::InvalidIdentity));
    let mut wrong_dispatch = owner;
    wrong_dispatch.dispatch.dispatch_id += 1;
    assert_eq!(page.promote(candidate, wrong_dispatch), Err(SharedPageLeaseError::InvalidIdentity));
    assert_eq!(page.promote(candidate, owner), Ok(()));
    assert_eq!(page.finish_active(owner), Ok(()));

    let mut invalid = candidate;
    invalid.dispatch_id = 0;
    let (_, reply) = page.reserve(invalid, ReplyToken(core::cell::Cell::new(92)))
        .err().expect("zero dispatch identity cannot reserve the page");
    assert_eq!(reply.0.get(), 92);
}

#[test]
fn global_page_owner_parks_a_full_publication_before_foreign_header_write() {
    let winlogon = identity(91, 1);
    let mut csrss = identity(92, 1);
    csrss.client.pi = 7;
    csrss.client.pid = 80;
    csrss.client.tid = 108;
    csrss.client.badge = 729;
    csrss.client.tcb = 0x500;
    let saved = snapshot(winlogon, 4655);
    let mut page = SharedPageAuthority::<4>::new();

    let reply = page.enter(winlogon, ReplyToken(core::cell::Cell::new(91)))
        .unwrap_or_else(|_| panic!("Winlogon must enter an empty page"));
    assert_eq!(reply.0.get(), 91);
    let blocked = page.enter(csrss, ReplyToken(core::cell::Cell::new(92)));
    let (_, reply) = blocked.err().expect("active Winlogon must fence CSRSS publication");
    assert_eq!(reply.0.get(), 92, "Busy preserves the non-Copy incoming Reply");

    page.capture_and_park(winlogon, saved).expect("full exact page is durable before release");
    let reply = page.enter(csrss, reply)
        .unwrap_or_else(|_| panic!("CSRSS may enter after Winlogon is durably parked"));
    assert_eq!(reply.0.get(), 92);
    assert!(page.reacquire(winlogon).is_err(), "a parked owner cannot overwrite an active child");
    page.finish_active(csrss).expect("only terminal child releases its active publication");
    assert_eq!(page.reacquire(winlogon), Ok(saved));
    assert_eq!(page.acknowledge_restore(winlogon, SharedPageRestoreEffect::Applied(saved)), Ok(()));
    page.finish_active(winlogon).expect("restored parent retires once");
}

#[test]
fn global_page_owner_refuses_stale_reacquire_and_pins_uncertain_effects() {
    let current = identity(91, 1);
    let stale = identity(91, 2);
    let other = identity(92, 1);
    let saved = snapshot(current, 4655);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(current, ReplyToken(core::cell::Cell::new(91)))
        .unwrap_or_else(|_| panic!("initial owner enters"));
    assert!(page.capture_and_park(stale, saved).is_err(), "wrong generation cannot park");
    page.capture_and_park(current, saved).expect("exact owner parks");
    assert!(page.reacquire(stale).is_err(), "recycled identity cannot restore an old page");
    assert!(page.reacquire(other).is_err(), "foreign dispatch cannot restore the old page");
    assert_eq!(page.reacquire(current), Ok(saved));
    assert_eq!(page.acknowledge_restore(current, SharedPageRestoreEffect::Uncertain),
        Err(SharedPageLeaseError::Uncertain));
    let (_, retained) = page.enter(other, ReplyToken(core::cell::Cell::new(92)))
        .err().expect("uncertain restoration fences all new writers");
    assert_eq!(retained.0.get(), 92);
    assert!(page.finish_active(current).is_err(), "uncertain owner cannot be released or replayed");
    assert!(page.reacquire(current).is_err(), "uncertain restoration cannot be retried");
}

#[test]
fn wrong_applied_restore_quarantines_both_page_owners() {
    let outer = identity(91, 1);
    let other = identity(92, 1);
    let saved = snapshot(outer, 4655);
    let wrong = snapshot(outer, 9999);

    let mut leases = SharedPageLeaseStack::<1>::new();
    leases.begin(outer).unwrap();
    leases.displace(outer, saved).unwrap();
    assert_eq!(leases.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(wrong)),
        Err(SharedPageLeaseError::WrongSnapshot));
    assert_eq!(leases.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(saved)),
        Err(SharedPageLeaseError::Uncertain),
        "an applied foreign publication cannot be retried as the saved page");
    assert_eq!(leases.finish(outer, None), Err(SharedPageLeaseError::Uncertain));

    let mut page = SharedPageAuthority::<1>::new();
    page.enter(outer, ReplyToken(core::cell::Cell::new(91))).unwrap();
    page.capture_and_park(outer, saved).unwrap();
    assert_eq!(page.reacquire(outer), Ok(saved));
    assert_eq!(page.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(wrong)),
        Err(SharedPageLeaseError::WrongSnapshot));
    assert_eq!(page.acknowledge_restore(outer, SharedPageRestoreEffect::Applied(saved)),
        Err(SharedPageLeaseError::Uncertain));
    assert_eq!(page.finish_active(outer), Err(SharedPageLeaseError::Uncertain));
    let (_, reply) = page.enter(other, ReplyToken(core::cell::Cell::new(92)))
        .err().expect("wrong applied bytes fence all future publication");
    assert_eq!(reply.0.get(), 92);
}

#[test]
fn audit_repairs_leave_the_authority_consistent_for_the_next_transition() {
    let mut authority = SharedPageAuthority::<4>::new();
    let first = identity(10, 1);
    let second = identity(11, 1);
    assert_eq!(authority.audit_holder(), SharedPageAuditHolder::None);
    authority.enter(first, ()).unwrap();
    assert_eq!(authority.audit_holder(), SharedPageAuditHolder::Active(10));
    // A missed park: the second dispatch is refused, then audit forces it active.
    assert_eq!(authority.enter(second, ()).err().map(|(error, _)| error), Some(SharedPageLeaseError::NotTop));
    authority.audit_force_active(second);
    assert_eq!(authority.audit_holder(), SharedPageAuditHolder::Active(11));
    // A forced park is reacquirable and a forced clear forgets the dispatch.
    authority.audit_force_park(second, snapshot(second, 7));
    assert!(!authority.is_held());
    assert_eq!(authority.reacquire(second), Ok(snapshot(second, 7)));
    authority.audit_force_clear(11);
    assert!(!authority.is_held());
    assert_eq!(authority.reacquire(second), Err(SharedPageLeaseError::Empty));
    authority.enter(first, ()).unwrap();
    authority.finish_active(first).unwrap();
}

// #419 boot 44647857225: the provider-finalizer callout for a process whose last thread has
// retired named pi/tid 7/0 and was refused as an invalid identity.
#[test]
fn process_scoped_finalizer_callout_owns_the_page_without_a_thread() {
    let mut finalizer = identity(13, 1);
    finalizer.dispatch.ssn = 0;
    finalizer.client = SharedPageClientIdentity {
        pi: 7, pid: 76, generation: 1, tid: 0, badge: 30, tcb: 0,
    };
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(finalizer, ()).unwrap_or_else(|_| panic!("a process-scoped callout is a real owner"));
    assert_eq!(page.settle(finalizer, SharedPagePumpSettlement::Completed), Ok(()));
    // A thread identity still needs its whole tuple.
    for partial in [
        SharedPageClientIdentity { tcb: 0x400, ..finalizer.client },
        SharedPageClientIdentity { generation: 0, ..finalizer.client },
        SharedPageClientIdentity { pid: 0, ..finalizer.client },
    ] {
        let mut invalid = finalizer;
        invalid.client = partial;
        assert_eq!(page.enter(invalid, ()).err().map(|(error, _)| error),
            Some(SharedPageLeaseError::InvalidIdentity));
    }
}

// #419 boot 44647857225: a provider-wait resume that waited again built its pending record
// without parking, so every later resume of the same dispatch found it still active (not-top)
// and every root ingress found the page held. Each pump return settles the page once.
#[test]
fn a_resumed_dispatch_that_waits_again_parks_before_its_next_resume() {
    let waiter = identity(92, 1);
    let root = identity(95, 1);
    let mut page = SharedPageAuthority::<2>::new();
    page.enter(waiter, ()).unwrap_or_else(|_| panic!("first entry"));
    assert_eq!(page.settle(waiter, SharedPagePumpSettlement::Yielded(Some(snapshot(waiter, 1)))), Ok(()));
    for round in 2..5 {
        let saved = page.reacquire(waiter).expect("the parked waiter takes the page back");
        assert_eq!(page.acknowledge_restore(waiter, SharedPageRestoreEffect::Applied(saved)), Ok(()));
        assert_eq!(page.settle(waiter, SharedPagePumpSettlement::Yielded(Some(snapshot(waiter, round)))),
            Ok(()), "the resumed pump waited again");
        // Between resumes the page is free for an unrelated root dispatch.
        page.enter(root, ()).unwrap_or_else(|_| panic!("the page is free while the waiter is parked"));
        assert_eq!(page.settle(root, SharedPagePumpSettlement::Completed), Ok(()));
    }
    let saved = page.reacquire(waiter).unwrap();
    assert_eq!(page.acknowledge_restore(waiter, SharedPageRestoreEffect::Applied(saved)), Ok(()));
    assert_eq!(page.settle(waiter, SharedPagePumpSettlement::Retained), Ok(()));
    assert_eq!(page.settle(waiter, SharedPagePumpSettlement::Completed), Ok(()));
    assert!(!page.is_held());
}

// #577: a zero-word dispatch Call proves transport completion, but only an authenticated
// handler-return receipt permits the shared-page owner to settle as Completed. The decision is
// pure so the native service-wait path can make it before calling SharedPageAuthority::settle.
#[test]
fn service_wait_receipt_decides_page_settlement_before_releasing_owner() {
    let owner = identity(0xb07, 1);
    let stranger = identity(0xb08, 1);
    let result = 1;
    let cases = [
        (None, true, SharedPagePumpSettlement::Retained),
        (
            Some(DispatchReturnReceipt::from_words([0; 4])),
            true,
            SharedPagePumpSettlement::Retained,
        ),
        (
            Some(DispatchReturnReceipt::handler_returned(
                stranger.dispatch.dispatch_id, owner.dispatch.ssn, result,
            )),
            true,
            SharedPagePumpSettlement::Retained,
        ),
        (
            Some(DispatchReturnReceipt::handler_returned(
                owner.dispatch.dispatch_id, owner.dispatch.ssn, result + 1,
            )),
            true,
            SharedPagePumpSettlement::Retained,
        ),
        (
            Some(DispatchReturnReceipt::handler_returned(
                owner.dispatch.dispatch_id, owner.dispatch.ssn, result,
            )),
            false,
            SharedPagePumpSettlement::Retained,
        ),
        (
            Some(DispatchReturnReceipt::refused(
                owner.dispatch.dispatch_id, owner.dispatch.ssn, result as u32,
            )),
            true,
            SharedPagePumpSettlement::Retained,
        ),
        (
            Some(DispatchReturnReceipt::handler_returned(
                owner.dispatch.dispatch_id, owner.dispatch.ssn, result,
            )),
            true,
            SharedPagePumpSettlement::Completed,
        ),
    ];
    for (receipt, completed, expected) in cases {
        let mut page = SharedPageAuthority::<1>::new();
        page.enter(owner, ()).expect("the service-wait dispatch owns the page");
        page.settle(owner, SharedPagePumpSettlement::Yielded(Some(snapshot(owner, 1))))
            .expect("the exact page is parked across the wait");
        let saved = page.reacquire(owner).expect("only the original dispatch resumes");
        page.acknowledge_restore(owner, SharedPageRestoreEffect::Applied(saved))
            .expect("the original publication is restored");

        let settlement = completed_pump_page_settlement(
            SharedPageTerminalContract::HandlerReturn,
            receipt, owner.dispatch.dispatch_id, owner.dispatch.ssn, result, completed,
        );
        assert_eq!(settlement, expected);
        page.settle(owner, settlement).expect("exact owner settles its page");
        if expected == SharedPagePumpSettlement::Retained {
            assert_eq!(page.audit_holder(), SharedPageAuditHolder::Active(owner.dispatch.dispatch_id));
            assert!(page.is_held());
            assert!(page.enter(stranger, ()).is_err(), "another writer cannot reuse an uncertain page");
        } else {
            assert_eq!(page.audit_holder(), SharedPageAuditHolder::None);
            assert!(!page.is_held());
            page.enter(stranger, ()).expect("authenticated handler return releases the page");
        }
    }
}

#[test]
fn provider_transport_completion_releases_its_page_without_an_ssdt_receipt() {
    let owner = identity(0xb09, 1);
    assert_eq!(
        completed_pump_page_settlement(
            SharedPageTerminalContract::Transport, None,
            owner.dispatch.dispatch_id, owner.dispatch.ssn, 0, true,
        ),
        SharedPagePumpSettlement::Completed,
    );
    assert_eq!(
        completed_pump_page_settlement(
            SharedPageTerminalContract::Transport, None,
            owner.dispatch.dispatch_id, owner.dispatch.ssn, 0, false,
        ),
        SharedPagePumpSettlement::Retained,
    );
}

#[test]
fn a_yield_without_its_exact_page_pins_the_owner() {
    let owner = identity(40, 1);
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(owner, ()).unwrap_or_else(|_| panic!("entry"));
    assert_eq!(page.settle(owner, SharedPagePumpSettlement::Yielded(None)),
        Err(SharedPageLeaseError::MissingSnapshot));
    assert_eq!(page.enter(identity(41, 1), ()).err().map(|(error, _)| error),
        Some(SharedPageLeaseError::Uncertain), "nobody may write over an uncaptured page");
    assert_eq!(page.settle(identity(41, 1), SharedPagePumpSettlement::Retained),
        Err(SharedPageLeaseError::Uncertain));
}

// #419 boot 44647857225: after a refused reacquire the audit repair made the dispatch active,
// so its own correct restore was reported as not-displaced. The repair restores instead.
#[test]
fn audit_repair_of_a_refused_reacquire_judges_the_restore_on_its_own() {
    let owner = identity(91, 1);
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(owner, ()).unwrap_or_else(|_| panic!("entry"));
    assert_eq!(page.reacquire(owner), Err(SharedPageLeaseError::NotTop), "never parked");
    let saved = snapshot(owner, 5);
    page.audit_force_restoring(owner, saved);
    assert_eq!(page.audit_holder(), SharedPageAuditHolder::Restoring(91));
    assert_eq!(page.acknowledge_restore(owner, SharedPageRestoreEffect::Applied(saved)), Ok(()));
    assert_eq!(page.audit_holder(), SharedPageAuditHolder::Active(91));
}

// #419 enforcing: an aborted callback's dispatch never reacquires. Retiring its parked page
// keeps the fixed table from filling, and never disturbs the current writer.
#[test]
fn retiring_an_aborted_dispatch_frees_its_parked_slot_only() {
    let aborted = identity(50, 1);
    let live = identity(51, 1);
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(aborted, ()).unwrap_or_else(|_| panic!("entry"));
    assert_eq!(page.settle(aborted, SharedPagePumpSettlement::Yielded(Some(snapshot(aborted, 1)))), Ok(()));
    page.enter(live, ()).unwrap_or_else(|_| panic!("entry"));
    assert_eq!(page.settle(live, SharedPagePumpSettlement::Yielded(Some(snapshot(live, 2)))),
        Err(SharedPageLeaseError::Capacity), "the aborted page fills the one slot");
    assert!(page.retire_parked(50));
    assert_eq!(page.parked_count(), 0);
    assert_eq!(page.audit_holder(), SharedPageAuditHolder::Active(51), "the writer is untouched");
    assert_eq!(page.settle(live, SharedPagePumpSettlement::Yielded(Some(snapshot(live, 2)))), Ok(()));
    assert_eq!(page.reacquire(aborted), Err(SharedPageLeaseError::Empty));
    assert!(!page.retire_parked(50));
}

#[test]
fn a_root_reservation_is_visible_until_promoted_or_cancelled() {
    let owner = identity(60, 1);
    let mut page = SharedPageAuthority::<1>::new();
    let reserved = provisional(owner, 0);
    page.reserve(reserved, ()).unwrap_or_else(|_| panic!("free page"));
    assert_eq!(page.reservation(), Some(reserved));
    assert_eq!(page.promote(reserved, owner), Ok(()));
    assert_eq!(page.reservation(), None);
}

/// #670: an SSDT dispatch the provider refused before its handler leaves nothing on the page.
/// Its exact not-entered receipt frees the page; holding it would stop every later win32k call.
#[test]
fn a_never_entered_service_dispatch_releases_the_shared_page() {
    let owner = identity(0xb0a, 1);
    let stranger = identity(0xb0b, 1);
    let status = 0xC000_000Du32;
    let settlement = completed_pump_page_settlement(
        SharedPageTerminalContract::HandlerReturn,
        Some(DispatchReturnReceipt::not_entered(owner.dispatch.dispatch_id, owner.dispatch.ssn, status)),
        owner.dispatch.dispatch_id, owner.dispatch.ssn, u64::from(status), true,
    );
    assert_eq!(settlement, SharedPagePumpSettlement::Completed);
    let mut page = SharedPageAuthority::<1>::new();
    page.enter(owner, ()).unwrap_or_else(|_| panic!("entry"));
    page.settle(owner, settlement).unwrap();
    page.enter(stranger, ()).unwrap_or_else(|_| panic!("the next dispatch may use the page"));
    // A receipt for another dispatch still proves nothing.
    assert_eq!(
        completed_pump_page_settlement(
            SharedPageTerminalContract::HandlerReturn,
            Some(DispatchReturnReceipt::not_entered(stranger.dispatch.dispatch_id, owner.dispatch.ssn, status)),
            owner.dispatch.dispatch_id, owner.dispatch.ssn, u64::from(status), true,
        ),
        SharedPagePumpSettlement::Retained,
    );
}
