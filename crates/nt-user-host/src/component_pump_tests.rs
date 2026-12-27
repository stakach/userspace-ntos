use super::*;

use nt_component_suspension::{
    ComponentSuspensionLanes, IngressError, IngressExecutionOwner, IngressReceiver,
    LaneBinding, ReservedReceiveError,
};

#[test]
fn resumed_provider_preserves_the_yield_authority_of_its_callback_origin() {
    let nested = resume_yield_caps(true, true);
    assert!(nested.nested_service_wait);
    assert!(!nested.hosted_receive);

    let ordinary = resume_yield_caps(false, true);
    assert!(!ordinary.nested_service_wait);
    assert!(ordinary.hosted_receive);

    for nested_callback in [false, true] {
        let no_caller = resume_yield_caps(nested_callback, false);
        assert!(!no_caller.nested_service_wait);
        assert!(!no_caller.hosted_receive);
    }
}

/// Issue #390: a provider resumed by NtCallbackReturn while the client is still inside an
/// enclosing callback must be able to leave its own inline source work at the root, exactly
/// as a syscall made inside that callback and a wait-resumed nested dispatch already can.
#[test]
fn nested_callback_return_resume_may_yield_its_own_service_wait() {
    let nested = callback_resume_yield_caps(
        CallbackResumeOrigin::Return { enclosing_callback: true }, true,
    );
    assert!(nested.nested_service_wait, "a nested return must not be confined in its pump");
    // Receive ownership belongs only to an outermost hosted dispatch; it stays refused.
    assert!(!nested.hosted_receive);
    assert_eq!(nested, resume_yield_caps(true, true));
}

#[test]
fn outermost_callback_return_resume_keeps_its_receive_and_service_yield() {
    let outermost = callback_resume_yield_caps(
        CallbackResumeOrigin::Return { enclosing_callback: false }, true,
    );
    assert!(outermost.hosted_receive);
    assert!(!outermost.nested_service_wait);
    assert_eq!(outermost, resume_yield_caps(false, true));
}

/// Unsupported origins are refused explicitly: a cancelled callback is unwound for a client
/// that cannot run again, and a resume without a logical caller has no Reply owner to park.
#[test]
fn unwound_or_ownerless_callback_resume_is_refused_every_yield() {
    const NONE: ResumeYieldCaps = ResumeYieldCaps { hosted_receive: false, nested_service_wait: false };
    for has_logical_caller in [false, true] {
        assert_eq!(callback_resume_yield_caps(CallbackResumeOrigin::Unwind, has_logical_caller),
            ResumeYieldCaps { hosted_receive: false, nested_service_wait: has_logical_caller });
        assert_eq!(callback_resume_yield_caps(CallbackResumeOrigin::Cancel, has_logical_caller), NONE);
    }
    for enclosing_callback in [false, true] {
        assert_eq!(
            callback_resume_yield_caps(CallbackResumeOrigin::Return { enclosing_callback }, false),
            NONE,
        );
    }
}

/// What the callback-return consumer may do with the yield its resumed pump came back with.
#[test]
fn callback_return_yield_ownership_is_exact_per_kind_and_depth() {
    use CallbackReturnYield::{Receive, ServiceWait};
    for enclosing_callback in [false, true] {
        assert!(callback_return_yield_is_owned(ServiceWait, enclosing_callback));
    }
    assert!(callback_return_yield_is_owned(Receive, false));
    assert!(!callback_return_yield_is_owned(Receive, true));
}

#[test]
fn busy_idle_receive_after_child_scheduler_yield_keeps_the_running_reply_and_continuation() {
    // The child receive returned a scheduler yield with a new physical Reply. The root loop
    // still owns a running primary dispatch and must give that retained continuation another
    // turn before attempting an Idle receive. This models the Boot 43247312492 lane 17 failure.
    let mut lanes = ComponentSuspensionLanes::<(), (), ()>::new(1, 1);
    let lane = lanes.allocate(LaneBinding {
        executor_id: 210390,
        receive_endpoint: 20,
        reply_object: 73489,
    }).unwrap();
    lanes.begin_dispatch(lane, 73489).unwrap();
    let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();
    let mut root_receive = IngressReceiver::<u64>::new(20, 40000, 1).unwrap();
    let mut continuation = ComponentPumpAccounting::new(true);
    assert_eq!(continuation.after_slice(true, false), PumpDepthDisposition::Retained);

    let preflight = root_receive.begin_receive_for_owner(&lanes, IngressExecutionOwner::Idle);
    assert_eq!(preflight, Err(ReservedReceiveError::Ingress(IngressError::ExecutionBusy)));
    assert_eq!(root_receive.phase(), None); // No native receive was authorized.

    let decision = root_receive_disposition_after_yield(
        &lanes,
        dispatch,
        73489,
        RootReceiveRefusal::IdleExecutionBusyBeforeNativeReceive,
    );
    assert_eq!(decision, RootReceiveDisposition::ResumeRetainedDispatch);
    assert_eq!(lanes.running(), Some(lane));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.binding(lane).unwrap().reply_object, 73489);
    assert!(continuation.owns_depth());
    assert_eq!(root_receive.phase(), None);
}

#[test]
fn uncertain_receive_after_child_scheduler_yield_cannot_be_recast_as_a_busy_preflight() {
    let mut lanes = ComponentSuspensionLanes::<(), (), ()>::new(1, 1);
    let lane = lanes.allocate(LaneBinding {
        executor_id: 210390,
        receive_endpoint: 20,
        reply_object: 73489,
    }).unwrap();
    lanes.begin_dispatch(lane, 73489).unwrap();
    let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();

    assert_eq!(
        root_receive_disposition_after_yield(
            &lanes,
            dispatch,
            73489,
            RootReceiveRefusal::NativeReceiveEffectUncertain,
        ),
        RootReceiveDisposition::RetainFailure,
    );
    assert_eq!(
        root_receive_disposition_after_yield(
            &lanes,
            dispatch,
            73461, // Stale Reply from before the child scheduler yield.
            RootReceiveRefusal::IdleExecutionBusyBeforeNativeReceive,
        ),
        RootReceiveDisposition::RetainFailure,
    );
    assert_eq!(lanes.binding(lane).unwrap().reply_object, 73489);
}

#[test]
fn post_reply_receive_keeps_timer_checkpoint_and_idle_receive_behavior() {
    assert!(PostReplyReceiveDemand {
        timer_checkpoint_ready: true,
        queued_dpc: false,
    }.scheduler_yield());
    assert!(!PostReplyReceiveDemand {
        timer_checkpoint_ready: false,
        queued_dpc: false,
    }.scheduler_yield());
}

#[test]
fn queued_dpc_yields_before_retained_receive_without_bootstrap_timer_owner() {
    // QueueDpc has already acknowledged its exact DPC and the service Reply has been sent.
    // An unowned dispatcher bootstrap cannot supply a timer checkpoint; the queued DPC
    // remains scheduler work before this retained component enters physical receive.
    assert!(PostReplyReceiveDemand {
        timer_checkpoint_ready: false,
        queued_dpc: true,
    }.scheduler_yield());
}

#[test]
fn counters_and_depth_follow_the_active_snapshot_across_yields() {
    let mut active = ComponentPumpAccounting::new(true);
    for slice in 1..=4 {
        active.record_fault();
        active.record_fault();
        active.record_demand();
        active.record_assert_skip();
        assert_eq!(
            active.after_slice(true, false),
            PumpDepthDisposition::Retained
        );
        let carried = active;
        assert_eq!(carried.faults(), slice * 2);
        assert_eq!(carried.demand(), slice);
        assert_eq!(carried.assert_skips(), slice);
        assert!(carried.owns_depth());
        // Budgets observe the whole invocation, not a fresh counter for each receive slice.
        assert_eq!(carried.demand() >= 3, slice >= 3);
        assert_eq!(carried.assert_skips() >= 2, slice >= 2);
        active = carried;
    }
    assert_eq!(
        active.after_slice(false, false),
        PumpDepthDisposition::Released
    );
    assert_eq!(active.faults(), 8);
    assert_eq!(active.demand(), 4);
    assert_eq!(active.assert_skips(), 4);
    assert!(!active.owns_depth());
}

#[test]
fn all_counters_saturate_without_reopening_budget() {
    let mut accounting = ComponentPumpAccounting {
        faults: u64::MAX - 1,
        demand: u64::MAX - 1,
        assert_skips: u64::MAX - 1,
        phase: AccountingPhase::Active { owns_depth: true },
    };
    for _ in 0..3 {
        accounting.record_fault();
        accounting.record_demand();
        accounting.record_assert_skip();
        assert_eq!(accounting.faults(), u64::MAX);
        assert_eq!(accounting.demand(), u64::MAX);
        assert_eq!(accounting.assert_skips(), u64::MAX);
        assert_eq!(
            accounting.after_slice(true, false),
            PumpDepthDisposition::Retained
        );
    }
}

#[test]
fn final_release_or_suspension_consumes_depth_once_per_active_snapshot() {
    for suspended in [false, true] {
        let mut accounting = ComponentPumpAccounting::new(true);
        assert_eq!(
            accounting.after_slice(true, false),
            PumpDepthDisposition::Retained
        );
        assert_eq!(
            accounting.after_slice(false, suspended),
            if suspended {
                PumpDepthDisposition::Suspended
            } else {
                PumpDepthDisposition::Released
            }
        );
        assert!(!accounting.owns_depth());
        for (yielded, suspended) in [(false, false), (false, true), (true, false), (true, true)] {
            assert_eq!(
                accounting.after_slice(yielded, suspended),
                PumpDepthDisposition::None
            );
        }
    }
}

#[test]
fn unowned_bootstrap_depth_stays_unowned_while_counters_accumulate() {
    let mut accounting = ComponentPumpAccounting::new(false);
    for (yielded, suspended) in [(true, false), (false, true), (false, false)] {
        accounting.record_fault();
        accounting.record_demand();
        accounting.record_assert_skip();
        assert_eq!(
            accounting.after_slice(yielded, suspended),
            PumpDepthDisposition::None
        );
        assert!(!accounting.owns_depth());
    }
    assert_eq!(accounting.faults(), 3);
    assert_eq!(accounting.demand(), 3);
    assert_eq!(accounting.assert_skips(), 3);
}

#[test]
fn yield_never_releases_or_transfers_depth() {
    let mut accounting = ComponentPumpAccounting::new(true);
    assert_eq!(
        accounting.after_slice(true, true),
        PumpDepthDisposition::Retained
    );
    assert!(accounting.owns_depth());
    assert_eq!(
        accounting.after_slice(false, true),
        PumpDepthDisposition::Suspended
    );
}

#[test]
fn stopped_wall_keeps_dispatch_depth_for_its_quarantined_owner() {
    let mut accounting = ComponentPumpAccounting::new(true);
    accounting.record_fault();
    // The native wall slice passes the same retained disposition as a scheduler yield.
    // Physical Stop alone cannot release the semantic dispatch's counted depth.
    assert_eq!(accounting.after_slice(true, false), PumpDepthDisposition::Retained);
    assert!(accounting.owns_depth());
    assert_eq!(accounting.faults(), 1);
}

#[test]
fn repeated_counted_waits_carry_depth_and_cumulative_budgets() {
    let mut accounting = ComponentPumpAccounting::new(true);
    for count in 1..=4 {
        accounting.record_fault();
        accounting.record_demand();
        accounting.record_assert_skip();
        assert_eq!(
            accounting.after_slice(false, true),
            PumpDepthDisposition::Suspended
        );
        assert_eq!(accounting.resume_suspended(), Some(true));
        assert_eq!(accounting.resume_suspended(), None);
        assert_eq!(accounting.faults(), count);
        assert_eq!(accounting.demand(), count);
        assert_eq!(accounting.assert_skips(), count);
        assert_eq!(
            accounting.after_slice(true, false),
            PumpDepthDisposition::Retained
        );
    }
    assert_eq!(
        accounting.after_slice(false, false),
        PumpDepthDisposition::Released
    );
    assert_eq!(accounting.resume_suspended(), None);
}

#[test]
fn bootstrap_wait_resume_never_invents_or_consumes_dispatch_depth() {
    let mut accounting = ComponentPumpAccounting::new(false);
    for count in 1..=4 {
        accounting.record_fault();
        accounting.record_demand();
        assert_eq!(
            accounting.after_slice(false, true),
            PumpDepthDisposition::None
        );
        assert_eq!(accounting.resume_suspended(), Some(false));
        assert!(!accounting.owns_depth());
        assert_eq!(
            accounting.after_slice(true, false),
            PumpDepthDisposition::None
        );
        assert_eq!(accounting.faults(), count);
        assert_eq!(accounting.demand(), count);
    }
    assert_eq!(
        accounting.after_slice(false, false),
        PumpDepthDisposition::None
    );
    assert_eq!(accounting.resume_suspended(), None);
}

#[test]
fn only_suspension_can_supply_resume_accounting() {
    for owns_depth in [false, true] {
        let mut accounting = ComponentPumpAccounting::new(owns_depth);
        let initial = accounting;
        assert_eq!(accounting.resume_suspended(), None);
        assert_eq!(accounting, initial);
        accounting.after_slice(true, false);
        let yielded = accounting;
        assert_eq!(accounting.resume_suspended(), None);
        assert_eq!(accounting, yielded);
        accounting.after_slice(false, false);
        let finished = accounting;
        assert_eq!(accounting.resume_suspended(), None);
        assert_eq!(accounting, finished);
        accounting.after_slice(false, true);
        assert_eq!(accounting, finished);
    }
}

/// Issue #398: the callback-return GDI flush belongs to the resumed provider continuation.
#[test]
fn only_a_returned_callback_flushes_the_client_gdi_batch_on_resume() {
    for enclosing_callback in [false, true] {
        assert!(callback_resume_flushes_gdi_batch(
            CallbackResumeOrigin::Return { enclosing_callback },
        ));
    }
    assert!(!callback_resume_flushes_gdi_batch(CallbackResumeOrigin::Unwind));
}

#[test]
fn the_resume_flush_word_names_one_returned_callback() {
    let returned = CallbackResumeOrigin::Return { enclosing_callback: false };
    let word = callback_resume_flush_word(returned, 3171, 2);
    assert_ne!(word, 0);
    assert_ne!(word, callback_resume_flush_word(returned, 3171, 3));
    assert_ne!(word, callback_resume_flush_word(returned, 3172, 2));
    assert_eq!(callback_resume_flush_word(CallbackResumeOrigin::Unwind, 3171, 2), 0);
    // No callback has id zero, so an unpublished word never matches one.
    assert_eq!(callback_resume_flush_word(returned, 3171, 0), 0);
}

/// A resumed lane as the root sees it after some resume path handed control back.
struct ResumedLane {
    running: Option<u64>,
    /// Scheduler yields left before the continuation's receive collects the lane's message.
    yields_left: u32,
    /// Whether any retained owner holds this lane's continuation.
    owned: bool,
    lane_receives: u64,
    idle_receives_while_running: u32,
}

impl ResumedLane {
    fn root_turn(&mut self) -> RunningLaneGate {
        let state = core::cell::RefCell::new(self);
        let gate = drive_running_lane_before_idle_receive(
            || state.borrow().running,
            || state.borrow().lane_receives,
            |_| {
                let mut lane = state.borrow_mut();
                if !lane.owned { return ControlFlow::<()>::Continue(()); }
                // The owner's continuation services the scheduler work and runs the lane's
                // own receive; the last one collects the message that parks the lane.
                lane.lane_receives += 1;
                if lane.yields_left == 0 { lane.running = None } else { lane.yields_left -= 1 }
                ControlFlow::Continue(())
            },
        );
        let ControlFlow::Continue(gate) = gate else { unreachable!("no pass stops") };
        let lane = state.into_inner();
        if gate == RunningLaneGate::Idle && lane.running.is_some() {
            lane.idle_receives_while_running += 1;
        }
        gate
    }
}

/// Boot 44594159275: the AddDevice CONNECT resume gate (stages 40/8, 42/1, 20/259, 41/4)
/// returned RetainedRefusal with primary lane 37 still running behind a scheduler-yielded
/// child receive, and the root's idle receive was refused (ingress-retained site=522). Any
/// resume path may return this way; the root drives the owner and never waits idle.
#[test]
fn a_resume_path_that_leaves_a_lane_running_never_reaches_the_idle_receive() {
    for yields_left in 0..5 {
        let mut lane = ResumedLane {
            running: Some(37), yields_left, owned: true, lane_receives: 0,
            idle_receives_while_running: 0,
        };
        assert_eq!(lane.root_turn(), RunningLaneGate::Idle);
        assert_eq!(lane.running, None);
        assert_eq!(lane.lane_receives, u64::from(yields_left) + 1);
        assert_eq!(lane.idle_receives_while_running, 0);
    }
}

#[test]
fn a_running_lane_without_an_owner_is_reported_not_waited_on() {
    let mut lane = ResumedLane {
        running: Some(37), yields_left: 0, owned: false, lane_receives: 0,
        idle_receives_while_running: 0,
    };
    assert_eq!(lane.root_turn(), RunningLaneGate::Undriven);
    assert_eq!(lane.running, Some(37));
    assert_eq!(lane.idle_receives_while_running, 0);
}

#[test]
fn an_idle_root_receives_without_driving_any_owner() {
    let mut driven = 0;
    let gate = drive_running_lane_before_idle_receive(|| None::<u64>, || 0, |_| {
        driven += 1;
        ControlFlow::<()>::Continue(())
    });
    assert_eq!(gate, ControlFlow::Continue(RunningLaneGate::Idle));
    assert_eq!(driven, 0);
}

/// A pass that proves a stop ends the gate with it, even when that pass retired the lane.
#[test]
fn a_stop_proven_by_a_pass_is_never_discarded() {
    let mut running = Some(37u64);
    let mut receives = 0u64;
    let state = core::cell::RefCell::new((&mut running, &mut receives));
    let gate = drive_running_lane_before_idle_receive(
        || *state.borrow().0,
        || *state.borrow().1,
        |_| {
            let mut lane = state.borrow_mut();
            *lane.0 = None;
            *lane.1 += 1;
            ControlFlow::Break("stop")
        },
    );
    assert_eq!(gate, ControlFlow::Break("stop"));
}

#[test]
fn a_finished_callback_keeps_a_nested_restore_and_a_cancelled_one_does_not() {
    use crate::pump_pause::PumpPause;
    for pause in [PumpPause::NestedRestore, PumpPause::NestedRestoreQuarantined] {
        for enclosing_callback in [false, true] {
            assert!(callback_resume_keeps_pause(
                CallbackResumeOrigin::Return { enclosing_callback }, pause));
        }
        assert!(callback_resume_keeps_pause(CallbackResumeOrigin::Unwind, pause));
        assert!(!callback_resume_keeps_pause(CallbackResumeOrigin::Cancel, pause));
    }
}

#[test]
fn a_callback_resume_keeps_only_pauses_that_have_an_owner() {
    use crate::pump_pause::PumpPause;
    let origin = CallbackResumeOrigin::Return { enclosing_callback: false };
    let owned = [PumpPause::Receive, PumpPause::ServiceWait, PumpPause::NestedRestore,
        PumpPause::NestedRestoreQuarantined, PumpPause::ProviderWait,
        PumpPause::ServiceDeferred, PumpPause::LpcWait];
    for pause in PumpPause::ALL {
        assert_eq!(callback_resume_keeps_pause(origin, pause), owned.contains(&pause), "{pause:?}");
    }
}
