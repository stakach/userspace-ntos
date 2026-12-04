use nt_hosted_runtime::{
    classify_runtime_delta, RootRuntimeDelta, RuntimeSample, SpanOwner, StartMenuPhase,
    StartMenuRequest,
};

const OPEN_START_MENU: u32 = 0x504;

fn owner(process_generation: u64, thread_generation: u64) -> SpanOwner {
    SpanOwner {
        process_index: 25,
        process_generation,
        thread_id: 660,
        thread_generation,
    }
}

fn request(owner: SpanOwner, at_100ns: u64) -> StartMenuRequest {
    StartMenuRequest::from_copied_back_message(
        owner,
        0x600fe,
        OPEN_START_MENU,
        16869,
        at_100ns,
        true,
    )
    .expect("exact copied-back Start request")
}

#[test]
fn only_a_copied_back_start_request_with_exact_owner_can_arm() {
    let exact = owner(21, 1);
    assert!(StartMenuRequest::from_copied_back_message(
        exact,
        0x600fe,
        OPEN_START_MENU,
        16869,
        100,
        false,
    )
    .is_none());
    assert!(
        StartMenuRequest::from_copied_back_message(exact, 0x600fe, 0x201, 16869, 100, true,)
            .is_none()
    );
    assert!(StartMenuRequest::from_copied_back_message(
        owner(0, 1),
        0x600fe,
        OPEN_START_MENU,
        16869,
        100,
        true,
    )
    .is_none());
    assert!(StartMenuRequest::from_copied_back_message(
        owner(21, 0),
        0x600fe,
        OPEN_START_MENU,
        16869,
        100,
        true,
    )
    .is_none());
    assert!(StartMenuRequest::from_copied_back_message(
        exact,
        0,
        OPEN_START_MENU,
        16869,
        100,
        true,
    )
    .is_none());
    assert!(StartMenuRequest::from_copied_back_message(
        exact,
        0x600fe,
        OPEN_START_MENU,
        0,
        100,
        true,
    )
    .is_none());
}

#[test]
fn first_exact_owner_position_reports_original_elapsed_once() {
    let exact = owner(21, 1);
    let mut phases = StartMenuPhase::<2>::new();
    assert!(phases.arm(request(exact, 100)));
    assert!(!phases.arm(request(exact, 120)));
    assert!(phases.first_position(owner(22, 1), 0x30102, 140).is_none());
    assert!(phases.first_position(owner(21, 2), 0x30102, 140).is_none());
    assert!(phases.first_position(exact, 0x30102, 99).is_none());
    assert!(phases.first_position(exact, 0, 140).is_none());

    let observed = phases.first_position(exact, 0x30102, 140).unwrap();
    assert_eq!(observed.owner, exact);
    assert_eq!(observed.source_hwnd, 0x600fe);
    assert_eq!(observed.positioned_hwnd, 0x30102);
    assert_eq!(observed.request_dispatch_id, 16869);
    assert_eq!(observed.request_at_100ns, 100);
    assert_eq!(observed.position_at_100ns, 140);
    assert_eq!(observed.elapsed_100ns, 40);
    assert!(phases.first_position(exact, 0x30102, 145).is_none());
}

#[test]
fn request_budget_is_lifetime_bounded_even_after_completion_or_retirement() {
    let first = owner(21, 1);
    let second = owner(22, 1);
    let third = owner(23, 1);
    let mut phases = StartMenuPhase::<2>::new();
    assert!(phases.arm(request(first, 10)));
    assert!(phases.arm(request(second, 20)));
    assert!(!phases.arm(request(third, 30)));
    assert!(!phases.retire(third));
    assert!(phases.retire(first));
    assert!(!phases.arm(request(third, 30)));
    assert_eq!(
        phases
            .first_position(second, 0x30102, 40)
            .unwrap()
            .elapsed_100ns,
        20
    );
    assert!(!phases.arm(request(third, 50)));
}

#[test]
fn cumulative_runtime_requires_both_samples_on_the_same_context() {
    let baseline = RuntimeSample {
        sched_context: 14,
        bound_us: 100,
        donated_us: 20,
    };
    let later = RuntimeSample {
        sched_context: 14,
        bound_us: 149,
        donated_us: 23,
    };
    assert_eq!(
        classify_runtime_delta(None, Some(later)),
        RootRuntimeDelta::Unavailable
    );
    assert_eq!(
        classify_runtime_delta(Some(baseline), None),
        RootRuntimeDelta::Unavailable
    );
    assert_eq!(
        classify_runtime_delta(Some(baseline), Some(later)),
        RootRuntimeDelta::Classified {
            bound_us: 49,
            donated_us: 3
        }
    );
    assert_eq!(
        classify_runtime_delta(
            Some(baseline),
            Some(RuntimeSample {
                sched_context: 15,
                ..later
            })
        ),
        RootRuntimeDelta::ChangedContext
    );
    assert_eq!(
        classify_runtime_delta(
            Some(baseline),
            Some(RuntimeSample {
                bound_us: 99,
                ..later
            })
        ),
        RootRuntimeDelta::CounterRegression
    );
    assert_eq!(
        classify_runtime_delta(
            Some(RuntimeSample {
                sched_context: 0,
                ..baseline
            }),
            Some(RuntimeSample {
                sched_context: 0,
                ..later
            })
        ),
        RootRuntimeDelta::Unavailable
    );
}
