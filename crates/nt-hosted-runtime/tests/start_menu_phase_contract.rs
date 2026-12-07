use nt_hosted_runtime::{
    classify_runtime_delta, RootRuntimeDelta, RuntimeSample, SpanOwner, StartMenuPhase,
    StartMenuPositionCompletion, StartMenuPositionEvent, StartMenuRequest,
    StartMenuWindowIdentity, StartMenuWindowRoles, StartMenuPositionWindow,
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

fn position(
    owner: SpanOwner,
    dispatch_id: u64,
    at_100ns: u64,
    completion: StartMenuPositionCompletion,
) -> StartMenuPositionEvent {
    StartMenuPositionEvent {
        owner,
        positioned_hwnd: 0x30100,
        position_dispatch_id: dispatch_id,
        at_100ns,
        completion,
    }
}

fn created_menu(owner: SpanOwner, hwnd: u64, object: u64, dispatch: u64)
    -> StartMenuWindowIdentity
{
    StartMenuWindowIdentity::from_settled_creation(
        owner, hwnd, object, 0x200fa, dispatch,
        &"StartMenu2".encode_utf16().collect::<Vec<_>>(),
        &"Shell_TrayWnd".encode_utf16().collect::<Vec<_>>(),
    ).expect("exact settled pinned main menu creation")
}

fn live_menu(owner: SpanOwner, hwnd: u64, object: u64) -> StartMenuPositionWindow {
    StartMenuPositionWindow { owner, canonical_hwnd: hwnd, native_window: object,
        canonical_tray_hwnd: 0x200fa }
}

#[test]
fn unique_created_main_menu_only_claims_its_exact_settled_position() {
    let exact = owner(21, 1);
    let created = created_menu(exact, 0x30100, 0x1000_0100, 401);
    let mut roles = StartMenuWindowRoles::<2>::new();
    assert!(roles.observe_creation(created));
    assert!(roles.observe_creation(created), "same receipt is idempotent");
    let mut raw = StartMenuPhase::<1>::new();
    let mut menu = StartMenuPhase::<1>::new();
    assert!(raw.arm(request(exact, 100)));
    assert!(menu.arm(request(exact, 100)));
    let settled = StartMenuPositionCompletion::SettledImmediate { value: 1 };
    let unrelated = StartMenuPositionEvent {
        positioned_hwnd: 0x30102,
        ..position(exact, 402, 130, settled)
    };
    assert_eq!(raw.observe_position(unrelated).unwrap().elapsed_100ns, 30);
    assert!(!roles.matches_position(live_menu(exact, 0x30102, 0x1000_0200)));
    let actual = position(exact, 403, 150, settled);
    assert!(roles.matches_position(live_menu(exact, actual.positioned_hwnd, 0x1000_0100)));
    let role = menu.observe_position(actual).expect("later exact menu role remains armed");
    assert_eq!((role.positioned_hwnd, role.elapsed_100ns), (0x30100, 50));
    assert!(menu.observe_position(actual).is_none());
}

#[test]
fn duplicate_or_reused_main_menu_identity_cannot_claim_a_position() {
    let exact = owner(21, 1);
    let first = created_menu(exact, 0x30100, 0x1000_0100, 401);
    let second = created_menu(SpanOwner { thread_id: 662, ..exact },
        0x30102, 0x1000_0200, 402);
    let mut roles = StartMenuWindowRoles::<2>::new();
    assert!(roles.observe_creation(first));
    assert!(!roles.matches_position(live_menu(exact, 0x40100, first.native_window)),
        "reused low HWND with changed generation must fail");
    assert!(!roles.matches_position(live_menu(exact, first.canonical_hwnd, 0x1000_0200)),
        "same numeric HWND with changed physical WND must fail");
    assert!(!roles.matches_position(live_menu(owner(22, 1), first.canonical_hwnd,
        first.native_window)), "changed process generation must fail");
    assert!(!roles.matches_position(live_menu(owner(21, 2), first.canonical_hwnd,
        first.native_window)), "changed thread generation must fail");
    assert!(!roles.observe_creation(second), "distinct main menu in same process is ambiguous");
    assert!(!roles.matches_position(live_menu(exact, first.canonical_hwnd, first.native_window)));
    assert!(!roles.matches_position(live_menu(second.owner, second.canonical_hwnd,
        second.native_window)));
}

#[test]
fn class_and_tray_owner_are_proven_before_creation_is_admitted() {
    let exact = owner(21, 1);
    let valid = created_menu(exact, 0x30100, 0x1000_0100, 401);
    assert!(StartMenuWindowIdentity::from_settled_creation(exact, 0x30100,
        0x1000_0100, 0x200fa, 401,
        &"StartMenu2Flyout".encode_utf16().collect::<Vec<_>>(),
        &"Shell_TrayWnd".encode_utf16().collect::<Vec<_>>()).is_none());
    assert!(StartMenuWindowIdentity::from_settled_creation(exact, 0x30100,
        0x1000_0100, 0x200fa, 401,
        &"StartMenu2".encode_utf16().collect::<Vec<_>>(),
        &"OtherWnd".encode_utf16().collect::<Vec<_>>()).is_none());
    assert!(StartMenuWindowIdentity::from_settled_creation(exact, 0x30100,
        0x1000_0100, 0x200fa, 0,
        &"StartMenu2".encode_utf16().collect::<Vec<_>>(),
        &"Shell_TrayWnd".encode_utf16().collect::<Vec<_>>()).is_none());
    let mut roles = StartMenuWindowRoles::<1>::new();
    assert!(roles.observe_creation(valid));
    assert_eq!(roles.candidate_hwnd_for(exact), Some(valid.canonical_hwnd));
    assert!(!roles.matches_position(StartMenuPositionWindow {
        canonical_tray_hwnd: 0x300fa,
        ..live_menu(exact, valid.canonical_hwnd, valid.native_window)
    }));
    roles.lose_coverage(exact);
    assert_eq!(roles.candidate_hwnd_for(exact), None);
    assert!(!roles.matches_position(live_menu(exact, valid.canonical_hwnd,
        valid.native_window)));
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
    let settled = StartMenuPositionCompletion::SettledImmediate { value: 1 };
    assert!(phases
        .observe_position(position(owner(22, 1), 21871, 140, settled))
        .is_none());
    assert!(phases
        .observe_position(position(owner(21, 2), 21871, 140, settled))
        .is_none());
    assert!(phases
        .observe_position(position(exact, 21871, 99, settled))
        .is_none());
    assert!(phases
        .observe_position(StartMenuPositionEvent {
            positioned_hwnd: 0,
            ..position(exact, 21871, 140, settled)
        })
        .is_none());

    let observed = phases
        .observe_position(StartMenuPositionEvent {
            positioned_hwnd: 0x30102,
            ..position(exact, 21871, 140, settled)
        })
        .unwrap();
    assert_eq!(observed.owner, exact);
    assert_eq!(observed.source_hwnd, 0x600fe);
    assert_eq!(observed.positioned_hwnd, 0x30102);
    assert_eq!(observed.request_dispatch_id, 16869);
    assert_eq!(observed.request_at_100ns, 100);
    assert_eq!(observed.position_at_100ns, 140);
    assert_eq!(observed.elapsed_100ns, 40);
    assert!(phases
        .observe_position(position(exact, 21871, 145, settled))
        .is_none());
}

#[test]
fn explicit_immediate_settlement_keeps_the_existing_first_position_result() {
    let exact = owner(21, 1);
    let mut phases = StartMenuPhase::<1>::new();
    assert!(phases.arm(request(exact, 100)));
    let observed = phases
        .observe_position(position(
            exact,
            21871,
            380,
            StartMenuPositionCompletion::SettledImmediate { value: 1 },
        ))
        .expect("settled immediate SetWindowPos");
    assert_eq!(observed.owner, exact);
    assert_eq!(observed.positioned_hwnd, 0x30100);
    assert_eq!(observed.position_dispatch_id, 21871);
    assert_eq!(observed.request_dispatch_id, 16869);
    assert_eq!(observed.elapsed_100ns, 280);
    assert!(phases
        .observe_position(position(
            exact,
            21871,
            390,
            StartMenuPositionCompletion::SettledImmediate { value: 1 },
        ))
        .is_none());
}

#[test]
fn retained_position_finishes_only_from_the_original_exact_dispatch() {
    let exact = owner(21, 1);
    let mut phases = StartMenuPhase::<1>::new();
    assert!(phases.arm(request(exact, 100)));
    assert!(phases
        .observe_position(position(
            exact,
            21871,
            380,
            StartMenuPositionCompletion::Provisional { value: 1 },
        ))
        .is_none());
    assert!(phases
        .observe_position(position(
            owner(22, 1),
            21871,
            390,
            StartMenuPositionCompletion::SettledRetained { value: 1 },
        ))
        .is_none());
    assert!(phases
        .observe_position(position(
            owner(21, 2),
            21871,
            390,
            StartMenuPositionCompletion::SettledRetained { value: 1 },
        ))
        .is_none());
    assert!(
        phases
            .observe_position(position(
                exact,
                21872,
                390,
                StartMenuPositionCompletion::SettledRetained { value: 1 },
            ))
            .is_none(),
        "another dispatch cannot finish a provisional position"
    );
    assert!(phases
        .observe_position(position(
            exact,
            21871,
            390,
            StartMenuPositionCompletion::Uncertain,
        ))
        .is_none());
    assert!(phases
        .observe_position(position(
            exact,
            0,
            390,
            StartMenuPositionCompletion::SettledRetained { value: 1 },
        ))
        .is_none());
    assert!(phases
        .observe_position(position(
            exact,
            21871,
            390,
            StartMenuPositionCompletion::SettledRetained { value: 0 },
        ))
        .is_none());
    assert!(phases
        .observe_position(StartMenuPositionEvent {
            positioned_hwnd: 0x30102,
            ..position(
                exact,
                21871,
                390,
                StartMenuPositionCompletion::SettledRetained { value: 1 },
            )
        })
        .is_none());
    let observed = phases
        .observe_position(position(
            exact,
            21871,
            400,
            StartMenuPositionCompletion::SettledRetained { value: 1 },
        ))
        .expect("same exact dispatch settled once");
    assert_eq!(observed.position_dispatch_id, 21871);
    assert_eq!(observed.position_at_100ns, 380);
    assert_eq!(observed.elapsed_100ns, 280);
    assert!(phases
        .observe_position(position(
            exact,
            21871,
            410,
            StartMenuPositionCompletion::SettledRetained { value: 1 },
        ))
        .is_none());
}

#[test]
fn retained_settlement_without_a_provisional_candidate_cannot_finish() {
    let exact = owner(21, 1);
    let mut phases = StartMenuPhase::<1>::new();
    assert!(phases.arm(request(exact, 100)));
    assert!(phases
        .observe_position(position(
            exact,
            21871,
            400,
            StartMenuPositionCompletion::SettledRetained { value: 1 },
        ))
        .is_none());
    assert!(phases
        .observe_position(position(
            exact,
            21871,
            410,
            StartMenuPositionCompletion::SettledImmediate { value: 1 },
        ))
        .is_some());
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
            .observe_position(position(
                second,
                21871,
                40,
                StartMenuPositionCompletion::SettledImmediate { value: 1 }
            ))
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
