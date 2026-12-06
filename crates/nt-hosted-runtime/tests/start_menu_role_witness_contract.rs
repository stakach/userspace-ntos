use nt_hosted_runtime::{
    SpanOwner, StartMenuPhase, StartMenuPositionCompletion, StartMenuPositionEvent,
    StartMenuRequest, StartMenuWindowIdentity, StartMenuWindowRoles,
    WindowWitness, WindowWitnessCell, WindowWitnessKey, WindowWitnessKind,
    WitnessPublish, WitnessTakeRefusal, RolePositionRefusal, observe_role_position,
};

fn owner() -> SpanOwner {
    SpanOwner { process_index: 25, process_generation: 21, thread_id: 616,
        thread_generation: 1 }
}

fn witness(dispatch: u64) -> WindowWitness {
    WindowWitness { kind: WindowWitnessKind::Position, dispatch_id: dispatch, pi: 25,
        process_generation: 21, tid: 616, canonical_hwnd: 196860,
        native_window: 0x1234_0000, canonical_tray_hwnd: 0x200fa,
        class_name: [0; 32], class_len: 0, tray_class_name: [0; 32], tray_class_len: 0 }
}

fn roles() -> StartMenuWindowRoles<1> {
    let mut roles = StartMenuWindowRoles::<1>::new();
    let created = StartMenuWindowIdentity::from_settled_creation(
        owner(), 196860, 0x1234_0000, 0x200fa, 4296,
        &"StartMenu2".encode_utf16().collect::<Vec<_>>(),
        &"Shell_TrayWnd".encode_utf16().collect::<Vec<_>>(),
    ).unwrap();
    assert!(roles.observe_creation(created));
    roles
}

fn phase() -> StartMenuPhase<1> {
    let mut phase = StartMenuPhase::<1>::new();
    let request = StartMenuRequest::from_copied_back_message(owner(), 393464, 0x504,
        16086, 100, true).unwrap();
    assert!(phase.arm(request));
    phase
}

fn event(completion: StartMenuPositionCompletion) -> StartMenuPositionEvent {
    StartMenuPositionEvent { owner: owner(), positioned_hwnd: 196860,
        position_dispatch_id: 17370, at_100ns: 200, completion }
}

#[test]
fn retained_role_position_stages_exact_provisional_before_settlement() {
    let mut phase = phase();
    let roles = roles();
    let exact = witness(17370);
    assert_eq!(observe_role_position(&mut phase, &roles, Ok(exact),
        event(StartMenuPositionCompletion::Provisional { value: 1 })), Ok(None));
    let observed = observe_role_position(&mut phase, &roles, Ok(exact),
        event(StartMenuPositionCompletion::SettledRetained { value: 1 }))
        .unwrap().expect("exact retained role position");
    assert_eq!((observed.request_dispatch_id, observed.position_dispatch_id), (16086, 17370));
    assert_eq!(observe_role_position(&mut phase, &roles, Ok(exact),
        event(StartMenuPositionCompletion::SettledRetained { value: 1 })),
        Err(RolePositionRefusal::PhaseRefused));
}

#[test]
fn witness_refusals_preserve_exact_dispatch_and_first_pending_value() {
    let mut cell = WindowWitnessCell::new();
    let first = witness(17370);
    let colliding = witness(17386);
    assert_eq!(cell.publish(first), WitnessPublish::Stored);
    assert_eq!(cell.publish(colliding), WitnessPublish::Occupied { pending_dispatch_id: 17370 });
    assert_eq!(cell.publish(witness(17370)), WitnessPublish::Duplicate);
    assert_eq!(cell.peek(WindowWitnessKey::new(17386, WindowWitnessKind::Position)),
        Err(WitnessTakeRefusal::DifferentDispatch { pending_dispatch_id: 17370 }));
    assert_eq!(cell.take(WindowWitnessKey::new(17370, WindowWitnessKind::Position)), Ok(first));
    assert_eq!(cell.take(WindowWitnessKey::new(17370, WindowWitnessKind::Position)),
        Err(WitnessTakeRefusal::Absent));
    assert_eq!(cell.publish(colliding), WitnessPublish::Stored);
    assert_eq!(cell.take(WindowWitnessKey::new(17386, WindowWitnessKind::Creation)),
        Err(WitnessTakeRefusal::DifferentKind));
    assert_eq!(cell.take(WindowWitnessKey::new(17386, WindowWitnessKind::Position)), Ok(colliding));
}

#[test]
fn role_position_refuses_absent_foreign_or_changed_identity_without_consuming_phase() {
    let roles = roles();
    let mut phase = phase();
    let settled = event(StartMenuPositionCompletion::SettledImmediate { value: 1 });
    assert_eq!(observe_role_position(&mut phase, &roles,
        Err(WitnessTakeRefusal::Absent), settled),
        Err(RolePositionRefusal::WitnessAbsent));
    assert_eq!(observe_role_position(&mut phase, &roles,
        Err(WitnessTakeRefusal::DifferentDispatch { pending_dispatch_id: 17386 }), settled),
        Err(RolePositionRefusal::WitnessDifferentDispatch { pending_dispatch_id: 17386 }));
    let mut changed = witness(17370);
    changed.pi = 24;
    assert_eq!(observe_role_position(&mut phase, &roles, Ok(changed), settled),
        Err(RolePositionRefusal::WitnessIdentityMismatch));
    changed = witness(17370);
    changed.native_window += 8;
    assert_eq!(observe_role_position(&mut phase, &roles, Ok(changed), settled),
        Err(RolePositionRefusal::RoleMismatch));
    assert!(observe_role_position(&mut phase, &roles, Ok(witness(17370)), settled)
        .unwrap().is_some());
}

#[test]
fn authenticated_provisional_without_an_armed_request_reports_phase_refusal() {
    let mut unarmed = StartMenuPhase::<1>::new();
    assert_eq!(observe_role_position(&mut unarmed, &roles(), Ok(witness(17370)),
        event(StartMenuPositionCompletion::Provisional { value: 1 })),
        Err(RolePositionRefusal::PhaseRefused));
}
