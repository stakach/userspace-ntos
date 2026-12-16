use nt_hosted_runtime::{
    SpanOwner, StartMenuGeometry, StartMenuGeometryCall, StartMenuGeometryRefusal,
    StartMenuGeometryResult, StartMenuGeometryTrace, StartMenuPositionCompletion,
    StartMenuRequest, OPEN_START_MENU_MESSAGE,
};

fn owner(process_generation: u64) -> SpanOwner {
    SpanOwner {
        process_index: 24,
        process_generation,
        thread_id: 624,
        thread_generation: 1,
    }
}

fn request(owner: SpanOwner, dispatch_id: u64, at_100ns: u64) -> StartMenuRequest {
    StartMenuRequest::from_copied_back_message(
        owner, 0x600fa, OPEN_START_MENU_MESSAGE, dispatch_id, at_100ns, true,
    )
    .unwrap()
}

fn call(owner: SpanOwner, dispatch_id: u64, at_100ns: u64) -> StartMenuGeometryCall {
    StartMenuGeometryCall {
        owner,
        hwnd: 0x300fe,
        dispatch_id,
        at_100ns,
        geometry: StartMenuGeometry { x: 0, y: 232, cx: 430, cy: 488, flags: 0x40 },
    }
}

fn result(call: StartMenuGeometryCall, at_100ns: u64,
          completion: StartMenuPositionCompletion) -> StartMenuGeometryResult {
    StartMenuGeometryResult {
        owner: call.owner,
        hwnd: call.hwnd,
        dispatch_id: call.dispatch_id,
        at_100ns,
        completion,
    }
}

#[test]
fn exact_settled_position_keeps_captured_geometry_after_first_position() {
    let owner = owner(21);
    let mut trace = StartMenuGeometryTrace::<2, 4>::new();
    assert!(trace.arm(request(owner, 100, 1_000)).is_ok());
    let first = call(owner, 101, 1_100);
    assert!(trace.record_call(first).is_ok());
    assert_eq!(trace.record_result(result(first, 1_150,
        StartMenuPositionCompletion::Provisional { value: 1 })),
        Err(StartMenuGeometryRefusal::Unsettled));
    let receipt = trace.record_result(result(first, 1_200,
        StartMenuPositionCompletion::SettledRetained { value: 1 })).unwrap();
    assert_eq!((receipt.request_dispatch_id, receipt.call.dispatch_id,
        receipt.call.geometry, receipt.settled_at_100ns),
        (100, 101, first.geometry, 1_200));

    // The first-position timing phase has completed, but this bounded geometry
    // observation still accepts another exact call from the same Start request.
    let later = call(owner, 102, 1_250);
    assert!(trace.record_call(later).is_ok());
    assert_eq!(trace.record_result(result(later, 1_300,
        StartMenuPositionCompletion::SettledImmediate { value: 1 })).unwrap()
        .call.geometry, later.geometry);
}

#[test]
fn changed_owner_dispatch_window_or_clock_never_claims_a_position() {
    let exact = owner(21);
    let mut trace = StartMenuGeometryTrace::<2, 4>::new();
    trace.arm(request(exact, 100, 1_000)).unwrap();
    let pending = call(exact, 101, 1_100);
    assert_eq!(trace.record_call(call(owner(22), 102, 1_110)),
        Err(StartMenuGeometryRefusal::WrongOwner));
    assert!(trace.record_call(pending).is_ok());
    assert_eq!(trace.record_call(pending), Err(StartMenuGeometryRefusal::DuplicateDispatch));
    assert_eq!(trace.record_result(result(StartMenuGeometryCall {
        owner: owner(22), ..pending
    }, 1_200, StartMenuPositionCompletion::SettledRetained { value: 1 })),
        Err(StartMenuGeometryRefusal::Unpaired));
    assert_eq!(trace.record_result(result(StartMenuGeometryCall {
        hwnd: pending.hwnd + 2, ..pending
    }, 1_200, StartMenuPositionCompletion::SettledRetained { value: 1 })),
        Err(StartMenuGeometryRefusal::Unpaired));
    assert_eq!(trace.record_result(result(pending, 1_099,
        StartMenuPositionCompletion::SettledRetained { value: 1 })),
        Err(StartMenuGeometryRefusal::ClockRegression));
    assert!(trace.record_result(result(pending, 1_200,
        StartMenuPositionCompletion::SettledRetained { value: 1 })).is_ok());
    assert_eq!(trace.record_result(result(pending, 1_201,
        StartMenuPositionCompletion::SettledRetained { value: 1 })),
        Err(StartMenuGeometryRefusal::Unpaired));
}

#[test]
fn bounded_window_and_capacity_cannot_be_reset_by_reused_owner() {
    let exact = owner(21);
    let mut trace = StartMenuGeometryTrace::<2, 1>::new();
    trace.arm(request(exact, 100, 1_000)).unwrap();
    assert_eq!(trace.record_call(call(exact, 101, 999)),
        Err(StartMenuGeometryRefusal::ClockRegression));
    assert_eq!(trace.record_call(call(exact, 101, 1_000 + 1_800_000_001)),
        Err(StartMenuGeometryRefusal::Expired));
    let first = call(exact, 101, 1_100);
    trace.record_call(first).unwrap();
    assert!(trace.record_result(result(first, 1_120,
        StartMenuPositionCompletion::SettledImmediate { value: 1 })).is_ok());
    assert_eq!(trace.record_call(call(exact, 102, 1_200)),
        Err(StartMenuGeometryRefusal::Capacity));
    assert_eq!(trace.arm(request(exact, 100, 1_300)),
        Err(StartMenuGeometryRefusal::StaleRequest));
    trace.arm(request(exact, 200, 1_400)).unwrap();
    assert!(trace.record_call(call(exact, 201, 1_500)).is_ok());
    assert_eq!(trace.arm(request(exact, 300, 1_600)),
        Err(StartMenuGeometryRefusal::Capacity));
}
