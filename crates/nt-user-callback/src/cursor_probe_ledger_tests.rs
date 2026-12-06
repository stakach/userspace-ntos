use crate::{CursorProbeEvent, CursorProbeKey, CursorProbeLedger, CursorProbeStage, CursorRecord};

#[test]
fn cursor_resource_identity_requires_exact_live_handle_and_numeric_resource() {
    use crate::{classify_cursor_resource, CursorResourceName, CursorResourceSnapshot};

    let valid = CursorResourceSnapshot {
        queue_cursor: 0x1004_a01a_8c0,
        entry_index: 7,
        entry_object: 0x1004_a01a_8c0,
        entry_type: 3,
        entry_flags: 0,
        entry_generation: 5,
        object_handle: 0x0005_002e,
        resource_name: 32514,
        resource_type: 1,
        resource_flags: 1 | 2,
        module_atom: 0xc123,
    };
    let identity = classify_cursor_resource(valid).expect("exact live cursor resource");
    assert_eq!(identity.name, CursorResourceName::Wait);
    assert_eq!(identity.resource_id, 32514);
    assert_eq!(identity.module_atom, 0xc123);

    for invalid in [
        CursorResourceSnapshot {
            entry_object: 0x1004_a01a_9c0,
            ..valid
        },
        CursorResourceSnapshot {
            entry_type: 1,
            ..valid
        },
        CursorResourceSnapshot {
            entry_flags: 2,
            ..valid
        },
        CursorResourceSnapshot {
            entry_generation: 6,
            ..valid
        },
        CursorResourceSnapshot {
            object_handle: 0x0005_0030,
            ..valid
        },
        CursorResourceSnapshot {
            resource_name: 0x10000,
            ..valid
        },
        CursorResourceSnapshot {
            resource_type: 3,
            ..valid
        },
        CursorResourceSnapshot {
            resource_flags: 0,
            ..valid
        },
    ] {
        assert_eq!(classify_cursor_resource(invalid), None);
    }
}

#[test]
fn cursor_resource_identity_keeps_queue_and_physical_shape_separate() {
    use crate::{classify_cursor_resource, CursorResourceName, CursorResourceSnapshot};

    let arrow = CursorResourceSnapshot {
        queue_cursor: 0x1004_a01a_8c0,
        entry_index: 7,
        entry_object: 0x1004_a01a_8c0,
        entry_type: 3,
        entry_flags: 0,
        entry_generation: 5,
        object_handle: 0x0005_002e,
        resource_name: 32512,
        resource_type: 1,
        resource_flags: 1 | 2,
        module_atom: 0xc123,
    };
    assert_eq!(
        classify_cursor_resource(arrow).unwrap().name,
        CursorResourceName::Arrow
    );
    assert_eq!(
        classify_cursor_resource(CursorResourceSnapshot {
            resource_name: 32650,
            ..arrow
        })
        .unwrap()
        .name,
        CursorResourceName::AppStarting
    );
    assert_eq!(
        classify_cursor_resource(CursorResourceSnapshot {
            resource_name: 0x1_0000_7f02,
            ..arrow
        }),
        None,
        "named pointer is not an INTRESOURCE"
    );
}

#[test]
fn pinned_handle_generation_validation_refuses_changed_handle() {
    use crate::cursor_probe_handle_generation_matches as matches;
    let current = 0x0033_0020;
    assert!(matches(current, current));
    assert!(matches(0x0000_0020, current));
    assert!(matches(0xffff_0020, current));
    assert!(!matches(0x0032_0020, current));
    assert!(!matches(0x0033_0022, current));
    assert!(!matches(0x1_0033_0020, current));
}

#[test]
fn exact_queue_snapshot_retains_cursor_object_beyond_raw_print_cap() {
    let ledger = CursorProbeLedger::<1>::new();
    let mut sample = event(exact());
    sample.cursor = 0xdead_beef;
    assert_eq!(ledger.try_record(sample), CursorRecord::Inserted);
    assert_eq!(
        ledger.snapshot().unwrap().rows[0].unwrap().event.cursor,
        0xdead_beef
    );
}

#[test]
fn pump_snapshot_retains_copied_message_and_zero_output_distinctly() {
    let ledger = CursorProbeLedger::<2>::new();
    let mut copied = event(exact());
    copied.stage = CursorProbeStage::PumpDirect;
    copied.pump = Some(crate::PumpMessageReceipt {
        output_len: 48,
        message: Some(0),
        copied: true,
    });
    assert_eq!(ledger.try_record(copied), CursorRecord::Inserted);
    let mut empty = event(exact());
    empty.stage = CursorProbeStage::PumpRetained;
    empty.pump = Some(crate::PumpMessageReceipt {
        output_len: 0,
        message: None,
        copied: false,
    });
    assert_eq!(ledger.try_record(empty), CursorRecord::Inserted);
    let rows = ledger.snapshot().unwrap().rows;
    assert!(rows.iter().flatten().any(|row| row.event.pump == copied.pump));
    assert!(rows.iter().flatten().any(|row| row.event.pump == empty.pump));
}

#[test]
fn same_owner_keeps_last_message_callback_and_set_cursor_separately() {
    let ledger = CursorProbeLedger::<3>::new();
    for stage in [
        CursorProbeStage::HandlerGetMove,
        CursorProbeStage::CallbackReturned,
        CursorProbeStage::SetReturned,
    ] {
        let mut sample = event(exact());
        sample.stage = stage;
        assert_eq!(ledger.try_record(sample), CursorRecord::Inserted);
    }
    let snapshot = ledger.snapshot().unwrap();
    assert_eq!(snapshot.rows.iter().flatten().count(), 3);
    assert_eq!(snapshot.evictions, 0);
}

fn event(key: CursorProbeKey) -> CursorProbeEvent {
    CursorProbeEvent {
        key,
        stage: CursorProbeStage::CallbackReturned,
        dispatch: 7,
        callback: 9,
        cursor: 0,
        value: 1,
        auxiliary: 2,
        pump: None,
    }
}

fn exact() -> CursorProbeKey {
    CursorProbeKey {
        pi: 25,
        pid: 616,
        generation: 21,
        tid: 620,
        hwnd: 0x10002_0033,
        queue: 0x1000_8888,
        exact: true,
    }
}

#[test]
fn changed_generation_thread_queue_or_handle_never_inherits_exact_cursor_owner() {
    let first = exact();
    for changed in [
        CursorProbeKey {
            generation: 22,
            ..first
        },
        CursorProbeKey { tid: 684, ..first },
        CursorProbeKey {
            queue: 0x1000_9999,
            ..first
        },
        CursorProbeKey {
            hwnd: 0x20002_0033,
            ..first
        },
        CursorProbeKey {
            exact: false,
            ..first
        },
    ] {
        assert!(!first.same_exact_owner(changed));
    }
    let ledger = CursorProbeLedger::<8>::new();
    assert_eq!(ledger.try_record(event(first)), CursorRecord::Inserted);
    assert_eq!(
        ledger.try_record(event(CursorProbeKey {
            generation: 22,
            ..first
        })),
        CursorRecord::Inserted
    );
    assert_eq!(
        ledger.try_record(event(CursorProbeKey {
            queue: 0x1000_9999,
            ..first
        })),
        CursorRecord::Inserted
    );
    assert_eq!(
        ledger.try_record(event(CursorProbeKey {
            hwnd: 0x20002_0033,
            ..first
        })),
        CursorRecord::Inserted
    );
    let snapshot = ledger.snapshot().unwrap();
    assert_eq!(snapshot.rows.iter().flatten().count(), 4);
    assert_eq!(snapshot.evictions, 0);
}

#[test]
fn collision_eviction_and_invalid_owner_make_coverage_loss_explicit() {
    let ledger = CursorProbeLedger::<1>::new();
    assert_eq!(ledger.try_record(event(exact())), CursorRecord::Inserted);
    let changed = CursorProbeKey {
        hwnd: 0x20002_0033,
        ..exact()
    };
    assert_eq!(ledger.try_record(event(changed)), CursorRecord::Evicted);
    let invalid = CursorProbeKey {
        generation: 0,
        ..exact()
    };
    assert_eq!(ledger.try_record(event(invalid)), CursorRecord::Invalid);
    ledger.force_busy_for_test();
    assert_eq!(ledger.try_record(event(changed)), CursorRecord::Collision);
    assert!(ledger.snapshot().is_none());
    ledger.clear_busy_for_test();
    let snapshot = ledger.snapshot().unwrap();
    assert_eq!(snapshot.evictions, 1);
    assert_eq!(snapshot.invalid, 1);
    assert_eq!(snapshot.collisions, 1);
    assert_eq!(snapshot.rows[0].unwrap().event.key, changed);
}
