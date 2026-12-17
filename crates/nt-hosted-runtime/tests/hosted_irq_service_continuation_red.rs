//! #827: a no-effect class-pool refusal occurs after the i8042 DPC has entered.
//! The exact running service, physical Reply and DPC activation must remain owned until retry.

use nt_hosted_runtime::{
    HostedIrqArenaToken, HostedIrqGrantIdentity, HostedIrqLaneDirection,
    HostedIrqLaneIdentity, HostedIrqServiceCommand, HostedIrqServiceContinuation,
    HostedIrqServiceCursor, HostedIrqServiceKind, HostedIrqTransaction,
    HostedIrqTransactionClass,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalOwner {
    route: u64,
    reply: u64,
    dpc_activation: u64,
    class_generation: u64,
}

fn running_class_service() -> (HostedIrqServiceCursor, HostedIrqServiceCommand, PhysicalOwner) {
    let lane = HostedIrqLaneIdentity::new(1099511627793, 24, 7).unwrap();
    let transaction = HostedIrqTransaction {
        lane_generation: 7,
        transaction: 811,
        class: HostedIrqTransactionClass::Dpc,
    };
    let parent = HostedIrqArenaToken {
        lane_generation: 7,
        transaction: 811,
        sequence: 19,
        depth: 0,
        direction: HostedIrqLaneDirection::Dispatch,
    };
    let service = HostedIrqArenaToken {
        sequence: 20,
        direction: HostedIrqLaneDirection::Service,
        ..parent
    };
    let cursor = HostedIrqServiceCursor::new(lane, transaction, parent, service).unwrap();
    let grant = HostedIrqGrantIdentity::for_lane(lane, 3).unwrap();
    let command = HostedIrqServiceCommand {
        kind: HostedIrqServiceKind::ClassServiceRequest,
        service_id: 2,
        target_domain_id: 1099511627801,
        target_domain_cookie: 37,
        authority_cookie: 37,
        grant,
        argument_count: 4,
        arguments: [0x1000, 0x2000, 0x2018, 0x3000, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    let physical = PhysicalOwner {
        route: 0x1234,
        reply: 0x5678,
        dpc_activation: 21115,
        class_generation: 37,
    };
    (cursor, command, physical)
}

#[test]
fn busy_after_dpc_entry_retains_one_exact_class_service() {
    let (cursor, command, physical) = running_class_service();
    assert!(HostedIrqServiceContinuation::retain_no_effect(cursor,
        HostedIrqServiceCommand { kind: HostedIrqServiceKind::ProviderImport, ..command },
        physical).is_none(), "only the class pre-entry no-effect refusal may be retried");
    // `retain_no_effect` is used only after class/port allocation admission refused before
    // class callback entry. The source DPC has already entered; it must never be requeued.
    let pending = HostedIrqServiceContinuation::retain_no_effect(cursor, command, physical)
        .expect("validated class service and physical owner");
    let stale = HostedIrqServiceCursor::new(
        HostedIrqLaneIdentity::new(1099511627793, 24, 8).unwrap(),
        HostedIrqTransaction { lane_generation: 8, ..cursor.transaction() },
        HostedIrqArenaToken { lane_generation: 8, ..cursor.parent() },
        HostedIrqArenaToken { lane_generation: 8, ..cursor.service() },
    ).unwrap();
    let pending = pending.try_resume(stale, command, physical)
        .err().expect("stale lane generation leaves the continuation owned");
    let pending = pending.try_resume(cursor, command, PhysicalOwner { reply: 0x5679, ..physical })
        .err().expect("foreign physical Reply leaves the continuation owned");
    let pending = pending.try_resume(cursor, command, PhysicalOwner { route: 0x1235, ..physical })
        .err().expect("foreign physical route leaves the continuation owned");
    let pending = pending.try_resume(cursor, command,
        PhysicalOwner { dpc_activation: 21116, ..physical })
        .err().expect("different DPC activation leaves the continuation owned");
    let pending = pending.try_resume(cursor, command,
        PhysicalOwner { class_generation: 38, ..physical })
        .err().expect("reused class generation leaves the continuation owned");
    let pending = pending.try_resume(cursor, HostedIrqServiceCommand {
        service_id: 3, ..command
    }, physical).err().expect("different callback command leaves the continuation owned");
    let ready = pending.try_resume(cursor, command, physical)
        .ok().expect("the exact owner may retry the unentered service");
    let (resumed_cursor, resumed_command, resumed_physical) = ready.into_parts();
    assert_eq!((resumed_cursor, resumed_command, resumed_physical),
        (cursor, command, physical));
}
