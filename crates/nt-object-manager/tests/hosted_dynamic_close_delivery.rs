//! A type's CloseProcedure runs once for its closed handle, and always before DeleteProcedure.

use nt_object_manager::hosted_dynamic_type::{
    DynamicCallback, DynamicHandleOwner, DynamicObjectLease, DynamicTypeDefinition,
    DynamicTypeOwner, HostedDynamicTypeRegistry,
};

const OWNER: DynamicTypeOwner = DynamicTypeOwner {
    image_base: 0x1000_0000, image_len: 0x10000, image_generation: 7, domain_id: 3, domain_cookie: 11,
};
const PROCESS: DynamicHandleOwner = DynamicHandleOwner { process_id: 9, creation_sequence: 5 };
const DELETE: u64 = 0x1000_1234;
const CLOSE: u64 = 0x1000_5678;

fn definition(close_procedure: u64) -> DynamicTypeDefinition {
    DynamicTypeDefinition {
        name: "FilterConnectionPort".encode_utf16().collect(),
        delete_procedure: DELETE,
        close_procedure,
        invalid_attributes: 0,
        generic_mapping: [0; 4],
        valid_access_mask: u32::MAX,
        pool_type: 0,
        default_nonpaged_pool_charge: 0,
        use_default_object: true,
        security_required: true,
    }
}

fn opened(registry: &mut HostedDynamicTypeRegistry) -> DynamicObjectLease {
    let ty = registry.register(OWNER, definition(CLOSE)).unwrap();
    let object = registry.publish_object(ty, 0x2000_0000).unwrap();
    registry.insert_object(object, PROCESS, 0x40).unwrap();
    assert_eq!(registry.next_ready_callback(), None);
    object
}

#[test]
fn a_closed_handle_is_reported_before_the_object_is_deleted() {
    let mut registry = HostedDynamicTypeRegistry::new();
    let object = opened(&mut registry);
    registry.close_handle(PROCESS, 0x40).unwrap();

    assert_eq!(registry.next_ready_callback(), Some(object));
    let close = registry.take_callback(object).unwrap();
    assert_eq!((close.callback, close.object), (CLOSE, 0x2000_0000));
    assert_eq!(close.kind, DynamicCallback::Close(PROCESS));
    assert_eq!(registry.next_ready_callback(), None, "deletion waits for the close routine");
    assert_eq!(registry.take_callback(object), None);
    assert_eq!(registry.complete_callback(close), Ok(false), "the body stays");

    let delete = registry.take_callback(object).unwrap();
    assert_eq!((delete.callback, delete.kind), (DELETE, DynamicCallback::Delete));
    assert!(registry.complete_callback(close).is_err(), "a used ticket completes nothing");
    assert_eq!(registry.complete_callback(delete), Ok(true));
    assert_eq!(registry.lease_for_live_body(0x2000_0000), None);
}

/// Another thread of the driver may hold the object while its last handle closes.
#[test]
fn a_reference_may_be_dropped_while_the_close_routine_runs() {
    let mut registry = HostedDynamicTypeRegistry::new();
    let object = opened(&mut registry);
    let held = registry.reference_handle(PROCESS, 0x40, object.type_id()).unwrap();
    registry.close_handle(PROCESS, 0x40).unwrap();
    let close = registry.take_callback(object).expect("a reference does not delay the close");
    assert_eq!(registry.object_for_body(object.body(), object.generation()), Some(object));
    assert_eq!(registry.lease_for_live_body(object.body()), Some(object));
    assert_eq!(registry.borrowed_references(held), Some(1));
    registry.dereference_object(held).unwrap();
    assert_eq!(registry.next_ready_callback(), None);
    registry.complete_callback(close).unwrap();
    assert_eq!(registry.take_callback(object).unwrap().kind, DynamicCallback::Delete);
}

#[test]
fn a_process_that_ends_reports_its_handle_like_any_other_close() {
    let mut registry = HostedDynamicTypeRegistry::new();
    let object = opened(&mut registry);
    registry.close_removed_object(object).unwrap();
    assert_eq!(registry.take_callback(object).unwrap().kind, DynamicCallback::Close(PROCESS));
}

#[test]
fn an_object_that_never_had_a_handle_is_only_deleted() {
    let mut registry = HostedDynamicTypeRegistry::new();
    let ty = registry.register(OWNER, definition(CLOSE)).unwrap();
    let object = registry.publish_object(ty, 0x2000_0000).unwrap();
    registry.fail_insert(object).unwrap();
    assert_eq!(registry.take_callback(object).unwrap().kind, DynamicCallback::Delete);
}

#[test]
fn a_close_routine_outside_the_drivers_image_is_refused() {
    let mut registry = HostedDynamicTypeRegistry::new();
    assert!(registry.register(OWNER, definition(0x2000_0000)).is_err());
}
