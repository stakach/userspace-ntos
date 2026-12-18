use nt_process::{HandleFlags, HandleObject, ProcessManager};

#[test]
fn keyed_event_handles_keep_exact_object_identity_and_last_close_is_counted() {
    let mut pm = ProcessManager::new();
    let first = pm.create_process("first.exe", None, None);
    let second = pm.create_process("second.exe", None, None);
    let old = HandleObject::KeyedEvent(41);
    let replacement = HandleObject::KeyedEvent(42);
    let reservation = pm.try_reserve_handle_slot_for_attributes(first, 0x2).unwrap();
    pm.bind_reserved_handle(reservation, old, 0x1).unwrap();
    let a = pm.publish_reserved_handle(reservation).unwrap();
    let b = pm.insert_handle(second, old, 0x2).unwrap();
    let c = pm.insert_handle(first, replacement, 0x3).unwrap();
    assert_eq!(pm.lookup_handle(first, a), Some(old));
    assert_eq!(pm.handle_access(first, a), Some(0x1));
    assert_eq!(pm.handle_flags(first, a), Some(HandleFlags {
        inherit: true, protect_from_close: false,
    }));
    assert_eq!(pm.lookup_handle(second, b), Some(old));
    assert_eq!(pm.handle_access(second, b), Some(0x2));
    assert_eq!(pm.handle_object_count(old), 2);
    assert_eq!(pm.handle_object_count(replacement), 1);
    assert_eq!(pm.take_handle_for_close(first, a), Ok(old));
    assert_eq!(pm.handle_object_count(old), 1);
    assert_eq!(pm.take_handle_for_close(second, b), Ok(old));
    assert_eq!(pm.handle_object_count(old), 0);
    assert_eq!(pm.lookup_handle(first, c), Some(replacement));
}
