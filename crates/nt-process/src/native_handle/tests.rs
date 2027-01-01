use super::*;

#[test]
fn system_thread_client_id_result_is_disjoint_from_status_and_preserves_both_ids() {
    for (pid, tid) in [(0, 4), (4, 0), (4, 4), (5, 8), (4, 10), (u32::MAX, 4)] {
        assert_eq!(system_thread_client_id_word(pid, tid), None);
    }
    for (pid, tid) in [(4, 8), (0x8000_0004, 0xc000_0008), (0xffff_fff8, 0xffff_fffc)] {
        let word = system_thread_client_id_word(pid, tid).unwrap();
        assert!(word > u64::from(u32::MAX));
        assert_eq!(((word >> 32) as u32, word as u32), (pid, tid));
    }
}

fn fixture() -> (
    ProcessManager,
    NativeHandleCaller,
    NativeHandleCaller,
    ProcessId,
    crate::ThreadId,
) {
    let mut pm = ProcessManager::new();
    let system_pid = pm.create_process("kernel", None, None);
    let system_tid = pm.create_thread(system_pid, 0, 0, true).unwrap();
    pm.designate_initial_system(system_pid, system_tid).unwrap();
    assert!(pm.publish_process_kernel_object(system_pid, 0x1000));
    assert!(pm.publish_thread_kernel_object(system_tid, 0x2000));
    let pid = pm.create_process("client", None, None);
    let tid = pm.create_thread(pid, 0, 0, false).unwrap();
    assert!(pm.publish_process_kernel_object(pid, 0x3000));
    assert!(pm.publish_thread_kernel_object(tid, 0x4000));
    let lifetime = pm.thread_lifetime(tid).unwrap();
    let user = pm
        .capture_native_handle_caller(lifetime, AccessMode::UserMode)
        .unwrap();
    let kernel = pm
        .capture_native_handle_caller(lifetime, AccessMode::KernelMode)
        .unwrap();
    (pm, user, kernel, pid, tid)
}

#[test]
fn retained_directory_close_rejects_reused_slot_even_for_same_object_identity() {
    let (mut pm, user, _, pid, _) = fixture();
    let handle = pm.insert_handle(pid, HandleObject::ObjectDirectory(0x55), 0x10000).unwrap();
    let reservation = pm.reserve_native_directory_close(user, u64::from(handle)).unwrap();
    assert_eq!(pm.take_handle(pid, handle), Ok(HandleObject::ObjectDirectory(0x55)));
    let reused = pm.insert_handle(pid, HandleObject::ObjectDirectory(0x55), 0x10000).unwrap();
    assert_eq!(reused, handle);
    assert!(matches!(pm.close_reserved_native_directory(reservation),
        Err(NativeCloseError::Status(STATUS_INVALID_HANDLE))));
    assert_eq!(pm.lookup_handle(pid, reused), Some(HandleObject::ObjectDirectory(0x55)));
}

#[test]
fn retained_directory_close_keeps_protect_close_contract() {
    let (mut pm, user, kernel, pid, _) = fixture();
    let handle = pm.insert_handle(pid, HandleObject::ObjectDirectory(0x56), 0x10000).unwrap();
    pm.set_handle_flags(pid, handle, HandleFlags {
        inherit: false, protect_from_close: true,
    }).unwrap();
    let user_close = pm.reserve_native_directory_close(user, u64::from(handle)).unwrap();
    assert!(matches!(pm.close_reserved_native_directory(user_close),
        Err(NativeCloseError::Status(crate::STATUS_HANDLE_NOT_CLOSABLE))));
    let kernel_close = pm.reserve_native_directory_close(kernel, u64::from(handle)).unwrap();
    assert!(matches!(pm.close_reserved_native_directory(kernel_close),
        Err(NativeCloseError::BugCheck { code: INVALID_KERNEL_HANDLE_BUGCHECK, .. })));
    assert_eq!(pm.lookup_handle(pid, handle), Some(HandleObject::ObjectDirectory(0x56)));
}

#[test]
fn retained_directory_effect_rejects_reused_slot_before_nonconsuming_submit() {
    let (mut pm, user, _, pid, _) = fixture();
    let handle = pm.insert_handle(pid, HandleObject::ObjectDirectory(0x57), 0x10000).unwrap();
    let reservation = pm.reserve_native_directory_close(user, u64::from(handle)).unwrap();
    assert_eq!(pm.take_handle(pid, handle), Ok(HandleObject::ObjectDirectory(0x57)));
    assert_eq!(pm.insert_handle(pid, HandleObject::ObjectDirectory(0x57), 0x10000), Ok(handle));
    assert_eq!(pm.validate_reserved_native_directory(&reservation, 0x10000),
        Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.lookup_handle(pid, handle), Some(HandleObject::ObjectDirectory(0x57)));
}

#[test]
fn driver_created_event_and_directory_handles_close_only_in_their_exact_owner() {
    let (mut pm, _user, kernel, owner, _) = fixture();
    let foreign = pm.create_process("foreign", None, None);
    let foreign_thread = pm.create_thread(foreign, 0, 0, false).unwrap();
    let foreign_caller = pm
        .capture_native_handle_caller(
            pm.thread_lifetime(foreign_thread).unwrap(),
            AccessMode::KernelMode,
        )
        .unwrap();

    let event = HandleObject::Event(nt_types::ObjectId(0xE1));
    let event_handle = u64::from(pm.insert_handle(owner, event, 0).unwrap());
    let mut directory = pm.reserve_native_object_directory_handle(kernel, 0).unwrap();
    directory.bind(&mut pm, 0xD1, 1).unwrap();
    let directory_handle = directory.publish(&mut pm).unwrap();
    let directory_object = HandleObject::ObjectDirectory(0xD1);

    for handle in [event_handle, directory_handle] {
        assert_eq!(
            pm.close_native_registry_key_handle(kernel, handle),
            Err(NativeCloseError::Status(STATUS_OBJECT_TYPE_MISMATCH)),
        );
        assert_eq!(
            pm.close_native_handle(foreign_caller, handle).unwrap_err(),
            NativeCloseError::Status(STATUS_INVALID_HANDLE),
        );
    }
    assert_eq!(pm.handle_object_count(event), 1);
    assert_eq!(pm.handle_object_count(directory_object), 1);

    assert_eq!(
        pm.close_native_handle(kernel, event_handle).unwrap().into_object(),
        event,
    );
    assert_eq!(
        pm.close_native_handle(kernel, directory_handle).unwrap().into_object(),
        directory_object,
    );
    assert_eq!(pm.handle_object_count(event), 0);
    assert_eq!(pm.handle_object_count(directory_object), 0);
    assert_eq!(
        pm.close_native_handle(kernel, event_handle).unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE),
    );
    assert_eq!(
        pm.close_native_handle(kernel, directory_handle).unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE),
    );
}

#[test]
fn kernel_event_reference_resolves_system_table_under_exact_native_caller() {
    let (mut pm, user, kernel, local_pid, _) = fixture();
    let system = pm.initial_system_identity().unwrap().process_id();
    let event = HandleObject::Event(nt_types::ObjectId(0xE2));
    let system_handle = pm.insert_handle(system, event, 0x0010_0002).unwrap();
    let local_handle = pm.insert_handle(local_pid,
        HandleObject::Event(nt_types::ObjectId(0xE3)), 0x0010_0002).unwrap();
    assert_eq!(system_handle, local_handle);
    let tagged = KERNEL_HANDLE_TAG | u64::from(system_handle);
    let target = pm.inspect_native_event_handle(kernel, tagged, 0x0010_0002).unwrap();
    assert_eq!(target.table_owner(), system);
    assert_eq!(target.object(), event);
    assert_eq!(target.information().granted_access, Some(0x0010_0002));
    assert_eq!(pm.inspect_native_event_handle(user, tagged, 0), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.inspect_native_event_handle(kernel, tagged, 0x0010_0004),
        Err(STATUS_ACCESS_DENIED));
    assert_eq!(pm.inspect_native_event_handle(kernel,
        u64::from(local_handle), 0).unwrap().table_owner(), local_pid);
    let wrong = pm.insert_handle(system, HandleObject::File(0xF1), 0x0010_0002).unwrap();
    assert_eq!(pm.inspect_native_event_handle(kernel,
        KERNEL_HANDLE_TAG | u64::from(wrong), 0), Err(STATUS_OBJECT_TYPE_MISMATCH));
}

#[test]
fn a_kernel_handle_of_an_attached_process_names_an_entry_of_systems_table() {
    let (mut pm, _, _, local_pid, _) = fixture();
    let system = pm.initial_system_identity().unwrap().process_id();
    let event = HandleObject::Event(nt_types::ObjectId(0xE4));
    let handle = pm.insert_handle(system, event, 0x2).unwrap();
    let tagged = KERNEL_HANDLE_TAG | u64::from(handle);
    use AccessMode::{KernelMode, UserMode};
    assert_eq!(pm.native_handle_entry(local_pid, KernelMode, tagged), Ok((system, handle)));
    assert_eq!(pm.native_handle_entry(local_pid, UserMode, tagged), Err(STATUS_INVALID_HANDLE));
    for mode in [KernelMode, UserMode] {
        assert_eq!(pm.native_handle_entry(local_pid, mode, u64::from(handle)),
            Ok((local_pid, handle)));
        // The caller's own process and thread have no entry; neither has a wider value.
        for value in [0, 3, u64::MAX, u64::MAX - 1, 1 << 32 | u64::from(handle)] {
            assert_eq!(pm.native_handle_entry(local_pid, mode, value),
                Err(STATUS_INVALID_HANDLE), "{value:#x}");
        }
    }
}

#[test]
fn initial_system_kernel_event_create_has_identity_without_hosted_process_index() {
    let (pm, user, other_kernel, _, _) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let system_kernel = pm.capture_native_handle_caller(
        system.thread(), AccessMode::KernelMode).unwrap();
    let owner = pm.authorize_initial_system_native_event_create(
        system_kernel, OBJ_KERNEL_HANDLE).unwrap();
    assert_eq!(owner.0, system.process_id());
    assert_eq!(owner.1, system.thread().generation());
    assert_eq!(pm.authorize_initial_system_native_event_create(other_kernel,
        OBJ_KERNEL_HANDLE), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.authorize_initial_system_native_event_create(user,
        OBJ_KERNEL_HANDLE), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.authorize_initial_system_native_event_create(system_kernel, 0),
        Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn anonymous_system_thread_scope_uses_authenticated_effective_process_and_explicit_tag() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let system_kernel = pm.capture_native_handle_caller(
        system.thread(), AccessMode::KernelMode,
    ).unwrap();
    let attached_system = pm.attach_native_handle_caller(kernel, system.process_id()).unwrap();
    let attached_client = pm.attach_native_handle_caller(system_kernel, pid).unwrap();
    let before_system = counts(&pm, system.process_id(), system.thread_id());
    let before_client = counts(&pm, pid, tid);

    // Anonymous lookup consumes OBJ_CASE_INSENSITIVE (0x40); it confers no table authority.
    for extra in [0, OBJ_INHERIT, 0x40, OBJ_INHERIT | 0x40] {
        let flags = extra & OBJ_INHERIT;
        for caller in [system_kernel, attached_system] {
            assert_eq!(pm.validate_native_system_thread_handle_scope(caller, u64::from(extra)), Ok(flags));
        }
        for caller in [kernel, attached_client] {
            assert_eq!(pm.validate_native_system_thread_handle_scope(caller, u64::from(extra)),
                Err(STATUS_INVALID_PARAMETER));
        }
        for caller in [system_kernel, attached_system, kernel, attached_client] {
            assert_eq!(pm.validate_native_system_thread_handle_scope(caller,
                u64::from(OBJ_KERNEL_HANDLE | extra)), Ok(OBJ_KERNEL_HANDLE | flags));
            for invalid in [1, 0x10, 0x20, 0x80, 0x100, 0x400, 0x1_0000_0000] {
                assert_eq!(pm.validate_native_system_thread_handle_scope(caller,
                    invalid | u64::from(OBJ_KERNEL_HANDLE | extra)), Err(STATUS_INVALID_PARAMETER));
            }
        }
        for caller in [user, system_kernel.restricted_to(AccessMode::UserMode)] {
            for attributes in [extra, OBJ_KERNEL_HANDLE | extra] {
                assert_eq!(pm.validate_native_system_thread_handle_scope(caller, u64::from(attributes)),
                    Err(STATUS_INVALID_PARAMETER));
            }
        }
    }
    let (_foreign_pm, _, foreign_kernel, _, _) = fixture();
    assert_eq!(pm.validate_native_system_thread_handle_scope(foreign_kernel, u64::from(OBJ_KERNEL_HANDLE)),
        Err(STATUS_INVALID_HANDLE));
    for owner in [system.process_id(), pid] {
        assert_eq!(pm.handle_count(owner), 0);
        assert_eq!(pm.handle_reservation_count(owner), 0);
    }
    assert_eq!(counts(&pm, system.process_id(), system.thread_id()), before_system);
    assert_eq!(counts(&pm, pid, tid), before_client);

    pm.terminate_thread(tid, 0).unwrap();
    assert_eq!(pm.validate_native_system_thread_handle_scope(kernel, u64::from(OBJ_KERNEL_HANDLE)),
        Err(STATUS_INVALID_HANDLE));
}

#[test]
fn system_thread_target_resolves_effective_and_system_tables_without_taking_references() {
    let (mut pm, _, kernel, pid, tid) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let target = HandleObject::Process(system.process_id());
    let attached = pm.attach_native_handle_caller(kernel, system.process_id()).unwrap();
    let initial = pm.capture_native_handle_caller(system.thread(), AccessMode::KernelMode).unwrap();
    let local = pm.insert_handle(pid, HandleObject::Thread(tid), 0).unwrap();
    let slot = pm.insert_handle(system.process_id(), target, 0).unwrap();
    assert_eq!(slot, local);
    let tagged = KERNEL_HANDLE_TAG | u64::from(slot);
    let ordinary = pm.insert_handle(pid, target, 0).unwrap();
    let other = pm.insert_handle(system.process_id(), HandleObject::Process(pid), 2).unwrap();
    let before_system = counts(&pm, system.process_id(), system.thread_id());
    let before_client = counts(&pm, pid, tid);

    for caller in [kernel, attached, initial] {
        assert_eq!(pm.resolve_system_thread_target(caller, 0), Ok(system));
        // KernelMode still enforces type and native table scope on a zero-access handle.
        assert_eq!(pm.resolve_system_thread_target(caller, tagged), Ok(system));
        assert_eq!(pm.resolve_system_thread_target(caller, tagged | 3), Ok(system));
        assert_eq!(pm.resolve_system_thread_target(caller, u64::MAX - 1),
            Err(STATUS_OBJECT_TYPE_MISMATCH));
        assert_eq!(pm.resolve_system_thread_target(caller, KERNEL_HANDLE_TAG | u64::from(other)),
            Err(STATUS_NOT_SUPPORTED));
    }
    for caller in [initial, attached] {
        assert_eq!(pm.resolve_system_thread_target(caller, u64::MAX), Ok(system));
        assert_eq!(pm.resolve_system_thread_target(caller, u64::from(slot)), Ok(system));
    }
    assert_eq!(pm.resolve_system_thread_target(kernel, u64::MAX), Err(STATUS_NOT_SUPPORTED));
    assert_eq!(pm.resolve_system_thread_target(kernel, u64::from(local)),
        Err(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(pm.resolve_system_thread_target(kernel, u64::from(ordinary)), Ok(system));
    for bad in [1, KERNEL_HANDLE_TAG, 0x1_0000_0000 | u64::from(ordinary), tagged & 0xffff_ffff] {
        assert_eq!(pm.resolve_system_thread_target(kernel, bad), Err(STATUS_INVALID_HANDLE));
    }

    assert_eq!(counts(&pm, system.process_id(), system.thread_id()), before_system);
    assert_eq!(counts(&pm, pid, tid), before_client);
    for owner in [pid, system.process_id()] {
        assert_eq!(pm.handle_count(owner), 2);
        assert_eq!(pm.handle_reservation_count(owner), 0);
    }
    assert_eq!(pm.close_native_ps_handle(kernel, tagged).unwrap().into_object(), target);
    assert_eq!(pm.resolve_system_thread_target(kernel, tagged), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.lookup_handle(pid, local), Some(HandleObject::Thread(tid)));
    assert_eq!(pm.insert_handle(system.process_id(), HandleObject::Process(pid), 0), Ok(slot));
    assert_eq!(pm.resolve_system_thread_target(kernel, tagged), Err(STATUS_NOT_SUPPORTED));
}

#[test]
fn system_thread_target_rejects_unpublished_body_and_unavailable_caller() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let (_other_pm, _, foreign, _, _) = fixture();
    let unpublished = pm.create_process("unpublished", None, None);
    let raw = pm.insert_handle(pid, HandleObject::Process(unpublished), 0).unwrap();
    assert_eq!(pm.resolve_system_thread_target(kernel, u64::from(raw)), Err(STATUS_INVALID_HANDLE));
    let wrong = pm.insert_handle(pid, HandleObject::Opaque(7), 0).unwrap();
    assert_eq!(pm.resolve_system_thread_target(kernel, u64::from(wrong)),
        Err(STATUS_OBJECT_TYPE_MISMATCH));

    let handle = pm.insert_handle(pid, HandleObject::Process(system.process_id()), 0).unwrap();
    for value in [0, u64::from(handle)] {
        assert_eq!(pm.resolve_system_thread_target(user, value), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(pm.resolve_system_thread_target(foreign, value), Err(STATUS_INVALID_HANDLE));
    }
    pm.terminate_thread(tid, 0).unwrap();
    assert_eq!(pm.resolve_system_thread_target(kernel, u64::from(handle)), Err(STATUS_INVALID_HANDLE));
}

#[test]
fn system_thread_target_requires_live_bootstrap_even_for_a_valid_client_handle() {
    let (mut pm, _, kernel, pid, _) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let handle = pm.insert_handle(pid, HandleObject::Process(system.process_id()), 2).unwrap();
    let admitted = pm.resolve_system_thread_target(kernel, u64::from(handle)).unwrap();
    assert_eq!(admitted, system);
    pm.release_initial_system_references(system).unwrap();
    assert!(!pm.validate_initial_system_caller(admitted));
    for value in [0, u64::from(handle)] {
        assert_eq!(pm.resolve_system_thread_target(kernel, value), Err(STATUS_INVALID_HANDLE));
    }
    assert_eq!(pm.lookup_handle(pid, handle), Some(HandleObject::Process(system.process_id())));
}

#[test]
fn bootstrap_ps_close_retires_exact_system_process_and_exited_worker_entries() {
    let (mut pm, _, kernel, client, _) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let pid = system.process_id();
    let process = HandleObject::Process(pid);
    let raw = pm.insert_handle(pid, process, 0).unwrap();
    let local = pm.insert_handle(client, HandleObject::Process(client), 0).unwrap();
    assert_eq!(raw, local);
    let tagged = KERNEL_HANDLE_TAG | u64::from(raw);
    let before = counts(&pm, pid, system.thread_id());
    let closed = pm.close_bootstrap_ps_handle(kernel, tagged | 1).unwrap();
    assert_eq!(closed.table_owner(), pid);
    assert_eq!(closed.handle(), raw);
    assert_eq!(closed.into_object(), process);
    assert_eq!(pm.lookup_handle(client, local), Some(HandleObject::Process(client)));
    assert_eq!(pm.close_bootstrap_ps_handle(kernel, tagged).unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE));
    assert_eq!(counts(&pm, pid, system.thread_id()), before);

    let worker = pm.create_thread(pid, 0x6000, 0, true).unwrap();
    assert!(pm.publish_thread_kernel_object(worker, 0x5000));
    let thread = HandleObject::Thread(worker);
    let handle = pm.insert_handle(pid, thread, 0x10_0000).unwrap();
    pm.terminate_thread(worker, 0).unwrap();
    let initial = pm.capture_native_handle_caller(system.thread(), AccessMode::KernelMode).unwrap();
    let closed = pm.close_bootstrap_ps_handle(initial, u64::from(handle)).unwrap();
    assert_eq!(closed.into_object(), thread);
    assert_eq!(pm.handle_object_reference_count(thread), 0);
    assert!(pm.validate_initial_system_caller(system));
}

#[test]
fn bootstrap_ps_close_preserves_unsupported_targets_and_protected_system_entry() {
    let (mut pm, _, kernel, pid, tid) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let owner = system.process_id();
    for object in [HandleObject::Process(pid), HandleObject::Thread(tid),
        HandleObject::Opaque(8), HandleObject::File(42), HandleObject::ObjectDirectory(77)] {
        let handle = pm.insert_handle(owner, object, 0).unwrap();
        let value = KERNEL_HANDLE_TAG | u64::from(handle);
        assert_eq!(pm.close_bootstrap_ps_handle(kernel, value).unwrap_err(),
            NativeCloseError::Status(0xc000_00a3));
        assert_eq!(pm.lookup_handle(owner, handle), Some(object));
    }
    let target = HandleObject::Process(owner);
    let handle = pm.insert_handle(owner, target, 0).unwrap();
    pm.set_handle_flags(owner, handle, HandleFlags {
        inherit: false, protect_from_close: true,
    }).unwrap();
    let value = KERNEL_HANDLE_TAG | u64::from(handle);
    assert_eq!(pm.close_bootstrap_ps_handle(kernel, value).unwrap_err(),
        NativeCloseError::BugCheck {
            code: INVALID_KERNEL_HANDLE_BUGCHECK,
            parameters: [u64::from(handle), 0, 0, 0],
        });
    assert_eq!(pm.lookup_handle(owner, handle), Some(target));
}

#[test]
fn bootstrap_closes_a_handle_to_a_permanent_object_for_kernel_mode_only() {
    let (mut pm, user, kernel, pid, _) = fixture();
    let (_foreign_pm, _, foreign, _, _) = fixture();
    let owner = pm.initial_system_identity().unwrap().process_id();
    let object = HandleObject::Opaque(8);
    let handle = pm.insert_handle(owner, object, 1).unwrap();
    let value = KERNEL_HANDLE_TAG | u64::from(handle);
    for caller in [user, foreign] {
        assert_eq!(pm.close_bootstrap_permanent_handle(caller, value).unwrap_err(),
            NativeCloseError::Status(STATUS_INVALID_HANDLE));
    }
    assert_eq!(pm.lookup_handle(owner, handle), Some(object));
    let closed = pm.close_bootstrap_permanent_handle(kernel, value).unwrap();
    assert_eq!((closed.table_owner(), closed.handle()), (owner, handle));
    assert_eq!(closed.into_object(), object);
    assert_eq!(pm.close_bootstrap_permanent_handle(kernel, value).unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE));
    // A handle outside the kernel's table is the caller's own.
    let local = pm.insert_handle(pid, object, 1).unwrap();
    assert!(pm.close_bootstrap_permanent_handle(kernel, u64::from(local)).is_ok());
}

#[test]
fn bootstrap_ps_close_rejects_foreign_caller_pseudo_and_retired_designation() {
    let (mut pm, user, kernel, pid, _) = fixture();
    let (_foreign_pm, _, foreign, _, _) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let target = HandleObject::Process(system.process_id());
    let raw = pm.insert_handle(pid, target, 0).unwrap();
    let value = u64::from(raw);
    for (caller, bad) in [(foreign, value), (kernel, u64::MAX), (kernel, u64::MAX - 1),
        (kernel, value | 0x1_0000_0000)] {
        assert_eq!(pm.close_bootstrap_ps_handle(caller, bad).unwrap_err(),
            NativeCloseError::Status(STATUS_INVALID_HANDLE));
    }
    assert_eq!(pm.close_bootstrap_ps_handle(user, value).unwrap_err(),
        NativeCloseError::Status(0xc000_00a3));
    pm.release_initial_system_references(system).unwrap();
    assert_eq!(pm.close_bootstrap_ps_handle(kernel, value).unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE));
    assert_eq!(pm.lookup_handle(pid, raw), Some(target));
}

fn counts(pm: &ProcessManager, pid: ProcessId, tid: crate::ThreadId) -> (u32, u32) {
    (
        pm.process(pid).unwrap().kernel_pointer_references,
        pm.thread(tid).unwrap().kernel_pointer_references,
    )
}

#[test]
fn alpc_port_handle_cannot_escape_its_exact_service_owner_through_duplicate() {
    let (mut pm, _user, _kernel, owner, _) = fixture();
    let other = pm.create_process("other", None, None);
    let object = HandleObject::AlpcPort {
        service_handle: 0x4c50_0001,
        kind: crate::native_alpc_port::AlpcPortKind::Created,
        owner_generation: 7,
        invocation_hi: 11,
        invocation_lo: 13,
    };
    let handle = pm.insert_handle(owner, object, 0).unwrap();
    assert_eq!(pm.duplicate_handle(owner, handle, other), Err(STATUS_ACCESS_DENIED));
    assert_eq!(pm.lookup_handle(owner, handle), Some(object));
    assert_eq!(pm.handle_count(other), 0);
}

#[test]
fn strict_native_scope_never_truncates_or_confuses_pseudo_handles() {
    let (pm, user, kernel, pid, _) = fixture();
    assert_eq!(
        pm.decode_native_handle(user, u64::MAX),
        Ok(NativeHandleScope::CurrentProcess)
    );
    assert_eq!(
        pm.decode_native_handle(kernel, u64::MAX - 1),
        Ok(NativeHandleScope::CurrentThread)
    );
    assert_eq!(
        pm.decode_native_handle(kernel, 4),
        Ok(NativeHandleScope::Table {
            owner: pid,
            handle: 4,
            kernel: false,
        })
    );
    let system = pm.initial_system_identity().unwrap().process_id();
    assert_eq!(
        pm.decode_native_handle(kernel, KERNEL_HANDLE_TAG | 4),
        Ok(NativeHandleScope::Table {
            owner: system,
            handle: 4,
            kernel: true
        })
    );
    assert_eq!(
        pm.decode_native_handle(user, KERNEL_HANDLE_TAG | 4),
        Err(STATUS_INVALID_HANDLE)
    );
    for value in [
        0,
        1,
        3,
        0x8000_0004,
        0x1_0000_0004,
        0xffff_fffe_8000_0004,
        KERNEL_HANDLE_TAG,
        KERNEL_HANDLE_TAG | 1,
    ] {
        assert_eq!(
            pm.decode_native_handle(kernel, value),
            Err(STATUS_INVALID_HANDLE),
            "{value:x}"
        );
    }
    for tags in 0..4 {
        assert_eq!(
            pm.decode_native_handle(user, 4 | tags),
            Ok(NativeHandleScope::Table {
                owner: pid,
                handle: 4,
                kernel: false,
            })
        );
        assert_eq!(
            pm.decode_native_handle(kernel, KERNEL_HANDLE_TAG | 4 | tags),
            Ok(NativeHandleScope::Table {
                owner: system,
                handle: 4,
                kernel: true
            })
        );
    }
    assert_eq!(
        pm.decode_native_handle(kernel, u64::MAX - 2),
        Ok(NativeHandleScope::Table {
            owner: system,
            handle: MAX_RAW_HANDLE as Handle,
            kernel: true,
        })
    );
}

#[test]
fn native_handle_attribute_change_targets_only_the_decoded_owner() {
    let (mut pm, user, kernel, pid, _) = fixture();
    let system = pm.initial_system_identity().unwrap().process_id();
    let user_handle = pm
        .insert_handle(pid, HandleObject::Opaque(0x101), 0)
        .unwrap();
    let system_handle = pm
        .insert_handle(system, HandleObject::Opaque(0x202), 0)
        .unwrap();
    assert_eq!(user_handle, system_handle);

    let user_flags = HandleFlags {
        inherit: true,
        protect_from_close: false,
    };
    let kernel_flags = HandleFlags {
        inherit: false,
        protect_from_close: true,
    };
    assert_eq!(
        pm.set_native_handle_flags(user, u64::from(user_handle) | 1, user_flags),
        Ok(())
    );
    assert_eq!(pm.handle_flags(pid, user_handle), Some(user_flags));
    assert_eq!(
        pm.handle_flags(system, system_handle),
        Some(HandleFlags::default())
    );

    assert_eq!(
        pm.set_native_handle_flags(
            kernel,
            KERNEL_HANDLE_TAG | u64::from(system_handle) | 2,
            kernel_flags,
        ),
        Ok(())
    );
    assert_eq!(pm.handle_flags(system, system_handle), Some(kernel_flags));
    assert_eq!(pm.handle_flags(pid, user_handle), Some(user_flags));

    assert_eq!(
        pm.set_native_handle_flags(user, KERNEL_HANDLE_TAG | u64::from(system_handle), user_flags),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        pm.set_native_handle_flags(kernel, u64::MAX, user_flags),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(pm.handle_flags(system, system_handle), Some(kernel_flags));
}

#[test]
fn real_user_handles_enforce_type_and_grants_before_reference_acquisition() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let handle = pm
        .insert_handle(pid, HandleObject::Process(pid), 0x400)
        .unwrap();
    pm.set_handle_flags(
        pid,
        handle,
        HandleFlags {
            inherit: true,
            protect_from_close: true,
        },
    )
    .unwrap();
    assert_eq!(
        pm.reference_native_ps_handle(user, handle.into(), Some(PsHandleType::Thread), 0)
            .unwrap_err(),
        STATUS_OBJECT_TYPE_MISMATCH
    );
    assert_eq!(
        pm.reference_native_ps_handle(user, handle.into(), None, 0x800)
            .unwrap_err(),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(counts(&pm, pid, tid), (0, 0));
    let mut reference = pm
        .reference_native_ps_handle(user, handle.into(), Some(PsHandleType::Process), 0x400)
        .unwrap();
    assert_eq!(reference.body(), 0x3000);
    assert_eq!(
        reference.information(),
        NativeHandleInformation {
            attributes: 3,
            granted_access: Some(0x400)
        }
    );
    assert_eq!(counts(&pm, pid, tid), (1, 0));
    reference.release(&mut pm).unwrap();
    let mut reference = pm
        .reference_native_ps_handle(kernel, handle.into(), None, u32::MAX)
        .unwrap();
    assert_eq!(counts(&pm, pid, tid), (1, 0));
    reference.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid), (0, 0));
}

#[test]
fn pseudo_handles_acquire_one_reference_including_real_system_objects() {
    let (mut pm, user, _, pid, tid) = fixture();
    let mut process = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let mut thread = pm
        .reference_native_ps_handle(user, u64::MAX - 1, None, 0)
        .unwrap();
    assert_eq!(counts(&pm, pid, tid), (1, 1));
    process.release(&mut pm).unwrap();
    thread.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid), (0, 0));
    let system = pm.initial_system_identity().unwrap();
    let caller = pm
        .capture_native_handle_caller(system.thread(), AccessMode::KernelMode)
        .unwrap();
    let mut reference = pm
        .reference_native_ps_handle(caller, u64::MAX, None, 0)
        .unwrap();
    assert_eq!(reference.body(), 0x1000);
    assert_eq!(counts(&pm, system.process_id(), system.thread_id()), (2, 1));
    reference.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, system.process_id(), system.thread_id()), (1, 1));
}

#[test]
fn caller_exit_rejects_new_work_but_preserves_owned_reference_rollback() {
    let (mut pm, user, _, pid, tid) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    pm.terminate_process(pid, 0).unwrap();
    assert_eq!(pm.decode_native_handle(user, 4), Err(STATUS_INVALID_HANDLE));
    reference.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid), (0, 0));
    assert_eq!(reference.release(&mut pm), Err(STATUS_INVALID_HANDLE));
}

/// KVM 52003066670: conhost was terminated while win32k ran one of its calls, and every later
/// request of that call was refused.
#[test]
fn an_admitted_call_keeps_its_caller_until_the_handle_table_is_run_down() {
    let (mut pm, _, kernel, pid, tid) = fixture();
    let thread = kernel.original_thread();
    let handle = pm.insert_handle(pid, HandleObject::ObjectDirectory(0x55), 0x10000).unwrap();
    let call = pm.capture_admitted_call_caller(thread).unwrap();
    assert_eq!(call, kernel, "the same caller");
    assert_eq!(call.mode(), AccessMode::KernelMode);
    assert!(!pm.thread_has_exited(thread));

    pm.terminate_process(pid, 0).unwrap();
    assert!(pm.thread_has_exited(thread));
    let named = NativeHandleScope::Table { owner: pid, handle, kernel: false };
    assert_eq!(pm.decode_native_handle(call, u64::from(handle)), Ok(named));
    let later = pm.capture_admitted_call_caller(thread).unwrap();
    assert_eq!(pm.decode_native_handle(later, u64::from(handle)), Ok(named));
    let mut held = pm.reference_native_requestor(later).unwrap();
    held.release(&mut pm).unwrap();
    // Nobody else becomes valid again.
    assert_eq!(pm.validate_native_handle_caller(kernel), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.capture_native_handle_caller(thread, AccessMode::KernelMode),
        Err(STATUS_INVALID_HANDLE));

    pm.run_down_process_handle_table(pid).unwrap();
    assert_eq!(pm.validate_native_handle_caller(call), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.capture_admitted_call_caller(thread), Err(STATUS_INVALID_HANDLE));
    assert!(pm.thread(tid).is_some());
}

#[test]
fn an_admitted_call_outlives_only_its_own_threads_exit() {
    let (mut pm, _, kernel, pid, tid) = fixture();
    let unstarted = pm.create_thread(pid, 0, 0, true).unwrap();
    pm.threads.get_mut(&unstarted).unwrap().state = ThreadState::Initialized;
    assert_eq!(pm.capture_admitted_call_caller(pm.thread_lifetime(unstarted).unwrap()),
        Err(STATUS_INVALID_HANDLE), "it admitted no call");
    let call = pm.capture_admitted_call_caller(kernel.original_thread()).unwrap();
    pm.terminate_thread(tid, 0).unwrap();
    assert_eq!(pm.validate_native_handle_caller(call), Ok(()));
    pm.threads.get_mut(&tid).unwrap().activation_generation += 1;
    assert_eq!(pm.validate_native_handle_caller(call), Err(STATUS_INVALID_HANDLE),
        "another activation of the same slot");
}

#[test]
fn replacement_manager_and_changed_activation_cannot_consume_reference() {
    let (mut first, user, _, pid, tid) = fixture();
    let (mut second, _, _, _, _) = fixture();
    let mut reference = first
        .reference_native_ps_handle(user, u64::MAX - 1, None, 0)
        .unwrap();
    assert_eq!(
        second.decode_native_handle(user, 4),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(reference.release(&mut second), Err(STATUS_INVALID_HANDLE));
    assert!(reference.is_held());
    assert_eq!(counts(&second, pid, tid), (0, 0));
    let generation = first.threads.get_mut(&tid).unwrap().activation_generation;
    first.threads.get_mut(&tid).unwrap().activation_generation += 1;
    assert_eq!(
        first.decode_native_handle(user, 4),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(reference.release(&mut first), Err(STATUS_INVALID_HANDLE));
    assert!(reference.is_held());
    first.threads.get_mut(&tid).unwrap().activation_generation = generation;
    reference.release(&mut first).unwrap();
}

#[test]
fn handle_close_and_manager_move_do_not_invalidate_acquired_reference() {
    let (mut pm, user, _, pid, tid) = fixture();
    let handle = pm.insert_handle(pid, HandleObject::Thread(tid), 0).unwrap();
    let mut reference = pm
        .reference_native_ps_handle(user, handle.into(), None, 0)
        .unwrap();
    pm.close_handle(pid, handle).unwrap();
    let mut moved = alloc::boxed::Box::new(pm);
    assert_eq!(counts(&moved, pid, tid), (0, 1));
    reference.release(&mut moved).unwrap();
    assert_eq!(counts(&moved, pid, tid), (0, 0));
}

#[test]
fn missing_projection_wrong_object_and_overflow_fail_without_partial_references() {
    let (mut pm, user, _, pid, tid) = fixture();
    let event = pm.insert_handle(pid, HandleObject::Opaque(7), 0).unwrap();
    assert_eq!(
        pm.reference_native_ps_handle(user, event.into(), None, 0)
            .unwrap_err(),
        STATUS_OBJECT_TYPE_MISMATCH
    );
    pm.processes.get_mut(&pid).unwrap().kernel_process_object = None;
    assert_eq!(
        pm.reference_native_ps_handle(user, u64::MAX, None, 0)
            .unwrap_err(),
        STATUS_INVALID_HANDLE
    );
    pm.processes.get_mut(&pid).unwrap().kernel_process_object = Some(0x3000);
    pm.processes
        .get_mut(&pid)
        .unwrap()
        .kernel_pointer_references = u32::MAX;
    assert_eq!(
        pm.reference_native_ps_handle(user, u64::MAX, None, 0)
            .unwrap_err(),
        crate::STATUS_INSUFFICIENT_RESOURCES
    );
    assert_eq!(counts(&pm, pid, tid), (u32::MAX, 0));
}

#[test]
fn authorized_kernel_handle_uses_existing_system_table_and_owns_target_lifetime() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let system = pm.initial_system_identity().unwrap().process_id();
    let before = pm.handle_count(system);
    assert_eq!(
        pm.insert_authorized_native_ps_handle(user, &reference, 0, OBJ_KERNEL_HANDLE),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(
        pm.insert_authorized_native_ps_handle(kernel, &reference, 0, 0x4000),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(pm.handle_count(system), before);
    let value = pm
        .insert_authorized_native_ps_handle(kernel, &reference, 0x400, OBJ_KERNEL_HANDLE)
        .unwrap();
    let raw = (value & !KERNEL_HANDLE_TAG) as Handle;
    assert_eq!(
        pm.lookup_handle(system, raw),
        Some(HandleObject::Process(pid))
    );
    assert_eq!(pm.handle_count(system), before + 1);
    assert_eq!(pm.handle_reservation_count(system), 0);
    assert_eq!(
        pm.reference_native_ps_handle(user, value, None, 0)
            .unwrap_err(),
        STATUS_INVALID_HANDLE
    );
    let mut second = pm
        .reference_native_ps_handle(kernel, value, Some(PsHandleType::Process), u32::MAX)
        .unwrap();
    assert_eq!(counts(&pm, pid, tid), (2, 0));
    second.release(&mut pm).unwrap();
    reference.release(&mut pm).unwrap();
    pm.terminate_process(pid, 0).unwrap();
    assert!(!pm.process_object_delete_ready(pid));
    pm.close_handle(system, raw).unwrap();
    assert_eq!(pm.handle_count(system), before);
}

#[test]
fn successful_publication_transfers_reference_to_existing_ob_dereference_path() {
    let (mut pm, user, _, pid, tid) = fixture();
    let reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let body = reference.into_body().unwrap();
    assert_eq!(counts(&pm, pid, tid), (1, 0));
    pm.release_kernel_object_pointer(body).unwrap();
    assert_eq!(counts(&pm, pid, tid), (0, 0));
}

#[test]
fn unknown_pseudo_self_grants_never_become_synthetic_access_or_information() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    for value in [u64::MAX, u64::MAX - 1] {
        assert_eq!(
            pm.reference_native_ps_handle(user, value, None, 1)
                .unwrap_err(),
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(counts(&pm, pid, tid), (0, 0));
        let mut reference = pm.reference_native_ps_handle(user, value, None, 0).unwrap();
        assert_eq!(reference.information().granted_access, None);
        reference.release(&mut pm).unwrap();
        let mut reference = pm
            .reference_native_ps_handle(kernel, value, None, u32::MAX)
            .unwrap();
        assert_eq!(reference.information().granted_access, None);
        reference.release(&mut pm).unwrap();
    }
    assert_eq!(counts(&pm, pid, tid), (0, 0));
}

#[test]
fn system_root_teardown_cannot_prevent_exact_reference_cleanup() {
    let (mut pm, user, _, pid, tid) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX - 1, None, 0)
        .unwrap();
    let system = pm.initial_system_identity().unwrap();
    pm.release_initial_system_references(system).unwrap();
    pm.terminate_process(system.process_id(), 0).unwrap();
    assert!(pm
        .delete_process_object_if_unreferenced(system.process_id())
        .is_some());
    assert_eq!(pm.initial_system_identity(), None);
    assert_eq!(pm.decode_native_handle(user, 4), Err(STATUS_INVALID_HANDLE));
    reference.release(&mut pm).unwrap();
    assert!(!reference.is_held());
    assert_eq!(counts(&pm, pid, tid), (0, 0));
}

#[test]
fn prepared_handle_is_invisible_but_keeps_terminated_target_alive_without_pointer_lease() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let mut publication = pm
        .prepare_authorized_native_ps_handle(kernel, &reference, 0x400, OBJ_KERNEL_HANDLE)
        .unwrap();
    let system = pm.initial_system_identity().unwrap().process_id();
    assert_eq!(pm.handle_count(system), 0);
    assert_eq!(pm.handle_reservation_count(system), 1);
    assert_eq!(
        pm.handle_object_reference_count(HandleObject::Process(pid)),
        1
    );
    assert_eq!(
        pm.reference_native_ps_handle(kernel, publication.value(), None, 0)
            .unwrap_err(),
        STATUS_INVALID_HANDLE
    );
    assert_eq!(pm.take_any_handle(system), None);
    reference.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid), (0, 0));
    pm.terminate_process(pid, 0).unwrap();
    assert!(!pm.process_object_delete_ready(pid));
    assert!(pm.delete_process_object_if_unreferenced(pid).is_none());
    let handle = publication.publish(&mut pm).unwrap();
    assert_eq!(
        publication.phase(),
        NativePsHandlePublicationPhase::Published
    );
    assert_eq!(pm.handle_reservation_count(system), 0);
    assert_eq!(
        pm.lookup_handle(system, (handle & !KERNEL_HANDLE_TAG) as Handle),
        Some(HandleObject::Process(pid))
    );
    pm.close_handle(system, (handle & !KERNEL_HANDLE_TAG) as Handle)
        .unwrap();
    assert!(pm.delete_process_object_if_unreferenced(pid).is_some());
}

#[test]
fn retained_worker_thread_publication_is_invisible_and_survives_target_exit() {
    for grant in [0, 0x40] {
        let (mut pm, _, creator, owner, _) = fixture();
        let system = pm.initial_system_identity().unwrap().process_id();
        let worker = pm.create_thread(system, 0x1000, 0, true).unwrap();
        assert!(pm.publish_thread_kernel_object(worker, 0x5000));
        let worker_caller = pm.capture_native_handle_caller(
            pm.thread_lifetime(worker).unwrap(), AccessMode::KernelMode,
        ).unwrap();
        let mut reference = pm.reference_native_requestor(worker_caller).unwrap();
        let mut publication = pm.prepare_authorized_native_thread_handle(
            creator, &reference, grant, 0,
        ).unwrap();
        let handle = Handle::try_from(publication.value()).unwrap();
        assert_eq!(publication.phase(), NativePsHandlePublicationPhase::Bound);
        assert_eq!(pm.lookup_handle(owner, handle), None);
        assert_eq!(pm.handle_reservation_count(owner), 1);
        pm.terminate_thread(worker, 0).unwrap();
        reference.validate(&pm).unwrap();
        assert_eq!(publication.publish(&mut pm), Ok(u64::from(handle)));
        assert_eq!(pm.lookup_handle(owner, handle), Some(HandleObject::Thread(worker)));
        assert_eq!(pm.handle_access(owner, handle), Some(grant));
        assert_eq!(pm.handle_reservation_count(owner), 0);
        reference.release(&mut pm).unwrap();
        pm.close_handle(owner, handle).unwrap();
    }
}

#[test]
fn tagged_ps_handle_reports_inherit_but_never_enters_child_snapshots() {
    let (mut pm, _, creator, _, _) = fixture();
    let system = pm.initial_system_identity().unwrap();
    let pid = system.process_id();
    let local = pm.capture_native_handle_caller(system.thread(), AccessMode::KernelMode).unwrap();
    let mut thread = pm.reference_native_requestor(local).unwrap();
    let grant = nt_types::AccessMask::SYNCHRONIZE.bits();
    let kernel_flags = OBJ_KERNEL_HANDLE | OBJ_INHERIT;
    let mut tagged = pm.prepare_authorized_native_thread_handle(creator, &thread, grant, kernel_flags).unwrap();
    let raw = tagged.value() & !KERNEL_HANDLE_TAG;
    assert!(pm.inheritable_handles(pid).unwrap().is_empty());
    let value = tagged.publish(&mut pm).unwrap();
    let mut retained = pm.reference_native_ps_handle(creator, value, Some(PsHandleType::Thread), grant).unwrap();
    assert_eq!(retained.information(), NativeHandleInformation {
        attributes: OBJ_INHERIT, granted_access: Some(grant),
    });
    retained.release(&mut pm).unwrap();
    assert!(pm.inheritable_handles(pid).unwrap().is_empty());
    for alias in [raw, value] {
        assert_eq!(pm.inheritable_handles_from_list(pid, &[alias]), Err(STATUS_INVALID_HANDLE));
    }
    let _ = pm.close_native_ps_handle(creator, value).unwrap();

    // Reuse the same physical slot, first as a cancelled kernel reservation,
    // then as an ordinary System handle with an independently owned child copy.
    let mut cancelled = pm.prepare_authorized_native_thread_handle(creator, &thread, grant, kernel_flags).unwrap();
    assert_eq!(cancelled.value(), value);
    cancelled.abort(&mut pm).unwrap();
    let mut ordinary = pm.prepare_authorized_native_thread_handle(local, &thread, grant, OBJ_INHERIT).unwrap();
    assert_eq!(ordinary.value(), raw);
    assert_eq!(cancelled.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(ordinary.publish(&mut pm), Ok(raw));
    let snapshot = pm.inheritable_handles(pid).unwrap();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(pm.inheritable_handles_from_list(pid, &[raw]).unwrap(), snapshot);
    let inherited = snapshot[0];
    assert_eq!(u64::from(inherited.handle), raw);
    assert_eq!(inherited.granted_access, grant);
    assert!(inherited.flags.inherit);
    let child = pm.create_process("child", Some(pid), None);
    pm.insert_inherited_handle(child, inherited).unwrap();
    let _ = pm.close_native_ps_handle(local, raw).unwrap();
    assert_eq!(pm.lookup_handle(child, inherited.handle), Some(HandleObject::Thread(system.thread_id())));
    pm.close_handle(child, inherited.handle).unwrap();
    thread.release(&mut pm).unwrap();
}

#[test]
fn tagged_process_handle_cannot_be_made_inheritable_by_updating_flags() {
    let (mut pm, _, creator, _, _) = fixture();
    let pid = pm.initial_system_identity().unwrap().process_id();
    let mut process = pm.reference_native_ps_handle(creator, u64::MAX, None, 0).unwrap();
    let value = pm.insert_authorized_native_ps_handle(creator, &process, 0, OBJ_KERNEL_HANDLE).unwrap();
    pm.set_native_handle_flags(creator, value, HandleFlags {
        inherit: true, protect_from_close: false,
    }).unwrap();
    assert!(pm.inheritable_handles(pid).unwrap().is_empty());
    assert_eq!(pm.inheritable_handles_from_list(pid, &[value & !KERNEL_HANDLE_TAG]),
        Err(STATUS_INVALID_HANDLE));
    let _ = pm.close_native_ps_handle(creator, value).unwrap();
    process.release(&mut pm).unwrap();
}

#[test]
fn tagged_worker_thread_publication_is_invisible_survives_exit_and_closes_exact_owner() {
    for grant in [0, 0x40, nt_types::AccessMask::SYNCHRONIZE.bits()] {
        let (mut pm, user, creator, owner, caller_tid) = fixture();
        let system = pm.initial_system_identity().unwrap().process_id();
        let worker = pm.create_thread(system, 0x1000, 0, true).unwrap();
        assert!(pm.publish_thread_kernel_object(worker, 0x5000));
        let worker_caller = pm.capture_native_handle_caller(
            pm.thread_lifetime(worker).unwrap(), AccessMode::KernelMode,
        ).unwrap();
        let mut reference = pm.reference_native_requestor(worker_caller).unwrap();
        let local = pm.insert_handle(owner, HandleObject::Thread(caller_tid), grant).unwrap();
        let attributes = pm.validate_native_system_thread_handle_scope(creator, u64::from(OBJ_KERNEL_HANDLE)).unwrap();

        assert_eq!(pm.prepare_authorized_native_thread_handle(user, &reference, grant, attributes)
            .unwrap_err(), STATUS_INVALID_PARAMETER);
        assert_eq!(pm.handle_reservation_count(system), 0);
        let mut publication = pm.prepare_authorized_native_thread_handle(
            creator, &reference, grant, attributes,
        ).unwrap();
        let tagged = KERNEL_HANDLE_TAG | u64::from(local);
        assert_eq!(publication.value(), tagged);
        assert_eq!(publication.phase(), NativePsHandlePublicationPhase::Bound);
        assert_eq!(pm.lookup_handle(system, local), None);
        assert_eq!(pm.handle_reservation_count(system), 1);
        assert_eq!(pm.handle_reservation_count(owner), 0);
        assert_eq!(pm.reference_native_ps_handle(creator, tagged, Some(PsHandleType::Thread), 0)
            .unwrap_err(), STATUS_INVALID_HANDLE);
        assert_eq!(pm.lookup_handle(owner, local), Some(HandleObject::Thread(caller_tid)));

        // The publication must keep the real worker alive even after the worker exits.
        pm.terminate_thread(worker, 0).unwrap();
        reference.validate(&pm).unwrap();
        assert_eq!(publication.publish(&mut pm), Ok(tagged));
        assert_eq!(pm.lookup_handle(system, local), Some(HandleObject::Thread(worker)));
        assert_eq!(pm.handle_access(system, local), Some(grant));
        assert_eq!(pm.handle_reservation_count(system), 0);
        assert_eq!(pm.reference_native_ps_handle(user, tagged, Some(PsHandleType::Thread), 0)
            .unwrap_err(), STATUS_INVALID_HANDLE);
        let mut wait = pm.reference_native_ps_handle(creator, tagged, Some(PsHandleType::Thread), grant).unwrap();
        assert_eq!(wait.object(), HandleObject::Thread(worker));
        assert_eq!(wait.information().granted_access, Some(grant));
        assert_eq!(wait.thread_wait_signaled(&pm), Ok(true));
        reference.release(&mut pm).unwrap();

        let closed = pm.close_native_ps_handle(creator, tagged).unwrap();
        assert_eq!(closed.table_owner(), system);
        assert_eq!(closed.object(), HandleObject::Thread(worker));
        assert_eq!(closed.target_process(), system);
        assert_eq!(pm.lookup_handle(owner, local), Some(HandleObject::Thread(caller_tid)));
        assert_eq!(pm.insert_handle(system, HandleObject::Opaque(900), 0), Ok(local));
        assert_eq!(publication.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
        assert_eq!(pm.lookup_handle(system, local), Some(HandleObject::Opaque(900)));
        assert_eq!(wait.thread_wait_signaled(&pm), Ok(true));
        wait.release(&mut pm).unwrap();
        pm.close_handle(system, local).unwrap();
        pm.close_handle(owner, local).unwrap();
    }
}

#[test]
fn retained_worker_thread_publication_rejects_foreign_reference_and_stale_abort() {
    let (mut pm, _, creator, owner, tid) = fixture();
    let (mut foreign, _, foreign_creator, foreign_owner, _) = fixture();
    let mut reference = pm.reference_native_requestor(creator).unwrap();
    let mut foreign_reference = foreign.reference_native_requestor(foreign_creator).unwrap();
    assert_eq!(pm.prepare_authorized_native_thread_handle(creator, &foreign_reference, 0, 0)
        .unwrap_err(), STATUS_INVALID_HANDLE);
    assert_eq!(pm.handle_reservation_count(owner), 0);
    assert_eq!(foreign.handle_reservation_count(foreign_owner), 0);
    let mut first = pm.prepare_authorized_native_thread_handle(creator, &reference, 0x40, 0).unwrap();
    let value = first.value();
    first.abort(&mut pm).unwrap();
    let mut second = pm.prepare_authorized_native_thread_handle(creator, &reference, 0, 0).unwrap();
    assert_eq!(second.value(), value);
    assert_eq!(first.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.handle_reservation_count(owner), 1);
    assert_eq!(second.publish(&mut pm), Ok(value));
    let handle = Handle::try_from(value).unwrap();
    assert_eq!(first.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(pm.lookup_handle(owner, handle), Some(HandleObject::Thread(tid)));
    assert_eq!(pm.handle_access(owner, handle), Some(0));
    reference.release(&mut pm).unwrap();
    foreign_reference.release(&mut foreign).unwrap();
    pm.close_handle(owner, handle).unwrap();
}

#[test]
fn terminated_table_owner_requires_abort_and_cannot_be_deleted_while_bound() {
    let (mut pm, user, _, pid, tid) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX - 1, None, 0)
        .unwrap();
    let mut publication = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0, 0)
        .unwrap();
    reference.release(&mut pm).unwrap();
    pm.terminate_process(pid, 0).unwrap();
    assert!(!pm.process_object_delete_ready(pid));
    assert_eq!(
        publication.publish(&mut pm),
        Err(crate::STATUS_PROCESS_IS_TERMINATING)
    );
    assert_eq!(publication.phase(), NativePsHandlePublicationPhase::Bound);
    assert_eq!(pm.handle_reservation_count(pid), 1);
    publication.abort(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid), (0, 0));
    assert_eq!(pm.handle_reservation_count(pid), 0);
    assert!(pm.delete_process_object_if_unreferenced(pid).is_some());
}

#[test]
fn completed_publication_and_abort_cannot_mutate_reused_raw_slot() {
    let (mut pm, user, _, pid, _) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let mut published = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0x400, OBJ_INHERIT)
        .unwrap();
    let handle = published.publish(&mut pm).unwrap();
    assert_eq!(
        pm.handle_flags(pid, handle as Handle).unwrap().inherit,
        true
    );
    pm.close_handle(pid, handle as Handle).unwrap();
    let reused = pm
        .insert_handle(pid, HandleObject::Opaque(900), 0x20)
        .unwrap();
    assert_eq!(u64::from(reused), handle);
    assert_eq!(published.publish(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(published.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(
        pm.lookup_handle(pid, reused),
        Some(HandleObject::Opaque(900))
    );
    let mut aborted = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0, 0)
        .unwrap();
    aborted.abort(&mut pm).unwrap();
    assert_eq!(aborted.phase(), NativePsHandlePublicationPhase::Aborted);
    assert_eq!(aborted.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(aborted.publish(&mut pm), Err(STATUS_INVALID_HANDLE));
    reference.release(&mut pm).unwrap();
}

#[test]
fn external_cancellation_and_rebinding_retain_failed_transaction_without_touching_new_owner() {
    let (mut pm, user, _, pid, _) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let mut stale = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0, 0)
        .unwrap();
    pm.cancel_bound_handle(stale.reservation).unwrap();
    let mut current = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0, 0)
        .unwrap();
    assert_eq!(stale.value(), current.value());
    assert_ne!(stale.reservation.generation, current.reservation.generation);
    assert_eq!(stale.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(stale.publish(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(stale.phase(), NativePsHandlePublicationPhase::Bound);
    assert_eq!(pm.handle_reservation_count(pid), 1);
    current.abort(&mut pm).unwrap();
    reference.release(&mut pm).unwrap();
}

#[test]
fn publication_wrong_manager_cannot_consume_colliding_bound_reservation() {
    let (mut first, caller, _, pid, _) = fixture();
    let (mut second, second_caller, _, _, _) = fixture();
    let mut reference = first
        .reference_native_ps_handle(caller, u64::MAX, None, 0)
        .unwrap();
    let mut other_reference = second
        .reference_native_ps_handle(second_caller, u64::MAX, None, 0)
        .unwrap();
    let mut publication = first
        .prepare_authorized_native_ps_handle(caller, &reference, 0, 0)
        .unwrap();
    let mut other_publication = second
        .prepare_authorized_native_ps_handle(second_caller, &other_reference, 0, 0)
        .unwrap();
    assert_eq!(publication.reservation, other_publication.reservation);
    assert_eq!(publication.publish(&mut second), Err(STATUS_INVALID_HANDLE));
    assert_eq!(publication.abort(&mut second), Err(STATUS_INVALID_HANDLE));
    assert_eq!(first.handle_reservation_count(pid), 1);
    assert_eq!(second.handle_reservation_count(pid), 1);
    publication.abort(&mut first).unwrap();
    other_publication.abort(&mut second).unwrap();
    reference.release(&mut first).unwrap();
    other_reference.release(&mut second).unwrap();
}

#[test]
fn bound_attribute_change_is_rejected_before_publication_or_rollback_mutation() {
    let (mut pm, user, _, pid, _) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let mut publication = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0x400, OBJ_INHERIT)
        .unwrap();
    let slot = crate::handle_to_slot(publication.reservation.handle).unwrap();
    if let crate::HandleSlot::Bound { entry, .. } =
        &mut pm.processes.get_mut(&pid).unwrap().handles[slot]
    {
        entry.flags.inherit = false;
    } else {
        panic!("expected bound handle");
    }
    assert_eq!(publication.publish(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(publication.abort(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(publication.phase(), NativePsHandlePublicationPhase::Bound);
    assert_eq!(pm.handle_count(pid), 0);
    if let crate::HandleSlot::Bound { entry, .. } =
        &mut pm.processes.get_mut(&pid).unwrap().handles[slot]
    {
        entry.flags.inherit = true;
    }
    publication.abort(&mut pm).unwrap();
    reference.release(&mut pm).unwrap();
}

#[test]
fn reservation_generation_exhaustion_does_not_allocate_mutate_or_wrap() {
    let (mut pm, user, _, pid, _) = fixture();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let capacity = pm.handle_capacity(pid);
    for generation in [0, u64::MAX] {
        pm.processes
            .get_mut(&pid)
            .unwrap()
            .next_handle_reservation_generation = generation;
        assert_eq!(
            pm.prepare_authorized_native_ps_handle(user, &reference, 0, 0)
                .unwrap_err(),
            crate::STATUS_INSUFFICIENT_RESOURCES
        );
        assert_eq!(
            pm.process(pid).unwrap().next_handle_reservation_generation,
            generation
        );
        assert_eq!(pm.handle_reservation_count(pid), 0);
        assert_eq!(pm.handle_capacity(pid), capacity);
    }
    pm.processes
        .get_mut(&pid)
        .unwrap()
        .next_handle_reservation_generation = u64::MAX - 1;
    let mut last = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0, 0)
        .unwrap();
    assert_eq!(last.reservation.generation, u64::MAX - 1);
    last.abort(&mut pm).unwrap();
    assert_eq!(
        pm.try_reserve_handle_slot(pid),
        Err(crate::STATUS_INSUFFICIENT_RESOURCES)
    );
    assert_eq!(
        pm.process(pid).unwrap().next_handle_reservation_generation,
        u64::MAX
    );
    reference.release(&mut pm).unwrap();
}

fn bound_thread_reactivation_regression(terminated: bool) {
    let (mut pm, user, _, pid, _) = fixture();
    let target = pm.create_dormant_thread(pid).unwrap();
    assert!(pm.publish_thread_kernel_object(target, 0x5000));
    let prepare = |pm: &ProcessManager| {
        pm.prepare_thread_activation(target, 0x6000, 0, false, 0x7000, 123, false)
    };
    if terminated {
        let first = prepare(&pm).unwrap();
        pm.commit_thread_activation(first).unwrap();
        pm.terminate_thread(target, 0).unwrap();
        assert!(pm.can_reclaim_thread(target));
    }
    let lifetime = pm.thread_lifetime(target).unwrap();
    let plan_before_binding = prepare(&pm).unwrap();
    let source = pm
        .insert_handle(pid, HandleObject::Thread(target), 0)
        .unwrap();
    let mut reference = pm
        .reference_native_ps_handle(user, u64::from(source), None, 0)
        .unwrap();
    pm.close_handle(pid, source).unwrap();
    let mut publication = pm
        .prepare_authorized_native_ps_handle(user, &reference, 0, 0)
        .unwrap();
    reference.release(&mut pm).unwrap();
    assert_eq!(pm.thread(target).unwrap().kernel_pointer_references, 0);
    assert_eq!(pm.handle_object_count(HandleObject::Thread(target)), 0);
    assert_eq!(
        pm.handle_object_reference_count(HandleObject::Thread(target)),
        1
    );
    assert!(!pm.can_reclaim_thread(target));
    assert_eq!(prepare(&pm), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(
        pm.commit_thread_activation(plan_before_binding),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(pm.thread_lifetime(target), Some(lifetime));
    assert_eq!(publication.phase(), NativePsHandlePublicationPhase::Bound);
    publication.abort(&mut pm).unwrap();
    if terminated {
        assert!(pm.can_reclaim_thread(target));
    }
    assert!(prepare(&pm).is_ok());
    pm.commit_thread_activation(plan_before_binding).unwrap();
    assert_ne!(pm.thread_lifetime(target), Some(lifetime));
}

#[test]
fn bound_initialized_thread_handle_blocks_new_and_precomputed_activation() {
    bound_thread_reactivation_regression(false);
}

#[test]
fn bound_terminated_thread_handle_blocks_reclaim_and_precomputed_activation() {
    bound_thread_reactivation_regression(true);
}

fn incoming_handle_blocks_creation_abort(thread_target: bool, publish: bool) {
    let (mut pm, caller, _, owner, _) = fixture();
    let pid = pm.create_process("unpublished", None, None);
    let tid = pm.create_thread(pid, 0x8000, 0, false).unwrap();
    assert!(pm.publish_process_kernel_object(pid, 0x5000));
    assert!(pm.publish_thread_kernel_object(tid, 0x6000));
    let object = if thread_target {
        HandleObject::Thread(tid)
    } else {
        HandleObject::Process(pid)
    };
    let source = pm.insert_handle(owner, object, 0).unwrap();
    let mut reference = pm
        .reference_native_ps_handle(caller, u64::from(source), None, 0)
        .unwrap();
    pm.close_handle(owner, source).unwrap();
    let mut transaction = pm
        .prepare_authorized_native_ps_handle(caller, &reference, 0, 0)
        .unwrap();
    reference.release(&mut pm).unwrap();
    if publish {
        transaction.publish(&mut pm).unwrap();
    }
    assert_eq!(counts(&pm, pid, tid), (0, 0));
    assert!(pm.abort_process_creation(pid).is_none());
    assert!(pm.process(pid).is_some());
    assert!(pm.thread(tid).is_some());
    if publish {
        pm.close_handle(owner, transaction.value() as Handle)
            .unwrap();
    } else {
        transaction.abort(&mut pm).unwrap();
    }
    assert!(pm.abort_process_creation(pid).is_some());
    assert!(pm.process(pid).is_none());
    assert!(pm.thread(tid).is_none());
}

#[test]
fn incoming_bound_process_and_thread_handles_block_creation_abort() {
    incoming_handle_blocks_creation_abort(false, false);
    incoming_handle_blocks_creation_abort(true, false);
}

#[test]
fn incoming_visible_process_and_thread_handles_block_creation_abort() {
    incoming_handle_blocks_creation_abort(false, true);
    incoming_handle_blocks_creation_abort(true, true);
}

fn exact_creation_handle_activation(terminated: bool) {
    let (mut pm, _, _, pid, main_tid) = fixture();
    let tid = pm.create_dormant_thread(pid).unwrap();
    assert!(pm.publish_thread_kernel_object(tid, 0x5000));
    let prepare = |pm: &ProcessManager| {
        pm.prepare_thread_activation(tid, 0x6000, 0, false, 0x7000, 123, false)
    };
    if terminated {
        let first = prepare(&pm).unwrap();
        pm.commit_thread_activation(first).unwrap();
        pm.terminate_thread(tid, 0).unwrap();
    }
    let plan = prepare(&pm).unwrap();
    let lifetime = pm.thread_lifetime(tid).unwrap();
    let own = pm.try_reserve_handle_slot(pid).unwrap();
    pm.bind_reserved_handle(own, HandleObject::Thread(tid), 0)
        .unwrap();
    assert_eq!(
        pm.commit_thread_activation(plan),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(
        pm.commit_thread_activation_with_handle(
            plan,
            crate::HandleReservation {
                generation: own.generation + 1,
                ..own
            }
        ),
        Err(STATUS_INVALID_HANDLE)
    );
    let wrong = pm.try_reserve_handle_slot(pid).unwrap();
    pm.bind_reserved_handle(wrong, HandleObject::Thread(main_tid), 0)
        .unwrap();
    assert_eq!(
        pm.commit_thread_activation_with_handle(plan, wrong),
        Err(STATUS_INVALID_HANDLE)
    );
    pm.cancel_bound_handle(wrong).unwrap();
    let extra = pm.try_reserve_handle_slot(pid).unwrap();
    pm.bind_reserved_handle(extra, HandleObject::Thread(tid), 0)
        .unwrap();
    assert_eq!(
        pm.commit_thread_activation_with_handle(plan, own),
        Err(STATUS_INVALID_PARAMETER)
    );
    pm.cancel_bound_handle(extra).unwrap();
    let visible = pm.insert_handle(pid, HandleObject::Thread(tid), 0).unwrap();
    assert_eq!(
        pm.commit_thread_activation_with_handle(plan, own),
        Err(STATUS_INVALID_PARAMETER)
    );
    pm.close_handle(pid, visible).unwrap();
    let (body, _) = pm.lookup_kernel_thread_by_id(tid).unwrap();
    assert_eq!(
        pm.commit_thread_activation_with_handle(plan, own),
        Err(STATUS_INVALID_PARAMETER)
    );
    pm.release_kernel_object_pointer(body).unwrap();
    assert_eq!(pm.thread_lifetime(tid), Some(lifetime));
    assert_eq!(pm.lookup_handle(pid, own.handle), None);
    pm.commit_thread_activation_with_handle(plan, own).unwrap();
    assert_ne!(pm.thread_lifetime(tid), Some(lifetime));
    assert_eq!(pm.lookup_handle(pid, own.handle), None);
    pm.publish_reserved_handle(own).unwrap();
    assert_eq!(
        pm.lookup_handle(pid, own.handle),
        Some(HandleObject::Thread(tid))
    );
}

#[test]
fn initialized_activation_exempts_only_its_exact_creation_handle() {
    exact_creation_handle_activation(false);
}

#[test]
fn terminated_activation_exempts_only_its_exact_creation_handle() {
    exact_creation_handle_activation(true);
}

#[test]
fn stale_creation_handle_cannot_exempt_a_reused_bound_slot() {
    let (mut pm, _, _, pid, _) = fixture();
    let tid = pm.create_dormant_thread(pid).unwrap();
    let plan = pm
        .prepare_thread_activation(tid, 0x6000, 0, false, 0x7000, 123, false)
        .unwrap();
    let stale = pm.try_reserve_handle_slot(pid).unwrap();
    pm.bind_reserved_handle(stale, HandleObject::Thread(tid), 0)
        .unwrap();
    pm.cancel_bound_handle(stale).unwrap();
    let current = pm.try_reserve_handle_slot(pid).unwrap();
    assert_eq!(stale.handle, current.handle);
    assert_ne!(stale.generation, current.generation);
    pm.bind_reserved_handle(current, HandleObject::Thread(tid), 0)
        .unwrap();
    assert_eq!(
        pm.commit_thread_activation_with_handle(plan, stale),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(pm.thread(tid).unwrap().state, ThreadState::Initialized);
    pm.commit_thread_activation_with_handle(plan, current)
        .unwrap();
    pm.publish_reserved_handle(current).unwrap();
}

#[test]
fn terminated_creation_handle_owner_cannot_authorize_activation() {
    let (mut pm, _, _, pid, _) = fixture();
    let tid = pm.create_dormant_thread(pid).unwrap();
    let plan = pm
        .prepare_thread_activation(tid, 0x6000, 0, false, 0x7000, 123, false)
        .unwrap();
    let system = pm.initial_system_identity().unwrap().process_id();
    let reservation = pm.try_reserve_handle_slot(system).unwrap();
    pm.bind_reserved_handle(reservation, HandleObject::Thread(tid), 0)
        .unwrap();
    pm.terminate_process(system, 0).unwrap();
    assert_eq!(
        pm.commit_thread_activation_with_handle(plan, reservation),
        Err(crate::STATUS_PROCESS_IS_TERMINATING)
    );
    assert_eq!(pm.thread(tid).unwrap().state, ThreadState::Initialized);
    pm.cancel_bound_handle(reservation).unwrap();
    pm.commit_thread_activation(plan).unwrap();
}

#[test]
fn native_ps_close_releases_one_visible_table_reference_and_returns_real_completion() {
    let (mut pm, user, _, pid, tid) = fixture();
    let handle = pm
        .insert_handle(pid, HandleObject::Thread(tid), 0x400)
        .unwrap();
    pm.set_handle_flags(
        pid,
        handle,
        HandleFlags {
            inherit: true,
            protect_from_close: false,
        },
    )
    .unwrap();
    let mut pointer = pm
        .reference_native_ps_handle(user, u64::from(handle), None, 0)
        .unwrap();
    let completion = pm
        .close_native_ps_handle(user, u64::from(handle) | 3)
        .unwrap();
    assert_eq!(completion.table_owner(), pid);
    assert_eq!(completion.object(), HandleObject::Thread(tid));
    assert_eq!(completion.target_process(), pid);
    assert_eq!(
        completion.information(),
        NativeHandleInformation {
            attributes: OBJ_INHERIT,
            granted_access: Some(0x400)
        }
    );
    assert_eq!(completion.into_object(), HandleObject::Thread(tid));
    assert_eq!(pm.handle_count(pid), 0);
    assert_eq!(counts(&pm, pid, tid), (0, 1));
    assert_eq!(
        pm.close_native_ps_handle(user, u64::from(handle))
            .unwrap_err(),
        NativePsCloseError::Status(STATUS_INVALID_HANDLE)
    );
    pointer.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid), (0, 0));
}

#[test]
fn close_protection_returns_user_status_or_explicit_kernel_bugcheck_without_mutation() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let handle = pm
        .insert_handle(pid, HandleObject::Process(pid), 0)
        .unwrap();
    pm.set_handle_flags(
        pid,
        handle,
        HandleFlags {
            inherit: false,
            protect_from_close: true,
        },
    )
    .unwrap();
    assert_eq!(
        pm.close_native_ps_handle(user, u64::from(handle))
            .unwrap_err(),
        NativePsCloseError::Status(crate::STATUS_HANDLE_NOT_CLOSABLE)
    );
    assert_eq!(
        pm.close_native_ps_handle(kernel, u64::from(handle) | 1)
            .unwrap_err(),
        NativePsCloseError::BugCheck {
            code: INVALID_KERNEL_HANDLE_BUGCHECK,
            parameters: [u64::from(handle) | 1, 0, 0, 0]
        }
    );
    assert_eq!(
        pm.lookup_handle(pid, handle),
        Some(HandleObject::Process(pid))
    );
    assert!(pm.handle_flags(pid, handle).unwrap().protect_from_close);
    assert_eq!(counts(&pm, pid, tid), (0, 0));
    let system = pm.initial_system_identity().unwrap().process_id();
    let kernel_handle = pm
        .insert_handle(system, HandleObject::Thread(tid), 0)
        .unwrap();
    pm.set_handle_flags(
        system,
        kernel_handle,
        HandleFlags {
            inherit: false,
            protect_from_close: true,
        },
    )
    .unwrap();
    assert_eq!(
        pm.close_native_ps_handle(kernel, KERNEL_HANDLE_TAG | u64::from(kernel_handle) | 2)
            .unwrap_err(),
        NativePsCloseError::BugCheck {
            code: INVALID_KERNEL_HANDLE_BUGCHECK,
            parameters: [u64::from(kernel_handle) | 2, 0, 0, 0]
        }
    );
    assert_eq!(
        pm.lookup_handle(system, kernel_handle),
        Some(HandleObject::Thread(tid))
    );
}

#[test]
fn native_close_resolves_only_one_process_or_system_table_even_for_colliding_values() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let system = pm.initial_system_identity().unwrap().process_id();
    let local = pm.insert_handle(pid, HandleObject::Thread(tid), 0).unwrap();
    let global = pm
        .insert_handle(system, HandleObject::Process(pid), 0)
        .unwrap();
    assert_eq!(local, global);
    let tagged = KERNEL_HANDLE_TAG | u64::from(global);
    assert_eq!(
        pm.close_native_ps_handle(user, tagged).unwrap_err(),
        NativePsCloseError::Status(STATUS_INVALID_HANDLE)
    );
    let completion = pm.close_native_ps_handle(kernel, tagged).unwrap();
    assert_eq!(completion.table_owner(), system);
    assert_eq!(completion.object(), HandleObject::Process(pid));
    assert_eq!(
        pm.lookup_handle(pid, local),
        Some(HandleObject::Thread(tid))
    );
    assert_eq!(
        pm.close_native_ps_handle(kernel, tagged).unwrap_err(),
        NativePsCloseError::Status(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        pm.lookup_handle(pid, local),
        Some(HandleObject::Thread(tid))
    );
    let completion = pm.close_native_ps_handle(kernel, u64::from(local)).unwrap();
    assert_eq!(completion.table_owner(), pid);
    assert_eq!(completion.object(), HandleObject::Thread(tid));
}

#[test]
fn native_ps_close_never_claims_other_object_families_or_pseudo_handles() {
    let (mut pm, user, kernel, pid, _) = fixture();
    for object in [
        HandleObject::Opaque(0x7ff0_0000),
        HandleObject::Token(pid),
        HandleObject::Event(nt_types::ObjectId(7)),
    ] {
        let handle = pm.insert_handle(pid, object, 0).unwrap();
        for caller in [user, kernel] {
            assert_eq!(
                pm.close_native_ps_handle(caller, u64::from(handle))
                    .unwrap_err(),
                NativePsCloseError::Status(STATUS_OBJECT_TYPE_MISMATCH)
            );
        }
        assert_eq!(pm.lookup_handle(pid, handle), Some(object));
    }
    let before = pm.handle_count(pid);
    for value in [u64::MAX, u64::MAX - 1, 0, 0x1_0000_0004, 0x8000_0004] {
        for caller in [user, kernel] {
            assert_eq!(
                pm.close_native_ps_handle(caller, value).unwrap_err(),
                NativePsCloseError::Status(STATUS_INVALID_HANDLE)
            );
        }
    }
    assert_eq!(pm.handle_count(pid), before);
}

#[test]
fn native_close_cannot_take_reserved_or_bound_publication_ownership() {
    let (mut pm, user, _, pid, _) = fixture();
    let reservation = pm.try_reserve_handle_slot(pid).unwrap();
    assert_eq!(
        pm.close_native_ps_handle(user, u64::from(reservation.handle))
            .unwrap_err(),
        NativePsCloseError::Status(STATUS_INVALID_HANDLE)
    );
    assert_eq!(pm.handle_reservation_count(pid), 1);
    pm.cancel_reserved_handle(reservation).unwrap();
    let mut pointer = pm
        .reference_native_ps_handle(user, u64::MAX, None, 0)
        .unwrap();
    let mut publication = pm
        .prepare_authorized_native_ps_handle(user, &pointer, 0, 0)
        .unwrap();
    pointer.release(&mut pm).unwrap();
    assert_eq!(
        pm.close_native_ps_handle(user, publication.value())
            .unwrap_err(),
        NativePsCloseError::Status(STATUS_INVALID_HANDLE)
    );
    assert_eq!(publication.phase(), NativePsHandlePublicationPhase::Bound);
    assert_eq!(
        pm.handle_object_reference_count(HandleObject::Process(pid)),
        1
    );
    publication.abort(&mut pm).unwrap();
}

#[test]
fn close_rejects_stale_or_exited_callers_and_preserves_remaining_table_ownership() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let (mut replacement, _, _, _, _) = fixture();
    let handle = pm
        .insert_handle(pid, HandleObject::Process(pid), 0)
        .unwrap();
    let other = replacement
        .insert_handle(pid, HandleObject::Process(pid), 0)
        .unwrap();
    assert_eq!(handle, other);
    assert_eq!(
        replacement
            .close_native_ps_handle(user, u64::from(handle))
            .unwrap_err(),
        NativePsCloseError::Status(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        replacement.lookup_handle(pid, other),
        Some(HandleObject::Process(pid))
    );
    pm.terminate_thread(tid, 0).unwrap();
    for caller in [user, kernel] {
        assert_eq!(
            pm.close_native_ps_handle(caller, u64::from(handle))
                .unwrap_err(),
            NativePsCloseError::Status(STATUS_INVALID_HANDLE)
        );
    }
    assert_eq!(
        pm.lookup_handle(pid, handle),
        Some(HandleObject::Process(pid))
    );
    assert_eq!(pm.take_any_handle(pid), Some(HandleObject::Process(pid)));
}

#[test]
fn closing_terminated_target_releases_handle_without_faking_object_retirement() {
    let (mut pm, user, _, owner, _) = fixture();
    let pid = pm.create_process("target", None, None);
    let tid = pm.create_thread(pid, 0x7000, 0, false).unwrap();
    let handle = pm
        .insert_handle(owner, HandleObject::Process(pid), 0)
        .unwrap();
    pm.terminate_process(pid, 0).unwrap();
    assert!(!pm.process_object_delete_ready(pid));
    let completion = pm.close_native_ps_handle(user, u64::from(handle)).unwrap();
    assert_eq!(completion.target_process(), pid);
    assert!(pm.process(pid).is_some());
    assert!(pm.thread(tid).is_some());
    assert!(pm.process_object_delete_ready(pid));
    assert!(pm.delete_process_object_if_unreferenced(pid).is_some());
}

#[test]
fn generic_native_close_returns_each_removed_object_to_its_host_owner() {
    let (mut pm, user, _, pid, tid) = fixture();
    let token = nt_security::TokenId::from_raw(22).unwrap();
    let debug = pm.create_debug_object(0).unwrap();
    let job = pm.create_job(0).unwrap();
    let objects = [
        HandleObject::Process(pid),
        HandleObject::Thread(tid),
        HandleObject::Section(7),
        HandleObject::Event(nt_types::ObjectId(8)),
        HandleObject::File(9),
        HandleObject::RoutedFile {
            file_id: 10,
            device_id: 11,
        },
        HandleObject::DiskFile {
            first_cluster: 12,
            size: 13,
            object_id: 14,
        },
        HandleObject::OverlayFile(17),
        HandleObject::IoCompletion(18),
        HandleObject::RegistryKey(19),
        HandleObject::ObjectDirectory(20),
        HandleObject::Token(pid),
        HandleObject::TokenObject(token),
        HandleObject::DebugObject(debug),
        HandleObject::Job(job),
        HandleObject::Opaque(21),
    ];
    for (index, object) in objects.into_iter().enumerate() {
        let handle = pm.insert_handle(pid, object, 0x200 + index as u32).unwrap();
        pm.set_handle_flags(
            pid,
            handle,
            HandleFlags {
                inherit: true,
                protect_from_close: false,
            },
        )
        .unwrap();
        let target = pm.inspect_native_close_target(user, u64::from(handle) | 3).unwrap();
        assert_eq!(target.table_owner(), pid);
        assert_eq!(target.handle(), handle);
        assert_eq!(target.object(), object);
        assert_eq!(
            target.information(),
            NativeHandleInformation {
                attributes: OBJ_INHERIT,
                granted_access: Some(0x200 + index as u32),
            }
        );
        let completion = pm.close_native_handle(user, u64::from(handle) | 3).unwrap();
        assert_eq!(completion.table_owner(), pid);
        assert_eq!(completion.handle(), handle);
        assert_eq!(completion.object(), object);
        assert_eq!(completion.information(), target.information());
        assert_eq!(completion.into_object(), object);
        assert_eq!(pm.lookup_handle(pid, handle), None);
    }
}

#[test]
fn generic_native_close_uses_only_the_authenticated_native_table() {
    let (mut pm, user, kernel, pid, _) = fixture();
    let system = pm.initial_system_identity().unwrap().process_id();
    let local = pm.insert_handle(pid, HandleObject::File(31), 0).unwrap();
    let global = pm
        .insert_handle(system, HandleObject::RegistryKey(32), 0)
        .unwrap();
    assert_eq!(local, global);
    let tagged = KERNEL_HANDLE_TAG | u64::from(global);
    assert_eq!(
        pm.inspect_native_close_target(user, tagged),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        pm.close_native_handle(user, tagged).unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        pm.close_native_handle(kernel, tagged | 2)
            .unwrap()
            .into_object(),
        HandleObject::RegistryKey(32)
    );
    assert_eq!(pm.lookup_handle(pid, local), Some(HandleObject::File(31)));
    assert_eq!(
        pm.close_native_handle(kernel, u64::from(local))
            .unwrap()
            .into_object(),
        HandleObject::File(31)
    );
}

#[test]
fn generic_native_close_protects_any_object_type_without_mutation() {
    let (mut pm, user, kernel, pid, _) = fixture();
    let handle = pm.insert_handle(pid, HandleObject::File(41), 0).unwrap();
    pm.set_handle_flags(
        pid,
        handle,
        HandleFlags {
            inherit: false,
            protect_from_close: true,
        },
    )
    .unwrap();
    assert_eq!(
        pm.close_native_handle(user, u64::from(handle)).unwrap_err(),
        NativeCloseError::Status(crate::STATUS_HANDLE_NOT_CLOSABLE)
    );
    assert_eq!(
        pm.close_native_handle(kernel, u64::from(handle) | 1)
            .unwrap_err(),
        NativeCloseError::BugCheck {
            code: INVALID_KERNEL_HANDLE_BUGCHECK,
            parameters: [u64::from(handle) | 1, 0, 0, 0],
        }
    );
    assert_eq!(pm.lookup_handle(pid, handle), Some(HandleObject::File(41)));
    let system = pm.initial_system_identity().unwrap().process_id();
    let global = pm
        .insert_handle(system, HandleObject::ObjectDirectory(42), 0)
        .unwrap();
    pm.set_handle_flags(
        system,
        global,
        HandleFlags {
            inherit: false,
            protect_from_close: true,
        },
    )
    .unwrap();
    assert_eq!(
        pm.close_native_handle(kernel, KERNEL_HANDLE_TAG | u64::from(global) | 2)
            .unwrap_err(),
        NativeCloseError::BugCheck {
            code: INVALID_KERNEL_HANDLE_BUGCHECK,
            parameters: [u64::from(global) | 2, 0, 0, 0],
        }
    );
    assert_eq!(
        pm.lookup_handle(system, global),
        Some(HandleObject::ObjectDirectory(42))
    );
}

#[test]
fn generic_native_close_rejects_pseudo_reserved_bound_stale_and_foreign_slots() {
    let (mut pm, user, _, pid, _) = fixture();
    for value in [u64::MAX, u64::MAX - 1, 0, 0x1_0000_0004, 0x8000_0004] {
        assert_eq!(
            pm.close_native_handle(user, value).unwrap_err(),
            NativeCloseError::Status(STATUS_INVALID_HANDLE)
        );
    }
    let reservation = pm.try_reserve_handle_slot(pid).unwrap();
    assert_eq!(
        pm.close_native_handle(user, u64::from(reservation.handle))
            .unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE)
    );
    pm.bind_reserved_handle(reservation, HandleObject::File(51), 0)
        .unwrap();
    assert_eq!(
        pm.close_native_handle(user, u64::from(reservation.handle))
            .unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE)
    );
    pm.cancel_bound_handle(reservation).unwrap();
    let handle = pm.insert_handle(pid, HandleObject::File(52), 0).unwrap();
    let (foreign, foreign_user, _, _, _) = fixture();
    assert_eq!(
        foreign.inspect_native_close_target(user, u64::from(handle)),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        pm.inspect_native_close_target(foreign_user, u64::from(handle)),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(pm.lookup_handle(pid, handle), Some(HandleObject::File(52)));
    assert_eq!(
        pm.close_native_handle(user, u64::from(handle))
            .unwrap()
            .into_object(),
        HandleObject::File(52)
    );
    assert_eq!(
        pm.close_native_handle(user, u64::from(handle)).unwrap_err(),
        NativeCloseError::Status(STATUS_INVALID_HANDLE)
    );
}

#[test]
fn generic_native_close_removes_only_one_alias_and_reused_slot_is_a_new_reference() {
    let (mut pm, user, _, pid, _) = fixture();
    let object = HandleObject::ObjectDirectory(61);
    let first = pm.insert_handle(pid, object, 0).unwrap();
    let second = pm.insert_handle(pid, object, 0).unwrap();
    assert_ne!(first, second);
    assert_eq!(
        pm.close_native_handle(user, u64::from(first))
            .unwrap()
            .into_object(),
        object
    );
    assert_eq!(pm.lookup_handle(pid, second), Some(object));
    let reused = pm.insert_handle(pid, HandleObject::File(62), 0).unwrap();
    assert_eq!(reused, first);
    assert_eq!(
        pm.close_native_handle(user, u64::from(second))
            .unwrap()
            .into_object(),
        object
    );
    assert_eq!(pm.lookup_handle(pid, reused), Some(HandleObject::File(62)));
}

#[test]
fn typed_close_mismatches_remain_non_mutating_after_generic_refactor() {
    let (mut pm, user, _, pid, _) = fixture();
    let handle = pm.insert_handle(pid, HandleObject::File(71), 0).unwrap();
    for error in [
        pm.close_native_ps_handle(user, u64::from(handle)).unwrap_err(),
        pm.close_native_registry_key_handle(user, u64::from(handle))
            .unwrap_err(),
        pm.close_native_object_directory_handle(user, u64::from(handle))
            .unwrap_err(),
    ] {
        assert_eq!(
            error,
            NativeCloseError::Status(STATUS_OBJECT_TYPE_MISMATCH)
        );
        assert_eq!(pm.lookup_handle(pid, handle), Some(HandleObject::File(71)));
    }
    for pseudo in [u64::MAX, u64::MAX - 1] {
        assert_eq!(
            pm.close_native_registry_key_handle(user, pseudo).unwrap_err(),
            NativeCloseError::Status(STATUS_INVALID_HANDLE)
        );
        assert_eq!(
            pm.close_native_object_directory_handle(user, pseudo)
                .unwrap_err(),
            NativeCloseError::Status(STATUS_INVALID_HANDLE)
        );
    }
}

#[test]
fn kernel_open_by_pointer_publishes_system_handle_and_keeps_pointer_owner_separate() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let system = pm.initial_system_identity().unwrap().process_id();
    assert_eq!(
        pm.reference_native_ps_body(user, 0x3000, None).unwrap_err(),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(
        pm.reference_native_ps_body(kernel, 0x3000, Some(PsHandleType::Thread)).unwrap_err(),
        STATUS_OBJECT_TYPE_MISMATCH
    );
    assert_eq!(
        pm.reference_native_ps_body(kernel, 0x5000, None).unwrap_err(),
        STATUS_OBJECT_TYPE_MISMATCH
    );
    assert_eq!(counts(&pm, pid, tid), (0, 0), "refusals take no reference");

    let mut process = pm.reference_native_ps_body(kernel, 0x3000, Some(PsHandleType::Process)).unwrap();
    assert_eq!(process.object(), HandleObject::Process(pid));
    let handle = pm
        .insert_authorized_native_ps_handle(kernel, &process, crate::PROCESS_ALL_ACCESS, OBJ_KERNEL_HANDLE)
        .unwrap();
    assert_ne!(handle & KERNEL_HANDLE_TAG, 0);
    let raw = (handle & !KERNEL_HANDLE_TAG) as Handle;
    assert_eq!(pm.lookup_handle(system, raw), Some(HandleObject::Process(pid)));
    process.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid).0, 0, "publication does not consume the pointer owner");
    assert_eq!(pm.lookup_handle(system, raw), Some(HandleObject::Process(pid)));

    let mut thread = pm.reference_native_ps_body(kernel, 0x4000, None).unwrap();
    assert_eq!(thread.object(), HandleObject::Thread(tid));
    thread.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, pid, tid).1, 0);
}

#[test]
fn kernel_handle_from_pointer_names_the_exact_process_to_terminate() {
    let (mut pm, user, kernel, pid, tid) = fixture();
    let mut process = pm.reference_native_ps_body(kernel, 0x3000, Some(PsHandleType::Process)).unwrap();
    let handle = pm
        .insert_authorized_native_ps_handle(kernel, &process, crate::PROCESS_ALL_ACCESS, OBJ_KERNEL_HANDLE)
        .unwrap();
    process.release(&mut pm).unwrap();
    // A UserMode caller cannot decode System's kernel handle.
    assert!(pm.reference_native_ps_handle(user, handle, Some(PsHandleType::Process), crate::PROCESS_TERMINATE).is_err());
    assert_eq!(
        pm.reference_native_ps_handle(kernel, handle, Some(PsHandleType::Thread), 0).unwrap_err(),
        STATUS_OBJECT_TYPE_MISMATCH
    );
    let mut target = pm
        .reference_native_ps_handle(kernel, handle, Some(PsHandleType::Process), crate::PROCESS_TERMINATE)
        .unwrap();
    assert_eq!(target.object(), HandleObject::Process(pid));
    target.release(&mut pm).unwrap();
    pm.terminate_process_at(pid, 0, 1).unwrap();
    assert!(pm.is_process_signaled(pid));
    assert_eq!(pm.kernel_thread_state(0x4000).unwrap().terminating, true);
    assert_eq!(counts(&pm, pid, tid), (0, 0));
}
