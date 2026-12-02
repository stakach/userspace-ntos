use super::*;

fn fixture() -> (ProcessManager, NativeHandleCaller) {
    let mut pm = ProcessManager::new();
    let system_pid = pm.create_process("System", None, None);
    let system_tid = pm.create_thread(system_pid, 0, 0, true).unwrap();
    pm.designate_initial_system(system_pid, system_tid).unwrap();
    assert!(pm.publish_process_kernel_object(system_pid, 0x1000));
    assert!(pm.publish_thread_kernel_object(system_tid, 0x2000));
    let pid = pm.create_process("requestor", None, None);
    let tid = pm.create_thread(pid, 0x5000, 0, false).unwrap();
    assert!(pm.publish_process_kernel_object(pid, 0x3000));
    assert!(pm.publish_thread_kernel_object(tid, 0x4000));
    let caller = pm
        .capture_native_handle_caller(pm.thread_lifetime(tid).unwrap(), AccessMode::KernelMode)
        .unwrap();
    (pm, caller)
}

fn counts(pm: &ProcessManager, caller: NativeHandleCaller) -> (u32, u32) {
    let lifetime = caller.original_thread();
    (
        pm.process(lifetime.process_id())
            .unwrap()
            .kernel_pointer_references,
        pm.thread(lifetime.thread_id())
            .unwrap()
            .kernel_pointer_references,
    )
}

#[test]
fn original_thread_and_process_are_retained_and_released_atomically() {
    let (mut pm, caller) = fixture();
    let mut owner = pm.reference_native_requestor(caller).unwrap();
    assert_eq!(owner.thread_lifetime(), caller.original_thread());
    assert_eq!(owner.process_body(), Some(0x3000));
    assert_eq!(owner.thread_body(), Some(0x4000));
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(owner.validate(&pm), Ok(()));
    assert_eq!(counts(&pm, caller), (1, 1));
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
    assert!(!owner.is_held());
    assert_eq!(owner.process_body(), None);
    assert_eq!(owner.thread_body(), None);
    assert_eq!(owner.validate(&pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(owner.release(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(counts(&pm, caller), (0, 0));
}

#[test]
fn absent_or_null_either_body_never_takes_first_reference() {
    for missing_thread in [false, true] {
        for missing in [None, Some(0)] {
            let (mut pm, caller) = fixture();
            let lifetime = caller.original_thread();
            if missing_thread {
                pm.threads
                    .get_mut(&lifetime.thread_id())
                    .unwrap()
                    .kernel_thread_object = missing;
            } else {
                pm.processes
                    .get_mut(&lifetime.process_id())
                    .unwrap()
                    .kernel_process_object = missing;
            }
            assert_eq!(
                pm.reference_native_requestor(caller).unwrap_err(),
                STATUS_INVALID_HANDLE
            );
            assert_eq!(counts(&pm, caller), (0, 0));
        }
    }
}

#[test]
fn either_counter_overflow_preserves_both_counts() {
    for overflow_thread in [false, true] {
        let (mut pm, caller) = fixture();
        let lifetime = caller.original_thread();
        if overflow_thread {
            pm.threads
                .get_mut(&lifetime.thread_id())
                .unwrap()
                .kernel_pointer_references = u32::MAX;
        } else {
            pm.processes
                .get_mut(&lifetime.process_id())
                .unwrap()
                .kernel_pointer_references = u32::MAX;
        }
        let before = counts(&pm, caller);
        assert_eq!(
            pm.reference_native_requestor(caller).unwrap_err(),
            crate::STATUS_INSUFFICIENT_RESOURCES
        );
        assert_eq!(counts(&pm, caller), before);
    }
}

#[test]
fn foreign_manager_and_user_mode_cannot_capture_or_release_pair() {
    let (mut pm, caller) = fixture();
    let (mut foreign, foreign_caller) = fixture();
    assert_eq!(
        foreign.reference_native_requestor(caller).unwrap_err(),
        STATUS_INVALID_HANDLE
    );
    let user = pm
        .capture_native_handle_caller(caller.original_thread(), AccessMode::UserMode)
        .unwrap();
    assert_eq!(
        pm.reference_native_requestor(user).unwrap_err(),
        STATUS_ACCESS_DENIED
    );
    let mut owner = pm.reference_native_requestor(caller).unwrap();
    assert_eq!(owner.validate(&foreign), Err(STATUS_INVALID_HANDLE));
    assert_eq!(owner.release(&mut foreign), Err(STATUS_INVALID_HANDLE));
    assert!(owner.is_held());
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(counts(&foreign, foreign_caller), (0, 0));
    owner.release(&mut pm).unwrap();
}

#[test]
fn authenticated_user_syscall_retains_exact_requestor_without_kernel_authority() {
    let (mut pm, kernel) = fixture();
    let user = pm
        .capture_native_handle_caller(kernel.original_thread(), AccessMode::UserMode)
        .unwrap();
    assert_eq!(pm.reference_native_requestor(user).unwrap_err(), STATUS_ACCESS_DENIED);
    let (mut foreign, _) = fixture();
    assert_eq!(foreign.reference_native_syscall_requestor(user).unwrap_err(), STATUS_INVALID_HANDLE);
    let mut owner = pm.reference_native_syscall_requestor(user)
        .expect("a user-mode directory syscall owns its original process and thread until reply");
    assert_eq!(owner.thread_lifetime(), user.original_thread());
    assert_eq!(counts(&pm, user), (1, 1));
    assert_eq!(owner.validate(&pm), Ok(()));
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, user), (0, 0));
}

#[test]
fn authenticated_user_irp_retains_its_requestor_without_kernel_handle_authority() {
    let (mut pm, kernel) = fixture();
    let user = pm.capture_native_handle_caller(
        kernel.original_thread(), AccessMode::UserMode,
    ).unwrap();
    assert_eq!(pm.reference_native_requestor(user).unwrap_err(), STATUS_ACCESS_DENIED);
    let (mut foreign, _) = fixture();
    assert_eq!(foreign.reference_native_irp_requestor(user).unwrap_err(), STATUS_INVALID_HANDLE);

    let mut owner = pm.reference_native_irp_requestor(user)
        .expect("an authenticated user IRP retains its original requestor");
    assert_eq!(owner.apc_environment(), 0);
    assert_eq!(owner.thread_body(), Some(0x4000));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 0), Ok(Some(0x3000)));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 1), Ok(Some(0x3000)));
    assert_eq!(counts(&pm, user), (1, 1));
    pm.terminate_thread(user.original_thread().thread_id(), 0).unwrap();
    assert_eq!(pm.reference_native_irp_requestor(user).unwrap_err(), STATUS_INVALID_HANDLE);
    assert_eq!(counts(&pm, user), (1, 1));
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, user), (0, 0));
}

#[test]
fn release_validates_both_bodies_before_changing_either_count() {
    for changed_thread in [false, true] {
        let (mut pm, caller) = fixture();
        let mut owner = pm.reference_native_requestor(caller).unwrap();
        let lifetime = caller.original_thread();
        if changed_thread {
            pm.threads
                .get_mut(&lifetime.thread_id())
                .unwrap()
                .kernel_thread_object = Some(0x9000);
        } else {
            pm.processes
                .get_mut(&lifetime.process_id())
                .unwrap()
                .kernel_process_object = Some(0x9000);
        }
        assert_eq!(owner.validate(&pm), Err(STATUS_INVALID_HANDLE));
        assert_eq!(owner.release(&mut pm), Err(STATUS_INVALID_HANDLE));
        assert_eq!(counts(&pm, caller), (1, 1));
        assert!(owner.is_held());
        if changed_thread {
            pm.threads
                .get_mut(&lifetime.thread_id())
                .unwrap()
                .kernel_thread_object = Some(0x4000);
        } else {
            pm.processes
                .get_mut(&lifetime.process_id())
                .unwrap()
                .kernel_process_object = Some(0x3000);
        }
        owner.release(&mut pm).unwrap();
        assert_eq!(counts(&pm, caller), (0, 0));
    }
}

#[test]
fn release_checks_both_floors_before_mutating_pair() {
    for depleted_thread in [false, true] {
        let (mut pm, caller) = fixture();
        let mut owner = pm.reference_native_requestor(caller).unwrap();
        let lifetime = caller.original_thread();
        if depleted_thread {
            pm.threads
                .get_mut(&lifetime.thread_id())
                .unwrap()
                .kernel_pointer_references = 0;
        } else {
            pm.processes
                .get_mut(&lifetime.process_id())
                .unwrap()
                .kernel_pointer_references = 0;
        }
        let before = counts(&pm, caller);
        assert_eq!(owner.validate(&pm), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(counts(&pm, caller), before);
        assert_eq!(owner.release(&mut pm), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(counts(&pm, caller), before);
        assert!(owner.is_held());
        if depleted_thread {
            pm.threads
                .get_mut(&lifetime.thread_id())
                .unwrap()
                .kernel_pointer_references = 1;
        } else {
            pm.processes
                .get_mut(&lifetime.process_id())
                .unwrap()
                .kernel_pointer_references = 1;
        }
        owner.release(&mut pm).unwrap();
    }
}

#[test]
fn initial_system_pair_preserves_both_bootstrap_floors() {
    let (mut pm, _) = fixture();
    let identity = pm.initial_system_identity().unwrap();
    let caller = pm
        .capture_native_handle_caller(identity.thread(), AccessMode::KernelMode)
        .unwrap();
    let before = counts(&pm, caller);
    let mut owner = pm.reference_native_requestor(caller).unwrap();
    assert_eq!(owner.process_body(), Some(0x1000));
    assert_eq!(owner.thread_body(), Some(0x2000));
    assert_eq!(counts(&pm, caller), (before.0 + 1, before.1 + 1));
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), before);
    assert!(pm.validate_initial_system_caller(identity));
}

#[test]
fn exited_thread_remains_releasable_but_cannot_reactivate_while_pair_held() {
    let (mut pm, caller) = fixture();
    pm.create_thread(caller.original_thread().process_id(), 0x5100, 0, false)
        .unwrap();
    let mut owner = pm.reference_native_requestor(caller).unwrap();
    let tid = caller.original_thread().thread_id();
    pm.terminate_thread(tid, 0).unwrap();
    assert_eq!(owner.validate(&pm), Ok(()));
    assert!(pm.reference_native_requestor(caller).is_err());
    assert!(!pm.can_reclaim_thread(tid));
    assert!(pm
        .prepare_thread_activation(tid, 0x6000, 0, false, 0x7000, 123, false)
        .is_err());
    owner.release(&mut pm).unwrap();
    let plan = pm
        .prepare_thread_activation(tid, 0x6000, 0, false, 0x7000, 123, false)
        .unwrap();
    pm.commit_thread_activation(plan).unwrap();
    assert_ne!(pm.thread_lifetime(tid), Some(caller.original_thread()));
    assert_eq!(pm.thread_kernel_object(tid), Some(0x4000));
    assert!(pm.reference_native_requestor(caller).is_err());
    let current = pm
        .capture_native_handle_caller(pm.thread_lifetime(tid).unwrap(), AccessMode::KernelMode)
        .unwrap();
    let mut replacement = pm.reference_native_requestor(current).unwrap();
    assert!(owner.release(&mut pm).is_err());
    assert_eq!(counts(&pm, current), (1, 1));
    replacement.release(&mut pm).unwrap();
}

#[test]
fn pair_blocks_process_deletion_until_both_owners_return() {
    let (mut pm, caller) = fixture();
    let mut owner = pm.reference_native_requestor(caller).unwrap();
    let pid = caller.original_thread().process_id();
    pm.terminate_process(pid, 0).unwrap();
    assert_eq!(owner.validate(&pm), Ok(()));
    assert!(!pm.process_object_delete_ready(pid));
    assert!(pm.abort_process_creation(pid).is_none());
    owner.release(&mut pm).unwrap();
    assert!(pm.abort_process_creation(pid).is_some());
}

#[test]
fn retained_pair_validation_survives_manager_move_and_bootstrap_root_release() {
    let (mut pm, caller) = fixture();
    let mut owner = pm.reference_native_requestor(caller).unwrap();
    let identity = pm.initial_system_identity().unwrap();
    pm.release_initial_system_references(identity).unwrap();
    assert!(pm.validate_native_handle_caller(caller).is_err());
    let mut moved = pm;
    assert_eq!(owner.validate(&moved), Ok(()));
    assert_eq!(counts(&moved, caller), (1, 1));
    owner.release(&mut moved).unwrap();
    assert_eq!(counts(&moved, caller), (0, 0));
}

#[test]
fn irp_requestor_retains_original_thread_and_both_apc_processes_until_separate_release() {
    let (mut pm, caller) = fixture();
    let attached_pid = pm.create_process("attached", None, None);
    assert!(pm.publish_process_kernel_object(attached_pid, 0x5000));
    let attached = pm.attach_native_handle_caller(caller, attached_pid).unwrap();
    let mut owner = pm.reference_native_irp_requestor(attached).unwrap();
    assert_eq!(owner.apc_environment(), 1);
    assert_eq!(owner.thread_body(), Some(0x4000));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 0), Ok(Some(0x3000)));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 1), Ok(Some(0x5000)));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 2), Ok(None));
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 1);
    assert_eq!(owner.validate(&pm), Ok(()));

    // The caller can detach or exit after capture; both identities stay owned by this IRP.
    pm.terminate_thread(caller.original_thread().thread_id(), 0).unwrap();
    assert_eq!(owner.validate(&pm), Ok(()));
    assert!(!pm.can_reclaim_thread(caller.original_thread().thread_id()));
    assert_eq!(pm.process_object_delete_blockers(attached_pid).unwrap()
        .process_kernel_pointer_references, 1);
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 0);
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 1), Err(STATUS_INVALID_HANDLE));
}

#[test]
fn irp_requestor_attached_identity_is_generation_checked_and_release_is_atomic() {
    let (mut pm, caller) = fixture();
    let attached_pid = pm.create_process("attached", None, None);
    assert!(pm.publish_process_kernel_object(attached_pid, 0x5000));
    let attached = pm.attach_native_handle_caller(caller, attached_pid).unwrap();
    let mut owner = pm.reference_native_irp_requestor(attached).unwrap();
    let original_counts = counts(&pm, caller);
    pm.processes.get_mut(&attached_pid).unwrap().creation_sequence += 1;
    assert_eq!(owner.validate(&pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 1), Err(STATUS_INVALID_HANDLE));
    assert_eq!(owner.release(&mut pm), Err(STATUS_INVALID_HANDLE));
    assert_eq!(counts(&pm, caller), original_counts);
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 1);
    pm.processes.get_mut(&attached_pid).unwrap().creation_sequence -= 1;
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 0);
}

#[test]
fn irp_requestor_same_process_attachment_shares_its_retained_process() {
    let (mut pm, caller) = fixture();
    let same = pm.attach_native_handle_caller(caller, caller.effective_process()).unwrap();
    let mut owner = pm.reference_native_irp_requestor(same).unwrap();
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 0), Ok(Some(0x3000)));
    assert_eq!(owner.checked_process_body_for_apc_environment(&pm, 1), Ok(Some(0x3000)));
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
    assert_eq!(owner.release(&mut pm), Err(STATUS_INVALID_HANDLE));
}

#[test]
fn irp_requestor_attached_preflight_and_release_never_partially_change_counts() {
    let (mut pm, caller) = fixture();
    let attached_pid = pm.create_process("attached", None, None);
    assert!(pm.publish_process_kernel_object(attached_pid, 0x5000));
    let attached = pm.attach_native_handle_caller(caller, attached_pid).unwrap();
    let user = pm.capture_native_handle_caller(caller.original_thread(), AccessMode::UserMode).unwrap();
    let mut user_owner = pm.reference_native_irp_requestor(user).unwrap();
    assert_eq!(counts(&pm, caller), (1, 1));
    user_owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
    pm.processes.get_mut(&attached_pid).unwrap().kernel_pointer_references = u32::MAX;
    assert_eq!(pm.reference_native_irp_requestor(attached).unwrap_err(),
        crate::STATUS_INSUFFICIENT_RESOURCES);
    assert_eq!(counts(&pm, caller), (0, 0));
    pm.processes.get_mut(&attached_pid).unwrap().kernel_pointer_references = 0;
    let mut owner = pm.reference_native_irp_requestor(attached).unwrap();
    let (mut foreign, _) = fixture();
    assert_eq!(owner.release(&mut foreign), Err(STATUS_INVALID_HANDLE));
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 1);
    pm.processes.get_mut(&attached_pid).unwrap().kernel_pointer_references = 0;
    assert_eq!(owner.release(&mut pm), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(counts(&pm, caller), (1, 1));
    pm.processes.get_mut(&attached_pid).unwrap().kernel_pointer_references = 1;
    owner.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 0);
}

#[test]
fn duplicate_irp_requestor_preserves_user_identity_without_kernel_authority() {
    let (mut pm, kernel) = fixture();
    let user = pm.capture_native_handle_caller(
        kernel.original_thread(), AccessMode::UserMode,
    ).unwrap();
    assert_eq!(pm.reference_native_requestor(user).unwrap_err(), STATUS_ACCESS_DENIED);
    let mut source = pm.reference_native_irp_requestor(user).unwrap();
    let mut target = pm.duplicate_native_irp_requestor(&source).unwrap();
    assert_eq!(target.thread_lifetime(), source.thread_lifetime());
    assert_eq!(target.thread_body(), source.thread_body());
    assert_eq!(target.apc_environment(), 0);
    assert_eq!(target.checked_process_body_for_apc_environment(&pm, 0), Ok(Some(0x3000)));
    assert_eq!(target.checked_process_body_for_apc_environment(&pm, 1), Ok(Some(0x3000)));
    assert_eq!(counts(&pm, user), (2, 2));
    source.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, user), (1, 1));
    assert_eq!(target.validate(&pm), Ok(()));
    target.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, user), (0, 0));
}

#[test]
fn duplicate_irp_requestor_owns_both_attached_processes_independently() {
    let (mut pm, caller) = fixture();
    let attached_pid = pm.create_process("attached", None, None);
    assert!(pm.publish_process_kernel_object(attached_pid, 0x5000));
    let attached = pm.attach_native_handle_caller(caller, attached_pid).unwrap();
    let mut source = pm.reference_native_irp_requestor(attached).unwrap();
    let mut target = pm.duplicate_native_irp_requestor(&source)
        .expect("a target IRP acquires its own reference from the retained source");
    assert_eq!(target.thread_lifetime(), source.thread_lifetime());
    assert_eq!(target.thread_body(), source.thread_body());
    assert_eq!(target.apc_environment(), 1);
    assert_eq!(target.checked_process_body_for_apc_environment(&pm, 0), Ok(Some(0x3000)));
    assert_eq!(target.checked_process_body_for_apc_environment(&pm, 1), Ok(Some(0x5000)));
    assert_eq!(counts(&pm, caller), (2, 2));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 2);

    source.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 1);
    assert_eq!(target.validate(&pm), Ok(()));
    target.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 0);
}

#[test]
fn duplicate_irp_requestor_can_forward_after_original_thread_exits_while_source_is_held() {
    let (mut pm, caller) = fixture();
    let mut source = pm.reference_native_irp_requestor(caller).unwrap();
    pm.terminate_thread(caller.original_thread().thread_id(), 0).unwrap();
    assert_eq!(source.validate(&pm), Ok(()));
    let mut target = pm.duplicate_native_irp_requestor(&source)
        .expect("a pending IRP keeps its original requestor across thread exit");
    assert_eq!(target.thread_lifetime(), source.thread_lifetime());
    assert_eq!(counts(&pm, caller), (2, 2));
    source.release(&mut pm).unwrap();
    assert_eq!(target.validate(&pm), Ok(()));
    target.release(&mut pm).unwrap();
    assert_eq!(counts(&pm, caller), (0, 0));
}

#[test]
fn duplicate_irp_requestor_refuses_foreign_stale_and_released_sources_without_partial_counts() {
    let (mut pm, caller) = fixture();
    let attached_pid = pm.create_process("attached", None, None);
    assert!(pm.publish_process_kernel_object(attached_pid, 0x5000));
    let attached = pm.attach_native_handle_caller(caller, attached_pid).unwrap();
    let mut source = pm.reference_native_irp_requestor(attached).unwrap();
    let (mut foreign, foreign_caller) = fixture();
    assert_eq!(foreign.duplicate_native_irp_requestor(&source).unwrap_err(), STATUS_INVALID_HANDLE);
    assert_eq!(counts(&foreign, foreign_caller), (0, 0));
    assert_eq!(counts(&pm, caller), (1, 1));

    pm.processes.get_mut(&attached_pid).unwrap().creation_sequence += 1;
    assert_eq!(pm.duplicate_native_irp_requestor(&source).unwrap_err(), STATUS_INVALID_HANDLE);
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 1);
    pm.processes.get_mut(&attached_pid).unwrap().creation_sequence -= 1;

    pm.processes.get_mut(&attached_pid).unwrap().kernel_pointer_references = u32::MAX;
    assert_eq!(pm.duplicate_native_irp_requestor(&source).unwrap_err(),
        crate::STATUS_INSUFFICIENT_RESOURCES);
    assert_eq!(counts(&pm, caller), (1, 1));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, u32::MAX);
    pm.processes.get_mut(&attached_pid).unwrap().kernel_pointer_references = 1;

    source.release(&mut pm).unwrap();
    pm.terminate_thread(caller.original_thread().thread_id(), 0).unwrap();
    assert_eq!(pm.duplicate_native_irp_requestor(&source).unwrap_err(), STATUS_INVALID_HANDLE);
    assert_eq!(counts(&pm, caller), (0, 0));
    assert_eq!(pm.process(attached_pid).unwrap().kernel_pointer_references, 0);
}
