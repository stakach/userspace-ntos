//! Initial-thread admission against the process's pre-created mechanism.

use super::*;

#[derive(Debug)]
pub(crate) struct PendingInitialThreadCreation {
    plan: nt_process::InitialThreadCreationPlan,
    progress: nt_user_host::initial_creation_progress::InitialCreationProgress,
    role_reservation: Option<PendingInitialThreadRole>,
    handle: Option<nt_process::HandleReservation>,
    bound: bool,
    origin: InitialCreationOrigin,
}

#[derive(Clone, Copy, Debug)]
struct PendingInitialThreadRole {
    token: nt_exe_image::execution_role::PendingInitialThreadToken,
    target: nt_exe_image::SpawnTarget,
    process: nt_memory_manager::ProcessIdentity,
}

pub(crate) type Binding = nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>;

#[derive(Clone, Copy, Debug)]
enum InitialCreationOrigin {
    Configured,
    Foreign(ForeignInitialCreation),
}

#[derive(Clone, Copy, Debug)]
struct ForeignInitialCreation {
    caller: Binding,
    handle_out: u64,
    client_id_out: u64,
    desired_access: u32,
    create_suspended: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InitialCreationDelivery {
    Queue,
    Direct,
    Abandoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessCalloutProgress {
    Ready,
    Suspended,
    RetryNoEffect,
}

/// The guest still owns its original NtCreateThread Call. The target runtime retains the Ps
/// plan; this row owns the source Reply while a different Win32k shared-page owner settles.
type InitialCreateRetry = nt_user_host::process_create_callout::InitialReplyRetry<HostedThreadRole>;
use nt_user_host::process_create_callout::InitialReplyRetryPhase as RetryPhase;

static mut INITIAL_CREATE_RETRIES: alloc::vec::Vec<InitialCreateRetry> = alloc::vec::Vec::new();

/// A parked source is not globally idle while this table still owns its exact Reply. Completed
/// and transferred rows leave the table in `redrive_retry_no_effect`; uncertainty stays fenced.
pub(crate) unsafe fn retained_initial_reply_pending() -> bool {
    (&*core::ptr::addr_of!(INITIAL_CREATE_RETRIES))
        .iter()
        .any(InitialCreateRetry::blocks_terminal_quiescence)
}

unsafe fn prepare_foreign_retry_slot(caller: Binding, target: Binding) -> Result<(), u32> {
    nt_user_host::process_create_callout::InitialThreadReplyOrigin::new(caller, target)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let rows = &mut *core::ptr::addr_of_mut!(INITIAL_CREATE_RETRIES);
    if rows.iter().any(|row| row.origin().source() == caller || row.origin().target() == target) {
        return Err(nt_process::STATUS_DEVICE_BUSY);
    }
    rows.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    if crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(())
}

unsafe fn park_foreign_retry(
    caller: Binding, target: Binding, cancellation: Option<u32>,
) -> Result<(), u32> {
    prepare_foreign_retry_slot(caller, target)?;
    let origin = nt_user_host::process_create_callout::InitialThreadReplyOrigin::new(caller, target)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let rows = &mut *core::ptr::addr_of_mut!(INITIAL_CREATE_RETRIES);
    let reply_cap = crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    // Record the exact process generations and Reply before rotating the root selector.
    rows.push(match cancellation {
        Some(status) => InitialCreateRetry::new_cancelling(origin, reply_cap, status),
        None => InitialCreateRetry::new(origin, reply_cap),
    }
        .expect("captured root Reply is valid"));
    if crate::service_sec_image::steal_main_reply() != Some(reply_cap) {
        // steal_main_reply returns None only when the selector was not rotated. Its commit
        // path does not return after an uncertain effect, so cancellation is still safe here.
        assert_eq!(crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed), reply_cap);
        rows.pop();
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(())
}

unsafe fn park_foreign_retry_no_effect(caller: Binding, target: Binding) -> Result<(), u32> {
    park_foreign_retry(caller, target, None)
}

unsafe fn park_foreign_retry_cancelling(
    caller: Binding, target: Binding, status: u32,
    prepared_park: crate::root_reply_park::RootReplyPark,
) {
    let origin = nt_user_host::process_create_callout::InitialThreadReplyOrigin::new(caller, target)
        .expect("preflighted initial source and target remain exact");
    let reply_cap = crate::REPLY_MAIN_SLOT.load(Ordering::Relaxed);
    let rows = &mut *core::ptr::addr_of_mut!(INITIAL_CREATE_RETRIES);
    rows.push(InitialCreateRetry::new_cancelling(origin, reply_cap, status)
        .expect("preflighted original Reply is valid"));
    // Capture has no native effect and runs in the same serialized root pass as preflight.
    // The exact Reply and cancellation row are retained before the selector rotates.
    prepared_park.commit();
}

/// The service loop consumes this marker before its ordinary STATUS_PENDING provider handoff.
pub(crate) unsafe fn take_retry_transferred(caller: Binding) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(INITIAL_CREATE_RETRIES);
    let Some(row) = rows.iter_mut().find(|row| row.origin().source() == caller)
    else { return false; };
    row.take_root_transfer(caller)
}

/// Advance at most one retained source Reply per flat root pass. The shared-page owner must
/// settle in the root loop; spinning here would prevent the very event that clears its fence.
pub(crate) unsafe fn redrive_retry_no_effect(handler: &mut ExecNtHandler) {
    let shared_page_busy = crate::service_sec_image::component_shared_publication_is_busy();
    let owner_epoch = crate::win32k_glue::pending_owner_epoch();
    let mut row = {
        let rows = &mut *core::ptr::addr_of_mut!(INITIAL_CREATE_RETRIES);
        let Some(index) = rows.iter().position(|row| row.can_redrive_while(
            row.origin().source(), row.origin().target(), shared_page_busy, owner_epoch,
        )) else { return; };
        rows.swap_remove(index)
    };
    let source = row.origin().source();
    let target = row.origin().target();
    // A numeric pid or TCB is insufficient: the retained Reply belongs to these two exact
    // process generations. An unproven disappearance fences the Reply instead of replaying it.
    if runtime(handler, source).is_none() || runtime(handler, target).is_none()
        || handler.capture_process_identity(source.pi) != Some(source.process)
        || handler.capture_process_identity(target.pi) != Some(target.process)
    {
        assert!(row.transition(RetryPhase::ReplyUncertain));
        (&mut *core::ptr::addr_of_mut!(INITIAL_CREATE_RETRIES)).push(row);
        return;
    }
    // Run immediate local steps through terminal reply in this pass. A blocked step stops the
    // bounded chain; the next root event wakes it after the shared-page owner can settle.
    for _ in 0..4 {
    let previous = row.phase();
    let next = match row.phase() {
        RetryPhase::AwaitingPage => {
            match capture_initial_win32k_client(handler, target) {
                Ok(client) => match create_win32_process_before_loader(handler, target, client) {
                    Ok(ProcessCalloutProgress::Ready) => RetryPhase::Finishing,
                    Ok(ProcessCalloutProgress::RetryNoEffect) => RetryPhase::AwaitingPage,
                    Ok(ProcessCalloutProgress::Suspended) =>
                        RetryPhase::SuspendedTransfer,
                    Err(status) if callout_may_retire(handler, target) => {
                        RetryPhase::Cancelling(status)
                    }
                    Err(_) => RetryPhase::ReplyUncertain,
                },
                Err(status) if status == nt_process::STATUS_DEVICE_BUSY => RetryPhase::AwaitingPage,
                Err(status) => {
                    RetryPhase::Cancelling(status)
                }
            }
        }
        RetryPhase::Cancelling(status) => {
            let result = cancel_creation(handler, target, status);
            match runtime(handler, target)
                .and_then(|owner| owner.initial_creation.try_borrow().ok()) {
                Some(slot) if slot.is_none() => RetryPhase::Replying(result),
                Some(_) => RetryPhase::Cancelling(status),
                None => RetryPhase::ReplyUncertain,
            }
        }
        RetryPhase::Finishing => {
            let status = handler.finish_foreign_initial_thread(target, InitialCreationDelivery::Direct);
            // Only retirement of the exact creation owner proves a terminal status. A
            // physical-start uncertainty can be retried through its dedicated resolver;
            // another non-busy error with retained ownership is fenced for inspection.
            let owner = match runtime(handler, target)
                .and_then(|owner| owner.initial_creation.try_borrow().ok()) {
                Some(slot) if slot.is_none() =>
                    nt_user_host::process_create_callout::InitialFinishOwner::Retired,
                Some(slot) => nt_user_host::process_create_callout::InitialFinishOwner::Retained(
                    slot.as_ref().expect("retained initial owner").progress.next_step(),
                ),
                None => nt_user_host::process_create_callout::InitialFinishOwner::Unknown,
            };
            match nt_user_host::process_create_callout::initial_finish_disposition(
                status, nt_process::STATUS_DEVICE_BUSY, owner,
            ) {
                nt_user_host::process_create_callout::InitialFinishDisposition::Redrive =>
                    RetryPhase::Finishing,
                nt_user_host::process_create_callout::InitialFinishDisposition::Reply =>
                    RetryPhase::Replying(status),
                nt_user_host::process_create_callout::InitialFinishDisposition::Fence =>
                    RetryPhase::ReplyUncertain,
            }
        }
        RetryPhase::SuspendedTransfer | RetryPhase::AwaitingOwnDispatch(_) => {
            match crate::service_sec_image::admit_retained_initial_win32k_dispatch(
                handler, row.origin(), row.reply_cap(),
            ) {
                crate::service_sec_image::RetainedInitialCalloutHandoff::Accepted => {
                    assert!(row.transition(RetryPhase::Transferred));
                    return;
                }
                crate::service_sec_image::RetainedInitialCalloutHandoff::RetryNoEffect =>
                    RetryPhase::SuspendedTransfer,
                crate::service_sec_image::RetainedInitialCalloutHandoff::AwaitOwnDispatch(epoch) =>
                    RetryPhase::AwaitingOwnDispatch(epoch),
                crate::service_sec_image::RetainedInitialCalloutHandoff::Retained =>
                    RetryPhase::ReplyUncertain,
            }
        }
        RetryPhase::Replying(status) => {
            if crate::service_sec_image::reply_retained_initial_creation(row.reply_cap(), status) {
                assert!(row.transition(RetryPhase::Complete));
                return;
            }
            RetryPhase::ReplyUncertain
        }
        RetryPhase::ReplyUncertain | RetryPhase::Transferred | RetryPhase::Complete =>
            RetryPhase::ReplyUncertain,
    };
    assert!(row.transition(next), "initial Reply phase transition must retain exact ownership");
    // A row waiting for its own dispatch re-evaluates only after the next publish or settle.
    if row.phase() == previous || matches!(row.phase(), RetryPhase::AwaitingOwnDispatch(_)) { break; }
    }
    (&mut *core::ptr::addr_of_mut!(INITIAL_CREATE_RETRIES)).push(row);
}

pub(crate) unsafe fn configured_retry_no_effect(handler: &ExecNtHandler, pi: usize, tcb: u64) -> bool {
    use nt_user_host::process_create_callout::ProcessCreateCalloutPhase;
    (&*handler.thread_runtime.table).entries.iter().filter_map(|slot| slot.owner())
        .any(|target| target.pi == pi && target.binding().tcb == tcb
            && target.initial_creation.try_borrow().is_ok_and(|slot| slot.as_ref()
                .is_some_and(|owner| matches!(owner.origin, InitialCreationOrigin::Configured)))
            && target.process_create_callout.try_borrow().is_ok_and(|slot| slot.as_ref()
                .is_some_and(|owner| owner.phase() == ProcessCreateCalloutPhase::Pending)))
}

unsafe fn runtime(handler: &ExecNtHandler, binding: Binding) -> Option<&HostedThreadRuntimeOwner> {
    (&*handler.thread_runtime.table)
        .entries
        .iter()
        .filter_map(|slot| slot.owner())
        .find(|owner| owner.binding() == binding)
}

fn lineage_status(error: nt_exe_image::execution_role::ExecutionRoleError) -> u32 {
    use nt_exe_image::execution_role::ExecutionRoleError;
    match error {
        ExecutionRoleError::Full | ExecutionRoleError::TokenExhausted =>
            STATUS_INSUFFICIENT_RESOURCES,
        ExecutionRoleError::InvalidIdentity | ExecutionRoleError::InvalidBacking =>
            nt_process::STATUS_INVALID_PARAMETER,
        _ => nt_process::STATUS_DEVICE_BUSY,
    }
}

/// Optional ledger admission for a child whose exact live Section File is retained. Existing
/// process routes without that evidence keep ordinary NtCreateThread behavior but receive no
/// ancestry or execution-role grant. A caller without a committed ledger identity cannot grant
/// lineage. Registered roles additionally require the Section's authenticated physical File
/// alias and the registered policy's actual creator role.
unsafe fn reserve_foreign_initial_thread_lineage(
    handler: &mut ExecNtHandler,
    caller: Binding,
    child: Binding,
) -> Result<Option<PendingInitialThreadRole>, u32> {
    use nt_exe_image::{
        execution_role::{ExecutionRoleError, ForeignInitialThreadLineageEvidence,
            ForeignInitialThreadRoleEvidence},
        HostedProcessRole, SpawnTarget,
    };
    if runtime(handler, caller).is_none()
        || handler.capture_process_identity(caller.pi) != Some(caller.process)
        || handler.capture_process_identity(child.pi) != Some(child.process)
    { return Err(nt_process::STATUS_INVALID_HANDLE); }
    let catalog = &*handler.hosted_images;
    let child_image = catalog.get_by_pi(child.pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let target = SpawnTarget::from_image(child_image);
    if !matches!(target.role, HostedProcessRole::Application | HostedProcessRole::NativeApplication) {
        return Ok(None);
    }
    let Some(source) = handler.process_image_owners.iter()
        .find_map(|owner| owner.source_for_live_process(target, child.process.pid))
    else { return Ok(None); };
    let caller_target = catalog.get_by_pi(caller.pi).map(SpawnTarget::from_image)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    if handler.execution_roles.role(caller_target, caller.process).is_none() {
        return Ok(None);
    }
    let registered = source.registered_target_for_role(catalog);
    let role_token = registered.map(|registered_target| {
        handler.execution_roles.reserve_foreign_initial_thread_role(
            catalog,
            ForeignInitialThreadRoleEvidence {
                caller: caller.process,
                child: child.process,
                child_target: target,
                registered_target,
                section_image: source.registered_file()
                    .expect("registered source has its exact physical File"),
                parent_handle_hint: None,
            },
        )
    });
    let token = match role_token {
        Some(Ok(token)) => token,
        // The actual creator may launch the image as an ordinary process, but does not inherit
        // its registered execution role. Keep its exact routed Section lineage only.
        None | Some(Err(ExecutionRoleError::UnauthorizedCreator)) =>
            handler.execution_roles.reserve_foreign_initial_thread_lineage(
                catalog,
                ForeignInitialThreadLineageEvidence {
            caller: caller.process,
            child: child.process,
            child_target: target,
            section_image: source.file(),
            parent_handle_hint: None,
        },
            ).map_err(lineage_status)?,
        Some(Err(error)) => return Err(lineage_status(error)),
    };
    Ok(Some(PendingInitialThreadRole { token, target, process: child.process }))
}

/// The retained initial owner is the only pre-commit source of a special Win32k process role.
/// A foreign child without a role reservation may still need ordinary GUI process creation, but
/// it cannot inherit a catalog role through that callout.
unsafe fn precommit_initial_win32k_role(
    handler: &ExecNtHandler,
    binding: Binding,
) -> Result<Option<nt_exe_image::HostedProcessRole>, u32> {
    let image = handler.hosted_process_image(binding.pi)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let target = nt_exe_image::SpawnTarget::from_image(image);
    if handler.capture_process_identity(binding.pi) != Some(binding.process)
        || binding.process.generation != nt_types::ProcessGeneration::Hosted(target.generation)
    {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let owner = runtime(handler, binding).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let slot = owner.initial_creation.try_borrow()
        .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    let initial = slot.as_ref().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let lifetime = initial.plan.lifetime();
    if lifetime.process_id() != binding.process.pid
        || u64::from(lifetime.thread_id()) != binding.tid
    {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    match (initial.origin, initial.role_reservation) {
        (InitialCreationOrigin::Configured, None) => Ok(Some(target.role)),
        (InitialCreationOrigin::Foreign(_), None) => Ok(None),
        (InitialCreationOrigin::Foreign(_), Some(reservation))
            if reservation.target == target && reservation.process == binding.process =>
        {
            handler.execution_roles.reserved_role(
                reservation.token, reservation.target, reservation.process,
            ).map(Some).ok_or(nt_process::STATUS_INVALID_HANDLE)
        }
        _ => Err(nt_process::STATUS_INVALID_HANDLE),
    }
}

/// Capture the dormant target's exact provider identity from its retained initial owner. The
/// catalog describes GUI eligibility; only the owner above supplies a privileged process role.
/// Before the Win32 subsystem process runs, win32k is loaded but not initialized: a program then
/// gets no win32k process, whose cleanup would need what that initialization makes.
unsafe fn capture_initial_win32k_client(
    handler: &ExecNtHandler,
    binding: Binding,
) -> Result<Option<crate::win32k_glue::Win32kClientContext>, u32> {
    if handler.capture_process_identity(binding.pi) != Some(binding.process) {
        return Err(nt_process::STATUS_INVALID_HANDLE);
    }
    let image = handler.hosted_process_image(binding.pi)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let role = precommit_initial_win32k_role(handler, binding)?;
    if !role.unwrap_or(image.role).uses_win32_client_gdi() { return Ok(None); }
    use nt_exe_image::HostedProcessRole;
    if role != Some(HostedProcessRole::Win32Subsystem)
        && handler.unique_live_execution_target(HostedProcessRole::Win32Subsystem).is_none()
    {
        return Ok(None);
    }
    if crate::win32k_subsystem::registered_win32k_callouts().is_none() {
        return Err(0xC000_00A3);
    }
    let mut client = crate::win32k_lifecycle_client_for_tcb(
        binding.tid, handler, role, binding.tcb,
    )
        .ok_or(nt_process::STATUS_DEVICE_BUSY)?;
    if client.pi as usize != binding.pi || client.tid != binding.tid
        || client.badge != binding.badge || client.tcb != binding.tcb
    { return Err(nt_process::STATUS_INVALID_HANDLE); }
    let lifetime = handler.pm.thread_lifetime(binding.tid as nt_process::ThreadId)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    client.logical_caller = Some(
        nt_user_host::provider_logical_caller::ProviderLogicalCaller::capture(binding, lifetime)
            .map_err(|_| nt_process::STATUS_INVALID_HANDLE)?,
    );
    Ok(Some(client))
}

/// The initial TCB is deliberately closed to ordinary hosted ingress while its one-shot
/// creation plan is retained. Only its exact in-flight Ps process-create callout may still use
/// its logical caller authority to service native provider faults and waits.
unsafe fn process_create_provider_binding(
    handler: &ExecNtHandler,
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
) -> Option<Binding> {
    use nt_user_host::process_create_callout::ProcessCreateCalloutPhase;
    let Some(target) = (&*handler.thread_runtime.table).entries.iter()
        .filter_map(|slot| slot.owner())
        .find(|owner| owner.binding().tid == u64::from(caller.thread().thread_id()))
    else { return None; };
    let binding = target.binding();
    if caller.validate(
        Some(binding), handler.pm.thread_lifetime(caller.thread().thread_id()),
    ).is_err()
        || handler.capture_process_identity(binding.pi) != Some(binding.process)
        || !target.initial_creation.try_borrow().is_ok_and(|slot| slot.is_some())
    { return None; }
    target.process_create_callout.try_borrow().is_ok_and(|slot| {
        slot.as_ref().is_some_and(|owner| matches!(
            owner.phase(),
            ProcessCreateCalloutPhase::Invoking | ProcessCreateCalloutPhase::Suspended,
        ))
    }).then_some(binding)
}

pub(crate) unsafe fn validate_process_create_provider_caller(
    handler: &ExecNtHandler,
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
) -> bool {
    process_create_provider_binding(handler, caller).is_some()
}

/// The initial process-create provider callback runs before its execution role is committed.
/// Attribute only that exact retained callout's GDI projection to the reserved image role;
/// ordinary syscall and callback dispatch still require a committed live execution role.
pub(crate) unsafe fn process_create_provider_role(
    handler: &ExecNtHandler,
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
) -> Option<nt_exe_image::HostedProcessRole> {
    let binding = process_create_provider_binding(handler, caller)?;
    if handler.pm.is_process_signaled(caller.process().pid) {
        return None;
    }
    precommit_initial_win32k_role(handler, binding).ok().flatten()
}

/// Complete the genuine win32k process-create callback while the initial TCB is still dormant.
/// The published main runtime is an exact Ps target at this boundary, and has not yet entered
/// initial-thread control (which correctly closes ordinary logical-caller admission).
unsafe fn create_win32_process_before_loader(
    handler: &mut ExecNtHandler,
    binding: Binding,
    client: Option<crate::win32k_glue::Win32kClientContext>,
) -> Result<ProcessCalloutProgress, u32> {
    use nt_user_host::process_create_callout::{
        CalloutResult, ProcessCreateCalloutOwner, ProcessCreateCalloutPhase,
    };
    let Some(client) = client else { return Ok(ProcessCalloutProgress::Ready); };
    let process = handler.capture_process_identity(binding.pi)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    if process != binding.process { return Err(nt_process::STATUS_INVALID_HANDLE); }
    {
        let owner = runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?;
        let mut slot = owner.process_create_callout.try_borrow_mut()
            .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
        if slot.is_none() {
            *slot = Some(ProcessCreateCalloutOwner::new(binding.pi, process)
                .ok_or(nt_process::STATUS_INVALID_HANDLE)?);
        }
        let callout = slot.as_mut().unwrap();
        if callout.ready(binding.pi, process) { return Ok(ProcessCalloutProgress::Ready); }
        callout.begin(binding.pi, process)
            .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    }
    let outcome = crate::win32k_glue::win32k_create_process_before_loader(client);
    {
        let owner = runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?;
        let mut slot = owner.process_create_callout.try_borrow_mut()
            .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
        let callout = slot.as_mut().ok_or(nt_process::STATUS_DEVICE_BUSY)?;
        let result = match outcome {
            crate::win32k_glue::Win32kProcessCreateResult::BusyNoEffect =>
                CalloutResult::NotEntered(nt_process::STATUS_DEVICE_BUSY),
            crate::win32k_glue::Win32kProcessCreateResult::NotEntered(status) =>
                CalloutResult::NotEntered(status),
            crate::win32k_glue::Win32kProcessCreateResult::Returned(status) =>
                CalloutResult::Returned(status),
            crate::win32k_glue::Win32kProcessCreateResult::Indeterminate(status) =>
                CalloutResult::Indeterminate(status),
            crate::win32k_glue::Win32kProcessCreateResult::Suspended =>
                CalloutResult::Suspended,
        };
        callout.record(result).map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
        if matches!(outcome, crate::win32k_glue::Win32kProcessCreateResult::BusyNoEffect) {
            // No shared request, Reply or provider effect was entered. Keep the same exact
            // process owner and let the root continuation retry after the page fence clears.
            return Ok(ProcessCalloutProgress::RetryNoEffect);
        }
        if callout.phase() == ProcessCreateCalloutPhase::Suspended {
            return Ok(ProcessCalloutProgress::Suspended);
        }
        if callout.phase() != ProcessCreateCalloutPhase::Returned {
            return Err(match outcome {
                crate::win32k_glue::Win32kProcessCreateResult::BusyNoEffect =>
                    nt_process::STATUS_DEVICE_BUSY,
                crate::win32k_glue::Win32kProcessCreateResult::NotEntered(status)
                | crate::win32k_glue::Win32kProcessCreateResult::Returned(status)
                | crate::win32k_glue::Win32kProcessCreateResult::Indeterminate(status) => {
                    if status == 0 { nt_process::STATUS_DEVICE_BUSY } else { status }
                },
                crate::win32k_glue::Win32kProcessCreateResult::Suspended =>
                    nt_process::STATUS_DEVICE_BUSY,
            });
        }
    }
    finish_win32_process_projection(handler, binding)?;
    Ok(ProcessCalloutProgress::Ready)
}

unsafe fn finish_win32_process_projection(
    handler: &mut ExecNtHandler,
    binding: Binding,
) -> Result<(), u32> {
    use nt_user_host::process_create_callout::ProcessCreateCalloutPhase;
    let process = handler.capture_process_identity(binding.pi)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    if process != binding.process { return Err(nt_process::STATUS_INVALID_HANDLE); }
    let owner = runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?;
    if owner.process_create_callout.try_borrow().map_err(|_| nt_process::STATUS_DEVICE_BUSY)?
        .as_ref().map(|callout| callout.phase()) != Some(ProcessCreateCalloutPhase::Returned)
    { return Err(nt_process::STATUS_DEVICE_BUSY); }
    let imported = crate::service_sec_image::import_early_win32k_process_context(
        handler, binding.pi, process, binding.tid,
    );
    {
        let owner = runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?;
        let mut slot = owner.process_create_callout.try_borrow_mut()
            .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
        let callout = slot.as_mut().ok_or(nt_process::STATUS_DEVICE_BUSY)?;
        match imported {
            Some(w32process) => callout.confirm_process_import(binding.pi, process, w32process)
                .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?,
            None => {
                callout.fail_projection(nt_process::STATUS_UNSUCCESSFUL)
                    .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
                return Err(nt_process::STATUS_UNSUCCESSFUL);
            }
        }
    }
    let pml4 = handler.process_vspaces.get(binding.pi).copied().unwrap_or(0);
    let projected = pml4 != 0
        && crate::win32k_glue::map_gdi_shared_handle_table_into_client(
            handler, pml4, binding.pi,
        ) != 0;
    let owner = runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?;
    let mut slot = owner.process_create_callout.try_borrow_mut()
        .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    let callout = slot.as_mut().ok_or(nt_process::STATUS_DEVICE_BUSY)?;
    if !projected {
        callout.fail_projection(nt_process::STATUS_UNSUCCESSFUL)
            .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
        return Err(nt_process::STATUS_UNSUCCESSFUL);
    }
    callout.confirm_projection(binding.pi, process)
        .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    Ok(())
}

unsafe fn callout_may_retire(handler: &ExecNtHandler, binding: Binding) -> bool {
    runtime(handler, binding).is_some_and(|runtime| {
        runtime.process_create_callout.try_borrow().is_ok_and(|slot| {
            slot.as_ref().is_none_or(|callout| callout.may_retire())
        })
    })
}

/// A provider completion belongs to this exact suspended Ps target. Import and projection are
/// performed once, after the callout's returned success has been authenticated by the pump.
pub(crate) unsafe fn complete_suspended_process_callout(
    handler: &mut ExecNtHandler,
    binding: Binding,
    status: u32,
    completed: bool,
) -> Result<(), u32> {
    use nt_user_host::process_create_callout::CalloutResult;
    let owner = runtime(handler, binding).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let mut slot = owner.process_create_callout.try_borrow_mut()
        .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    let callout = slot.as_mut().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    callout.resolve_suspended(
        binding.pi,
        binding.process,
        if completed { CalloutResult::Returned(status) }
        else { CalloutResult::Indeterminate(status) },
    ).map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    drop(slot);
    if !completed || status != 0 {
        return Err(if status == 0 { nt_process::STATUS_DEVICE_BUSY } else { status });
    }
    finish_win32_process_projection(handler, binding)
}

/// Locate the sole initial-thread creation whose source caller is this exact live runtime.
/// A recycled PID, TID, badge, or process slot cannot adopt the provider continuation.
pub(crate) unsafe fn suspended_for_caller(
    handler: &ExecNtHandler,
    caller: Binding,
) -> Option<Binding> {
    use nt_user_host::process_create_callout::ProcessCreateCalloutPhase;
    let mut match_binding = None;
    for target in (&*handler.thread_runtime.table).entries.iter().filter_map(|slot| slot.owner()) {
        let matches_caller = target.initial_creation.try_borrow().is_ok_and(|slot| {
            slot.as_ref().is_some_and(|owner| {
                matches!(owner.origin, InitialCreationOrigin::Foreign(origin) if origin.caller == caller)
            })
        });
        let suspended = target.process_create_callout.try_borrow().is_ok_and(|slot| {
            slot.as_ref().is_some_and(|owner| owner.phase() == ProcessCreateCalloutPhase::Suspended)
        });
        if matches_caller && suspended {
            assert!(match_binding.is_none(), "caller cannot own two suspended initial creations");
            match_binding = Some(target.binding());
        }
    }
    match_binding
}

pub(crate) unsafe fn finish_suspended_initial_creation(
    handler: &mut ExecNtHandler,
    binding: Binding,
    status: u32,
    completed: bool,
    source_abandoned: bool,
) -> u32 {
    if let Err(status) = complete_suspended_process_callout(handler, binding, status, completed) {
        return status;
    }
    let Some(target) = runtime(handler, binding) else { return nt_process::STATUS_INVALID_HANDLE; };
    let Ok(slot) = target.initial_creation.try_borrow() else { return nt_process::STATUS_DEVICE_BUSY; };
    let Some(owner) = slot.as_ref() else { return nt_process::STATUS_INVALID_HANDLE; };
    let origin = owner.origin;
    drop(slot);
    match origin {
        InitialCreationOrigin::Foreign(_) =>
            handler.finish_foreign_initial_thread(binding, if source_abandoned {
                InitialCreationDelivery::Abandoned
            } else {
                InitialCreationDelivery::Direct
            }),
        InitialCreationOrigin::Configured =>
            handler.finish_configured_initial_thread(binding),
    }
}

/// No native entry occurred, or the suspension owner proved definitive no-effects rejection.
/// Any failed local cleanup retains the plan and the remaining handle ownership in the runtime.
unsafe fn cancel_creation(handler: &mut ExecNtHandler, binding: Binding, status: u32) -> u32 {
    let table = &*handler.thread_runtime.table;
    let Some(runtime) = table
        .entries
        .iter()
        .filter_map(|slot| slot.owner())
        .find(|owner| owner.binding() == binding)
    else {
        return nt_process::STATUS_DEVICE_BUSY;
    };
    let Ok(mut slot) = runtime.initial_creation.try_borrow_mut() else {
        return nt_process::STATUS_DEVICE_BUSY;
    };
    let Some(owner) = slot.as_mut() else {
        return nt_process::STATUS_DEVICE_BUSY;
    };
    if !owner.progress.may_cancel_no_effects() {
        return nt_process::STATUS_DEVICE_BUSY;
    }
    if let Some(reservation) = owner.role_reservation {
        if let Err(error) = handler.execution_roles.cancel_foreign_initial_thread(
            reservation.token, reservation.target, reservation.process,
        ) { return lineage_status(error); }
        owner.role_reservation = None;
    }
    if let Some(handle) = owner.handle {
        let result = if owner.bound {
            handler.pm.cancel_bound_handle(handle).map(|_| ())
        } else {
            handler.pm.cancel_reserved_handle(handle)
        };
        if let Err(error) = result {
            return error;
        }
        owner.handle = None;
    }
    if let Err(error) = handler.pm.cancel_initial_thread_creation(&owner.plan) {
        return error;
    }
    *slot = None;
    status
}

/// Advance only the uncommitted effect. Each acknowledged boundary is recorded before the
/// next effect, so a failed Ps commit or handle publication cannot restart the physical TCB.
unsafe fn advance_initial_creation(
    handler: &mut ExecNtHandler,
    binding: Binding,
    create_suspended: bool,
) -> Result<(), u32> {
    use nt_user_host::initial_creation_progress::InitialCreationStep;
    let target = runtime(handler, binding).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let slot = target.initial_creation.try_borrow().map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    let owner = slot.as_ref().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let lifetime = owner.plan.lifetime();
    let step = owner.progress.next_step();
    drop(slot);
    match step {
        InitialCreationStep::StartPhysical => {
            let result = crate::thread_suspend::create_initial_thread(
                handler, lifetime, create_suspended, binding,
            );
            match result {
                crate::thread_suspend::InitialThreadStartOutcome::Committed => {
                    runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?
                        .initial_creation.borrow_mut().as_mut()
                        .expect("acknowledged initial owner retained")
                        .progress.physical_started()
                        .expect("physical start recorded once");
                }
                crate::thread_suspend::InitialThreadStartOutcome::RefusedNoEffects(status) => {
                    return Err(cancel_creation(handler, binding, status));
                }
                crate::thread_suspend::InitialThreadStartOutcome::Retained(status) => {
                    runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?
                        .initial_creation.borrow_mut().as_mut()
                        .expect("uncertain initial owner retained")
                        .progress.physical_indeterminate()
                        .expect("physical uncertainty recorded once");
                    return Err(status);
                }
            }
        }
        InitialCreationStep::PhysicalIndeterminate => {
            let result = crate::thread_suspend::resolve_initial_thread_start(
                handler, lifetime, binding,
            );
            match result {
                crate::thread_suspend::InitialThreadStartOutcome::Committed => {
                    runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?
                        .initial_creation.borrow_mut().as_mut()
                        .expect("resolved initial owner retained")
                        .progress.physical_resolved()
                        .expect("physical result resolved once");
                }
                crate::thread_suspend::InitialThreadStartOutcome::RefusedNoEffects(status) => {
                    runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?
                        .initial_creation.borrow_mut().as_mut()
                        .expect("refused initial owner retained")
                        .progress.physical_refused_no_effects()
                        .expect("no-effects rejection certified once");
                    return Err(cancel_creation(handler, binding, status));
                }
                crate::thread_suspend::InitialThreadStartOutcome::Retained(status) => {
                    return Err(status);
                }
            }
        }
        InitialCreationStep::CommitPs | InitialCreationStep::PublishHandle => {}
    }
    let target = (&*handler.thread_runtime.table).entries.iter()
        .filter_map(|slot| slot.owner())
        .find(|owner| owner.binding() == binding)
        .ok_or(nt_process::STATUS_DEVICE_BUSY)?;
    let mut slot = target.initial_creation.try_borrow_mut()
        .map_err(|_| nt_process::STATUS_DEVICE_BUSY)?;
    let owner = slot.as_mut().ok_or(nt_process::STATUS_DEVICE_BUSY)?;
    if owner.progress.next_step() == InitialCreationStep::CommitPs {
        handler.pm.commit_initial_thread_creation(&owner.plan)?;
        owner.progress.ps_committed().expect("Ps commit recorded once");
    }
    let role_reservation = owner.role_reservation;
    drop(slot);
    if let Some(reservation) = role_reservation {
        handler.execution_roles.commit_foreign_initial_thread(
            &*handler.hosted_images,
            reservation.token,
            reservation.target,
            reservation.process,
        ).map_err(lineage_status)?;
        runtime(handler, binding).ok_or(nt_process::STATUS_DEVICE_BUSY)?
            .initial_creation.borrow_mut().as_mut()
            .expect("committed initial owner retained")
            .role_reservation = None;
    }
    Ok(())
}

impl ExecNtHandler {
    pub(crate) unsafe fn start_configured_initial_thread(
        &mut self,
        pi: usize,
        main_tcb: u64,
    ) -> u32 {
        let Some(process) = self.capture_process_identity(pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        let Some(tid) = self.pm.main_thread(process.pid) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        // Capture the exact dormant runtime before retaining the one-shot creation owner.
        // Once retained, ordinary ingress closes; the pre-commit callout uses this binding.
        let Some(binding) = self
            .thread_runtime
            .executable_by_tid(u64::from(tid))
            .map(|runtime| runtime.binding())
        else {
            return nt_process::STATUS_DEVICE_BUSY;
        };
        if binding.pi != pi || binding.process != process || binding.tcb != main_tcb {
            return nt_process::STATUS_INVALID_PARAMETER;
        }
        let retry = runtime(self, binding).is_some_and(|target| {
            target.initial_creation.try_borrow().is_ok_and(|slot| {
                slot.as_ref().is_some_and(|owner| matches!(owner.origin, InitialCreationOrigin::Configured))
            })
        });
        if retry {
            // The original plan owns this process. Re-enter only its no-effect callout;
            // a further busy refusal remains internal STATUS_PENDING for the alias wake.
            let client = match capture_initial_win32k_client(self, binding) {
                Ok(client) => client,
                Err(status) => return status,
            };
            return self.continue_configured_initial_thread(binding, client);
        }
        let plan = match self.pm.prepare_initial_thread_creation(process.pid) {
            Ok(Some(plan)) => plan,
            Ok(None) => return nt_process::STATUS_INVALID_PARAMETER,
            Err(status) => return status,
        };
        {
            let runtime = runtime(self, binding).expect("configured initial runtime retained");
            let mut slot = runtime.initial_creation.borrow_mut();
            assert!(
                slot.is_none(),
                "configured initial creation has exclusive ownership"
            );
            *slot = Some(PendingInitialThreadCreation {
                plan,
                progress: nt_user_host::initial_creation_progress::InitialCreationProgress::new(),
                role_reservation: None,
                handle: None,
                bound: false,
                origin: InitialCreationOrigin::Configured,
            });
        }
        let client = match capture_initial_win32k_client(self, binding) {
            Ok(client) => client,
            Err(status) => return cancel_creation(self, binding, status),
        };
        self.continue_configured_initial_thread(binding, client)
    }

    unsafe fn continue_configured_initial_thread(
        &mut self, binding: Binding,
        client: Option<crate::win32k_glue::Win32kClientContext>,
    ) -> u32 {
        match create_win32_process_before_loader(self, binding, client) {
            Ok(ProcessCalloutProgress::Ready) => {}
            Ok(ProcessCalloutProgress::Suspended) => return nt_user_callback::STATUS_PENDING as u32,
            Ok(ProcessCalloutProgress::RetryNoEffect) =>
                return nt_user_callback::STATUS_PENDING as u32,
            Err(status) => {
                if callout_may_retire(self, binding) {
                    return cancel_creation(self, binding, status);
                }
                return status;
            }
        }
        self.finish_configured_initial_thread(binding)
    }

    unsafe fn finish_configured_initial_thread(&mut self, binding: Binding) -> u32 {
        let Some(target) = runtime(self, binding) else { return nt_process::STATUS_INVALID_HANDLE; };
        let Ok(slot) = target.initial_creation.try_borrow() else { return nt_process::STATUS_DEVICE_BUSY; };
        let Some(owner) = slot.as_ref() else { return nt_process::STATUS_INVALID_HANDLE; };
        if !matches!(owner.origin, InitialCreationOrigin::Configured) {
            return nt_process::STATUS_INVALID_PARAMETER;
        }
        let lifetime = owner.plan.lifetime();
        drop(slot);
        if let Err(status) = advance_initial_creation(self, binding, false) { return status; }
        runtime(self, binding).expect("committed configured runtime retained")
            .initial_creation.borrow_mut().take();
        trace_created(lifetime, false);
        0
    }

    pub(super) unsafe fn create_foreign_thread(
        &mut self,
        args: &[u64],
        start: nt_thread_start::Amd64ThreadContext,
        initial_context: nt_thread_start::amd64_context::InitialAmd64Context,
        initial_stack: nt_thread_start::InitialTeb64,
    ) -> u32 {
        let caller_pid = match self.pm_pid_for_pi(self.pi) {
            Some(pid) => pid,
            None => return 0xC000_0008,
        };
        let caller = match self.thread_runtime.executable_by_tid(self.current_tid) {
            Some(runtime) if runtime.pi == self.pi => runtime.binding(),
            _ => return nt_process::STATUS_DEVICE_BUSY,
        };
        let (target_pid, _) = match self.resolve_process_for_access(args[3], 0x0002) {
            Ok(target) => target,
            Err(status) => return status,
        };
        if self.pm.process(target_pid).is_some_and(|process| {
            matches!(
                process.state,
                nt_process::ProcessState::Exiting | nt_process::ProcessState::Terminated
            )
        }) {
            return nt_process::STATUS_PROCESS_IS_TERMINATING;
        }
        if let Some(tid) = self.pm.main_thread(target_pid) {
            if (&*self.thread_runtime.table)
                .entries
                .iter()
                .filter_map(|slot| slot.owner())
                .find(|owner| owner.tid == u64::from(tid))
                .is_some_and(|owner| {
                    owner
                        .initial_creation
                        .try_borrow()
                        .map_or(true, |slot| slot.is_some())
                })
            {
                return nt_process::STATUS_DEVICE_BUSY;
            }
        }
        let plan = match self.pm.prepare_initial_thread_creation(target_pid) {
            Ok(Some(plan)) => plan,
            Ok(None) => {
                return self.create_remote_thread(args, start, initial_context, initial_stack)
            }
            Err(status) => return status,
        };
        let lifetime = plan.lifetime();
        let tid = lifetime.thread_id();
        let binding = match self.thread_runtime.executable_by_tid(u64::from(tid)) {
            Some(runtime) => runtime.binding(),
            None => {
                self.pm
                    .cancel_initial_thread_creation(&plan)
                    .expect("unentered initial creation retains its exact canonical reservation");
                return nt_process::STATUS_DEVICE_BUSY;
            }
        };
        if let Err(status) =
            self.install_first_thread_context(binding, start, &initial_context, initial_stack)
        {
            self.pm.cancel_initial_thread_creation(&plan)
                .expect("unentered initial creation retains its exact canonical reservation");
            return status;
        }
        let origin = ForeignInitialCreation {
            caller,
            handle_out: args[0],
            client_id_out: args[NT_CREATE_THREAD_CLIENT_ID_ARG],
            desired_access: nt_ulong_arg(args[1]),
            create_suspended: nt_boolean_arg(args[NT_CREATE_THREAD_CREATE_SUSPENDED_ARG]),
        };
        if let Err(status) = prepare_foreign_retry_slot(caller, binding) {
            self.pm.cancel_initial_thread_creation(&plan)
                .expect("unentered initial creation retains its exact canonical reservation");
            return status;
        }
        let Some(prepared_reply_park) = crate::root_reply_park::RootReplyPark::prepare() else {
            self.pm.cancel_initial_thread_creation(&plan)
                .expect("unentered initial creation retains its exact canonical reservation");
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let role_reservation = match reserve_foreign_initial_thread_lineage(self, caller, binding) {
            Ok(reservation) => reservation,
            Err(status) => {
                self.pm.cancel_initial_thread_creation(&plan)
                    .expect("unentered lineage admission retains its canonical reservation");
                return status;
            }
        };
        {
            let runtime = runtime(self, binding).expect("validated initial runtime");
            let mut slot = runtime.initial_creation.borrow_mut();
            assert!(
                slot.is_none(),
                "initial creation owns its exact fresh runtime"
            );
            *slot = Some(PendingInitialThreadCreation {
                plan,
                progress: nt_user_host::initial_creation_progress::InitialCreationProgress::new(),
                role_reservation,
                handle: None,
                bound: false,
                origin: InitialCreationOrigin::Foreign(origin),
            });
        }
        let client = match capture_initial_win32k_client(self, binding) {
            Ok(client) => client,
            Err(status) => {
                park_foreign_retry_cancelling(caller, binding, status, prepared_reply_park);
                return nt_user_callback::STATUS_PENDING as u32;
            }
        };
        match create_win32_process_before_loader(self, binding, client) {
            Ok(ProcessCalloutProgress::Ready) => {}
            Ok(ProcessCalloutProgress::Suspended) => return nt_user_callback::STATUS_PENDING as u32,
            Ok(ProcessCalloutProgress::RetryNoEffect) => {
                // The source Reply, exact target and plan form one retained retry owner.
                return match park_foreign_retry_no_effect(caller, binding) {
                    Ok(()) => nt_user_callback::STATUS_PENDING as u32,
                    Err(status) => cancel_creation(self, binding, status),
                };
            }
            Err(status) => {
                if callout_may_retire(self, binding) {
                    return cancel_creation(self, binding, status);
                }
                return status;
            }
        }
        self.finish_foreign_initial_thread(binding, InitialCreationDelivery::Queue)
    }

    /// Commit a retained one-shot initial thread only after the exact process callout and GDI
    /// projection have returned. Terminal delivery uses the captured caller rather than whatever
    /// process happens to own the service loop when the provider finally completes.
    unsafe fn finish_foreign_initial_thread(
        &mut self,
        binding: Binding,
        delivery: InitialCreationDelivery,
    ) -> u32 {
        let Some(target) = runtime(self, binding) else { return nt_process::STATUS_INVALID_HANDLE; };
        let Ok(slot) = target.initial_creation.try_borrow() else { return nt_process::STATUS_DEVICE_BUSY; };
        let Some(owner) = slot.as_ref() else { return nt_process::STATUS_INVALID_HANDLE; };
        let InitialCreationOrigin::Foreign(origin) = owner.origin else {
            return nt_process::STATUS_INVALID_PARAMETER;
        };
        let lifetime = owner.plan.lifetime();
        drop(slot);
        let tid = lifetime.thread_id();
        let target_pid = lifetime.process_id();
        let caller_pid = origin.caller.process.pid;
        let create_suspended = origin.create_suspended;
        if delivery == InitialCreationDelivery::Abandoned {
            if let Err(status) = advance_initial_creation(self, binding, create_suspended) {
                return status;
            }
            {
                let table = &*self.thread_runtime.table;
                let runtime = table.entries.iter().filter_map(|slot| slot.owner())
                    .find(|owner| owner.binding() == binding)
                    .expect("initial creation runtime retained");
                let mut slot = runtime.initial_creation.borrow_mut();
                let owner = slot.as_mut().expect("acknowledged initial creation retained");
                if let Some(handle) = owner.handle {
                    let result = if owner.bound {
                        self.pm.cancel_bound_handle(handle).map(|_| ())
                    } else {
                        self.pm.cancel_reserved_handle(handle)
                    };
                    if let Err(status) = result { return status; }
                    owner.handle = None;
                }
                *slot = None;
            }
            if !create_suspended {
                self.observe_desktop_thread_activation(u64::from(tid));
            }
            trace_created(lifetime, create_suspended);
            return 0;
        }
        if runtime(self, origin.caller).is_none()
            || self.capture_process_identity(origin.caller.pi) != Some(origin.caller.process)
        { return nt_process::STATUS_INVALID_HANDLE; }
        let handle_capacity = self.pm.handle_capacity(caller_pid);
        let existing_handle = runtime(self, binding)
            .expect("initial creation runtime retained")
            .initial_creation.borrow().as_ref().unwrap().handle;
        let handle_reservation = if let Some(handle) = existing_handle { handle } else {
            let reservation = match self.pm.try_reserve_handle_slot(caller_pid) {
                Ok(reservation) => reservation,
                Err(status) => return cancel_creation(self, binding, status),
            };
            runtime(self, binding).expect("initial creation runtime retained")
                .initial_creation.borrow_mut().as_mut().unwrap().handle = Some(reservation);
            reservation
        };
        let bound = runtime(self, binding).expect("initial creation runtime retained")
            .initial_creation.borrow().as_ref().unwrap().bound;
        if !bound {
            if let Err(status) = self.pm.bind_reserved_handle(
                handle_reservation, nt_process::HandleObject::Thread(tid),
                nt_process::map_thread_access(origin.desired_access),
            ) { return cancel_creation(self, binding, status); }
            runtime(self, binding).expect("initial creation runtime retained")
                .initial_creation.borrow_mut().as_mut().unwrap().bound = true;
        }
        if let Err(status) = advance_initial_creation(self, binding, create_suspended) {
            return status;
        }
        let handle = {
            let table = &*self.thread_runtime.table;
            let runtime = table
                .entries
                .iter()
                .filter_map(|slot| slot.owner())
                .find(|owner| owner.binding() == binding)
                .expect("acknowledged initial runtime retained");
            let mut slot = runtime.initial_creation.borrow_mut();
            assert!(slot.is_some(), "acknowledged initial creation retained");
            let handle = match self.pm.publish_reserved_handle(handle_reservation) {
                Ok(handle) => u64::from(handle),
                Err(status) => return status,
            };
            *slot = None;
            handle
        };
        if !create_suspended {
            self.observe_desktop_thread_activation(u64::from(tid));
        }
        self.record_process_handle_insert(caller_pid, handle_capacity);
        match delivery {
            InitialCreationDelivery::Queue => {
                self.queue_write(origin.handle_out, handle);
                if origin.client_id_out != 0 {
                    self.queue_write(origin.client_id_out, target_pid as u64);
                    self.queue_write(origin.client_id_out + 8, tid as u64);
                }
            }
            InitialCreationDelivery::Direct => {
                let pi = origin.caller.pi;
                let mut client_id = [0u8; 16];
                client_id[..8].copy_from_slice(&(target_pid as u64).to_le_bytes());
                client_id[8..].copy_from_slice(&(tid as u64).to_le_bytes());
                if self.process_memory_write_checked(pi, origin.handle_out, &handle.to_le_bytes()).is_err()
                    || (origin.client_id_out != 0
                        && self.process_memory_write_checked(
                            pi, origin.client_id_out, &client_id,
                        ).is_err())
                { return 0xC000_0005; }
            }
            InitialCreationDelivery::Abandoned => unreachable!("abandoned caller has no copyout"),
        }
        let trace = THREAD_LIFECYCLE_TRACE_N.fetch_add(1, Ordering::Relaxed);
        if trace < 4 {
            print_str(b"[thread-life] create caller_pi=");
            print_u64(origin.caller.pi as u64);
            print_str(b" foreign-process-pid=");
            print_str(b" resolved_pid=");
            print_u64(target_pid as u64);
            print_str(b" main_tid=");
            print_u64(tid as u64);
            print_str(b" suspended=");
            print_u64(create_suspended as u64);
            print_str(b" handle=0x");
            print_hex(handle as u32);
            print_str(b" status=0\n");
        }
        trace_created(lifetime, create_suspended);
        0
    }
}

fn trace_created(lifetime: nt_process::ThreadLifetime, create_suspended: bool) {
    crate::serial_records::print_exact_line(format_args!(
        "[initial-thread-created] pid={} tid={} thread-generation={} suspended={}",
        u64::from(lifetime.process_id()), u64::from(lifetime.thread_id()),
        lifetime.generation(), u64::from(create_suspended),
    ));
}
