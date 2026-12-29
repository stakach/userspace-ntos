//! Checked APC frame preparation shared by retained hosted syscall and wait returns.

use crate::*;
use nt_thread_start::amd64_context::{
    prepare_user_apc, prepare_user_apc_on_continue, LegacyContextRestore, UserApcContinuation,
    UserApcPayload,
};
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

/// Where `KiUserApcDispatcher` is in every process.
fn dispatcher() -> Result<u64, u32> {
    let rva = img_spawn::OUR_KI_USER_APC_DISPATCHER_RVA.load(Ordering::Relaxed);
    if rva == 0 {
        return Err(nt_fs::STATUS_DEVICE_NOT_READY);
    }
    NTDLL_BASE.checked_add(rva).ok_or(nt_fs::STATUS_INVALID_PARAMETER)
}

fn payload(apc: nt_process::UserApc) -> UserApcPayload {
    UserApcPayload {
        routine: apc.routine,
        normal_context: apc.normal_context,
        system_argument1: apc.system_argument1,
        system_argument2: apc.system_argument2,
        options: apc.options,
    }
}

/// Copy a prepared frame without consuming the APC or installing target registers.
/// The caller must retain its exact APC/continuation owner across copyout, then revalidate that
/// owner before checked register installation and exact queue commit without intervening reentry.
pub(crate) unsafe fn stage_frame(
    handler: &mut ExecNtHandler,
    caller: ProviderLogicalCaller,
    apc: nt_process::UserApc,
    continuation: UserApcContinuation,
    return_status: u32,
) -> Result<LegacyContextRestore, u32> {
    if !handler.validate_provider_logical_caller(caller) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let live = thread_context::LegacyThreadContext::read(caller.tcb())
        .map_err(|_| nt_status::NtStatus::UNSUCCESSFUL.raw() as u32)?;
    // Another thread replaced the caller's registers while it waited: it does not return from
    // its call but runs on from them.
    let continuation = match live.call_wait {
        Some(wait) if wait.resumes_only => UserApcContinuation::Fault {
            resume_ip: live.registers[0],
            resume_sp: live.registers[1],
            resume_flags: live.registers[2],
        },
        _ => continuation,
    };
    let prepared = prepare_user_apc(
        &live.registers,
        &live.floating_point,
        continuation,
        dispatcher()?,
        payload(apc),
        return_status,
        exec_handler::HIGHEST_USER_ADDRESS,
    )
    .map_err(|error| error.status())?;
    handler
        .process_memory_write_checked(caller.pi(), prepared.frame_va, &prepared.frame)
        .map_err(|failure| failure.status())?;
    // Copyout may reenter. Neither a replacement runtime nor changed execution state may inherit
    // the old frame; a definite refusal leaves queue consumption and register installation undone.
    if !handler.validate_provider_logical_caller(caller) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let current = thread_context::LegacyThreadContext::read(caller.tcb())
        .map_err(|_| nt_status::NtStatus::UNSUCCESSFUL.raw() as u32)?;
    if current.registers != live.registers || current.floating_point != live.floating_point {
        return Err(nt_process::STATUS_DEVICE_BUSY);
    }
    Ok(prepared.install)
}

/// Install a claimed APC in a blocked caller's context and consume it. On refusal nothing is
/// installed and the claim is still held; the caller releases it.
pub(crate) unsafe fn install_claimed(
    handler: &mut ExecNtHandler,
    caller: ProviderLogicalCaller,
    claim: &mut nt_process::UserApcClaim,
    continuation: UserApcContinuation,
    return_status: u32,
) -> Result<(), u32> {
    if !handler.pm.validate_user_apc_claim(claim) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let install = stage_frame(handler, caller, claim.apc(), continuation, return_status)?;
    // Copyout may reenter; `stage_frame` has already revalidated the caller.
    if !handler.pm.validate_user_apc_claim(claim) {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    thread_context::write(caller.tcb(), &install, false)
        .map_err(|_| nt_status::NtStatus::UNSUCCESSFUL.raw() as u32)?;
    handler
        .pm
        .commit_user_apc_claim(claim)
        .expect("installed user APC lost its exact queue claim");
    Ok(())
}

/// Let the current thread's queued APC interrupt the context `NtContinue` is about to restore.
/// Returns the context to restore instead: entry to the dispatcher, whose saved context is
/// `restore`. The APC is consumed only once its frame is in place.
pub(crate) unsafe fn interrupt_continue(
    handler: &mut ExecNtHandler,
    tcb: u64,
    restore: LegacyContextRestore,
) -> Result<LegacyContextRestore, u32> {
    let caller = handler
        .capture_provider_logical_caller(
            handler.pi,
            handler.current_tid,
            handler.current_badge,
            tcb,
        )
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let Some(mut claim) = handler.pm.claim_user_apc(caller.thread().thread_id())? else {
        return Ok(restore);
    };
    // Reading the target's registers replaces the message this service was called with.
    let _message = ipc_message::SavedMessageBuffer::capture();
    let result = stage_on_continue(handler, caller, &claim, restore);
    if result.is_ok() {
        handler
            .pm
            .commit_user_apc_claim(&mut claim)
            .expect("staged continue APC lost its exact queue claim");
    } else {
        handler
            .pm
            .release_user_apc_claim(&mut claim)
            .expect("refused continue APC claim lost its manager");
    }
    result
}

unsafe fn stage_on_continue(
    handler: &mut ExecNtHandler,
    caller: ProviderLogicalCaller,
    claim: &nt_process::UserApcClaim,
    restore: LegacyContextRestore,
) -> Result<LegacyContextRestore, u32> {
    let live = thread_context::LegacyThreadContext::read(caller.tcb())
        .map_err(|_| nt_status::NtStatus::UNSUCCESSFUL.raw() as u32)?;
    let prepared = prepare_user_apc_on_continue(
        restore,
        &live.registers,
        &live.floating_point,
        dispatcher()?,
        payload(claim.apc()),
        exec_handler::HIGHEST_USER_ADDRESS,
    )
    .map_err(|error| error.status())?;
    handler
        .process_memory_write_checked(caller.pi(), prepared.frame_va, &prepared.frame)
        .map_err(|failure| failure.status())?;
    // Copyout may reenter; the caller and the claim must both have survived it.
    if !handler.validate_provider_logical_caller(caller)
        || !handler.pm.validate_user_apc_claim(claim)
    {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    Ok(prepared.install)
}
