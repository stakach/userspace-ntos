//! Canonical external NT identities, separate from hosted scheduler correlation handles.

use super::*;

pub(super) unsafe fn project(
    inst: DriverInstance,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> Result<(u64, u64, u64, u64, u64), u32> {
    let _durable = crate::allocator::enter_durable();
    let domain = instance_domain_identity(inst).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let target = crate::ps_object_provider::ProviderRoot::hosted(domain, inst.pml4)?;
    crate::ps_object_backing::register_provider(target)?;
    crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.validate_native_handle_caller(caller)?;
        let thread = caller.original_thread();
        let process_body = pm.process_kernel_object(thread.process_id()).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let thread_body = pm.thread_kernel_object(thread.thread_id()).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        use nt_kernel_abi::ps_hosted_x64::{EPROCESS_BODY_BYTES, ETHREAD_BODY_BYTES};
        use crate::ps_object_backing::PublishedBody;
        for (body, address, bytes) in [
            (PublishedBody::Process, process_body, EPROCESS_BODY_BYTES),
            (PublishedBody::Thread, thread_body, ETHREAD_BODY_BYTES),
        ] {
            if driver_ps_pool_alias::contains(address, bytes) {
                driver_ps_pool_alias::grant(inst, address, bytes)?;
            } else {
                crate::ps_object_backing::grant_published_body(
                    pm, thread, body, target, crate::executor::local().scratch_base.load(Ordering::Relaxed),
                )?;
            }
        }
        Ok((u64::from(thread.process_id()), u64::from(thread.thread_id()),
            process_body, thread_body,
            pm.thread(thread.thread_id()).ok_or(nt_process::STATUS_INVALID_HANDLE)?.teb_base))
    })
}

/// Map the retained attached process body before publishing an IRP requestor witness.
/// The reference keeps this exact EPROCESS alive while the provider mapping is granted.
pub(super) unsafe fn project_irp_effective_process(
    inst: DriverInstance,
    reference: &nt_process::native_handle::NativeIrpRequestorReference,
) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    let domain = instance_domain_identity(inst).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let target = crate::ps_object_provider::ProviderRoot::hosted(domain, inst.pml4)?;
    crate::ps_object_backing::register_provider(target)?;
    crate::service_sec_image::with_provider_process_manager(|pm| {
        let original = reference.checked_process_body_for_apc_environment(pm, 0)?
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let effective = reference.checked_process_body_for_apc_environment(pm, 1)?
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        if effective == original { return Ok(()); }
        use nt_kernel_abi::ps_hosted_x64::EPROCESS_BODY_BYTES;
        if driver_ps_pool_alias::contains(effective, EPROCESS_BODY_BYTES) {
            driver_ps_pool_alias::grant(inst, effective, EPROCESS_BODY_BYTES)
        } else {
            crate::ps_object_backing::grant_referenced_body(
                pm, effective, target,
                crate::executor::local().scratch_base.load(Ordering::Relaxed),
            )
        }
    })
}

/// Map the original and attached Ps bodies retained by an already authenticated source IRP.
/// A forwarded IRP may outlive its originating thread's runnable caller handle; the held PM
/// reference and exact published bodies, rather than a reconstructed caller, authorize this map.
pub(super) unsafe fn project_irp_referenced_caller(
    inst: DriverInstance,
    reference: &nt_process::native_handle::NativeIrpRequestorReference,
) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    let domain = instance_domain_identity(inst).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let target = crate::ps_object_provider::ProviderRoot::hosted(domain, inst.pml4)?;
    crate::ps_object_backing::register_provider(target)?;
    crate::service_sec_image::with_provider_process_manager(|pm| {
        reference.validate(pm)?;
        let original = reference.checked_process_body_for_apc_environment(pm, 0)?
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let effective = reference.checked_process_body_for_apc_environment(pm, 1)?
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let thread = reference.thread_body().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        use nt_kernel_abi::ps_hosted_x64::{EPROCESS_BODY_BYTES, ETHREAD_BODY_BYTES};
        for (index, body, bytes) in [
            (0, original, EPROCESS_BODY_BYTES),
            (1, thread, ETHREAD_BODY_BYTES),
            (2, effective, EPROCESS_BODY_BYTES),
        ] {
            if index == 2 && effective == original { continue; }
            if driver_ps_pool_alias::contains(body, bytes) {
                driver_ps_pool_alias::grant(inst, body, bytes)?;
            } else {
                crate::ps_object_backing::grant_referenced_body(
                    pm, body, target,
                    crate::executor::local().scratch_base.load(Ordering::Relaxed),
                )?;
            }
        }
        Ok(())
    })
}

/// The identity a DPC or ISR on `inst`'s IRQ lane runs under: `KPRCB->IdleThread` of
/// `processor` in PsIdleProcess, as `(pid, tid, EPROCESS, ETHREAD, TEB)`. Like the initial System
/// bodies, both live in executive-image pages that every hosted driver's address space maps, so
/// no provider mapping is granted; the PM's published bodies must be exactly those pages.
pub(super) unsafe fn project_idle(
    inst: DriverInstance,
    processor: u32,
) -> Result<(u64, u64, u64, u64, u64), u32> {
    instance_domain_identity(inst).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let projection = crate::ps_bootstrap::idle_projection().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    crate::service_sec_image::with_provider_process_manager(|pm| {
        let process = pm.idle_process().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let thread = pm.idle_thread(processor).ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        let process_body = process.kernel_object().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let thread_body = thread.kernel_object().ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        if process_body != projection.process_body
            || Some(thread_body) != projection.thread_body(processor)
        {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        Ok((u64::from(thread.process_id()), u64::from(thread.thread_id()),
            process_body, thread_body, thread.teb_base()))
    })
}

pub(super) unsafe fn retire(inst: DriverInstance) -> Result<(), u32> {
    driver_ps_pool_alias::retire(inst)?;
    if !crate::ps_object_backing::references_provider_vspace(inst.pml4) { return Ok(()); }
    let domain = instance_domain_identity(inst).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let target = crate::ps_object_provider::ProviderRoot::hosted(domain, inst.pml4)?;
    crate::ps_object_backing::retire_provider(
        target, crate::executor::local().scratch_base.load(Ordering::Relaxed),
    )
}
