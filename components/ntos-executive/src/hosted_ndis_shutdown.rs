//! The routine an NDIS 5 miniport registers for the moment the system stops (#1444). `ndis.sys`
//! holds it with the adapter and calls it with nothing but the context the driver chose.

use super::*;
use hosted_ndis6::{contexts, routine_for_ndis, NamedContext};
use nt_ndis_miniport::{ContextKind, Miniport};

/// The one routine of this kind.
const ROUTINE: u64 = 1;

/// Turn the driver's `target` into what `ndis.sys` can call for `adapter`.
pub(super) unsafe fn prepare(
    state: &mut ProviderMarshalState,
    ndis_instance: usize,
    driver_instance: usize,
    adapter: u64,
    context: u64,
    target: u64,
) -> Result<u64, i32> {
    if target == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let miniport = Miniport { ndis: ndis_instance, driver: driver_instance };
    state.callback_parent_construction_index = reserve_hosted_provider_callback_parent(
        ndis_instance, driver_instance, HOSTED_PROVIDER_CALLBACK_PARENT_KIND_NDIS_SHUTDOWN)?;
    let routine = routine_for_ndis(
        state, miniport, target, ROUTINE, HOSTED_PROVIDER_CALLBACK_KIND_NDIS_SHUTDOWN)?;
    state.ndis6_context = Some(
        NamedContext::of_current_device(miniport, ContextKind::Shutdown, context, adapter)?
            .name()?);
    Ok(routine)
}

/// `NdisMDeregisterAdapterShutdownHandler` has returned: no call can come any more.
pub(super) unsafe fn deregistered(
    ndis_instance: usize, driver_instance: usize, adapter: u64,
) -> Result<(), i32> {
    if let Some(binding) = current_hosted_device_dispatch_binding(driver_instance) {
        contexts().forget_device(
            Miniport { ndis: ndis_instance, driver: driver_instance },
            ContextKind::Shutdown,
            binding.device_id,
        );
    }
    retire_hosted_provider_callback_parent_by_handle(ndis_instance, driver_instance,
        HOSTED_PROVIDER_CALLBACK_PARENT_KIND_NDIS_SHUTDOWN, adapter)
        .then_some(())
        .ok_or(STATUS_DEVICE_NOT_READY)
}

/// The device whose driver chose `context`.
pub(super) unsafe fn callback_device(
    record: HostedProviderCallbackRecord, context: u64,
) -> Result<HostedDeviceBinding, i32> {
    let miniport = Miniport { ndis: record.provider_instance, driver: record.dependent_instance };
    contexts()
        .device(miniport, ContextKind::Shutdown, context)
        .and_then(|device| hosted_provider_device_binding(miniport.ndis, miniport.driver, device))
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)
}

pub(super) unsafe fn service_callback(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    record: HostedProviderCallbackRecord,
    driver_inst: DriverInstance,
    exec_code_va: u64,
    context: u64,
) -> Result<u64, i32> {
    dispatch_dependent_provider_callback(
        dispatch, record, driver_inst, exec_code_va, [context, 0, 0, 0],
        [0; PROVIDER_CALLBACK_STACK_QWORDS],
    )
}
