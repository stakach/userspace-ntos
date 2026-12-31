//! `DxgkDdiRecommendMonitorModes`: the miniport may add modes to one monitor's mode set.
//!
//! The set stays dxgkrnl's. For the length of the call the miniport gets a table of its own that
//! leads to dxgkrnl's functions, and the modes it acquires or creates are mirrored like those of
//! a VidPN's source and target sets.

use super::*;
use nt_hosted_runtime::DxgRecommendMonitorModesRequest;

const REQUEST_BYTES: usize = DxgRecommendMonitorModesRequest::BYTES;

pub(in crate::driver_launch) unsafe fn service_recommend_monitor_modes_callback(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    marshal_window: HostedProviderMarshalWindow,
    provider_inst: DriverInstance,
    record: HostedProviderCallbackRecord,
    dependent_inst: DriverInstance,
    exec_code_va: u64,
    provider_context: u64,
    provider_request: u64,
) -> Result<u64, i32> {
    let alias_index = admit_callback_alias(provider_inst, record,
        dependent_inst, provider_context)?;
    provider_callback_marshal_window(marshal_window, REQUEST_BYTES as u64, 0)?;
    let request_guard = DxgQueryOutputGuard::capture(record.provider_instance, provider_inst,
        record.provider_domain, provider_request, REQUEST_BYTES as u64)?;
    let request_exec = hosted_driver_component_object_exec_va(record.provider_instance,
        provider_inst, provider_request, REQUEST_BYTES as u64).ok_or(STATUS_INVALID_PARAMETER)?;
    let request = DxgRecommendMonitorModesRequest::parse(
        &read_unaligned(request_exec as *const [u8; REQUEST_BYTES]))
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let set_guard = StartOutputGuard::capture(provider_inst,
        record.provider_domain, request.mode_set(), 8)?;
    let mut held = VidPnInFlight::new(record, request_guard, Some(set_guard), request.mode_set());
    held.hold_monitor_modes(request.mode_set(), request.target())?;
    pdo_aliases_mut()[alias_index].vidpn = Some(held);
    pdo_aliases_mut()[alias_index].blocked = true;
    let table = match project_vidpn_interface(record.provider_instance,
        record.dependent_instance, record.provider_publication_cookie, request.mode_set(),
        DxgVidPnTableKind::MonitorModeSet, request.interface())
    {
        Ok(table) => table,
        // The miniport has not run. A table that was begun and could not be finished stays with
        // the blocked adapter.
        Err(status) => {
            if !pdo_aliases_mut()[alias_index].vidpn.as_ref().unwrap().nested_uncertain {
                settle(alias_index)?;
            }
            return Err(status);
        }
    };
    let projected = request.projected(table);
    write_unaligned(marshal_window.exec_base as *mut [u8; REQUEST_BYTES], projected);
    with_tail(dispatch, |dispatch| dispatch_dependent_provider_callback(
        dispatch, record, dependent_inst, exec_code_va,
        [provider_context, marshal_window.component_base, 0, 0],
        [0; PROVIDER_CALLBACK_STACK_QWORDS],
    ), move |_dispatch, kept_result| {
        let held = pdo_aliases_mut()[alias_index].vidpn.as_mut().unwrap();
        let result = match kept_result {
            Ok(result) => result,
            Err(status) => {
                held.retain_uncertain();
                return Err(status);
            }
        };
        if read_unaligned(marshal_window.exec_base as *const [u8; REQUEST_BYTES]) != projected
            || !held.live(provider_inst, record.provider_domain) || held.nested_uncertain
        {
            held.retain_uncertain();
            return Err(STATUS_DEVICE_NOT_READY);
        }
        settle(alias_index)?;
        Ok(result)
    })
}

/// The call is over: give back the table and the pins, and free the adapter for the next call.
unsafe fn settle(alias_index: usize) -> Result<(), i32> {
    let alias = &mut pdo_aliases_mut()[alias_index];
    let held = alias.vidpn.as_mut().ok_or(STATUS_DEVICE_NOT_READY)?;
    held.terminal = true;
    held.release()?;
    alias.vidpn = None;
    alias.blocked = false;
    Ok(())
}
