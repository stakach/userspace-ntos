//! `DxgkDdiQueryDeviceDescriptor`: the miniport puts a part of a child's descriptor, such as a
//! monitor's EDID, in a buffer of dxgkrnl (#1447).

use super::*;
use nt_hosted_runtime::DxgDeviceDescriptorRequest;

const REQUEST_BYTES: u64 = DxgDeviceDescriptorRequest::BYTES as u64;

pub(super) unsafe fn query(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    marshal_window: HostedProviderMarshalWindow,
    provider_inst: DriverInstance,
    record: HostedProviderCallbackRecord,
    dependent_inst: DriverInstance,
    exec_code_va: u64,
    provider_context: u64,
    child_uid: u64,
    provider_request: u64,
) -> Result<u64, i32> {
    let alias_index = vidpn::admit_callback_alias(provider_inst, record,
        dependent_inst, provider_context)?;
    let alias = &pdo_aliases_mut()[alias_index];
    let hold = |address, bytes| DxgQueryOutputGuard::capture(record.provider_instance,
        provider_inst, record.provider_domain, address, bytes,
        alias.provider_fdo_allocation, alias.provider_fdo);
    let source = |address, bytes| hosted_driver_component_object_exec_va(
        record.provider_instance, provider_inst, address, bytes).ok_or(STATUS_INVALID_PARAMETER);

    let request_guard = hold(provider_request, REQUEST_BYTES)?;
    let original = read_unaligned(source(provider_request, REQUEST_BYTES)?
        as *const [u8; DxgDeviceDescriptorRequest::BYTES]);
    let request = DxgDeviceDescriptorRequest::parse(&original, marshal_window.capacity)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let (buffer, length) = request.buffer();
    if !nt_hosted_runtime::dxg_query_output_regions_disjoint(
        provider_request, REQUEST_BYTES, buffer, length)
    { return Err(STATUS_INVALID_PARAMETER); }
    provider_callback_marshal_window(marshal_window, REQUEST_BYTES + length, 0)?;
    let buffer_guard = hold(buffer, length)?;
    copy_bytes(marshal_window.exec_base, original.as_ptr() as u64, REQUEST_BYTES);
    copy_bytes(marshal_window.exec_base + REQUEST_BYTES, source(buffer, length)?, length);
    write_unaligned((marshal_window.exec_base + 8) as *mut u64,
        marshal_window.component_base + REQUEST_BYTES);

    let alias = &mut pdo_aliases_mut()[alias_index];
    alias.query_output = Some(request_guard);
    alias.query_nested = Some(buffer_guard);
    alias.blocked = true;
    with_tail(dispatch, |dispatch| dispatch_dependent_provider_callback(
        dispatch, record, dependent_inst, exec_code_va,
        [provider_context, child_uid, marshal_window.component_base, 0],
        [0; PROVIDER_CALLBACK_STACK_QWORDS],
    ), move |_dispatch, result| {
        let alias = &mut pdo_aliases_mut()[alias_index];
        let (Some(request), Some(buffer)) =
            (alias.query_output.as_mut(), alias.query_nested.as_mut())
        else { return Err(STATUS_DEVICE_NOT_READY) };
        let written = result.and_then(|status| {
            if (status as u32 as i32) < 0 { return Ok(status); }
            let returned = |offset, bytes: u64| core::slice::from_raw_parts(
                (marshal_window.exec_base + offset) as *const u8, bytes as usize);
            // The caller's request keeps the address of its own buffer.
            let mut answer = original;
            answer[..DxgDeviceDescriptorRequest::NUMBERS].copy_from_slice(
                returned(0, DxgDeviceDescriptorRequest::NUMBERS as u64));
            buffer.write_bytes(record.provider_instance, provider_inst,
                record.provider_domain, returned(REQUEST_BYTES, length))?;
            request.write_bytes(record.provider_instance, provider_inst,
                record.provider_domain, &answer)?;
            Ok(status)
        });
        if written.is_err() {
            request.retain_uncertain();
            buffer.retain_uncertain();
            return written;
        }
        buffer.release()?;
        request.release()?;
        alias.query_output = None;
        alias.query_nested = None;
        alias.blocked = false;
        written
    })
}
