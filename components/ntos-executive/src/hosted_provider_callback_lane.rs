//! A second lane for the calls of a library into a driver that it serves (#1269).
//!
//! On NT such a call is an ordinary nested call, or runs beside whatever else the driver does.
//! `ndis.sys` completes a send while the protocol that made it is still inside `NdisSend`: that
//! protocol's main lane is parked in the send, so its completion handler needs another one.

use super::*;
use hosted_provider_export_lane::{Caller, PrepareState};

/// The lane exists before the first such call: a library may call at `DISPATCH_LEVEL`, where
/// nothing can wait for a thread to start.
pub(super) unsafe fn queue(record: HostedProviderCallbackRecord) {
    let _ = state(record);
}

unsafe fn state(record: HostedProviderCallbackRecord) -> Option<HostedProviderObjectOwner> {
    let owner = hosted_provider_object_owner_for_pair(
        record.provider_instance, record.dependent_instance)?;
    matches!(
        hosted_provider_export_lane::prepare(
            record.dependent_instance, Caller::Library(record.provider_instance), owner,
            record.provider_publication_cookie),
        Ok(PrepareState::Ready)
    ).then_some(owner)
}

/// The driver as the call has to see it, with the bank and the capabilities of the second lane,
/// and that lane's marshal window. `None` when the lane has not started or is in use itself, or
/// when the call is for an adapter that is in one already.
pub(super) unsafe fn target(
    record: HostedProviderCallbackRecord,
    driver: DriverInstance,
) -> Option<(DriverInstance, HostedProviderMarshalWindow)> {
    let owner = state(record)?;
    if hosted_dxg_registration::adapter_in_call(record) { return None; }
    let lane = hosted_provider_export_lane::select(
        record.dependent_instance, Caller::Library(record.provider_instance), owner,
        record.provider_publication_cookie)?;
    let window = HostedProviderMarshalWindow::new(
        lane.component_shared.checked_add(SH_PROVIDER_EXPORT_MARSHAL_BASE)?,
        lane.executive_shared.checked_add(SH_PROVIDER_EXPORT_MARSHAL_BASE)?,
        SH_PROVIDER_EXPORT_MARSHAL_BYTES,
    )?;
    let driver = DriverInstance {
        exec_shared_va: lane.executive_shared,
        cnode: lane.cnode,
        ..driver
    };
    Some((driver, window))
}
