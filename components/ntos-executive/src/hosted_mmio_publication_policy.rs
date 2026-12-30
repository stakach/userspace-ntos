//! Decide whether the register maps a driver made let its StartDevice be published.

use super::*;

/// Every map the driver still has must be a settled one of its assigned memory. Whether it maps
/// that memory at all is its own choice.
/// The caller supplies assigned resource IDs and resource-manager mapping identity for live maps.
pub(super) fn validate_receipts(
    resources: &[SharedAddressResource],
    ledger: Option<&nt_hosted_runtime::MmioRequestLedger>,
    owner: nt_hosted_runtime::MmioRequestOwner,
    mut mapping_info: impl FnMut(u64) -> Option<(u64, u64, u64)>,
    mut resource_id_for_index: impl FnMut(u8) -> Option<u64>,
) -> Result<(), nt_status::NtStatus> {
    if let Some(ledger) = ledger {
        for (request, va, backing, phase) in ledger.owner_rows(owner) {
            let Some(nt_hosted_runtime::MmioRequestBacking::Assigned {
                resource_id,
                mapping_id,
            }) = backing
            else {
                return Err(nt_status::NtStatus::DEVICE_BUSY);
            };
            if phase != nt_hosted_runtime::MmioRequestPhase::Ready
                || va.is_none()
                || !resources.iter().any(|resource| {
                    resource.kind == SH_RESOURCE_ADDRESS_KIND_MEMORY
                        && resource_id_for_index(resource.resource_index) == Some(resource_id)
                })
                || mapping_info(mapping_id)
                    != Some((resource_id, request.physical_start, request.length))
            {
                return Err(nt_status::NtStatus::DEVICE_BUSY);
            }
        }
    }
    Ok(())
}
