//! The kernel's own START of devices without a driver, for the critical child queue.
//!
//! The bus reported that it can run such a device alone, so the START goes straight to the
//! bus driver's device. The queue claim takes the place of the caller that a user-mode START
//! has: it retires with the provider's result, or stays uncertain with the retained IRP.

use alloc::vec::Vec;

use crate::driver_launch;
use crate::hosted_pnp_start::PnpDeviceActions;
use crate::hosted_raw_pdo_start::{OwnedHostedRawPdoStart, RawPdoStartProgress};
use nt_pnp_manager::CriticalChildStartClaim;

pub(crate) struct CriticalRawStarts {
    rows: Vec<OwnedHostedRawPdoStart<CriticalChildStartClaim>>,
}

impl CriticalRawStarts {
    pub(crate) const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    pub(crate) fn needs_redrive(&self) -> bool {
        self.rows.iter().any(OwnedHostedRawPdoStart::needs_completion_redrive)
    }

    /// Take over the claimed child. The first `drive` sends the START.
    pub(crate) unsafe fn begin(&mut self, claim: CriticalChildStartClaim, instance: &str) {
        // The row is reserved before the IRP exists, so the owner always has a place.
        if self.rows.try_reserve(1).is_err() {
            driver_launch::complete_hosted_critical_child_start(
                claim, nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw() as u32,
            );
            return;
        }
        match driver_launch::prepare_hosted_raw_pdo_start_for_instance(instance) {
            Ok((pdo, owner)) => {
                let irp = owner.direct_provider_irp()
                    .expect("a START prepared for the PDO itself has its provider IRP");
                self.rows.push(OwnedHostedRawPdoStart::begin(pdo, owner, irp, claim));
            }
            Err(status) => {
                driver_launch::complete_hosted_critical_child_start(claim, status.raw() as u32);
            }
        }
    }

    /// The caller keeps `begin` and `drive` from running again while a provider is entered.
    pub(crate) unsafe fn drive(&mut self, actions: PnpDeviceActions) -> u64 {
        let mut progress = 0;
        self.rows.retain_mut(|start| {
            let (claim, status) = match start.drive(actions) {
                RawPdoStartProgress::Awaiting => return true,
                RawPdoStartProgress::Released => return false,
                RawPdoStartProgress::OwnershipLost { request, .. } => {
                    driver_launch::quarantine_hosted_critical_child_start(request);
                    progress += 1;
                    return true;
                }
                RawPdoStartProgress::NotEntered { request, status }
                | RawPdoStartProgress::Complete { request, status, .. } => (request, status),
            };
            // A claim that was given up as uncertain has no result left to record.
            if let Some(claim) = claim {
                driver_launch::complete_hosted_critical_child_start(claim, status);
            }
            progress += 1;
            false
        });
        progress
    }
}
