//! Retained direct START for a service-less raw PDO.
//!
//! The canonical provider IRP, PnP token, and the request that asked for the START stay
//! together until the exact terminal receipt commits the devnode. The request is a user-mode
//! call or a child the kernel starts itself. A provider effect with an uncertain
//! outcome cannot be replayed or converted into a successful no-IRP reply.

use crate::driver_launch::{
    self, HostedAcceptedPdoProviderOwner, HostedRawPdoStartDiscard,
    HostedRawPdoStartProgress, HostedRawPdoStartTerminal,
};
use nt_pnp_manager::{PnpDispatchToken, StartDeviceLifecycleReceipt, StartDeviceRequestIdentity};

enum Stage {
    /// Token admission failed. Only a proven discard may release this owner.
    Unentered(HostedAcceptedPdoProviderOwner),
    Provider(HostedAcceptedPdoProviderOwner),
    Terminal(HostedRawPdoStartTerminal),
}

pub(crate) enum RawPdoStartProgress<R = StartDeviceRequestIdentity> {
    Awaiting,
    NotEntered {
        request: Option<R>,
        status: u32,
    },
    Complete {
        request: Option<R>,
        receipt: StartDeviceLifecycleReceipt,
        status: u32,
    },
    OwnershipLost {
        request: R,
        irp_id: u64,
        status: u32,
    },
    Released,
}

pub(crate) struct OwnedHostedRawPdoStart<R = StartDeviceRequestIdentity> {
    pdo: u64,
    provider_irp: nt_io_manager::IrpId,
    token: Option<PnpDispatchToken>,
    request: Option<R>,
    stage: Option<Stage>,
    no_effect_status: u32,
}

impl<R: Copy> OwnedHostedRawPdoStart<R> {
    /// Admit a prepared START to the PnP manager. The provider is entered by `drive`.
    pub(crate) unsafe fn begin(
        pdo: u64,
        owner: HostedAcceptedPdoProviderOwner,
        provider_irp: nt_io_manager::IrpId,
        request: R,
    ) -> Self {
        match driver_launch::begin_hosted_raw_pdo_start_dispatch(pdo, provider_irp) {
            Ok(token) => Self::new(pdo, owner, provider_irp, token, request),
            Err(status) => Self::without_token(
                pdo, owner, provider_irp, request, status.raw() as u32,
            ),
        }
    }

    fn new(
        pdo: u64,
        owner: HostedAcceptedPdoProviderOwner,
        provider_irp: nt_io_manager::IrpId,
        token: PnpDispatchToken,
        request: R,
    ) -> Self {
        Self { pdo, provider_irp, token: Some(token), request: Some(request),
            stage: Some(Stage::Provider(owner)), no_effect_status: 0 }
    }

    fn without_token(
        pdo: u64,
        owner: HostedAcceptedPdoProviderOwner,
        provider_irp: nt_io_manager::IrpId,
        request: R,
        no_effect_status: u32,
    ) -> Self {
        Self { pdo, provider_irp, token: None, request: Some(request),
            stage: Some(Stage::Unentered(owner)), no_effect_status }
    }

    pub(crate) fn provider_irp(&self) -> u64 { self.provider_irp.raw() }

    pub(crate) fn request_identity(&self) -> Option<R> {
        self.request
    }

    pub(crate) fn needs_completion_redrive(&self) -> bool {
        self.stage.is_some()
    }

    fn ownership_lost(&mut self, status: u32) -> RawPdoStartProgress<R> {
        match self.request.take() {
            Some(request) => RawPdoStartProgress::OwnershipLost {
                request, irp_id: self.provider_irp.raw(), status,
            },
            None => RawPdoStartProgress::Awaiting,
        }
    }

    pub(crate) unsafe fn drive(
        &mut self,
        actions: crate::hosted_pnp_start::PnpDeviceActions,
    ) -> RawPdoStartProgress<R> {
        // A hung AddDevice holds every PnP device action (#382 S4f).
        if actions.held() && self.stage.is_some() {
            return RawPdoStartProgress::Awaiting;
        }
        let Some(stage) = self.stage.take() else { return RawPdoStartProgress::Released };
        match stage {
            Stage::Unentered(owner) => match driver_launch::discard_hosted_raw_pdo_start(owner) {
                HostedRawPdoStartDiscard::Retired => RawPdoStartProgress::NotEntered {
                    request: self.request.take(), status: self.no_effect_status,
                },
                HostedRawPdoStartDiscard::Retained(owner) => {
                    self.stage = Some(Stage::Unentered(owner));
                    self.ownership_lost(nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw() as u32)
                }
            },
            Stage::Provider(owner) => match driver_launch::advance_hosted_raw_pdo_start(owner) {
                HostedRawPdoStartProgress::Awaiting(owner) => {
                    self.stage = Some(Stage::Provider(owner));
                    RawPdoStartProgress::Awaiting
                }
                HostedRawPdoStartProgress::Ready(terminal) => {
                    self.stage = Some(Stage::Terminal(terminal));
                    self.drive(actions)
                }
                HostedRawPdoStartProgress::Indeterminate { status, owner } => {
                    self.stage = Some(Stage::Provider(owner));
                    self.ownership_lost(status.raw() as u32)
                }
                HostedRawPdoStartProgress::NotEntered { status, owner } => {
                    let Some(token) = self.token.as_ref() else {
                        self.stage = Some(Stage::Provider(owner));
                        return self.ownership_lost(nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw() as u32);
                    };
                    if driver_launch::abort_hosted_raw_pdo_start_dispatch(token, self.provider_irp).is_ok() {
                        // Provider discard was proven; no canonical effect can arrive later.
                        drop(owner);
                        self.token = None;
                        RawPdoStartProgress::NotEntered {
                            request: self.request.take(), status: status.raw() as u32,
                        }
                    } else {
                        self.stage = Some(Stage::Provider(owner));
                        self.ownership_lost(status.raw() as u32)
                    }
                }
            },
            Stage::Terminal(terminal) => {
                let Some(token) = self.token.as_ref() else {
                    self.stage = Some(Stage::Terminal(terminal));
                    return self.ownership_lost(nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw() as u32);
                };
                match terminal.complete(token, self.pdo) {
                    Ok((receipt, status)) => {
                        self.token = None;
                        RawPdoStartProgress::Complete {
                            request: self.request.take(), receipt, status: status.raw() as u32,
                        }
                    }
                    Err((_, terminal)) => {
                        self.stage = Some(Stage::Terminal(terminal));
                        self.ownership_lost(nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw() as u32)
                    }
                }
            }
        }
    }
}
