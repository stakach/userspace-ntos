//! Owned PnP invocation across a foreign call, without a live I/O Manager borrow.

use super::*;
use crate::source_irp_auxiliary::SourcePoolAllocationIdentity;

#[path = "detached_external_pnp_completion.rs"]
mod completion;
pub use completion::{
    ExternalPnpCompletionInvocation, ExternalPnpCompletionRejection, ExternalPnpCompletionReturn,
    ExternalPnpCompletionPrepareRefusalReason,
    ExternalPnpFilterCompletionInvocation, ExternalPnpFilterCompletionReturn,
    ExternalPnpFilterOutput,
};

#[derive(Debug)]
struct Snapshot {
    projection: IrpProjection,
    client: ClientId,
    origin_driver: DriverId,
    origin_device: DeviceId,
    minor: u8,
    relation_type: Option<u32>,
    location: u8,
    stack: Vec<(DriverId, DeviceId)>,
}

#[derive(Debug)]
#[must_use = "invoke once or retain the dispatched owner"]
pub struct ExternalPnpInvocation {
    prepared: PreparedExternalPnpIrp,
    snapshot: Snapshot,
}

#[derive(Debug)]
#[must_use = "reconcile through the issuing I/O Manager; never repeat foreign invocation"]
pub struct ExternalPnpReturn {
    invocation: ExternalPnpInvocation,
    outcome: PnpBackendDispatch,
}

#[derive(Debug)]
#[must_use = "retain nonterminal PnP ownership until checked completion reconciliation"]
pub struct RetainedExternalPnp {
    owner: ExternalPnpReturn,
    outcome: ExternalPnpDispatchResult,
    filter_input_allocation: Option<SourcePoolAllocationIdentity>,
}

impl RetainedExternalPnp {
    pub fn irp_id(&self) -> IrpId {
        self.owner.irp_id()
    }
    pub fn payload(&self) -> &[u8] {
        self.owner.payload()
    }
    pub fn outcome(&self) -> &ExternalPnpDispatchResult {
        &self.outcome
    }

    /// Bind the native input allocation observed before the provider's MajorFunction ran. The
    /// adapter must keep it live and verify its physical identity and generation again when it
    /// reports a borrowed terminal pointer.
    pub fn bind_filter_input_allocation(
        &mut self,
        allocation: SourcePoolAllocationIdentity,
    ) -> Result<(), NtStatus> {
        let input_len = match &self.owner.invocation.snapshot.projection.parameters {
            IoParameters::Pnp(parameters)
                if parameters.minor == nt_pnp_abi::IRP_MN_FILTER_RESOURCE_REQUIREMENTS =>
            {
                parameters.filter_resource_requirements_len()
            }
            _ => None,
        };
        if self.filter_input_allocation.is_some()
            || !input_len.is_some_and(|len| {
                len as usize == self.payload().len()
                    && allocation.capacity >= u64::from(len)
                    && allocation.component_address != 0
                    && allocation.pool_generation != 0
                    && allocation.component_address.checked_add(allocation.capacity).is_some()
            })
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.filter_input_allocation = Some(allocation);
        Ok(())
    }
}

/// The retained variant deliberately has no invocation or scalar-ACK consumption API. Native
/// integration requires a subsequent checked detached completion acknowledgement contract.
#[derive(Debug)]
#[must_use = "retain the nonterminal owner or consume the actual terminal result"]
pub enum ExternalPnpFinishResult {
    Terminal(ExternalPnpDispatchResult),
    Retained(RetainedExternalPnp),
    /// The driver's lane was in use and the driver was not entered. The same request can be
    /// begun again.
    NotEntered {
        status: NtStatus,
        prepared: PreparedExternalPnpIrp,
    },
}

#[derive(Debug)]
#[must_use = "retain the rejected return and its payload"]
pub struct ExternalPnpFinishRejection {
    status: NtStatus,
    owner: ExternalPnpReturn,
}

impl ExternalPnpFinishRejection {
    pub fn status(&self) -> NtStatus {
        self.status
    }
    pub fn owner(&self) -> &ExternalPnpReturn {
        &self.owner
    }
    pub fn into_owner(self) -> ExternalPnpReturn {
        self.owner
    }
}

impl ExternalPnpReturn {
    pub fn irp_id(&self) -> IrpId {
        self.invocation.prepared.irp_id
    }
    pub fn payload(&self) -> &[u8] {
        &self.invocation.prepared.payload
    }
    pub fn outcome(&self) -> &PnpBackendDispatch {
        &self.outcome
    }
}

impl ExternalPnpInvocation {
    pub fn irp_id(&self) -> IrpId {
        self.prepared.irp_id
    }
    pub fn projection(&self) -> &IrpProjection {
        &self.snapshot.projection
    }
    pub fn client(&self) -> ClientId {
        self.snapshot.client
    }
    pub fn payload(&self) -> &[u8] {
        &self.prepared.payload
    }

    /// Consumes the sole invocation owner. The caller authenticates the actual foreign route;
    /// this closure deliberately receives no manager reference or borrowed manager backend.
    pub fn invoke<F>(mut self, invoke: F) -> ExternalPnpReturn
    where
        F: FnOnce(DispatchContext<'_>, &IrpProjection) -> PnpBackendDispatch,
    {
        let context = DispatchContext::new(
            self.snapshot.projection.driver_id,
            self.snapshot.client,
            &mut self.prepared.payload,
        );
        let outcome = invoke(context, &self.snapshot.projection);
        ExternalPnpReturn {
            invocation: self,
            outcome,
        }
    }
}

impl<P> IoManager<P> {
    pub fn begin_prepared_external_pnp(
        &mut self,
        prepared: PreparedExternalPnpIrp,
    ) -> Result<ExternalPnpInvocation, PreparedExternalPnpRejection> {
        let result = (|| {
            if prepared.manager_identity == 0
                || prepared.manager_identity != self.ownership_identity()
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let irp = self
                .irp(prepared.irp_id)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            if irp.origin_major != nt_io_abi::major::IRP_MJ_PNP
                || irp.state != IrpState::Initialized
                || irp.file_id.is_some()
                || !irp.buffer.is_some_and(|buffer| {
                    irp.current_stack().is_some_and(|stack| {
                        stack.major == nt_io_abi::major::IRP_MJ_PNP
                            && match &stack.parameters {
                                IoParameters::Pnp(parameters) => {
                                    buffer.input_len == parameters.input_len()
                                        && buffer.output_len == parameters.output_len()
                                        && buffer.len as usize == prepared.payload.len()
                                }
                                _ => false,
                            }
                    })
                })
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let projection = IrpProjection::from_record(irp)?;
            let mut stack = Vec::new();
            stack
                .try_reserve_exact(irp.stack.len())
                .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            stack.extend(
                irp.stack
                    .iter()
                    .map(|entry| (entry.driver_id, entry.device_id)),
            );
            Ok(Snapshot {
                projection,
                client: irp.client_id,
                origin_driver: irp.origin_driver_id,
                origin_device: irp.origin_device_id,
                minor: irp.origin_minor,
                relation_type: irp.origin_pnp_relation_type,
                location: irp.current_location,
                stack,
            })
        })();
        match result {
            Err(status) => Err(PreparedExternalPnpRejection { status, prepared }),
            Ok(snapshot) => {
                assert!(self
                    .irp_mut(prepared.irp_id)
                    .unwrap()
                    .transition(IrpState::Dispatched));
                Ok(ExternalPnpInvocation { prepared, snapshot })
            }
        }
    }

    pub fn finish_external_pnp(
        &mut self,
        returned: ExternalPnpReturn,
    ) -> Result<ExternalPnpFinishResult, ExternalPnpFinishRejection> {
        let valid = self
            .validate_external_pnp_invocation(&returned.invocation)
            .map_err(|_| NtStatus::INVALID_PARAMETER);
        if let Err(status) = valid {
            return Err(ExternalPnpFinishRejection {
                status,
                owner: returned,
            });
        }
        let ExternalPnpReturn {
            invocation,
            outcome,
        } = returned;
        let ExternalPnpInvocation { prepared, snapshot } = invocation;
        if self.restore_busy_external_pnp(prepared.irp_id, snapshot.location, outcome) {
            return Ok(ExternalPnpFinishResult::NotEntered {
                status: NtStatus::DEVICE_BUSY,
                prepared,
            });
        }
        let mut prepared = Some(prepared);
        let result = self.reconcile_external_pnp_retaining(&mut prepared, outcome);
        Ok(match prepared {
            None => ExternalPnpFinishResult::Terminal(result),
            Some(prepared) => ExternalPnpFinishResult::Retained(RetainedExternalPnp {
                owner: ExternalPnpReturn {
                    invocation: ExternalPnpInvocation { prepared, snapshot },
                    outcome,
                },
                outcome: result,
                filter_input_allocation: None,
            }),
        })
    }

    fn validate_external_pnp_invocation(
        &self,
        invocation: &ExternalPnpInvocation,
    ) -> Result<(), ExternalPnpCompletionPrepareRefusalReason> {
        use ExternalPnpCompletionPrepareRefusalReason as Reason;
        let prepared = &invocation.prepared;
        let snapshot = &invocation.snapshot;
        if prepared.manager_identity == 0 || prepared.manager_identity != self.ownership_identity()
        {
            return Err(Reason::ManagerIdentity);
        }
        let irp = self
            .irp(prepared.irp_id)
            .ok_or(Reason::MissingCanonicalIrp)?;
        if irp.id != snapshot.projection.irp_id {
            return Err(Reason::CanonicalIrpId);
        }
        if irp.client_id != snapshot.client {
            return Err(Reason::Client);
        }
        if matches!(irp.state, IrpState::Allocated | IrpState::Initialized) {
            return Err(Reason::IrpState);
        }
        if irp.origin_driver_id != snapshot.origin_driver {
            return Err(Reason::OriginDriver);
        }
        if irp.origin_device_id != snapshot.origin_device {
            return Err(Reason::OriginDevice);
        }
        if irp.origin_major != nt_io_abi::major::IRP_MJ_PNP {
            return Err(Reason::OriginMajor);
        }
        if irp.origin_minor != snapshot.minor {
            return Err(Reason::OriginMinor);
        }
        if irp.origin_pnp_relation_type != snapshot.relation_type {
            return Err(Reason::RelationType);
        }
        if irp.file_id.is_some() {
            return Err(Reason::FileOwner);
        }
        if irp.requestor_tid != snapshot.projection.requestor_tid {
            return Err(Reason::RequestorThread);
        }
        if irp.user_data != snapshot.projection.user_data {
            return Err(Reason::UserData);
        }
        if irp.buffer != snapshot.projection.buffer {
            return Err(Reason::Buffer);
        }
        if irp.stack.len() != snapshot.stack.len() {
            return Err(Reason::StackLength);
        }
        if !irp
            .stack
            .iter()
            .zip(&snapshot.stack)
            .all(|(entry, pair)| (entry.driver_id, entry.device_id) == *pair)
        {
            return Err(Reason::StackIdentity);
        }
        if !irp
            .current_stack()
            .is_some_and(|stack| stack.major == nt_io_abi::major::IRP_MJ_PNP)
        {
            return Err(Reason::CurrentStackMajor);
        }
        Ok(())
    }
}
