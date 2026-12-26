//! Exact-device dispatch and completion ownership of a lower control request across foreign
//! calls.
//! The canonical IRP remains live until an actual backend completion is acknowledged.

use alloc::vec::Vec;
use nt_status::NtStatus;
use nt_types::ClientId;

use crate::completion_ack::{CompletionAckReservation, CompletionAcknowledgement};
use crate::dispatch::{DispatchContext, IrpProjection, PnpBackendDispatch};
use crate::irp::{BufferAccess, IoBufferRef, IrpCompletionOrigin, IrpState};
use crate::lower_control_request::{DeviceCapabilitiesImage, LowerControlRequest};
use crate::object_port::ObjectManagerPort;
use crate::{CompletedIrp, DeviceId, DriverId, IoManager, IrpId};

#[derive(Debug)]
#[must_use = "dispatch or discard through the issuing I/O Manager"]
pub struct PreparedExternalControlIrp {
    manager_identity: u64,
    irp_id: IrpId,
    request: LowerControlRequest,
}

impl PreparedExternalControlIrp {
    pub fn irp_id(&self) -> IrpId { self.irp_id }
}

#[derive(Debug)]
#[must_use = "recover the retained owner from this rejection"]
pub struct ExternalControlRejection<T> {
    status: NtStatus,
    owner: T,
}

impl<T> ExternalControlRejection<T> {
    pub fn status(&self) -> NtStatus { self.status }
    pub fn into_owner(self) -> T { self.owner }
    pub fn owner(&self) -> &T { &self.owner }
    pub fn into_prepared(self) -> T { self.owner }
}

#[derive(Debug)]
struct Snapshot {
    projection: IrpProjection,
    client: ClientId,
    origin_driver: DriverId,
    origin_device: DeviceId,
    stack: Vec<(DriverId, DeviceId)>,
}

#[derive(Debug)]
#[must_use = "invoke the exact foreign route once"]
pub struct ExternalControlInvocation {
    prepared: PreparedExternalControlIrp,
    snapshot: Snapshot,
    /// The structure of a capability query, which the driver changes in place.
    capabilities: Option<DeviceCapabilitiesImage>,
}

impl ExternalControlInvocation {
    pub fn projection(&self) -> &IrpProjection { &self.snapshot.projection }
    pub fn irp_id(&self) -> IrpId { self.prepared.irp_id }

    pub fn invoke<F>(mut self, invoke: F) -> ExternalControlReturn
    where F: FnOnce(DispatchContext<'_>, &IrpProjection) -> PnpBackendDispatch {
        let payload = self.capabilities.as_mut().map_or(&mut [][..], |image| &mut image[..]);
        let context = DispatchContext::new(self.snapshot.projection.driver_id,
            self.snapshot.client, payload);
        let outcome = invoke(context, &self.snapshot.projection);
        ExternalControlReturn { invocation: self, outcome }
    }
}

#[derive(Debug)]
#[must_use = "reconcile through the issuing I/O Manager"]
pub struct ExternalControlReturn {
    invocation: ExternalControlInvocation,
    outcome: PnpBackendDispatch,
}

#[derive(Debug)]
#[must_use = "retain until terminal completion and exact ACK"]
pub struct RetainedExternalControl {
    returned: ExternalControlReturn,
}

impl RetainedExternalControl {
    pub fn irp_id(&self) -> IrpId { self.returned.invocation.irp_id() }
    pub fn outcome(&self) -> PnpBackendDispatch { self.returned.outcome }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalControlTerminalReceipt {
    irp_id: IrpId,
    status: NtStatus,
    information: u64,
    driver_pending: bool,
    capabilities: Option<DeviceCapabilitiesImage>,
}

impl ExternalControlTerminalReceipt {
    /// What the lower driver left in the structure of a capability query.
    pub fn capabilities(&self) -> Option<DeviceCapabilitiesImage> { self.capabilities }
    pub fn irp_id(&self) -> IrpId { self.irp_id }
    pub fn status(&self) -> NtStatus { self.status }
    pub fn information(&self) -> u64 { self.information }
    pub fn driver_pending(&self) -> bool { self.driver_pending }
}

#[derive(Debug)]
#[must_use = "retain a nonterminal owner"]
pub enum ExternalControlFinishResult {
    Terminal(ExternalControlTerminalReceipt),
    Retained(RetainedExternalControl),
}

#[derive(Debug)]
#[must_use = "invoke the exact completion ACK once"]
pub struct ExternalControlCompletionInvocation {
    owner: RetainedExternalControl,
    completion: CompletedIrp,
    reservation: CompletionAckReservation,
    backend_index: usize,
    /// False for a returned completion the I/O Manager holds (#420).
    backend_owed: bool,
}

impl ExternalControlCompletionInvocation {
    pub fn completion(&self) -> &CompletedIrp { &self.completion }
    pub fn backend_index(&self) -> usize { self.backend_index }
    /// Whether a backend retains this completion and is owed its ACK. A returned completion
    /// (#420) is held by the I/O Manager alone.
    pub fn owes_backend_acknowledgement(&self) -> bool { self.backend_owed }
    /// Issue the backend ACK once. A returned completion has no backend owner, so `invoke` is
    /// never called: the I/O Manager's own release is its whole acknowledgement.
    pub fn invoke<F>(self, invoke: F) -> ExternalControlCompletionReturn
    where F: FnOnce(&CompletedIrp) -> CompletionAcknowledgement {
        let acknowledgement = if self.backend_owed {
            invoke(&self.completion)
        } else {
            CompletionAcknowledgement::Acknowledged
        };
        ExternalControlCompletionReturn { invocation: self, acknowledgement }
    }
}

#[derive(Debug)]
#[must_use = "settle the foreign ACK result without replay"]
pub struct ExternalControlCompletionReturn {
    invocation: ExternalControlCompletionInvocation,
    acknowledgement: CompletionAcknowledgement,
}

impl ExternalControlCompletionReturn {
    pub fn acknowledgement(&self) -> CompletionAcknowledgement { self.acknowledgement }
}

impl<P: ObjectManagerPort> IoManager<P> {
    pub fn prepare_external_control_to_exact_device(
        &mut self, client: ClientId, device: DeviceId, requestor_tid: u64,
        request: LowerControlRequest,
    ) -> Result<PreparedExternalControlIrp, NtStatus> {
        if self.device(device).is_none_or(|d| d.delete_pending) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut irp = self.build_irp_record_at_device(client, device, None, request.major(),
            request.io_parameters())?;
        irp.requestor_tid = requestor_tid;
        irp.buffer = request.capabilities().map(|image| IoBufferRef {
            buffer_id: 0, offset: 0,
            len: image.len() as u32, input_len: image.len() as u32, output_len: image.len() as u32,
            access: BufferAccess::ReadWrite,
        });
        let manager_identity = self.ensure_ownership_identity()?;
        let irp_id = self.allocate_irp(irp)?;
        let route = (|| {
            let record = self.irp(irp_id).ok_or(NtStatus::INVALID_PARAMETER)?;
            let projection = IrpProjection::from_record(record)?;
            if projection.minor != request.minor()
                || projection.parameters != request.io_parameters() {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let driver = self.driver(projection.driver_id).ok_or(NtStatus::INVALID_PARAMETER)?;
            let target = driver.dispatch.get(request.major());
            let backend = target.mock_id().map(|id| id.0 as usize)
                .or_else(|| target.kernel_id().map(|id| id.0 as usize))
                .or_else(|| target.driver_peer_id().map(|id| id.0 as usize))
                .ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
            if backend >= self.backends.len() { return Err(NtStatus::INVALID_PARAMETER); }
            Ok(())
        })();
        if let Err(status) = route {
            self.free_irp(irp_id);
            return Err(status);
        }
        if !self.irp_mut(irp_id).unwrap().transition(IrpState::Initialized) {
            self.free_irp(irp_id);
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(PreparedExternalControlIrp { manager_identity, irp_id, request })
    }

    pub fn discard_prepared_external_control(&mut self, prepared: PreparedExternalControlIrp)
        -> Result<(), ExternalControlRejection<PreparedExternalControlIrp>> {
        let result = (|| {
            self.validate_prepared(&prepared, IrpState::Initialized)?;
            if !self.irp_mut(prepared.irp_id).unwrap().transition(IrpState::Failed) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            self.free_irp(prepared.irp_id).ok_or(NtStatus::INVALID_PARAMETER)?;
            Ok(())
        })();
        result.map_err(|status| ExternalControlRejection { status, owner: prepared })
    }

    fn validate_prepared(&self, prepared: &PreparedExternalControlIrp, state: IrpState)
        -> Result<(), NtStatus> {
        if prepared.manager_identity == 0 || prepared.manager_identity != self.ownership_identity() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let irp = self.irp(prepared.irp_id).ok_or(NtStatus::INVALID_PARAMETER)?;
        let request = prepared.request;
        if irp.state != state || irp.origin_major != request.major() || irp.file_id.is_some()
            || !irp.current_stack().is_some_and(|stack|
                stack.major == request.major() && stack.minor == request.minor()
                    && stack.parameters == request.io_parameters()) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(())
    }

    pub fn begin_prepared_external_control(&mut self, prepared: PreparedExternalControlIrp)
        -> Result<ExternalControlInvocation, ExternalControlRejection<PreparedExternalControlIrp>> {
        let snapshot = (|| {
            self.validate_prepared(&prepared, IrpState::Initialized)?;
            let irp = self.irp(prepared.irp_id).unwrap();
            let projection = IrpProjection::from_record(irp)?;
            let mut stack = Vec::new();
            stack.try_reserve_exact(irp.stack.len()).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            stack.extend(irp.stack.iter().map(|s| (s.driver_id, s.device_id)));
            Ok(Snapshot { projection, client: irp.client_id,
                origin_driver: irp.origin_driver_id, origin_device: irp.origin_device_id, stack })
        })();
        match snapshot {
            Err(status) => Err(ExternalControlRejection { status, owner: prepared }),
            Ok(snapshot) => {
                assert!(self.irp_mut(prepared.irp_id).unwrap().transition(IrpState::Dispatched));
                let capabilities = prepared.request.capabilities();
                Ok(ExternalControlInvocation { prepared, snapshot, capabilities })
            }
        }
    }

    fn validate_invocation(&self, invocation: &ExternalControlInvocation)
        -> Result<(), NtStatus> {
        let p = &invocation.prepared;
        if p.manager_identity == 0 || p.manager_identity != self.ownership_identity() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let irp = self.irp(p.irp_id).ok_or(NtStatus::INVALID_PARAMETER)?;
        let s = &invocation.snapshot;
        if irp.state == IrpState::Allocated || irp.state == IrpState::Initialized
            || irp.id != s.projection.irp_id || irp.client_id != s.client
            || irp.origin_major != p.request.major() || irp.file_id.is_some()
            || irp.origin_driver_id != s.origin_driver || irp.origin_device_id != s.origin_device
            || irp.origin_minor != s.projection.minor
            || irp.requestor_tid != s.projection.requestor_tid
            || irp.stack.len() != s.stack.len()
            || !irp.stack.iter().zip(&s.stack).all(|(entry, pair)|
                (entry.driver_id, entry.device_id) == *pair)
            || !irp.current_stack().is_some_and(|stack|
                stack.major == p.request.major() && stack.minor == s.projection.minor
                    && stack.parameters == s.projection.parameters) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(())
    }

    pub fn finish_external_control(&mut self, returned: ExternalControlReturn)
        -> Result<ExternalControlFinishResult, ExternalControlRejection<ExternalControlReturn>> {
        if let Err(status) = self.validate_invocation(&returned.invocation) {
            return Err(ExternalControlRejection { status, owner: returned });
        }
        let id = returned.invocation.irp_id();
        if self.irp(id).is_none_or(|irp| irp.state != IrpState::Dispatched) {
            return Ok(ExternalControlFinishResult::Retained(RetainedExternalControl { returned }));
        }
        match returned.outcome {
            PnpBackendDispatch::Returned { status, information } => {
                let irp = self.irp_mut(id).unwrap();
                irp.status = status;
                irp.information = information;
                assert!(irp.transition(IrpState::Completing));
                assert!(irp.transition(IrpState::Completed));
                self.free_irp(id);
                Ok(ExternalControlFinishResult::Terminal(ExternalControlTerminalReceipt {
                    irp_id: id, status, information, driver_pending: false,
                    capabilities: returned.invocation.capabilities,
                }))
            }
            PnpBackendDispatch::Pending => {
                let irp = self.irp_mut(id).unwrap();
                irp.status = NtStatus::PENDING;
                assert!(irp.transition(IrpState::Pending));
                Ok(ExternalControlFinishResult::Retained(RetainedExternalControl { returned }))
            }
            PnpBackendDispatch::NotDispatched { .. }
            | PnpBackendDispatch::Indeterminate { .. } => {
                assert!(self.irp_mut(id).unwrap().transition(IrpState::Indeterminate));
                Ok(ExternalControlFinishResult::Retained(RetainedExternalControl { returned }))
            }
        }
    }

    /// The answer of a capability query is collected before the backend may release it. A copy
    /// that cannot be made yet gives the owner back unchanged, to ask again.
    pub fn prepare_external_control_completion(&mut self, mut owner: RetainedExternalControl)
        -> Result<ExternalControlCompletionInvocation, ExternalControlRejection<RetainedExternalControl>> {
        let valid = (|| {
            self.validate_invocation(&owner.returned.invocation)?;
            if !matches!(owner.returned.outcome, PnpBackendDispatch::Pending) {
                return Err(NtStatus::INVALID_DEVICE_REQUEST);
            }
            let completion = self.completed_irp_snapshot(owner.irp_id()).ok_or(NtStatus::PENDING)?;
            let irp = self.irp(completion.id).ok_or(NtStatus::INVALID_PARAMETER)?;
            if completion.major != owner.returned.invocation.prepared.request.major() || completion.minor != owner.returned.invocation.snapshot.projection.minor
                || completion.completion_origin != IrpCompletionOrigin::Driver
                || completion.status == NtStatus::PENDING || irp.completion_ack_reservation.is_some()
                || irp.detached_file_owner || !self.completed_irps.contains(&completion.id)
                || !irp.current_stack().is_some_and(|stack|
                    stack.major == completion.major && stack.parameters == owner.returned.invocation.snapshot.projection.parameters) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let backend_index = self.driver(completion.completion_driver_id)
                .map(|d| d.backend.0 as usize).filter(|i| *i < self.backends.len())
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            let backend_owed = self.completion_owes_backend(completion.id);
            if backend_owed && self.backends[backend_index].is_faulted() {
                return Err(NtStatus::DEVICE_NOT_CONNECTED);
            }
            if let Some(image) = owner.returned.invocation.capabilities.as_mut() {
                let mut answer = [0; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
                if self.copy_completed_pnp_payload(completion.id, 0, &mut answer)? != answer.len() {
                    return Err(NtStatus::INVALID_DEVICE_REQUEST);
                }
                *image = answer;
            }
            let reservation = CompletionAckReservation::new(self.ownership_identity(), completion.id)?;
            Ok((completion, reservation, backend_index, backend_owed))
        })();
        match valid {
            Err(status) => Err(ExternalControlRejection { status, owner }),
            Ok((completion, reservation, backend_index, backend_owed)) => {
                self.irps.get_mut(completion.id).unwrap().completion_ack_reservation = Some(reservation);
                Ok(ExternalControlCompletionInvocation {
                    owner, completion, reservation, backend_index, backend_owed,
                })
            }
        }
    }

    /// A backend that proved no handler entry transfers no effect. Retire its untouched
    /// canonical packet before replying with the original rejection to the source caller.
    pub fn discard_not_dispatched_external_control(&mut self, owner: RetainedExternalControl)
        -> Result<NtStatus, ExternalControlRejection<RetainedExternalControl>> {
        let result = (|| {
            self.validate_invocation(&owner.returned.invocation)?;
            let PnpBackendDispatch::NotDispatched { status } = owner.returned.outcome else {
                return Err(NtStatus::INVALID_DEVICE_REQUEST);
            };
            let irp = self.irp(owner.irp_id()).ok_or(NtStatus::INVALID_PARAMETER)?;
            if irp.state != IrpState::Indeterminate || irp.completion_ack_reservation.is_some() {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            self.free_irp(owner.irp_id()).ok_or(NtStatus::INVALID_PARAMETER)?;
            Ok(status)
        })();
        result.map_err(|status| ExternalControlRejection { status, owner })
    }

    pub fn finish_external_control_completion(&mut self, returned: ExternalControlCompletionReturn)
        -> Result<ExternalControlTerminalReceipt, ExternalControlRejection<ExternalControlCompletionReturn>> {
        let invocation = &returned.invocation;
        let valid = (|| {
            self.validate_invocation(&invocation.owner.returned.invocation)?;
            let irp = self.irp(invocation.completion.id).ok_or(NtStatus::INVALID_PARAMETER)?;
            if irp.completion_ack_reservation != Some(invocation.reservation)
                || !invocation.reservation.matches(self.ownership_identity(), invocation.completion.id)
                || self.completed_irp_snapshot(invocation.completion.id) != Some(invocation.completion)
                || !self.completed_irps.contains(&invocation.completion.id)
                || self.driver(invocation.completion.completion_driver_id)
                    .map(|d| d.backend.0 as usize) != Some(invocation.backend_index) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            returned.acknowledgement.checked_status()
        })();
        if let Err(status) = valid {
            return Err(ExternalControlRejection { status, owner: returned });
        }
        if let Err(status) = self.retire_acknowledged_completion(&invocation.completion,
            Some(invocation.reservation)) {
            return Err(ExternalControlRejection { status, owner: returned });
        }
        let c = invocation.completion;
        Ok(ExternalControlTerminalReceipt { irp_id: c.id, status: c.status,
            information: c.information, driver_pending: true,
            capabilities: invocation.owner.returned.invocation.capabilities })
    }

    /// Only a checked no-entry ACK can be attempted again. The same reserved completion and
    /// backend route remain attached to the returned invocation.
    pub fn retry_external_control_completion(&mut self, returned: ExternalControlCompletionReturn)
        -> Result<ExternalControlCompletionInvocation,
            ExternalControlRejection<ExternalControlCompletionReturn>> {
        let result = (|| {
            if !matches!(returned.acknowledgement,
                CompletionAcknowledgement::NotEntered { .. }) {
                return Err(NtStatus::INVALID_DEVICE_REQUEST);
            }
            let invocation = &returned.invocation;
            self.validate_invocation(&invocation.owner.returned.invocation)?;
            let irp = self.irp(invocation.completion.id).ok_or(NtStatus::INVALID_PARAMETER)?;
            if irp.completion_ack_reservation != Some(invocation.reservation)
                || !invocation.reservation.matches(self.ownership_identity(), invocation.completion.id)
                || self.completed_irp_snapshot(invocation.completion.id) != Some(invocation.completion)
                || !self.completed_irps.contains(&invocation.completion.id)
                || self.driver(invocation.completion.completion_driver_id)
                    .map(|d| d.backend.0 as usize) != Some(invocation.backend_index)
                || self.backends.get(invocation.backend_index).is_none_or(|b| b.is_faulted()) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(returned.invocation),
            Err(status) => Err(ExternalControlRejection { status, owner: returned }),
        }
    }
}
