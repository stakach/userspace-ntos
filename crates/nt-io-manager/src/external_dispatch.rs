//! External synchronous dispatch adapters.
//!
//! These helpers let an integration host that already owns object/file lifetime
//! feed a real I/O Manager IRP through the canonical driver/device stores and
//! dispatch backend. They are deliberately narrower than `open`/`read`/`write`:
//! the caller supplies the target id, optional canonical file id, and any
//! transport-local file cookie in `user_data`.

use alloc::vec::Vec;

use nt_status::NtStatus;
use nt_types::{AccessMask, ClientId, ObjectId, UnicodeString};

use crate::dispatch::{DispatchContext, DispatchOutcome, IrpProjection, PnpBackendDispatch};
use crate::file::{CreateOptions, FileRecord, FileState, ShareAccess};
use crate::irp::{
    BufferAccess, IoBufferRef, IoParameters, IrpCompletionOrigin, IrpState, PnpParameters,
    StackFlags,
};
use crate::object_port::ObjectManagerPort;
use crate::{DeviceId, DriverId, FileId, IoManager, IrpId};

#[path = "detached_external_pnp.rs"]
mod detached;
pub use detached::{ExternalPnpFinishRejection, ExternalPnpFinishResult, ExternalPnpInvocation,
    ExternalPnpReturn, RetainedExternalPnp};
pub use detached::{ExternalPnpCompletionInvocation, ExternalPnpCompletionReturn,
    ExternalPnpCompletionRejection, ExternalPnpCompletionPrepareRefusalReason,
    ExternalPnpFilterCompletionInvocation,
    ExternalPnpFilterCompletionReturn, ExternalPnpFilterOutput};

pub(crate) fn validate_external_parameter_layout(
    major: u8,
    params: &IoParameters,
    stack_flags: StackFlags,
    input_len: u32,
    output_len: u32,
    system_buffer_len: usize,
) -> Result<(), NtStatus> {
    match params {
        IoParameters::Scsi(parameters) => {
            let transfer = parameters.data_length
                .checked_add(u32::from(parameters.sense_length))
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            if major != nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                || input_len != transfer
                || output_len != transfer.checked_add(64 + 0x58).ok_or(NtStatus::INVALID_PARAMETER)?
                || system_buffer_len != input_len.max(output_len) as usize
                || !stack_flags.is_empty()
            { return Err(NtStatus::INVALID_PARAMETER); }
        }
        IoParameters::Tdi(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                || parameters.minor == 0
                || input_len != parameters.image_len
                || output_len != parameters.image_len
                || system_buffer_len != parameters.image_len as usize
                || !stack_flags.is_empty()
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        IoParameters::Pnp(parameters) => {
            let expected_input = parameters.input_len();
            let expected_output = parameters.output_len();
            if major != nt_io_abi::major::IRP_MJ_PNP
                || input_len != expected_input
                || output_len != expected_output
                || system_buffer_len != parameters.payload_len() as usize
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        _ if major == nt_io_abi::major::IRP_MJ_PNP => {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        IoParameters::QueryEa(parameters) => {
            let expected_total = parameters
                .ea_list_length
                .checked_add(parameters.length)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            if major != nt_io_abi::major::IRP_MJ_QUERY_EA
                || input_len != parameters.ea_list_length
                || output_len != parameters.length
                || system_buffer_len != expected_total as usize
                || stack_flags.bits() & !0x07 != 0
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        IoParameters::SetEa(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_SET_EA
                || input_len != parameters.length
                || output_len != 0
                || system_buffer_len != parameters.length as usize
                || !stack_flags.is_empty()
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        _ if matches!(
            major,
            nt_io_abi::major::IRP_MJ_QUERY_EA | nt_io_abi::major::IRP_MJ_SET_EA
        ) =>
        {
            return Err(NtStatus::INVALID_PARAMETER)
        }
        IoParameters::QueryQuota(parameters) => {
            let expected_input = parameters
                .input_length()
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            let expected_total = expected_input
                .checked_add(parameters.length)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            if major != nt_io_abi::major::IRP_MJ_QUERY_QUOTA
                || input_len != expected_input
                || output_len != parameters.length
                || system_buffer_len != expected_total as usize
                || stack_flags.bits() & !0x07 != 0
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        IoParameters::SetQuota(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_SET_QUOTA
                || input_len != parameters.length
                || output_len != 0
                || system_buffer_len != parameters.length as usize
                || !stack_flags.is_empty()
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        _ if matches!(
            major,
            nt_io_abi::major::IRP_MJ_QUERY_QUOTA | nt_io_abi::major::IRP_MJ_SET_QUOTA
        ) =>
        {
            return Err(NtStatus::INVALID_PARAMETER)
        }
        IoParameters::QueryVolumeInformation(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_QUERY_VOLUME_INFORMATION
                || input_len != 0
                || output_len != parameters.length
                || system_buffer_len != parameters.length as usize
                || !stack_flags.is_empty()
                || !nt_io_abi::valid_volume_information_parameters(
                    major,
                    parameters.information_class,
                    input_len,
                    output_len,
                )
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        IoParameters::SetVolumeInformation(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_SET_VOLUME_INFORMATION
                || input_len != parameters.length
                || output_len != 0
                || system_buffer_len != parameters.length as usize
                || !stack_flags.is_empty()
                || !nt_io_abi::valid_volume_information_parameters(
                    major,
                    parameters.information_class,
                    input_len,
                    output_len,
                )
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        _ if matches!(
            major,
            nt_io_abi::major::IRP_MJ_QUERY_VOLUME_INFORMATION
                | nt_io_abi::major::IRP_MJ_SET_VOLUME_INFORMATION
        ) =>
        {
            return Err(NtStatus::INVALID_PARAMETER)
        }
        IoParameters::QuerySecurity(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_QUERY_SECURITY
                || input_len != 0
                || output_len != parameters.length
                || system_buffer_len != parameters.length as usize
                || !stack_flags.is_empty()
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        IoParameters::SetSecurity(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_SET_SECURITY
                || parameters.length == 0
                || input_len != parameters.length
                || output_len != 0
                || system_buffer_len != parameters.length as usize
                || !stack_flags.is_empty()
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        _ if matches!(
            major,
            nt_io_abi::major::IRP_MJ_QUERY_SECURITY | nt_io_abi::major::IRP_MJ_SET_SECURITY
        ) =>
        {
            return Err(NtStatus::INVALID_PARAMETER)
        }
        IoParameters::LockControl(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_LOCK_CONTROL
                || input_len != 0
                || output_len != 0
                || system_buffer_len != 0
                || !nt_io_abi::valid_lock_control_parameters(
                    major,
                    parameters.minor,
                    stack_flags.bits(),
                    parameters.byte_offset,
                    parameters.length,
                    parameters.key,
                )
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        _ if major == nt_io_abi::major::IRP_MJ_LOCK_CONTROL => {
            return Err(NtStatus::INVALID_PARAMETER)
        }
        IoParameters::NotifyDirectory(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL
                || input_len != 0
                || output_len != parameters.length
                || system_buffer_len != parameters.length as usize
                || stack_flags.bits() & !crate::SL_WATCH_TREE != 0
                || !crate::valid_directory_notify_parameters(*parameters)
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        IoParameters::QueryDirectory(parameters) => {
            if major != nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL
                || input_len != 0
                || output_len != parameters.length
                || system_buffer_len != parameters.length as usize
                || !crate::directory_control::QUERY_DIRECTORY_STACK_FLAGS.contains(stack_flags)
                || !crate::valid_directory_query_parameters(parameters)
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        _ if major == nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL => {
            return Err(NtStatus::INVALID_PARAMETER)
        }
        _ => {}
    }
    Ok(())
}

/// I/O-manager-minted terminal identity for one canonical external PnP IRP.
///
/// Private fields prevent lifecycle managers from manufacturing stack completion evidence out of
/// scalar IDs. Synchronous outer returns and acknowledged driver completions use the same shape.
#[derive(Debug, Eq, PartialEq)]
pub struct ExternalPnpTerminalReceipt {
    irp_id: IrpId,
    origin_driver_id: DriverId,
    origin_device_id: DeviceId,
    completion_driver_id: DriverId,
    completion_device_id: DeviceId,
    minor: u8,
    relation_type: Option<u32>,
    status: NtStatus,
    information: u64,
    driver_pending: bool,
}

impl ExternalPnpTerminalReceipt {
    pub const fn irp_id(&self) -> IrpId {
        self.irp_id
    }

    pub const fn origin_driver_id(&self) -> DriverId {
        self.origin_driver_id
    }

    pub const fn origin_device_id(&self) -> DeviceId {
        self.origin_device_id
    }

    pub const fn completion_driver_id(&self) -> DriverId {
        self.completion_driver_id
    }

    pub const fn completion_device_id(&self) -> DeviceId {
        self.completion_device_id
    }

    pub const fn minor(&self) -> u8 {
        self.minor
    }

    pub const fn relation_type(&self) -> Option<u32> {
        self.relation_type
    }

    pub const fn status(&self) -> NtStatus {
        self.status
    }

    pub const fn information(&self) -> u64 {
        self.information
    }

    pub const fn driver_pending(&self) -> bool {
        self.driver_pending
    }
}

/// Result of dispatching an externally constructed IRP. A pending request stays
/// owned by the I/O Manager until its driver publishes a terminal completion and
/// the integration host acknowledges that completion.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExternalDispatchResult {
    Completed {
        status: NtStatus,
        information: u64,
        file_context: Option<u64>,
        /// The exact stack frame that completed the IRP, captured before inline retirement.
        completion_driver_id: DriverId,
        completion_device_id: DeviceId,
    },
    Pending {
        irp_id: IrpId,
    },
}

/// Exclusive ownership of one fully prepared, but not yet dispatched, canonical PnP IRP.
///
/// The payload is copied into this owner so acquiring external PnP lifecycle authority cannot be
/// followed by a buffer allocation or extent failure. The token is deliberately non-`Clone` and
/// belongs to its issuing manager even when another manager has an identical numeric IRP id.
#[derive(Debug)]
#[must_use = "dispatch or discard through the issuing I/O Manager"]
pub struct PreparedExternalPnpIrp {
    manager_identity: u64,
    irp_id: IrpId,
    payload: Vec<u8>,
}

/// A rejected operation retains its preparation for retry through the issuing manager.
#[derive(Debug)]
#[must_use = "recover the retained preparation before dropping this rejection"]
pub struct PreparedExternalPnpRejection {
    status: NtStatus,
    prepared: PreparedExternalPnpIrp,
}

impl PreparedExternalPnpRejection {
    pub const fn status(&self) -> NtStatus {
        self.status
    }

    pub fn prepared(&self) -> &PreparedExternalPnpIrp {
        &self.prepared
    }

    pub fn into_prepared(self) -> PreparedExternalPnpIrp {
        self.prepared
    }

    pub fn into_parts(self) -> (NtStatus, PreparedExternalPnpIrp) {
        (self.status, self.prepared)
    }
}

impl PreparedExternalPnpIrp {
    pub fn irp_id(&self) -> IrpId {
        self.irp_id
    }
}

/// Exact outcome of entering a prepared canonical PnP request.
#[derive(Debug, Eq, PartialEq)]
pub enum ExternalPnpDispatchResult {
    /// The outer device-stack call returned a terminal status.
    Returned {
        status: NtStatus,
        information: u64,
        receipt: ExternalPnpTerminalReceipt,
    },
    /// A synchronous in/out PnP request returned its exact request-owned payload. Native callers
    /// must validate this independently of `IoStatus.Information`.
    ReturnedPayload {
        status: NtStatus,
        information: u64,
        payload: Vec<u8>,
        receipt: ExternalPnpTerminalReceipt,
    },
    /// The outer device-stack call returned `STATUS_PENDING`; the canonical IRP remains owned by
    /// the I/O manager until a genuine terminal completion is acknowledged.
    Pending { irp_id: IrpId },
    /// Backend entry did not produce a trustworthy outer return. The canonical IRP is retained as
    /// a teardown barrier and must not be interpreted as a driver veto or completion.
    Indeterminate {
        irp_id: IrpId,
        transport_status: NtStatus,
    },
}

impl<P> IoManager<P> {
    /// Prepare one File-less PnP request against a canonical PDO and snapshot its complete attached
    /// stack. All allocation, payload copying, projection validation, and backend-route validation
    /// happens here, before an external lifecycle manager acquires dispatch authority.
    pub fn prepare_external_pnp_to_device(
        &mut self,
        client: ClientId,
        pdo_device_id: DeviceId,
        requestor_tid: u64,
        parameters: PnpParameters,
        payload: &[u8],
    ) -> Result<PreparedExternalPnpIrp, NtStatus> {
        let expected_len = parameters.payload_len() as usize;
        if payload.len() != expected_len {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut owned_payload = Vec::new();
        owned_payload
            .try_reserve_exact(payload.len())
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        owned_payload.extend_from_slice(payload);
        self.prepare_external_pnp_owned_to_device(
            client,
            pdo_device_id,
            requestor_tid,
            parameters,
            owned_payload,
        )
    }

    /// Prepare a PnP request from an already-owned exact payload. This avoids a second allocation
    /// when an integration host must first concatenate native START resource-list images.
    pub fn prepare_external_pnp_owned_to_device(
        &mut self,
        client: ClientId,
        pdo_device_id: DeviceId,
        requestor_tid: u64,
        parameters: PnpParameters,
        owned_payload: Vec<u8>,
    ) -> Result<PreparedExternalPnpIrp, NtStatus> {
        self.prepare_external_pnp_owned(
            client,
            pdo_device_id,
            requestor_tid,
            parameters,
            owned_payload,
            false,
        )
    }

    /// Prepare a File-less PnP IRP entering the exact supplied device, as `IoCallDriver` does.
    /// Attached devices above this object are excluded; lower devices remain in the captured stack
    /// for ordinary forwarding. The caller must already hold authority over the target device.
    pub fn prepare_external_pnp_to_exact_device(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        requestor_tid: u64,
        parameters: PnpParameters,
        payload: &[u8],
    ) -> Result<PreparedExternalPnpIrp, NtStatus> {
        if payload.len() != parameters.payload_len() as usize {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut owned_payload = Vec::new();
        owned_payload
            .try_reserve_exact(payload.len())
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        owned_payload.extend_from_slice(payload);
        self.prepare_external_pnp_owned_to_exact_device(
            client,
            device_id,
            requestor_tid,
            parameters,
            owned_payload,
        )
    }

    /// Exact-device preparation using an already-owned payload, with no second payload copy.
    pub fn prepare_external_pnp_owned_to_exact_device(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        requestor_tid: u64,
        parameters: PnpParameters,
        owned_payload: Vec<u8>,
    ) -> Result<PreparedExternalPnpIrp, NtStatus> {
        self.prepare_external_pnp_owned(
            client,
            device_id,
            requestor_tid,
            parameters,
            owned_payload,
            true,
        )
    }

    fn prepare_external_pnp_owned(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        requestor_tid: u64,
        parameters: PnpParameters,
        owned_payload: Vec<u8>,
        exact_device: bool,
    ) -> Result<PreparedExternalPnpIrp, NtStatus> {
        let expected_len = parameters.payload_len() as usize;
        if owned_payload.len() != expected_len {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let origin = self.device(device_id).ok_or(NtStatus::INVALID_PARAMETER)?;
        if origin.delete_pending {
            return Err(NtStatus::DELETE_PENDING);
        }
        let origin_driver_id = origin.driver_id;

        let mut irp = if exact_device {
            self.build_irp_record_at_device(
                client,
                device_id,
                None,
                nt_io_abi::major::IRP_MJ_PNP,
                IoParameters::Pnp(parameters),
            )?
        } else {
            self.build_irp_record(
                client,
                origin_driver_id,
                device_id,
                None,
                nt_io_abi::major::IRP_MJ_PNP,
                IoParameters::Pnp(parameters),
            )?
        };
        irp.requestor_tid = requestor_tid;
        irp.origin_pnp_relation_type = parameters.relation_type();
        irp.buffer = Some(IoBufferRef {
            buffer_id: 0,
            offset: 0,
            len: expected_len as u32,
            input_len: parameters.input_len(),
            output_len: parameters.output_len(),
            access: BufferAccess::ReadWrite,
        });
        let manager_identity = self.ensure_ownership_identity()?;
        let irp_id = self.allocate_irp(irp)?;
        let prepared = (|| {
            let record = self.irp(irp_id).ok_or(NtStatus::INVALID_PARAMETER)?;
            IrpProjection::from_record(record)?;
            let current_driver_id = record
                .current_stack()
                .map(|stack| stack.driver_id)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            let target = self
                .driver(current_driver_id)
                .ok_or(NtStatus::INVALID_PARAMETER)?
                .dispatch
                .get(nt_io_abi::major::IRP_MJ_PNP);
            let backend_index = target
                .mock_id()
                .map(|id| id.0 as usize)
                .or_else(|| target.kernel_id().map(|id| id.0 as usize))
                .or_else(|| target.driver_peer_id().map(|id| id.0 as usize));
            let backend_index = backend_index.ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
            if backend_index >= self.backends.len() {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Ok(())
        })();
        if let Err(status) = prepared {
            self.free_irp(irp_id);
            return Err(status);
        }
        if !self
            .irp_mut(irp_id)
            .expect("validated prepared PnP IRP disappeared")
            .transition(IrpState::Initialized)
        {
            self.free_irp(irp_id);
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(PreparedExternalPnpIrp {
            manager_identity,
            irp_id,
            payload: owned_payload,
        })
    }

    /// Discard an exact prepared PnP IRP when external lifecycle authority could not be acquired.
    /// Rejection returns the original preparation; a foreign manager cannot retire its own
    /// colliding IRP or consume the caller's payload.
    pub fn discard_prepared_external_pnp(
        &mut self,
        prepared: PreparedExternalPnpIrp,
    ) -> Result<(), PreparedExternalPnpRejection> {
        if prepared.manager_identity == 0 || prepared.manager_identity != self.ownership_identity()
        {
            return Err(PreparedExternalPnpRejection {
                status: NtStatus::INVALID_PARAMETER,
                prepared,
            });
        }
        let result = (|| {
            let irp = self
                .irp_mut(prepared.irp_id)
                .filter(|irp| {
                    irp.origin_major == nt_io_abi::major::IRP_MJ_PNP
                        && irp.state == IrpState::Initialized
                })
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            if !irp.transition(IrpState::Failed) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            self.free_irp(prepared.irp_id)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            Ok(())
        })();
        result.map_err(|status| PreparedExternalPnpRejection { status, prepared })
    }

    /// Enter an exact prepared PnP IRP. This consumes the preparation token and performs no payload
    /// allocation. A certified, unentered `DEVICE_BUSY` returns the exact preparation for retry.
    /// Any violated invariant or uncertain backend transport retains the IRP as `Indeterminate`;
    /// only a genuine synchronous return reclaims it here. A foreign manager is rejected before
    /// examining any IRP and returns the preparation unchanged.
    /// This legacy combined adapter still borrows the manager across backend execution and drops
    /// nonterminal payload storage. Native reentrant adapters must use the detached owned API.
    pub fn dispatch_prepared_external_pnp(
        &mut self,
        prepared: PreparedExternalPnpIrp,
    ) -> Result<ExternalPnpDispatchResult, PreparedExternalPnpRejection> {
        if prepared.manager_identity == 0 || prepared.manager_identity != self.ownership_identity()
        {
            return Err(PreparedExternalPnpRejection {
                status: NtStatus::INVALID_PARAMETER,
                prepared,
            });
        }
        self.dispatch_owned_external_pnp(prepared)
    }

    fn dispatch_owned_external_pnp(
        &mut self,
        mut prepared: PreparedExternalPnpIrp,
    ) -> Result<ExternalPnpDispatchResult, PreparedExternalPnpRejection> {
        let irp_id = prepared.irp_id;
        let valid = self.irp(irp_id).is_some_and(|irp| {
            irp.origin_major == nt_io_abi::major::IRP_MJ_PNP
                && irp.state == IrpState::Initialized
                && irp.file_id.is_none()
                && irp.buffer.is_some_and(|buffer| {
                    buffer.input_len
                        == irp
                            .current_stack()
                            .and_then(|stack| match &stack.parameters {
                                IoParameters::Pnp(parameters) => Some(parameters.input_len()),
                                _ => None,
                            })
                            .unwrap_or(u32::MAX)
                        && buffer.output_len
                            == irp
                                .current_stack()
                                .and_then(|stack| match &stack.parameters {
                                    IoParameters::Pnp(parameters) => Some(parameters.output_len()),
                                    _ => None,
                                })
                                .unwrap_or(u32::MAX)
                        && buffer.len as usize == prepared.payload.len()
                })
        });
        if !valid
            || !self
                .irp_mut(irp_id)
                .is_some_and(|irp| irp.transition(IrpState::Dispatched))
        {
            self.mark_external_pnp_indeterminate(irp_id);
            return Ok(ExternalPnpDispatchResult::Indeterminate {
                irp_id,
                transport_status: NtStatus::INVALID_PARAMETER,
            });
        }
        let (current_driver_id, location) = match self
            .irp(irp_id)
            .and_then(|irp| irp.current_stack().map(|stack| (stack.driver_id, irp.current_location)))
        {
            Some(identity) => identity,
            None => {
                self.mark_external_pnp_indeterminate(irp_id);
                return Ok(ExternalPnpDispatchResult::Indeterminate {
                    irp_id,
                    transport_status: NtStatus::INVALID_PARAMETER,
                });
            }
        };
        let outcome = self.dispatch_pnp_to_driver(current_driver_id, irp_id, &mut prepared.payload);
        if self.restore_busy_external_pnp(irp_id, location, outcome) {
            return Err(PreparedExternalPnpRejection {
                status: NtStatus::DEVICE_BUSY,
                prepared,
            });
        }
        Ok(self.reconcile_external_pnp(prepared, outcome))
    }

    /// A busy lane refuses before the driver is entered, so its IRP can be dispatched again.
    /// Every other refusal stays a barrier.
    fn restore_busy_external_pnp(
        &mut self,
        irp_id: IrpId,
        location: u8,
        outcome: PnpBackendDispatch,
    ) -> bool {
        matches!(outcome, PnpBackendDispatch::NotDispatched { status: NtStatus::DEVICE_BUSY })
            && self
                .irp_mut(irp_id)
                .is_some_and(|irp| irp.restore_prepared_pnp_after_no_entry(location))
    }

    fn reconcile_external_pnp(
        &mut self,
        prepared: PreparedExternalPnpIrp,
        outcome: PnpBackendDispatch,
    ) -> ExternalPnpDispatchResult {
        let mut prepared = Some(prepared);
        self.reconcile_external_pnp_retaining(&mut prepared, outcome)
    }

    fn reconcile_external_pnp_retaining(
        &mut self,
        prepared: &mut Option<PreparedExternalPnpIrp>,
        outcome: PnpBackendDispatch,
    ) -> ExternalPnpDispatchResult {
        let irp_id = prepared.as_ref().expect("owned PnP reconciliation").irp_id;
        if self
            .irp(irp_id)
            .map(|irp| irp.state != IrpState::Dispatched)
            .unwrap_or(true)
        {
            return ExternalPnpDispatchResult::Pending { irp_id };
        }
        match outcome {
            PnpBackendDispatch::Returned {
                status,
                information,
            } => {
                let receipt = match self.irp(irp_id).and_then(|irp| {
                    let completion = irp.current_stack()?;
                    Some(ExternalPnpTerminalReceipt {
                        irp_id,
                        origin_driver_id: irp.origin_driver_id,
                        origin_device_id: irp.origin_device_id,
                        completion_driver_id: completion.driver_id,
                        completion_device_id: completion.device_id,
                        minor: irp.origin_minor,
                        relation_type: irp.origin_pnp_relation_type,
                        status,
                        information,
                        driver_pending: false,
                    })
                }) {
                    Some(receipt) => receipt,
                    None => {
                        self.mark_external_pnp_indeterminate(irp_id);
                        return ExternalPnpDispatchResult::Indeterminate {
                            irp_id,
                            transport_status: NtStatus::INVALID_PARAMETER,
                        };
                    }
                };
                if let Some(irp) = self.irp_mut(irp_id) {
                    irp.status = status;
                    irp.information = information;
                    irp.transition(IrpState::Completing);
                    irp.transition(IrpState::Completed);
                }
                let returns_payload = self
                    .irp(irp_id)
                    .is_some_and(|irp| irp.buffer.is_some_and(|buffer| buffer.output_len != 0));
                self.free_irp(irp_id);
                let prepared = prepared.take().expect("terminal PnP payload owner");
                if returns_payload {
                    ExternalPnpDispatchResult::ReturnedPayload {
                        status,
                        information,
                        payload: prepared.payload,
                        receipt,
                    }
                } else {
                    ExternalPnpDispatchResult::Returned {
                        status,
                        information,
                        receipt,
                    }
                }
            }
            PnpBackendDispatch::Pending => {
                if let Some(irp) = self.irp_mut(irp_id) {
                    irp.status = NtStatus::PENDING;
                    irp.transition(IrpState::Pending);
                }
                ExternalPnpDispatchResult::Pending { irp_id }
            }
            PnpBackendDispatch::NotDispatched { status } => {
                self.mark_external_pnp_indeterminate(irp_id);
                ExternalPnpDispatchResult::Indeterminate {
                    irp_id,
                    transport_status: status,
                }
            }
            PnpBackendDispatch::Indeterminate { transport_status } => {
                self.mark_external_pnp_indeterminate(irp_id);
                ExternalPnpDispatchResult::Indeterminate {
                    irp_id,
                    transport_status,
                }
            }
        }
    }

    fn mark_external_pnp_indeterminate(&mut self, irp_id: IrpId) {
        if let Some(irp) = self.irp_mut(irp_id) {
            if irp.state == IrpState::Initialized {
                irp.transition(IrpState::Dispatched);
            }
            if irp.state == IrpState::Dispatched {
                irp.transition(IrpState::Indeterminate);
            }
        }
    }

    /// Mint the same opaque terminal identity for a PnP IRP that genuinely returned pending and
    /// later completed through the retained I/O-manager completion queue.
    pub fn take_completed_external_pnp_receipt(
        &mut self,
        irp_id: IrpId,
    ) -> Option<ExternalPnpTerminalReceipt>
    where
        P: ObjectManagerPort,
    {
        let completion = self.completed_irp(irp_id)?;
        if completion.id != irp_id
            || completion.file_id.is_some()
            || completion.major != nt_io_abi::major::IRP_MJ_PNP
            || completion.status == NtStatus::PENDING
            || completion.completion_origin != IrpCompletionOrigin::Driver
            || completion.driver_id == DriverId::NULL
            || completion.device_id == DeviceId::NULL
            || completion.completion_driver_id == DriverId::NULL
            || completion.completion_device_id == DeviceId::NULL
        {
            return None;
        }
        let irp = self.irp_mut(irp_id)?;
        if irp.external_pnp_terminal_receipt_claimed
            || irp.completion_ack_reservation.is_some()
        {
            return None;
        }
        irp.external_pnp_terminal_receipt_claimed = true;
        Some(ExternalPnpTerminalReceipt {
            irp_id,
            origin_driver_id: completion.driver_id,
            origin_device_id: completion.device_id,
            completion_driver_id: completion.completion_driver_id,
            completion_device_id: completion.completion_device_id,
            minor: completion.minor,
            relation_type: irp.origin_pnp_relation_type,
            status: completion.status,
            information: completion.information,
            driver_pending: true,
        })
    }

    /// Allocate a canonical File owned by an integration host whose process
    /// handles live outside the I/O Manager's Object Manager port. The record
    /// exists before CREATE and its `FileId` is the only cross-domain identity.
    pub fn allocate_external_file(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        file_name: UnicodeString,
    ) -> Result<FileId, NtStatus> {
        if self.device(device_id).is_none() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(self.add_file(FileRecord::new(
            ObjectId::NULL,
            client,
            device_id,
            desired_access,
            share_access,
            create_options,
            file_name,
        )))
    }

    /// Allocate from a Device object already resolved by the Object Manager. The name is the
    /// exact unparsed suffix; source File identity and namespace spelling are not route inputs.
    pub fn allocate_external_file_by_device_object(
        &mut self,
        client: ClientId,
        device_object: ObjectId,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        file_name: UnicodeString,
    ) -> Result<FileId, NtStatus> {
        if device_object == ObjectId::NULL {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let device_id = self
            .device_id_by_object_id(device_object)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        let device = self.device(device_id).ok_or(NtStatus::INVALID_PARAMETER)?;
        if device.delete_pending {
            return Err(NtStatus::DELETE_PENDING);
        }
        self.allocate_external_file(
            client,
            device_id,
            desired_access,
            share_access,
            create_options,
            file_name,
        )
    }

    /// Allocate a canonical File whose CREATE is parsed relative to an existing open File. The
    /// parent is the sole device-route authority, so a cross-device relationship cannot be
    /// constructed by the caller.
    pub fn allocate_external_relative_file(
        &mut self,
        client: ClientId,
        related_file: FileId,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        file_name: UnicodeString,
    ) -> Result<FileId, NtStatus> {
        let parent = self.file(related_file).ok_or(NtStatus::INVALID_HANDLE)?;
        if parent.client_id != client || !parent.state.is_open() {
            return Err(NtStatus::INVALID_HANDLE);
        }
        let device_id = parent.device_id;
        let parent_path =
            parent.opened_path().map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        let file = FileRecord::new(
            ObjectId::NULL,
            client,
            device_id,
            desired_access,
            share_access,
            create_options,
            file_name,
        );
        Ok(self.add_file(file.relative_to(related_file, parent_path)))
    }

    /// Allocate relative to an authenticated, pointer-owned parent, including after CLEANUP.
    /// The caller must retain its canonical parent reference until CREATE preparation acquires
    /// the IRP's related-file reference. Allocation alone does not transfer that ownership.
    pub fn allocate_owned_external_relative_file(
        &mut self,
        client: ClientId,
        related_file: FileId,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        file_name: UnicodeString,
    ) -> Result<FileId, NtStatus> {
        let parent = self.owned_file_metadata(client, related_file)?;
        if self.file_reference_count(related_file) == 0 {
            return Err(NtStatus::INVALID_HANDLE);
        }
        let parent_path = self
            .file(related_file)
            .ok_or(NtStatus::INVALID_HANDLE)?
            .opened_path()
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        let file = FileRecord::new(
            ObjectId::NULL,
            client,
            parent.device_id,
            desired_access,
            share_access,
            create_options,
            file_name,
        );
        Ok(self.add_file(file.relative_to(related_file, parent_path)))
    }

    /// Return the mutable driver-owned context attached to a live canonical
    /// File. A null context is valid and remains distinct from File identity.
    pub fn external_file_context(
        &self,
        client: ClientId,
        file_id: FileId,
    ) -> Result<Option<u64>, NtStatus> {
        let file = self.file(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
        if file.client_id != client || !file.state.is_open() {
            return Err(NtStatus::INVALID_HANDLE);
        }
        Ok(file.driver_context)
    }

    /// Ask the exact live provider whether a captured File can be paged from immutable bytes.
    /// The answer is tied to canonical File and device generations plus the CREATE-returned
    /// context; a filter/changed stack or an unrecognised provider yields no attestation.
    pub fn immutable_file_extent(
        &self,
        client: ClientId,
        file_id: FileId,
        device_id: DeviceId,
        file_context: u64,
    ) -> Result<Option<u64>, NtStatus> {
        let file = self.file(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
        if file.client_id != client
            || file.device_id != device_id
            || file.driver_context != Some(file_context)
            || !file.state.is_open()
        {
            return Err(NtStatus::INVALID_HANDLE);
        }
        if self.top_of_device_stack(device_id)? != device_id {
            return Ok(None);
        }
        let device = self.device(device_id).ok_or(NtStatus::INVALID_HANDLE)?;
        let driver = self.driver(device.driver_id).ok_or(NtStatus::INVALID_HANDLE)?;
        let Some(backend) = driver
            .dispatch
            .get(nt_io_abi::major::IRP_MJ_READ)
            .kernel_id()
            .and_then(|id| self.backends.get(id.0 as usize))
        else {
            return Ok(None);
        };
        Ok(backend.immutable_file_extent(file_id, file_context))
    }

    /// Build one IRP for `device_id`, route it through the owning driver's
    /// dispatch table, and return either its synchronous result or the canonical
    /// id retained for asynchronous completion.
    ///
    /// This path is for hosts that have not yet moved open/handle lifetime into
    /// this crate but still need canonical driver/device/IRP dispatch. Warning
    /// and error statuses are returned as driver completions rather than being
    /// normalized into host errors.
    /// An ordinary operation after CLEANUP must carry the caller's own retained
    /// canonical File pointer until IRP admission. Another owner's reference is
    /// not authority to resolve a fresh handle or initiate unrelated I/O.
    pub fn build_and_dispatch_external_to_device(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        file_id: Option<FileId>,
        user_data: u64,
        requestor_tid: u64,
        major: u8,
        params: IoParameters,
        input_len: u32,
        output_len: u32,
        system_buffer: &mut [u8],
    ) -> Result<ExternalDispatchResult, NtStatus> {
        self.build_and_dispatch_external_to_device_with_stack_flags(
            client,
            device_id,
            file_id,
            user_data,
            requestor_tid,
            major,
            params,
            StackFlags::empty(),
            input_len,
            output_len,
            system_buffer,
        )
    }

    /// Build one IRP with typed NT stack-location flags. Integration code uses
    /// this for I/O Manager operations such as opening a rename target parent;
    /// raw syscall flag values must not be forwarded here.
    /// The same retained-File ownership contract as
    /// `build_and_dispatch_external_to_device` applies.
    pub fn build_and_dispatch_external_to_device_with_stack_flags(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        file_id: Option<FileId>,
        user_data: u64,
        requestor_tid: u64,
        major: u8,
        params: IoParameters,
        stack_flags: StackFlags,
        input_len: u32,
        output_len: u32,
        system_buffer: &mut [u8],
    ) -> Result<ExternalDispatchResult, NtStatus> {
        self.build_and_dispatch_external_to_device_with_stack_flags_and_initial_information(
            client,
            device_id,
            file_id,
            user_data,
            requestor_tid,
            major,
            params,
            stack_flags,
            input_len,
            output_len,
            0,
            system_buffer,
        )
    }

    /// Dispatch an already-owned transfer buffer with an explicit initial IoStatus.Information.
    /// Query output may contain discontiguous I/O Manager fields; the scalar is not a seed prefix
    /// length. The caller supplies the complete buffer, and real terminal completion replaces the
    /// initial scalar. Invalid seeds are rejected before IRP allocation or backend entry.
    pub fn build_and_dispatch_external_to_device_with_stack_flags_and_initial_information(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        file_id: Option<FileId>,
        user_data: u64,
        requestor_tid: u64,
        major: u8,
        params: IoParameters,
        stack_flags: StackFlags,
        input_len: u32,
        output_len: u32,
        initial_information: u64,
        system_buffer: &mut [u8],
    ) -> Result<ExternalDispatchResult, NtStatus> {
        let driver_id = self
            .device(device_id)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .driver_id;
        self.build_and_dispatch_external(
            client,
            driver_id,
            device_id,
            file_id,
            user_data,
            requestor_tid,
            major,
            params,
            stack_flags,
            crate::irp_request_flags::IrpRequestFlags::NONE,
            input_len,
            output_len,
            initial_information,
            system_buffer,
            None,
        )
    }

    /// Build one IRP for a driver that does not expose a control device yet,
    /// route it through the driver's dispatch table, and complete it
    /// synchronously or retain it under a canonical IRP id.
    pub fn build_and_dispatch_external_to_driver(
        &mut self,
        client: ClientId,
        driver_id: DriverId,
        file_id: Option<FileId>,
        user_data: u64,
        requestor_tid: u64,
        major: u8,
        params: IoParameters,
        input_len: u32,
        output_len: u32,
        system_buffer: &mut [u8],
    ) -> Result<ExternalDispatchResult, NtStatus> {
        self.build_and_dispatch_external(
            client,
            driver_id,
            DeviceId::NULL,
            file_id,
            user_data,
            requestor_tid,
            major,
            params,
            StackFlags::empty(),
            crate::irp_request_flags::IrpRequestFlags::NONE,
            input_len,
            output_len,
            0,
            system_buffer,
            None,
        )
    }

    /// Issue a Memory Manager paging transfer on the File's own device: `IoPageRead`,
    /// `IoSynchronousPageWrite` or `IoAsynchronousPageWrite` (ReactOS iofunc.c, NT5 iosubs.c).
    /// The IRP carries `IRP_PAGING_IO|IRP_NOCACHE` (plus `IRP_SYNCHRONOUS_PAGING_IO` for the
    /// synchronous transfers) to every driver in the stack, so no filesystem moves the File's
    /// `CurrentByteOffset`. `transfer` is the page-in destination or the dirty page; the caller
    /// owns it until terminal delivery exactly as for any external dispatch.
    pub fn build_and_dispatch_paging_to_device(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        file_id: FileId,
        requestor_tid: u64,
        paging: crate::irp_request_flags::PagingTransfer,
        offset: u64,
        transfer: &mut [u8],
    ) -> Result<ExternalDispatchResult, NtStatus> {
        self.dispatch_paging_transfer(
            client,
            device_id,
            file_id,
            requestor_tid,
            paging,
            offset,
            transfer,
            None,
        )
    }

    /// Opt a paging read into timing where a bounded watch slot is available. The clock uses
    /// the caller's diagnostic time domain and must leave manager and provider state untouched.
    /// Missing clock samples and exhausted watch slots do not affect dispatch.
    pub fn build_and_dispatch_timed_paging_read(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        file_id: FileId,
        requestor_tid: u64,
        offset: u64,
        transfer: &mut [u8],
        clock: fn() -> Option<u64>,
    ) -> Result<ExternalDispatchResult, NtStatus> {
        self.dispatch_paging_transfer(
            client,
            device_id,
            file_id,
            requestor_tid,
            crate::irp_request_flags::PagingTransfer::Read,
            offset,
            transfer,
            Some(clock),
        )
    }

    fn dispatch_paging_transfer(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        file_id: FileId,
        requestor_tid: u64,
        paging: crate::irp_request_flags::PagingTransfer,
        offset: u64,
        transfer: &mut [u8],
        timing_clock: Option<fn() -> Option<u64>>,
    ) -> Result<ExternalDispatchResult, NtStatus> {
        let length = u32::try_from(transfer.len()).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        if length == 0 || i64::try_from(offset).is_err() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let parameters = crate::ReadWriteParameters { length, key: 0, offset };
        let (major, params, input_len, output_len) = match paging {
            crate::irp_request_flags::PagingTransfer::Read => {
                (nt_io_abi::major::IRP_MJ_READ, IoParameters::Read(parameters), 0, length)
            }
            crate::irp_request_flags::PagingTransfer::SynchronousWrite
            | crate::irp_request_flags::PagingTransfer::AsynchronousWrite => {
                (nt_io_abi::major::IRP_MJ_WRITE, IoParameters::Write(parameters), length, 0)
            }
        };
        let driver_id = self
            .device(device_id)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .driver_id;
        self.build_and_dispatch_external(
            client,
            driver_id,
            device_id,
            Some(file_id),
            0,
            requestor_tid,
            major,
            params,
            StackFlags::empty(),
            crate::irp_request_flags::IrpRequestFlags::paging(paging),
            input_len,
            output_len,
            0,
            transfer,
            timing_clock,
        )
    }

    /// `FsRtlSetFileSize` (NT5 fsrtl/fastio.c) on the File's own device: IRP_MJ_SET_INFORMATION
    /// FileEndOfFileInformation carrying `IRP_PAGING_IO|IRP_SYNCHRONOUS_PAGING_IO`. The Memory
    /// Manager grows a mapped file this way (MmCreateSection, MmExtendSection); a pended update is
    /// owned through its exact terminal and acknowledgement like any external dispatch.
    pub fn build_and_dispatch_file_size_update(
        &mut self,
        client: ClientId,
        device_id: DeviceId,
        file_id: FileId,
        requestor_tid: u64,
        end_of_file: u64,
    ) -> Result<ExternalDispatchResult, NtStatus> {
        const FILE_END_OF_FILE_INFORMATION: u32 = 20;
        let end_of_file = i64::try_from(end_of_file).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        let mut information = end_of_file.to_le_bytes();
        let driver_id = self
            .device(device_id)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .driver_id;
        self.build_and_dispatch_external(
            client,
            driver_id,
            device_id,
            Some(file_id),
            0,
            requestor_tid,
            nt_io_abi::major::IRP_MJ_SET_INFORMATION,
            IoParameters::SetInformation(crate::SetInformationParameters {
                info_class: FILE_END_OF_FILE_INFORMATION,
                length: 8,
                target_file: None,
                control: crate::SetInformationControl::None,
            }),
            StackFlags::empty(),
            crate::irp_request_flags::IrpRequestFlags::file_size_update(),
            8,
            0,
            0,
            &mut information,
            None,
        )
    }

    fn build_and_dispatch_external(
        &mut self,
        client: ClientId,
        driver_id: DriverId,
        device_id: DeviceId,
        file_id: Option<FileId>,
        user_data: u64,
        requestor_tid: u64,
        major: u8,
        mut params: IoParameters,
        stack_flags: StackFlags,
        request_flags: crate::irp_request_flags::IrpRequestFlags,
        input_len: u32,
        output_len: u32,
        initial_information: u64,
        system_buffer: &mut [u8],
        timing_clock: Option<fn() -> Option<u64>>,
    ) -> Result<ExternalDispatchResult, NtStatus> {
        if !nt_io_abi::valid_initial_information(major, initial_information, input_len, output_len) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        validate_external_parameter_layout(major, &params, stack_flags, input_len, output_len, system_buffer.len())?;
        if self.driver(driver_id).is_none() {
            return Err(NtStatus::INVALID_PARAMETER);
        }

        let user_data = if let Some(file_id) = file_id {
            let file = self.file(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
            if device_id == DeviceId::NULL {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if file.client_id != client
                || (device_id != DeviceId::NULL && file.device_id != device_id)
            {
                return Err(NtStatus::INVALID_HANDLE);
            }
            if crate::is_create_major(major) {
                let IoParameters::Create(create) = &mut params else {
                    return Err(NtStatus::INVALID_PARAMETER);
                };
                create.related_file = file.related_file;
                0
            } else {
                file.driver_context.unwrap_or(0)
            }
        } else {
            user_data
        };
        let mut irp =
            self.build_irp_record(client, driver_id, device_id, file_id, major, params)?;
        if !request_flags.admits(major, irp.origin_minor) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        irp.request_flags = request_flags;
        for location in &mut irp.stack {
            location.flags = stack_flags;
        }
        irp.user_data = user_data;
        irp.requestor_tid = requestor_tid;
        irp.information = initial_information;
        let captured_input_len = input_len.min(system_buffer.len() as u32) as usize;
        irp.set_request_input_fingerprint(&system_buffer[..captured_input_len]);
        irp.buffer = Some(IoBufferRef {
            buffer_id: 0,
            offset: 0,
            len: system_buffer.len() as u32,
            input_len: input_len.min(system_buffer.len() as u32),
            output_len: output_len.min(system_buffer.len() as u32),
            access: BufferAccess::ReadWrite,
        });
        let irp_id = self.allocate_irp(irp)?;
        if let Some(clock) = timing_clock {
            self.paging_read_watches.arm(irp_id, clock);
        }
        if crate::is_create_major(major) {
            if let Some(file_id) = file_id {
                self.file_mut(file_id)
                    .expect("CREATE File disappeared after IRP allocation")
                    .transition(FileState::CreateIrpDispatched);
            }
        }
        self.irp_mut(irp_id)
            .expect("just allocated")
            .transition(IrpState::Initialized);
        self.irp_mut(irp_id)
            .expect("just allocated")
            .transition(IrpState::Dispatched);
        let current_driver_id = self
            .irp(irp_id)
            .and_then(|irp| irp.current_stack())
            .map(|stack| stack.driver_id)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        let outcome = self.dispatch_to_driver(current_driver_id, irp_id, system_buffer);
        Ok(self.complete_external_dispatch(irp_id, outcome))
    }

    pub(crate) fn dispatch_to_driver(
        &mut self,
        driver_id: DriverId,
        irp_id: IrpId,
        system_buffer: &mut [u8],
    ) -> Result<DispatchOutcome, NtStatus> {
        self.dispatch_to_driver_with_transfer_buffers(
            driver_id,
            irp_id,
            system_buffer,
            None,
            None,
            None,
        )
    }

    fn dispatch_pnp_to_driver(
        &mut self,
        driver_id: DriverId,
        irp_id: IrpId,
        system_buffer: &mut [u8],
    ) -> PnpBackendDispatch {
        let (client, current_driver_id) = match self.irp(irp_id).and_then(|irp| {
            irp.current_stack()
                .map(|stack| (irp.client_id, stack.driver_id, stack.major))
        }) {
            Some((client, current_driver_id, nt_io_abi::major::IRP_MJ_PNP)) => {
                (client, current_driver_id)
            }
            _ => {
                return PnpBackendDispatch::NotDispatched {
                    status: NtStatus::INVALID_PARAMETER,
                };
            }
        };
        if driver_id != current_driver_id {
            return PnpBackendDispatch::NotDispatched {
                status: NtStatus::INVALID_PARAMETER,
            };
        }
        let target = match self.driver(driver_id) {
            Some(driver) => driver.dispatch.get(nt_io_abi::major::IRP_MJ_PNP),
            None => {
                return PnpBackendDispatch::NotDispatched {
                    status: NtStatus::INVALID_PARAMETER,
                };
            }
        };
        let backend_index = target
            .mock_id()
            .map(|id| id.0 as usize)
            .or_else(|| target.kernel_id().map(|id| id.0 as usize))
            .or_else(|| target.driver_peer_id().map(|id| id.0 as usize));
        let Some(backend_index) = backend_index else {
            return PnpBackendDispatch::NotDispatched {
                status: NtStatus::INVALID_DEVICE_REQUEST,
            };
        };
        let projection = match self
            .irp(irp_id)
            .and_then(|irp| IrpProjection::from_record(irp).ok())
        {
            Some(projection) => projection,
            None => {
                return PnpBackendDispatch::NotDispatched {
                    status: NtStatus::INVALID_PARAMETER,
                };
            }
        };
        let Some(backend) = self.backends.get_mut(backend_index) else {
            return PnpBackendDispatch::NotDispatched {
                status: NtStatus::INVALID_PARAMETER,
            };
        };
        backend.dispatch_pnp_irp(
            DispatchContext::new(driver_id, client, system_buffer),
            &projection,
        )
    }

    pub(crate) fn dispatch_to_driver_with_transfer_buffers(
        &mut self,
        driver_id: DriverId,
        irp_id: IrpId,
        system_buffer: &mut [u8],
        direct_buffer: Option<&mut [u8]>,
        type3_input_buffer: Option<&mut [u8]>,
        user_buffer: Option<&mut [u8]>,
    ) -> Result<DispatchOutcome, NtStatus> {
        let (major_fn, client, current_driver_id) = {
            let irp = self.irp(irp_id).ok_or(NtStatus::INVALID_PARAMETER)?;
            let stack = irp.current_stack().ok_or(NtStatus::INVALID_PARAMETER)?;
            (stack.major, irp.client_id, stack.driver_id)
        };
        if driver_id != current_driver_id {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let target = self
            .driver(driver_id)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .dispatch
            .get(major_fn);
        let idx = if let Some(id) = target.mock_id() {
            id.0 as usize
        } else if let Some(id) = target.kernel_id() {
            id.0 as usize
        } else if let Some(id) = target.driver_peer_id() {
            id.0 as usize
        } else {
            return Ok(DispatchOutcome::Failed {
                status: NtStatus::INVALID_DEVICE_REQUEST,
            });
        };
        let proj = self.file_irp_projection(irp_id)?;
        let backend = self
            .backends
            .get_mut(idx)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        backend.dispatch_irp(
            DispatchContext::with_transfer_buffers(
                driver_id,
                client,
                system_buffer,
                direct_buffer,
                type3_input_buffer,
                user_buffer,
            ),
            &proj,
        )
    }

    pub(crate) fn file_irp_projection(&self, irp_id: IrpId) -> Result<IrpProjection, NtStatus> {
        let irp = self.irp(irp_id).ok_or(NtStatus::INVALID_HANDLE)?;
        let mut projection = IrpProjection::from_record(irp)?;
        if crate::is_create_major(projection.major) {
            if let Some(file_id) = projection.file_id {
                let file = self.file(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
                if file.client_id != irp.client_id {
                    return Err(NtStatus::INVALID_HANDLE);
                }
                projection.file_name = Some(file.file_name.clone());
            }
        }
        Ok(projection)
    }

    pub(crate) fn complete_external_dispatch(
        &mut self,
        irp_id: IrpId,
        outcome: Result<DispatchOutcome, NtStatus>,
    ) -> ExternalDispatchResult {
        if self
            .irp(irp_id)
            .map(|irp| irp.state != IrpState::Dispatched)
            .unwrap_or(true)
        {
            return ExternalDispatchResult::Pending { irp_id };
        }
        let (major, file_id, completion_driver_id, completion_device_id) = self
            .irp(irp_id)
            .and_then(|irp| irp.current_stack().map(|stack| {
                (irp.origin_major, irp.file_id, stack.driver_id, stack.device_id)
            }))
            .expect("dispatched external IRP has an exact completing stack frame");
        match outcome {
            Ok(DispatchOutcome::Completed {
                status,
                information,
                file_context,
            }) => {
                if let Some(irp) = self.irp_mut(irp_id) {
                    irp.status = status;
                    irp.information = information;
                    irp.transition(IrpState::Completing);
                    irp.transition(IrpState::Completed);
                }
                self.free_irp(irp_id);
                if crate::is_create_major(major) {
                    if let Some(file_id) = file_id {
                        self.file_mut(file_id).expect("CREATE File disappeared")
                            .complete_create(status, file_context);
                    }
                }
                ExternalDispatchResult::Completed {
                    status,
                    information,
                    file_context,
                    completion_driver_id,
                    completion_device_id,
                }
            }
            Ok(DispatchOutcome::Failed { status }) | Err(status) => {
                if let Some(irp) = self.irp_mut(irp_id) {
                    irp.status = status;
                    irp.transition(IrpState::Failed);
                }
                self.free_irp(irp_id);
                if crate::is_create_major(major) {
                    if let Some(file_id) = file_id {
                        if let Some(file) = self.file_mut(file_id) {
                            file.complete_create(status, None);
                        }
                    }
                }
                ExternalDispatchResult::Completed {
                    status,
                    information: 0,
                    file_context: None,
                    completion_driver_id,
                    completion_device_id,
                }
            }
            Ok(DispatchOutcome::Pending) => {
                if let Some(irp) = self.irp_mut(irp_id) {
                    if irp.state == IrpState::Dispatched {
                        irp.status = NtStatus::PENDING;
                        irp.transition(IrpState::Pending);
                    }
                }
                ExternalDispatchResult::Pending { irp_id }
            }
        }
    }
}
