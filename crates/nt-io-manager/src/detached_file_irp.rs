//! Detached DriverPeer dispatch. Native execution and completion ACK run outside the manager.
//!
//! Every owner is consuming and manager-bound. Dropping an owner does not retire its canonical
//! IRP. CLEANUP/CLOSE require the manager's separate lifecycle transaction and are not admitted
//! here. The integration host keeps its real requestor-thread lease beside these owners.

use crate::{
    BufferAccess, CompletedIrp, DeviceId, DriverId, DriverPeerId, FileId, FileState, IoBufferRef,
    IoManager, IoParameters, IrpCompletionOrigin, IrpId, IrpProjection, IrpState,
    ObjectManagerPort, StackFlags,
};
use alloc::vec::Vec;
use nt_io_abi::major;
use nt_status::NtStatus;
use nt_types::ClientId;

#[derive(Debug)]
pub struct ExternalFileIrpRequest {
    pub client: ClientId,
    pub device_id: DeviceId,
    pub file_id: Option<FileId>,
    pub user_data: u64,
    pub requestor_tid: u64,
    pub major: u8,
    pub parameters: IoParameters,
    pub stack_flags: StackFlags,
    /// Request-wide `IRP.Flags`, admitted for the major before dispatch.
    pub request_flags: crate::irp_request_flags::IrpRequestFlags,
    /// Scalar progress for I/O Manager-initialized query output. Other majors require zero.
    pub initial_information: u64,
}

/// Separate owned buffers preserve both input and initial output bytes without aliasing slices.
#[derive(Debug)]
pub struct ExternalFileIrpBuffers {
    input: Vec<u8>,
    output: Vec<u8>,
}

pub struct ExternalFileIrpBufferView<'a> {
    input: &'a [u8],
    output: &'a mut [u8],
}
impl<'a> ExternalFileIrpBufferView<'a> {
    pub fn split(self) -> (&'a [u8], &'a mut [u8]) {
        (self.input, self.output)
    }
}

impl ExternalFileIrpBuffers {
    pub fn new(input: Vec<u8>, output: Vec<u8>) -> Self {
        Self { input, output }
    }
    pub fn input(&self) -> &[u8] {
        &self.input
    }
    pub fn output(&self) -> &[u8] {
        &self.output
    }
    pub fn output_mut(&mut self) -> &mut [u8] {
        &mut self.output
    }
    pub fn split(&mut self) -> (&[u8], &mut [u8]) {
        (&self.input, &mut self.output)
    }
    pub fn into_parts(self) -> (Vec<u8>, Vec<u8>) {
        (self.input, self.output)
    }
}

/// The canonical DriverPeer table target, never an inferred native provider instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalFileIrpRoute {
    driver_id: DriverId,
    device_id: DeviceId,
    peer: DriverPeerId,
}
impl ExternalFileIrpRoute {
    pub fn driver_id(self) -> DriverId {
        self.driver_id
    }
    pub fn device_id(self) -> DeviceId {
        self.device_id
    }
    pub fn peer(self) -> DriverPeerId {
        self.peer
    }
}

#[derive(Debug)]
struct Owner {
    manager: u64,
    projection: IrpProjection,
    route: ExternalFileIrpRoute,
    client: ClientId,
    origin_driver: DriverId,
    origin_device: DeviceId,
    related: Option<FileId>,
    target: Option<FileId>,
    buffers: ExternalFileIrpBuffers,
}

#[derive(Debug)]
#[must_use = "discard or begin through the issuing I/O Manager"]
/// A preparation cannot authorize two dispatches.
///
/// ```compile_fail
/// use nt_io_manager::detached_file_irp::PreparedExternalFileIrp;
/// fn duplicate(owner: PreparedExternalFileIrp) {
///     let first = owner;
///     let second = owner;
/// }
/// ```
pub struct PreparedExternalFileIrp(Owner);
#[derive(Debug)]
#[must_use = "return the exact invocation; dropping it retains the canonical IRP"]
pub struct ExternalFileIrpInvocation(Owner);
/// Lookup witness for a native pump continuation. The epoch is supplied by the physical owner;
/// this value alone never authorizes a Reply, provider entry, or completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalFileIrpPumpKey {
    manager: u64,
    irp: IrpId,
    route: ExternalFileIrpRoute,
    epoch: u64,
}

impl ExternalFileIrpPumpKey {
    pub fn new(invocation: &ExternalFileIrpInvocation, epoch: u64) -> Option<Self> {
        (epoch != 0).then_some(Self {
            manager: invocation.0.manager,
            irp: invocation.0.projection.irp_id,
            route: invocation.0.route,
            epoch,
        })
    }
}

/// The manager IRP remains Dispatched while an entered native pump unwinds. Only the exact
/// continuation can resume its original invocation; no provider result is reported here.
#[derive(Debug)]
#[must_use = "retain the exact dispatched IRP until its native pump resumes or is fenced"]
pub struct SuspendedExternalFileIrpInvocation {
    key: ExternalFileIrpPumpKey,
    invocation: ExternalFileIrpInvocation,
    quarantined: bool,
}

impl SuspendedExternalFileIrpInvocation {
    pub const fn key(&self) -> ExternalFileIrpPumpKey { self.key }

    pub fn resume(self, key: ExternalFileIrpPumpKey) -> Result<ExternalFileIrpInvocation, Self> {
        if self.key != key || self.quarantined {
            return Err(self);
        }
        Ok(self.invocation)
    }

    /// An uncertain native effect permanently fences continuation replay. Keep the manager's
    /// move-only owner here until an explicit indeterminate report is accepted.
    pub fn quarantine(&mut self, key: ExternalFileIrpPumpKey) -> Result<(), NtStatus> {
        if self.key != key {
            return Err(NtStatus::INVALID_HANDLE);
        }
        if self.quarantined {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.quarantined = true;
        Ok(())
    }

    /// This reports transport uncertainty, never a provider completion. The I/O Manager then
    /// retains the canonical IRP and its buffers for later genuine completion or cancellation.
    pub fn into_indeterminate(
        self, key: ExternalFileIrpPumpKey, status: NtStatus,
    ) -> Result<ExternalFileIrpReturn, Self> {
        if self.key != key || !self.quarantined || !status.is_error() {
            return Err(self);
        }
        Ok(self.invocation.returned(ExternalFileIrpOutcome::Indeterminate {
            transport_status: status,
        }))
    }
}
#[derive(Debug)]
#[must_use = "finish through the issuing I/O Manager"]
pub struct ExternalFileIrpReturn {
    owner: Owner,
    outcome: ExternalFileIrpOutcome,
}
#[derive(Debug)]
#[must_use = "retain until genuine backend completion can be acknowledged"]
pub struct RetainedExternalFileIrp {
    owner: Owner,
    indeterminate: bool,
}
#[derive(Debug)]
#[must_use = "retire through the issuing I/O Manager"]
pub struct ExternalFileIrpTerminal {
    owner: Owner,
    completion: CompletedIrp,
}
#[derive(Debug)]
#[must_use = "capture output or abandon delivery before requesting acknowledgement"]
pub struct ExternalFileIrpCompletionInvocation {
    owner: Owner,
    completion: CompletedIrp,
    capture: ExternalFileIrpOutputCapture,
    captured: usize,
    capture_len: usize,
    /// The driver returned this terminal synchronously; it owes no completion ACK (#420).
    synchronous_return: bool,
}
#[derive(Debug)]
#[must_use = "finish acknowledgement through the issuing I/O Manager"]
pub struct ExternalFileIrpCompletionReturn {
    invocation: ExternalFileIrpAckInvocation,
    acknowledgement: ExternalFileIrpAcknowledgement,
}

pub use crate::completion_ack::CompletionAcknowledgement as ExternalFileIrpAcknowledgement;

#[derive(Debug)]
#[must_use = "recover the unchanged owner"]
pub struct ExternalFileIrpRejection<T> {
    status: NtStatus,
    owner: T,
}
impl<T> ExternalFileIrpRejection<T> {
    pub fn status(&self) -> NtStatus {
        self.status
    }
    pub fn owner(&self) -> &T {
        &self.owner
    }
    pub fn into_owner(self) -> T {
        self.owner
    }
    pub fn into_parts(self) -> (NtStatus, T) {
        (self.status, self.owner)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalFileIrpOutcome {
    /// The executor proves it did not enter the native dispatch transport at all.
    NotEntered {
        status: NtStatus,
    },
    /// The executor proves no hosted lane could admit the IRP yet, so nothing was entered. This
    /// is not a failure: the IRP returns to its owner, which keeps it queued and begins it again.
    NotAdmitted,
    Returned {
        status: NtStatus,
        information: u64,
        file_context: Option<u64>,
    },
    Pending,
    Indeterminate {
        transport_status: NtStatus,
    },
}

/// A prepared IRP is still owned by the caller and has never entered a backend.
/// Only manager-observable failures may complete it for an already parked caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalFileIrpPreEntryFailure {
    Cancelled,
    ManagerRouteUnavailable,
}

#[derive(Debug)]
pub enum ExternalFileIrpResult {
    NotEntered {
        status: NtStatus,
        prepared: PreparedExternalFileIrp,
    },
    /// No lane admitted it; `prepared` may be begun again and never mints a no-entry failure.
    NotAdmitted {
        prepared: PreparedExternalFileIrp,
    },
    Returned(ExternalFileIrpTerminal),
    Pending(RetainedExternalFileIrp),
    Indeterminate {
        transport_status: NtStatus,
        retained: RetainedExternalFileIrp,
    },
}

/// One definitive transport refusal after an exact detached invocation. The private fields
/// preserve its manager-bound preparation and status without permitting a caller to relabel it.
#[derive(Debug)]
#[must_use = "complete or retain the exact no-entry File IRP owner"]
pub struct ExternalFileIrpNoEntryReceipt {
    status: NtStatus,
    prepared: PreparedExternalFileIrp,
}

impl ExternalFileIrpNoEntryReceipt {
    pub fn status(&self) -> NtStatus {
        self.status
    }

    pub fn irp_id(&self) -> IrpId {
        self.prepared.irp_id()
    }
}

impl ExternalFileIrpResult {
    /// Only a failed, manager-accepted NotEntered return can authorize a parked caller's
    /// no-backend completion. All other results keep their original move-only owner.
    pub fn into_no_entry_receipt(self) -> Result<ExternalFileIrpNoEntryReceipt, Self> {
        match self {
            Self::NotEntered { status, prepared } if status.is_error() => {
                Ok(ExternalFileIrpNoEntryReceipt { status, prepared })
            }
            other => Err(other),
        }
    }
}

/// Only successful canonical retirement can mint this receipt.
#[derive(Debug)]
pub struct ExternalFileIrpTerminalReceipt {
    manager: u64,
    completion: CompletedIrp,
    backend_acknowledged: bool,
}
impl ExternalFileIrpTerminalReceipt {
    pub fn completion(&self) -> &CompletedIrp {
        &self.completion
    }
    pub fn backend_acknowledged(&self) -> bool {
        self.backend_acknowledged
    }
}

macro_rules! owner_accessors {
    ($ty:ty, $field:tt) => {
        impl $ty {
            pub fn irp_id(&self) -> IrpId {
                self.$field.projection.irp_id
            }
            pub fn projection(&self) -> &IrpProjection {
                &self.$field.projection
            }
            pub fn route(&self) -> ExternalFileIrpRoute {
                self.$field.route
            }
            pub fn buffers(&self) -> &ExternalFileIrpBuffers {
                &self.$field.buffers
            }
        }
    };
}
owner_accessors!(PreparedExternalFileIrp, 0);
owner_accessors!(ExternalFileIrpInvocation, 0);
owner_accessors!(RetainedExternalFileIrp, owner);
owner_accessors!(ExternalFileIrpTerminal, owner);
owner_accessors!(ExternalFileIrpCompletionInvocation, owner);

mod operations;
pub use operations::*;
mod policy;
pub use policy::{ExternalFileIrpDispatchPolicy, MAX_MUTABLE_METHOD_NEITHER_INPUT};

impl ExternalFileIrpInvocation {
    /// Publish the exact manager-bound invocation before releasing a native pump stack. The
    /// physical adapter must separately authenticate the worker generation and retained Reply.
    pub fn suspend_for_pump(
        self, key: ExternalFileIrpPumpKey,
    ) -> Result<SuspendedExternalFileIrpInvocation, Self> {
        if key.manager != self.0.manager || key.irp != self.0.projection.irp_id
            || key.route != self.0.route || key.epoch == 0
        {
            return Err(self);
        }
        Ok(SuspendedExternalFileIrpInvocation {
            key, invocation: self, quarantined: false,
        })
    }

    pub fn buffers_mut(&mut self) -> ExternalFileIrpBufferView<'_> {
        ExternalFileIrpBufferView {
            input: &self.0.buffers.input,
            output: &mut self.0.buffers.output,
        }
    }
    pub fn returned(self, outcome: ExternalFileIrpOutcome) -> ExternalFileIrpReturn {
        ExternalFileIrpReturn {
            owner: self.0,
            outcome,
        }
    }
    /// Mutable METHOD_NEITHER input writeback is admitted only by the dispatch policy. Native
    /// code fills this from the exact completed Type3InputBuffer before consuming the owner.
    pub fn input_mut(&mut self) -> &mut [u8] {
        &mut self.0.buffers.input
    }
}
impl RetainedExternalFileIrp {
    pub fn is_indeterminate(&self) -> bool {
        self.indeterminate
    }
}
impl ExternalFileIrpTerminal {
    pub fn completion(&self) -> &CompletedIrp {
        &self.completion
    }
}
impl ExternalFileIrpCompletionInvocation {
    pub fn completion(&self) -> &CompletedIrp {
        &self.completion
    }
    pub fn captured_len(&self) -> usize {
        self.captured
    }
    pub fn capture_len(&self) -> usize {
        self.capture_len
    }
    /// The caller's output buffer, with what has been captured so far.
    pub fn output(&self) -> &[u8] {
        &self.owner.buffers.output
    }
    pub fn capture_complete(&self) -> bool {
        self.captured == self.capture_len
    }
    /// Only a driver that pended and later completed the IRP waits for an ACK. A no-entry
    /// failure and a queued synchronous return retire without a backend.
    pub fn owes_backend_acknowledgement(&self) -> bool {
        self.completion.completion_origin == IrpCompletionOrigin::Driver
            && !self.synchronous_return
    }
}

impl ExternalFileIrpCompletionReturn {
    /// Only a failed ACK can be executed again. An accepted ACK remains durable for local retry.
    pub fn retry(self) -> Result<ExternalFileIrpAckInvocation, Self> {
        if self.acknowledgement.permits_retry() {
            Ok(self.invocation)
        } else {
            Err(self)
        }
    }
    pub fn acknowledgement(&self) -> ExternalFileIrpAcknowledgement {
        self.acknowledgement
    }
}

fn referenced_files(parameters: &IoParameters) -> (Option<FileId>, Option<FileId>) {
    match parameters {
        IoParameters::Create(parameters) => (parameters.related_file, None),
        IoParameters::SetInformation(parameters) => (None, parameters.target_file),
        _ => (None, None),
    }
}

fn validate_buffers(
    request: &ExternalFileIrpRequest,
    buffers: &ExternalFileIrpBuffers,
) -> Result<(u32, u32, u32), NtStatus> {
    let input = u32::try_from(buffers.input.len()).map_err(|_| NtStatus::INVALID_PARAMETER)?;
    let output = u32::try_from(buffers.output.len()).map_err(|_| NtStatus::INVALID_PARAMETER)?;
    if !nt_io_abi::valid_initial_information(
        request.major,
        request.initial_information,
        input,
        output,
    ) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let valid = match &request.parameters {
        IoParameters::Create(p) => {
            crate::is_create_major(request.major) && output == 0
                && p.ea_length.checked_add(p.security_length).is_some_and(|tail| tail <= input)
        }
        IoParameters::Read(p) => {
            request.major == major::IRP_MJ_READ && input == 0 && output == p.length
        }
        IoParameters::Write(p) => {
            request.major == major::IRP_MJ_WRITE && input == p.length && output == 0
        }
        IoParameters::DeviceControl(p) => {
            matches!(
                request.major,
                major::IRP_MJ_DEVICE_CONTROL | major::IRP_MJ_FILE_SYSTEM_CONTROL
            ) && input == p.input_len
                && output == p.output_len
        }
        IoParameters::InternalDeviceControl(p) => {
            request.major == major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                && input == p.input_len
                && output == p.output_len
        }
        IoParameters::Scsi(p) => {
            let transfer = p.data_length.checked_add(u32::from(p.sense_length));
            request.major == major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                && p.route.pdo == request.device_id
                && request.file_id.is_none()
                && request.stack_flags.is_empty()
                && transfer == Some(input)
                && transfer.and_then(|length| length.checked_add(64 + 0x58)) == Some(output)
                && p.srb[0x18..0x40] == [0; 0x28]
                && u32::from_le_bytes(p.srb[0x10..0x14].try_into().unwrap()) == p.data_length
                && p.srb[0x0b] == p.sense_length
        }
        // A TDI request names the transport address or connection it is for.
        IoParameters::Tdi(p) => {
            request.major == major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                && request.file_id.is_some()
                && input == p.image_len
                && output == p.image_len
        }
        IoParameters::QueryInformation(p) => {
            request.major == major::IRP_MJ_QUERY_INFORMATION && input == 0 && output == p.length
        }
        IoParameters::SetInformation(p) => {
            request.major == major::IRP_MJ_SET_INFORMATION && input == p.length && output == 0
        }
        IoParameters::FlushBuffers => {
            request.major == major::IRP_MJ_FLUSH_BUFFERS && input == 0 && output == 0
        }
        IoParameters::Shutdown => {
            request.major == major::IRP_MJ_SHUTDOWN
                && request.file_id.is_none()
                && input == 0
                && output == 0
        }
        // The power manager's own request to a whole device stack.
        IoParameters::Power(p) => {
            request.major == major::IRP_MJ_POWER
                && p.state_type() == nt_power_types::POWER_STATE_TYPE_SYSTEM
                && request.file_id.is_none()
                && input == 0
                && output == 0
        }
        IoParameters::QueryEa(_)
        | IoParameters::SetEa(_)
        | IoParameters::QueryQuota(_)
        | IoParameters::SetQuota(_)
        | IoParameters::QueryVolumeInformation(_)
        | IoParameters::SetVolumeInformation(_)
        | IoParameters::QuerySecurity(_)
        | IoParameters::SetSecurity(_)
        | IoParameters::LockControl(_)
        | IoParameters::QueryDirectory(_)
        | IoParameters::NotifyDirectory(_) => true,
        _ => false,
    };
    if !valid
        || request.file_id.is_none()
            && !matches!(
                request.parameters,
                IoParameters::Read(_)
                    | IoParameters::Write(_)
                    | IoParameters::DeviceControl(_)
                    | IoParameters::InternalDeviceControl(_)
                    | IoParameters::Scsi(_)
                    | IoParameters::FlushBuffers
                    | IoParameters::Shutdown
                    | IoParameters::Power(_)
            )
    {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let separate = matches!(
        request.parameters,
        IoParameters::QueryEa(_) | IoParameters::QueryQuota(_)
    ) || matches!(&request.parameters, IoParameters::DeviceControl(p) | IoParameters::InternalDeviceControl(p) if p.ioctl_code & 3 != 0);
    let total = if separate {
        input
            .checked_add(output)
            .ok_or(NtStatus::INVALID_PARAMETER)?
    } else {
        input.max(output)
    };
    crate::external_dispatch::validate_external_parameter_layout(
        request.major,
        &request.parameters,
        request.stack_flags,
        input,
        output,
        total as usize,
    )?;
    Ok((input, output, total))
}

impl<P: ObjectManagerPort> IoManager<P> {
    /// Prepare an IRP from authenticated canonical identities and owned buffers. For an ordinary
    /// operation continuing after CLEANUP, the caller must hold its own canonical File pointer
    /// reference until this IRP takes ownership. Aggregate reference counts establish body
    /// lifetime, not the caller's authority; fresh user handles must be resolved separately.
    pub fn prepare_external_file_irp_owned(
        &mut self,
        request: ExternalFileIrpRequest,
        buffers: ExternalFileIrpBuffers,
    ) -> Result<PreparedExternalFileIrp, NtStatus> {
        self.prepare_external_file_irp_owned_with_start(request, buffers, false)
    }

    /// Prepare a File-less kernel READ, WRITE, FLUSH or SHUTDOWN at the exact authenticated
    /// Device, without selecting an attached device above it. The native caller retains the source
    /// IRP, data buffer, completion event and IOSB through provider acknowledgement.
    pub fn prepare_external_transfer_irp_owned_at_device(
        &mut self,
        request: ExternalFileIrpRequest,
        buffers: ExternalFileIrpBuffers,
    ) -> Result<PreparedExternalFileIrp, NtStatus> {
        if request.file_id.is_some()
            || !match (&request.parameters, request.major) {
                (IoParameters::Read(parameters), major::IRP_MJ_READ)
                | (IoParameters::Write(parameters), major::IRP_MJ_WRITE) => parameters.length != 0,
                (IoParameters::FlushBuffers, major::IRP_MJ_FLUSH_BUFFERS)
                | (IoParameters::Shutdown, major::IRP_MJ_SHUTDOWN) => true,
                _ => false,
            }
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.prepare_external_file_irp_owned_with_start(request, buffers, true)
    }

    /// Prepare a kernel IOCTL starting at the exact authenticated Device object, matching
    /// `IoCallDriver(DeviceObject, Irp)` rather than entering attached devices above it. The
    /// stack location may name a File that was opened on this device or on one below it.
    /// The caller owns Device authority; dispatch, copy, and ACK retain the ordinary detached
    /// manager-bound owners and must execute outside a manager borrow.
    pub fn prepare_external_device_control_irp_owned_at_device(
        &mut self,
        request: ExternalFileIrpRequest,
        buffers: ExternalFileIrpBuffers,
    ) -> Result<PreparedExternalFileIrp, NtStatus> {
        if !matches!(
            (&request.parameters, request.major),
            (IoParameters::DeviceControl(_), major::IRP_MJ_DEVICE_CONTROL)
                | (
                    IoParameters::InternalDeviceControl(_) | IoParameters::Tdi(_),
                    major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                )
        ) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.prepare_external_file_irp_owned_with_start(request, buffers, true)
    }

    /// Prepare a pointer-free SCSI SRB at the exact accepted PDO. The source adapter retains
    /// the physical SRB, MDL, data and sense allocations independently of this canonical IRP.
    pub fn prepare_external_scsi_irp_owned_at_device(
        &mut self,
        request: ExternalFileIrpRequest,
        buffers: ExternalFileIrpBuffers,
    ) -> Result<PreparedExternalFileIrp, NtStatus> {
        if request.file_id.is_some()
            || !matches!((&request.parameters, request.major),
                (IoParameters::Scsi(_), major::IRP_MJ_INTERNAL_DEVICE_CONTROL))
        { return Err(NtStatus::INVALID_PARAMETER); }
        self.prepare_external_file_irp_owned_with_start(request, buffers, true)
    }

    fn prepare_external_file_irp_owned_with_start(
        &mut self,
        mut request: ExternalFileIrpRequest,
        buffers: ExternalFileIrpBuffers,
        mut exact_device: bool,
    ) -> Result<PreparedExternalFileIrp, NtStatus> {
        if !exact_device && (matches!(request.parameters, IoParameters::Scsi(_))
            || request.file_id.is_none()
                && matches!(request.parameters, IoParameters::Read(_) | IoParameters::Write(_)))
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let (input, output, total) = validate_buffers(&request, &buffers)?;
        if let Some(file_id) = request.file_id.filter(|_| exact_device) {
            // The top of the File's own stack is where every request on the File starts. The
            // request belongs to the File's device.
            if self.related_device_for_file(file_id)? == request.device_id {
                request.device_id = self.file(file_id).ok_or(NtStatus::INVALID_HANDLE)?.device_id;
                exact_device = false;
            }
        }
        let device = self
            .device(request.device_id)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        if device.delete_pending {
            return Err(NtStatus::DELETE_PENDING);
        }
        let origin_driver = device.driver_id;
        if let Some(file_id) = request.file_id {
            let file = self.file(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
            if file.client_id != request.client || file.device_id != request.device_id {
                return Err(NtStatus::INVALID_HANDLE);
            }
            if let IoParameters::Create(parameters) = &mut request.parameters {
                parameters.related_file = file.related_file;
                request.user_data = 0;
            } else {
                request.user_data = file.driver_context.unwrap_or(0);
            }
        }
        let mut record = if exact_device {
            self.build_irp_record_at_device(
                request.client,
                request.device_id,
                request.file_id,
                request.major,
                request.parameters,
            )?
        } else {
            self.build_irp_record(
                request.client,
                origin_driver,
                request.device_id,
                request.file_id,
                request.major,
                request.parameters,
            )?
        };
        if !request.request_flags.admits(request.major, record.origin_minor) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        record.request_flags = request.request_flags;
        for stack in &mut record.stack {
            stack.flags = request.stack_flags;
        }
        record.requestor_tid = request.requestor_tid;
        record.user_data = request.user_data;
        record.information = request.initial_information;
        record.buffer = Some(IoBufferRef {
            buffer_id: 0,
            offset: 0,
            len: total,
            input_len: input,
            output_len: output,
            access: BufferAccess::ReadWrite,
        });
        record.set_request_input_fingerprint(&buffers.input);
        let mut projection = IrpProjection::from_record(&record)?;
        if crate::is_create_major(projection.major) {
            if let Some(file_id) = projection.file_id {
                projection.file_name = Some(
                    self.file(file_id)
                        .ok_or(NtStatus::INVALID_HANDLE)?
                        .file_name
                        .clone(),
                );
            }
        }
        let peer = self
            .driver(projection.driver_id)
            .and_then(|driver| driver.dispatch.get(request.major).driver_peer_id())
            .filter(|peer| (peer.0 as usize) < self.backends.len())
            .ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        let route = ExternalFileIrpRoute {
            driver_id: projection.driver_id,
            device_id: projection.device_id,
            peer,
        };
        let manager = self.ensure_ownership_identity()?;
        let (related, target) = referenced_files(&projection.parameters);
        let irp_id = self.allocate_irp(record)?;
        projection.irp_id = irp_id;
        let record = self.irp_mut(irp_id).expect("allocated detached IRP");
        projection.create_case_sensitive = record.create_case_sensitive();
        projection.file_create_options = record.file_create_options();
        assert!(record.transition(IrpState::Initialized));
        record.detached_file_owner = true;
        Ok(PreparedExternalFileIrp(Owner {
            manager,
            projection,
            route,
            client: request.client,
            origin_driver,
            origin_device: request.device_id,
            related,
            target,
            buffers,
        }))
    }

    fn validate_detached_owner(&self, owner: &Owner) -> Result<(), NtStatus> {
        if owner.manager == 0 || owner.manager != self.ownership_identity() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let irp = self
            .irp(owner.projection.irp_id)
            .ok_or(NtStatus::INVALID_HANDLE)?;
        let stack = irp.current_stack().ok_or(NtStatus::INVALID_PARAMETER)?;
        let projection = &owner.projection;
        if irp.id != projection.irp_id
            || irp.current_location != projection.stack_location
            || irp.stack.len() != usize::from(projection.stack_count)
            || stack.driver_id != projection.driver_id
            || stack.device_id != projection.device_id
            || stack.file_id != projection.file_id
            || stack.major != projection.major
            || stack.minor != projection.minor
            || stack.flags != projection.flags
            || stack.control != projection.control
            || stack.parameters != projection.parameters
            || irp.buffer != projection.buffer
            || irp.user_data != projection.user_data
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if !irp.detached_file_owner
            || irp.client_id != owner.client
            || irp.file_id != owner.projection.file_id
            || irp.origin_driver_id != owner.origin_driver
            || irp.origin_device_id != owner.origin_device
            || irp.origin_major != owner.projection.major
            || irp.origin_minor != owner.projection.minor
            || irp.requestor_tid != owner.projection.requestor_tid
            || referenced_files(
                &irp.current_stack()
                    .ok_or(NtStatus::INVALID_PARAMETER)?
                    .parameters,
            ) != (owner.related, owner.target)
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        for file in [owner.projection.file_id, owner.related, owner.target]
            .into_iter()
            .flatten()
        {
            if !self
                .file(file)
                .is_some_and(|file| file.outstanding_irp_refs != 0)
            {
                return Err(NtStatus::INVALID_HANDLE);
            }
        }
        Ok(())
    }

    fn validate_detached_route(&self, owner: &Owner) -> Result<(), NtStatus> {
        let irp = self
            .irp(owner.projection.irp_id)
            .ok_or(NtStatus::INVALID_HANDLE)?;
        let stack = irp.current_stack().ok_or(NtStatus::INVALID_PARAMETER)?;
        if stack.driver_id != owner.route.driver_id
            || stack.device_id != owner.route.device_id
            || self
                .driver(stack.driver_id)
                .and_then(|driver| driver.dispatch.get(stack.major).driver_peer_id())
                != Some(owner.route.peer)
            || (owner.route.peer.0 as usize) >= self.backends.len()
        {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        Ok(())
    }

    pub fn begin_prepared_external_file_irp(
        &mut self,
        prepared: PreparedExternalFileIrp,
    ) -> Result<ExternalFileIrpInvocation, ExternalFileIrpRejection<PreparedExternalFileIrp>> {
        let valid = (|| {
            self.validate_detached_owner(&prepared.0)?;
            self.validate_detached_route(&prepared.0)?;
            if self
                .driver(prepared.0.route.driver_id)
                .is_some_and(|driver| driver.flags.contains(crate::DriverFlags::FAULTED))
            {
                return Err(NtStatus::DEVICE_NOT_CONNECTED);
            }
            let record = self
                .irp(prepared.irp_id())
                .ok_or(NtStatus::INVALID_HANDLE)?;
            if record.detached_file_intent.cancel != ExternalFileIrpCancelPhase::None {
                return Err(NtStatus::CANCELLED);
            }
            if record.state != IrpState::Initialized
                || self.file_irp_projection(prepared.irp_id())? != prepared.0.projection
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if crate::is_create_major(record.origin_major)
                && !record
                    .file_id
                    .and_then(|id| self.file(id))
                    .is_some_and(|file| {
                        file.state == FileState::Allocated
                            && file.related_file.is_none()
                            && !file.close_deferred
                    })
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Ok(())
        })();
        if let Err(status) = valid {
            return Err(ExternalFileIrpRejection {
                status,
                owner: prepared,
            });
        }
        if crate::is_create_major(prepared.0.projection.major) {
            let file = self
                .file_mut(prepared.0.projection.file_id.unwrap())
                .unwrap();
            assert!(file.transition(FileState::CreateIrpDispatched));
        }
        assert!(self
            .irp_mut(prepared.irp_id())
            .unwrap()
            .transition(IrpState::Dispatched));
        Ok(ExternalFileIrpInvocation(prepared.0))
    }

    /// Publish an exact failed completion after the caller has already transferred delivery.
    /// The move-only preparation proves no backend dispatch or ACK obligation exists.
    pub fn complete_prepared_external_file_irp_without_entry(
        &mut self,
        prepared: PreparedExternalFileIrp,
        failure: ExternalFileIrpPreEntryFailure,
    ) -> Result<RetainedExternalFileIrp, ExternalFileIrpRejection<PreparedExternalFileIrp>> {
        let status = (|| {
            self.validate_detached_owner(&prepared.0)?;
            let record = self.irp(prepared.irp_id()).ok_or(NtStatus::INVALID_HANDLE)?;
            match failure {
                ExternalFileIrpPreEntryFailure::Cancelled
                    if record.detached_file_intent.cancel == ExternalFileIrpCancelPhase::Queued =>
                {
                    Ok(NtStatus::CANCELLED)
                }
                ExternalFileIrpPreEntryFailure::ManagerRouteUnavailable => {
                    if self.driver(prepared.0.route.driver_id)
                        .is_some_and(|driver| driver.flags.contains(crate::DriverFlags::FAULTED))
                    {
                        Ok(NtStatus::DEVICE_NOT_CONNECTED)
                    } else {
                        self.validate_detached_route(&prepared.0)
                            .err()
                            .ok_or(NtStatus::INVALID_PARAMETER)
                    }
                }
                _ => Err(NtStatus::INVALID_PARAMETER),
            }
        })();
        let status = match status {
            Ok(status) => status,
            Err(status) => return Err(ExternalFileIrpRejection { status, owner: prepared }),
        };
        self.publish_prepared_external_file_irp_no_backend_failure(prepared, status)
    }

    /// Convert a transport-certified refusal into a canonical terminal for a parked READ.
    /// The receipt's status came from `finish_external_file_irp`, never from this caller.
    pub fn complete_external_file_irp_not_entered(
        &mut self,
        receipt: ExternalFileIrpNoEntryReceipt,
    ) -> Result<RetainedExternalFileIrp, ExternalFileIrpRejection<ExternalFileIrpNoEntryReceipt>> {
        let ExternalFileIrpNoEntryReceipt { status, prepared } = receipt;
        match self.publish_prepared_external_file_irp_no_backend_failure(prepared, status) {
            Ok(retained) => Ok(retained),
            Err(rejection) => {
                let (failure, prepared) = rejection.into_parts();
                Err(ExternalFileIrpRejection {
                    status: failure,
                    owner: ExternalFileIrpNoEntryReceipt { status, prepared },
                })
            }
        }
    }

    fn publish_prepared_external_file_irp_no_backend_failure(
        &mut self,
        prepared: PreparedExternalFileIrp,
        status: NtStatus,
    ) -> Result<RetainedExternalFileIrp, ExternalFileIrpRejection<PreparedExternalFileIrp>> {
        let valid = (|| {
            self.validate_detached_owner(&prepared.0)?;
            let record = self.irp(prepared.irp_id()).ok_or(NtStatus::INVALID_HANDLE)?;
            if !status.is_error()
                || record.state != IrpState::Initialized
                || self.file_irp_projection(prepared.irp_id())? != prepared.0.projection
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if crate::is_create_major(prepared.0.projection.major) {
                let file = self
                    .file(prepared.0.projection.file_id.ok_or(NtStatus::INVALID_PARAMETER)?)
                    .ok_or(NtStatus::INVALID_HANDLE)?;
                if file.state != FileState::Allocated || file.related_file.is_some() {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
            }
            Ok(())
        })();
        if let Err(status) = valid {
            return Err(ExternalFileIrpRejection { status, owner: prepared });
        }
        if self.completed_irps.try_reserve(1).is_err() {
            return Err(ExternalFileIrpRejection {
                status: NtStatus::INSUFFICIENT_RESOURCES,
                owner: prepared,
            });
        }
        let id = prepared.irp_id();
        if crate::is_create_major(prepared.0.projection.major) {
            // The CREATE never reached a provider: its File fails closed, as a failed CREATE's.
            let file = self.file_mut(prepared.0.projection.file_id.unwrap()).unwrap();
            file.related_file = prepared.0.related;
            file.complete_create(status, None);
        }
        let record = self.irp_mut(id).expect("validated detached IRP");
        record.status = status;
        record.information = 0;
        record.completion_file_context = None;
        record.completion_origin = Some(IrpCompletionOrigin::NoBackendEntry);
        assert!(record.transition(IrpState::Completing));
        assert!(record.transition(IrpState::Completed));
        self.publish_completed_irp(id);
        Ok(RetainedExternalFileIrp { owner: prepared.0, indeterminate: false })
    }

    pub fn discard_prepared_external_file_irp(
        &mut self,
        prepared: PreparedExternalFileIrp,
    ) -> Result<ExternalFileIrpBuffers, ExternalFileIrpRejection<PreparedExternalFileIrp>> {
        let valid = (|| {
            self.validate_detached_owner(&prepared.0)?;
            if self.irp(prepared.irp_id()).unwrap().state != IrpState::Initialized {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if crate::is_create_major(prepared.0.projection.major) {
                let file = self
                    .file(prepared.0.projection.file_id.unwrap())
                    .ok_or(NtStatus::INVALID_HANDLE)?;
                if file.state != FileState::Allocated || file.related_file.is_some() {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
            }
            Ok(())
        })();
        if let Err(status) = valid {
            return Err(ExternalFileIrpRejection {
                status,
                owner: prepared,
            });
        }
        if crate::is_create_major(prepared.0.projection.major) {
            self.file_mut(prepared.0.projection.file_id.unwrap())
                .unwrap()
                .related_file = prepared.0.related;
        }
        self.irp_mut(prepared.irp_id()).unwrap().detached_file_owner = false;
        self.free_irp(prepared.irp_id())
            .expect("validated prepared retirement");
        if let Some(file) = prepared.0.projection.file_id {
            self.schedule_deferred_file_close(file);
        }
        Ok(prepared.0.buffers)
    }

    pub fn finish_external_file_irp(
        &mut self,
        returned: ExternalFileIrpReturn,
    ) -> Result<ExternalFileIrpResult, ExternalFileIrpRejection<ExternalFileIrpReturn>> {
        let valid = (|| {
            self.validate_detached_owner(&returned.owner)?;
            let record = self.irp(returned.owner.projection.irp_id).unwrap();
            if record.state == IrpState::Indeterminate {
                return Ok(());
            }
            if record.state == IrpState::Completed {
                if !self.completed_irps.contains(&record.id)
                    || record.completion_origin != Some(IrpCompletionOrigin::Driver)
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                return Ok(());
            }
            if record.state != IrpState::Dispatched {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            self.validate_detached_route(&returned.owner)?;
            if matches!(
                returned.outcome,
                ExternalFileIrpOutcome::Returned {
                    status: NtStatus::PENDING,
                    ..
                }
            ) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if matches!(
                returned.outcome,
                ExternalFileIrpOutcome::Returned {
                    file_context: Some(_),
                    ..
                }
            ) && !crate::is_create_major(record.origin_major)
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if let ExternalFileIrpOutcome::NotEntered { .. } | ExternalFileIrpOutcome::NotAdmitted =
                returned.outcome
            {
                if crate::is_create_major(record.origin_major)
                    && !record
                        .file_id
                        .and_then(|id| self.file(id))
                        .is_some_and(|file| {
                            file.state == FileState::CreateIrpDispatched
                                && file.related_file.is_none()
                        })
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
            }
            Ok(())
        })();
        if let Err(status) = valid {
            return Err(ExternalFileIrpRejection {
                status,
                owner: returned,
            });
        }
        let ExternalFileIrpReturn { owner, outcome } = returned;
        let id = owner.projection.irp_id;
        if self.irp(id).unwrap().state == IrpState::Indeterminate {
            return Ok(ExternalFileIrpResult::Indeterminate {
                transport_status: self.irp(id).unwrap().status,
                retained: RetainedExternalFileIrp {
                    owner,
                    indeterminate: true,
                },
            });
        }
        if self.irp(id).unwrap().state == IrpState::Completed {
            return Ok(ExternalFileIrpResult::Pending(RetainedExternalFileIrp {
                owner,
                indeterminate: false,
            }));
        }
        Ok(match outcome {
            ExternalFileIrpOutcome::NotEntered { .. } | ExternalFileIrpOutcome::NotAdmitted => {
                self.irp_mut(id).unwrap().state = IrpState::Initialized;
                if crate::is_create_major(owner.projection.major) {
                    self.file_mut(owner.projection.file_id.unwrap())
                        .unwrap()
                        .state = FileState::Allocated;
                }
                let prepared = PreparedExternalFileIrp(owner);
                match outcome {
                    ExternalFileIrpOutcome::NotEntered { status } =>
                        ExternalFileIrpResult::NotEntered { status, prepared },
                    _ => ExternalFileIrpResult::NotAdmitted { prepared },
                }
            }
            ExternalFileIrpOutcome::Pending => {
                let record = self.irp_mut(id).unwrap();
                record.status = NtStatus::PENDING;
                assert!(record.transition(IrpState::Pending));
                if record.detached_file_intent.cancel != ExternalFileIrpCancelPhase::None {
                    assert!(record.transition(IrpState::CancelRequested));
                }
                ExternalFileIrpResult::Pending(RetainedExternalFileIrp {
                    owner,
                    indeterminate: false,
                })
            }
            ExternalFileIrpOutcome::Indeterminate { transport_status } => {
                assert!(self
                    .irp_mut(id)
                    .unwrap()
                    .transition(IrpState::Indeterminate));
                ExternalFileIrpResult::Indeterminate {
                    transport_status,
                    retained: RetainedExternalFileIrp {
                        owner,
                        indeterminate: true,
                    },
                }
            }
            ExternalFileIrpOutcome::Returned {
                status,
                information,
                file_context,
            } => {
                let record = self.irp_mut(id).unwrap();
                record.status = status;
                record.information = information;
                record.completion_file_context = file_context;
                record.completion_origin = Some(IrpCompletionOrigin::Driver);
                assert!(record.transition(IrpState::Completing));
                assert!(record.transition(IrpState::Completed));
                if crate::is_create_major(owner.projection.major) {
                    let file = self.file_mut(owner.projection.file_id.unwrap()).unwrap();
                    file.complete_create(status, file_context);
                }
                let completion = self
                    .completed_irp_snapshot(id)
                    .expect("terminal detached snapshot");
                ExternalFileIrpResult::Returned(ExternalFileIrpTerminal { owner, completion })
            }
        })
    }

    pub fn retire_external_file_irp_terminal(
        &mut self,
        terminal: ExternalFileIrpTerminal,
    ) -> Result<
        (ExternalFileIrpTerminalReceipt, ExternalFileIrpBuffers),
        ExternalFileIrpRejection<ExternalFileIrpTerminal>,
    > {
        let valid = self.validate_detached_owner(&terminal.owner).and_then(|_| {
            if self.completed_irp_snapshot(terminal.completion.id).as_ref()
                != Some(&terminal.completion)
                || self.completed_irps.contains(&terminal.completion.id)
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Ok(())
        });
        if let Err(status) = valid {
            return Err(ExternalFileIrpRejection {
                status,
                owner: terminal,
            });
        }
        let ExternalFileIrpTerminal { owner, completion } = terminal;
        self.irp_mut(completion.id).unwrap().detached_file_owner = false;
        self.free_irp(completion.id)
            .expect("validated synchronous detached retirement");
        if let Some(file) = completion.file_id {
            self.schedule_deferred_file_close(file);
        }
        Ok((
            ExternalFileIrpTerminalReceipt {
                manager: owner.manager,
                completion,
                backend_acknowledged: false,
            },
            owner.buffers,
        ))
    }

    /// Publish a synchronously returned terminal as the IRP's ordinary queued completion (#420).
    /// Its caller was already told `STATUS_PENDING`: the dispatch stopped unfinished and only
    /// returned later. Delivery then reads it as it reads any pending IRP's completion. The
    /// invocation already holds the captured bytes, and a driver that returned rather than pended
    /// owes no completion ACK, so the completion retires without a backend.
    pub fn queue_external_file_irp_terminal(
        &mut self,
        terminal: ExternalFileIrpTerminal,
        capture: ExternalFileIrpOutputCapture,
    ) -> Result<
        ExternalFileIrpCompletionInvocation,
        ExternalFileIrpRejection<ExternalFileIrpTerminal>,
    > {
        let valid = self.validate_detached_owner(&terminal.owner).and_then(|_| {
            if self.completed_irp_snapshot(terminal.completion.id).as_ref()
                != Some(&terminal.completion)
                || self.completed_irps.contains(&terminal.completion.id)
                || terminal.completion.completion_origin != IrpCompletionOrigin::Driver
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let capture_len = capture.required_len(&terminal.owner, &terminal.completion)?;
            let held = match capture {
                ExternalFileIrpOutputCapture::MethodNeitherInput => terminal.owner.buffers.input.len(),
                _ => terminal.owner.buffers.output.len(),
            };
            if capture_len > held {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            self.completed_irps
                .try_reserve(1)
                .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            Ok(capture_len)
        });
        let capture_len = match valid {
            Ok(capture_len) => capture_len,
            Err(status) => return Err(ExternalFileIrpRejection { status, owner: terminal }),
        };
        let ExternalFileIrpTerminal { owner, completion } = terminal;
        self.publish_completed_irp(completion.id);
        Ok(ExternalFileIrpCompletionInvocation {
            owner,
            completion,
            capture,
            captured: capture_len,
            capture_len,
            synchronous_return: true,
        })
    }

    pub fn prepare_external_file_irp_completion(
        &mut self,
        retained: RetainedExternalFileIrp,
    ) -> Result<
        ExternalFileIrpCompletionInvocation,
        ExternalFileIrpRejection<RetainedExternalFileIrp>,
    > {
        self.prepare_external_file_irp_completion_with_capture(
            retained,
            ExternalFileIrpOutputCapture::Information,
        )
    }

    /// Whether `prepare_external_file_irp_completion_with_capture` would accept this request
    /// now, and otherwise the status it would refuse with. The owner stays where it is.
    pub fn external_file_irp_completion_ready(
        &self,
        retained: &RetainedExternalFileIrp,
        capture: ExternalFileIrpOutputCapture,
    ) -> Result<(), NtStatus> {
        self.external_file_irp_completion(retained, capture).map(|_| ())
    }

    /// The completion of a retained request and the output length its capture needs.
    fn external_file_irp_completion(
        &self,
        retained: &RetainedExternalFileIrp,
        capture: ExternalFileIrpOutputCapture,
    ) -> Result<(CompletedIrp, usize), NtStatus> {
        self.validate_detached_owner(&retained.owner)?;
        let completed = self
            .completed_irp_snapshot(retained.irp_id())
            .ok_or(NtStatus::PENDING)?;
        if completed.completion_origin == IrpCompletionOrigin::NoBackendEntry
            && !matches!(
                capture,
                ExternalFileIrpOutputCapture::Information
                    | ExternalFileIrpOutputCapture::DeviceControl
            )
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if !self.completed_irps.contains(&completed.id)
            || !matches!(completed.completion_origin,
                IrpCompletionOrigin::Driver | IrpCompletionOrigin::NoBackendEntry)
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let capture_len = capture.required_len(&retained.owner, &completed)?;
        Ok((completed, capture_len))
    }

    pub fn prepare_external_file_irp_completion_with_capture(
        &mut self,
        retained: RetainedExternalFileIrp,
        capture: ExternalFileIrpOutputCapture,
    ) -> Result<
        ExternalFileIrpCompletionInvocation,
        ExternalFileIrpRejection<RetainedExternalFileIrp>,
    > {
        match self.external_file_irp_completion(&retained, capture) {
            Ok((completion, capture_len)) => Ok(ExternalFileIrpCompletionInvocation {
                owner: retained.owner,
                // No driver touched the output, so the request already holds all of it.
                captured: match completion.completion_origin {
                    IrpCompletionOrigin::NoBackendEntry => capture_len,
                    _ => 0,
                },
                completion,
                capture,
                capture_len,
                synchronous_return: false,
            }),
            Err(status) => Err(ExternalFileIrpRejection {
                status,
                owner: retained,
            }),
        }
    }

    pub fn finish_external_file_irp_completion(
        &mut self,
        returned: ExternalFileIrpCompletionReturn,
    ) -> Result<
        (ExternalFileIrpTerminalReceipt, ExternalFileIrpBuffers),
        ExternalFileIrpRejection<ExternalFileIrpCompletionReturn>,
    > {
        let invocation = &returned.invocation;
        let valid = self
            .validate_detached_owner(&invocation.owner)
            .and_then(|_| {
                if self
                    .completed_irp_snapshot(invocation.completion.id)
                    .as_ref()
                    != Some(&invocation.completion)
                    || !self.completed_irps.contains(&invocation.completion.id)
                    || invocation.completion.completion_origin != IrpCompletionOrigin::Driver
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                returned.acknowledgement.checked_status()
            });
        if let Err(status) = valid {
            return Err(ExternalFileIrpRejection {
                status,
                owner: returned,
            });
        }
        let invocation = returned.invocation;
        let ExternalFileIrpAckInvocation { owner, completion } = invocation;
        let index = self
            .completed_irps
            .iter()
            .position(|id| *id == completion.id)
            .unwrap();
        self.completed_irps.remove(index);
        self.irp_mut(completion.id).unwrap().detached_file_owner = false;
        self.free_irp(completion.id)
            .expect("validated acknowledged detached retirement");
        if let Some(file) = completion.file_id {
            self.schedule_deferred_file_close(file);
        }
        Ok((
            ExternalFileIrpTerminalReceipt {
                manager: owner.manager,
                completion,
                backend_acknowledged: true,
            },
            owner.buffers,
        ))
    }

    /// Retire a completion that owes no backend ACK: a failed preparation whose backend was never
    /// entered, or a queued synchronous return.
    pub fn retire_external_file_irp_completion_without_backend(
        &mut self,
        completion: ExternalFileIrpCompletionInvocation,
    ) -> Result<
        (ExternalFileIrpTerminalReceipt, ExternalFileIrpBuffers),
        ExternalFileIrpRejection<ExternalFileIrpCompletionInvocation>,
    > {
        let valid = self.validate_detached_owner(&completion.owner).and_then(|_| {
            if self.completed_irp_snapshot(completion.completion.id).as_ref()
                != Some(&completion.completion)
                || !self.completed_irps.contains(&completion.completion.id)
                || completion.owes_backend_acknowledgement()
                || !completion.capture_complete()
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Ok(())
        });
        if let Err(status) = valid {
            return Err(ExternalFileIrpRejection { status, owner: completion });
        }
        let id = completion.completion.id;
        let index = self.completed_irps.iter().position(|current| *current == id)
            .expect("validated no-backend completion queue");
        self.completed_irps.remove(index);
        self.irp_mut(id).unwrap().detached_file_owner = false;
        self.free_irp(id).expect("validated no-backend retirement");
        if let Some(file) = completion.completion.file_id {
            self.schedule_deferred_file_close(file);
        }
        Ok((
            ExternalFileIrpTerminalReceipt {
                manager: completion.owner.manager,
                completion: completion.completion,
                backend_acknowledged: false,
            },
            completion.owner.buffers,
        ))
    }

    pub fn accepts_external_file_irp_receipt(
        &self,
        receipt: &ExternalFileIrpTerminalReceipt,
    ) -> bool {
        receipt.manager != 0 && receipt.manager == self.ownership_identity()
    }
}

#[cfg(test)]
mod tests;
