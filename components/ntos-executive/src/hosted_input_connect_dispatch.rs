//! Port-local i8042 CONNECT packet and its retained provider completion.
//!
//! The class source's METHOD_NEITHER pointer belongs to a different address space. The
//! exact-device detached IRP owner allocates a new port-domain CONNECT_DATA and IRP before
//! entering i8042prt. Its pending node, including the Type3InputBuffer allocation, remains
//! owned by `hosted_file_owners` until the real provider completion is acknowledged.

use super::*;
use super::settlement_fault::retain_orphan;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_io_abi::major;
use nt_io_manager::detached_file_irp::{ExternalFileIrpPumpKey, ExternalFileIrpRequest};
use nt_io_manager::retained_connect_forward::ConnectPayloadIdentity;
use nt_io_manager::{DeviceControlParameters, HostedDevicePointerRegistration, IoParameters};
use nt_types::ClientId;

/// How each provider CONNECT dispatch left the provider (#697): returned (completed or
/// pending), or suspended mid-dispatch. Only a suspended dispatch is redriven as a member
/// CONNECT turn, so this says whether a boot exercised that turn at all.
struct ConnectDispatchCensus {
    suspended: AtomicU64,
    returned: AtomicU64,
}

impl ConnectDispatchCensus {
    fn suspended(&self) {
        self.suspended.fetch_add(1, Ordering::Relaxed);
    }

    fn returned(&self) {
        self.returned.fetch_add(1, Ordering::Relaxed);
    }
}

static CONNECT_DISPATCH_CENSUS: ConnectDispatchCensus = ConnectDispatchCensus {
    suspended: AtomicU64::new(0),
    returned: AtomicU64::new(0),
};

/// A copied selector decision for a retained Port CONNECT, never a retry permit.
/// Phase 1 is suspended, 2 is restore retry, and 3 has a child ready for its own selector.
fn trace_port_connect_restore_selector(
    irp: nt_io_manager::IrpId, phase: u64, child_steps: u64, retryable: bool,
) {
    static PROBES: AtomicU64 = AtomicU64::new(0);
    let n = PROBES.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 32 && !n.is_power_of_two() { return; }
    print_str(b"[connect-restore-selector] n/irp/phase/child-steps/retryable=");
    for value in [n, irp.raw(), phase, child_steps, u64::from(retryable)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"\n");
}

/// One line, printed once when the boot-progress epoch seals.
pub(crate) fn print_connect_dispatch_census() {
    print_str(b"[connect-census] dispatches suspended=");
    print_u64(CONNECT_DISPATCH_CENSUS.suspended.load(Ordering::Relaxed));
    print_str(b" returned=");
    print_u64(CONNECT_DISPATCH_CENSUS.returned.load(Ordering::Relaxed));
    print_str(b"\n");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PortConnectPhase {
    Prepared,
    Entered,
    Rejected(nt_status::NtStatus),
    /// Native provider has not returned; resume this exact pump after its child or own yield.
    PumpSuspended(nt_io_manager::IrpId, ExternalFileIrpPumpKey),
    /// The boxed Work owns one claimed outer child pass before any child enters.
    PumpStepClaimed(nt_io_manager::IrpId, ExternalFileIrpPumpKey),
    /// The one-use child receipt is already in the native continuation; retry only restoration.
    PumpRestoreRetry(nt_io_manager::IrpId, ExternalFileIrpPumpKey),
    /// An uncertain handoff keeps both manager and native owners for good without replying to
    /// the source. Only [`PortLocalConnect::quarantine`] enters it.
    PumpQuarantined(ConnectQuarantineCause),
    AwaitingCompletion(nt_io_manager::IrpId),
    Terminal(nt_status::NtStatus),
    Acknowledged,
}

/// Why a CONNECT pump was quarantined (#382 S3c). Each names the owner it keeps for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConnectQuarantineCause {
    /// The File row refused the one-use child receipt; `child_steps` keeps it.
    ChildStepRefused,
    /// The provider returned an input buffer that is not CONNECT_DATA; `retained_buffers`
    /// keeps it.
    ReturnShape,
    /// The File row quarantined the pump it holds.
    FileRowQuarantined,
    /// A native yield no File row could take; `unowned_yield` keeps its owners.
    UnownedYield,
}

impl ConnectQuarantineCause {
    pub(super) const fn name(self) -> &'static [u8] {
        match self {
            Self::ChildStepRefused => b"child-step-refused",
            Self::ReturnShape => b"return-shape",
            Self::FileRowQuarantined => b"file-row-quarantined",
            Self::UnownedYield => b"unowned-yield",
        }
    }
}

impl PortConnectPhase {
    /// The one map from a phase to the row's pump occupancy.
    pub(super) const fn occupancy(self) -> hosted_connect_occupancy::ConnectPumpOccupancy {
        use hosted_connect_occupancy::ConnectPumpOccupancy as Occupancy;
        match self {
            Self::PumpSuspended(_, _) => Occupancy::Suspended,
            Self::PumpStepClaimed(_, _) => Occupancy::Claimed,
            Self::PumpRestoreRetry(_, _) => Occupancy::RestoreRetry,
            Self::PumpQuarantined(_) => Occupancy::Quarantined,
            Self::Prepared | Self::Entered | Self::Rejected(_) | Self::AwaitingCompletion(_)
            | Self::Terminal(_) | Self::Acknowledged => Occupancy::Absent,
        }
    }
}

/// The matching source `RetainedConnectWork`, reverse aliases, and callback thunk must remain
/// owned by the caller throughout this object's lifetime. Dropping an outstanding packet never
/// authorizes a second dispatch or frees the detached IRP's physical graph.
#[must_use = "retain through exact provider completion and source completion acknowledgement"]
pub(super) struct PortLocalConnect {
    source: ConnectPayloadIdentity,
    reverse_owner_id: u64,
    port_device: HostedDevicePointerRegistration,
    class_alias: HostedDevicePointerRegistration,
    thunk: hosted_class_callback_thunk::PublishedClassServiceThunk,
    pending_irp: Option<nt_io_manager::IrpId>,
    returned_input: Option<[u8; 16]>,
    unowned_yield: Option<hosted_file_owners::PortConnectDispatchFailure>,
    retained_buffers: Option<nt_io_manager::detached_file_irp::ExternalFileIrpBuffers>,
    child_steps: Vec<crate::service_sec_image::NestedChildStep>,
    /// The exact pump a quarantine stopped, when one had been issued.
    quarantined_pump: Option<(nt_io_manager::IrpId, ExternalFileIrpPumpKey)>,
    phase: PortConnectPhase,
    deferred_running: Option<component_scheduler::DeferredRunningLane>,
}

impl PortLocalConnect {
    /// `port_device` is the real i8042 device behind the class-domain lower alias. The class
    /// alias and executable thunk are both generation-bound to the published reverse owner.
    pub(super) unsafe fn prepare(
        source: ConnectPayloadIdentity,
        reverse_owner_id: u64,
        port_device: HostedDevicePointerRegistration,
        thunk: hosted_class_callback_thunk::PublishedClassServiceThunk,
    ) -> Result<Self, nt_status::NtStatus> {
        let aliases = hosted_reverse_class_projection::validate(reverse_owner_id)?;
        let class_alias = aliases.class_do_registration;
        let (_, _, admitted_alias, admitted_class, admitted_service, admitted_control) =
            hosted_class_callback_thunk::validate_pre_entry(
                thunk.cookie,
                source.forward.source.allocation().domain,
                class_alias.address(),
            )?;
        if source.forward.target.device_id() != port_device.device_id()
            || source.forward.target.domain() == port_device.domain()
            || port_device.domain() != class_alias.domain()
            || class_alias.device_id() != source.class_device.device_id()
            || thunk.port_class_alias != class_alias
            || admitted_alias != class_alias
            || admitted_class != source.class_device
            || admitted_service != source.class_service
            || admitted_control != source.forward.control
            || thunk.cookie == 0
            || thunk.port_address == 0
            || thunk.class_service.domain != source.forward.source.allocation().domain
            || thunk.class_service.address != source.class_service
            || io_manager_mut()
                .hosted_device_pointer_registration(port_device.domain(), port_device.address())
                != Some(port_device)
        {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        Ok(Self {
            source,
            reverse_owner_id,
            port_device,
            class_alias,
            thunk,
            pending_irp: None,
            returned_input: None,
            unowned_yield: None,
            retained_buffers: None,
            child_steps: Vec::new(),
            quarantined_pump: None,
            phase: PortConnectPhase::Prepared,
            deferred_running: None,
        })
    }

    pub(super) const fn phase(&self) -> PortConnectPhase {
        self.phase
    }

    /// The one transition into a quarantined pump. It keeps the exact pump it stopped; every
    /// owner the cause names stays in this object for good.
    pub(super) fn quarantine(&mut self, cause: ConnectQuarantineCause) -> PortConnectPhase {
        self.quarantined_pump = match self.phase {
            PortConnectPhase::PumpSuspended(irp, key)
            | PortConnectPhase::PumpStepClaimed(irp, key)
            | PortConnectPhase::PumpRestoreRetry(irp, key) => Some((irp, key)),
            _ => None,
        };
        self.phase = PortConnectPhase::PumpQuarantined(cause);
        self.phase
    }

    /// The exact pump a quarantine stopped, or the dispatched IRP when no pump was issued.
    pub(super) fn quarantined_irp(
        &self,
    ) -> (Option<nt_io_manager::IrpId>, Option<ExternalFileIrpPumpKey>) {
        match self.quarantined_pump {
            Some((irp, key)) => (Some(irp), Some(key)),
            None => (self.pending_irp, None),
        }
    }

    pub(super) fn deferred_running_lane(&self) -> Option<component_scheduler::DeferredRunningLane> {
        let PortConnectPhase::PumpRestoreRetry(irp, key) = self.phase else { return None; };
        let saved = self.deferred_running?;
        (hosted_file_owners::suspended_pump_deferred_running_lane(irp, key) == Some(saved))
            .then_some(saved)
    }

    pub(super) fn suspended_pump_selector(
        &self,
    ) -> Option<(nt_io_manager::IrpId, ExternalFileIrpPumpKey)> {
        let PortConnectPhase::PumpSuspended(irp, key) = self.phase else { return None; };
        (self.child_steps.is_empty()
            && hosted_file_owners::suspended_pump_child_ready(irp, key))
            .then_some((irp, key))
    }

    pub(super) fn claim_suspended_pump_step(
        &mut self,
    ) -> Option<(nt_io_manager::IrpId, ExternalFileIrpPumpKey)> {
        let (irp, key) = self.suspended_pump_selector()?;
        self.child_steps.try_reserve(1).ok()?;
        self.phase = PortConnectPhase::PumpStepClaimed(irp, key);
        Some((irp, key))
    }

    /// The child has already run. Store its one-use receipt before any route revalidation or
    /// native restore so a refused handoff cannot cause another child or provider entry.
    pub(super) fn retain_child_step(&mut self, step: crate::service_sec_image::NestedChildStep) {
        self.child_steps.push(step);
    }

    pub(super) fn recorded_pump_selector(
        &self,
    ) -> Option<(nt_io_manager::IrpId, ExternalFileIrpPumpKey)> {
        let PortConnectPhase::PumpStepClaimed(irp, key) = self.phase else { return None; };
        (self.child_steps.len() == 1).then_some((irp, key))
    }

    pub(super) fn restore_retryable_selector(
        &self,
    ) -> Option<(nt_io_manager::IrpId, ExternalFileIrpPumpKey)> {
        let (irp, key, phase) = match self.phase {
            PortConnectPhase::PumpSuspended(irp, key) if self.child_steps.is_empty() => {
                if hosted_file_owners::suspended_pump_child_ready(irp, key) {
                    trace_port_connect_restore_selector(irp, 3, 0, false);
                    return None;
                }
                (irp, key, 1)
            }
            PortConnectPhase::PumpRestoreRetry(irp, key) => (irp, key, 2),
            _ => return None,
        };
        let retryable = hosted_file_owners::suspended_pump_restore_retryable(irp, key);
        trace_port_connect_restore_selector(irp, phase, self.child_steps.len() as u64, retryable);
        retryable.then_some((irp, key))
    }

    /// Consume no new root event here. A child step, if needed, was retained before this method
    /// starts; a refused native restore keeps both the File owner and its one-use certificate.
    /// An `Err` is the root's broken owner invariant: the caller stops the loop by its name.
    pub(super) unsafe fn resume_pump_after_child(
        &mut self,
    ) -> Result<PortConnectPhase, hosted_connect_live::ConnectPumpFault> {
        let (irp, key, first_restore) = match self.phase {
            PortConnectPhase::PumpStepClaimed(irp, key) => (irp, key, true),
            PortConnectPhase::PumpRestoreRetry(irp, key) => (irp, key, false),
            PortConnectPhase::PumpSuspended(irp, key)
                if self.restore_retryable_selector() == Some((irp, key)) => (irp, key, false),
            _ => return Ok(self.phase),
        };
        self.deferred_running = None;
        if first_restore {
            let Some(step) = self.child_steps.pop() else { return Ok(self.phase); };
            if let Err(step) = hosted_file_owners::record_suspended_pump_child_step(irp, key, step) {
                self.child_steps.push(step);
                return Ok(self.quarantine(ConnectQuarantineCause::ChildStepRefused));
            }
        }
        match hosted_file_owners::resume_suspended_port_connect_pump(irp, key) {
            hosted_file_owners::PortConnectPumpDrive::Returned(
                hosted_file_owners::DispatchResult::Returned { status, buffers, .. }
            ) => {
                let mut returned = [0u8; 16];
                if buffers.input().len() != returned.len() {
                    self.retained_buffers = Some(buffers);
                    return Ok(self.quarantine(ConnectQuarantineCause::ReturnShape));
                }
                returned.copy_from_slice(buffers.input());
                self.returned_input = Some(returned);
                self.phase = PortConnectPhase::Terminal(status);
            }
            hosted_file_owners::PortConnectPumpDrive::Returned(
                hosted_file_owners::DispatchResult::Outstanding { irp_id }
            ) => self.phase = PortConnectPhase::AwaitingCompletion(irp_id),
            hosted_file_owners::PortConnectPumpDrive::Rejected(status) => {
                self.phase = PortConnectPhase::Rejected(status)
            }
            hosted_file_owners::PortConnectPumpDrive::Yielded { irp_id, key } => {
                self.phase = PortConnectPhase::PumpSuspended(irp_id, key)
            }
            hosted_file_owners::PortConnectPumpDrive::Retained => {
                self.deferred_running = hosted_file_owners::suspended_pump_deferred_running_lane(irp, key);
                self.phase = PortConnectPhase::PumpRestoreRetry(irp, key)
            }
            hosted_file_owners::PortConnectPumpDrive::Blocked => {
                self.quarantine(ConnectQuarantineCause::FileRowQuarantined);
            }
            hosted_file_owners::PortConnectPumpDrive::QuarantineRefused => {
                return Err(hosted_connect_live::ConnectPumpFault::QuarantineRefused);
            }
            hosted_file_owners::PortConnectPumpDrive::UnownedYield(failure) => {
                self.unowned_yield = Some(failure);
                self.quarantine(ConnectQuarantineCause::UnownedYield);
            }
            hosted_file_owners::PortConnectPumpDrive::UnownedReturned(returned) => {
                // The exact File row must remain until this manager return settles. With the
                // row gone, the return is an orphan kept for good (as in S3b's File pump).
                retain_orphan(returned);
                return Err(hosted_connect_live::ConnectPumpFault::Orphaned(
                    hosted_connect_live::ConnectOrphanStage::Return,
                ));
            }
        }
        Ok(self.phase)
    }
    pub(super) const fn source(&self) -> ConnectPayloadIdentity {
        self.source
    }
    pub(super) const fn reverse_owner_id(&self) -> u64 {
        self.reverse_owner_id
    }

    pub(super) const fn thunk(&self) -> hosted_class_callback_thunk::PublishedClassServiceThunk {
        self.thunk
    }

    /// The permit is deliberately sealed until the IRQ callback service and both physical
    /// record-buffer leases have a working completion path. The packet itself is a real WDM
    /// METHOD_NEITHER internal-control request with a port-local Type3InputBuffer.
    pub(super) unsafe fn dispatch(
        &mut self,
        permit: &hosted_class_callback_lane::ClassCallbackExecutionPermit,
        caller: nt_process::native_handle::NativeHandleCaller,
    ) -> Result<PortConnectPhase, nt_status::NtStatus> {
        if self.phase != PortConnectPhase::Prepared {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        let aliases = hosted_reverse_class_projection::validate(self.reverse_owner_id)?;
        if aliases.class_do_registration != self.class_alias
            || io_manager_mut().hosted_device_pointer_registration(
                self.port_device.domain(),
                self.port_device.address(),
            ) != Some(self.port_device)
            || !hosted_class_callback_thunk::verify_permit(permit, self.thunk)
            || hosted_class_callback_thunk::admit_irq_request(
                self.thunk.cookie,
                self.source.forward.source.allocation().domain,
                self.class_alias.address(),
            )
            .is_err()
        {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        let mut input = [0u8; ConnectPayloadIdentity::CONNECT_DATA_BYTES as usize];
        input[..8].copy_from_slice(&self.class_alias.address().to_le_bytes());
        input[8..].copy_from_slice(&self.thunk.port_address.to_le_bytes());
        let request = ExternalFileIrpRequest {
            client: ClientId(IO_MANAGER_COMPONENT_ID),
            device_id: self.port_device.device_id(),
            file_id: None,
            user_data: 0,
            requestor_tid: u64::from(caller.original_thread().thread_id()),
            major: major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
            parameters: IoParameters::InternalDeviceControl(DeviceControlParameters {
                ioctl_code: self.source.forward.control.code(),
                input_len: input.len() as u32,
                output_len: 0,
                output_address: 0,
            }),
            stack_flags: StackFlags::empty(),
            request_flags: nt_io_manager::irp_request_flags::IrpRequestFlags::NONE,
            initial_information: 0,
        };
        // Mark possible entry before invoking the detached owner. An uncertain transport result
        // cannot put this object back in Prepared or authorize a replay.
        self.phase = PortConnectPhase::Entered;
        match hosted_file_owners::dispatch_port_connect(
            caller,
            request,
            &input,
            self.port_device.device_id(),
        ) {
            Ok(hosted_file_owners::PortConnectDispatchResult::Returned(
                hosted_file_owners::DispatchResult::Returned { status, buffers, .. }
            )) => {
                CONNECT_DISPATCH_CENSUS.returned();
                if status == nt_status::NtStatus::PENDING {
                    return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                }
                let mut returned = [0u8; 16];
                if buffers.input().len() != returned.len() {
                    self.retained_buffers = Some(buffers);
                    return Ok(self.quarantine(ConnectQuarantineCause::ReturnShape));
                }
                returned.copy_from_slice(buffers.input());
                self.returned_input = Some(returned);
                self.phase = PortConnectPhase::Terminal(status);
            }
            Ok(hosted_file_owners::PortConnectDispatchResult::Returned(
                hosted_file_owners::DispatchResult::Outstanding { irp_id }
            )) => {
                CONNECT_DISPATCH_CENSUS.returned();
                self.pending_irp = Some(irp_id);
                self.phase = PortConnectPhase::AwaitingCompletion(irp_id);
            }
            Ok(hosted_file_owners::PortConnectDispatchResult::PumpSuspended { irp_id, key }) => {
                CONNECT_DISPATCH_CENSUS.suspended();
                self.pending_irp = Some(irp_id);
                self.phase = PortConnectPhase::PumpSuspended(irp_id, key);
            }
            Err(hosted_file_owners::PortConnectDispatchFailure::Status(status)) => {
                // The detached owner returns an error only for known pre-entry rejection. The
                // source caller still decides whether its own retained work may be aborted.
                self.phase = PortConnectPhase::Rejected(status);
            }
            Err(failure @ hosted_file_owners::PortConnectDispatchFailure::UnownedYield { .. }) => {
                self.unowned_yield = Some(failure);
                self.quarantine(ConnectQuarantineCause::UnownedYield);
            }
        }
        Ok(self.phase)
    }

    /// A pending CONNECT remains pending until IoCompleteRequest has produced an exact canonical
    /// completion. The reverse HOOK owner reports its own source and terminal independently.
    pub(super) fn poll_terminal(
        &mut self,
    ) -> Result<Option<nt_status::NtStatus>, nt_status::NtStatus> {
        let PortConnectPhase::AwaitingCompletion(irp_id) = self.phase else {
            return Ok(match self.phase {
                PortConnectPhase::Terminal(status) => Some(status),
                _ => None,
            });
        };
        // A nested HOOK source may have finished while the outer CONNECT pump is parked.
        // Drive the I/O Manager before observing this exact canonical IRP.
        unsafe { io_manager_mut().publish_ready_completion_for(irp_id); }
        if unsafe { io_manager_mut().completed_irp(irp_id) }.is_none() {
            return Ok(None);
        }
        let completion = hosted_file_owners::completion(irp_id)?;
        if completion.status == nt_status::NtStatus::PENDING {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        self.phase = PortConnectPhase::Terminal(completion.status);
        Ok(Some(completion.status))
    }

    /// Only the caller that has completed the class source may release the provider's pending
    /// node. An ACK is transport/resource retirement; it does not stand in for HOOK completion.
    pub(super) fn acknowledge_after_source_completion(
        &mut self,
        source: &hosted_connect_work::RetainedConnectWork,
    ) -> Result<(), nt_status::NtStatus> {
        if source.acknowledged_source_payload() != Some(self.source) {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        match self.phase {
            // A nested ACK may retire this exact packet while an outer attempt is parked.
            // The identity check above still applies; there is no provider replay.
            PortConnectPhase::Acknowledged => Ok(()),
            PortConnectPhase::Terminal(_) => {
                if let Some(irp_id) = self.pending_irp {
                    self.returned_input = Some(hosted_file_owners::acknowledge_port_connect(irp_id)?);
                    self.pending_irp = None;
                }
                if self.returned_input.is_none() {
                    return Err(nt_status::NtStatus::INVALID_PARAMETER);
                }
                // A synchronous terminal was retired by detached dispatch itself.
                self.phase = PortConnectPhase::Acknowledged;
                Ok(())
            }
            _ => Err(nt_status::NtStatus::DEVICE_BUSY),
        }
    }
}
