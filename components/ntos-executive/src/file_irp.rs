//! One request the executive sends to a File's own driver for itself, owned from dispatch to the
//! acknowledged terminal.

use super::*;
use nt_hosted_runtime::CompletionStep;
use nt_io_manager::{DeviceId, ExternalDispatchResult, FileId, IoParameters, IrpId, StackFlags};
use nt_status::NtStatus;

const CLIENT: nt_types::ClientId = nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileIrpStep {
    Waiting,
    Done(u32),
    /// The terminal belongs to another request: nobody knows what the driver did.
    Uncertain,
}

#[derive(Clone, Copy)]
enum Phase {
    Pending(IrpId),
    Acknowledge(IrpId, u32),
    Settled(FileIrpStep),
}

pub(crate) struct FileIrp {
    device: u64,
    file: u64,
    major: u8,
    phase: Phase,
}

impl FileIrp {
    fn new(
        device: u64,
        file: u64,
        major: u8,
        dispatched: Result<ExternalDispatchResult, NtStatus>,
    ) -> Self {
        let phase = match dispatched {
            Ok(ExternalDispatchResult::Pending { irp_id }) => Phase::Pending(irp_id),
            Ok(ExternalDispatchResult::Completed { status, .. }) | Err(status) => {
                Phase::Settled(FileIrpStep::Done(status.raw() as u32))
            }
        };
        Self { device, file, major, phase }
    }

    pub(crate) fn create(
        device: u64,
        file: u64,
        parameters: nt_io_manager::CreateParameters,
        stack_flags: StackFlags,
    ) -> Self {
        let major = nt_io_abi::major::IRP_MJ_CREATE;
        let dispatched = driver_launch::io_manager_mut()
            .build_and_dispatch_external_to_device_with_stack_flags(
                CLIENT, DeviceId(device), Some(FileId(file)), 0, 0, major,
                IoParameters::Create(parameters), stack_flags, 0, 0, &mut [],
            );
        Self::new(device, file, major, dispatched)
    }

    /// `FsRtlSetFileSize`.
    pub(crate) fn set_end_of_file(device: u64, file: u64, end_of_file: u64) -> Self {
        let dispatched = driver_launch::io_manager_mut().build_and_dispatch_file_size_update(
            CLIENT, DeviceId(device), FileId(file), 0, end_of_file,
        );
        Self::new(device, file, nt_io_abi::major::IRP_MJ_SET_INFORMATION, dispatched)
    }

    pub(crate) unsafe fn poll(&mut self) -> FileIrpStep {
        loop {
            self.phase = match self.phase {
                Phase::Pending(irp) => match driver_launch::completed_irp_exact(irp.raw()) {
                    None => return FileIrpStep::Waiting,
                    Some(completion)
                        if completion.client_id == CLIENT.0
                            && completion.file_id == self.file
                            && completion.device_id == self.device
                            && completion.major == self.major =>
                    {
                        Phase::Acknowledge(irp, completion.status)
                    }
                    Some(_) => Phase::Settled(FileIrpStep::Uncertain),
                },
                Phase::Acknowledge(irp, status) => {
                    let acknowledged = driver_launch::io_manager_mut()
                        .acknowledge_completed_irp_strict(irp);
                    match completion_retry::step_status(acknowledged) {
                        CompletionStep::Done(_) => Phase::Settled(FileIrpStep::Done(status)),
                        CompletionStep::Retry => return FileIrpStep::Waiting,
                        CompletionStep::Failed(_) => Phase::Settled(FileIrpStep::Uncertain),
                    }
                }
                Phase::Settled(step) => return step,
            };
        }
    }
}
