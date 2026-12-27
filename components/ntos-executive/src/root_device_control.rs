//! One buffered device-control request that the root sends to a hosted device.
//!
//! The request is sent once. A refusal that proves the driver was never entered may be tried
//! again; after that the IRP is owned until its answer is copied and its strict acknowledgement
//! succeeds, and only the acknowledgement is ever repeated.

use super::*;
use nt_io_manager::{
    detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest},
    DeviceControlParameters, DeviceId, IoParameters, StackFlags,
};

#[derive(Clone, Copy)]
pub(super) struct Answer<const OUT: usize> {
    pub status: nt_status::NtStatus,
    pub information: u64,
    pub output: [u8; OUT],
}

enum State<const OUT: usize> {
    Unsent,
    Entered { irp: IrpId, requestor_tid: u64 },
    /// The output is copied; only the IRP's acknowledgement remains.
    Copied { irp: IrpId, answer: Answer<OUT> },
}

pub(super) enum Progress<const OUT: usize> {
    /// The driver is busy or still has the request.
    Waiting,
    Moved,
    /// The request is over. The driver answered, or refused it before it was entered.
    Answered(Answer<OUT>),
    Refused(nt_status::NtStatus),
}

pub(super) struct RootDeviceControl<const OUT: usize> {
    device: DeviceId,
    ioctl_code: u32,
    state: State<OUT>,
}

impl<const OUT: usize> RootDeviceControl<OUT> {
    pub(super) const fn new(device: DeviceId, ioctl_code: u32) -> Self {
        Self { device, ioctl_code, state: State::Unsent }
    }

    pub(super) const fn device(&self) -> DeviceId { self.device }

    /// Whether the driver has been entered: the IRP must then be followed to its end.
    pub(super) const fn entered(&self) -> bool { !matches!(self.state, State::Unsent) }

    /// # Safety
    /// Root only, at a boundary where a hosted dispatch may begin. `input` is the same each time.
    pub(super) unsafe fn advance(&mut self, input: &[u8]) -> Progress<OUT> {
        match self.state {
            State::Unsent => self.send(input),
            State::Entered { irp, requestor_tid } => self.poll(irp, requestor_tid),
            State::Copied { irp, answer } => Self::acknowledge(irp, answer).unwrap_or(Progress::Waiting),
        }
    }

    unsafe fn send(&mut self, input: &[u8]) -> Progress<OUT> {
        let caller = crate::initial_system_driver_caller();
        let requestor_tid = u64::from(caller.original_thread().thread_id());
        let request = ExternalFileIrpRequest {
            client: ClientId(IO_MANAGER_COMPONENT_ID),
            device_id: self.device,
            file_id: None,
            user_data: 0,
            requestor_tid,
            major: major::IRP_MJ_DEVICE_CONTROL,
            parameters: IoParameters::DeviceControl(DeviceControlParameters {
                ioctl_code: self.ioctl_code,
                input_len: input.len() as u32,
                output_len: OUT as u32,
                output_address: 0,
            }),
            stack_flags: StackFlags::empty(),
            request_flags: nt_io_manager::irp_request_flags::IrpRequestFlags::NONE,
            initial_information: 0,
        };
        match hosted_file_owners::dispatch_deferring(
            caller, request, input, &[0u8; OUT],
            if OUT == 0 { ExternalFileIrpDispatchPolicy::DeviceControlAtDevice }
                else { ExternalFileIrpDispatchPolicy::BufferedDeviceControlAtDevice },
        ) {
            Ok(hosted_file_owners::DispatchResult::Returned { status, information, buffers, .. }) => {
                let (_, returned) = buffers.into_parts();
                let mut output = [0u8; OUT];
                let copied = returned.len().min(OUT);
                output[..copied].copy_from_slice(&returned[..copied]);
                Progress::Answered(Answer { status, information, output })
            }
            Ok(hosted_file_owners::DispatchResult::Outstanding { irp_id }) => {
                self.state = State::Entered { irp: irp_id, requestor_tid };
                Progress::Moved
            }
            Err(status) if status == nt_status::NtStatus::DEVICE_BUSY
                || status == nt_status::NtStatus::INSUFFICIENT_RESOURCES => Progress::Waiting,
            Err(status) => Progress::Refused(status),
        }
    }

    unsafe fn poll(&mut self, irp: IrpId, requestor_tid: u64) -> Progress<OUT> {
        let Some(completion) = completed_device_control_irp_exact(irp.raw()) else {
            return Progress::Waiting;
        };
        // The request names this device, also when a lower driver completed it.
        if completion.client_id != IO_MANAGER_COMPONENT_ID
            || completion.device_id != self.device.raw()
            || completion.requestor_tid != requestor_tid
            || completion.major != major::IRP_MJ_DEVICE_CONTROL
        { return Progress::Waiting; }
        let status = nt_status::NtStatus(completion.status as i32);
        let mut output = [0u8; OUT];
        if status.is_success() {
            let wanted = usize::try_from(completion.information).unwrap_or(usize::MAX).min(OUT);
            if crate::completion_retry::retried(
                copy_completed_irp_output_exact(irp.raw(), 0, &mut output[..wanted])) != Ok(wanted)
            { return Progress::Waiting; }
        }
        let answer = Answer { status, information: completion.information, output };
        self.state = State::Copied { irp, answer };
        Self::acknowledge(irp, answer).unwrap_or(Progress::Moved)
    }

    unsafe fn acknowledge(irp: IrpId, answer: Answer<OUT>) -> Option<Progress<OUT>> {
        crate::completion_retry::retried(acknowledge_completed_irp_strict(irp.raw())).ok()?;
        Some(Progress::Answered(answer))
    }
}
