//! A FLUSH_BUFFERS request that one hosted driver passes to another's device. It has no payload.

use super::hosted_file_forward_source::{
    CaptureError, FileIrpSource, SourceFile, SourceFileIrp,
};
use super::hosted_file_forward_work::Forwards;
use super::hosted_forward_projection::{ForwardProjection, ForwardRequest, ForwardSource};
use super::*;
use nt_io_manager::{
    detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest},
    irp_request_flags::IrpRequestFlags,
    IoParameters, StackFlags,
};

pub(super) struct CapturedSourceFlush(SourceFileIrp);

static mut FORWARDS: Forwards<CapturedSourceFlush> = Forwards::new();

impl FileIrpSource for CapturedSourceFlush {
    fn forwards() -> *mut Forwards<Self> {
        core::ptr::addr_of_mut!(FORWARDS)
    }
    fn irp(&self) -> &SourceFileIrp {
        &self.0
    }
    fn irp_mut(&mut self) -> &mut SourceFileIrp {
        &mut self.0
    }
    fn output_length(&self) -> u32 {
        0
    }
}

impl ForwardProjection for CapturedSourceFlush {
    const MAJOR: u8 = major::IRP_MJ_FLUSH_BUFFERS;
    type Error = CaptureError;
    type TargetInput = ();

    unsafe fn capture(
        source: ForwardSource,
        source_irp: u64,
        target_device: u64,
    ) -> Result<Self, CaptureError> {
        SourceFileIrp::capture(
            source,
            source_irp,
            target_device,
            Self::MAJOR,
            SourceFile::Original,
            |_, _, _| Ok(()),
        )
        .map(|(irp, ())| Self(irp))
    }

    fn refusal_status(error: CaptureError) -> i32 {
        error.status()
    }

    fn target_request<'a>(&'a self, _: &'a (), requestor_tid: u64) -> ForwardRequest<'a> {
        ForwardRequest {
            request: ExternalFileIrpRequest {
                client: nt_types::ClientId(IO_MANAGER_COMPONENT_ID),
                device_id: self.0.device_id(),
                file_id: Some(self.0.file_id()),
                user_data: 0,
                requestor_tid,
                major: Self::MAJOR,
                parameters: IoParameters::FlushBuffers,
                stack_flags: StackFlags::from_bits_retain(self.0.stack().flags),
                request_flags: IrpRequestFlags::NONE,
                initial_information: 0,
            },
            input: &[],
            output_length: 0,
            policy: ExternalFileIrpDispatchPolicy::File,
        }
    }

    unsafe fn publish(&self, status: u32, _: u64, _: &[u8]) -> Result<(), CaptureError> {
        self.0.publish(status, 0, |_, _| true)
    }
}
