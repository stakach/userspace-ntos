//! A QUERY_INFORMATION request that one hosted driver passes to another's device. Its answer
//! goes into the source IRP's system buffer.

use super::hosted_file_forward_source::{
    CaptureError, FileIrpSource, SourceFile, SourceFileIrp,
};
use super::hosted_file_forward_work::Forwards;
use super::hosted_forward_projection::{ForwardProjection, ForwardRequest, ForwardSource};
use super::*;
use nt_io_manager::{
    detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest},
    irp_request_flags::IrpRequestFlags,
    InformationParameters, IoParameters, StackFlags,
};

pub(super) struct CapturedSourceQueryInformation {
    irp: SourceFileIrp,
    parameters: InformationParameters,
}

static mut FORWARDS: Forwards<CapturedSourceQueryInformation> = Forwards::new();

impl FileIrpSource for CapturedSourceQueryInformation {
    fn forwards() -> *mut Forwards<Self> {
        core::ptr::addr_of_mut!(FORWARDS)
    }
    fn irp(&self) -> &SourceFileIrp {
        &self.irp
    }
    fn irp_mut(&mut self) -> &mut SourceFileIrp {
        &mut self.irp
    }
    fn output_length(&self) -> u32 {
        self.parameters.length
    }
}

impl ForwardProjection for CapturedSourceQueryInformation {
    const MAJOR: u8 = major::IRP_MJ_QUERY_INFORMATION;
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
            |memory, irp, stack| {
                let parameters = InformationParameters {
                    length: stack.parameters[0] as u32,
                    info_class: stack.parameters[1] as u32,
                };
                let (buffer, length) =
                    (irp.associated_irp_system_buffer.0, parameters.length as usize);
                if length != 0 && (buffer == 0 || !memory.contains(buffer, length)) {
                    return Err(CaptureError::InvalidSourceBuffer);
                }
                Ok(parameters)
            },
        )
        .map(|(irp, parameters)| Self { irp, parameters })
    }

    fn refusal_status(error: CaptureError) -> i32 {
        error.status()
    }

    fn target_request<'a>(&'a self, _: &'a (), requestor_tid: u64) -> ForwardRequest<'a> {
        ForwardRequest {
            request: ExternalFileIrpRequest {
                client: nt_types::ClientId(IO_MANAGER_COMPONENT_ID),
                device_id: self.irp.device_id(),
                file_id: Some(self.irp.file_id()),
                user_data: 0,
                requestor_tid,
                major: Self::MAJOR,
                parameters: IoParameters::QueryInformation(self.parameters),
                stack_flags: StackFlags::from_bits_retain(self.irp.stack().flags),
                request_flags: IrpRequestFlags::NONE,
                initial_information: 0,
            },
            input: &[],
            output_length: self.parameters.length as usize,
            policy: ExternalFileIrpDispatchPolicy::File,
        }
    }

    unsafe fn publish(
        &self,
        status: u32,
        information: u64,
        output: &[u8],
    ) -> Result<(), CaptureError> {
        self.irp.publish(status, information, |memory, buffer| {
            output.is_empty() || memory.write(buffer, output)
        })
    }
}
