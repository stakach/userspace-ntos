//! Memory Manager paging transfers on a file's own driver (IoPageRead, IoSynchronousPageWrite and
//! IoAsynchronousPageWrite), owned through the exact terminal and its strict acknowledgement.

use super::*;
use nt_hosted_runtime::paging_transfer::{
    PagingDispatch, PagingObservation, PagingTerminal, PagingTransferIo,
};
use nt_hosted_runtime::CompletionStep;
use nt_io_manager::irp_request_flags::PagingTransfer;
use nt_io_manager::{DeviceId, ExternalDispatchResult, FileId, IrpId};

/// Where one transfer goes.
#[derive(Clone, Copy)]
pub(crate) struct Request {
    pub device_id: u64,
    pub file_id: u64,
    pub transfer: PagingTransfer,
    pub offset: u64,
}

impl PagingTransferIo for Request {
    fn dispatch(&mut self, bytes: &mut [u8]) -> PagingDispatch {
        let result = driver_launch::io_manager_mut().build_and_dispatch_paging_to_device(
            nt_types::ClientId(driver_launch::IO_MANAGER_COMPONENT_ID),
            DeviceId(self.device_id),
            FileId(self.file_id),
            0,
            self.transfer,
            self.offset,
            bytes,
        );
        match result {
            Ok(ExternalDispatchResult::Completed { status, information, .. }) => {
                PagingDispatch::Completed(PagingTerminal {
                    status: status.raw() as u32,
                    information,
                })
            }
            Ok(ExternalDispatchResult::Pending { irp_id }) => PagingDispatch::Pending(irp_id.raw()),
            Err(status) => PagingDispatch::Refused(status.raw() as u32),
        }
    }

    fn observe(&mut self, irp: u64) -> PagingObservation {
        let major = match self.transfer {
            PagingTransfer::Read => nt_io_abi::major::IRP_MJ_READ,
            PagingTransfer::SynchronousWrite | PagingTransfer::AsynchronousWrite => {
                nt_io_abi::major::IRP_MJ_WRITE
            }
        };
        // SAFETY: only the root's service thread drives paging transfers.
        match unsafe { driver_launch::completed_irp_exact(irp) } {
            None => PagingObservation::Waiting,
            Some(completion)
                if completion.client_id == driver_launch::IO_MANAGER_COMPONENT_ID
                    && completion.file_id == self.file_id
                    && completion.device_id == self.device_id
                    && completion.major == major =>
            {
                PagingObservation::Terminal(PagingTerminal {
                    status: completion.status,
                    information: completion.information,
                })
            }
            Some(_) => PagingObservation::Foreign,
        }
    }

    fn copy(&mut self, irp: u64, offset: usize, bytes: &mut [u8]) -> CompletionStep<usize> {
        // SAFETY: as for `observe`.
        completion_retry::step(unsafe {
            driver_launch::copy_completed_irp_output_exact(irp, offset as u64, bytes)
        })
    }

    fn acknowledge(&mut self, irp: u64) -> CompletionStep<()> {
        completion_retry::step_status(
            driver_launch::io_manager_mut()
                .acknowledge_completed_irp_strict(IrpId(irp))
                .map(|_| ()),
        )
    }
}
