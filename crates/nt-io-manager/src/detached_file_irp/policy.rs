//! Paired native preparation and retained-output contracts.

use super::{
    ExternalFileIrpBuffers, ExternalFileIrpOutputCapture, ExternalFileIrpRequest, IoManager,
    IoParameters, NtStatus, ObjectManagerPort, PreparedExternalFileIrp,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalFileIrpDispatchPolicy {
    /// Existing File operations enter the current top of stack and capture Information bytes.
    File,
    /// File-backed direct/neither controls enter the File's stack but retain caller-buffer writes
    /// independently of IoStatus.Information.
    FileDeviceControl,
    /// A kernel READ, WRITE or FLUSH without a File enters the exact authenticated Device object.
    TransferAtDevice,
    /// Kernel controls enter the exact Device and retain method-aware output capture.
    DeviceControlAtDevice,
    /// Kernel buffered controls whose source caller copies the declared output capacity,
    /// even when the driver's `IoStatus.Information` is zero.
    BufferedDeviceControlAtDevice,
    /// File-less METHOD_NEITHER control whose input bytes are modified by the driver.
    MutableMethodNeitherInputAtDevice,
    /// File-less `IRP_MJ_SCSI` at one authenticated PDO, with a pointer-free SRB packet.
    ScsiAtDevice,
    /// A TDI request for a transport address or connection, at the device of the call.
    TdiAtDevice,
}

pub const MAX_MUTABLE_METHOD_NEITHER_INPUT: usize =
    nt_io_abi::MAX_MUTABLE_METHOD_NEITHER_INPUT as usize;

impl ExternalFileIrpDispatchPolicy {
    /// The policy of a request that a caller makes on an open File.
    pub const fn for_file_request(major: u8) -> Self {
        match major {
            nt_io_abi::major::IRP_MJ_DEVICE_CONTROL
            | nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL => Self::FileDeviceControl,
            _ => Self::File,
        }
    }

    /// Whether the request is a caller's own on an open File. Only such a request may wait for
    /// a lane: its caller waits for the terminal, and no refusal of the lane is its status.
    pub const fn targets_open_file(self) -> bool {
        matches!(self, Self::File | Self::FileDeviceControl)
    }

    pub const fn output_capture(self) -> ExternalFileIrpOutputCapture {
        match self {
            Self::File | Self::TransferAtDevice => ExternalFileIrpOutputCapture::Information,
            Self::FileDeviceControl => ExternalFileIrpOutputCapture::DeviceControl,
            Self::DeviceControlAtDevice => ExternalFileIrpOutputCapture::DeviceControl,
            Self::BufferedDeviceControlAtDevice => {
                ExternalFileIrpOutputCapture::BufferedDeviceControlCapacity
            }
            Self::MutableMethodNeitherInputAtDevice => {
                ExternalFileIrpOutputCapture::MethodNeitherInput
            }
            Self::ScsiAtDevice => ExternalFileIrpOutputCapture::Scsi,
            Self::TdiAtDevice => ExternalFileIrpOutputCapture::Tdi,
        }
    }

    pub fn prepare<P: ObjectManagerPort>(
        self,
        manager: &mut IoManager<P>,
        request: ExternalFileIrpRequest,
        buffers: ExternalFileIrpBuffers,
    ) -> Result<PreparedExternalFileIrp, NtStatus> {
        if self == Self::MutableMethodNeitherInputAtDevice {
            let eligible = match &request.parameters {
                IoParameters::DeviceControl(p) | IoParameters::InternalDeviceControl(p) => {
                    nt_io_abi::ioctl::method(p.ioctl_code) == nt_io_abi::ioctl::METHOD_NEITHER
                        && p.output_len == 0
                        && p.input_len as usize == buffers.input().len()
                        && buffers.input().len() <= MAX_MUTABLE_METHOD_NEITHER_INPUT
                        && buffers.output().is_empty()
                }
                _ => false,
            };
            if !eligible {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        if self == Self::BufferedDeviceControlAtDevice {
            let eligible = matches!(&request.parameters,
                IoParameters::DeviceControl(p) | IoParameters::InternalDeviceControl(p)
                    if nt_io_abi::ioctl::method(p.ioctl_code)
                        == nt_io_abi::ioctl::METHOD_BUFFERED
                        && p.input_len as usize == buffers.input().len()
                        && p.output_len as usize == buffers.output().len());
            if !eligible {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        if (self == Self::TdiAtDevice) != matches!(request.parameters, IoParameters::Tdi(_)) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        match self {
            Self::File | Self::FileDeviceControl => {
                manager.prepare_external_file_irp_owned(request, buffers)
            }
            Self::TransferAtDevice => {
                manager.prepare_external_transfer_irp_owned_at_device(request, buffers)
            }
            Self::DeviceControlAtDevice
            | Self::BufferedDeviceControlAtDevice
            | Self::MutableMethodNeitherInputAtDevice
            | Self::TdiAtDevice => {
                manager.prepare_external_device_control_irp_owned_at_device(request, buffers)
            }
            Self::ScsiAtDevice => {
                manager.prepare_external_scsi_irp_owned_at_device(request, buffers)
            }
        }
    }
}
