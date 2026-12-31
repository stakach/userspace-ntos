//! Request-wide `IRP.Flags` chosen by the request's originator.
//!
//! Values are the WDK definitions (`wdm.h`; ReactOS `sdk/include/xdk/iotypes.h`). Two bit pairs
//! alias each other: `IRP_PAGING_IO == IRP_MOUNT_COMPLETION` and
//! `IRP_SYNCHRONOUS_PAGING_IO == IRP_INPUT_OPERATION`, so a raw word is meaningful only together
//! with its major function. This type names the originator's intent instead of a raw word, which
//! keeps paging bits off non-transfer majors and mount completion off ordinary I/O.
//!
//! Buffer-method bits (`IRP_BUFFERED_IO`, `IRP_DEALLOCATE_BUFFER`, `IRP_INPUT_OPERATION`) are not
//! request-wide: the Driver Host derives them from the target device's transfer method.

pub const IRP_NOCACHE: u32 = 0x0000_0001;
pub const IRP_PAGING_IO: u32 = 0x0000_0002;
pub const IRP_MOUNT_COMPLETION: u32 = 0x0000_0002;
pub const IRP_SYNCHRONOUS_API: u32 = 0x0000_0004;
pub const IRP_ASSOCIATED_IRP: u32 = 0x0000_0008;
pub const IRP_SYNCHRONOUS_PAGING_IO: u32 = 0x0000_0040;
pub const IRP_CREATE_OPERATION: u32 = 0x0000_0080;
pub const IRP_READ_OPERATION: u32 = 0x0000_0100;
pub const IRP_WRITE_OPERATION: u32 = 0x0000_0200;
pub const IRP_CLOSE_OPERATION: u32 = 0x0000_0400;

use crate::kernel_irp_builder::{IRP_BUFFERED_IO, IRP_DEALLOCATE_BUFFER, IRP_INPUT_OPERATION};
use nt_io_abi::file_system_minor::{IRP_MN_MOUNT_VOLUME, IRP_MN_VERIFY_VOLUME};

/// `IoIsOperationSynchronous`, from the request's flags and its file object's. Paging I/O is only
/// what its own flag says; the flag's bit means something else on any other request.
pub const fn is_operation_synchronous(irp_flags: u32, file_flags: u32) -> bool {
    if irp_flags & IRP_PAGING_IO != 0 {
        irp_flags & IRP_SYNCHRONOUS_PAGING_IO != 0
    } else {
        irp_flags & IRP_SYNCHRONOUS_API != 0 || file_flags & crate::wdm_x64::FO_SYNCHRONOUS_IO != 0
    }
}

/// The system buffer that `Irp->AssociatedIrp` names, 0 for none. The union is that only in
/// buffered I/O. When a driver splits a request, it holds the number of parts in the whole
/// request, and the whole request in a part (`IoMakeAssociatedIrp`).
pub const fn system_buffer_of(irp_flags: u32, associated: u64) -> u64 {
    if irp_flags & (IRP_BUFFERED_IO | IRP_ASSOCIATED_IRP) == IRP_BUFFERED_IO { associated } else { 0 }
}

/// The Memory Manager transfer that issued a paging IRP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagingTransfer {
    /// `IoPageRead`: a page-in for a Section or image fault.
    Read,
    /// `IoSynchronousPageWrite`: `MmFlushSection` for NtFlushVirtualMemory, segment deletion and
    /// cache flush.
    SynchronousWrite,
    /// `IoAsynchronousPageWrite`: the mapped page writer's deferred writeback.
    AsynchronousWrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Ordinary { synchronous_api: bool, no_intermediate_buffering: bool },
    Paging(PagingTransfer),
    /// `FsRtlSetFileSize`, which the Memory Manager uses to grow a mapped file.
    FileSizeUpdate,
    MountCompletion,
}

/// The request-wide part of `IRP.Flags`. Every value names a combination NT issues for some
/// major; [`admits`](Self::admits) rejects it for any other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrpRequestFlags(Origin);

impl Default for IrpRequestFlags {
    fn default() -> Self {
        Self::NONE
    }
}

impl IrpRequestFlags {
    pub const NONE: Self = Self(Origin::Ordinary {
        synchronous_api: false,
        no_intermediate_buffering: false,
    });

    /// An API request. `IRP_SYNCHRONOUS_API` marks an IRP the caller waits for on a local event;
    /// `IRP_NOCACHE` follows the File's `FO_NO_INTERMEDIATE_BUFFERING` on READ and WRITE
    /// (ReactOS iofunc.c NtReadFile/NtWriteFile).
    pub const fn api(synchronous_api: bool, no_intermediate_buffering: bool) -> Self {
        Self(Origin::Ordinary { synchronous_api, no_intermediate_buffering })
    }

    /// `IoPageRead`/`IoSynchronousPageWrite`/`IoAsynchronousPageWrite` (ReactOS iofunc.c,
    /// NT5 iosubs.c): paging I/O is never cached.
    pub const fn paging(transfer: PagingTransfer) -> Self {
        Self(Origin::Paging(transfer))
    }

    /// `FsRtlSetFileSize` (NT5 fsrtl/fastio.c): MmCreateSection and MmExtendSection set a mapped
    /// file's new end of file with IRP_MJ_SET_INFORMATION FileEndOfFileInformation and
    /// `IRP_PAGING_IO|IRP_SYNCHRONOUS_PAGING_IO`, so the filesystem can tell the Memory Manager's
    /// size update from a caller's.
    pub const fn file_size_update() -> Self {
        Self(Origin::FileSizeUpdate)
    }

    /// `IopMountVolume`/`IoVerifyVolume` (NT5 internal.c, iosubs.c).
    pub const fn mount_completion() -> Self {
        Self(Origin::MountCompletion)
    }

    pub const fn paging_transfer(self) -> Option<PagingTransfer> {
        match self.0 {
            Origin::Paging(transfer) => Some(transfer),
            _ => None,
        }
    }

    /// Paging I/O never moves `FILE_OBJECT.CurrentByteOffset` (ReactOS vfatfs rw.c,
    /// NT5 fastfat read.c/write.c).
    pub const fn is_paging_io(self) -> bool {
        matches!(self.0, Origin::Paging(_) | Origin::FileSizeUpdate)
    }

    pub const fn bits(self) -> u32 {
        match self.0 {
            Origin::Ordinary { synchronous_api, no_intermediate_buffering } => {
                (if synchronous_api { IRP_SYNCHRONOUS_API } else { 0 })
                    | if no_intermediate_buffering { IRP_NOCACHE } else { 0 }
            }
            Origin::Paging(PagingTransfer::Read | PagingTransfer::SynchronousWrite) => {
                IRP_PAGING_IO | IRP_NOCACHE | IRP_SYNCHRONOUS_PAGING_IO
            }
            Origin::Paging(PagingTransfer::AsynchronousWrite) => IRP_PAGING_IO | IRP_NOCACHE,
            Origin::FileSizeUpdate => IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO,
            Origin::MountCompletion => IRP_MOUNT_COMPLETION | IRP_SYNCHRONOUS_PAGING_IO,
        }
    }

    /// Whether NT issues this combination for `major`/`minor`.
    pub const fn admits(self, major: u8, minor: u8) -> bool {
        use nt_io_abi::major::{IRP_MJ_FILE_SYSTEM_CONTROL, IRP_MJ_READ, IRP_MJ_WRITE};
        match self.0 {
            Origin::Ordinary { no_intermediate_buffering, .. } => {
                !no_intermediate_buffering || major == IRP_MJ_READ || major == IRP_MJ_WRITE
            }
            Origin::Paging(PagingTransfer::Read) => major == IRP_MJ_READ,
            Origin::Paging(_) => major == IRP_MJ_WRITE,
            Origin::FileSizeUpdate => major == nt_io_abi::major::IRP_MJ_SET_INFORMATION,
            Origin::MountCompletion => {
                major == IRP_MJ_FILE_SYSTEM_CONTROL
                    && (minor == IRP_MN_MOUNT_VOLUME || minor == IRP_MN_VERIFY_VOLUME)
            }
        }
    }

    /// Decode a transported word. Exactly the words [`bits`](Self::bits) produces for an
    /// admitted origin are accepted; the major function disambiguates the aliased bits.
    pub fn from_wire(major: u8, minor: u8, bits: u32) -> Option<Self> {
        ORIGINS
            .into_iter()
            .find(|candidate| candidate.admits(major, minor) && candidate.bits() == bits)
    }

    /// Split the `Irp->Flags` of an IRP a driver built itself (`IoAllocateIrp`,
    /// `IoBuildSynchronousFsdRequest`, `IoBuildAsynchronousFsdRequest`,
    /// `IoBuildDeviceIoControlRequest`) or received and passes down, before the I/O Manager
    /// forwards it to another driver. The `IoBuild*` routines set only transfer-method bits
    /// (ReactOS iomgr/irp.c); a driver may add request-wide bits, as `FsRtlSetFileSize` sets
    /// `IRP_PAGING_IO|IRP_SYNCHRONOUS_PAGING_IO` (NT5 fsrtl/fastio.c) and a filesystem passes
    /// its paging I/O down unchanged. The request-wide part must be a word NT issues for the
    /// major ([`from_wire`](Self::from_wire)); any other bit is the I/O Manager's own
    /// completion state and is refused.
    ///
    /// `IRP_INPUT_OPERATION` aliases `IRP_SYNCHRONOUS_PAGING_IO`. Under `IRP_BUFFERED_IO` it
    /// is the buffer-method bit of a request that returns data (`IoBuildAsynchronousFsdRequest`
    /// sets it for a buffered READ), so a buffered paging READ's synchronous bit is implied by
    /// its origin; a buffered WRITE or SET never returns data, so the bit stays request-wide.
    ///
    /// A driver may also name the operation (`IRP_READ_OPERATION` on a READ), as the I/O Manager
    /// does on its own requests. That repeats the major function, so it is checked and dropped.
    /// `IRP_ASSOCIATED_IRP` concerns only the driver that made the IRP, which completes it.
    pub fn from_driver_irp(major: u8, minor: u8, raw: u32) -> Option<DriverIrpFlags> {
        let raw = raw & !(operation_bit(major) | IRP_ASSOCIATED_IRP);
        let buffered = raw & IRP_BUFFERED_IO != 0;
        if raw & IRP_DEALLOCATE_BUFFER != 0 && !buffered {
            return None;
        }
        let input_is_method = buffered && returns_buffered_data(major);
        let method_mask = if buffered { IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER } else { 0 }
            | if input_is_method { IRP_INPUT_OPERATION } else { 0 };
        let request_bits = raw & !method_mask;
        let shared = if input_is_method { IRP_INPUT_OPERATION } else { 0 };
        let request = ORIGINS.into_iter().find(|candidate| {
            candidate.admits(major, minor)
                && candidate.bits() & !shared == request_bits
                // The implied synchronous bit must be present.
                && candidate.bits() & shared & !raw == 0
        })?;
        Some(DriverIrpFlags { request, buffer_method: raw & method_mask })
    }
}

/// Every request-wide origin, in decode order.
const ORIGINS: [IrpRequestFlags; 9] = [
    IrpRequestFlags::api(false, false),
    IrpRequestFlags::api(true, false),
    IrpRequestFlags::api(false, true),
    IrpRequestFlags::api(true, true),
    IrpRequestFlags::paging(PagingTransfer::Read),
    IrpRequestFlags::paging(PagingTransfer::SynchronousWrite),
    IrpRequestFlags::paging(PagingTransfer::AsynchronousWrite),
    IrpRequestFlags::file_size_update(),
    IrpRequestFlags::mount_completion(),
];

/// The bit that names a major function in `Irp->Flags`.
const fn operation_bit(major: u8) -> u32 {
    use nt_io_abi::major::*;
    match major {
        IRP_MJ_CREATE => IRP_CREATE_OPERATION,
        IRP_MJ_READ => IRP_READ_OPERATION,
        IRP_MJ_WRITE => IRP_WRITE_OPERATION,
        IRP_MJ_CLOSE => IRP_CLOSE_OPERATION,
        _ => 0,
    }
}

/// Majors whose buffered system buffer carries output back to the caller.
const fn returns_buffered_data(major: u8) -> bool {
    use nt_io_abi::major::*;
    !matches!(
        major,
        IRP_MJ_WRITE
            | IRP_MJ_SET_INFORMATION
            | IRP_MJ_SET_EA
            | IRP_MJ_SET_VOLUME_INFORMATION
            | IRP_MJ_SET_SECURITY
            | IRP_MJ_SET_QUOTA
    )
}

/// A driver-built IRP's flags: the request-wide origin, and the transfer-method bits the
/// forwarding host re-derives from the target device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverIrpFlags {
    pub request: IrpRequestFlags,
    pub buffer_method: u32,
}

#[cfg(test)]
#[path = "irp_request_flags_tests.rs"]
mod tests;
