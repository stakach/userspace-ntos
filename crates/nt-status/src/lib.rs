//! # `nt-status` — NTSTATUS-style status codes
//!
//! A thin, `no_std` wrapper over the Windows NT `NTSTATUS` code space, used at
//! every public NT boundary in the userspace-ntos personality. Values are the
//! real Windows codes (behavioural compatibility is the goal), so a status that
//! escapes to a native client matches what NT would return.
//!
//! An `NTSTATUS` is an `i32`; its top two bits are the *severity* (0 success,
//! 1 informational, 2 warning, 3 error). "Success" — the `NT_SUCCESS` macro —
//! is simply `status >= 0` (top bit clear), which is what [`NtStatus::is_success`]
//! reports.

#![no_std]

/// An NT status code. See the module docs. `Default` is `STATUS_SUCCESS` (0).
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NtStatus(pub i32);

impl NtStatus {
    /// The raw `i32` value.
    #[inline]
    pub const fn raw(self) -> i32 {
        self.0
    }

    /// `NT_SUCCESS`: severity success or informational (top bit clear).
    #[inline]
    pub const fn is_success(self) -> bool {
        self.0 >= 0
    }

    /// `FsRtlIsTotalDeviceFailure`: an error that is about more than one block of the device.
    #[inline]
    pub const fn is_total_device_failure(self) -> bool {
        self.0 < 0 && self.0 != Self::CRC_ERROR.0 && self.0 != Self::DEVICE_DATA_ERROR.0
    }

    /// Severity error or warning (top bit set / negative).
    #[inline]
    pub const fn is_error(self) -> bool {
        self.0 < 0
    }

    /// `Ok(())` on success, `Err(self)` on error — for `?` at NT boundaries.
    #[inline]
    pub const fn to_result(self) -> Result<(), NtStatus> {
        if self.is_success() {
            Ok(())
        } else {
            Err(self)
        }
    }
}

impl core::fmt::Debug for NtStatus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Show the canonical name when known, else the hex code.
        match KNOWN.iter().find(|(v, _)| *v == self.0) {
            Some((_, name)) => write!(f, "NtStatus({name})"),
            None => write!(f, "NtStatus(0x{:08X})", self.0 as u32),
        }
    }
}

/// Declare the status constants once, and build the name table for `Debug` from
/// the same list so they can never drift.
macro_rules! statuses {
    ($( $(#[$m:meta])* $name:ident = $val:expr; )+) => {
        impl NtStatus {
            $( $(#[$m])* pub const $name: NtStatus = NtStatus($val as u32 as i32); )+
        }
        const KNOWN: &[(i32, &str)] = &[
            $( ($val as u32 as i32, stringify!($name)), )+
        ];
    };
}

statuses! {
    /// The operation completed successfully.
    SUCCESS = 0x0000_0000u32;
    /// An existing named object was opened because OBJ_OPENIF was specified.
    OBJECT_NAME_EXISTS = 0x4000_0000u32;
    /// The wait's timeout expired before it was satisfied.
    TIMEOUT = 0x0000_0102u32;
    /// The operation is pending / asynchronous.
    PENDING = 0x0000_0103u32;
    /// The watched directory was closed.
    NOTIFY_CLEANUP = 0x0000_010Bu32;
    /// Another byte-range lock is in the way.
    LOCK_NOT_GRANTED = 0xC000_0055u32;
    /// No such byte range is locked.
    RANGE_NOT_LOCKED = 0xC000_007Eu32;
    DATATYPE_MISALIGNMENT = 0x8000_0002u32;
    ILLEGAL_INSTRUCTION = 0xC000_001Du32;
    INSTRUCTION_MISALIGNMENT = 0xC000_00AAu32;
    CRC_ERROR = 0xC000_003Fu32;
    DEVICE_DATA_ERROR = 0xC000_009Cu32;
    NO_SUCH_DEVICE = 0xC000_000Eu32;
    UNRECOGNIZED_VOLUME = 0xC000_014Fu32;
    FS_DRIVER_REQUIRED = 0xC000_019Cu32;
    /// The I/O manager must restart name resolution using the driver's reparse target.
    REPARSE = 0x0000_0104u32;
    /// A completion routine retained ownership of the IRP and stopped unwinding.
    MORE_PROCESSING_REQUIRED = 0xC000_0016u32;
    /// The object name was not found.
    OBJECT_NAME_NOT_FOUND = 0xC000_0034u32;
    /// An object with that name already exists.
    OBJECT_NAME_COLLISION = 0xC000_0035u32;
    /// The supplied object name is malformed.
    OBJECT_NAME_INVALID = 0xC000_0033u32;
    /// A component of the object path was not found.
    OBJECT_PATH_NOT_FOUND = 0xC000_003Au32;
    /// The handle is invalid (unknown or stale).
    INVALID_HANDLE = 0xC000_0008u32;
    /// A parameter was invalid.
    INVALID_PARAMETER = 0xC000_000Du32;
    /// The image is not a valid executable image for this loader.
    INVALID_IMAGE_FORMAT = 0xC000_007Bu32;
    /// A captured SID is structurally invalid.
    INVALID_SID = 0xC000_0078u32;
    /// A variable-length quota entry chain is malformed.
    QUOTA_LIST_INCONSISTENT = 0xC000_0266u32;
    /// A variable-length EA name or value chain is malformed.
    EA_LIST_INCONSISTENT = 0x8000_0014u32;
    /// The requested address range conflicts with an existing resource assignment.
    CONFLICTING_ADDRESSES = 0xC000_0018u32;
    /// Access was denied.
    ACCESS_DENIED = 0xC000_0022u32;
    /// The caller's memory could not be read or written.
    ACCESS_VIOLATION = 0xC000_0005u32;
    /// Insufficient resources (out of slots/memory).
    INSUFFICIENT_RESOURCES = 0xC000_009Au32;
    /// The object is not of the expected type.
    OBJECT_TYPE_MISMATCH = 0xC000_0024u32;
    /// The object is being deleted.
    DELETE_PENDING = 0xC000_0056u32;
    /// The directory still contains named objects.
    DIRECTORY_NOT_EMPTY = 0xC000_0101u32;
    /// The device or hosted domain still owns live state and cannot be retired.
    DEVICE_BUSY = 0x8000_0011u32;
    /// The requested operation is not implemented.
    NOT_IMPLEMENTED = 0xC000_0002u32;
    /// The request is not supported.
    NOT_SUPPORTED = 0xC000_00BBu32;
    /// Source and target resolve to different device stacks.
    NOT_SAME_DEVICE = 0xC000_00D4u32;
    /// A general failure (catch-all, e.g. a faulted transport).
    UNSUCCESSFUL = 0xC000_0001u32;
    /// The I/O request is invalid for this device (bad major function).
    INVALID_DEVICE_REQUEST = 0xC000_0010u32;
    /// The request was cancelled.
    CANCELLED = 0xC000_0120u32;
    /// The target device/service exists but is not ready to accept requests.
    DEVICE_NOT_READY = 0xC000_00A3u32;
    /// The device is not connected (e.g. the owning driver peer faulted).
    DEVICE_NOT_CONNECTED = 0xC000_009Du32;
    /// The file has been closed.
    FILE_CLOSED = 0xC000_0128u32;
    /// The output buffer is too small for the result.
    BUFFER_TOO_SMALL = 0xC000_0023u32;
    /// A native port message exceeds the maximum length configured on its connection port.
    PORT_MESSAGE_TOO_LONG = 0xC000_002Fu32;
    /// A communication port has lost its connected peer.
    PORT_DISCONNECTED = 0xC000_0037u32;
    /// `STATUS_DEVICE_ALREADY_ATTACHED` — the driver asked for this once already.
    DEVICE_ALREADY_ATTACHED = 0xC000_0038u32;
    /// A listening LPC server explicitly refused the connection request.
    PORT_CONNECTION_REFUSED = 0xC000_0041u32;
    /// A handle does not name a valid LPC communication/connection port for the requested operation.
    INVALID_PORT_HANDLE = 0xC000_0042u32;
    /// A reply or impersonation request does not match a live delivered LPC request.
    REPLY_MESSAGE_MISMATCH = 0xC000_021Fu32;
    /// A synchronous request's connection was severed before its reply arrived.
    LPC_REPLY_LOST = 0xC000_0253u32;
    /// The end of the file / device stream was reached.
    END_OF_FILE = 0xC000_0011u32;
    /// Another volume is in the device than the one that was mounted.
    WRONG_VOLUME = 0xC000_0012u32;
    /// A view size (e.g. an ALPC section view) exceeds the underlying section.
    INVALID_VIEW_SIZE = 0xC000_0027u32;
    NOT_FOUND = 0xC000_0225u32;
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn success_vs_error() {
        assert!(NtStatus::SUCCESS.is_success());
        assert!(NtStatus::PENDING.is_success()); // informational, top bit clear
        assert!(!NtStatus::SUCCESS.is_error());
        assert!(NtStatus::OBJECT_NAME_NOT_FOUND.is_error());
        assert!(NtStatus::INVALID_HANDLE.is_error());
        assert!(!NtStatus::INVALID_HANDLE.is_success());
    }

    #[test]
    fn to_result_maps() {
        assert_eq!(NtStatus::SUCCESS.to_result(), Ok(()));
        assert_eq!(
            NtStatus::ACCESS_DENIED.to_result(),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    #[test]
    fn real_ntstatus_values() {
        // Guard against typos — these are the real Windows codes.
        assert_eq!(NtStatus::SUCCESS.raw(), 0);
        assert_eq!(NtStatus::OBJECT_NAME_INVALID.0 as u32, 0xC000_0033);
        assert_eq!(NtStatus::OBJECT_NAME_NOT_FOUND.0 as u32, 0xC000_0034);
        assert_eq!(NtStatus::INVALID_HANDLE.0 as u32, 0xC000_0008);
        assert_eq!(NtStatus::ACCESS_VIOLATION.raw() as u32, 0xC000_0005);
        assert_eq!(NtStatus::OBJECT_TYPE_MISMATCH.0 as u32, 0xC000_0024);
        assert_eq!(NtStatus::NOT_SAME_DEVICE.0 as u32, 0xC000_00D4);
    }

    #[test]
    fn debug_names_known_codes() {
        use std::format;
        assert_eq!(
            format!("{:?}", NtStatus::ACCESS_DENIED),
            "NtStatus(ACCESS_DENIED)"
        );
        assert_eq!(
            format!("{:?}", NtStatus::ACCESS_VIOLATION),
            "NtStatus(ACCESS_VIOLATION)"
        );
        assert_eq!(format!("{:?}", NtStatus(0x1234)), "NtStatus(0x00001234)");
    }
}
