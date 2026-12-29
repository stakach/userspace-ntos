//! IOCTL `CTL_CODE` helpers (spec §14.3).
//!
//! `CTL_CODE(DeviceType, Function, Method, Access)` packs a 32-bit control code:
//! `DeviceType` in bits 16..32, `Access` in bits 14..16, `Function` in bits
//! 2..14, `Method` in bits 0..2.

/// Transfer method — low 2 bits of a control code.
pub const METHOD_BUFFERED: u32 = 0;
pub const METHOD_IN_DIRECT: u32 = 1;
pub const METHOD_OUT_DIRECT: u32 = 2;
pub const METHOD_NEITHER: u32 = 3;

/// Access check — bits 14..16 of a control code.
pub const FILE_ANY_ACCESS: u32 = 0;
pub const FILE_READ_ACCESS: u32 = 1;
pub const FILE_WRITE_ACCESS: u32 = 2;

/// Build a control code from its four fields (the WDK `CTL_CODE` macro).
#[inline]
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

/// The device type (bits 16..32).
#[inline]
pub const fn device_type(code: u32) -> u32 {
    code >> 16
}

/// The function number (bits 2..14).
#[inline]
pub const fn function(code: u32) -> u32 {
    (code >> 2) & 0x0fff
}

/// The transfer method (bits 0..2).
#[inline]
pub const fn method(code: u32) -> u32 {
    code & 0x3
}

/// The required access (bits 14..16).
#[inline]
pub const fn access(code: u32) -> u32 {
    (code >> 14) & 0x3
}

/// Stack-location flags that record what the caller's handle allows on an
/// `IRP_MJ_DEVICE_CONTROL` or `IRP_MJ_FILE_SYSTEM_CONTROL` (`SL_*_ACCESS_GRANTED`).
pub const SL_READ_ACCESS_GRANTED: u8 = 0x01;
pub const SL_WRITE_ACCESS_GRANTED: u8 = 0x04;

const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;

/// The stack-location flags for a control request sent on a handle with `granted` access.
pub const fn granted_access_flags(granted: u32) -> u8 {
    const FILE_READ_DATA: u32 = 0x0000_0001;
    const FILE_WRITE_DATA: u32 = 0x0000_0002;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    let mut flags = 0;
    if granted & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) != 0 {
        flags |= SL_READ_ACCESS_GRANTED;
    }
    if granted & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL) != 0 {
        flags |= SL_WRITE_ACCESS_GRANTED;
    }
    flags
}

/// Whether the stack-location `flags` cover `required` (`FILE_READ_ACCESS | FILE_WRITE_ACCESS`).
const fn flags_cover(flags: u8, required: u32) -> bool {
    (required & FILE_READ_ACCESS == 0 || flags & SL_READ_ACCESS_GRANTED != 0)
        && (required & FILE_WRITE_ACCESS == 0 || flags & SL_WRITE_ACCESS_GRANTED != 0)
}

/// Whether a handle with `granted` access may send `code`, by the access the code names.
pub const fn handle_may_send(granted: u32, code: u32) -> bool {
    flags_cover(granted_access_flags(granted), access(code))
}

/// `IoValidateDeviceIoControlAccess`: whether the sender of a control request holds `required`,
/// for a driver whose control code itself asks for less. Kernel-mode senders always do.
pub const fn validate_access(
    major: u8,
    kernel_requestor: bool,
    stack_flags: u8,
    required: u32,
) -> Result<(), u32> {
    use crate::major::{IRP_MJ_DEVICE_CONTROL, IRP_MJ_FILE_SYSTEM_CONTROL};
    if !matches!(major, IRP_MJ_DEVICE_CONTROL | IRP_MJ_FILE_SYSTEM_CONTROL)
        || required & !(FILE_READ_ACCESS | FILE_WRITE_ACCESS) != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if kernel_requestor || flags_cover(stack_flags, required) {
        Ok(())
    } else {
        Err(STATUS_ACCESS_DENIED)
    }
}

/// The lengths a control request has once its missing buffers are left out: a buffered request
/// without an output buffer returns nothing, and only METHOD_NEITHER hands a missing input
/// buffer's length to the driver.
#[inline]
pub const fn lengths_without_missing_buffers(
    code: u32,
    (input, input_length): (u64, u32),
    (output, output_length): (u64, u32),
) -> (u32, u32) {
    let method = method(code);
    (
        if input == 0 && method != METHOD_NEITHER {
            0
        } else {
            input_length
        },
        if output == 0 && method == METHOD_BUFFERED {
            0
        } else {
            output_length
        },
    )
}

#[cfg(test)]
mod access_tests {
    use super::*;
    use crate::major::{IRP_MJ_DEVICE_CONTROL, IRP_MJ_FILE_SYSTEM_CONTROL, IRP_MJ_READ};

    #[test]
    fn a_handle_sends_only_codes_its_access_covers() {
        let write_code = ctl_code(0x12, 3, METHOD_BUFFERED, FILE_WRITE_ACCESS);
        assert!(handle_may_send(
            0,
            ctl_code(0x12, 3, METHOD_BUFFERED, FILE_ANY_ACCESS)
        ));
        assert!(!handle_may_send(0x1, write_code));
        assert!(handle_may_send(0x2, write_code));
        assert!(handle_may_send(0x4, write_code));
        assert!(handle_may_send(0x1000_0000, write_code));
        assert!(!handle_may_send(0x2, write_code | FILE_READ_ACCESS << 14));
    }

    #[test]
    fn a_driver_can_ask_for_more_than_the_code_names() {
        let read_only = granted_access_flags(0x1);
        for major in [IRP_MJ_DEVICE_CONTROL, IRP_MJ_FILE_SYSTEM_CONTROL] {
            assert_eq!(
                validate_access(major, false, read_only, FILE_READ_ACCESS),
                Ok(())
            );
            assert_eq!(
                validate_access(
                    major,
                    false,
                    read_only,
                    FILE_READ_ACCESS | FILE_WRITE_ACCESS
                ),
                Err(STATUS_ACCESS_DENIED)
            );
            assert_eq!(validate_access(major, true, 0, FILE_WRITE_ACCESS), Ok(()));
            assert_eq!(validate_access(major, false, 0, FILE_ANY_ACCESS), Ok(()));
        }
    }

    #[test]
    fn other_requests_and_unknown_access_are_invalid() {
        for (major, required) in [(IRP_MJ_READ, FILE_READ_ACCESS), (IRP_MJ_DEVICE_CONTROL, 4)] {
            assert_eq!(
                validate_access(major, true, 0xff, required),
                Err(STATUS_INVALID_PARAMETER)
            );
        }
    }

    #[test]
    fn a_missing_buffer_has_no_length() {
        let lengths = |method, input, output| {
            lengths_without_missing_buffers(ctl_code(9, 1, method, 0), (input, 4), (output, 8))
        };
        assert_eq!(lengths(METHOD_BUFFERED, 0, 0), (0, 0));
        assert_eq!(lengths(METHOD_BUFFERED, 0x1000, 0x2000), (4, 8));
        assert_eq!(lengths(METHOD_IN_DIRECT, 0, 0), (0, 8));
        assert_eq!(lengths(METHOD_OUT_DIRECT, 0, 0x2000), (0, 8));
        assert_eq!(lengths(METHOD_NEITHER, 0, 0), (4, 8));
    }
}
