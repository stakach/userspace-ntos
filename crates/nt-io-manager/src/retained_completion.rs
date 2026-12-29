//! State carried by a driver-owned IRP while completion crosses a hosted-driver boundary.
//!
//! The request graph remains the authoritative owner until the executive consumes this record.
//! Completing in place avoids transferring the only completion edge into a second bounded table.

/// Bytes that may be transferred from a completed IRP's retained output buffer.
///
/// `IoStatus.Information` is result metadata, not universally a byte count. In particular, buffer
/// sizing responses preserve the required length even when it exceeds the supplied output buffer.
/// The metadata must remain unchanged while the actual transfer stays bounded by the request.
pub const fn completion_output_transfer_len(information: u64, output_capacity: u64) -> u64 {
    if information < output_capacity {
        information
    } else {
        output_capacity
    }
}

/// [`completion_output_transfer_len`] for an IRP of `major`.
///
/// A driver writes the answer to `IRP_MJ_QUERY_SECURITY` straight into the caller's buffer and
/// may complete with `Information` zero, as `npfs` does, so that whole buffer is the output.
pub const fn irp_output_transfer_len(major: u8, information: u64, output_capacity: u64) -> u64 {
    if major == nt_io_abi::major::IRP_MJ_QUERY_SECURITY {
        output_capacity
    } else {
        completion_output_transfer_len(information, output_capacity)
    }
}

/// How much of a completed request's output its caller receives.
///
/// A driver has the caller's buffer itself in a direct or neither device control, so the caller
/// sees all of it, whatever the status and `Information`. Other output is copied back: nothing
/// for an NT error or STATUS_VERIFY_REQUIRED, otherwise what [`irp_output_transfer_len`] says.
pub const fn caller_output_transfer_len(
    major: u8,
    control_code: u32,
    status: u32,
    information: u64,
    output_capacity: u64,
) -> u64 {
    const STATUS_VERIFY_REQUIRED: u32 = 0x8000_0016;
    let device_control = major == nt_io_abi::major::IRP_MJ_DEVICE_CONTROL
        || major == nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL;
    if device_control
        && nt_io_abi::ioctl::method(control_code) != nt_io_abi::ioctl::METHOD_BUFFERED
    {
        output_capacity
    } else if status >> 30 == 3 || status == STATUS_VERIFY_REQUIRED {
        0
    } else {
        irp_output_transfer_len(major, information, output_capacity)
    }
}

/// Native bytes retained before the caller's completion capture policy is applied.
///
/// Direct and neither device controls expose their whole output buffer independently of
/// `IoStatus.Information`. The method must come from the original request, not a driver-mutated
/// stack location. Other operations retain their existing byte-count behavior.
pub const fn retained_control_output_transfer_len(
    major: u8,
    original_method: u8,
    information: u64,
    output_capacity: u64,
) -> u64 {
    if (major == nt_io_abi::major::IRP_MJ_DEVICE_CONTROL
        || major == nt_io_abi::major::IRP_MJ_INTERNAL_DEVICE_CONTROL)
        && original_method >= nt_io_abi::ioctl::METHOD_IN_DIRECT as u8
        && original_method <= nt_io_abi::ioctl::METHOD_NEITHER as u8
    {
        output_capacity
    } else {
        irp_output_transfer_len(major, information, output_capacity)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedIrpCompletion {
    sequence: u64,
    information: u64,
    source: u64,
    reclaim: u64,
    status: u32,
    length: u32,
    flags: u32,
    state: u8,
    priority_boost: u8,
    _reserved: [u8; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedCompletion {
    pub sequence: u64,
    pub status: u32,
    pub information: u64,
    pub source: u64,
    /// Driver-owned replacement buffer that must be released with the request graph.
    pub reclaim: u64,
    pub length: u32,
    pub flags: u32,
    /// The increment of `IoCompleteRequest` for the thread that waits.
    pub priority_boost: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedCompletionError {
    InvalidSequence,
    AlreadyCompleted,
}

impl RetainedIrpCompletion {
    const PENDING: u8 = 0;
    const COMPLETED: u8 = 1;

    pub const fn pending() -> Self {
        Self {
            sequence: 0,
            information: 0,
            source: 0,
            reclaim: 0,
            status: 0,
            length: 0,
            flags: 0,
            state: Self::PENDING,
            priority_boost: 0,
            _reserved: [0; 2],
        }
    }

    /// The increment that `IoCompleteRequest` was called with.
    pub const fn with_priority_boost(mut self, priority_boost: u8) -> Self {
        self.priority_boost = priority_boost;
        self
    }

    pub fn complete(
        &mut self,
        sequence: u64,
        status: u32,
        information: u64,
        source: u64,
        reclaim: u64,
        length: u32,
        flags: u32,
    ) -> Result<(), RetainedCompletionError> {
        if sequence == 0 {
            return Err(RetainedCompletionError::InvalidSequence);
        }
        if self.state != Self::PENDING {
            return Err(RetainedCompletionError::AlreadyCompleted);
        }
        self.sequence = sequence;
        self.information = information;
        self.source = source;
        self.reclaim = reclaim;
        self.status = status;
        self.length = length;
        self.flags = flags;
        self.state = Self::COMPLETED;
        Ok(())
    }

    pub fn completed(&self) -> Option<RetainedCompletion> {
        if self.state != Self::COMPLETED {
            return None;
        }
        Some(RetainedCompletion {
            sequence: self.sequence,
            status: self.status,
            information: self.information,
            source: self.source,
            reclaim: self.reclaim,
            length: self.length,
            flags: self.flags,
            priority_boost: self.priority_boost,
        })
    }
}

impl Default for RetainedIrpCompletion {
    fn default() -> Self {
        Self::pending()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_stays_pending_until_durably_published() {
        let mut state = RetainedIrpCompletion::pending().with_priority_boost(2);
        assert_eq!(state.completed(), None);
        state
            .complete(7, 0x8000_0005, 16, 0x1000, 0x2000, 16, 0x70)
            .unwrap();
        assert_eq!(
            state.completed(),
            Some(RetainedCompletion {
                sequence: 7,
                status: 0x8000_0005,
                information: 16,
                source: 0x1000,
                reclaim: 0x2000,
                length: 16,
                flags: 0x70,
                priority_boost: 2,
            })
        );
    }

    #[test]
    fn duplicate_completion_cannot_overwrite_the_first_result() {
        let mut state = RetainedIrpCompletion::pending();
        state.complete(1, 0, 4, 0x2000, 0, 4, 0).unwrap();
        assert_eq!(
            state.complete(2, 0xc000_0001, 0, 0, 0, 0, 0),
            Err(RetainedCompletionError::AlreadyCompleted)
        );
        assert_eq!(state.completed().unwrap().sequence, 1);
        assert_eq!(state.completed().unwrap().source, 0x2000);
    }

    #[test]
    fn zero_sequence_is_rejected_without_mutating_state() {
        let mut state = RetainedIrpCompletion::pending();
        assert_eq!(
            state.complete(0, 0, 0, 0, 0, 0, 0),
            Err(RetainedCompletionError::InvalidSequence)
        );
        assert_eq!(state.completed(), None);
    }

    #[test]
    fn retained_completion_abi_is_stable() {
        assert_eq!(core::mem::size_of::<RetainedIrpCompletion>(), 48);
        assert_eq!(core::mem::align_of::<RetainedIrpCompletion>(), 8);
    }

    #[test]
    fn required_length_metadata_does_not_expand_the_output_transfer() {
        assert_eq!(completion_output_transfer_len(4_748, 20), 20);
        assert_eq!(completion_output_transfer_len(12, 20), 12);
        assert_eq!(completion_output_transfer_len(0, 20), 0);
    }

    #[test]
    fn a_security_query_returns_its_whole_buffer_whatever_information_says() {
        use nt_io_abi::major;

        for information in [0, 12, 4_748] {
            for (major, expected) in [
                (major::IRP_MJ_QUERY_SECURITY, 20),
                (major::IRP_MJ_SET_SECURITY, information.min(20)),
                (major::IRP_MJ_READ, information.min(20)),
            ] {
                assert_eq!(irp_output_transfer_len(major, information, 20), expected);
                assert_eq!(
                    retained_control_output_transfer_len(major, 0, information, 20),
                    expected
                );
            }
        }
    }

    #[test]
    fn a_caller_sees_every_write_of_a_driver_that_has_its_buffer() {
        use nt_io_abi::{ioctl, major};

        const SUCCESS: u32 = 0;
        const BUFFER_OVERFLOW: u32 = 0x8000_0005;
        const VERIFY_REQUIRED: u32 = 0x8000_0016;
        const CANCELLED: u32 = 0xC000_0120;
        // afd completes IOCTL_AFD_GET_SOCK_NAME, a METHOD_NEITHER request, with no count.
        assert_eq!(
            caller_output_transfer_len(major::IRP_MJ_DEVICE_CONTROL, 0x1_202f, SUCCESS, 0, 28),
            28
        );
        for status in [SUCCESS, BUFFER_OVERFLOW, VERIFY_REQUIRED, CANCELLED] {
            for method in
                [ioctl::METHOD_IN_DIRECT, ioctl::METHOD_OUT_DIRECT, ioctl::METHOD_NEITHER]
            {
                assert_eq!(
                    caller_output_transfer_len(
                        major::IRP_MJ_DEVICE_CONTROL, 0x1_2000 | method, status, 4, 28,
                    ),
                    28
                );
            }
        }
        for (major, code) in [
            (major::IRP_MJ_DEVICE_CONTROL, 0x1_2000 | ioctl::METHOD_BUFFERED),
            // npfs uses its own buffer for a transceive and reports the count.
            (major::IRP_MJ_FILE_SYSTEM_CONTROL, 0x11_c017),
            (major::IRP_MJ_READ, 0),
        ] {
            for (status, information, expected) in [
                (SUCCESS, 4, 4),
                (SUCCESS, 99, 28),
                (BUFFER_OVERFLOW, 28, 28),
                (VERIFY_REQUIRED, 4, 0),
                (CANCELLED, 4, 0),
            ] {
                assert_eq!(
                    caller_output_transfer_len(major, code, status, information, 28),
                    expected
                );
            }
        }
        assert_eq!(caller_output_transfer_len(major::IRP_MJ_QUERY_SECURITY, 0, SUCCESS, 0, 28), 28);
        assert_eq!(caller_output_transfer_len(major::IRP_MJ_QUERY_SECURITY, 0, CANCELLED, 0, 28), 0);
    }

    #[test]
    fn native_control_retention_preserves_method_specific_output_extent() {
        use nt_io_abi::major;

        for major in [
            major::IRP_MJ_DEVICE_CONTROL,
            major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
        ] {
            for method in 0..=4 {
                for capacity in [0, 20, u32::MAX as u64 + 1] {
                    for information in [0, 12, 4_748, u64::MAX] {
                        let expected = if (1..=3).contains(&method) {
                            capacity
                        } else {
                            information.min(capacity)
                        };
                        assert_eq!(
                            retained_control_output_transfer_len(
                                major,
                                method,
                                information,
                                capacity
                            ),
                            expected,
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn other_native_majors_keep_information_bounded_retention() {
        use nt_io_abi::major;

        for major in [
            major::IRP_MJ_READ,
            major::IRP_MJ_QUERY_INFORMATION,
            major::IRP_MJ_FILE_SYSTEM_CONTROL,
            major::IRP_MJ_PNP,
            u8::MAX,
        ] {
            for method in 0..=4 {
                for information in [0, 12, 4_748] {
                    assert_eq!(
                        retained_control_output_transfer_len(major, method, information, 20),
                        information.min(20),
                    );
                }
            }
        }
    }
}
