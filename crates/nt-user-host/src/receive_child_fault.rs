//! What a selected Receive child's failed page fault does (#727 7a).
//!
//! The root services a Receive child's fault while the child's provider parent is held. A
//! failure whose result is known is the thread's own exception, as KiPageFault raises it. A
//! failure that may have taken part of its effect terminates the process. Either way the
//! child's Call definitely ends, which settles the held parent.

use crate::receive_stop_receipt::{ChildFaultCapture, ChildFaultEffect, ChildFaultStop};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildFaultFailure {
    /// Raise the exception that a failed MmAccessFault `status` raises.
    Raise(u32),
    /// The service may have taken part of its effect, so the thread's memory is uncertain:
    /// terminate its process. The stop names a termination that is refused.
    Terminate(ChildFaultStop),
    /// Keep the child's Call and its parent retained.
    Retain(ChildFaultStop),
}

/// Classify the `status` with which the service of `capture` failed.
pub fn service_failure(capture: ChildFaultCapture, status: u32) -> ChildFaultFailure {
    let stop = ChildFaultStop { capture, effect: ChildFaultEffect::Unproven, status };
    match capture {
        // The process or thread is going away; its rundown ends the Call.
        _ if status == nt_process::STATUS_INVALID_HANDLE => ChildFaultFailure::Retain(stop),
        // Stack growth commits, maps and publishes in steps; its status does not say which ran.
        ChildFaultCapture::StackGuard => ChildFaultFailure::Terminate(stop),
        ChildFaultCapture::Resident | ChildFaultCapture::NativeImage =>
            ChildFaultFailure::Raise(status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    const STATUS_IO_DEVICE_ERROR: u32 = 0xC000_0185;
    const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;

    fn retained(capture: ChildFaultCapture, status: u32) -> ChildFaultFailure {
        ChildFaultFailure::Retain(ChildFaultStop {
            capture, effect: ChildFaultEffect::Unproven, status,
        })
    }

    #[test]
    fn a_page_that_cannot_be_made_resident_raises_its_status() {
        for capture in [ChildFaultCapture::Resident, ChildFaultCapture::NativeImage] {
            for status in [STATUS_ACCESS_VIOLATION, STATUS_IO_DEVICE_ERROR,
                STATUS_INSUFFICIENT_RESOURCES]
            {
                assert_eq!(service_failure(capture, status), ChildFaultFailure::Raise(status));
            }
        }
    }

    #[test]
    fn a_retiring_process_raises_nothing() {
        for capture in [ChildFaultCapture::Resident, ChildFaultCapture::StackGuard,
            ChildFaultCapture::NativeImage]
        {
            assert_eq!(service_failure(capture, nt_process::STATUS_INVALID_HANDLE),
                retained(capture, nt_process::STATUS_INVALID_HANDLE));
        }
    }

    /// Stack growth commits, maps and publishes in steps, so its failure proves no state.
    #[test]
    fn a_failed_stack_growth_terminates_the_process() {
        assert_eq!(service_failure(ChildFaultCapture::StackGuard, STATUS_ACCESS_VIOLATION),
            ChildFaultFailure::Terminate(ChildFaultStop {
                capture: ChildFaultCapture::StackGuard,
                effect: ChildFaultEffect::Unproven,
                status: STATUS_ACCESS_VIOLATION,
            }));
    }
}
