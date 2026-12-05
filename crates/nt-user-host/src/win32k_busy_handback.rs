//! Exact message witness for returning an unexecuted win32k Call behind a busy shared page.
//!
//! This is an equality check, not authority to move a Reply. Native keeps the `ExternalIngress`
//! and must recheck the live physical Reply binding before it parks the root selector.

use crate::root_handoff_readmission::HandoffKey;
use nt_component_suspension::ReceivedMessage;

/// Win32k wire calls that the undelivered selector holds behind a busy shared publication.
/// Both a native Call and an UnknownSyscall fault can carry the same shadow-table service.
/// The selector separately checks row ownership, parkability, and Receive-child state.
pub fn undelivered_shared_page_call(info: u64, service_number: u64, service_base: u64) -> bool {
    let label = info >> 12;
    (label == 2 || label == nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL)
        && service_number >= service_base
}

#[cfg(test)]
mod selector_tests {
    use super::undelivered_shared_page_call;

    #[test]
    fn returned_fault_wire_call_waits_for_the_same_busy_page_as_native_wire() {
        let native = (nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL << 12) | 19;
        assert!(undelivered_shared_page_call(native, 0x12ee, 0x1000));
        assert!(!undelivered_shared_page_call(native, 0x0fee, 0x1000));
        assert!(undelivered_shared_page_call(0x2013, 0x12ee, 0x1000),
            "KVM 47520311977 redelivered conhost's exact returned fault Call 65,536 times");
        assert!(!undelivered_shared_page_call(0x2013, 0x0fee, 0x1000));
        assert!(!undelivered_shared_page_call(0x3013, 0x12ee, 0x1000));
    }
}

/// The original delivered Call, witnessed before any nested win32k prelude can run.
#[must_use = "match the current message and retained row before any handback effect"]
pub struct Win32kBusyTicket<R> {
    key: HandoffKey<R>,
    info: u64,
    service_number: u64,
}

impl<R: Copy + Eq> Win32kBusyTicket<R> {
    pub const fn new(key: HandoffKey<R>, info: u64, service_number: u64) -> Self {
        Self { key, info, service_number }
    }

    pub const fn key(&self) -> HandoffKey<R> { self.key }
    pub const fn info(&self) -> u64 { self.info }
    pub const fn service_number(&self) -> u64 { self.service_number }

    /// Reject an intervening root message and any retained row from another physical admission.
    /// The caller must also check row state and Reply binding under its serialized CALLS owner.
    pub fn matches(
        &self,
        current_info: u64,
        current_service_number: u64,
        row_key: HandoffKey<R>,
        row_message: &ReceivedMessage,
    ) -> bool {
        // Native Call dispatch relabels only the root's mutable message as UnknownSyscall.
        // The retained row and ticket still carry the original wire tag. Accept precisely
        // that transform; a fault Call must retain its tag byte-for-byte.
        let wire_label = self.info >> 12;
        let current_info_matches = if wire_label == 2 {
            current_info == self.info
        } else if wire_label == nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL {
            current_info == ((2u64 << 12) | (self.info & 0x7f))
        } else {
            false
        };
        self.key == row_key
            && current_info_matches
            && self.service_number == current_service_number
            && row_message.badge() == row_key.binding().badge
            && row_message.info() == self.info
            && row_message.word(0) == Some(self.service_number)
    }
}
