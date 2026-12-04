//! Exact message witness for returning an unexecuted win32k Call behind a busy shared page.
//!
//! This is an equality check, not authority to move a Reply. Native keeps the `ExternalIngress`
//! and must recheck the live physical Reply binding before it parks the root selector.

use crate::root_handoff_readmission::HandoffKey;
use nt_component_suspension::ReceivedMessage;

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
