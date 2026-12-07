//! Typed captures of the calling process' memory (#677). Every capture goes through
//! `process_memory_read_status`, which prepares each page before copying it, and returns the
//! exact status: a routed page-in failure lets the syscall tail page in and reissue the call.

use super::*;

impl ExecNtHandler {
    /// Capture `N` bytes of the calling process at `address`.
    pub(crate) unsafe fn capture_user<const N: usize>(&mut self, address: u64) -> Result<[u8; N], u32> {
        let mut bytes = [0u8; N];
        self.process_memory_read_status(self.pi, address, &mut bytes)?;
        Ok(bytes)
    }

    pub(crate) unsafe fn capture_user_u32(&mut self, address: u64) -> Result<u32, u32> {
        self.capture_user(address).map(u32::from_le_bytes)
    }

    pub(crate) unsafe fn capture_user_u64(&mut self, address: u64) -> Result<u64, u32> {
        self.capture_user(address).map(u64::from_le_bytes)
    }

    /// Read `N` bytes of the calling process after dispatch, without any NT-visible effect.
    pub(crate) unsafe fn inspect_user<const N: usize>(&mut self, address: u64) -> Result<[u8; N], u32> {
        let mut bytes = [0u8; N];
        self.process_memory_inspect_status(self.pi, address, &mut bytes)?;
        Ok(bytes)
    }

    /// Capture into a caller-owned buffer of the calling process.
    pub(crate) unsafe fn capture_user_into(&mut self, address: u64, output: &mut [u8]) -> Result<(), u32> {
        self.process_memory_read_status(self.pi, address, output)
    }

    /// Capture a self-relative SECURITY_DESCRIPTOR of the calling process.
    pub(crate) fn capture_user_security_descriptor(&mut self, address: u64) -> Result<Vec<u8>, u32> {
        self.capture_client(|memory| nt_security::capture_security_descriptor_bytes(memory, address))
    }

    /// Run a `ClientMemory` capture over the calling process. A failed read's exact status wins
    /// over whatever the capture made of the refusal.
    pub(crate) fn capture_client<T>(
        &mut self,
        capture: impl FnOnce(&PreparedClientMemory<'_>) -> Result<T, u32>,
    ) -> Result<T, u32> {
        let memory = PreparedClientMemory {
            handler: core::cell::RefCell::new(self),
            fault: core::cell::Cell::new(None),
        };
        let result = capture(&memory);
        match memory.fault.get() {
            Some(status) => Err(status),
            None => result,
        }
    }
}

/// `nt_security::ClientMemory` over the prepared reader. After the first failed read every
/// later read is refused, so a capture never continues past a fault.
pub(crate) struct PreparedClientMemory<'a> {
    handler: core::cell::RefCell<&'a mut ExecNtHandler>,
    fault: core::cell::Cell<Option<u32>>,
}

impl nt_security::ClientMemory for PreparedClientMemory<'_> {
    fn read(&self, address: u64, bytes: &mut [u8]) -> bool {
        if self.fault.get().is_some() {
            return false;
        }
        let mut handler = self.handler.borrow_mut();
        let pi = handler.pi;
        match unsafe { handler.process_memory_read_status(pi, address, bytes) } {
            Ok(()) => true,
            Err(status) => {
                self.fault.set(Some(status));
                false
            }
        }
    }
}
