//! Typed captures of the calling process' memory (#677). Every capture goes through
//! `process_memory_read_status`, which prepares each page before copying it, and returns the
//! exact status: a routed page-in failure lets the syscall tail page in and reissue the call.

use super::*;
use nt_address_space::copy::PrepareMode;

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

    /// Capture a plain-data value of the calling process: `T` is `repr(C)` and every bit
    /// pattern of it is valid.
    pub(crate) unsafe fn capture_user_value<T: Copy>(&mut self, address: u64) -> Result<T, u32> {
        let mut value = core::mem::MaybeUninit::<T>::zeroed();
        let bytes = core::slice::from_raw_parts_mut(
            value.as_mut_ptr().cast::<u8>(),
            core::mem::size_of::<T>(),
        );
        self.capture_user_into(address, bytes)?;
        Ok(value.assume_init())
    }

    /// Capture an NT name: a UNICODE_STRING with an even Length within MaximumLength and
    /// 2048 bytes, and a buffer when it is not empty.
    pub(crate) unsafe fn capture_user_unicode_string16(
        &mut self,
        pi: usize,
        string: u64,
    ) -> Result<Vec<u16>, u32> {
        self.nt_name(pi, string, PrepareMode::Capture)
    }

    /// The same NT name of the calling process, read after dispatch without any NT-visible
    /// effect.
    pub(crate) unsafe fn inspect_user_unicode_string16(&mut self, string: u64) -> Result<Vec<u16>, u32> {
        self.nt_name(self.pi, string, PrepareMode::Inspect)
    }

    unsafe fn nt_name(&mut self, pi: usize, string: u64, mode: PrepareMode) -> Result<Vec<u16>, u32> {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
        if string == 0 {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        self.process_unicode_string16(pi, string, mode, |string| {
            if string.well_formed(2048) && (string.length == 0 || string.buffer != 0) {
                Ok(())
            } else {
                Err(STATUS_OBJECT_NAME_INVALID)
            }
        })
    }

    /// Capture OBJECT_ATTRIBUTES.ObjectName (x64: a PUNICODE_STRING at +0x10) of the calling
    /// process. Attributes without a name capture an empty one.
    pub(crate) unsafe fn capture_user_objattr_name(&mut self, attributes: u64) -> Result<Vec<u16>, u32> {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        if attributes == 0 {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        match self.capture_user_u64(attributes + 0x10)? {
            0 => Ok(Vec::new()),
            name => self.capture_user_unicode_string16(self.pi, name),
        }
    }

    /// Read `N` bytes of the calling process after dispatch, without any NT-visible effect.
    pub(crate) unsafe fn inspect_user<const N: usize>(&mut self, address: u64) -> Result<[u8; N], u32> {
        let mut bytes = [0u8; N];
        self.process_memory_inspect_status(self.pi, address, &mut bytes)?;
        Ok(bytes)
    }

    /// Inspect into a caller-owned buffer of the calling process after dispatch.
    pub(crate) unsafe fn inspect_user_into(&mut self, address: u64, output: &mut [u8]) -> Result<(), u32> {
        self.process_memory_inspect_status(self.pi, address, output)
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

impl PreparedClientMemory<'_> {
    /// Probe an output range of the calling process for a capture that also names outputs.
    pub(crate) fn probe_output(&self, address: u64, length: usize) -> bool {
        unsafe { self.handler.borrow_mut().probe_user_output(address, length) }
    }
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
