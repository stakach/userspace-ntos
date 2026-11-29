use super::*;

impl ExecNtHandler {
    /// Capture the caller's counted UTF-16 through its exact process mapping. A failed
    /// descriptor or payload read is an error, never an empty display string.
    pub(super) unsafe fn capture_display_string(
        &mut self,
        address: u64,
    ) -> Result<alloc::vec::Vec<u16>, u32> {
        let pi = self.pi;
        let process = self.capture_process_identity(pi).ok_or(STATUS_INVALID_HANDLE)?;
        let mut descriptor = [0u8; 16];
        self.process_memory_read_status(pi, address, &mut descriptor)?;
        if self.capture_process_identity(pi) != Some(process) {
            return Err(STATUS_INVALID_HANDLE);
        }

        let length = usize::from(u16::from_le_bytes([descriptor[0], descriptor[1]]));
        let buffer = u64::from_le_bytes(descriptor[8..16].try_into().unwrap());
        // ProbeAndCaptureUnicodeString treats these as genuine empty strings.
        if length == 0 || buffer == 0 {
            return Ok(alloc::vec::Vec::new());
        }

        let mut bytes = alloc::vec::Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        bytes.resize(length, 0);
        self.process_memory_read_status(pi, buffer, &mut bytes)?;
        if self.capture_process_identity(pi) != Some(process) {
            return Err(STATUS_INVALID_HANDLE);
        }

        // ReactOS copies the full byte count, then drops a trailing odd byte.
        let mut string = alloc::vec::Vec::new();
        string.try_reserve_exact(length / 2).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        string.extend(bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])));
        Ok(string)
    }
}
