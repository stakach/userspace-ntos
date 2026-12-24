//! NtQuerySecurityObject and NtSetSecurityObject (ReactOS `ob/obsecure.c:807-981`).

use super::*;

impl ExecNtHandler {
    /// NtQuerySecurityObject's reply: the length is always returned, the descriptor only when the
    /// caller's buffer holds all of it.
    pub(super) unsafe fn write_security_query(&mut self, args: &[u64], descriptor: &[u8]) -> u32 {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
        let (buffer, buffer_length, result_length) =
            (args[2], nt_ulong_arg(args[3]) as usize, args[4]);
        if result_length == 0
            || !unsafe {
                self.xas_write_u32(result_length, descriptor.len().min(u32::MAX as usize) as u32)
            }
        {
            return STATUS_ACCESS_VIOLATION;
        }
        if buffer == 0 || buffer_length < descriptor.len() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if !unsafe { self.probe_user_output(buffer, descriptor.len()) }
            || !unsafe { self.xas_try_write_buf(buffer, descriptor) }
        {
            return STATUS_ACCESS_VIOLATION;
        }
        0
    }
}
