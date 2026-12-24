//! `NtReadRequestData` and `NtWriteRequestData`: a server's access to the client buffers a
//! request offers, for as long as the client waits for the reply.

use super::*;

impl ExecNtHandler {
    /// Nt{Read,Write}RequestData(PortHandle, *Message, Index, Buffer, BufferLength,
    /// *ReturnLength).
    pub(super) unsafe fn nt_copy_request_data(&mut self, args: &[u64], read: bool) -> u32 {
        match self.request_data_buffer(args) {
            Ok((client, address)) => {
                let length = u64::from(nt_ulong_arg(args[4]));
                self.copy_with_process(client, address, args[3], length, args[5], read)
            }
            Err(status) => status,
        }
    }

    /// The client process and the address of the buffer the call names.
    unsafe fn request_data_buffer(
        &mut self,
        args: &[u64],
    ) -> Result<((nt_process::ProcessId, usize), u64), u32> {
        let (port, message, index, length) =
            (args[0], args[1], nt_ulong_arg(args[2]), nt_ulong_arg(args[4]));
        let identity = self.read_port_message_identity(message)?;
        let header: [u8; 8] = self.capture_user(message)?;
        if !nt_lpc_abi::request_data::has_request_data(&header) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (address, available) = lpc_client()
            .ok_or(STATUS_UNSUCCESSFUL)?
            .query_request_data(port, identity, index)
            .map_err(|status| status.raw() as u32)?;
        let in_range = |base: u64| {
            base.checked_add(u64::from(length)).is_some_and(|end| end <= USER_ADDRESS_LIMIT)
        };
        if length > available {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if !in_range(address) || !in_range(args[3]) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let pid = nt_process::ProcessId::try_from(identity.0)
            .map_err(|_| nt_process::STATUS_INVALID_CID)?;
        let pi = self.pi_for_pid(pid).ok_or(nt_process::STATUS_INVALID_CID)?;
        Ok(((pid, pi), address))
    }
}
