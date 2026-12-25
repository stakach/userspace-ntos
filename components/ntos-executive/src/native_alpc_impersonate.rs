//! Native `NtAlpcImpersonateClientOfPort`: impersonate the exact sender of one request the
//! caller's server port holds. Every step before the token install is a read, so the service
//! query needs no retained owner and is never an effect to replay.

use crate::*;
use nt_alpc_abi::AlpcDeliveredSenderInfo;
use nt_alpc_native_later::impersonate::{
    check_flags, decide, sender_query, DeliveredIdentity, LiveSender,
};
use nt_lpc_client::Backend;

const STATUS_DEVICE_NOT_READY: u32 = 0xC000_00A3;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;

impl ExecNtHandler {
    pub(crate) unsafe fn nt_alpc_impersonate_client_of_port(&mut self, args: [u64; 3]) -> u32 {
        match self.alpc_impersonate_client_of_port(args) {
            Ok(status) | Err(status) => status,
        }
    }

    unsafe fn alpc_impersonate_client_of_port(&mut self, args: [u64; 3]) -> Result<u32, u32> {
        let [port, message, flags] = args;
        check_flags(flags)?;
        if !self.current_native_call_transport {
            return Err(STATUS_INVALID_HANDLE);
        }
        let (client_process, client_thread, message_id) =
            self.read_port_message_identity(message)?;
        let identity = DeliveredIdentity { client_process, client_thread, message_id };
        let generation = self.hosted_process_generation(self.pi)
            .filter(|generation| *generation != 0).ok_or(STATUS_INVALID_HANDLE)?;
        let caller = self.native_handle_caller(nt_syscall::ProcessorMode::UserMode)?;
        let port = self.pm.lookup_native_alpc_port(caller, port, generation)?;
        let query = sender_query(port.service_handle, u64::from(port.owner_process), identity);
        let client = lpc_client().ok_or(STATUS_DEVICE_NOT_READY)?;
        let mut out = [0u8; core::mem::size_of::<AlpcDeliveredSenderInfo>()];
        let reply = client.backend_mut().call(
            nt_alpc_abi::opcode::ALPC_OP_QUERY_DELIVERED_SENDER,
            bytemuck::bytes_of(&query),
            &mut out,
        );
        nt_status::NtStatus(reply.status).to_result().map_err(|status| status.raw() as u32)?;
        if reply.information as usize != out.len() {
            return Err(nt_status::NtStatus::REPLY_MESSAGE_MISMATCH.raw() as u32);
        }
        let info: AlpcDeliveredSenderInfo = bytemuck::pod_read_unaligned(&out);
        let plan = decide(identity, &info, self.live_port_sender(client_process, client_thread))?;
        let (token, effective_only, level) = self.dynamic_port_client_token(
            client_process,
            client_thread,
            nt_port_core::ConnectionSecurity {
                impersonation_level: plan.impersonation_level,
                dynamic_tracking: true,
                effective_only: plan.effective_only,
            },
        )?;
        Ok(self.install_client_impersonation(
            self.current_tid as nt_process::ThreadId, token, effective_only, level,
        ))
    }

    /// The activations `process` and its thread `thread` hold now, if both still exist.
    fn live_port_sender(&self, process: u64, thread: u64) -> Option<LiveSender> {
        let lifetime = self.pm.thread_lifetime(u32::try_from(thread).ok()?)?;
        if u64::from(lifetime.process_id()) != process {
            return None;
        }
        let pi = self.pi_for_pid(lifetime.process_id())?;
        Some(LiveSender {
            process_generation: self.hosted_process_generation(pi)?,
            thread_generation: lifetime.generation(),
        })
    }
}
