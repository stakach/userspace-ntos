//! NtRemoveIoCompletion and NtRemoveIoCompletionEx. `nt-io-completion` owns the packets, the
//! output layout and the APC ordering; this adapter validates the caller and arms the park.

use super::*;
use nt_io_completion::{CompletionOutput, RemoveMode, RemoveResult, COMPLETION_INFORMATION_SIZE};

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const IO_COMPLETION_MODIFY_STATE: u32 = 0x2;

impl ExecNtHandler {
    /// NtRemoveIoCompletion(Port, *KeyContext, *ApcContext, *IoStatusBlock, *Timeout).
    pub(super) unsafe fn nt_remove_io_completion(&mut self, args: &[u64]) -> u32 {
        let output = CompletionOutput::Single {
            key_context: args[1],
            apc_context: args[2],
            io_status_block: args[3],
        };
        self.remove_io_completion(args[0], output, 1, args[4], false)
    }

    /// NtRemoveIoCompletionEx(Port, *Entries, ULONG Count, *Removed, *Timeout, BOOLEAN Alertable).
    pub(super) unsafe fn nt_remove_io_completion_ex(&mut self, args: &[u64]) -> u32 {
        let count = nt_ulong_arg(args[2]);
        if count == 0 {
            return nt_io_completion::STATUS_INVALID_PARAMETER;
        }
        let output = CompletionOutput::Array { entries: args[1], removed: args[3] };
        self.remove_io_completion(args[0], output, count, args[4], nt_boolean_arg(args[5]))
    }

    unsafe fn remove_io_completion(
        &mut self,
        handle: u64,
        output: CompletionOutput,
        count: u32,
        timeout_ptr: u64,
        alertable: bool,
    ) -> u32 {
        let port = match self.io_completion_id_for(handle, IO_COMPLETION_MODIFY_STATE) {
            Ok(port) => port,
            Err(status) => {
                return self.trace_remove(b"remove-resolve-failed", handle, None, status, 0);
            }
        };
        let probed = match output {
            CompletionOutput::Single { key_context, apc_context, io_status_block } => {
                self.probe_user_output(key_context, 8)
                    && self.probe_user_output(apc_context, 8)
                    && self.probe_user_output(io_status_block, 16)
            }
            CompletionOutput::Array { entries, removed } => {
                let length = u64::from(count) * COMPLETION_INFORMATION_SIZE;
                self.probe_user_output(entries, length as usize)
                    && self.probe_user_output(removed, 4)
            }
        };
        if !probed {
            return self.trace_remove(
                b"remove-probe-failed", handle, Some(port), STATUS_ACCESS_VIOLATION, 0);
        }
        let interval = if timeout_ptr == 0 {
            None
        } else {
            match self.capture_user_u64(timeout_ptr) {
                Ok(timeout) => Some(timeout as i64),
                Err(status) => {
                    return self.trace_remove(
                        b"remove-timeout-probe-failed", handle, Some(port), status, 0);
                }
            }
        };
        // Until a packet is stored the count reads one, as Wine reports a timeout or an APC.
        if !output.store_count(1, &mut |va, bytes| self.xas_try_write_buf(va, bytes)) {
            return STATUS_ACCESS_VIOLATION;
        }
        if alertable
            && self.io_completion_ports.apc_precedes_remove(
                port, self.current_tid, self.io_completion_packet_queued(port))
        {
            match self.try_deliver_current_user_apc(crate::delay_apc::STATUS_USER_APC) {
                Ok(true) => return crate::delay_apc::STATUS_USER_APC,
                Ok(false) => {}
                Err(status) => return status,
            }
        }
        if let Err(status) = self.io_completion_ports.associate_thread(port, self.current_tid) {
            return status;
        }
        let mode = if interval == Some(0) { RemoveMode::Poll } else { RemoveMode::Wait };
        let mut removed = 0;
        let empty = loop {
            match self.take_io_completion_packet(port, mode) {
                Ok(RemoveResult::Packet(packet)) => {
                    let stored = output.store_packet(
                        removed, packet, &mut |va, bytes| self.xas_try_write_buf(va, bytes));
                    trace_io_completion(
                        self.pi,
                        if stored { b"remove-packet" } else { b"remove-packet-copy-failed" },
                        handle,
                        Some(port),
                        if stored { 0 } else { STATUS_ACCESS_VIOLATION },
                        self.io_completion_ports.depth(port).ok(),
                        interval.unwrap_or(0),
                        packet.key_context,
                        packet.apc_context,
                        packet.information,
                    );
                    if !stored {
                        return STATUS_ACCESS_VIOLATION;
                    }
                    removed += 1;
                    if removed == count {
                        break nt_io_completion::STATUS_SUCCESS;
                    }
                }
                Ok(RemoveResult::Empty(status)) => break status,
                Err(status) => {
                    return self.trace_remove(
                        b"remove-error", handle, Some(port), status, interval.unwrap_or(0));
                }
            }
        };
        if removed != 0 {
            return if output.store_count(removed, &mut |va, b| self.xas_try_write_buf(va, b)) {
                nt_io_completion::STATUS_SUCCESS
            } else {
                STATUS_ACCESS_VIOLATION
            };
        }
        if empty != nt_io_completion::STATUS_PENDING {
            return self.trace_remove(
                b"remove-empty", handle, Some(port), empty, interval.unwrap_or(0));
        }
        let timeout =
            interval.map_or_else(PendingWaitTimeout::none, PendingWaitTimeout::from_interval);
        if timeout.is_due_now() == Some(true) {
            return self.trace_remove(
                b"remove-timeout-immediate", handle, Some(port),
                nt_io_completion::STATUS_TIMEOUT, interval.unwrap_or(0));
        }
        self.io_completion_park = Some(IoCompletionPark {
            port,
            output,
            timeout,
            user_apc: alertable.then(|| self.current_user_apc_continuation()),
        });
        if !NT_REMOVE_IO_COMPLETION_WAIT_TRACED.swap(true, Ordering::Relaxed) {
            print_str(b"[nt-remove-io-completion] pi=");
            print_u64(self.pi as u64);
            print_str(b" empty blocking wait -> reply-cap park armed\n");
        }
        self.trace_remove(
            b"remove-pending", handle, Some(port), empty, interval.unwrap_or(0))
    }

    fn io_completion_packet_queued(&self, port: u32) -> bool {
        self.io_completion_ports.wait_ready(port).unwrap_or(false)
            || unsafe { &*core::ptr::addr_of!(IO_COMPLETION_WAITERS) }
                .requeue_for_port(port)
                .is_some()
    }

    /// Take the port's oldest packet. A cancelled waiter can still hold its selected packet while
    /// the bounded port queue is full; it precedes newer packets and carries its own port reference.
    unsafe fn take_io_completion_packet(
        &mut self,
        port: u32,
        mode: RemoveMode,
    ) -> Result<RemoveResult, u32> {
        let returned = (&*core::ptr::addr_of!(IO_COMPLETION_WAITERS)).requeue_for_port(port);
        let Some((waiter, packet)) = returned else {
            return self.io_completion_ports.remove(port, mode);
        };
        (&mut *core::ptr::addr_of_mut!(IO_COMPLETION_WAITERS))
            .finish_exact(waiter, true)
            .ok_or(nt_io_completion::STATUS_INVALID_HANDLE)?;
        self.release_io_completion_reference(waiter.port_id);
        Ok(RemoveResult::Packet(packet))
    }

    fn trace_remove(
        &self,
        op: &[u8],
        handle: u64,
        port: Option<u32>,
        status: u32,
        interval: i64,
    ) -> u32 {
        let depth = port.and_then(|port| self.io_completion_ports.depth(port).ok());
        trace_io_completion(self.pi, op, handle, port, status, depth, interval, 0, 0, 0);
        status
    }
}
