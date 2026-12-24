//! Reserve objects, and the two services that queue work with them: user APCs and completion
//! packets. `nt_process::reserve_object` owns the rules.

use super::*;
use nt_process::reserve_object::{ReserveKind, RESERVE_ALL_ACCESS};

const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
const IO_COMPLETION_MODIFY_STATE: u32 = 0x2;

impl ExecNtHandler {
    /// NtAllocateReserveObject(*Handle, *ObjectAttributes, MEMORY_RESERVE_OBJECT_TYPE).
    pub(super) unsafe fn nt_allocate_reserve_object(&mut self, args: &[u64]) -> u32 {
        let out_handle = args[0];
        if let Err(status) = self.capture_user::<8>(out_handle) {
            return status;
        }
        let mut attributes = 0;
        if args[1] != 0 {
            match self.capture_named_object_attributes(args[1]) {
                Ok(captured) if captured.path().is_some() => return STATUS_OBJECT_NAME_INVALID,
                Ok(captured) => attributes = captured.attributes,
                Err(status) => return status,
            }
        }
        let Some(kind) = ReserveKind::from_raw(nt_ulong_arg(args[2])) else {
            return STATUS_INVALID_PARAMETER;
        };
        let handle = match nt_process::ProcessManager::new_reserve_object(kind).and_then(|object| {
            self.publish_current_process_handle(object, RESERVE_ALL_ACCESS, attributes)
        }) {
            Ok(handle) => handle,
            Err(status) => return status,
        };
        if !self.xas_try_write_buf(out_handle, &handle.to_le_bytes()) {
            self.close_current_handle(handle);
            return STATUS_ACCESS_VIOLATION;
        }
        0
    }

    /// NtQueueApcThread(Thread, Routine, Arg1, Arg2, Arg3).
    pub(super) unsafe fn nt_queue_apc_thread(&mut self, args: &[u64]) -> u32 {
        self.queue_apc(args[0], 0, 0, &args[1..5])
    }

    /// NtQueueApcThreadEx(Thread, Reserve | Flags, Routine, Arg1, Arg2, Arg3).
    pub(super) unsafe fn nt_queue_apc_thread_ex(&mut self, args: &[u64]) -> u32 {
        self.queue_apc(args[0], args[1] & !3, (args[1] & 3) as u32, &args[2..6])
    }

    /// NtQueueApcThreadEx2(Thread, Reserve, Flags, Routine, Arg1, Arg2, Arg3).
    pub(super) unsafe fn nt_queue_apc_thread_ex2(&mut self, args: &[u64]) -> u32 {
        self.queue_apc(args[0], args[1], nt_ulong_arg(args[2]), &args[3..7])
    }

    /// `call` is the routine and its three arguments.
    unsafe fn queue_apc(&mut self, thread: u64, reserve: u64, flags: u32, call: &[u64]) -> u32 {
        let Some(caller_pid) = self.pm_pid_for_pi(self.pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        // A reserve handle that is not one is reported before an unknown flag.
        if reserve != 0 {
            if let Err(status) = self.pm.resolve_reserve(caller_pid, reserve, ReserveKind::UserApc) {
                return status;
            }
        }
        let Some(options) = nt_types::UserApcOptions::from_flags(flags) else {
            return STATUS_INVALID_PARAMETER;
        };
        let apc = nt_process::UserApc {
            routine: call[0],
            normal_context: call[1],
            system_argument1: call[2],
            system_argument2: call[3],
            options,
        };
        let current = self.current_tid as nt_process::ThreadId;
        let target =
            match self.pm.queue_user_apc_with_reserve(caller_pid, current, thread, reserve, apc) {
                Ok(target) => target,
                Err(status) => return status,
            };
        print_str(b"[apc] NtQueueApcThread pi=");
        print_u64(self.pi as u64);
        print_str(b" caller_tid=");
        print_u64(self.current_tid);
        print_str(b" target_tid=");
        print_u64(u64::from(target));
        print_str(b" routine=0x");
        print_hex_u64(apc.routine);
        print_str(b" flags=0x");
        print_hex(flags);
        print_str(b"\n");
        if options.special {
            // The caller's own special APC runs as this service returns.
            return match self.try_deliver_current_user_apc(0) {
                Ok(_) => 0,
                Err(status) => {
                    self.pm.take_user_apc(target);
                    status
                }
            };
        }
        crate::service_sec_image::reconcile_user_apc_waits(self, u64::from(target));
        0
    }

    /// NtSetIoCompletion(Port, Key, Value, Status, Information).
    pub(super) unsafe fn nt_set_io_completion(&mut self, args: &[u64]) -> u32 {
        match self.io_completion_id_for(args[0], IO_COMPLETION_MODIFY_STATE) {
            Ok(port) => self.set_io_completion(args[0], port, &args[1..5]),
            Err(status) => {
                trace_io_completion(
                    self.pi, b"set-resolve-failed", args[0], None, status, None, 0, args[1],
                    args[2], 0,
                );
                status
            }
        }
    }

    /// NtSetIoCompletionEx(Port, Reserve, Key, Value, Status, Information). The reserve is only
    /// checked: a port here does not refuse a packet for want of one.
    pub(super) unsafe fn nt_set_io_completion_ex(&mut self, args: &[u64]) -> u32 {
        let port = match self.io_completion_id_for(args[0], IO_COMPLETION_MODIFY_STATE) {
            Ok(port) => port,
            Err(status) => return status,
        };
        let Some(caller_pid) = self.pm_pid_for_pi(self.pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        match self.pm.resolve_reserve(caller_pid, args[1], ReserveKind::IoCompletion) {
            Ok(_) => self.set_io_completion(args[0], port, &args[2..6]),
            Err(status) => status,
        }
    }

    /// `packet` is the key, the value, the status and the information.
    unsafe fn set_io_completion(&mut self, handle: u64, port: u32, packet: &[u64]) -> u32 {
        let status = self.post_io_completion_packet(port, nt_io_completion::CompletionPacket {
            key_context: packet[0],
            apc_context: packet[1],
            status: nt_ulong_arg(packet[2]),
            information: packet[3],
        });
        let depth = self.io_completion_ports.depth(port).ok();
        trace_io_completion(
            self.pi, b"set", handle, Some(port), status, depth, 0, packet[0], packet[1], 0,
        );
        status
    }
}
