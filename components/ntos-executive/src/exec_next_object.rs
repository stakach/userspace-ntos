//! NtGetNextProcess and NtGetNextThread. `nt-process` owns the order; this adapter opens the first
//! object after the previous one that the caller may have the wanted access to.

use super::*;
use nt_process::{HandleObject, IterationOrder};
use ps_object_security::PsOpenTarget;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;

impl ExecNtHandler {
    /// NtGetNextProcess(ProcessHandle, DesiredAccess, HandleAttributes, Flags, *NewProcessHandle).
    pub(super) unsafe fn nt_get_next_process(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        self.next_object(args[4], |handler| {
            let order = IterationOrder::from_flags(nt_ulong_arg(args[3]))?;
            let caller = handler.pm_pid_for_pi(handler.pi).ok_or(STATUS_INVALID_HANDLE)?;
            let mut previous = match args[0] {
                0 => None,
                handle => Some(
                    handler
                        .pm
                        .resolve_process_handle(caller, handle, PROCESS_QUERY_LIMITED_INFORMATION)
                        .or_else(|_| {
                            handler.pm.resolve_process_handle(
                                caller, handle, PROCESS_QUERY_INFORMATION)
                        })?,
                ),
            };
            while let Some(process) = handler.pm.next_process(previous, order) {
                let target = PsOpenTarget::Process(process);
                let access = handler.check_ps_open(target, nt_ulong_arg(args[1]), previous_mode);
                if let Some(access) = access.ok().filter(|access| access.granted()) {
                    return handler.insert_opened_handle(
                        HandleObject::Process(process), access.granted_access, nt_ulong_arg(args[2]));
                }
                previous = Some(process);
            }
            Err(STATUS_NO_MORE_ENTRIES)
        })
    }

    /// NtGetNextThread(ProcessHandle, ThreadHandle, DesiredAccess, HandleAttributes, Flags,
    /// *NewThreadHandle).
    pub(super) unsafe fn nt_get_next_thread(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        self.next_object(args[5], |handler| {
            let order = IterationOrder::from_flags(nt_ulong_arg(args[4]))?;
            let caller = handler.pm_pid_for_pi(handler.pi).ok_or(STATUS_INVALID_HANDLE)?;
            let current = nt_process::ThreadId::try_from(handler.current_tid)
                .map_err(|_| STATUS_INVALID_HANDLE)?;
            let process =
                handler.pm.resolve_process_handle(caller, args[0], PROCESS_QUERY_INFORMATION)?;
            let mut previous = match args[1] {
                0 => None,
                handle => Some(
                    handler
                        .pm
                        .resolve_thread_handle(
                            caller, current, handle, THREAD_QUERY_LIMITED_INFORMATION)
                        .or_else(|_| {
                            handler.pm.resolve_thread_handle(
                                caller, current, handle, THREAD_QUERY_INFORMATION)
                        })?,
                ),
            };
            while let Some(thread) = handler.pm.next_thread(process, previous, order) {
                let target = PsOpenTarget::Thread(thread);
                let access = handler.check_ps_open(target, nt_ulong_arg(args[2]), previous_mode);
                if let Some(access) = access.ok().filter(|access| access.granted()) {
                    return handler.insert_opened_handle(
                        HandleObject::Thread(thread), access.granted_access, nt_ulong_arg(args[3]));
                }
                previous = Some(thread);
            }
            Err(STATUS_NO_MORE_ENTRIES)
        })
    }

    /// Every failure after the output probe leaves a null handle behind.
    unsafe fn next_object(
        &mut self,
        output: u64,
        open: impl FnOnce(&mut Self) -> Result<nt_process::HandleReservation, u32>,
    ) -> u32 {
        if !self.xas_write_u64(output, 0) {
            return STATUS_ACCESS_VIOLATION;
        }
        let opened = match open(self) {
            Ok(opened) => opened,
            Err(status) => return status,
        };
        if !self.xas_write_u64(output, u64::from(opened.handle)) {
            let _ = self.pm.take_handle(opened.process_id, opened.handle);
            return STATUS_ACCESS_VIOLATION;
        }
        0
    }

    /// Give the calling process a handle to an object it may open, with `attributes`' handle flags.
    pub(super) fn insert_opened_handle(
        &mut self,
        object: HandleObject,
        granted_access: u32,
        attributes: u32,
    ) -> Result<nt_process::HandleReservation, u32> {
        let reservation = self.reserve_current_process_handle_slot(attributes)?;
        if let Err(status) = self.pm.bind_reserved_handle(reservation, object, granted_access) {
            let _ = self.pm.cancel_reserved_handle(reservation);
            return Err(status);
        }
        self.publish_bound_file_handle(reservation)?;
        Ok(reservation)
    }
}
