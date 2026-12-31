//! `NtGetContextThread` and `NtSetContextThread`: a thread's registers as its own code sees them.

use super::*;
use crate::thread_context::LegacyThreadContext;
use nt_thread_start::amd64_context::{
    CapturedAmd64Context, LegacyContextRestore, NativeCallEdit, NativeCallFrame,
};

/// The kernel's names for the faults that can hold a thread.
const FAULT_UNKNOWN_SYSCALL: u8 = 2;
const FAULT_USER_EXCEPTION: u8 = 3;

/// Where the registers of a stopped thread's own code are.
enum ThreadPlace {
    /// In the CONTEXT it starts from.
    NotStarted { context_va: u64, start: CapturedAmd64Context },
    /// In its registers and in the frame of the system call it waits in.
    InNativeCall(NativeCallFrame),
    /// In its registers.
    Registers,
}

/// Where the executive put the start code of the thread with this role and TEB.
fn start_code_va(role: Option<HostedThreadRole>, teb: u64) -> u64 {
    if role == Some(HostedThreadRole::Main) {
        SMSS_TRAMP_VA
    } else {
        teb + (TP_WORKER_TRAMP_VA - TP_WORKER_TEB_VA)
    }
}

impl ExecNtHandler {
    pub(super) fn resolve_user_thread_for_context(
        &self,
        handle: u64,
        required_access: u32,
    ) -> Result<nt_process::ThreadId, u32> {
        let caller_pid = self
            .pm_pid_for_pi(self.pi)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let current_tid = nt_process::ThreadId::try_from(self.current_tid)
            .map_err(|_| nt_process::STATUS_INVALID_HANDLE)?;
        let tid =
            self.pm
                .resolve_thread_handle(caller_pid, current_tid, handle, required_access)?;
        let thread = self
            .pm
            .thread(tid)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        if thread.is_system_thread {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        if self.pm.has_thread_suspend_control(tid) {
            return Err(nt_process::STATUS_DEVICE_BUSY);
        }
        Ok(tid)
    }

    unsafe fn capture_context_argument(
        &mut self,
        context_ptr: u64,
    ) -> Result<CapturedAmd64Context, u32> {
        if context_ptr == 0 {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        CapturedAmd64Context::capture(
            |address, bytes| self.process_memory_read_status(self.pi, address, bytes),
            context_ptr,
        )
        .map_err(|error| error.status())
    }

    /// Reading a thread's registers replaces the message this service was called with.
    unsafe fn thread_place(
        &mut self,
        tid: nt_process::ThreadId,
        snapshot: &LegacyThreadContext,
    ) -> Result<(usize, ThreadPlace), u32> {
        let pi = self
            .pm
            .thread(tid)
            .and_then(|thread| self.pi_for_pid(thread.process_id))
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let role = self.hosted_thread_role(u64::from(tid));
        let place = match snapshot.call_wait {
            None => match self.pm.thread_teb(tid) {
                Some(teb) if teb != 0 && snapshot.registers[0] == start_code_va(role, teb) => {
                    let context_va = teb + nt_thread_start::START_CONTEXT_TEB_OFFSET;
                    let start = CapturedAmd64Context::capture(
                        |address, bytes| self.process_memory_read_status(pi, address, bytes),
                        context_va,
                    )
                    .map_err(|error| error.status())?;
                    ThreadPlace::NotStarted { context_va, start }
                }
                _ => ThreadPlace::Registers,
            },
            Some(wait) if wait.fault == 0 && !wait.resumes_only => {
                let frame = NativeCallFrame::capture(&snapshot.registers, |address, bytes| {
                    self.process_memory_read_status(pi, address, bytes)
                })?;
                frame.map_or(ThreadPlace::Registers, ThreadPlace::InNativeCall)
            }
            Some(_) => ThreadPlace::Registers,
        };
        Ok((pi, place))
    }

    pub(super) unsafe fn nt_get_context_thread(&mut self, args: &[u64]) -> u32 {
        self.get_context_thread(args[0], args[1])
            .map_or_else(|status| status, |()| 0)
    }

    unsafe fn get_context_thread(
        &mut self,
        thread_handle: u64,
        context_ptr: u64,
    ) -> Result<(), u32> {
        let tid =
            self.resolve_user_thread_for_context(thread_handle, nt_process::THREAD_GET_CONTEXT)?;
        let tcb = self
            .hosted_thread_tcb(tid as u64)
            .filter(|tcb| *tcb > 1)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let mut captured = self.capture_context_argument(context_ptr)?;
        if captured.flags() & CONTEXT_AMD64 == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        captured.validate_legacy_state().map_err(|error| error.status())?;
        let mut snapshot =
            LegacyThreadContext::read(tcb).map_err(|_| STATUS_UNSUCCESSFUL)?;
        match self.thread_place(tid, &snapshot)?.1 {
            ThreadPlace::NotStarted { start, .. } => {
                let start = start
                    .prepare_set(HIGHEST_USER_ADDRESS)
                    .map_err(|error| error.status())?;
                snapshot.registers = start.registers;
                if let Some(floating_point) = start.floating_point {
                    snapshot.floating_point = floating_point;
                }
            }
            ThreadPlace::InNativeCall(frame) => snapshot.registers = frame.application(),
            ThreadPlace::Registers => {}
        }
        captured
            .publish_legacy_registers(&snapshot.registers)
            .and_then(|_| captured.publish_legacy_floating_point(&snapshot.floating_point))
            .and_then(|_| captured.publish_legacy_debug_registers(&snapshot.debug))
            .map_err(|error| error.status())?;
        self.process_memory_write_status(self.pi, context_ptr, captured.as_bytes())
    }

    pub(super) unsafe fn nt_set_context_thread(&mut self, args: &[u64]) -> u32 {
        self.set_context_thread(args[0], args[1])
            .map_or_else(|status| status, |()| 0)
    }

    unsafe fn set_context_thread(
        &mut self,
        thread_handle: u64,
        context_ptr: u64,
    ) -> Result<(), u32> {
        let tid =
            self.resolve_user_thread_for_context(thread_handle, nt_process::THREAD_SET_CONTEXT)?;
        let tcb = self
            .hosted_thread_tcb(tid as u64)
            .filter(|tcb| *tcb > 1)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let captured = self.capture_context_argument(context_ptr)?;
        let change = captured
            .prepare_set(HIGHEST_USER_ADDRESS)
            .map_err(|error| error.status())?;
        if tid as u64 == self.current_tid && change.register_mask != 0 {
            let context = self.current_thread_change(tcb, &captured)?;
            self.context_continue_redirected = true;
            self.post_action = ExecPostAction::ContinueCurrentThread {
                tid: self.current_tid,
                tcb,
                context,
            };
            return Ok(());
        }
        self.change_thread(tid, tcb, &change)?;
        self.report_changed_context(tid, &change);
        Ok(())
    }

    /// The caller's own registers after this service: it does not return through its stub.
    unsafe fn current_thread_change(
        &mut self,
        tcb: u64,
        captured: &CapturedAmd64Context,
    ) -> Result<LegacyContextRestore, u32> {
        let frame = self.current_native_call_frame(tcb)?;
        let caller = frame.as_ref().map(NativeCallFrame::application);
        let (ip, sp, flags) = caller.map_or(
            (self.current_resume_ip, self.current_sp, self.current_flags),
            |caller| (caller[0], caller[1], caller[2]),
        );
        let change = captured
            .prepare_self_set(ip, sp, flags, HIGHEST_USER_ADDRESS)
            .map_err(|error| error.status())?;
        Ok(frame.map_or(change, |frame| frame.leave(&change)))
    }

    /// The frame of the native call that is being served, if the service was called so.
    pub(super) unsafe fn current_native_call_frame(
        &mut self,
        tcb: u64,
    ) -> Result<Option<NativeCallFrame>, u32> {
        if !self.current_native_call_transport {
            return Ok(None);
        }
        let snapshot = LegacyThreadContext::read(tcb).map_err(|_| STATUS_UNSUCCESSFUL)?;
        NativeCallFrame::capture(&snapshot.registers, |address, bytes| {
            self.process_memory_read_status(self.pi, address, bytes)
        })?
        .map(Some)
        .ok_or(STATUS_NOT_SUPPORTED)
    }

    pub(super) unsafe fn change_thread(
        &mut self,
        tid: nt_process::ThreadId,
        tcb: u64,
        change: &LegacyContextRestore,
    ) -> Result<(), u32> {
        use crate::thread_context::{replace_waiting, write};
        let snapshot = LegacyThreadContext::read(tcb).map_err(|_| STATUS_UNSUCCESSFUL)?;
        let (pi, place) = self.thread_place(tid, &snapshot)?;
        let written = match place {
            ThreadPlace::NotStarted { context_va, mut start } => {
                let mut registers = start
                    .prepare_set(HIGHEST_USER_ADDRESS)
                    .map_err(|error| error.status())?
                    .registers;
                for (index, register) in registers.iter_mut().enumerate() {
                    if change.register_mask & (1 << index) != 0 {
                        *register = change.registers[index];
                    }
                }
                start
                    .publish_legacy_registers(&registers)
                    .map_err(|error| error.status())?;
                if let Some(floating_point) = &change.floating_point {
                    start
                        .publish_legacy_floating_point(floating_point)
                        .map_err(|error| error.status())?;
                }
                self.process_memory_write_status(pi, context_va, start.as_bytes())?;
                let mut debug_only = *change;
                debug_only.register_mask = 0;
                debug_only.floating_point = None;
                write(tcb, &debug_only, false)
            }
            ThreadPlace::InNativeCall(frame) => match frame.edit(change) {
                NativeCallEdit::Returns { pushed_va, pushed, install } => {
                    self.process_memory_write_status(pi, pushed_va, &pushed)?;
                    write(tcb, &install, false)
                }
                NativeCallEdit::Leaves(install) => replace_waiting(tcb, &install),
            },
            ThreadPlace::Registers if change.register_mask == 0 => write(tcb, change, false),
            ThreadPlace::Registers => match snapshot.call_wait.filter(|wait| !wait.resumes_only) {
                // The answer to an exception writes the place it was raised at.
                Some(wait) if wait.fault == FAULT_USER_EXCEPTION => replace_waiting(tcb, change),
                // The window manager keeps the registers of a caller it may call back.
                Some(wait) if matches!(wait.fault, 0 | FAULT_UNKNOWN_SYSCALL) => {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                _ => write(tcb, change, false),
            },
        };
        written.map_err(|_| STATUS_UNSUCCESSFUL)
    }

    /// A debugger that holds the thread at an event sees where it goes on.
    pub(super) fn report_changed_context(&mut self, tid: nt_process::ThreadId, change: &LegacyContextRestore) {
        let changed = |index: usize| {
            (change.register_mask & (1 << index) != 0).then_some(change.registers[index])
        };
        let (ip, sp, flags) = (changed(0), changed(1), changed(2));
        if ip.is_none() && sp.is_none() && flags.is_none() {
            return;
        }
        if let Some(process_id) = self.pm.thread(tid).map(|thread| thread.process_id) {
            let client_id = nt_process::ClientId {
                unique_process: process_id,
                unique_thread: tid,
            };
            let _ = self.pm.update_blocked_reporter_context(client_id, ip, sp, flags);
        }
    }
}
