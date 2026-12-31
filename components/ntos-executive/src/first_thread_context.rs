//! The first thread of a process starts from the CONTEXT, and on the stack, its creator passed.

use super::initial_thread_creation::Binding;
use super::*;
use nt_thread_start::amd64_context::InitialAmd64Context;
use nt_thread_start::{Amd64ThreadContext, InitialTeb64, START_CONTEXT_TEB_OFFSET};

/// `NT_TIB.StackBase` and `StackLimit`, then `TEB.DeallocationStack`.
const TEB_STACK_BASE: u64 = 0x08;
const TEB_STACK_LIMIT: u64 = 0x10;
const TEB_DEALLOCATION_STACK: u64 = 0x1478;

impl ExecNtHandler {
    /// The thread has never run, so nothing reads what a refused attempt leaves behind: the next
    /// one replaces all of it.
    pub(super) unsafe fn install_first_thread_context(
        &mut self,
        binding: Binding,
        start: Amd64ThreadContext,
        context: &InitialAmd64Context,
        stack: InitialTeb64,
    ) -> Result<(), u32> {
        self.validate_hosted_caller_stack(binding.pi, start, stack)?;
        let teb = nt_process::ThreadId::try_from(binding.tid)
            .ok()
            .and_then(|tid| self.pm.thread_teb(tid))
            .filter(|teb| *teb != 0)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        // A WOW64 thread starts in 64-bit code, on a stack that its creator knows nothing about.
        if self.admit_start_mode(binding.pi, context)? {
            let native = self.prepare_wow64_thread(binding, teb, context, stack)?;
            return self.install_native_start(
                binding, teb, &native.context, native.stack, native.stack_base,
            );
        }
        self.install_native_start(binding, teb, context, stack, stack.stack_base)
    }

    /// `stack_base` is what the TEB says; `stack` is the whole reservation.
    unsafe fn install_native_start(
        &mut self,
        binding: Binding,
        teb: u64,
        context: &InitialAmd64Context,
        stack: InitialTeb64,
        stack_base: u64,
    ) -> Result<(), u32> {
        let start = context.startup_projection();
        let entry = context
            .prepare_loader_entry(SMSS_TRAMP_VA, start.rsp & !15, HIGHEST_USER_ADDRESS)
            .map_err(|error| error.status())?;
        for (offset, value) in [
            (TEB_STACK_BASE, stack_base),
            (TEB_STACK_LIMIT, stack.stack_limit),
            (TEB_DEALLOCATION_STACK, stack.allocated_stack_base),
        ] {
            self.process_memory_write_status(binding.pi, teb + offset, &value.to_le_bytes())?;
        }
        self.process_memory_write_status(
            binding.pi,
            teb + START_CONTEXT_TEB_OFFSET,
            context.as_bytes(),
        )?;
        crate::thread_context::write(binding.tcb, &entry, false)
            .map_err(|_| STATUS_UNSUCCESSFUL)?;
        if !self.remember_hosted_thread_user_stack(binding.tid, stack) {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }
}
