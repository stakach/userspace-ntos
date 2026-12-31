//! What the kernel adds to a new WOW64 thread. The creator passes the 32-bit registers and the
//! 32-bit stack. The thread starts in 64-bit code, so it also gets a 64-bit stack, and the
//! registers wait at the top of it until `wow64cpu.dll` loads them.

use super::initial_thread_creation::Binding;
use super::*;
use nt_address_space::placeholder::PlaceholderUse;
use nt_thread_start::amd64_context::InitialAmd64Context;
use nt_thread_start::{Amd64ThreadContext, InitialTeb64};
use nt_wow64::cpu_area::NATIVE_STACK_BYTES;
use nt_wow64::teb::{Stack32, CPU_AREA_SLOT, TEB32_OFFSET};
use nt_wow64::{low_address, CpuArea, I386Context, Plain, IMAGE_FILE_MACHINE_I386};

/// Both stacks are below 2 GB, also in a program that can use more.
const STACK_ADDRESS_LIMIT: u64 = 0x7fff_0000;

pub(super) struct NativeStart {
    pub(super) context: InitialAmd64Context,
    pub(super) stack: InitialTeb64,
    /// The thread's `StackBase`: the saved registers are above it.
    pub(super) stack_base: u64,
}

impl ExecNtHandler {
    /// Whether the thread is to run 32-bit code. Only a WOW64 process can have such a thread, and
    /// its first thread must be one: a 64-bit one would have no saved 32-bit registers.
    pub(super) fn admit_start_mode(
        &self,
        pi: usize,
        context: &InitialAmd64Context,
    ) -> Result<bool, u32> {
        let pid = self.pm_pid_for_pi(pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let wow64 = self.pm.process_machine(pid) == Ok(IMAGE_FILE_MACHINE_I386);
        if wow64 == context.is_for_32_bit_code() {
            Ok(wow64)
        } else {
            Err(nt_process::STATUS_INVALID_PARAMETER)
        }
    }

    /// A thread after the first one. Its TEB comes from a window above 4 GB, where 32-bit code
    /// cannot reach it, so a WOW64 process cannot have one yet.
    pub(super) fn admit_additional_thread(
        &self,
        pi: usize,
        for_32_bit_code: bool,
    ) -> Result<(), u32> {
        let pid = self.pm_pid_for_pi(pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        if self.pm.process_machine(pid) == Ok(IMAGE_FILE_MACHINE_I386) {
            Err(STATUS_NOT_SUPPORTED)
        } else if for_32_bit_code {
            Err(nt_process::STATUS_INVALID_PARAMETER)
        } else {
            Ok(())
        }
    }

    pub(super) unsafe fn prepare_wow64_thread(
        &mut self,
        binding: Binding,
        teb: u64,
        context: &InitialAmd64Context,
        stack: InitialTeb64,
    ) -> Result<NativeStart, u32> {
        let low = |address| low_address(address).map_err(|_| nt_process::STATUS_INVALID_PARAMETER);
        let stack32 = Stack32 {
            base: low(stack.stack_base)?,
            limit: low(stack.stack_limit)?,
            allocation: low(stack.allocated_stack_base)?,
        };
        let pid = self.pm_pid_for_pi(binding.pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        // An earlier attempt that failed later has left its stack.
        let left = self
            .hosted_thread_user_stack_for_badge(binding.badge, binding.pi)
            .filter(|&(_, top, _)| top <= STACK_ADDRESS_LIMIT);
        if let Some((native_stack, ..)) = left {
            return self.fill_wow64_thread(binding.pi, teb, context, stack32, native_stack);
        }
        let (plan, _) = self.allocate_private_virtual_memory(
            pid,
            binding.pi,
            0,
            NATIVE_STACK_BYTES,
            (VmPlacement::below(STACK_ADDRESS_LIMIT), PlaceholderUse::None),
            nt_address_space::MEM_RESERVE | nt_address_space::MEM_COMMIT,
            nt_address_space::PAGE_READWRITE,
            false,
        )?;
        let start = self.fill_wow64_thread(binding.pi, teb, context, stack32, plan.base);
        if start.is_err() {
            let _ = self.free_private_virtual_memory(
                pid, binding.pi, plan.base, 0, nt_address_space::MEM_RELEASE,
            );
        }
        start
    }

    unsafe fn fill_wow64_thread(
        &mut self,
        pi: usize,
        teb: u64,
        context: &InitialAmd64Context,
        stack32: Stack32,
        native_stack: u64,
    ) -> Result<NativeStart, u32> {
        let registers = I386Context::from_amd64(context.as_bytes()).thread_start();
        let native_top = native_stack + NATIVE_STACK_BYTES;
        let area = CpuArea::address(native_top).ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        self.process_memory_write_status(pi, area, CpuArea::new(registers).as_bytes())?;
        self.process_memory_write_status(pi, teb + CPU_AREA_SLOT as u64, &area.to_le_bytes())?;
        let teb32 = teb + u64::from(TEB32_OFFSET);
        for (offset, value) in stack32.teb_fields() {
            self.process_memory_write_status(pi, teb32 + offset as u64, &value.to_le_bytes())?;
        }
        let start = Amd64ThreadContext {
            rip: u64::from(registers.eip),
            rsp: (area - 16) & !15,
            rcx: 0,
            rdx: 0,
        };
        Ok(NativeStart {
            context: InitialAmd64Context::constructor(start, HIGHEST_USER_ADDRESS)
                .map_err(|error| error.status())?,
            stack: InitialTeb64 {
                stack_base: native_top,
                stack_limit: native_stack,
                allocated_stack_base: native_stack,
            },
            stack_base: area,
        })
    }
}
