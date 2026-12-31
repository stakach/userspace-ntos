//! What the kernel adds to a new WOW64 thread. The creator passes the 32-bit registers and the
//! 32-bit stack, or only a routine, and then the kernel makes these too. The thread starts in 64-bit code, so it also gets a 64-bit stack, and the
//! registers wait at the top of it until `wow64cpu.dll` loads them.

use super::created_thread_stack::StackRequest;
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
const FREE_STACK_ON_TERMINATION: u64 =
    core::mem::offset_of!(nt_ntdll_layout::Teb, free_stack_on_termination) as u64;

/// How a thread that a creator described starts, and what the kernel made for it.
pub(super) struct ThreadStart {
    pub(super) context: InitialAmd64Context,
    pub(super) origin: ThreadStackOrigin,
    /// The stack the thread starts on.
    pub(super) stack: InitialTeb64,
    /// Whoever gives up on the thread frees them.
    pub(super) made_stacks: MadeStacks,
}

/// The stacks that the kernel made for a WOW64 thread.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MadeStacks {
    pub(super) native: Option<u64>,
    pub(super) guest: Option<u64>,
}

impl ExecNtHandler {
    /// Whether the thread is to run 32-bit code. Only a WOW64 process can have such a thread, and
    /// all of its threads must be: a 64-bit one would have no saved 32-bit registers.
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

    /// Prepare a thread of a running process, whose TEB does not exist yet.
    pub(super) unsafe fn prepare_thread_start(
        &mut self,
        pi: usize,
        context: InitialAmd64Context,
        stack: InitialTeb64,
    ) -> Result<ThreadStart, u32> {
        if !self.admit_start_mode(pi, &context)? {
            return Ok(ThreadStart {
                context,
                origin: ThreadStackOrigin::Caller(stack),
                stack,
                made_stacks: MadeStacks::default(),
            });
        }
        let start = context.startup_projection().rip;
        self.start_32_bit_code(pi, creator_registers(&context), start, stack)
    }

    /// Prepare a thread that is to call `routine` in 32-bit code, on a stack of its own.
    pub(super) unsafe fn prepare_wow64_routine(
        &mut self,
        pi: usize,
        routine: u64,
        argument: u64,
        request: StackRequest,
    ) -> Result<ThreadStart, u32> {
        let low = |value| low_address(value).map_err(|_| nt_process::STATUS_INVALID_PARAMETER);
        let (routine32, argument32) = (low(routine)?, low(argument)?);
        let stack = self.allocate_thread_stack(pi, request, STACK_ADDRESS_LIMIT)?;
        let registers = I386Context::calling(routine32, argument32, stack.stack_base as u32);
        match self.start_32_bit_code(pi, registers, routine, stack) {
            Ok(mut thread) => {
                thread.made_stacks.guest = Some(stack.allocated_stack_base);
                Ok(thread)
            }
            Err(status) => {
                self.free_thread_stack(pi, stack.allocated_stack_base);
                Err(status)
            }
        }
    }

    unsafe fn start_32_bit_code(
        &mut self,
        pi: usize,
        registers: I386Context,
        start: u64,
        stack: InitialTeb64,
    ) -> Result<ThreadStart, u32> {
        let stack32 = low_stack(stack)?;
        let native_stack = self.allocate_native_stack(pi)?;
        match self.save_32_bit_registers(pi, registers, start, native_stack) {
            Ok((context, stack, cpu_area)) => Ok(ThreadStart {
                context,
                origin: ThreadStackOrigin::Wow64(Wow64Thread { native: stack, cpu_area, stack32 }),
                stack,
                made_stacks: MadeStacks { native: Some(native_stack), guest: None },
            }),
            Err(status) => {
                self.free_thread_stack(pi, native_stack);
                Err(status)
            }
        }
    }

    pub(super) unsafe fn free_made_stacks(&mut self, pi: usize, stacks: MadeStacks) {
        for base in [stacks.native, stacks.guest].into_iter().flatten() {
            self.free_thread_stack(pi, base);
        }
    }

    /// Prepare the first thread of a process, whose TEBs exist. The result is its context, its
    /// 64-bit stack and its `StackBase`: the saved registers are above that.
    pub(super) unsafe fn prepare_wow64_thread(
        &mut self,
        binding: Binding,
        teb: u64,
        context: &InitialAmd64Context,
        stack: InitialTeb64,
    ) -> Result<(InitialAmd64Context, InitialTeb64, u64), u32> {
        let stack32 = low_stack(stack)?;
        // An earlier attempt that failed later has left its stack.
        let left = self
            .hosted_thread_user_stack_for_badge(binding.badge, binding.pi)
            .filter(|&(_, top, _)| top <= STACK_ADDRESS_LIMIT);
        let native_stack = match left {
            Some((native_stack, ..)) => native_stack,
            None => self.allocate_native_stack(binding.pi)?,
        };
        let prepared = self
            .save_32_bit_registers(
                binding.pi,
                creator_registers(context),
                context.startup_projection().rip,
                native_stack,
            )
            .and_then(|(context, stack, area)| {
                self.fill_first_thread_tebs(binding.pi, teb, area, stack32)?;
                Ok((context, stack, area))
            });
        if prepared.is_err() && left.is_none() {
            self.free_thread_stack(binding.pi, native_stack);
        }
        prepared
    }

    unsafe fn allocate_native_stack(&mut self, pi: usize) -> Result<u64, u32> {
        let pid = self.pm_pid_for_pi(pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        self.allocate_private_virtual_memory(
            pid,
            pi,
            0,
            NATIVE_STACK_BYTES,
            (VmPlacement::below(STACK_ADDRESS_LIMIT), PlaceholderUse::None),
            nt_address_space::MEM_RESERVE | nt_address_space::MEM_COMMIT,
            nt_address_space::PAGE_READWRITE,
            false,
        )
        .map(|(plan, _)| plan.base)
    }

    unsafe fn save_32_bit_registers(
        &mut self,
        pi: usize,
        registers: I386Context,
        start: u64,
        native_stack: u64,
    ) -> Result<(InitialAmd64Context, InitialTeb64, u64), u32> {
        let native_top = native_stack + NATIVE_STACK_BYTES;
        let area = CpuArea::address(native_top).ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        self.process_memory_write_status(pi, area, CpuArea::new(registers).as_bytes())?;
        let start = Amd64ThreadContext {
            rip: start,
            rsp: (area - 16) & !15,
            rcx: 0,
            rdx: 0,
        };
        let context = InitialAmd64Context::constructor(start, HIGHEST_USER_ADDRESS)
            .map_err(|error| error.status())?;
        let stack = InitialTeb64 {
            stack_base: native_top,
            stack_limit: native_stack,
            allocated_stack_base: native_stack,
        };
        Ok((context, stack, area))
    }

    unsafe fn fill_first_thread_tebs(
        &mut self,
        pi: usize,
        teb: u64,
        cpu_area: u64,
        stack32: Stack32,
    ) -> Result<(), u32> {
        self.process_memory_write_status(pi, teb + CPU_AREA_SLOT as u64, &cpu_area.to_le_bytes())?;
        self.process_memory_write_status(pi, teb + FREE_STACK_ON_TERMINATION, &[1])?;
        let teb32 = teb + u64::from(TEB32_OFFSET);
        for (offset, value) in stack32.teb_fields() {
            self.process_memory_write_status(pi, teb32 + offset as u64, &value.to_le_bytes())?;
        }
        Ok(())
    }
}

fn creator_registers(context: &InitialAmd64Context) -> I386Context {
    I386Context::from_amd64(context.as_bytes()).thread_start()
}

fn low_stack(stack: InitialTeb64) -> Result<Stack32, u32> {
    let low = |address| low_address(address).map_err(|_| nt_process::STATUS_INVALID_PARAMETER);
    Ok(Stack32 {
        base: low(stack.stack_base)?,
        limit: low(stack.stack_limit)?,
        allocation: low(stack.allocated_stack_base)?,
    })
}
