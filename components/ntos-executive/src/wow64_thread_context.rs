//! `ThreadWow64Context`: the 32-bit registers of a WOW64 thread. While the thread runs 32-bit code
//! they are its registers. While it runs 64-bit code they are in its CPU area, from where
//! `wow64cpu.dll` loads them on the way back.

use super::*;
use core::mem::size_of;
use crate::thread_context::LegacyThreadContext;
use nt_thread_start::amd64_context::{CapturedAmd64Context, CODE32_FLAG};
use nt_wow64::context::{
    CONTEXT_I386, CONTEXT_I386_CONTROL, CONTEXT_I386_DEBUG_REGISTERS, NATIVE_CONTEXT_ALL,
    NATIVE_CONTEXT_DEBUG_REGISTERS,
};
use nt_wow64::cpu_area::RESET_STATE;
use nt_wow64::teb::CPU_AREA_SLOT;
use nt_wow64::{CpuArea, I386Context, Plain, IMAGE_FILE_MACHINE_I386};

const CONTEXT_BYTES: usize = size_of::<I386Context>();

struct Target {
    tid: nt_process::ThreadId,
    pi: usize,
    tcb: u64,
}

impl ExecNtHandler {
    pub(super) unsafe fn query_thread_wow64_context(
        &mut self,
        handle: u64,
        information: u64,
        length: u32,
        return_length: u64,
    ) -> u32 {
        let result = self.read_wow64_context(handle, information, length);
        if result.is_ok()
            && return_length != 0
            && !self.xas_write_u32(return_length, CONTEXT_BYTES as u32)
        {
            return STATUS_ACCESS_VIOLATION;
        }
        result.map_or_else(|status| status, |()| 0)
    }

    pub(super) unsafe fn set_thread_wow64_context(
        &mut self,
        handle: u64,
        information: u64,
        length: u32,
    ) -> u32 {
        self.write_wow64_context(handle, information, length)
            .map_or_else(|status| status, |()| 0)
    }

    unsafe fn read_wow64_context(
        &mut self,
        handle: u64,
        information: u64,
        length: u32,
    ) -> Result<(), u32> {
        let target =
            self.wow64_context_target(handle, nt_process::THREAD_GET_CONTEXT, information, length)?;
        let mut flags = [0; 4];
        self.process_memory_read_status(self.pi, information, &mut flags)?;
        let flags = u32::from_le_bytes(flags);
        let context = match self.running_32_bit_code(&target)? {
            Some(native) => I386Context::of_running_thread(native.as_bytes()),
            None => {
                let mut context = self.wow64_cpu_area(&target)?.1.context;
                if flags & CONTEXT_I386_DEBUG_REGISTERS & !CONTEXT_I386 != 0 {
                    let snapshot = LegacyThreadContext::read(target.tcb)
                        .map_err(|_| STATUS_UNSUCCESSFUL)?;
                    context.debug_registers = snapshot.debug.map(|register| register as u32);
                }
                context
            }
        };
        self.process_memory_write_status(self.pi, information, context.requested(flags).as_bytes())
    }

    unsafe fn write_wow64_context(
        &mut self,
        handle: u64,
        information: u64,
        length: u32,
    ) -> Result<(), u32> {
        let target =
            self.wow64_context_target(handle, nt_process::THREAD_SET_CONTEXT, information, length)?;
        let mut bytes = [0; CONTEXT_BYTES];
        self.process_memory_read_status(self.pi, information, &mut bytes)?;
        let new = I386Context::from_bytes(&bytes).ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        let flags = new.context_flags | CONTEXT_I386;
        if let Some(mut native) = self.running_32_bit_code(&target)? {
            let mut context = I386Context::of_running_thread(native.as_bytes());
            context.copy_groups(&new, flags);
            context.store_in(native.as_bytes_mut(), flags);
            return self.change_wow64_thread(&target, &native);
        }
        if flags & CONTEXT_I386_DEBUG_REGISTERS == CONTEXT_I386_DEBUG_REGISTERS {
            // The processor compares addresses in 64-bit code too, so these are never only saved.
            let mut native = CapturedAmd64Context::requesting(NATIVE_CONTEXT_DEBUG_REGISTERS);
            new.store_in(native.as_bytes_mut(), CONTEXT_I386_DEBUG_REGISTERS);
            self.change_wow64_thread(&target, &native)?;
        }
        let (address, mut area) = self.wow64_cpu_area(&target)?;
        area.context.copy_groups(&new, flags);
        area.context.context_flags |= flags;
        if flags & CONTEXT_I386_CONTROL == CONTEXT_I386_CONTROL {
            area.flags |= RESET_STATE;
        }
        self.process_memory_write_status(target.pi, address, area.as_bytes())
    }

    unsafe fn change_wow64_thread(
        &mut self,
        target: &Target,
        native: &CapturedAmd64Context,
    ) -> Result<(), u32> {
        let change = native
            .prepare_set(HIGHEST_USER_ADDRESS)
            .map_err(|error| error.status())?;
        self.change_thread(target.tid, target.tcb, &change)?;
        self.report_changed_context(target.tid, &change);
        Ok(())
    }

    fn wow64_context_target(
        &self,
        handle: u64,
        access: u32,
        information: u64,
        length: u32,
    ) -> Result<Target, u32> {
        if information & 3 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        let tid = self.resolve_user_thread_for_context(handle, access)?;
        let pid = self
            .pm
            .thread(tid)
            .map(|thread| thread.process_id)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        if self.pm.process_machine(pid) != Ok(IMAGE_FILE_MACHINE_I386) {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        if length as usize != CONTEXT_BYTES {
            return Err(nt_process::STATUS_INFO_LENGTH_MISMATCH);
        }
        let pi = self.pi_for_pid(pid).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let tcb = self
            .hosted_thread_tcb(u64::from(tid))
            .filter(|tcb| *tcb > 1)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        Ok(Target { tid, pi, tcb })
    }

    /// All registers of the thread, if it runs 32-bit code now. The caller itself does not: it is
    /// in this service.
    unsafe fn running_32_bit_code(
        &self,
        target: &Target,
    ) -> Result<Option<CapturedAmd64Context>, u32> {
        if u64::from(target.tid) == self.current_tid {
            return Ok(None);
        }
        let snapshot =
            LegacyThreadContext::read(target.tcb).map_err(|_| STATUS_UNSUCCESSFUL)?;
        if snapshot.registers[2] & CODE32_FLAG == 0 {
            return Ok(None);
        }
        let mut native = CapturedAmd64Context::requesting(NATIVE_CONTEXT_ALL);
        native
            .publish_legacy_registers(&snapshot.registers)
            .and_then(|_| native.publish_legacy_floating_point(&snapshot.floating_point))
            .and_then(|_| native.publish_legacy_debug_registers(&snapshot.debug))
            .map_err(|error| error.status())?;
        Ok(Some(native))
    }

    unsafe fn wow64_cpu_area(&mut self, target: &Target) -> Result<(u64, CpuArea), u32> {
        let teb = self
            .pm
            .thread_teb(target.tid)
            .filter(|teb| *teb != 0)
            .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        let mut address = [0; 8];
        self.process_memory_read_status(target.pi, teb + CPU_AREA_SLOT as u64, &mut address)?;
        let address = u64::from_le_bytes(address);
        let mut bytes = [0; size_of::<CpuArea>()];
        self.process_memory_read_status(target.pi, address, &mut bytes)?;
        CpuArea::from_bytes(&bytes)
            .filter(|area| area.machine == IMAGE_FILE_MACHINE_I386)
            .map(|area| (address, area))
            .ok_or(nt_process::STATUS_INVALID_PARAMETER)
    }
}
