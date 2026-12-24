//! NtFlushProcessWriteBuffers: a memory barrier on every processor running the caller's process.

use super::*;

impl ExecNtHandler {
    pub(super) fn flush_process_write_buffers(&self) -> u32 {
        let Some(vspace) = self.hosted_process_vspace(self.pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        if unsafe { synchronize_processors(vspace) } {
            0
        } else {
            nt_process::STATUS_INVALID_HANDLE
        }
    }
}

/// Whether the kernel serialized every processor that may run `vspace`. It refuses only a root
/// that is no longer live.
unsafe fn synchronize_processors(vspace: u64) -> bool {
    let info: u64;
    core::arch::asm!(
        "syscall",
        in("rdx") crate::SYS_CALL as u64,
        inout("rdi") vspace => _,
        inout("rsi") sel4_rt::LBL_X86_VSPACE_SYNCHRONIZE_PROCESSORS << 12 => info,
        inout("r10") 0u64 => _,
        in("r8") 0u64,
        in("r9") 0u64,
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("r15") _, lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    info == 0
}
