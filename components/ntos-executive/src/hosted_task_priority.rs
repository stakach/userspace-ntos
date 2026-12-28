//! The byte on which the kernel carries out a hosted lane's inline CR8 accesses (#620).

/// Name `address`, in the VSpace of the thread behind `tcb`, as its task priority byte. A refusal
/// changes nothing: the thread's CR8 accesses then go on arriving as faults.
pub(super) unsafe fn name_byte(tcb: u64, address: u64) -> bool {
    let info: u64;
    core::arch::asm!(
        "syscall",
        in("rdx") crate::SYS_CALL as u64,
        inout("rdi") tcb => _,
        inout("rsi") (sel4_rt::LBL_X86_TCB_SET_TASK_PRIORITY_BYTE << 12) | 1 => info,
        inout("r10") address => _,
        in("r8") 0u64,
        in("r9") 0u64,
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("r15") _, lateout("rax") _, lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    info == 0
}
