//! The root boot thread's fault supervisor (#703).
//!
//! The root boot TCB had no fault handler, so a root fault only reached the kernel's one-line
//! log and the call chain behind it was lost. This supervisor is the root's fault handler. It
//! runs on its own stack, which the root cannot exhaust. On the root's first fault it prints
//! one bounded `[root-fault]` record: the kernel fault message, the root's registers, whether
//! the faulting address is the boot stack's guard page, and the frame-pointer chain of return
//! addresses, innermost first. The image is built with frame pointers (`triplet.json`), so the
//! chain is exact, not a scan for text-like words.
//!
//! It never replies. The root stays blocked in its fault, so the executive halts as it did
//! with no handler: no recovery, no resumed root, no synthetic success.

use alloc::boxed::Box;

use nt_stack_diagnostics::fault_record::{
    RootFault, RootFaultRecord, RootRegisters, MAX_FRAMES, MAX_RECORD_BYTES,
};
use nt_stack_diagnostics::frame_walk::{walk_frame_pointers, FrameWalk, WalkStop};
use nt_stack_diagnostics::root_stack::RootStack;
use sel4_rt::reply_binding::{self, Binding};

use super::native_probe_resources::{checked, try_box, ProbeFailure};
use super::supervisor_thread::{SupervisorThread, ROOT_TCB};
use super::ExecutorLocal;
use crate::*;

struct RootFaultArgs {
    fault_endpoint: u64,
    fault_reply: u64,
    expected_local: *const ExecutorLocal,
    stack: RootStack,
    text_start: usize,
    text_end: usize,
}

/// Retained for the executive's whole life: the root's fault handler names its endpoint.
#[must_use = "retain the root fault supervisor; the root's fault handler names its endpoint"]
pub(crate) struct RootFaultSupervisor {
    attempted: bool,
    thread: SupervisorThread,
    args: Option<Box<RootFaultArgs>>,
}

unsafe extern "C" {
    static __executive_text_start: u8;
    static __executive_text_end: u8;
    static __executive_image_end: u8;
}

/// The root boot stack, from the image end and the root's published IPC buffer.
pub(crate) fn boot_stack(ipc_buffer: u64) -> Option<RootStack> {
    let image_end = core::ptr::addr_of!(__executive_image_end) as u64;
    RootStack::from_boot(image_end, ipc_buffer)
}

impl RootFaultSupervisor {
    pub(crate) fn try_new_boxed() -> Result<Box<Self>, ProbeFailure> {
        let thread = SupervisorThread::new(nt_executive_layout::root::ROOT_FAULT_SUPERVISOR)?;
        let _durable = allocator::enter_durable();
        try_box(
            Self { attempted: false, thread, args: None },
            b"root-fault-supervisor-alloc",
        )
    }

    /// Start the supervisor, then make it the root TCB's fault handler. One-shot.
    ///
    /// # Safety
    /// Root must be the only accessor, and must retain this owner for the executive's life.
    /// `stack` must contain the calling root's stack pointer.
    pub(crate) unsafe fn install(&mut self, stack: RootStack) -> Result<(), ProbeFailure> {
        if core::mem::replace(&mut self.attempted, true) {
            return Err(ProbeFailure::at(b"root-fault-supervisor-attempted", u64::MAX));
        }
        let _durable = allocator::enter_durable();
        let fault_endpoint = unsafe { self.thread.create_fault_objects()? };
        unsafe { self.thread.prepare_thread()? };
        let fault_reply = self
            .thread
            .fault_reply()
            .ok_or(ProbeFailure::at(b"supervisor-fault-reply", 0))?;
        let expected_local = self
            .thread
            .local_base()
            .ok_or(ProbeFailure::at(b"supervisor-local-owner", 0))?;
        self.args = Some(try_box(
            RootFaultArgs {
                fault_endpoint,
                fault_reply,
                expected_local,
                stack,
                text_start: core::ptr::addr_of!(__executive_text_start) as usize,
                text_end: core::ptr::addr_of!(__executive_text_end) as usize,
            },
            b"root-fault-args-alloc",
        )?);
        let args = self
            .args
            .as_deref()
            .ok_or(ProbeFailure::at(b"root-fault-args-owner", 0))?
            as *const RootFaultArgs as u64;
        unsafe { self.thread.start(root_fault_entry as *const () as u64, args)? };
        // Compact SetSpace: CNode and VSpace 0 keep the root's own; only the handler changes.
        checked(b"root-fault-handler", unsafe {
            tcb_set_space_r(ROOT_TCB, fault_endpoint, 0, 0)
        })
    }
}

fn log_refusal(stage: &[u8], status: u64) {
    // Root is blocked in its fault. Use the direct serial syscall, not root's line buffer.
    sel4_rt::print_str(b"[root-fault-supervisor] refused stage=");
    sel4_rt::print_str(stage);
    sel4_rt::print_str(b" status=");
    sel4_rt::print_hex(status);
    sel4_rt::print_str(b"\n");
}

fn halt(endpoint: u64) -> ! {
    // Never reply: the root stays in its fault. A later message is not a second fault.
    loop {
        let _ = unsafe { sel4_rt::ep_recv(endpoint) };
        log_refusal(b"unexpected-message", 0);
    }
}

extern "C" fn root_fault_entry(args: *const RootFaultArgs) -> ! {
    let args = unsafe { &*args };
    let selected: *const ExecutorLocal;
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr fs:[0]",
            out(reg) selected,
            options(nostack, preserves_flags),
        );
    }
    if selected != args.expected_local {
        log_refusal(b"fs-selection", selected as u64);
        halt(args.fault_endpoint)
    }

    let (badge, info, mr0, mr1, mr2, mr3): (u64, u64, u64, u64, u64, u64);
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rdx") SYS_RECV as u64,
            inout("rdi") args.fault_endpoint => badge,
            in("r12") args.fault_reply,
            in("r13") 0u64,
            lateout("rsi") info,
            lateout("r10") mr0,
            lateout("r8") mr1,
            lateout("r9") mr2,
            lateout("r15") mr3,
            lateout("rax") _,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    // Only the root TCB names this endpoint as its fault handler; its Reply proves the sender.
    if badge != 0
        || unsafe { reply_binding::query(ROOT_TCB, args.fault_reply) } != Ok(Binding::BoundToTarget)
    {
        log_refusal(b"not-root-fault", info);
        halt(args.fault_endpoint)
    }
    let fault = RootFault::decode(info, [mr0, mr1, mr2, mr3, unsafe { get_recv_mr(4) }]);

    let mut words = [0u64; 20];
    let registers = unsafe { win32k_glue::tcb_read_regs20_checked(ROOT_TCB, &mut words) }
        .then_some(RootRegisters { rip: words[0], rsp: words[1], rbp: words[9] });
    let mut returns = [0usize; MAX_FRAMES];
    let walk = match registers {
        // SAFETY: every page of the root boot stack is mapped for the executive's life, and the
        // walk reads only inside it. The guard page below it is outside the range.
        Some(registers) => unsafe {
            let stack = args.stack.stack();
            walk_frame_pointers(
                registers.rbp as usize,
                stack.start as usize..stack.end as usize,
                args.text_start..args.text_end,
                &mut returns,
            )
        },
        None => FrameWalk { len: 0, stop: WalkStop::LeftStack },
    };
    let record = RootFaultRecord { fault, registers, stack: args.stack, walk, returns: &returns };
    let mut line = nt_printf::record::RecordBuffer::<MAX_RECORD_BYTES>::new();
    let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{record}"));
    sel4_rt::print_record(line.bytes());
    halt(args.fault_endpoint)
}
