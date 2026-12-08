//! The native thread under every executive fault supervisor.
//!
//! A supervisor is an independently scheduled TCB with its own guarded stack, IPC page,
//! scheduling context and executor-local block, plus the fault endpoint and fault-receive
//! Reply it waits on. This owner builds those resources and starts the thread at a given
//! entry. What the thread does with a fault is the supervisor's own policy: a worker's
//! supervisor (`native_supervisor`) or the root's (`root_fault_supervisor`).
//!
//! Every slot is recorded before its retype, and a refused or uncertain native effect leaves
//! the owner intact. Nothing is reused after a failed effect.

use alloc::boxed::Box;

use sel4_rt::reply_binding::{self, Binding};

use super::native_probe_resources::{
    checked, resume_owned_tcb, retype_owned, OwnedCap, ProbeFailure, try_box,
};
use super::ExecutorLocal;
use crate::*;

/// Fixed root TCB boot capability, not a process identity.
pub(super) const ROOT_TCB: u64 = 1;

/// Every supervisor stack has the shape of the typed workers' supervisor slot.
const SUPERVISOR_STACK: nt_executive_layout::Region =
    nt_executive_layout::root::EXECUTOR_FAULT_SUPERVISOR.stack;
const STACK_PAGES: usize = (SUPERVISOR_STACK.len / nt_executive_layout::PAGE) as usize;

/// One supervisor's native resources. Retained until exact retirement, even after a refusal.
#[must_use = "retain supervisor capabilities until exact native retirement"]
pub(super) struct SupervisorThread {
    slot: nt_executive_layout::root::ExecutorWorkerSlot,
    tcb: Option<OwnedCap>,
    fault_endpoint: Option<OwnedCap>,
    fault_reply: Option<OwnedCap>,
    ipc_frame: Option<OwnedCap>,
    stack_frames: [Option<OwnedCap>; STACK_PAGES],
    sched_context: Option<u64>,
    local: Option<Box<ExecutorLocal>>,
}

impl SupervisorThread {
    /// An empty owner over `slot`, which must have the supervisor stack shape.
    pub(super) fn new(
        slot: nt_executive_layout::root::ExecutorWorkerSlot,
    ) -> Result<Self, ProbeFailure> {
        if slot.stack.len != SUPERVISOR_STACK.len || slot.stack.base != slot.guard.end() {
            return Err(ProbeFailure::at(b"supervisor-slot-shape", slot.stack.len));
        }
        Ok(Self {
            slot,
            tcb: None,
            fault_endpoint: None,
            fault_reply: None,
            ipc_frame: None,
            stack_frames: [const { None }; STACK_PAGES],
            sched_context: None,
            local: None,
        })
    }

    /// Create the TCB, fault endpoint and fault-receive Reply, in that order. Returns the
    /// endpoint.
    ///
    /// # Safety
    /// Root must be the only accessor of this owner.
    pub(super) unsafe fn create_fault_objects(&mut self) -> Result<u64, ProbeFailure> {
        let _durable = allocator::enter_durable();
        unsafe { retype_owned(&mut self.tcb, OBJ_TCB, 0, true, b"supervisor-tcb")? };
        let fault_endpoint = unsafe {
            retype_owned(
                &mut self.fault_endpoint,
                OBJ_ENDPOINT,
                0,
                false,
                b"supervisor-fault-endpoint",
            )?
        };
        unsafe {
            retype_owned(
                &mut self.fault_reply,
                OBJ_REPLY,
                0,
                false,
                b"supervisor-fault-reply",
            )?
        };
        Ok(fault_endpoint)
    }

    /// Map the stack and IPC page, configure the TCB and its scheduling context, and install
    /// the thread's own executor-local block. The thread does not run yet.
    ///
    /// # Safety
    /// [`Self::create_fault_objects`] has succeeded. Root must be the only accessor.
    pub(super) unsafe fn prepare_thread(&mut self) -> Result<(), ProbeFailure> {
        let _durable = allocator::enter_durable();
        let tcb = self.tcb().ok_or(ProbeFailure::at(b"supervisor-tcb", 0))?;
        let ipc_frame = unsafe {
            retype_owned(
                &mut self.ipc_frame,
                OBJ_X86_4K_PAGE,
                PAGING_BITS,
                false,
                b"supervisor-ipc-frame",
            )?
        };
        for (index, slot) in self.stack_frames.iter_mut().enumerate() {
            let frame = unsafe {
                retype_owned(
                    slot,
                    OBJ_X86_4K_PAGE,
                    PAGING_BITS,
                    false,
                    b"supervisor-stack-frame",
                )?
            };
            let va = self.slot.stack.base + index as u64 * 0x1000;
            if !unsafe { ensure_executive_paging(va) } {
                return Err(ProbeFailure::at(b"supervisor-stack-paging", va));
            }
            checked(b"supervisor-stack-map", unsafe {
                page_map_r(frame, va, RW_NX, CAP_INIT_THREAD_VSPACE)
            })?;
        }
        if !unsafe { ensure_executive_paging(self.slot.ipc.base) } {
            return Err(ProbeFailure::at(b"supervisor-ipc-paging", self.slot.ipc.base));
        }
        checked(b"supervisor-ipc-map", unsafe {
            page_map_r(ipc_frame, self.slot.ipc.base, RW_NX, CAP_INIT_THREAD_VSPACE)
        })?;

        checked(b"supervisor-tcb-space", unsafe {
            tcb_set_space_r(tcb, 0, CAP_INIT_THREAD_CNODE, CAP_INIT_THREAD_VSPACE)
        })?;
        checked(b"supervisor-tcb-ipc", unsafe {
            tcb_set_ipc_buffer_r(tcb, self.slot.ipc.base, ipc_frame)
        })?;
        checked(b"supervisor-tcb-priority", unsafe {
            tcb_set_priority_r(tcb, 100)
        })?;
        self.sched_context = Some(
            unsafe { thread_sched_context::attach_sched_context(tcb) }
                .map_err(|status| ProbeFailure::at(b"supervisor-sc", status))?,
        );

        let seed = super::MemberSeed {
            ipc_buffer: core::num::NonZeroU64::new(self.slot.ipc.base)
                .ok_or(ProbeFailure::at(b"supervisor-ipc-va", 0))?,
            // A supervisor runs no transient scope; it keeps the typed workers' lane choice.
            transient: super::TransientLane::root(),
            client: super::ClientContext::BOOT,
        };
        let local = try_box(ExecutorLocal::member(seed), b"supervisor-local-alloc")?;
        unsafe { local.initialize_self_anchor() };
        self.local = Some(local);
        let base = self.local_base().ok_or(ProbeFailure::at(b"supervisor-local-owner", 0))?;
        let fs_result = unsafe { super::local::set_owned_tcb_fs_base(tcb, base) };
        if fs_result != 0 {
            return Err(ProbeFailure::at(b"supervisor-fs-install", fs_result));
        }
        Ok(())
    }

    /// Start the prepared thread at `entry` with `args` in its first argument register, and
    /// confirm it is waiting on its fault endpoint.
    ///
    /// # Safety
    /// [`Self::prepare_thread`] has succeeded. `args` must stay valid for the thread's life.
    pub(super) unsafe fn start(&mut self, entry: u64, args: u64) -> Result<(), ProbeFailure> {
        let tcb = self.tcb().ok_or(ProbeFailure::at(b"supervisor-tcb", 0))?;
        let fault_reply = self.fault_reply().ok_or(ProbeFailure::at(b"supervisor-fault-reply", 0))?;
        checked(b"supervisor-registers", unsafe {
            tcb_write_registers_r(tcb, entry, self.slot.stack.end() - 8, args)
        })?;
        checked(b"supervisor-resume", unsafe { resume_owned_tcb(tcb) })?;
        // YieldTo is advisory: a blocked Recv may already make it report IllegalOperation.
        // The offered Reply, retained by this owner, is the checked readiness observation.
        let _ = sel4_rt::tcb_yield_to(tcb);
        if unsafe { reply_binding::query(tcb, fault_reply) } != Ok(Binding::Offered) {
            return Err(ProbeFailure::at(b"supervisor-not-receiving", u64::MAX));
        }
        Ok(())
    }

    pub(super) fn tcb(&self) -> Option<u64> {
        self.tcb.as_ref().map(OwnedCap::value)
    }

    pub(super) fn fault_reply(&self) -> Option<u64> {
        self.fault_reply.as_ref().map(OwnedCap::value)
    }

    /// The thread's executor-local block, which its FS anchor selects.
    pub(super) fn local_base(&self) -> Option<*const ExecutorLocal> {
        self.local.as_deref().map(|local| local as *const ExecutorLocal)
    }
}
