//! The arguments of a call from one driver's domain into another's (#1305).
//!
//! A Call carries four words, and a routine takes up to twelve arguments. The calling thread
//! leaves them on its own stack and names the place in its Call. Every thread of a driver has a
//! stack, but its own system threads have no bank: they would share the primary lane's.

use super::*;

pub(super) const ARGUMENTS: usize = nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP;

#[derive(Clone, Copy)]
#[repr(C)]
pub(super) struct ProviderCallFrame {
    pub arguments: [u64; ARGUMENTS],
    /// The stack pointer of the driver code that made the call.
    pub caller_rsp: u64,
}

const BYTES: u64 = core::mem::size_of::<ProviderCallFrame>() as u64;

impl ProviderCallFrame {
    /// Root: read the frame of the thread that made this Call. An address that is not on that
    /// thread's stack names no frame.
    pub(super) unsafe fn read(
        channel: &crate::spawn_hosts::PumpChannel,
        instance: usize,
        inst: DriverInstance,
        component_va: u64,
    ) -> Option<Self> {
        if component_va % core::mem::align_of::<Self>() as u64 != 0 { return None; }
        // Only a worker's row has windows of its own. The primary lane has the instance's stack.
        let frame = match hosted_provider_call_source(channel, instance).source_windows[0] {
            Some(stack) => stack.component_to_exec(component_va, BYTES),
            None => translate_component_range(component_va, BYTES,
                FSD_STACK_VADDR, FSD_STACK_BYTES, inst.exec_stack_va),
        }?;
        Some(read_volatile(frame as *const Self))
    }
}
