//! Which stack of its thread a page is in, and where the thread's TEB keeps the stack's limits.

use crate::{process_vm_region_map, ClientEnvironment, ExecNtHandler};

/// A stack of the thread whose TEB says where it is. A WOW64 thread has two: `teb` is then its
/// 32-bit TEB for the stack of its 32-bit code.
#[derive(Clone, Copy)]
pub(crate) struct ThreadStack {
    pub(crate) allocation_base: u64,
    pub(crate) stack_base: u64,
    teb: u64,
    wow64: bool,
}

impl ThreadStack {
    /// `NT_TIB.StackBase` and `StackLimit`.
    pub(crate) unsafe fn read_tib(&self, handler: &mut ExecNtHandler, pi: usize) -> Result<(u64, u64), u32> {
        if self.wow64 {
            let [base, limit, _] = read_teb32_stack(handler, pi, self.teb)?;
            return Ok((base, limit));
        }
        let mut tib = [0u8; 16];
        handler.process_memory_read_status(pi, self.teb + 8, &mut tib)?;
        Ok((
            u64::from_le_bytes(tib[..8].try_into().unwrap()),
            u64::from_le_bytes(tib[8..].try_into().unwrap()),
        ))
    }

    pub(crate) unsafe fn write_limit(
        &self,
        handler: &mut ExecNtHandler,
        pi: usize,
        limit: u64,
    ) -> Result<(), nt_address_space::copy::MemoryCopyFailure> {
        let bytes = limit.to_le_bytes();
        let (offset, bytes) = if self.wow64 {
            (core::mem::offset_of!(nt_wow64::Teb32, stack_limit) as u64, &bytes[..4])
        } else {
            (0x10, &bytes[..])
        };
        handler.process_memory_write_checked(pi, self.teb + offset, bytes)
    }
}

/// `StackBase`, `StackLimit` and `DeallocationStack` of the 32-bit TEB at `teb32`.
unsafe fn read_teb32_stack(
    handler: &mut ExecNtHandler,
    pi: usize,
    teb32: u64,
) -> Result<[u64; 3], u32> {
    let mut fields = nt_wow64::teb::Stack32::default().teb_fields().map(|(offset, _)| offset as u64);
    for field in &mut fields {
        let mut value = [0u8; 4];
        handler.process_memory_read_status(pi, teb32 + *field, &mut value)?;
        *field = u64::from(u32::from_le_bytes(value));
    }
    Ok(fields)
}

/// The stack of the thread behind `badge` that `page` is in.
pub(crate) unsafe fn stack_with(
    handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    page: u64,
) -> Option<ThreadStack> {
    let (allocation_base, stack_base, _) = handler.hosted_thread_user_stack_for_badge(badge, pi)?;
    let teb = handler.hosted_thread_teb_for_badge(badge)?;
    if (allocation_base..stack_base).contains(&page) {
        return Some(ThreadStack { allocation_base, stack_base, teb, wow64: false });
    }
    // Only a guard page makes the 32-bit TEB worth reading: most faults are elsewhere.
    ClientEnvironment::of_process(pi).peb32?;
    let protection = process_vm_region_map(pi)?.protection_at(page)?;
    if protection & nt_address_space::PAGE_GUARD == 0 {
        return None;
    }
    let teb = teb + u64::from(nt_wow64::teb::TEB32_OFFSET);
    let [stack_base, _, allocation_base] = read_teb32_stack(handler, pi, teb).ok()?;
    (allocation_base..stack_base)
        .contains(&page)
        .then_some(ThreadStack { allocation_base, stack_base, teb, wow64: true })
}
