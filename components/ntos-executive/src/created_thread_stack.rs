//! The stack of a thread whose creator leaves it to the kernel, which then also frees it if the
//! thread is given up before it runs.

use super::*;
use nt_address_space::placeholder::PlaceholderUse;
use nt_address_space::zero_bits;
use nt_address_space::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_GUARD, PAGE_READWRITE};
use nt_rtl::user_stack::{create_process_user_stack_layout, initial_teb_fields};
use nt_thread_start::InitialTeb64;

/// The stack arguments of `NtCreateThreadEx`. A size of 0 means that of the program's image.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct StackRequest {
    pub(super) zero_bits: u64,
    pub(super) commit: u64,
    pub(super) reserve: u64,
}

impl ExecNtHandler {
    /// Make a stack below `limit` that grows into its reserved part.
    pub(super) unsafe fn allocate_thread_stack(
        &mut self,
        pi: usize,
        request: StackRequest,
        limit: u64,
    ) -> Result<InitialTeb64, u32> {
        let pid = self.pm_pid_for_pi(pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let placement = zero_bits::placement(request.zero_bits, 0, limit)
            .ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
        let (image_commit, image_reserve) =
            crate::service_sec_image::image_stack_sizes(self, pid)
                .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let layout = create_process_user_stack_layout(
            request.commit as usize,
            request.reserve as usize,
            0,
            image_commit as usize,
            image_reserve as usize,
        )?;
        let base = self
            .allocate_private_virtual_memory(
                pid, pi, 0, layout.reserve as u64, (placement, PlaceholderUse::None),
                MEM_RESERVE, PAGE_READWRITE, false,
            )?
            .0
            .base;
        let fields = initial_teb_fields(base, layout);
        let guard = layout.guard as u64;
        for (start, bytes, protection) in [
            (fields.stack_limit, layout.commit as u64, PAGE_READWRITE),
            (fields.stack_limit - guard, guard, PAGE_READWRITE | PAGE_GUARD),
        ] {
            if bytes == 0 {
                continue;
            }
            if let Err(status) = self.allocate_private_virtual_memory(
                pid, pi, start, bytes, (placement, PlaceholderUse::None),
                MEM_COMMIT, protection, false,
            ) {
                self.free_thread_stack(pi, base);
                return Err(status);
            }
        }
        Ok(InitialTeb64 {
            stack_base: fields.stack_base,
            stack_limit: fields.stack_limit,
            allocated_stack_base: fields.allocated_stack_base,
        })
    }

    /// Only for a thread that never ran. One that did frees its stack when it ends.
    pub(super) unsafe fn free_thread_stack(&mut self, pi: usize, base: u64) {
        if let Some(pid) = self.pm_pid_for_pi(pi) {
            let _ = self.free_private_virtual_memory(pid, pi, base, 0, MEM_RELEASE);
        }
    }
}
