//! NtAllocateUuids and NtSetUuidSeed. `nt-kernel-exec` owns the allocator; this adapter checks the
//! caller and moves the arguments.

use super::*;
use crate::uuid_allocator::with_uuid_allocator;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;

impl ExecNtHandler {
    /// NtAllocateUuids(*Time, *Range, *Sequence, *Seed).
    pub(super) unsafe fn nt_allocate_uuids(&mut self, args: &[u64]) -> u32 {
        for (output, length) in [(args[0], 8), (args[1], 4), (args[2], 4)] {
            if output & 3 != 0 {
                return STATUS_DATATYPE_MISALIGNMENT;
            }
            if !self.probe_user_output(output, length) {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        if !self.probe_user_output(args[3], 6) {
            return STATUS_ACCESS_VIOLATION;
        }
        let allocated = with_uuid_allocator(|allocator, now| {
            allocator.allocate_range(now).map(|range| (range, allocator.node()))
        });
        let (range, node) = match allocated {
            Ok(allocated) => allocated,
            Err(status) => return status as u32,
        };
        if self.xas_try_write_buf(args[0], &range.time.to_le_bytes())
            && self.xas_try_write_buf(args[1], &range.count.to_le_bytes())
            && self.xas_try_write_buf(args[2], &range.sequence.to_le_bytes())
            && self.xas_try_write_buf(args[3], &node)
        {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    /// NtSetUuidSeed(*Seed): only the SYSTEM logon session may name the node.
    pub(super) unsafe fn nt_set_uuid_seed(&mut self, args: &[u64]) -> u32 {
        let system = nt_security::Luid {
            low: nt_security::se_exports::SYSTEM_AUTHENTICATION_LUID_LOW,
            high: nt_security::se_exports::SYSTEM_AUTHENTICATION_LUID_HIGH,
        };
        let is_system = self
            .pm
            .effective_token(self.current_tid as nt_process::ThreadId)
            .and_then(|token| self.token_store.get(token))
            .is_some_and(|token| token.authentication_id == system);
        if !is_system {
            return STATUS_ACCESS_DENIED;
        }
        match self.capture_user::<6>(args[0]) {
            Ok(node) => {
                with_uuid_allocator(|allocator, _| allocator.set_node(node));
                0
            }
            Err(status) => status,
        }
    }
}
