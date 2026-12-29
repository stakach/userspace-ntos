//! Write watch: `MEM_WRITE_WATCH` allocations, `NtGetWriteWatch` and `NtResetWriteWatch`.
//!
//! The policy is `nt_address_space::write_watch`. This module owns the one table, and is asked by
//! each path that maps a private page or writes one for its client.

use super::*;
use nt_address_space::write_watch::{
    WriteWatchRange, WriteWatchScan, WriteWatchTable, WRITE_WATCH_FLAG_RESET,
};

static mut TABLE: WriteWatchTable = WriteWatchTable::new();

unsafe fn table() -> &'static mut WriteWatchTable {
    &mut *core::ptr::addr_of_mut!(TABLE)
}

pub(crate) unsafe fn watch(pi: usize, base: u64, size: u64) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    table().watch(pi as u64, base, size)
}

pub(crate) unsafe fn release(pi: usize, base: u64, size: u64) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    table().release(pi as u64, base, size)
}

pub(crate) unsafe fn retire_process(pi: usize) {
    table().retire_owner(pi as u64);
}

/// Record a write to a client's page before it happens. Returns whether the page is watched.
pub(crate) unsafe fn record_write(pi: u64, page: u64) -> Result<bool, u32> {
    let table = table();
    if table.is_empty() {
        return Ok(false);
    }
    let _durable = crate::allocator::enter_durable();
    table.record_write(pi, page)
}

/// The protection to map a client's private page with.
pub(crate) unsafe fn mapped_protection(pi: usize, page: u64, protection: u32) -> u32 {
    table().mapped_protection(pi as u64, page, protection)
}

/// Whether the client's own mapping of a writable page has no write access yet.
pub(crate) unsafe fn withholds_write(pi: u64, page: u64) -> bool {
    let protection = nt_address_space::PAGE_READWRITE;
    table().mapped_protection(pi, page, protection) != protection
}

impl ExecNtHandler {
    /// Take write access from a written page again. A page that cannot be changed now stays
    /// recorded, so no later write to it can be missed.
    unsafe fn reset_watched_page(&mut self, pi: usize, page: u64) {
        table().reset_page(pi as u64, page);
        if self.withdraw_write_access(pi, page).is_err() {
            // The row for this page's group was just there, so its capacity still is.
            let _ = record_write(pi as u64, page);
        }
    }

    unsafe fn withdraw_write_access(&mut self, pi: usize, page: u64) -> Result<(), u32> {
        let invalid = nt_process::STATUS_INVALID_HANDLE;
        let process = self.capture_process_identity(pi).ok_or(invalid)?;
        let pml4 = self
            .loop_ctx
            .and_then(|ctx| ctx.for_process(pi))
            .and_then(|ctx| (&*ctx.procs).get(pi).map(|process| process.pml4))
            .filter(|pml4| *pml4 != 0)
            .ok_or(invalid)?;
        // A page outside the working set is mapped by these same rules when it comes back.
        if !vm_page_is_resident(pi, process, page)? {
            return Ok(());
        }
        let protection = self.query_memory_basic_information(pi, page)?.protect;
        vm_reprotect_private_page(pi, process, page, protection, protection, pml4)
    }

    unsafe fn write_watch_target(
        &mut self,
        process: u64,
        base: u64,
        size: u64,
    ) -> Result<(usize, WriteWatchRange), u32> {
        const PROCESS_VM_OPERATION: u32 = 0x0008;
        let (pid, pi) = self.resolve_process_for_access(process, PROCESS_VM_OPERATION)?;
        if self.process_is_terminating(pid) {
            return Err(nt_process::STATUS_PROCESS_IS_TERMINATING);
        }
        Ok((pi, WriteWatchRange::resolve(table(), pi as u64, base, size)?))
    }

    /// `NtGetWriteWatch(ProcessHandle, Flags, BaseAddress, RegionSize, Addresses, Count,
    /// Granularity)`.
    pub(crate) unsafe fn nt_get_write_watch(&mut self, args: &[u64]) -> u32 {
        self.get_write_watch(args).err().unwrap_or(0)
    }

    unsafe fn get_write_watch(&mut self, args: &[u64]) -> Result<(), u32> {
        let &[process, flags, base, size, addresses, count_pointer, granularity, ..] = args else {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        };
        let flags = nt_ulong_arg(flags);
        if flags & !WRITE_WATCH_FLAG_RESET != 0 {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        }
        let capacity = self.capture_user_u64(count_pointer)?;
        if capacity == 0 {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        }
        let (pi, range) = self.write_watch_target(process, base, size)?;
        let mut scan = WriteWatchScan::new(pi as u64, range, capacity);
        // A reset cannot be taken back, so every output is known to be writable first.
        self.probe_copy_output(self.pi, addresses, scan.limit() * 8)?;
        self.probe_copy_scalar::<8>(count_pointer)?;
        self.probe_copy_scalar::<4>(granularity)?;
        let mut output = addresses;
        loop {
            let mut pages = [0u64; 32];
            let batch = scan.batch(table(), &mut pages);
            if batch.is_empty() {
                break;
            }
            let mut bytes = [0u8; 32 * 8];
            for (page, bytes) in batch.iter().zip(bytes.chunks_exact_mut(8)) {
                bytes.copy_from_slice(&page.to_le_bytes());
                if flags & WRITE_WATCH_FLAG_RESET != 0 {
                    self.reset_watched_page(pi, *page);
                }
            }
            let length = batch.len() * 8;
            self.process_memory_write_status(self.pi, output, &bytes[..length])?;
            output += length as u64;
        }
        self.process_memory_write_status(self.pi, count_pointer, &scan.found().to_le_bytes())?;
        let page_size = nt_address_space::PAGE_SIZE as u32;
        self.process_memory_write_status(self.pi, granularity, &page_size.to_le_bytes())
    }

    /// `NtResetWriteWatch(ProcessHandle, BaseAddress, RegionSize)`.
    pub(crate) unsafe fn nt_reset_write_watch(&mut self, args: &[u64]) -> u32 {
        let (pi, range) = match self.write_watch_target(args[0], args[1], args[2]) {
            Ok(target) => target,
            Err(status) => return status,
        };
        let mut scan = WriteWatchScan::new(pi as u64, range, u64::MAX);
        loop {
            let mut pages = [0u64; 32];
            let batch = scan.batch(table(), &mut pages);
            if batch.is_empty() {
                return 0;
            }
            for page in batch {
                self.reset_watched_page(pi, *page);
            }
        }
    }
}
