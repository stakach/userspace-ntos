//! Native virtual-memory copies through the same backing owners as user page faults.

use super::*;
use nt_address_space::copy::{
    copy_page_plan_checked, copy_virtual_memory, probe_write_scalar, probe_write_user_range,
    capture_unicode_string16, read_prepared, read_prepared_page, CopyPageStep, MemoryCopyFailure,
    PrepareMode, PreparedPageSource, UnicodeString16, VirtualMemoryCopy, WriteProbeMemory,
    STATUS_GUARD_PAGE_VIOLATION,
};
use nt_address_space::{FaultAccess, PAGE_SIZE};

struct ProcessMemoryCopy<'a> {
    handler: &'a mut ExecNtHandler,
    source_pi: usize,
    destination_pi: usize,
}

/// The one user-memory reader: each page is prepared under `mode`, then copied.
struct ProcessPageReader<'a> {
    handler: &'a mut ExecNtHandler,
    pi: usize,
    mode: PrepareMode,
}

impl PreparedPageSource for ProcessPageReader<'_> {
    fn prepare(&mut self, address: u64) -> Result<(), u32> {
        unsafe {
            self.handler
                .prepare_copy_page_checked(self.pi, address, FaultAccess::Read, self.mode)
                .map_err(MemoryCopyFailure::status)
        }
    }

    fn copy(&mut self, address: u64, output: &mut [u8]) -> Result<(), u32> {
        unsafe { self.handler.copy_prepared_page(self.pi, address, output) }
    }
}

pub(super) struct ProcessWriteProbe<'a> {
    handler: &'a mut ExecNtHandler,
    pi: usize,
}

impl<'a> ProcessWriteProbe<'a> {
    pub(super) fn current(handler: &'a mut ExecNtHandler) -> Self {
        let pi = handler.pi;
        Self { handler, pi }
    }
}

impl WriteProbeMemory for ProcessWriteProbe<'_> {
    fn read_byte(&mut self, address: u64) -> Result<u8, u32> {
        let mut byte = [0];
        unsafe {
            self.handler.copy_read_page(self.pi, address, &mut byte)?;
        }
        Ok(byte[0])
    }

    fn write_byte(&mut self, address: u64, value: u8) -> Result<(), u32> {
        unsafe { self.handler.copy_write_page(self.pi, address, &[value]) }
    }

    fn read_scalar<const N: usize>(&mut self, address: u64) -> Result<[u8; N], u32> {
        let mut value = [0; N];
        if N == 0 {
            return Ok(value);
        }
        address
            .checked_add(N as u64)
            .filter(|end| *end <= USER_ADDRESS_LIMIT)
            .ok_or(STATUS_ACCESS_VIOLATION)?;
        let chunks = nt_address_space::page_chunks(address, N).ok_or(STATUS_ACCESS_VIOLATION)?;
        let mut copied = 0;
        for chunk in chunks {
            unsafe {
                self.handler.copy_read_page(
                    self.pi,
                    address + copied as u64,
                    &mut value[copied..copied + chunk.length],
                )?;
            }
            copied += chunk.length;
        }
        Ok(value)
    }

    fn write_scalar<const N: usize>(&mut self, address: u64, value: [u8; N]) -> Result<(), u32> {
        unsafe {
            self.handler
                .process_memory_write_status(self.pi, address, &value)
        }
    }
}

impl nt_address_space::native_output::VmOutputMemory for ProcessWriteProbe<'_> {
    fn write_bytes(&mut self, address: u64, bytes: &[u8]) -> Result<(), u32> {
        unsafe {
            self.handler
                .process_memory_write_status(self.pi, address, bytes)
        }
    }
}

impl VirtualMemoryCopy for ProcessMemoryCopy<'_> {
    fn read(&mut self, address: u64, output: &mut [u8]) -> Result<(), u32> {
        unsafe { self.handler.copy_read_page(self.source_pi, address, output) }
    }

    fn probe_write(&mut self, address: u64, length: u64) -> Result<(), u32> {
        unsafe {
            self.handler
                .probe_copy_output(self.destination_pi, address, length)
        }
    }

    fn write(&mut self, address: u64, input: &[u8]) -> Result<(), u32> {
        unsafe {
            self.handler
                .copy_write_page(self.destination_pi, address, input)
        }
    }
}

impl ExecNtHandler {
    pub(crate) unsafe fn publish_file_io_status(
        &mut self,
        iosb: u64,
        status: u32,
        information: u64,
    ) -> Result<(), MemoryCopyFailure> {
        nt_address_space::native_output::publish_file_io_status_checked(
            iosb,
            status,
            information,
            |address, bytes| self.process_memory_write_checked(self.pi, address, bytes),
        )
    }

    pub(super) unsafe fn capture_vm_range(
        &mut self,
        memory: SyscallUserMemory,
        base_pointer: u64,
        size_pointer: u64,
        old_protection: Option<u64>,
    ) -> Result<(u64, u64), u32> {
        let pi = match memory {
            SyscallUserMemory::CurrentProcess => self.pi,
        };
        nt_address_space::native_output::VmRangeOutput {
            base_pointer,
            size_pointer,
        }
        .capture(
            &mut ProcessWriteProbe { handler: self, pi },
            old_protection,
            USER_ADDRESS_LIMIT,
        )
    }

    pub(crate) unsafe fn publish_vm_range(
        &mut self,
        memory: SyscallUserMemory,
        output: nt_address_space::native_output::VmRangeOutput,
        base: u64,
        size: u64,
        old_protection: Option<(u64, u32)>,
    ) -> Result<(), u32> {
        let pi = match memory {
            SyscallUserMemory::CurrentProcess => self.pi,
        };
        let memory = &mut ProcessWriteProbe { handler: self, pi };
        match old_protection {
            Some(old) => output.publish_protection(memory, base, size, old, USER_ADDRESS_LIMIT),
            None => output.publish(memory, base, size),
        }
    }

    /// Scalar and buffer outputs share protection, guard, residency, and COW admission.
    pub(crate) unsafe fn xas_write_u64(&mut self, va: u64, value: u64) -> bool {
        self.xas_try_write_buf(va, &value.to_le_bytes())
    }

    pub(crate) unsafe fn xas_write_u32(&mut self, va: u64, value: u32) -> bool {
        self.xas_try_write_buf(va, &value.to_le_bytes())
    }

    pub(crate) unsafe fn xas_try_write_buf(&mut self, va: u64, input: &[u8]) -> bool {
        self.user_memory_write(SyscallUserMemory::CurrentProcess, va, input)
    }

    pub(super) unsafe fn user_memory_write(
        &mut self,
        memory: SyscallUserMemory,
        address: u64,
        input: &[u8],
    ) -> bool {
        let pi = match memory {
            SyscallUserMemory::CurrentProcess => self.pi,
        };
        self.process_memory_write(pi, address, input)
    }

    pub(super) unsafe fn process_memory_write(
        &mut self,
        pi: usize,
        address: u64,
        input: &[u8],
    ) -> bool {
        self.process_memory_write_status(pi, address, input).is_ok()
    }

    pub(crate) unsafe fn process_memory_write_status(
        &mut self,
        pi: usize,
        address: u64,
        input: &[u8],
    ) -> Result<(), u32> {
        self.process_memory_write_checked(pi, address, input)
            .map_err(MemoryCopyFailure::status)
    }

    pub(crate) unsafe fn process_memory_write_checked(
        &mut self,
        pi: usize,
        address: u64,
        input: &[u8],
    ) -> Result<(), MemoryCopyFailure> {
        nt_address_space::copy::validate_kernel_write_range(
            address,
            input.len(),
            USER_ADDRESS_LIMIT,
        )?;
        // Ownership exclusion can report the same status as an invalid address. Keep its origin.
        hosted_thread_memory_access(pi as u64, address, input.len() as u64)
            .map_err(MemoryCopyFailure::Retry)?;
        nt_address_space::copy::write_kernel_buffer_checked(
            address,
            input,
            USER_ADDRESS_LIMIT,
            |va, bytes| self.copy_write_page_checked(pi, va, bytes),
        )
    }

    pub(crate) unsafe fn process_memory_read_status(
        &mut self,
        pi: usize,
        address: u64,
        output: &mut [u8],
    ) -> Result<(), u32> {
        self.process_memory_read_mode(pi, address, output, PrepareMode::Capture)
    }

    /// A read after dispatch: it never consumes a guard page and never names a page-in the
    /// syscall tail would take for this call's own failed capture.
    pub(crate) unsafe fn process_memory_inspect_status(
        &mut self,
        pi: usize,
        address: u64,
        output: &mut [u8],
    ) -> Result<(), u32> {
        self.process_memory_read_mode(pi, address, output, PrepareMode::Inspect)
    }

    /// Capture a UNICODE_STRING of process `pi`: its header once, `admit` judges it, then its
    /// buffer, every page prepared before it is copied.
    pub(crate) unsafe fn capture_process_unicode_string16(
        &mut self,
        pi: usize,
        address: u64,
        admit: impl FnOnce(UnicodeString16) -> Result<(), u32>,
    ) -> Result<Vec<u16>, u32> {
        self.process_unicode_string16(pi, address, PrepareMode::Capture, admit)
    }

    pub(crate) unsafe fn process_unicode_string16(
        &mut self,
        pi: usize,
        address: u64,
        mode: PrepareMode,
        admit: impl FnOnce(UnicodeString16) -> Result<(), u32>,
    ) -> Result<Vec<u16>, u32> {
        capture_unicode_string16(
            address,
            USER_ADDRESS_LIMIT,
            &mut ProcessPageReader { handler: self, pi, mode },
            admit,
        )
    }

    unsafe fn process_memory_read_mode(
        &mut self,
        pi: usize,
        address: u64,
        output: &mut [u8],
        mode: PrepareMode,
    ) -> Result<(), u32> {
        hosted_thread_memory_access(pi as u64, address, output.len() as u64)?;
        read_prepared(
            address,
            output,
            USER_ADDRESS_LIMIT,
            &mut ProcessPageReader { handler: self, pi, mode },
        )
    }

    pub(crate) unsafe fn prepare_mapped_section_alias(
        &mut self,
        pi: usize,
        page: u64,
        write: bool,
    ) -> Result<u64, u32> {
        self.prepare_copy_page(
            pi,
            page,
            if write {
                FaultAccess::Write
            } else {
                FaultAccess::Read
            },
        )?;
        Ok(if write { RW_NX } else { RO_NX })
    }

    /// Like a write or read by the client itself, but the caller has no input capture: no guard
    /// page is consumed and no page-in is named for a syscall tail.
    pub(crate) unsafe fn prepare_client_view_alias(
        &mut self,
        pi: usize,
        page: u64,
        write: bool,
    ) -> Result<u64, u32> {
        let (access, rights) =
            if write { (FaultAccess::Write, RW_NX) } else { (FaultAccess::Read, RO_NX) };
        self.prepare_copy_page_checked(pi, page, access, PrepareMode::Inspect)
            .map_err(MemoryCopyFailure::status)?;
        Ok(rights)
    }

    pub(crate) unsafe fn prepare_copy_page(
        &mut self,
        pi: usize,
        address: u64,
        access: FaultAccess,
    ) -> Result<(), u32> {
        self.prepare_copy_page_checked(pi, address, access, PrepareMode::Capture)
            .map_err(MemoryCopyFailure::status)
    }

    unsafe fn prepare_copy_page_checked(
        &mut self,
        pi: usize,
        address: u64,
        access: FaultAccess,
        mode: PrepareMode,
    ) -> Result<(), MemoryCopyFailure> {
        hosted_thread_memory_access(pi as u64, address & !(PAGE_SIZE - 1), PAGE_SIZE)
            .map_err(MemoryCopyFailure::Retry)?;
        // Guard consumption mutates VAD metadata too, so validate ownership before either path.
        self.loop_ctx
            .and_then(|ctx| ctx.for_process(pi))
            .ok_or(MemoryCopyFailure::Retry(STATUS_INVALID_HANDLE))?;
        let page = address & !(PAGE_SIZE - 1);
        let info = self
            .query_memory_basic_information(pi, page)
            .map_err(MemoryCopyFailure::Retry)?;
        let plan =
            copy_page_plan_checked(page, info, access, pi != self.pi).map_err(|failure| {
                match failure {
                    MemoryCopyFailure::UserFault(nt_address_space::STATUS_NOT_COMMITTED) => {
                        MemoryCopyFailure::UserFault(STATUS_ACCESS_VIOLATION)
                    }
                    MemoryCopyFailure::Retry(nt_address_space::STATUS_NOT_COMMITTED) => {
                        MemoryCopyFailure::Retry(STATUS_ACCESS_VIOLATION)
                    }
                    other => other,
                }
            })?;
        match mode.step(plan) {
            CopyPageStep::MakeResident(plan) => self
                .ensure_copy_page_residency(pi, plan, mode)
                .map_err(MemoryCopyFailure::Retry),
            CopyPageStep::ConsumeGuard(plan) => {
                self.consume_copy_guard(pi, info, plan)
                    .map_err(MemoryCopyFailure::Retry)?;
                Err(MemoryCopyFailure::UserFault(STATUS_GUARD_PAGE_VIOLATION))
            }
            CopyPageStep::Refuse(status) => Err(MemoryCopyFailure::UserFault(status)),
        }
    }

    /// An inspection never names a page-in: the syscall tail would take it for this call's
    /// failed capture. One the residency path named is withdrawn and the read refused.
    unsafe fn ensure_copy_page_residency(
        &mut self,
        pi: usize,
        plan: nt_address_space::VmResidencyPagePlan,
        mode: PrepareMode,
    ) -> Result<(), u32> {
        if mode.defers_routed_page_in() {
            return self.ensure_residency_page(pi, plan);
        }
        const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;
        let named = self.routed_input_pagein;
        let result = self.ensure_residency_page(pi, plan);
        if self.routed_input_pagein != named {
            self.routed_input_pagein = named;
            return Err(STATUS_IN_PAGE_ERROR);
        }
        result
    }

    pub(crate) unsafe fn consume_copy_guard(
        &mut self,
        pi: usize,
        old: nt_address_space::VmBasicInformation,
        plan: nt_address_space::VmResidencyPagePlan,
    ) -> Result<(), u32> {
        let ctx = self.loop_ctx.ok_or(STATUS_INVALID_HANDLE)?;
        let target = (&*ctx.procs)
            .get(pi)
            .copied()
            .filter(|target| target.pml4 != 0 && target.scratch_base != 0)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let page = plan.page;
        let process = self.capture_process_identity(pi).ok_or(STATUS_INVALID_HANDLE)?;
        let pagefile = &mut *core::ptr::addr_of_mut!(PROCESS_PAGEFILE);
        // Transition records own private frames, including already-promoted write-copy pages.
        // Use current metadata rather than retaining protection from an earlier trim.
        let transition_protection = nt_address_space::private_backing_protection(plan.protection);
        let transition = pagefile.prepare_protection_range_for(
            pi as u64,
            nt_memory_manager::MemoryLifetime::Process(process),
            page,
            nt_memory_manager::WORKING_SET_PAGE_SIZE,
            transition_protection,
        )?;
        let resident = nt_memory_manager::admit_resident_reprotect(
            pi as u64,
            process,
            page,
            &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY),
        )?;

        if process_committed_mapping_basic_information(pi as u64, page).is_some() {
            let before = &mut *core::ptr::addr_of_mut!(COMMITTED_MAP_BEFORE);
            let after = &mut *core::ptr::addr_of_mut!(COMMITTED_MAP_AFTER);
            *before = process_committed_mapping_snapshot(pi as u64).ok_or(STATUS_INVALID_HANDLE)?;
            *after = *before;
            let change = after.clear_guard(page)?;
            debug_assert_eq!(change.new_protection, plan.protection);
            let mut new = old;
            new.protect = plan.protection;
            let owned = resident.is_some_and(|record| record.owns_frame);
            let old_rights =
                nt_address_space::resident_backing_protection(old.type_, old.protect, owned);
            let new_rights =
                nt_address_space::resident_backing_protection(new.type_, new.protect, owned);
            if old.type_ == nt_address_space::MEM_IMAGE {
                vm_reprotect_resident_image_page(
                    pi,
                    process,
                    page,
                    old_rights,
                    new_rights,
                    target.pml4,
                )?;
            } else if resident.is_some() {
                vm_reprotect_private_page(
                    pi,
                    process,
                    page,
                    old_rights,
                    new_rights,
                    target.pml4,
                )?;
            }
            assert!(
                process_committed_mapping_replace(pi as u64, after),
                "guard consumption retains its committed mapping owner"
            );
        } else {
            let map = process_vm_region_map_mut(pi).ok_or(STATUS_INVALID_HANDLE)?;
            let after = &mut *core::ptr::addr_of_mut!(VM_MAP_AFTER);
            *after = *map;
            after.protect(page, PAGE_SIZE, plan.protection)?;
            if resident.is_some() {
                vm_reprotect_private_page(
                    pi,
                    process,
                    page,
                    old.protect,
                    plan.protection,
                    target.pml4,
                )?;
            }
            *map = *after;
        }
        if let Some(transition) = transition {
            pagefile
                .commit_protection(transition)
                .expect("serialized guard consumption retains its prepared transition generation");
        }
        Ok(())
    }

    pub(super) unsafe fn probe_copy_output(
        &mut self,
        pi: usize,
        address: u64,
        length: u64,
    ) -> Result<(), u32> {
        probe_write_user_range(
            &mut ProcessWriteProbe { handler: self, pi },
            address,
            length,
            USER_ADDRESS_LIMIT,
        )
    }

    pub(super) unsafe fn probe_copy_scalar<const N: usize>(
        &mut self,
        address: u64,
    ) -> Result<(), u32> {
        let pi = self.pi;
        probe_write_scalar::<N>(
            &mut ProcessWriteProbe { handler: self, pi },
            address,
            USER_ADDRESS_LIMIT,
        )
    }

    pub(super) unsafe fn probe_file_io_output(
        &mut self,
        iosb: u64,
        read_buffer: Option<(u64, u64)>,
    ) -> Result<(), u32> {
        nt_address_space::native_output::probe_file_io_output(
            &mut ProcessWriteProbe::current(self),
            iosb,
            read_buffer,
            USER_ADDRESS_LIMIT,
        )
    }

    unsafe fn probe_copy_count(&mut self, address: u64) -> Result<(), u32> {
        self.probe_copy_scalar::<8>(address)
    }

    pub(crate) unsafe fn copy_read_page(
        &mut self,
        pi: usize,
        address: u64,
        output: &mut [u8],
    ) -> Result<(), u32> {
        read_prepared_page(
            &mut ProcessPageReader { handler: self, pi, mode: PrepareMode::Capture },
            address,
            output,
        )
    }

    /// Copy page-contained bytes from the frame `prepare_copy_page` established.
    unsafe fn copy_prepared_page(
        &mut self,
        pi: usize,
        address: u64,
        output: &mut [u8],
    ) -> Result<(), u32> {
        if address & !(PAGE_SIZE - 1) == KUSER_VA {
            let alias = kuser_page_alias_get(pi);
            if alias == 0 {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            core::ptr::copy_nonoverlapping(
                (alias + address % PAGE_SIZE) as *const u8,
                output.as_mut_ptr(),
                output.len(),
            );
            return Ok(());
        }
        // Residency may change counters or retire COW aliases. Resolve them only afterwards.
        let ctx = self
            .loop_ctx
            .and_then(|ctx| ctx.for_process(pi))
            .ok_or(STATUS_INVALID_HANDLE)?;
        let process = self.capture_process_identity(pi).ok_or(STATUS_INVALID_HANDLE)?;
        if client_copyin_process_mapped_for(
            pi as u64,
            process,
            address,
            output,
            ctx.scratch_base,
        ) {
            Ok(())
        } else {
            Err(STATUS_ACCESS_VIOLATION)
        }
    }

    pub(crate) unsafe fn copy_write_page(&mut self, pi: usize, address: u64, input: &[u8]) -> Result<(), u32> {
        self.copy_write_page_checked(pi, address, input)
            .map_err(MemoryCopyFailure::status)
    }

    unsafe fn copy_write_page_checked(
        &mut self,
        pi: usize,
        address: u64,
        input: &[u8],
    ) -> Result<(), MemoryCopyFailure> {
        if input.is_empty() {
            return Ok(());
        }
        if input.len() as u64 > PAGE_SIZE - address % PAGE_SIZE {
            return Err(MemoryCopyFailure::Retry(STATUS_ACCESS_VIOLATION));
        }
        // The service may already have taken effect, so its output cannot wait for a paging file.
        let named = self.routed_input_pagein.take();
        let prepared =
            self.prepare_copy_page_checked(pi, address, FaultAccess::Write, PrepareMode::Capture);
        let away = self.routed_input_pagein.is_some_and(|input| {
            input.source == nt_syscall::input_pagein::InputPageSource::PagingFile
        });
        if away || named.is_some() {
            self.routed_input_pagein = named;
        }
        if away {
            return crate::service_sec_image::pagefile_work::write(self, pi, address, input)
                .map_err(MemoryCopyFailure::Retry);
        }
        prepared?;
        let ctx = self
            .loop_ctx
            .and_then(|ctx| ctx.for_process(pi))
            .ok_or(MemoryCopyFailure::Retry(STATUS_INVALID_HANDLE))?;
        if crate::img_spawn::client_copyout_mapped_admitted(
            pi as u64,
            address,
            input,
            ctx.scratch_base,
        ) {
            Ok(())
        } else {
            // Admitted physical copy can still meet a retained alias or backing owner.
            Err(MemoryCopyFailure::Retry(STATUS_ACCESS_VIOLATION))
        }
    }

    unsafe fn store_copy_count(&mut self, address: u64, count: u64) {
        if address == 0 {
            return;
        }
        let bytes = count.to_le_bytes();
        let Some(chunks) = nt_address_space::page_chunks(address, bytes.len()) else {
            return;
        };
        let mut offset = 0;
        for chunk in chunks {
            let length = chunk.length;
            if self
                .copy_write_page(
                    self.pi,
                    address + offset as u64,
                    &bytes[offset..offset + length],
                )
                .is_err()
            {
                return;
            }
            offset += length;
        }
    }

    pub(super) unsafe fn nt_copy_virtual_memory(&mut self, args: &[u64], read: bool) -> u32 {
        const PROCESS_VM_READ: u32 = 0x0010;
        const PROCESS_VM_WRITE: u32 = 0x0020;

        let remote = args[1];
        let local = args[2];
        let length = args[3];
        let count_ptr = args[4];
        let valid_range = |base: u64| {
            base.checked_add(length)
                .is_some_and(|end| end <= USER_ADDRESS_LIMIT)
        };
        if !valid_range(remote) || !valid_range(local) {
            return STATUS_ACCESS_VIOLATION;
        }
        if count_ptr != 0 {
            if let Err(status) = self.probe_copy_count(count_ptr) {
                return status;
            }
        }
        if length == 0 {
            self.store_copy_count(count_ptr, 0);
            return 0;
        }
        let required_access = if read {
            PROCESS_VM_READ
        } else {
            PROCESS_VM_WRITE
        };
        let (target_pid, target_pi) =
            match self.resolve_process_for_access(args[0], required_access) {
                Ok(target) => target,
                Err(status) => {
                    self.store_copy_count(count_ptr, 0);
                    return status;
                }
            };
        self.copy_with_process((target_pid, target_pi), remote, local, length, count_ptr, read)
    }

    /// Copy between a buffer of the caller and one of another process, which `read` makes the
    /// source, and store the bytes copied.
    pub(super) unsafe fn copy_with_process(
        &mut self,
        (target_pid, target_pi): (nt_process::ProcessId, usize),
        remote: u64,
        local: u64,
        length: u64,
        count_ptr: u64,
        read: bool,
    ) -> u32 {
        if self.pm.process(target_pid).is_some_and(|process| {
            matches!(
                process.state,
                nt_process::ProcessState::Exiting | nt_process::ProcessState::Terminated
            )
        }) {
            self.store_copy_count(count_ptr, 0);
            return nt_process::STATUS_PROCESS_IS_TERMINATING;
        }
        let (source_pi, source, destination_pi, destination) = if read {
            (target_pi, remote, self.pi, local)
        } else {
            (self.pi, local, target_pi, remote)
        };
        let result = copy_virtual_memory(
            &mut ProcessMemoryCopy {
                handler: self,
                source_pi,
                destination_pi,
            },
            source,
            destination,
            length,
        );
        self.store_copy_count(count_ptr, result.transferred);
        result.status
    }
}
