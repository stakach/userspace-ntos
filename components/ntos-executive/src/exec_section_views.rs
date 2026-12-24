//! `NtMapViewOfSection` and `NtUnmapViewOfSection`: route a view to its image, generic data or
//! registry-image owner.

use super::*;

impl ExecNtHandler {
    /// NtMapViewOfSection captured args: SectionHandle=args[0], ProcessHandle=args[1],
    /// *BaseAddress=args[2], ZeroBits=args[3], CommitSize=args[4],
    /// *SectionOffset=args[5], *ViewSize=args[6], InheritDisposition=args[7],
    /// AllocationType=args[8], Win32Protect=args[9].
    /// Map a registry DLL SEC_IMAGE at its fixed registry base, a generic data/pagefile
    /// section into an access-checked target process, or the named NLS section into CSRSS.
    /// The common fault router materialises generic section pages and preserves shared frame
    /// identity across every mapped process view.
    pub(super) unsafe fn nt_map_view_of_section(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;
        match self.map_native_image_section_view(args, previous_mode) {
            Ok(Some(status)) => return status,
            Ok(None) => {}
            Err(status) => return status,
        }
        let ctx = self.loop_ctx.unwrap();
        let reg = &mut *ctx.reg;
        let dll_pes = ctx.dll_pes();
        let pml4 = ctx.pml4;
        let sect = args[0];
        if let Some(i) = reg.index_for_section(self.pi, sect) {
            // Reserve every 2 MiB PT window touched by this DLL's compact VA range. Compact
            // neighbors may share a PT and large images may span several.
            if let Some(cpe) = dll_pes[i].as_ref() {
                let dbase = reg.base(i);
                // PER-PROCESS PD/PT reservation: the DLL's fixed base is the same in every
                // process, but each VSpace needs its own page tables. csrss and winlogon load
                // an overlapping DLL set at identical bases into distinct VSpaces, so gate the
                // reservation on this process's bitmask, not any other process's image view.
                let pi = self.pi;
                let target_pid = match self.pm_pid_for_pi(pi) {
                    Some(pid) => pid,
                    None => return nt_process::STATUS_INVALID_HANDLE,
                };
                if let Err(status) = user_image_paging::ensure_process_user_paging_parents(
                    self, pi, DLL_ARENA_START, pml4,
                ) { return status; }
                if let Some(pt_range) = reg.page_table_range(i) {
                    for pt_index in pt_range {
                        let pt_va = DLL_ARENA_START
                            + pt_index as u64 * nt_dll_registry::PAGE_TABLE_SPAN;
                        if let Err(status) =
                            ensure_process_user_page_table(self, pi, pt_va, pml4)
                        {
                            return status;
                        }
                    }
                }
                // Paging structures are separate committed resources and are published
                // first. Prepare the image write-copy charge only after their exact MM/Ps
                // charges have advanced the process accounting generation.
                let prepared_commit = match self.prepare_process_commit_charge(
                    target_pid,
                    pi,
                    img_spawn::image_writecopy_commit_bytes(cpe),
                ) {
                    Ok(prepared) => prepared,
                    Err(status) => return status,
                };
                let ext = image_extent(cpe);
                reg.set_mapped(self.pi, i);
                if !img_spawn::register_image_committed_mappings(self.pi as u64, cpe, dbase)
                {
                    let _ = reg.clear_mapped(self.pi, i);
                    return nt_address_space::STATUS_INSUFFICIENT_RESOURCES;
                }
                self.commit_process_commit_charge(prepared_commit);
                // Checked copyout can enter image residency, which reads this registry.
                let reg = &*ctx.reg;
                if !self.user_memory_write(
                    SyscallUserMemory::CurrentProcess,
                    args[2],
                    &dbase.to_le_bytes(),
                ) {
                    return STATUS_ACCESS_VIOLATION;
                }
                let vs_ptr = args[6];
                if vs_ptr != 0 {
                    if !self.user_memory_write(
                        SyscallUserMemory::CurrentProcess,
                        vs_ptr,
                        &ext.to_le_bytes(),
                    ) {
                        return STATUS_ACCESS_VIOLATION;
                    }
                }
                if !self.current_process_is_winlogon() {
                    print_str(b"[ntos-exec] NtMapViewOfSection ");
                    print_str(reg.name(i));
                    print_str(b" -> base 0x");
                    print_hex(dbase as u32);
                    print_str(b"\n");
                }
                loader_trace_record(
                    self.pi,
                    LoaderOp::MapViewOfSection,
                    0,
                    Some(i),
                    sect,
                    dbase,
                    b"",
                );
                // ★ `DbgkMapViewOfSection` — THE image-view chokepoint. This branch is the
                // one place a SEC_IMAGE view genuinely becomes mapped for a hosted process
                // (the anonymous CSR section + the named NLS section below are data views
                // and deliberately do NOT report, matching `Section->u.Flags.Image`). The
                // `DebugInfo*` pair is `RtlImageNtHeader(BaseOfDll)->FileHeader`'s COFF
                // symbol-table fields; the name pointer is the mapping thread's
                // `NtTib.ArbitraryUserPointer`. With no debugger the call returns on its
                // first line.
                if self.pm.debug_object_count() != 0 {
                    let dbg_file = reg.file_handle(self.pi, i);
                    let dbg_info = cpe.debug_info();
                    self.dbgk_module_load(
                        self.pi,
                        dbase,
                        dbg_file,
                        dbg_info,
                        SMSS_TEB_VA + 0x28,
                    );
                }
                0
            } else {
                loader_trace_record(
                    self.pi,
                    LoaderOp::MapViewOfSection,
                    STATUS_INVALID_IMAGE_FORMAT,
                    Some(i),
                    sect,
                    0,
                    b"",
                );
                STATUS_INVALID_IMAGE_FORMAT
            }
        } else {
            const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
            const PROCESS_VM_OPERATION: u32 = 0x0008;
            let caller = match self.native_handle_caller(previous_mode) {
                Ok(caller) => caller,
                Err(status) => return status,
            };
            let section_handle = match self.pm.lookup_native_section_handle(caller, sect) {
                Ok(section) => section,
                Err(status) => {
                    loader_trace_record(
                        self.pi, LoaderOp::MapViewOfSection, status, None, sect, 0, b"",
                    );
                    return status;
                }
            };
            let section_index = section_handle.section() as usize;
            let Some(section) = (&*ctx.generic_sections).section(section_index) else {
                return nt_process::STATUS_INVALID_HANDLE;
            };
            let win32_protect = nt_ulong_arg(args[9]);
            let view_protection = if win32_protect == 0 {
                section.protection
            } else {
                win32_protect
            };
            if let Err(status) = nt_memory_manager::section_view_access::check_section_view_access(
                section.protection,
                view_protection,
                section_handle.granted_access(),
                caller.mode(),
            ) {
                return status;
            }
            let (_target_pid, target_pi) =
                match self.resolve_process_for_access(args[1], PROCESS_VM_OPERATION) {
                    Ok(target) => target,
                    Err(status) => return status,
                };
            let base_ptr = args[2];
            let view_size_ptr = args[6];
            if base_ptr == 0
                || view_size_ptr == 0
                || !self.probe_user_output(base_ptr, 8)
                || !self.probe_user_output(view_size_ptr, 8)
            {
                return STATUS_ACCESS_VIOLATION;
            }
            let base_in = match self.capture_user_u64(base_ptr) {
                Ok(base) => base,
                Err(status) => return status,
            };
            let view_size_in = match self.capture_user_u64(view_size_ptr) {
                Ok(size) => size,
                Err(status) => return status,
            };
            let section_offset_ptr = args[5];
            let mut section_offset = 0u64;
            if section_offset_ptr != 0 {
                section_offset = match self.capture_user_u64(section_offset_ptr) {
                    Ok(offset) => offset,
                    Err(status) => return status,
                };
            }
            let allocation_type = nt_ulong_arg(args[8]);
            if self.pending_section_view_rollbacks.try_reserve(1).is_err() {
                return nt_address_space::STATUS_INSUFFICIENT_RESOURCES;
            }
            let mapped = match self.map_generic_section_view_internal(
                section_index,
                target_pi,
                base_in,
                view_size_in,
                section_offset,
                args[3],
                allocation_type,
                win32_protect,
            ) {
                Ok(mapped) => mapped,
                Err(status) => return status,
            };
            let mapped_base = mapped.base;
            let mapped_size = mapped.size;
            if !self.xas_write_u64(base_ptr, mapped_base)
                || !self.xas_write_u64(view_size_ptr, mapped_size)
            {
                self.rollback_or_defer_generic_section_view(mapped);
                return STATUS_ACCESS_VIOLATION;
            }
            print_str(b"[section] map generic owner-pi=");
            print_u64(self.pi as u64);
            print_str(b" target-pi=");
            print_u64(target_pi as u64);
            print_str(b" handle=0x");
            print_hex(sect as u32);
            print_str(b" base=0x");
            print_hex((mapped_base >> 32) as u32);
            print_hex(mapped_base as u32);
            print_str(b" size=0x");
            print_hex((mapped_size >> 32) as u32);
            print_hex(mapped_size as u32);
            print_str(b" off=0x");
            print_hex((section_offset >> 32) as u32);
            print_hex(section_offset as u32);
            print_str(b"\n");
            loader_trace_record(
                self.pi,
                LoaderOp::MapViewOfSection,
                0,
                None,
                sect,
                mapped_base,
                b"",
            );
            0
        }
    }

    /// NtUnmapViewOfSection(ProcessHandle, BaseAddress).
    pub(super) unsafe fn nt_unmap_view_of_section(&mut self, process: u64, base: u64) -> u32 {
        const PROCESS_VM_OPERATION: u32 = 0x0008;
        const STATUS_NOT_MAPPED_VIEW: u32 = 0xC000_0019;
        if base > 0x0000_07ff_fffe_ffff {
            return STATUS_NOT_MAPPED_VIEW;
        }
        let (target_pid, target_pi) =
            match self.resolve_process_for_access(process, PROCESS_VM_OPERATION) {
                Ok(target) => target,
                Err(status) => return status,
            };
        match self.unmap_native_image_view(target_pi, base) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(status) => return status,
        }
        match self.unmap_generic_section_view_for_target(target_pid, target_pi, base, None) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(status) => return status,
        }
        if let Some(ctx) = self.loop_ctx {
            let reg = &mut *ctx.reg;
            if let Some((slot, _)) = reg.dll_for_page(target_pi, base) {
                let Some(dll) = reg.get(slot) else {
                    return STATUS_NOT_MAPPED_VIEW;
                };
                let (image_base, image_size) = (dll.base, dll.image_size);
                let allocation =
                    process_committed_image_allocation(target_pi as u64, image_base);
                if let Err(status) = hosted_thread_memory_access(target_pi as u64, image_base, image_size as u64) {
                    return status;
                }
                if let Some(allocation) = allocation {
                    let Some(size) = allocation.allocation_end.checked_sub(allocation.allocation_base) else {
                        return nt_address_space::STATUS_INVALID_PARAMETER;
                    };
                    if let Err(status) = hosted_thread_memory_access(target_pi as u64, allocation.allocation_base, size) {
                        return status;
                    }
                }
                if self.secured_virtual_memory.conflicts_with_delete(
                    u64::from(target_pid),
                    image_base,
                    image_size,
                ) {
                    return nt_address_space::STATUS_INVALID_PAGE_PROTECTION;
                }
                let image_commit =
                    process_committed_allocation_commit_bytes(target_pi as u64, image_base)
                        .unwrap_or(0);
                if image_commit != 0 {
                    if let Err(status) =
                        self.ensure_process_commit_owner(target_pid, target_pi)
                    {
                        self.drain_job_notifications();
                        return status;
                    }
                }
                let Some(target_process) = self.capture_process_identity(target_pi) else {
                    return nt_process::STATUS_INVALID_HANDLE;
                };
                if let Some(allocation) = allocation {
                    let _ = vm_page_lock_retire_range(
                        target_pi as u64,
                        allocation.allocation_base,
                        allocation
                            .allocation_end
                            .saturating_sub(allocation.allocation_base),
                    );
                    if let Err(status) = vm_unmap_shared_image_mapping_range(
                        target_pi,
                        target_process,
                        allocation.allocation_base,
                        allocation.allocation_end,
                        self,
                    ) {
                        return status;
                    }
                }
                if reg.clear_mapped(target_pi, slot) {
                    let _ = process_committed_mapping_unregister_allocation(
                        target_pi as u64,
                        image_base,
                    );
                    self.release_process_commit(target_pid, image_commit);
                    self.dbgk_module_unload(target_pi, image_base);
                    return 0;
                }
            }
        }
        STATUS_NOT_MAPPED_VIEW
    }
}
