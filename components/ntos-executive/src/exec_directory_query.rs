//! Native directory enumeration over the executive's canonical object namespace.

use super::*;
use nt_object_manager::directory::pack_directory_entries;

impl ExecNtHandler {
    pub(crate) fn snapshot_provider_directory_entries(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        handle: u64,
    ) -> Result<alloc::vec::Vec<(nt_types::UnicodeString, nt_types::UnicodeString)>, u32> {
        let identity = self.pm.lookup_native_object_directory_handle(
            caller,
            handle,
            DIRECTORY_QUERY_ACCESS,
        )?;
        let dir_idx = self.directory_namespace_index_for_identity(identity)?;
        self.snapshot_directory_entries(dir_idx)
    }

    fn snapshot_directory_entries(
        &mut self,
        dir_idx: usize,
    ) -> Result<alloc::vec::Vec<(nt_types::UnicodeString, nt_types::UnicodeString)>, u32> {
        self.follow_driver_links();
        let io_objects = self.directory_io_objects(dir_idx)?;
        let mut entries = alloc::vec::Vec::new();
        entries
            .try_reserve(self.obj_ns.len() + io_objects.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        for entry in self
            .obj_ns
            .iter()
            .filter(|entry| entry.is_live() && entry.parent == dir_idx)
        {
            let type_name = match entry.kind {
                OBJ_KIND_DIRECTORY => "Directory",
                OBJ_KIND_EVENT => "Event",
                OBJ_KIND_SYMBOLIC_LINK => "SymbolicLink",
                OBJ_KIND_SEMAPHORE => "Semaphore",
                OBJ_KIND_MUTANT => "Mutant",
                OBJ_KIND_LPC_PORT => "Port",
                OBJ_KIND_TIMER => "Timer",
                OBJ_KIND_IO_COMPLETION => "IoCompletion",
                OBJ_KIND_JOB => "Job",
                OBJ_KIND_DEBUG_OBJECT => "DebugObject",
                OBJ_KIND_TOKEN => "Token",
                _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            };
            let mut name = alloc::vec::Vec::new();
            name.try_reserve_exact(entry.name().len())
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            name.extend(entry.name().iter().map(|byte| u16::from(*byte)));
            entries.push((
                nt_types::UnicodeString::from_owned_units(name),
                nt_types::UnicodeString::try_from_str(type_name)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?,
            ));
        }
        for (name, type_name) in io_objects {
            entries.push((
                name,
                nt_types::UnicodeString::try_from_str(type_name)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?,
            ));
        }
        Ok(entries)
    }

    /// The driver and device objects of a directory. The I/O manager keeps them.
    fn directory_io_objects(
        &self,
        dir_idx: usize,
    ) -> Result<alloc::vec::Vec<(nt_types::UnicodeString, &'static str)>, u32> {
        let mut path = [0u8; NAMED_OBJECT_PATH_CAP];
        let length = self
            .object_namespace_path_exact(dir_idx, &mut path)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let path = core::str::from_utf8(&path[..length])
            .map_err(|_| nt_fs::STATUS_OBJECT_NAME_INVALID)?;
        let path = nt_types::NtPath::parse_str(path).map_err(|status| status.raw() as u32)?;
        unsafe { driver_launch::io_manager_mut() }
            .directory_objects(&path)
            .map_err(|status| status.raw() as u32)
    }

    pub(super) unsafe fn nt_query_directory_object(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
    ) -> u32 {
        SERVICES_QUERY_DIR_OBJECT.fetch_add(1, Ordering::Relaxed);
        let dir_handle = args[0];
        let buffer = args[1];
        let length = nt_ulong_arg(args[2]) as usize;
        let single = nt_boolean_arg(args[3]);
        let restart = nt_boolean_arg(args[4]);
        let context_ptr = args[5];
        let return_length_ptr = args[6];

        let caller = match self.native_handle_caller(ctx.previous_mode) {
            Ok(caller) => caller,
            Err(status) => return status,
        };
        let identity = match self.pm.lookup_native_object_directory_handle(
            caller,
            dir_handle,
            DIRECTORY_QUERY_ACCESS,
        ) {
            Ok(identity) => identity,
            Err(status) => return status,
        };
        let dir_idx = match self.directory_namespace_index_for_identity(identity) {
            Ok(index) => index,
            Err(status) => return status,
        };

        if length != 0 {
            if buffer & 1 != 0 {
                return STATUS_DATATYPE_MISALIGNMENT;
            }
            if let Err(status) = self.probe_copy_output(self.pi, buffer, length as u64) {
                return status;
            }
        }
        if context_ptr == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        if context_ptr & 3 != 0 {
            return STATUS_DATATYPE_MISALIGNMENT;
        }
        if let Err(status) = self.probe_copy_scalar::<4>(context_ptr) {
            return status;
        }
        if return_length_ptr != 0 {
            if return_length_ptr & 3 != 0 {
                return STATUS_DATATYPE_MISALIGNMENT;
            }
            if let Err(status) = self.probe_copy_scalar::<4>(return_length_ptr) {
                return status;
            }
        }
        let context = if restart {
            0
        } else {
            match self.capture_user_u32(context_ptr) {
                Ok(context) => context,
                Err(status) => return status,
            }
        };

        let _transient = allocator::enter_transient();
        let entries = match self.snapshot_directory_entries(dir_idx) {
            Ok(entries) => entries,
            Err(status) => return status,
        };

        let Some(max_length) = entries.iter().try_fold(32usize, |total, (name, ty)| {
            total
                .checked_add(32)?
                .checked_add(name.len().checked_mul(2)?)?
                .checked_add(ty.len().checked_mul(2)?)?
                .checked_add(4)
        }) else {
            return STATUS_INVALID_PARAMETER;
        };
        let output_length = length.min(max_length);
        let mut output = alloc::vec::Vec::new();
        if output.try_reserve_exact(output_length).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        output.resize(output_length, 0);
        let packed =
            match pack_directory_entries(&entries, context, restart, single, buffer, &mut output) {
                Ok(packed) => packed,
                Err(status) => return status.raw() as u32,
            };
        if packed.written != 0
            && !self.xas_try_write_buf(buffer, &output[..packed.written as usize])
        {
            return STATUS_ACCESS_VIOLATION;
        }
        if packed.status.is_success()
            && !self.xas_try_write_buf(context_ptr, &packed.context.to_le_bytes())
        {
            return STATUS_ACCESS_VIOLATION;
        }
        if return_length_ptr != 0
            && !self.xas_try_write_buf(return_length_ptr, &packed.return_length.to_le_bytes())
        {
            return STATUS_ACCESS_VIOLATION;
        }
        packed.status.raw() as u32
    }
}
