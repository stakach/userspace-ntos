//! `IRP_MJ_DIRECTORY_CONTROL` on the mounted volume, and its change notification requests.

use super::*;

impl MountedVolumeBackend {
    pub(super) fn directory_control(
        &mut self,
        ctx: DispatchContext<'_>,
        irp: &IrpProjection,
    ) -> Result<DispatchOutcome, NtStatus> {
        match irp.parameters {
            IoParameters::NotifyDirectory(parameters) => self.watch_directory(irp, parameters),
            _ => self.query_directory(ctx, irp),
        }
    }

    fn watch_directory(
        &mut self,
        irp: &IrpProjection,
        parameters: nt_io_manager::DirectoryNotifyParameters,
    ) -> Result<DispatchOutcome, NtStatus> {
        let (context, binding) = self.binding(irp)?;
        if !binding.is_directory {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let file_id = irp.file_id.ok_or(NtStatus::INVALID_PARAMETER)?;
        let record = self.opens.get(context, file_id.raw()).map_err(status)?;
        let installed_path = match binding.directory_open {
            Some(open) => Some(self.directories.get(open).map_err(status)?.volume_relative_path()),
            None => None,
        };
        let source =
            directory_source::capture_directory_source(record.source, record.name, installed_path)
                .map_err(status)?;
        let path = core::str::from_utf8(&source.relative)
            .map_err(|_| status(nt_fs::STATUS_OBJECT_NAME_INVALID))?;
        let mut directory = alloc::string::String::new();
        directory
            .try_reserve_exact(path.len() + 1)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        directory.push('\\');
        directory.push_str(path);
        self.watches
            .begin(irp.irp_id.raw(), file_id.raw(), nt_fs::WatchRequest {
                directory,
                completion_filter: parameters.completion_filter,
                watch_tree: irp.flags.bits() & nt_io_manager::SL_WATCH_TREE != 0,
                buffer_length: parameters.length,
            })
            .map_err(status)?;
        // A change made from now on belongs to this request, so start it before returning.
        self.service_watches();
        Ok(DispatchOutcome::Pending)
    }

    pub(super) fn service_watches(&mut self) -> usize {
        if !self.watches.needs_volume() {
            return 0;
        }
        // An error means the volume is away: the requests stay for the next turn.
        unsafe { crate::writable_fs::advance_directory_watches(&mut self.watches) }.unwrap_or(0)
    }
}
