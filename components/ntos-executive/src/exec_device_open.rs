//! `IopParseDevice`'s access check: an open by absolute path is checked against the security of the
//! device its name resolves to, before any driver sees the request. An open relative to a file was
//! checked when that file was opened.

use super::*;
use crate::access_denial_trace::DeniedObject;
use nt_user_host::ps_object_security::authorize_device_open;

impl ExecNtHandler {
    /// The access an open of `name` carries on with. `resolved` is the device and the rest of the
    /// path; a name that resolved to no device has nothing to check and fails later as it did.
    pub(super) fn authorize_absolute_file_open(
        &mut self,
        resolved: Option<&Result<(u64, alloc::vec::Vec<u16>), u32>>,
        name: &[u16],
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<u32, u32> {
        match resolved {
            Some(Ok((device, rest))) => self.authorize_named_device_open(
                *device, rest.is_empty(), name, desired_access, previous_mode,
            ),
            Some(Err(_)) => Ok(desired_access),
            // The pipe device's own names are recognized without a lookup.
            None => match driver_launch::device_id_by_name("\\Device\\NamedPipe") {
                Some(device) => self.authorize_named_device_open(
                    device,
                    Self::is_named_pipe_root_path(name) && name.last() != Some(&(b'\\' as u16)),
                    name,
                    desired_access,
                    previous_mode,
                ),
                None => Ok(desired_access),
            },
        }
    }

    fn authorize_named_device_open(
        &mut self,
        device: u64,
        device_itself: bool,
        name: &[u16],
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<u32, u32> {
        if previous_mode == nt_syscall::ProcessorMode::KernelMode {
            return Ok(desired_access);
        }
        let caller = self.native_handle_caller(previous_mode)?;
        let (descriptor, target) = driver_launch::device_open_security(device, device_itself)?;
        let result = authorize_device_open(
            &self.pm, &mut self.token_store, caller, &descriptor, target, desired_access,
        );
        if let Err(status) = result {
            self.trace_access_denied(
                DeniedObject::Device, name.iter().copied(), desired_access, 0, status,
            );
        }
        result
    }
}
