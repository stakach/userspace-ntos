//! The access a user-mode caller gets to an open file when a driver opens a handle for it.

use super::*;
use nt_process::native_handle::NativeHandleCaller;

/// The file must name a device itself, whose security the I/O manager holds. Any other file's
/// security belongs to its driver, which this path does not ask, so it is refused.
pub(super) unsafe fn authorize(
    caller: NativeHandleCaller,
    file: u64,
    desired_access: u32,
) -> Result<u32, i32> {
    let device = device_opened_directly(file)
        .map_err(|status| status as i32)?
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let (descriptor, target) =
        device_open_security(device, true).map_err(|status| status as i32)?;
    let handler =
        crate::service_sec_image::registered_handler().ok_or(STATUS_DEVICE_NOT_READY)?;
    handler
        .pm
        .capture_native_handle_caller(caller.original_thread(), nt_types::AccessMode::UserMode)
        .and_then(|user| {
            nt_user_host::ps_object_security::authorize_device_open(
                &handler.pm,
                &mut handler.token_store,
                user,
                &descriptor,
                target,
                desired_access,
            )
        })
        .map_err(|status| status as i32)
}
