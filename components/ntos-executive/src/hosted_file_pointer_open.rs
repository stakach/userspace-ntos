//! `ObOpenObjectByPointer` on a file object: a new handle to a file the driver already holds.
//!
//! The handle goes into the table of the process the driver is running for, or into System's when
//! a kernel-mode caller asks for a kernel handle. A driver opening on behalf of a user-mode caller
//! gets no more access than that caller may have.

use super::*;
use nt_process::native_handle::{NativeHandleCaller, OBJ_KERNEL_HANDLE};
use nt_types::AccessMode;

const OBJ_INHERIT: u32 = 2;

pub(super) struct Request {
    pub(super) desired_access: u32,
    pub(super) attributes: u32,
    pub(super) mode: AccessMode,
}

pub(super) unsafe fn open(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    address: u64,
    request: Request,
) -> Result<u64, i32> {
    let (_, domain) = hosted_consumer_file_objects::authenticate(ch, reply_cap)?;
    let caller = crate::provider_registry_caller::resolve(ch).map_err(|status| status as i32)?;
    let (file, device) = hosted_consumer_file_objects::file_for_pointer(domain, address)?;
    let (access, attributes) = match request.mode {
        AccessMode::KernelMode => (
            nt_security::kernel_file_access(request.desired_access),
            request.attributes & (OBJ_KERNEL_HANDLE | OBJ_INHERIT),
        ),
        // A user-mode caller cannot be given a kernel handle.
        AccessMode::UserMode => (
            hosted_file_user_access::authorize(caller, file.raw(), request.desired_access)?,
            request.attributes & OBJ_INHERIT,
        ),
    };
    publish(caller, attributes, file.raw(), device.raw(), access).map_err(|status| status as i32)
}

/// The handle becomes visible only once the file counts it.
unsafe fn publish(
    caller: NativeHandleCaller,
    attributes: u32,
    file: u64,
    device: u64,
    access: u32,
) -> Result<u64, u32> {
    use crate::provider_file_handles::{release_handle_reference, with_file_completion};
    use crate::service_sec_image::with_provider_process_manager;

    let mut publication = with_provider_process_manager(|pm| {
        let mut publication = pm.reserve_native_routed_file_handle(caller, attributes)?;
        if let Err(status) = publication.bind(pm, file, device, access) {
            publication.abort(pm)?;
            return Err(status);
        }
        Ok(publication)
    })?;
    if let Err(status) = with_file_completion(|completion| completion.retain_handle(file)) {
        with_provider_process_manager(|pm| publication.abort(pm))?;
        return Err(status);
    }
    let published = with_provider_process_manager(|pm| {
        publication.publish(pm).or_else(|status| {
            publication.abort(pm)?;
            Err(status)
        })
    });
    if published.is_err() {
        release_handle_reference(file);
    }
    published
}
