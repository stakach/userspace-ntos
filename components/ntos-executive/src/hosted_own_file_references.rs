//! References a driver takes on file objects of its own devices, held as references on the File.
//! `IRP_MJ_CLOSE` waits for the last of them, as it does in NT.

use super::*;
use nt_io_manager::{FileReference, HostedDomainIdentity};

struct Row {
    domain: HostedDomainIdentity,
    address: u64,
    reference: FileReference,
}

static mut ROWS: Vec<Row> = Vec::new();

fn rows() -> &'static mut Vec<Row> {
    unsafe { &mut *core::ptr::addr_of_mut!(ROWS) }
}

pub(super) unsafe fn retain(domain: HostedDomainIdentity, address: u64) -> Result<(), i32> {
    let io = io_manager_mut();
    if let Some(row) = find(domain, address) {
        return io
            .retain_file_reference_owned(&mut rows()[row].reference)
            .map_err(|status| status.raw());
    }
    rows().try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let file = io
        .hosted_file_identity_at_address(domain, address)
        .map_err(|status| status.raw())?
        .ok_or(STATUS_INVALID_PARAMETER)?
        .file_id();
    let reference = io.retain_file_reference(file).map_err(|status| status.raw())?;
    rows().push(Row { domain, address, reference });
    Ok(())
}

pub(super) unsafe fn release(domain: HostedDomainIdentity, address: u64) -> Result<(), i32> {
    let index = find(domain, address).ok_or(STATUS_INVALID_PARAMETER)?;
    io_manager_mut()
        .release_file_reference_one(&mut rows()[index].reference)
        .map_err(|status| status.raw())?;
    if !rows()[index].reference.is_held() {
        // The File may close now, and its address then belongs to another.
        rows().swap_remove(index);
    }
    Ok(())
}

fn find(domain: HostedDomainIdentity, address: u64) -> Option<usize> {
    rows().iter().position(|row| row.domain == domain && row.address == address)
}
