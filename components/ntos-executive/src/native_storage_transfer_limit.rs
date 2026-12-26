//! The published native storage route's transfer limit, queried from its port driver.
//!
//! Until the answer is known, native commands keep the size they were proven with:
//! [`UNQUERIED_TRANSFER_SECTORS`]. Once the route is published, one exact
//! `IOCTL_STORAGE_QUERY_PROPERTY(StorageAdapterProperty)` IRP is sent to its disk PDO. Storport's
//! PDO forwards it to the adapter FDO, which reports the miniport's `MaximumTransferLength` and
//! `NumberOfPhysicalBreaks`. The limit is that answer clamped to the executive's own ceiling.
//! A refused query keeps the proven size and is traced; the IRP is owned through its exact
//! terminal and strict ACK, and is never reissued for the same route.

use super::*;
use super::root_device_control::{Progress, RootDeviceControl};
use nt_io_manager::storage_adapter_limit::{
    adapter_property_query, max_transfer_sectors, parse_adapter_descriptor,
    IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_ADAPTER_DESCRIPTOR_QUERY_LEN,
};

/// The command size every native path used before the adapter was asked: one 32-sector batch.
pub(crate) const UNQUERIED_TRANSFER_SECTORS: u32 = 32;
/// The largest command the executive's buffers accept: the async snapshot commit's write buffer.
const EXECUTIVE_TRANSFER_CEILING_SECTORS: u32 = nt_fs::ASYNC_SNAPSHOT_MAX_BATCH_SECTORS;

enum State {
    Asking(RootDeviceControl<STORAGE_ADAPTER_DESCRIPTOR_QUERY_LEN>),
    Known { sectors: u32 },
    Refused,
}

struct Owner {
    route: native_disk_relation::NativeStorageRoute,
    state: State,
}

/// Root-only: driven from the top-level native block service under its guard.
static mut OWNER: Option<Owner> = None;

/// The limit `route`'s adapter reported, once known.
pub(super) fn reported_transfer_sectors(route: native_disk_relation::NativeStorageRoute)
    -> Option<u32>
{
    match unsafe { (*core::ptr::addr_of!(OWNER)).as_ref() } {
        Some(Owner { route: queried, state: State::Known { sectors } }) if *queried == route =>
            Some(*sectors),
        _ => None,
    }
}

/// Sectors one native command on `route` may move.
pub(crate) fn transfer_sectors(route: native_disk_relation::NativeStorageRoute) -> u32 {
    reported_transfer_sectors(route).unwrap_or(UNQUERIED_TRANSFER_SECTORS)
}

/// Sectors for the currently published route, or the proven size when none is published.
pub(crate) fn published_transfer_sectors() -> u32 {
    native_disk_relation::native_storage_route()
        .map_or(UNQUERIED_TRANSFER_SECTORS, transfer_sectors)
}

fn trace(outcome: &[u8], route: native_disk_relation::NativeStorageRoute, status: u32,
    sectors: u32)
{
    print_str(b"[native-disk-transfer] outcome=");
    print_str(outcome);
    print_str(b" pdo=");
    print_u64(route.scsi.pdo.raw());
    print_str(b" status=0x");
    print_hex(status);
    print_str(b" sectors=");
    print_u64(u64::from(sectors));
    print_str(b"\n");
}

/// Advance the query for `route`. Returns 1 when it made progress.
///
/// # Safety
/// Root only, from the outer native block service with its guard held.
pub(super) unsafe fn service(route: native_disk_relation::NativeStorageRoute) -> usize {
    let slot = &mut *core::ptr::addr_of_mut!(OWNER);
    if slot.as_ref().is_none_or(|owner| owner.route != route) {
        // A previous route's IRP is still owned by its retained state; never drop it.
        if slot.as_ref().is_some_and(|owner|
            matches!(&owner.state, State::Asking(query) if query.entered()))
        {
            return 0;
        }
        *slot = Some(Owner {
            route,
            state: State::Asking(RootDeviceControl::new(route.scsi.pdo, IOCTL_STORAGE_QUERY_PROPERTY)),
        });
    }
    let owner = slot.as_mut().expect("transfer-limit owner installed");
    let State::Asking(query) = &mut owner.state else { return 0; };
    match query.advance(&adapter_property_query()) {
        Progress::Waiting => 0,
        Progress::Moved => 1,
        Progress::Answered(answer) => {
            settle(owner, answer.status, &answer.output, answer.information);
            1
        }
        Progress::Refused(status) => {
            trace(b"dispatch-refused", route, status.raw() as u32, UNQUERIED_TRANSFER_SECTORS);
            owner.state = State::Refused;
            1
        }
    }
}

fn settle(owner: &mut Owner, status: nt_status::NtStatus, output: &[u8], information: u64) {
    let route = owner.route;
    if !status.is_success() {
        trace(b"query-refused", route, status.raw() as u32, UNQUERIED_TRANSFER_SECTORS);
        owner.state = State::Refused;
        return;
    }
    match parse_adapter_descriptor(output, information) {
        Ok(limits) => {
            let sectors = max_transfer_sectors(limits, EXECUTIVE_TRANSFER_CEILING_SECTORS);
            trace(b"known", route, 0, sectors);
            owner.state = State::Known { sectors };
        }
        Err(_) => {
            trace(b"descriptor-invalid", route, 0, UNQUERIED_TRANSFER_SECTORS);
            owner.state = State::Refused;
        }
    }
}
