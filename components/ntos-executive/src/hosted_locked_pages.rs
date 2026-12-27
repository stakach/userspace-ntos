//! Pages of a caller that a driver has locked with `MmProbeAndLockPages`.
//!
//! The driver sees them at system addresses of its own until it unlocks them, in every thread and
//! after the request's dispatch has returned. The frames stay in memory for that time, whatever
//! the caller does with its own pages: see [`nt_mdl::page_lock`].
//!
//! Whoever gives up a frame revokes its capability, which also removes the mappings made here.
//! The frame then arrives in [`adopt`], which maps it again before any driver runs.

use super::*;
use nt_executive_layout::component::LOCKED_PAGES;
use nt_mdl::page_lock::{FrameLockLedger, LockedMapping, LockedPage, PageLockError};
use nt_mdl::MdlKey;
use nt_user_host::client_alias_window::WindowOwner;

static mut LEDGER: FrameLockLedger = FrameLockLedger::new();

unsafe fn ledger() -> &'static mut FrameLockLedger {
    &mut *core::ptr::addr_of_mut!(LEDGER)
}

/// Why the pages are not locked.
pub(super) enum Refusal {
    /// A page is not in memory, or its rules do not allow the access. The driver's own access to
    /// it decides which.
    Touch,
    Status(u32),
}

fn status(error: PageLockError) -> u32 {
    match error {
        PageLockError::InsufficientResources => nt_address_space::STATUS_INSUFFICIENT_RESOURCES,
        _ => nt_address_space::STATUS_INVALID_PARAMETER,
    }
}

fn checked(label: u64) -> Result<(), u32> {
    if label == 0 { Ok(()) } else { Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES) }
}

fn domain_of(mdl: MdlKey) -> HostedDomainIdentity {
    HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId(mdl.domain_id),
        cookie: mdl.domain_cookie,
    }
}

/// Map the frame of `source` where the driver sees the page. The alias slot is empty.
unsafe fn map(mapping: LockedMapping, source: u64) -> Result<(), u32> {
    let domain = domain_of(mapping.mdl);
    let pml4 = hosted_domain_pml4(domain).ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    checked(copy_cap_into_r(source, mapping.alias))?;
    if !ensure_paging(mapping.address, pml4, domain) {
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }
    let rights = if mapping.writable { RW_NX } else { RO_NX };
    checked(page_map_r(mapping.alias, mapping.address, rights, pml4))
}

unsafe fn lock_page(
    mdl: MdlKey,
    client: WindowOwner,
    page: u64,
    writable: bool,
) -> Result<u64, Refusal> {
    let source = crate::win32k_glue::driver_window::frame(client, page, writable)
        .map_err(|_| Refusal::Touch)?
        .ok_or(Refusal::Touch)?;
    let physical = get_frame_paddr_checked(source)
        .map_err(|_| Refusal::Status(nt_address_space::STATUS_INVALID_PARAMETER))?;
    let alias = try_alloc_slot()
        .ok_or(Refusal::Status(nt_address_space::STATUS_INSUFFICIENT_RESOURCES))?;
    let address = match ledger().hold(mdl, LockedPage { physical, alias }) {
        Ok(address) => address,
        Err(error) => {
            let _ = root_slot_recycle::publish_unretyped(alias);
            return Err(Refusal::Status(status(error)));
        }
    };
    map(LockedMapping { mdl, address, alias, writable }, source).map_err(Refusal::Status)?;
    Ok(physical)
}

/// Lock the pages of `client` that hold `length` bytes from `address`, and report the page frame
/// number of each. Returns the system address of the first byte. A refusal leaves nothing locked.
pub(super) unsafe fn lock(
    mdl: MdlKey,
    client: WindowOwner,
    address: u64,
    length: u32,
    writable: bool,
    mut write_pfn: impl FnMut(u64, u64),
) -> Result<u64, Refusal> {
    let pages = nt_mdl::pfn::span_pages(address, length)
        .filter(|_| {
            address >= 0x10000
                && address
                    .checked_add(u64::from(length))
                    .is_some_and(|end| end <= crate::USER_ADDRESS_LIMIT)
        })
        .ok_or(Refusal::Status(nt_address_space::STATUS_ACCESS_VIOLATION))?;
    let base = {
        let _durable = allocator::enter_durable();
        ledger()
            .begin(mdl, LOCKED_PAGES.base..LOCKED_PAGES.end(), pages, writable)
            .map_err(|error| Refusal::Status(status(error)))?
    };
    for index in 0..pages {
        match lock_page(mdl, client, (address & !0xfff) + index * 0x1000, writable) {
            Ok(physical) => write_pfn(index, physical >> 12),
            Err(refusal) => {
                return Err(match release(mdl) {
                    Ok(_) => refusal,
                    Err(status) => Refusal::Status(status),
                });
            }
        }
    }
    Ok(base + (address & 0xfff))
}

/// The system address of a locked MDL, for a buffer at `address` of its caller.
pub(super) unsafe fn system_address(mdl: MdlKey, address: u64) -> Option<u64> {
    ledger().base(mdl).map(|base| base + (address & 0xfff))
}

/// Copy between root and `length` bytes of a driver's locked buffer. `copy` gets root's address of
/// each part, its place in the buffer and its length. `false` unless `address` is in one locked
/// buffer of the driver that allows the access.
pub(super) unsafe fn transfer(
    domain: HostedDomainIdentity,
    address: u64,
    length: usize,
    write: bool,
    mut copy: impl FnMut(u64, usize, usize),
) -> bool {
    let Some(mut parts) =
        ledger().parts(domain.domain_id.raw(), domain.cookie, address, length, write)
    else {
        return false;
    };
    parts.all(|part| {
        let bytes = part.within.len();
        temporary_frame_alias::with_scratch_range(
            part.alias,
            crate::SMSS_SCRATCH_BASE,
            part.within,
            write,
            |exec| copy(exec, part.offset, bytes),
        )
        .is_ok()
    })
}

/// Undo the lock of an MDL. `Ok(false)` when it has none. A page that cannot be unmapped stays
/// locked, and so does the rest of the MDL.
pub(super) unsafe fn release(mdl: MdlKey) -> Result<bool, u32> {
    if ledger().base(mdl).is_none() {
        return Ok(false);
    }
    while let Some(page) = ledger().last_page(mdl) {
        checked(cnode_delete_r(page.alias))?;
        let _ = root_slot_recycle::publish_unretyped(page.alias);
        if let Some(frame) = ledger().drop_last(mdl).map_err(status)? {
            recycle(frame);
        }
    }
    ledger().end(mdl).map_err(status)?;
    Ok(true)
}

/// The last driver is done with a frame that its owner gave up before.
unsafe fn recycle(frame: u64) {
    if let Err(status) = frame_recycle::prepare(frame).and_then(|()| frame_recycle::publish(frame)) {
        print_str(b"[locked-pages] frame not recycled cap=0x");
        print_hex_u64(frame);
        print_str(b" status=0x");
        print_hex(status);
        print_str(b"\n");
    }
}

/// A driver's address space goes away. Returns the number of MDLs that are still locked.
pub(super) unsafe fn release_domain(domain: HostedDomainIdentity) -> u64 {
    while let Some(mdl) = ledger().first_of_domain(domain.domain_id.raw(), domain.cookie) {
        if release(mdl).is_err() {
            return 1;
        }
    }
    0
}

/// Whether a driver has locked the frame, so that it must keep its contents and stay in memory.
pub(crate) unsafe fn holds(frame: u64) -> bool {
    !ledger().is_empty()
        && get_frame_paddr_checked(frame).is_ok_and(|physical| ledger().is_locked(physical))
}

/// The owner of a frame gives it up. `Ok(true)` when a driver still uses it: the frame is kept
/// here and must not be recycled.
pub(crate) unsafe fn adopt(frame: u64) -> Result<bool, u32> {
    if ledger().is_empty() {
        return Ok(false);
    }
    let physical = get_frame_paddr_checked(frame)
        .map_err(|_| nt_address_space::STATUS_INVALID_PARAMETER)?;
    if !ledger().adopt(physical, frame).map_err(status)? {
        return Ok(false);
    }
    for mapping in ledger().mappings(physical) {
        let result = checked(cnode_delete_r(mapping.alias)).and_then(|()| map(mapping, frame));
        if let Err(status) = result {
            print_str(b"[locked-pages] not mapped again address=0x");
            print_hex_u64(mapping.address);
            print_str(b" status=0x");
            print_hex(status);
            print_str(b"\n");
        }
    }
    Ok(true)
}

/// A driver faulted on a page that was not mapped at `address`. A frame that changes hands is
/// unmapped for a moment, and the driver can run on another processor meanwhile.
pub(crate) unsafe fn mapped_again(pml4: u64, address: u64) -> bool {
    if !(LOCKED_PAGES.base..LOCKED_PAGES.end()).contains(&address) {
        return false;
    }
    let Some(domain) = hosted_domain_identity_for_pml4(pml4) else {
        return false;
    };
    let Some((mapping, physical)) =
        ledger().mapping_at(domain.domain_id.raw(), domain.cookie, address)
    else {
        return false;
    };
    ledger().adopted(physical).is_some_and(|frame| {
        checked(cnode_delete_r(mapping.alias)).and_then(|()| map(mapping, frame)).is_ok()
    })
}
