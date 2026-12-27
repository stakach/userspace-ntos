//! The pages of its caller that a driver's address space has mapped.
//!
//! A driver runs a request in the context of the thread that made it, so it may touch that
//! process's memory. Each driver has an address space of its own; a page of the caller is mapped
//! into it when the driver first touches it. A window belongs to one caller, and it is emptied
//! whenever a lane enters or leaves the driver: the lane that runs next takes its faults again.
//! For the same reason any page may be dropped at any time.

use super::*;
use nt_io_manager::HostedDomainIdentity;

struct Window {
    owner: WindowOwner,
    mappings: Vec<Mapping>,
}

static mut WINDOWS: Vec<Window> = Vec::new();

/// [`Backend`] with the page tables of a driver's address space.
struct DriverBackend {
    alias: Backend,
    domain: Option<HostedDomainIdentity>,
}

impl DriverBackend {
    fn retiring(page: u64) -> Self {
        Self { alias: Backend { page, pml4: 0, source: 0 }, domain: None }
    }
}

impl AliasRetirementIo for DriverBackend {
    fn unmap(&mut self, cap: u64) -> Result<(), u32> {
        self.alias.unmap(cap)
    }
    fn delete(&mut self, cap: u64) -> Result<(), u32> {
        self.alias.delete(cap)
    }
    fn recycle_slot(&mut self, slot: u64) -> Result<(), u32> {
        self.alias.recycle_slot(slot)
    }
    fn recycle_unretyped_slot(&mut self, slot: u64) -> Result<(), u32> {
        self.alias.recycle_unretyped_slot(slot)
    }
}

impl AliasTransitionIo for DriverBackend {
    fn copy(&mut self) -> (u64, u32) {
        self.alias.copy()
    }
    fn map(&mut self, cap: u64, rights: u64) -> Result<(), u32> {
        let Backend { page, pml4, .. } = self.alias;
        let domain = self.domain.ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
        unsafe {
            if !crate::driver_launch::ensure_paging(page, pml4, domain) {
                return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
            }
            checked(page_map_r(cap, page, rights, pml4))
        }
    }
}

unsafe fn windows() -> &'static mut Vec<Window> {
    &mut *core::ptr::addr_of_mut!(WINDOWS)
}

/// Unmap every page. A page that cannot be retired stays recorded, and keeps the window from
/// another caller.
fn empty(window: &mut Window) -> Result<(), u32> {
    while let Some(mapping) = window.mappings.last_mut() {
        let page = mapping.page();
        mapping.retire(&mut DriverBackend::retiring(page))?;
        window.mappings.pop();
    }
    Ok(())
}

unsafe fn empty_where(selects: impl Fn(&WindowOwner) -> bool) -> Result<(), u32> {
    let windows = windows();
    let mut index = 0;
    while index < windows.len() {
        if selects(&windows[index].owner) {
            empty(&mut windows[index])?;
            windows.swap_remove(index);
        } else {
            index += 1;
        }
    }
    Ok(())
}

/// A lane enters or leaves the driver with this address space.
pub(crate) unsafe fn clear(pml4: u64) {
    if let Err(status) = empty_where(|owner| owner.vspace == pml4) {
        print_str(b"[driver-client-window] not emptied pml4=");
        print_hex_u64(pml4);
        print_str(b" status=");
        print_hex_u64(u64::from(status));
        print_str(b"\n");
    }
}

/// A lane is about to run whose driver is not known yet.
pub(crate) unsafe fn clear_all() {
    let _ = empty_where(|_| true);
}

/// The process is going away, or a thread's memory in it.
pub(super) unsafe fn detach_process(pi: usize) -> Result<(), u32> {
    empty_where(|owner| owner.pi == pi)
}

/// The client's page is about to change or to be freed.
pub(super) unsafe fn detach_page(pi: u64, page: u64) -> Result<(), u32> {
    for window in windows().iter_mut().filter(|window| window.owner.pi as u64 == pi) {
        let Some(index) = window.mappings.iter().position(|mapping| mapping.page() == page) else {
            continue;
        };
        window.mappings[index].retire(&mut DriverBackend::retiring(page))?;
        window.mappings.swap_remove(index);
    }
    Ok(())
}

pub(super) unsafe fn owns_cap(cap: u64) -> bool {
    windows().iter().flat_map(|window| &window.mappings)
        .flat_map(|mapping| mapping.snapshot().capabilities())
        .any(|owned| owned == cap)
}

unsafe fn find(owner: WindowOwner, page: u64) -> Option<&'static Mapping> {
    windows().iter().find(|window| window.owner == owner)?
        .mappings.iter().find(|mapping| mapping.page() == page)
}

pub(crate) unsafe fn is_mapped(owner: WindowOwner, page: u64) -> bool {
    find(owner, page).is_some_and(|mapping| mapping.live().is_some())
}

/// The frame of the client's page, brought in for this access by the client's own rules. `None`
/// when the client has no such page, or may only read it and the access is a write.
pub(crate) unsafe fn frame(owner: WindowOwner, page: u64, write: bool) -> Result<Option<u64>, u32> {
    if !owner.is_valid() || page & 0xfff != 0 {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    hosted_thread_memory_access(owner.pi as u64, page, 4096)?;
    Ok(match client_page_source::select(owner, page, write, false)? {
        ClientPage::Frame { cap, rights } if !write || rights == RW_NX => Some(cap),
        _ => None,
    })
}

/// Map `page` of `owner` for an access its driver made, by the client's own rules. `Ok(false)`
/// when the client has no such page.
pub(crate) unsafe fn map(owner: WindowOwner, page: u64, write: bool) -> Result<bool, u32> {
    if !owner.is_valid() || page & 0xfff != 0 {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    hosted_thread_memory_access(owner.pi as u64, page, 4096)?;
    empty_where(|other| other.vspace == owner.vspace && *other != owner)?;
    // Selection can take pages out of the window, so nothing of it is borrowed here.
    let (source, rights) = match client_page_source::select(owner, page, write, is_mapped(owner, page))? {
        ClientPage::Missing => return Ok(false),
        ClientPage::Mapped => return Ok(true),
        ClientPage::Frame { cap, rights } => (cap, rights),
    };
    hosted_thread_memory_access(owner.pi as u64, page, 4096)?;
    let _durable = allocator::enter_durable();
    let windows = windows();
    let at = match windows.iter().position(|window| window.owner == owner) {
        Some(at) => at,
        None => {
            windows.try_reserve(1).map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?;
            windows.push(Window { owner, mappings: Vec::new() });
            windows.len() - 1
        }
    };
    let mappings = &mut windows[at].mappings;
    let index = match mappings.iter().position(|mapping| mapping.page() == page) {
        Some(index) => index,
        None => {
            mappings.try_reserve(1).map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?;
            mappings.push(Mapping::new(page).ok_or(nt_fs::STATUS_INVALID_HANDLE)?);
            mappings.len() - 1
        }
    };
    let mut backend = DriverBackend {
        alias: Backend { page, pml4: owner.vspace, source },
        domain: crate::driver_launch::hosted_domain_identity_for_pml4(owner.vspace),
    };
    let result = mappings[index].replace(rights, &mut backend);
    if mappings[index].is_empty() {
        mappings.swap_remove(index);
    }
    result.map(|()| true)
}
