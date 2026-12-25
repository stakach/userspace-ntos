//! One shared win32k client window with retained per-page mapping transactions.
use super::*;
use nt_memory_manager::alias_transition::AliasTransitionIo;
use nt_memory_manager::retained_alias::AliasRetirementIo;
use nt_user_host::client_alias_window::{WindowOwner, WindowSelectionEffect};
use nt_user_host::process_identity::ProcessGeneration;
use nt_user_host::thread_alias_journal::ThreadAliasMapping as Mapping;

pub(crate) static W32_CONNECTED_MASK: AtomicU64 = AtomicU64::new(0);
pub(crate) static W32_CLIENT_PI: AtomicU64 = AtomicU64::new(u64::MAX);
pub(crate) static ATTACH_SWITCHES: AtomicU64 = AtomicU64::new(0);

static mut ATTACHED_OWNER: Option<WindowOwner> = None;
static mut MAPPINGS: Vec<Mapping> = Vec::new();

pub(crate) unsafe fn attached_owner() -> Option<WindowOwner> {
    *core::ptr::addr_of!(ATTACHED_OWNER)
}

unsafe fn attached_pi() -> u64 {
    attached_owner().map_or(u32::MAX as u64, |owner| owner.pi as u64)
}

#[path = "win32k_thread_aliases.rs"]
mod thread_aliases;
pub(crate) use thread_aliases::ThreadAliasCleanup;

pub(crate) unsafe fn attachment_owns_cap(cap: u64) -> bool {
    (&*core::ptr::addr_of!(MAPPINGS)).iter()
        .flat_map(|mapping| mapping.snapshot().capabilities()).any(|owned| owned == cap)
}

fn checked(label: u64) -> Result<(), u32> {
    if label == 0 {
        Ok(())
    } else {
        Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES)
    }
}

struct Backend {
    page: u64,
    pml4: u64,
    source: u64,
}

impl AliasRetirementIo for Backend {
    fn unmap(&mut self, cap: u64) -> Result<(), u32> {
        checked(unsafe { page_unmap_r(cap) })
    }
    fn delete(&mut self, cap: u64) -> Result<(), u32> {
        checked(unsafe { cnode_delete_r(cap) })
    }
    fn recycle_slot(&mut self, slot: u64) -> Result<(), u32> {
        self.recycle_unretyped_slot(slot)
    }
    fn recycle_unretyped_slot(&mut self, slot: u64) -> Result<(), u32> {
        unsafe { root_slot_recycle::publish_unretyped(slot) }
            .map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)
    }
}

impl AliasTransitionIo for Backend {
    fn copy(&mut self) -> (u64, u32) {
        if self.source == 0 {
            return (0, nt_fs::STATUS_INVALID_HANDLE);
        }
        let Some(cap) = try_alloc_slot() else {
            return (0, nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
        };
        let label = unsafe { copy_cap_into_r(self.source, cap) };
        (cap, checked(label).err().unwrap_or(0))
    }
    fn map(&mut self, cap: u64, rights: u64) -> Result<(), u32> {
        if self.pml4 == 0 {
            return Err(nt_fs::STATUS_INVALID_HANDLE);
        }
        unsafe {
            if !ensure_w32_client_paging(self.page, self.pml4) {
                return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
            }
            let mut label = page_map_r(cap, self.page, rights, self.pml4);
            if label == SEL4_FAILED_LOOKUP {
                w32_forget_client_paging(self.page);
                if ensure_w32_client_paging(self.page, self.pml4) {
                    // Failed mapping leaves this exact retained cap unmapped. No recopy is needed.
                    label = page_map_r(cap, self.page, rights, self.pml4);
                    if label == 0 {
                        W32_PAGING_REPAIR_SUCCESSES.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            checked(label)
        }
    }
}

pub(crate) unsafe fn w32_attach_mapped(page: u64) -> bool {
    (&*core::ptr::addr_of!(MAPPINGS))
        .iter()
        .any(|mapping| mapping.page() == page && mapping.live().is_some())
}

unsafe fn admit(pi: u64, page: u64) -> Result<(), u32> {
    if crate::win32k_subsystem::is_reserved_cursor_alias_page(page) {
        return Err(nt_address_space::STATUS_CONFLICTING_ADDRESSES);
    }
    if attached_pi() != pi || page & 0xfff != 0 {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    hosted_thread_memory_access(pi, page, 4096)?;
    if (&*core::ptr::addr_of!(MAPPINGS))
        .iter()
        .any(|mapping| mapping.page() == page && mapping.live().is_none())
    {
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(())
}

unsafe fn replace(pi: u64, page: u64, source: u64, rights: u64, pml4: u64) -> Result<(), u32> {
    admit(pi, page)?;
    if source == 0 || pml4 == 0 {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let mappings = &mut *core::ptr::addr_of_mut!(MAPPINGS);
    let index = match mappings.iter().position(|mapping| mapping.page() == page) {
        Some(index) => index,
        None => {
            mappings
                .try_reserve(1)
                .map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?;
            let index = mappings.len();
            mappings.push(Mapping::new(page).ok_or(nt_fs::STATUS_INVALID_HANDLE)?);
            index
        }
    };
    // Admission and source selection precede this borrow; the backend never reenters the table.
    let result = mappings[index].replace(rights, &mut Backend { page, pml4, source });
    if mappings[index].is_empty() {
        mappings.swap_remove(index);
    }
    result
}

pub(crate) unsafe fn detach_attached_client_page(pi: u64, page: u64) -> Result<(), u32> {
    detach_attached_client_page_with_access(pi, page, &retirement_memory_access::Access::Ordinary)
}

pub(crate) unsafe fn detach_attached_client_page_with_access(
    pi: u64,
    page: u64,
    access: &retirement_memory_access::Access<'_>,
) -> Result<(), u32> {
    access.check(pi, page)?;
    let Some(owner) = attached_owner() else {
        return if (&*core::ptr::addr_of!(MAPPINGS)).is_empty() {
            Ok(())
        } else {
            Err(nt_fs::STATUS_INVALID_HANDLE)
        };
    };
    if owner.pi as u64 != pi {
        return Ok(());
    }
    if access
        .expected_process()
        .is_some_and(|expected| owner.process != expected)
    {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let mappings = &mut *core::ptr::addr_of_mut!(MAPPINGS);
    let Some(index) = mappings.iter().position(|mapping| mapping.page() == page) else {
        return Ok(());
    };
    access.check_attachment_retirement()?;
    mappings[index].retire(&mut Backend {
        page,
        pml4: 0,
        source: 0,
    })?;
    mappings.swap_remove(index);
    Ok(())
}

pub(crate) unsafe fn detach_attached_client_process(owner: WindowOwner) -> Result<(), u32> {
    let Some(current) = attached_owner() else {
        return if (&*core::ptr::addr_of!(MAPPINGS)).is_empty() {
            Ok(())
        } else {
            Err(nt_fs::STATUS_INVALID_HANDLE)
        };
    };
    if current.pi != owner.pi {
        return Ok(());
    }
    if current != owner {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    let pi = owner.pi as u64;
    // Preflight the entire attachment before detaching any unrelated page.
    if (&*core::ptr::addr_of!(MAPPINGS)).iter().any(|mapping| {
        mapping.is_claimed() || hosted_thread_memory_access(pi, mapping.page(), 4096).is_err()
    }) {
        return Err(nt_address_space::STATUS_INSUFFICIENT_RESOURCES);
    }
    loop {
        let page = (&*core::ptr::addr_of!(MAPPINGS))
            .last()
            .map(|mapping| mapping.page());
        let Some(page) = page else {
            break;
        };
        detach_attached_client_page(pi, page)?;
    }
    *core::ptr::addr_of_mut!(ATTACHED_OWNER) = None;
    Ok(())
}

pub(crate) unsafe fn w32_client_attach(owner: WindowOwner) -> bool {
    w32_client_attach_effect(owner).is_applied()
}

pub(crate) unsafe fn w32_client_attach_effect(owner: WindowOwner) -> WindowSelectionEffect {
    if !owner.is_valid() || owner.vspace != WIN32K_HOST_PML4.load(Ordering::Acquire) {
        return WindowSelectionEffect::RefusedNoEffect;
    }
    let prev = attached_owner();
    let mappings = &*core::ptr::addr_of!(MAPPINGS);
    if prev.is_none() && !mappings.is_empty() {
        return WindowSelectionEffect::RefusedNoEffect;
    }
    if mappings.iter().any(|mapping| {
        mapping.is_claimed()
            || prev.is_some_and(|old| {
                hosted_thread_memory_access(old.pi as u64, mapping.page(), 4096).is_err()
            })
    }) {
        return WindowSelectionEffect::RefusedNoEffect;
    }
    #[cfg(feature = "debug-trace")]
    let detached = mappings.len();
    if prev == Some(owner) {
        let mappings = &mut *core::ptr::addr_of_mut!(MAPPINGS);
        let mut index = 0;
        while index < mappings.len() {
            let page = mappings[index].page();
            if mappings[index]
                .recover(&mut Backend {
                    page,
                    pml4: WIN32K_HOST_PML4.load(Ordering::Relaxed),
                    source: 0,
                })
                .is_err()
            {
                return WindowSelectionEffect::Uncertain;
            }
            if mappings[index].is_empty() {
                mappings.swap_remove(index);
            } else {
                index += 1;
            }
        }
        return WindowSelectionEffect::Applied;
    }
    if let Some(old) = prev {
        if old.pi == owner.pi {
            return WindowSelectionEffect::RefusedNoEffect;
        }
        if detach_attached_client_process(old).is_err() {
            // A prior page may already have been detached. The retained journal decides recovery.
            return WindowSelectionEffect::Uncertain;
        }
    }
    #[cfg(feature = "debug-trace")]
    {
        print_str(b"[w32attach] client ");
        print_u64(prev.map_or(u32::MAX as u64, |old| old.pi as u64));
        print_str(b" -> ");
        print_u64(owner.pi as u64);
        print_str(b" (detached ");
        print_u64(detached as u64);
        print_str(b" client pages)\n");
    }
    *core::ptr::addr_of_mut!(ATTACHED_OWNER) = Some(owner);
    ATTACH_SWITCHES.fetch_add(1, Ordering::Relaxed);
    WindowSelectionEffect::Applied
}

/// Whether the page is part of an image or section the client has mapped.
unsafe fn is_client_view(pi: u64, page: u64) -> bool {
    process_committed_mapping_basic_information(pi, page).is_some_and(|info| {
        matches!(info.type_, nt_address_space::MEM_IMAGE | nt_address_space::MEM_MAPPED)
    })
}

/// What the client's VAD says about a page of its private memory: the protection, or `Some(None)`
/// for a page that is reserved and not committed.
unsafe fn client_private_protection(pi: u64, page: u64) -> Option<Option<u32>> {
    let map = process_vm_region_map(usize::try_from(pi).ok()?)?;
    map.extent_at(page)?;
    Some(map.protection_at(page))
}

/// Whether the client's memory manager describes the page, so its rules decide each access.
unsafe fn follows_client_rules(pi: u64, page: u64) -> bool {
    borrowed_client_pages::page(pi as usize, page).is_some()
        || is_client_view(pi, page)
        || client_private_protection(pi, page).is_some()
}

/// Whether the page is the client's: in its working set, trimmed from it, or described by its
/// memory manager. A page of a view may be shared, or not in memory at all.
pub(crate) unsafe fn is_client_page(pi: u64, page: u64) -> bool {
    csrss_frame_get(pi, page) != 0
        || (&*core::ptr::addr_of!(PROCESS_PAGEFILE)).contains(pi, page)
        || follows_client_rules(pi, page)
}

pub(crate) unsafe fn map_csrss_page_into_win32k(
    page: u64,
    pi: u64,
    generation: u64,
    pml4: u64,
    write: bool,
) -> Result<bool, u32> {
    let Some(owner) = attached_owner() else {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    };
    if owner.pi as u64 != pi
        || owner.vspace != pml4
        || owner.process.generation != ProcessGeneration::Hosted(generation)
    {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    }
    admit(pi, page)?;
    if let Some(borrowed) = borrowed_client_pages::page(pi as usize, page) {
        // Read-only for the client, and nothing at all where its view is only reserved.
        let source = borrowed.filter(|_| !write).ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)?;
        replace(pi, page, source.frame, RO_NX, pml4)?;
        return Ok(true);
    }
    let frames = &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY);
    let resident_source =
        nt_memory_manager::admit_client_alias_source(pi, owner.process, page, frames)?;
    if follows_client_rules(pi, page) {
        // Nothing is copied on the first write to private memory, so one fault can serve both.
        let write = write
            || client_private_protection(pi, page).flatten().is_some_and(|protection| {
                nt_address_space::protection_permits(protection, nt_address_space::FaultAccess::Write)
            });
        // Admission can change the page's frame, so the old alias goes first. The client's own
        // rules bring the page in, and copy a page of a view before the first write (#952, #1036).
        detach_attached_client_page(pi, page)?;
        let rights = service_sec_image::service_admit_client_view(pi, page, write, Some(generation))?;
        let frames = &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY);
        let own = nt_memory_manager::admit_client_alias_source(pi, owner.process, page, frames)?;
        let source = match own {
            Some(source) => source,
            None if !write => shared_image_source(pi, owner.process, page)?
                .ok_or(nt_fs::STATUS_INVALID_HANDLE)?,
            None => return Err(nt_fs::STATUS_INVALID_HANDLE),
        };
        replace(pi, page, source, rights, pml4)?;
        return Ok(true);
    }
    if w32_attach_mapped(page) {
        return Ok(true);
    }
    let source = match resident_source {
        Some(source) => source,
        None => {
            // A trimmed private copy comes before the shared image page it replaced.
            service_sec_image::service_restore_trimmed_page(pi, page, generation)?;
            csrss_frame_get(pi, page)
        }
    };
    if source == 0 {
        return Ok(false);
    }
    replace(pi, page, source, RW_NX, pml4)?;
    Ok(true)
}

/// win32k's access to a page of its client, decided by the client's own rules. `None` when the
/// client's memory manager does not describe the page.
pub(crate) unsafe fn client_view_access(
    page: u64,
    pi: u64,
    generation: u64,
    pml4: u64,
    write: bool,
) -> Option<Result<(), u32>> {
    follows_client_rules(pi, page)
        .then(|| map_csrss_page_into_win32k(page, pi, generation, pml4, write).map(|_| ()))
}
