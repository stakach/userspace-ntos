//! Which frame a provider maps for a page of its client, and with which rights. The client's own
//! memory rules decide, so a provider can never do more to a page than its client could.

use super::*;

pub(super) enum ClientPage {
    /// The page is not in memory and nothing describes it.
    Missing,
    /// The provider's present mapping stays valid.
    Mapped,
    Frame { cap: u64, rights: u64 },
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
pub(super) unsafe fn follows_client_rules(pi: u64, page: u64) -> bool {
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

/// The caller has authenticated `owner` and excluded a thread that is being torn down.
pub(super) unsafe fn select(
    owner: WindowOwner,
    page: u64,
    write: bool,
    mapped: bool,
) -> Result<ClientPage, u32> {
    let pi = owner.pi as u64;
    let ProcessGeneration::Hosted(generation) = owner.process.generation else {
        return Err(nt_fs::STATUS_INVALID_HANDLE);
    };
    if let Some(borrowed) = borrowed_client_pages::page(owner.pi, page) {
        // Read-only for the client, and nothing at all where its view is only reserved.
        let source = borrowed.filter(|_| !write).ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)?;
        return Ok(ClientPage::Frame { cap: source.frame, rights: RO_NX });
    }
    let frames = &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY);
    let resident_source =
        nt_memory_manager::admit_client_alias_source(pi, owner.process, page, frames)?;
    if follows_client_rules(pi, page) {
        // Nothing is copied on the first write to private memory, so one fault can serve both,
        // unless that write is being watched for.
        let write = write
            || !write_watch::withholds_write(pi, page) && client_private_protection(pi, page).flatten().is_some_and(|protection| {
                nt_address_space::protection_permits(protection, nt_address_space::FaultAccess::Write)
            });
        // Admission can change the page's frame, so the old alias goes first. The client's own
        // rules bring the page in, and copy a page of a view before the first write (#952, #1036).
        detach_attached_client_page(pi, page)?;
        let rights = service_sec_image::service_admit_client_view(pi, page, write, Some(generation))?;
        let frames = &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY);
        let own = nt_memory_manager::admit_client_alias_source(pi, owner.process, page, frames)?;
        let cap = match own {
            Some(source) => source,
            None if !write => shared_image_source(pi, owner.process, page)?
                .ok_or(nt_fs::STATUS_INVALID_HANDLE)?,
            None => return Err(nt_fs::STATUS_INVALID_HANDLE),
        };
        return Ok(ClientPage::Frame { cap, rights });
    }
    if mapped {
        return Ok(ClientPage::Mapped);
    }
    let cap = match resident_source {
        Some(source) => source,
        None => {
            // A trimmed private copy comes before the shared image page it replaced.
            service_sec_image::service_restore_trimmed_page(pi, page, generation)?;
            csrss_frame_get(pi, page)
        }
    };
    Ok(if cap == 0 { ClientPage::Missing } else { ClientPage::Frame { cap, rights: RW_NX } })
}
