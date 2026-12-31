//! Pages a hosted process can read that no VAD or Section of its own describes: the shared user
//! data page, and a GUI process's view of win32k's session heaps. The process never writes them,
//! never owns their frames, and cannot free or map anything over them.

use crate::*;
use nt_address_space::{VmBasicInformation, MEM_COMMIT, MEM_MAPPED, MEM_PRIVATE, MEM_RESERVE, PAGE_READONLY};

#[derive(Clone, Copy)]
pub(crate) struct BorrowedPage {
    /// Capability of the frame, for another read-only alias.
    pub(crate) frame: u64,
    /// The page in the executive's own address space.
    pub(crate) address: u64,
}

unsafe fn shared_user_data(pi: usize, page: u64) -> Option<BorrowedPage> {
    let address = if page == KUSER_VA { kuser_page_alias_get(pi) } else { 0 };
    (address != 0).then(|| BorrowedPage { frame: kuser_page_source(pi), address })
}

/// What `pi` has at `page`: a page, or `Some(None)` where its view has nothing committed. `None`
/// when neither mapping covers the address.
pub(crate) unsafe fn page(pi: usize, page: u64) -> Option<Option<BorrowedPage>> {
    if let Some(shared) = shared_user_data(pi, page) {
        return Some(Some(shared));
    }
    win32k_session_views::client_page(pi as u64, page).map(|session| {
        session.map(|session| BorrowedPage { frame: session.frame, address: session.address })
    })
}

pub(crate) unsafe fn is_resident(pi: usize, address: u64) -> bool {
    page(pi, address).flatten().is_some()
}

/// `MEMORY_BASIC_INFORMATION` for `page`, or `None` when nothing is mapped there.
pub(crate) unsafe fn basic_information(pi: usize, page: u64) -> Option<VmBasicInformation> {
    if shared_user_data(pi, page).is_some() {
        return Some(VmBasicInformation {
            base_address: page,
            allocation_base: KUSER_VA,
            allocation_protect: PAGE_READONLY,
            region_size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_READONLY,
            type_: MEM_PRIVATE,
        });
    }
    let region = win32k_session_views::client_region(pi as u64, page)?;
    Some(VmBasicInformation {
        base_address: page,
        allocation_base: region.view,
        allocation_protect: PAGE_READONLY,
        region_size: region.bytes,
        state: if region.committed { MEM_COMMIT } else { MEM_RESERVE },
        protect: if region.committed { PAGE_READONLY } else { 0 },
        type_: MEM_MAPPED,
    })
}

/// The lowest such mapping above `page`, which ends the free region that holds `page`.
pub(crate) unsafe fn next_base_after(pi: usize, page: u64) -> Option<u64> {
    let shared = (KUSER_VA > page && kuser_page_alias_get(pi) != 0).then_some(KUSER_VA);
    let session = win32k_session_views::client_view_after(pi as u64, page);
    shared.into_iter().chain(session).min()
}

/// The first range in `[base, end)` that no allocation or view may take. The session window is
/// kept for every process: one that becomes a GUI process later must find it empty. So are the
/// addresses of a driver's own memory, where no driver could reach the caller's (#1180), and what
/// a WOW64 process needs below 2 GB for itself and its threads.
pub(crate) unsafe fn first_overlap(pi: usize, base: u64, end: u64) -> Option<(u64, u64)> {
    const SESSION: (u64, u64) = (
        win32k_session_views::CLIENT_BASE,
        win32k_session_views::CLIENT_BASE + win32k_session_views::BYTES,
    );
    let shared = (kuser_page_alias_get(pi) != 0).then_some((KUSER_VA, KUSER_VA + 0x1000));
    let system = nt_executive_layout::client::SYSTEM_RESERVED
        .iter()
        .map(|region| (region.base, region.end()));
    let environment = ClientEnvironment::of_process(pi)
        .low_pages()
        .map(|(base, size)| (base, base + size));
    shared.into_iter().chain([SESSION]).chain(system).chain(environment).filter(|range| range.0 < end && base < range.1).min()
}

/// Copy page-contained bytes, or refuse when `address` is not in a borrowed page.
pub(crate) unsafe fn read(pi: usize, address: u64, output: &mut [u8]) -> Option<Result<(), u32>> {
    let offset = address % 0x1000;
    let borrowed = page(pi, address - offset)?;
    Some(match borrowed {
        Some(source) => {
            debug_assert!(output.len() as u64 <= 0x1000 - offset);
            core::ptr::copy_nonoverlapping(
                (source.address + offset) as *const u8, output.as_mut_ptr(), output.len(),
            );
            Ok(())
        }
        None => Err(nt_address_space::STATUS_ACCESS_VIOLATION),
    })
}
