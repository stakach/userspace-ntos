//! #1057: the memory manager describes the pages a process reads without owning them. Runs the
//! production module over the real session view ledger and real memory.

use core::cell::{Cell, RefCell};
use nt_address_space::{
    MEM_COMMIT, MEM_MAPPED, MEM_PRIVATE, MEM_RESERVE, PAGE_READONLY, STATUS_ACCESS_VIOLATION,
};
use nt_memory_manager::session_view_band::SessionViewBand;

#[path = "../../../components/ntos-executive/src/borrowed_client_pages.rs"]
mod borrowed_client_pages;
use borrowed_client_pages::{basic_information, first_overlap, is_resident, next_base_after, page, read};

const KUSER_VA: u64 = 0x7ffe_0000;
const GUI: usize = 4;
const CONSOLE: usize = 5;
const WOW64: usize = 6;
const VIEW: u64 = win32k_session_views::CLIENT_BASE;

thread_local! {
    static KUSER: Cell<u64> = const { Cell::new(0) };
    static BAND: RefCell<Option<(SessionViewBand, u64)>> = const { RefCell::new(None) };
}

unsafe fn kuser_page_alias_get(pi: usize) -> u64 {
    if pi == GUI { KUSER.get() } else { 0 }
}
unsafe fn kuser_page_source(_: usize) -> u64 {
    77
}

/// Stand-in for the addresses that processes are created with.
struct ClientEnvironment(&'static [(u64, u64)]);

impl ClientEnvironment {
    unsafe fn of_process(pi: usize) -> Self {
        Self(if pi == WOW64 { &[WINDOWS, SYSTEM_PAGES] } else { &[] })
    }
    fn low_ranges(self) -> impl Iterator<Item = (u64, u64)> {
        self.0.iter().copied()
    }
}

const WINDOWS: (u64, u64) = (0x7cc0_0000, 0x7d40_0000);
const SYSTEM_PAGES: (u64, u64) = (0x7ff5_0000, KUSER_VA);

mod win32k_session_views {
    use nt_memory_manager::session_view_band::{ClientRegion, CommittedPage, SessionViewBand};
    pub const CLIENT_BASE: u64 = 0x9800_0000;
    pub const BYTES: u64 = 0x4_0000;

    fn band<R>(f: impl FnOnce(&SessionViewBand, u64) -> R) -> R {
        super::BAND.with_borrow(|band| {
            let (band, delta) = band.as_ref().unwrap();
            f(band, *delta)
        })
    }
    pub unsafe fn client_page(pi: u64, page: u64) -> Option<Option<CommittedPage>> {
        band(|band, delta| band.client_page(pi, page.checked_add(delta)?))
    }
    pub unsafe fn client_region(pi: u64, page: u64) -> Option<ClientRegion> {
        band(|band, delta| {
            let region = band.client_region(pi, page.checked_add(delta)?)?;
            Some(ClientRegion { view: region.view - delta, ..region })
        })
    }
    pub unsafe fn client_view_after(pi: u64, page: u64) -> Option<u64> {
        band(|band, delta| Some(band.client_view_after(pi, page.saturating_add(delta))? - delta))
    }
}

/// Two views in the band, the first with two of its sixteen pages committed.
fn world() {
    let memory = vec![0u8; 0x6_0000].leak().as_ptr() as u64;
    let base = memory.next_multiple_of(0x1_0000);
    let mut band = SessionViewBand::new(base, win32k_session_views::BYTES);
    let view = band.reserve(0x1_0000).unwrap();
    let second = band.reserve(0x1_0000).unwrap();
    assert_eq!((view.base, second.base), (base, base + 0x1_0000));
    let range = band.commit_range(base, 0x2000).unwrap();
    while let Some(page) = band.next_uncommitted(range).unwrap() {
        band.begin_commit(range.reservation, page).unwrap();
        band.complete_commit(range.reservation, page, 100 + (page - base) / 0x1000, 9).unwrap();
        unsafe { core::ptr::write_bytes(page as *mut u8, 0x40 + ((page - base) / 0x1000) as u8, 0x1000) };
    }
    band.admit_client(GUI).unwrap();
    BAND.set(Some((band, base - VIEW)));
    let kuser = vec![0x5au8; 0x1000].leak().as_ptr() as u64;
    KUSER.set(kuser);
}

#[test]
fn a_query_describes_the_view_of_the_session_heaps() {
    world();
    let info = unsafe { basic_information(GUI, VIEW + 0x1000) }.unwrap();
    assert_eq!((info.base_address, info.allocation_base, info.region_size), (VIEW + 0x1000, VIEW, 0x1000));
    assert_eq!((info.state, info.protect, info.type_), (MEM_COMMIT, PAGE_READONLY, MEM_MAPPED));
    let info = unsafe { basic_information(GUI, VIEW + 0x2000) }.unwrap();
    assert_eq!((info.state, info.protect, info.region_size), (MEM_RESERVE, 0, 0xe000));
    assert_eq!(unsafe { basic_information(GUI, VIEW + 0x1_0000) }.unwrap().allocation_base, VIEW + 0x1_0000);
    assert!(unsafe { basic_information(GUI, VIEW + 0x2_0000) }.is_none(), "no Section there");
    assert!(unsafe { basic_information(CONSOLE, VIEW) }.is_none(), "no view");
}

#[test]
fn a_free_region_ends_where_a_borrowed_page_starts() {
    world();
    unsafe {
        assert_eq!(next_base_after(GUI, 0x1_0000), Some(KUSER_VA));
        assert_eq!(next_base_after(GUI, KUSER_VA), Some(VIEW));
        assert_eq!(next_base_after(GUI, VIEW), Some(VIEW + 0x1_0000));
        assert_eq!(next_base_after(GUI, VIEW + 0x1_0000), None);
        assert_eq!(next_base_after(CONSOLE, 0x1_0000), None);
    }
}

#[test]
fn a_system_service_reads_what_the_process_reads() {
    world();
    let mut bytes = [0u8; 4];
    unsafe {
        assert_eq!(read(GUI, VIEW + 0x1ffc, &mut bytes), Some(Ok(())));
        assert_eq!(bytes, [0x41; 4]);
        assert_eq!(read(GUI, KUSER_VA + 8, &mut bytes), Some(Ok(())));
        assert_eq!(bytes, [0x5a; 4]);
        assert_eq!(read(GUI, VIEW + 0x2000, &mut bytes), Some(Err(STATUS_ACCESS_VIOLATION)));
        assert_eq!(read(CONSOLE, VIEW, &mut bytes), None);
        assert_eq!(read(GUI, 0x1234_0000, &mut bytes), None);
        assert!(is_resident(GUI, VIEW) && !is_resident(GUI, VIEW + 0x2000) && is_resident(GUI, KUSER_VA));
        assert_eq!(page(GUI, VIEW).unwrap().unwrap().frame, 100);
        assert_eq!(page(GUI, KUSER_VA).unwrap().unwrap().frame, 77);
    }
}

#[test]
fn the_shared_user_data_page_stays_private_read_only_memory() {
    world();
    let info = unsafe { basic_information(GUI, KUSER_VA) }.unwrap();
    assert_eq!((info.state, info.protect, info.type_, info.region_size), (MEM_COMMIT, PAGE_READONLY, MEM_PRIVATE, 0x1000));
    assert!(unsafe { basic_information(CONSOLE, KUSER_VA) }.is_none());
}

/// The window belongs to win32k's views in every process, so a later GUI process finds it empty.
#[test]
fn nothing_is_placed_over_a_borrowed_page() {
    world();
    let window = Some((VIEW, VIEW + win32k_session_views::BYTES));
    unsafe {
        assert_eq!(first_overlap(GUI, KUSER_VA - 0x1000, KUSER_VA + 0x1000), Some((KUSER_VA, KUSER_VA + 0x1000)));
        assert_eq!(first_overlap(GUI, 0x1_0000, u64::MAX), Some((KUSER_VA, KUSER_VA + 0x1000)), "the lowest");
        for pi in [GUI, CONSOLE] {
            assert_eq!(first_overlap(pi, VIEW + 0x2_0000, VIEW + 0x2_1000), window);
            assert_eq!(first_overlap(pi, VIEW - 0x1000, VIEW), None);
            assert_eq!(first_overlap(pi, VIEW + win32k_session_views::BYTES, SYSTEM.0), None);
        }
        assert_eq!(first_overlap(CONSOLE, KUSER_VA, KUSER_VA + 0x1000), None);
    }
}

/// #1480: the TEBs of a WOW64 process's later threads go there.
#[test]
fn a_wow64_process_places_nothing_among_its_system_pages() {
    world();
    unsafe {
        for range in [WINDOWS, SYSTEM_PAGES] {
            assert_eq!(first_overlap(WOW64, range.0, range.0 + 0x1000), Some(range));
            assert_eq!(first_overlap(WOW64, range.1 - 0x1000, range.1), Some(range));
        }
        assert_eq!(first_overlap(WOW64, 0x1_0000, KUSER_VA), Some(WINDOWS), "the lowest");
        assert_eq!(first_overlap(WOW64, 0x1_0000, WINDOWS.0), None);
        assert_eq!(first_overlap(WOW64, WINDOWS.1, SYSTEM_PAGES.0), None, "the section of CSRSS");
        assert_eq!(first_overlap(CONSOLE, WINDOWS.0, KUSER_VA), None, "a 64-bit process");
    }
}

const SYSTEM: (u64, u64) = (0x100_0000_0000, 0x100_3000_0000);

/// #1180: a driver reaches its caller's memory at the caller's addresses, and has mappings of
/// its own here. Memory that a process placed here, also by naming the address, would be hidden
/// from every driver and from win32k.
#[test]
fn nothing_is_placed_where_a_driver_has_its_own_memory() {
    world();
    unsafe {
        for pi in [GUI, CONSOLE] {
            for page in [SYSTEM.0, 0x100_0e00_0000, 0x100_1234_0000, SYSTEM.1 - 0x1000] {
                assert_eq!(first_overlap(pi, page, page + 0x1000), Some(SYSTEM), "{page:#x}");
            }
            assert_eq!(first_overlap(pi, SYSTEM.0 - 0x1000, SYSTEM.0 + 1), Some(SYSTEM));
            assert_eq!(first_overlap(pi, 0xf0_0000_0000, SYSTEM.0), None);
            assert_eq!(first_overlap(pi, SYSTEM.1, 0x100_4000_0000), None, "the private arena");
            assert_eq!(first_overlap(pi, 0x106_0fff_f000, 0x106_1000_0000),
                Some((0x106_0000_0000, 0x106_1000_0000)), "a driver's scatter-gather lists");
            assert_eq!(first_overlap(pi, 0x106_1000_0000, 0x7ff_ffff_0000), None);
        }
    }
}

/// Every copy, query and placement path asks this module.
#[test]
fn the_executive_asks_for_borrowed_pages_everywhere() {
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let copy = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_copy.rs");
    let resident = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_resident.rs");
    let source = include_str!("../../../components/ntos-executive/src/client_page_source.rs");
    for (text, call) in [
        (handler, "borrowed_client_pages::basic_information("),
        (handler, "borrowed_client_pages::next_base_after("),
        (handler, "borrowed_client_pages::first_overlap("),
        (handler, "borrowed_client_pages::is_resident("),
        (copy, "borrowed_client_pages::read("),
        (resident, "borrowed_client_pages::read("),
        (resident, "borrowed_client_pages::is_resident("),
        (source, "borrowed_client_pages::page("),
    ] {
        assert!(text.contains(call), "{call}");
    }
}
