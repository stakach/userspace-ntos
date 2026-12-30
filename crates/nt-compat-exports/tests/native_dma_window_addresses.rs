//! #1164: a miniport gives its card the physical address of a frame in the card's DMA window. The
//! window was published to the library that the miniport is routed through, so the miniport itself
//! could not translate the address. Runs the production publication and lookup.

mod compiled_module;

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const CONTIGUOUS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_contiguous_memory.rs");

fn slice<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    let start = source.find(from).unwrap_or_else(|| panic!("{from}"));
    &source[start..start + source[start..].find(to).unwrap()]
}

#[test]
fn a_miniport_translates_the_window_of_its_card() {
    let module = [
        "use super::*;",
        slice(LAUNCH, "unsafe fn hosted_physical_mapping_slice_mut(", "\nunsafe fn append_hosted"),
        slice(LAUNCH, "unsafe fn publish_hosted_dma_window(", "\nunsafe fn hosted_component_physical_map"),
        slice(LAUNCH, "unsafe fn hosted_component_physical_mappings(", "\nunsafe fn hosted_component_virtual"),
        "pub mod hosted_driver_contiguous_memory { use super::*;",
        slice(CONTIGUOUS, "pub(super) fn in_aperture(", "\n/// Ask the executive"),
        slice(CONTIGUOUS, "pub(super) unsafe fn physical_address(", "\n/// A provider receives"),
        "}",
    ]
    .join("\n")
    .replace("\nunsafe fn", "\npub unsafe fn")
    .replace("pub(super)", "pub")
    .replace("FSD_DATA_VADDR", "caller_data()");
    let support = format!(
        "pub mod nt_compat_exports {{ #[path = {:?}] pub mod memory; }}\n{SUPPORT}",
        concat!(env!("CARGO_MANIFEST_DIR"), "/src/memory.rs"),
    );
    compiled_module::run("dma-window-addresses", &[], &support, &module, CASES);
}

const SUPPORT: &str = r##"
pub use std::ptr::read_volatile;
pub use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
pub const FSD_DATA_PHYSICAL_MAP_OFF: u64 = 0;
pub const FSD_DATA_PHYSICAL_MAP_HEADER_BYTES: u64 = 16;
pub const FSD_DATA_PHYSICAL_MAP_CAPACITY: usize = 8;
pub const FSD_DATA_PHYSICAL_MAP_MAGIC: u64 = u64::from_le_bytes(*b"NTPHYS01");
pub static PAGES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
pub static CALLER: AtomicU64 = AtomicU64::new(0);
pub fn caller_data() -> u64 { PAGES[CALLER.load(Ordering::Relaxed) as usize].load(Ordering::Relaxed) }
/// The miniport, instance 1, is routed through the library, instance 0.
pub fn hosted_completion_storage_instance(_: usize) -> usize { 0 }
pub struct ExecVaWindow { pub data_va: u64 }
impl ExecVaWindow {
    pub fn try_for_instance(instance: usize) -> Option<Self> {
        Some(Self { data_va: PAGES.get(instance)?.load(Ordering::Relaxed) })
    }
}
pub struct Resource { pub va: u64, pub translated_start: u64 }
pub fn hosted_component_resource_shared_va() -> u64 { 0 }
pub fn find_shared_address_resource_by_va(_: u64, _: u64, _: u64) -> Option<Resource> { None }
pub mod hosted_contiguous_ram_broker {
    pub const APERTURE_BASE: u64 = 0x9000_0000;
    pub const APERTURE_END: u64 = 0xA000_0000;
}
pub const HOSTED_DEVICE_OP_CONTIGUOUS_PHYSICAL: u64 = 36;
pub const STATUS_SUCCESS: i32 = 0;
pub static CALLS: AtomicU64 = AtomicU64::new(0);
pub fn component_device_reply_lock() {}
pub unsafe fn call(_: u64, address: u64, _: u64, _: u64) -> (i32, u64, u64, u64) {
    CALLS.fetch_add(1, Ordering::Relaxed);
    (0, address - 0x8000_0000, 0, 0)
}
"##;

const CASES: &str = r##"
#[test]
fn both_the_library_and_the_miniport_know_the_window() {
    let mut pages = [[0u64; 64]; 2];
    for (index, page) in pages.iter_mut().enumerate() {
        page[0] = FSD_DATA_PHYSICAL_MAP_MAGIC;
        PAGES[index].store(page.as_mut_ptr() as u64, Ordering::Relaxed);
    }
    let window = nt_compat_exports::memory::PhysicalMapping {
        virtual_start: 0x1000_0000, physical_start: 0x20_0000, length: 0x1f_a000,
    };
    for instance in [1, 0] {
        unsafe {
            assert!(module::publish_hosted_dma_window(instance, window));
            CALLER.store(instance as u64, Ordering::Relaxed);
            assert_eq!(module::hosted_component_physical_address(0x1000_2800), Some(0x20_2800));
        }
    }
    // Only an address in the contiguous memory aperture is worth a call: a DPC cannot make one.
    unsafe {
        assert_eq!(module::hosted_component_physical_address(0x5000_0000), None);
        assert_eq!(CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(module::hosted_component_physical_address(0x9000_1000), Some(0x1000_1000));
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    }
}
"##;
